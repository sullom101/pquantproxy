// Package vaulttransit signs with a Transit key: in Vault Enterprise, type
// ml-dsa with parameter_set 44, 65 or 87, or an SLH-DSA SHAKE type for the
// key-set root; in OpenBao (2.5 and later), type mldsa-44, mldsa-65 or
// mldsa-87. The private key never leaves the server.
//
// Calls:
//
//	GET  /v1/<mount>/keys/<name>   public key of every version, latest_version
//	POST /v1/<mount>/sign/<name>   {"input": b64, "key_version": N} → "vault:vN:<b64sig>"
package vaulttransit

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/keys/vault"
)

// Poll is how often the key is re-read to pick up a new latest version.
const Poll = 60 * time.Second

// Signer is a keys.Signer backed by Transit. It follows the key's latest
// version: Refresh (or Run) re-reads it.
type Signer struct {
	c          *vault.Client
	mount, key string
	log        *slog.Logger
	cur        atomic.Pointer[version]
}

// version is one Transit key version; it is the keys.Signer snapshot.
type version struct {
	s   *Signer
	n   int
	pub keys.PublicKey
}

// New reads the key and checks a probe signature locally.
func New(ctx context.Context, c *vault.Client, mount, key string, log *slog.Logger) (*Signer, error) {
	if mount == "" {
		mount = "transit"
	}
	if key == "" {
		return nil, errors.New("the Transit key name is empty")
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	s := &Signer{c: c, mount: mount, key: key, log: log}
	if err := s.Refresh(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

type keyResp struct {
	Data struct {
		Type          string `json:"type"`
		ParameterSet  string `json:"parameter_set"`
		LatestVersion int    `json:"latest_version"`
		Keys          map[string]struct {
			PublicKey string `json:"public_key"`
		} `json:"keys"`
	} `json:"data"`
}

// algorithm maps a Transit key type to a pquantproxy algorithm.
func algorithm(typ, paramSet string) (keys.Algorithm, error) {
	switch strings.ToLower(typ) {
	case "ml-dsa":
		switch strings.TrimPrefix(strings.ToLower(paramSet), "ml-dsa-") {
		case "44":
			return keys.MLDSA44, nil
		case "65":
			return keys.MLDSA65, nil
		case "87":
			return keys.MLDSA87, nil
		}
		return "", fmt.Errorf("ml-dsa parameter_set %q is not 44, 65 or 87", paramSet)
	case "mldsa-44": // OpenBao names the parameter set in the type
		return keys.MLDSA44, nil
	case "mldsa-65":
		return keys.MLDSA65, nil
	case "mldsa-87":
		return keys.MLDSA87, nil
	case "slh-dsa-shake-128s":
		return keys.SLHDSASHAKE128s, nil
	case "slh-dsa-shake-256s":
		return keys.SLHDSASHAKE256s, nil
	}
	return "", fmt.Errorf("transit key type %q is not supported; use ml-dsa with parameter_set 44, 65 or 87 (Vault Enterprise), mldsa-44, mldsa-65 or mldsa-87 (OpenBao), or slh-dsa-shake-128s or slh-dsa-shake-256s", typ)
}

// parsePublic accepts a PEM SubjectPublicKeyInfo, base64 DER
// SubjectPublicKeyInfo, or base64 raw key bytes.
func parsePublic(alg keys.Algorithm, s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "-----BEGIN") {
		blk, _ := pem.Decode([]byte(s))
		if blk == nil {
			return nil, errors.New("public_key is not valid PEM")
		}
		raw, a, err := keys.ParseSPKI(blk.Bytes)
		if err != nil {
			return nil, err
		}
		if a != alg {
			return nil, fmt.Errorf("public_key is %s, but the key type says %s", a, alg)
		}
		return raw, nil
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, errors.New("public_key is neither PEM nor base64")
	}
	if raw, a, err := keys.ParseSPKI(b); err == nil {
		if a != alg {
			return nil, fmt.Errorf("public_key is %s, but the key type says %s", a, alg)
		}
		return raw, nil
	}
	return b, nil
}

// Refresh re-reads the key; a new latest version is checked with a probe
// signature before it is used.
func (s *Signer) Refresh(ctx context.Context) error {
	var kr keyResp
	if err := s.c.Do(ctx, http.MethodGet, "/v1/"+s.mount+"/keys/"+s.key, nil, &kr); err != nil {
		return fmt.Errorf("reading Transit key %s/%s: %w", s.mount, s.key, err)
	}
	alg, err := algorithm(kr.Data.Type, kr.Data.ParameterSet)
	if err != nil {
		return fmt.Errorf("transit key %s/%s: %w", s.mount, s.key, err)
	}
	n := kr.Data.LatestVersion
	if cur := s.cur.Load(); cur != nil && cur.n == n {
		return nil
	}
	kv, ok := kr.Data.Keys[strconv.Itoa(n)]
	if !ok {
		return fmt.Errorf("transit key %s/%s has no public key for its latest version %d", s.mount, s.key, n)
	}
	raw, err := parsePublic(alg, kv.PublicKey)
	if err != nil {
		return fmt.Errorf("transit key %s/%s version %d: %w", s.mount, s.key, n, err)
	}
	pk := keys.PublicKey{KID: keys.NewKID(alg, raw), Alg: alg, Raw: raw, Status: keys.StatusActive}
	if err := pk.Check(); err != nil {
		return fmt.Errorf("transit key %s/%s version %d: %w", s.mount, s.key, n, err)
	}
	v := &version{s: s, n: n, pub: pk}
	probe := []byte("pquantproxy startup probe")
	sig, err := v.Sign(ctx, probe)
	if err != nil {
		return fmt.Errorf("test signature with Transit key %s/%s failed: %w", s.mount, s.key, err)
	}
	if err := keys.Verify(pk, probe, sig); err != nil {
		return fmt.Errorf("transit key %s/%s made a signature that does not verify with its public key; refusing to use it: %w", s.mount, s.key, err)
	}
	if old := s.cur.Swap(v); old != nil {
		s.log.Info("Vault Transit key changed", "key", s.key, "version", n, "kid", pk.KID, "previous_kid", old.pub.KID)
	}
	return nil
}

// Run re-reads the key every Poll until ctx ends.
func (s *Signer) Run(ctx context.Context) {
	t := time.NewTicker(Poll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.Refresh(ctx); err != nil {
				s.log.Warn("cannot re-read the Vault Transit key; still signing with the current version", "err", err)
			}
		}
	}
}

// Snapshot implements keys.Snapshotter.
func (s *Signer) Snapshot() keys.Signer { return s.cur.Load() }

// KID implements keys.Signer.
func (s *Signer) KID() string { return s.cur.Load().pub.KID }

// Algorithm implements keys.Signer.
func (s *Signer) Algorithm() keys.Algorithm { return s.cur.Load().pub.Alg }

// Public implements keys.Signer.
func (s *Signer) Public() keys.PublicKey { return s.cur.Load().pub }

// Backend implements keys.Signer.
func (s *Signer) Backend() string { return keys.BackendVaultTransit }

// Sign implements keys.Signer.
func (s *Signer) Sign(ctx context.Context, msg []byte) ([]byte, error) {
	return s.cur.Load().Sign(ctx, msg)
}

// KID implements keys.Signer.
func (v *version) KID() string { return v.pub.KID }

// Algorithm implements keys.Signer.
func (v *version) Algorithm() keys.Algorithm { return v.pub.Alg }

// Public implements keys.Signer.
func (v *version) Public() keys.PublicKey { return v.pub }

// Backend implements keys.Signer.
func (v *version) Backend() string { return keys.BackendVaultTransit }

// Sign signs with this exact key version.
func (v *version) Sign(ctx context.Context, msg []byte) ([]byte, error) {
	var out struct {
		Data struct {
			Signature string `json:"signature"`
		} `json:"data"`
	}
	in := map[string]any{"input": base64.StdEncoding.EncodeToString(msg), "key_version": v.n}
	if err := v.s.c.Do(ctx, http.MethodPost, "/v1/"+v.s.mount+"/sign/"+v.s.key, in, &out); err != nil {
		return nil, fmt.Errorf("transit sign with %s: %w", v.s.key, err)
	}
	prefix := "vault:v" + strconv.Itoa(v.n) + ":"
	b64, ok := strings.CutPrefix(out.Data.Signature, prefix)
	if !ok {
		return nil, fmt.Errorf("transit signature does not start with %q", prefix)
	}
	sig, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, errors.New("transit signature is not base64")
	}
	if len(sig) != v.pub.Alg.SignatureSize() {
		return nil, fmt.Errorf("transit returned a %d-byte signature; %s signatures are %d bytes", len(sig), v.pub.Alg, v.pub.Alg.SignatureSize())
	}
	return sig, nil
}
