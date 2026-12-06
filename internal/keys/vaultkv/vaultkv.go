// Package vaultkv keeps the signing seed in a Vault (any edition) or OpenBao
// KV v2 secret and signs in process. The secret holds
//
//	{"alg": "ML-DSA-65", "seed": "<base64>", "kid": "ml-dsa-65-..."}
//
// pquantproxy re-reads it every minute, so writing a new version (pquantproxy keys
// generate -vault-kv mount/path) rolls the key out without restarts.
package vaultkv

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/keys/vault"
)

// Poll is how often the secret is checked for a new version.
const Poll = 60 * time.Second

// Signer signs with the seed from the latest secret version.
type Signer struct {
	c           *vault.Client
	mount, path string
	log         *slog.Logger
	cur         atomic.Pointer[loaded]
}

type loaded struct {
	version int
	s       *keys.SoftSigner
}

type secret struct {
	Alg  string `json:"alg"`
	Seed string `json:"seed"`
	KID  string `json:"kid"`
}

// New reads the secret.
func New(ctx context.Context, c *vault.Client, mount, path string, log *slog.Logger) (*Signer, error) {
	if mount == "" {
		mount = "secret"
	}
	if path == "" {
		return nil, errors.New("signer.vault.kv.path is empty")
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	s := &Signer{c: c, mount: mount, path: path, log: log}
	if err := s.Refresh(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// Refresh reads the secret and switches to it if its version changed.
func (s *Signer) Refresh(ctx context.Context) error {
	var out struct {
		Data struct {
			Data     secret `json:"data"`
			Metadata struct {
				Version int `json:"version"`
			} `json:"metadata"`
		} `json:"data"`
	}
	if err := s.c.Do(ctx, http.MethodGet, "/v1/"+s.mount+"/data/"+s.path, nil, &out); err != nil {
		return fmt.Errorf("reading Vault KV secret %s/%s: %w", s.mount, s.path, err)
	}
	v := out.Data.Metadata.Version
	if cur := s.cur.Load(); cur != nil && cur.version == v {
		return nil
	}
	sec := out.Data.Data
	alg, err := keys.ParseAlgorithm(sec.Alg)
	if err != nil {
		return fmt.Errorf("vault KV secret %s/%s: alg: %w", s.mount, s.path, err)
	}
	seed, err := base64.StdEncoding.DecodeString(sec.Seed)
	if err != nil {
		return fmt.Errorf("vault KV secret %s/%s: seed is not base64", s.mount, s.path)
	}
	sg, err := keys.NewSoftSigner(alg, seed, keys.BackendVaultKV)
	if err != nil {
		return fmt.Errorf("vault KV secret %s/%s: %w", s.mount, s.path, err)
	}
	if sec.KID != "" && sec.KID != sg.KID() {
		return fmt.Errorf("vault KV secret %s/%s says kid %s, but the seed is key %s", s.mount, s.path, sec.KID, sg.KID())
	}
	if old := s.cur.Swap(&loaded{version: v, s: sg}); old != nil {
		s.log.Info("Vault KV signing key changed", "path", s.path, "version", v, "kid", sg.KID(), "previous_kid", old.s.KID())
	}
	return nil
}

// Run re-reads the secret every Poll until ctx ends.
func (s *Signer) Run(ctx context.Context) {
	t := time.NewTicker(Poll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.Refresh(ctx); err != nil {
				s.log.Warn("cannot re-read the Vault KV secret; still signing with the current key", "err", err)
			}
		}
	}
}

// Snapshot implements keys.Snapshotter.
func (s *Signer) Snapshot() keys.Signer { return s.cur.Load().s }

// KID implements keys.Signer.
func (s *Signer) KID() string { return s.cur.Load().s.KID() }

// Algorithm implements keys.Signer.
func (s *Signer) Algorithm() keys.Algorithm { return s.cur.Load().s.Algorithm() }

// Public implements keys.Signer.
func (s *Signer) Public() keys.PublicKey { return s.cur.Load().s.Public() }

// Backend implements keys.Signer.
func (s *Signer) Backend() string { return keys.BackendVaultKV }

// Sign implements keys.Signer.
func (s *Signer) Sign(ctx context.Context, msg []byte) ([]byte, error) {
	return s.cur.Load().s.Sign(ctx, msg)
}

// Write creates a new key of alg and stores it as a new secret version. It
// returns the KID and the version.
func Write(ctx context.Context, c *vault.Client, mount, path string, alg keys.Algorithm) (string, int, error) {
	priv, err := keys.GeneratePrivate(alg)
	if err != nil {
		return "", 0, err
	}
	sg, err := keys.NewSoftSigner(alg, priv, keys.BackendVaultKV)
	if err != nil {
		return "", 0, err
	}
	var out struct {
		Data struct {
			Version int `json:"version"`
		} `json:"data"`
	}
	in := map[string]any{"data": secret{Alg: string(alg), Seed: base64.StdEncoding.EncodeToString(priv), KID: sg.KID()}}
	if err := c.Do(ctx, http.MethodPost, "/v1/"+mount+"/data/"+path, in, &out); err != nil {
		return "", 0, fmt.Errorf("writing Vault KV secret %s/%s: %w", mount, path, err)
	}
	return sg.KID(), out.Data.Version, nil
}
