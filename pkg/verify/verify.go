// Package verify checks pquantproxy countersignatures (wire format version 2)
// in your own Go service, without running pquantproxy.
//
// A countersignature is a post-quantum signature (ML-DSA or SLH-DSA) that a
// pquantproxy edge adds to a token or form value your identity provider already
// signed. Check the classical signature as you do today, then call Verify
// to confirm the post-quantum one:
//
//	ks, err := verify.LoadDir("trust/")   // public keys from: pquantproxy keys export-public
//	res, err := verify.Verify(ks, []byte(accessToken), r.Header.Get(verify.Header), verify.Options{
//	    Uses: verify.BearerUses,
//	})
//	if err != nil {
//	    log.Printf("rejected: %s", verify.Reason(err)) // for example "expired"
//	}
//
// This package only verifies. It never signs and never reads private keys.
package verify

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sullom101/pquantproxy/internal/countersign"
	"github.com/sullom101/pquantproxy/internal/keys"
)

// Where a countersignature travels.
const (
	Header           = countersign.Header
	FormField        = countersign.FormField
	AccessTokenField = countersign.AccessTokenField
	IDTokenField     = countersign.IDTokenField
)

// Uses accepted by where the value was found.
var (
	BearerUses = []string{countersign.UseAccessToken, countersign.UseSCIM}
	FormUses   = []string{countersign.UseSAML, countersign.UseWSFed}
)

// Reasons a countersignature is rejected. Compare with errors.Is, or get
// the name with Reason.
var (
	ErrMalformed       = countersign.ErrMalformed
	ErrAlgNotAllowed   = countersign.ErrAlgNotAllowed
	ErrUnknownKID      = countersign.ErrUnknownKID
	ErrBadSignature    = countersign.ErrBadSignature
	ErrTokenMismatch   = countersign.ErrTokenMismatch
	ErrWrongUse        = countersign.ErrWrongUse
	ErrExpired         = countersign.ErrExpired
	ErrNotYetValid     = countersign.ErrNotYetValid
	ErrLifetimeTooLong = countersign.ErrLifetimeTooLong
)

// Reason returns the short reason name ("expired", "bad_signature", ...)
// for an error from Verify, or "" for nil.
func Reason(err error) string { return countersign.Reason(err) }

// PublicKey is a trusted signing key.
type PublicKey struct {
	KID string // for example "ml-dsa-65-abcdefghijkl"
	Alg string // "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-256s"
	Raw []byte // FIPS 204/205 public key encoding
}

// KeySet holds trusted public keys.
type KeySet struct{ set *keys.Set }

// NewKeySet checks each key (known algorithm, right length, KID derived
// from the key) and builds a key set.
func NewKeySet(pks ...PublicKey) (*KeySet, error) {
	in := make([]keys.PublicKey, 0, len(pks))
	for _, pk := range pks {
		in = append(in, keys.PublicKey{KID: pk.KID, Alg: keys.Algorithm(pk.Alg), Raw: pk.Raw})
	}
	s, err := keys.NewSet(in...)
	if err != nil {
		return nil, err
	}
	return &KeySet{set: s}, nil
}

// LoadDir reads every "<kid>.pub" file in dir, the layout written by
// `pquantproxy keys export-public`. Other files are ignored.
func LoadDir(dir string) (*KeySet, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var pks []PublicKey
	for _, e := range entries {
		kid, ok := strings.CutSuffix(e.Name(), ".pub")
		if !ok || e.IsDir() {
			continue
		}
		raw, err := os.ReadFile(filepath.Clean(filepath.Join(dir, e.Name())))
		if err != nil {
			return nil, err
		}
		alg, err := algOf(kid)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		pks = append(pks, PublicKey{KID: kid, Alg: alg, Raw: raw})
	}
	if len(pks) == 0 {
		return nil, fmt.Errorf("no public keys (*.pub) in %s", dir)
	}
	return NewKeySet(pks...)
}

func algOf(kid string) (string, error) {
	i := strings.LastIndexByte(kid, '-')
	if i > 0 {
		for _, a := range keys.Algorithms() {
			if strings.ToLower(string(a)) == kid[:i] {
				return string(a), nil
			}
		}
	}
	return "", errors.New("the file name does not start with a supported algorithm")
}

// KIDs lists the key ids in the set.
func (k *KeySet) KIDs() []string {
	var out []string
	for _, pk := range k.set.Keys() {
		out = append(out, pk.KID)
	}
	return out
}

// Options say what Verify accepts. The zero value accepts any use, any
// supported algorithm, the current time, 60 seconds of clock skew and no
// lifetime limit.
type Options struct {
	Uses        []string
	Now         time.Time     // default: time.Now()
	Skew        time.Duration // default: 60s; negative means none
	MaxLifetime time.Duration // 0: no limit
	Algs        []string      // default: every supported algorithm
}

// Result describes a valid countersignature.
type Result struct {
	KID string
	Alg string
	IDP string // name of the identity provider the edge saw
	Iss string // the edge that signed
	Use string
	Exp time.Time
}

// Verify checks a detached countersignature against the exact token or
// form value it was sent with.
func Verify(ks *KeySet, token []byte, countersig string, o Options) (Result, error) {
	e := countersign.Expect{Uses: o.Uses, Now: o.Now, Skew: o.Skew, MaxLifetime: o.MaxLifetime}
	if e.Now.IsZero() {
		e.Now = time.Now()
	}
	switch {
	case e.Skew == 0:
		e.Skew = 60 * time.Second
	case e.Skew < 0:
		e.Skew = 0
	}
	if len(o.Algs) == 0 {
		e.Algs = keys.Algorithms()
	}
	for _, a := range o.Algs {
		e.Algs = append(e.Algs, keys.Algorithm(a))
	}
	r, err := countersign.Verify(ks.set, token, countersig, e)
	if err != nil {
		return Result{}, err
	}
	return Result{KID: r.KID, Alg: string(r.Alg), IDP: r.IDP, Iss: r.Iss, Use: r.Use, Exp: r.Exp}, nil
}

// IsWrapped reports whether v is a wrapped value (pqw2.<token>.<jws>).
func IsWrapped(v string) bool { return countersign.IsWrapped(v) }

// Unwrap checks a wrapped value and returns the original token, which is
// what to pass on to your application.
func Unwrap(ks *KeySet, wrapped string, o Options) ([]byte, Result, error) {
	token, jws, err := countersign.Unwrap(wrapped)
	if err != nil {
		return nil, Result{}, err
	}
	r, err := Verify(ks, token, jws, o)
	if err != nil {
		return nil, Result{}, err
	}
	return token, r, nil
}

// DecodeKey decodes a base64url public key, as found in JWKs and in the
// pquantproxy wire-format vectors.
func DecodeKey(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }
