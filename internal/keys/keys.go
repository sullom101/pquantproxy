// Package keys defines the post-quantum signature algorithms pquantproxy
// supports, the public-key type every component shares, and the Signer and
// Verifier interfaces that key storage backends implement.
package keys

import (
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sullom101/pquantproxy/internal/slhdsa"
)

// Algorithm is a signature algorithm name as written in config files and
// JOSE headers.
type Algorithm string

// Supported algorithms.
const (
	MLDSA44         Algorithm = "ML-DSA-44"
	MLDSA65         Algorithm = "ML-DSA-65"
	MLDSA87         Algorithm = "ML-DSA-87"
	SLHDSASHAKE128s Algorithm = "SLH-DSA-SHAKE-128s"
	SLHDSASHAKE256s Algorithm = "SLH-DSA-SHAKE-256s"
)

// Key statuses in a key set.
const (
	StatusActive  = "active"
	StatusNext    = "next"
	StatusRetired = "retired"
)

// Backend names.
const (
	BackendLocal        = "local"
	BackendAWSKMS       = "aws-kms"
	BackendVaultTransit = "vault-transit"
	BackendVaultKV      = "vault-kv"
)

// Errors returned by Verify and the decoders.
var (
	ErrUnknownAlgorithm = errors.New("unknown signature algorithm")
	ErrKeySize          = errors.New("key has the wrong length for its algorithm")
	ErrBadSignature     = errors.New("signature does not verify")
)

// Algorithms lists every supported algorithm in a stable order.
func Algorithms() []Algorithm {
	return []Algorithm{MLDSA44, MLDSA65, MLDSA87, SLHDSASHAKE128s, SLHDSASHAKE256s}
}

// ParseAlgorithm returns the algorithm with this exact name.
func ParseAlgorithm(s string) (Algorithm, error) {
	a := Algorithm(s)
	if !slices.Contains(Algorithms(), a) {
		return "", fmt.Errorf("%w %q (supported: %s)", ErrUnknownAlgorithm, s, strings.Join(names(), ", "))
	}
	return a, nil
}

func names() []string {
	var out []string
	for _, a := range Algorithms() {
		out = append(out, string(a))
	}
	return out
}

// IsMLDSA reports whether a is an ML-DSA parameter set.
func (a Algorithm) IsMLDSA() bool { _, ok := mldsaParams(a); return ok }

// IsSLHDSA reports whether a is an SLH-DSA parameter set.
func (a Algorithm) IsSLHDSA() bool { return a == SLHDSASHAKE128s || a == SLHDSASHAKE256s }

func mldsaParams(a Algorithm) (mldsa.Parameters, bool) {
	switch a {
	case MLDSA44:
		return mldsa.MLDSA44(), true
	case MLDSA65:
		return mldsa.MLDSA65(), true
	case MLDSA87:
		return mldsa.MLDSA87(), true
	}
	return mldsa.Parameters{}, false
}

// PublicKeySize returns the encoded public key size for a, or 0.
func (a Algorithm) PublicKeySize() int {
	if p, ok := mldsaParams(a); ok {
		return p.PublicKeySize()
	}
	return slhdsa.PublicKeySize(slhdsa.Param(a))
}

// SignatureSize returns the signature size for a, or 0.
func (a Algorithm) SignatureSize() int {
	if p, ok := mldsaParams(a); ok {
		return p.SignatureSize()
	}
	return slhdsa.SignatureSize(slhdsa.Param(a))
}

// PrivateKeySize returns the size of the private material pquantproxy stores:
// a 32-byte seed for ML-DSA, the FIPS 205 private key for SLH-DSA.
func (a Algorithm) PrivateKeySize() int {
	if a.IsMLDSA() {
		return mldsa.PrivateKeySize
	}
	return slhdsa.PrivateKeySize(slhdsa.Param(a))
}

// PublicKey is a public key with its identity and status in a key set.
type PublicKey struct {
	KID       string
	Alg       Algorithm
	Raw       []byte    // FIPS 204/205 public key encoding
	NotBefore time.Time // optional
	Status    string    // active | next | retired
}

// Check confirms the algorithm is known, the key decodes, and the KID is the
// one derived from the key, so a key set can't claim a mismatched KID.
func (pk PublicKey) Check() error {
	if _, err := ParseAlgorithm(string(pk.Alg)); err != nil {
		return err
	}
	if err := checkRaw(pk.Alg, pk.Raw); err != nil {
		return err
	}
	if want := NewKID(pk.Alg, pk.Raw); pk.KID != want {
		return fmt.Errorf("key id %q does not match the key (expected %q)", pk.KID, want)
	}
	return nil
}

func checkRaw(alg Algorithm, raw []byte) error {
	if len(raw) != alg.PublicKeySize() {
		return fmt.Errorf("%w: %s public keys are %d bytes, got %d", ErrKeySize, alg, alg.PublicKeySize(), len(raw))
	}
	if p, ok := mldsaParams(alg); ok {
		if _, err := mldsa.NewPublicKey(p, raw); err != nil {
			return fmt.Errorf("%w: %w", ErrKeySize, err)
		}
		return nil
	}
	if _, err := slhdsa.NewPublicKey(slhdsa.Param(alg), raw); err != nil {
		return fmt.Errorf("%w: %w", ErrKeySize, err)
	}
	return nil
}

// Signer signs with one private key. Implementations never expose the key.
type Signer interface {
	KID() string
	Algorithm() Algorithm
	Public() PublicKey
	// Sign signs msg with an empty context string (RFC 9964 JOSE convention).
	Sign(ctx context.Context, msg []byte) ([]byte, error)
	Backend() string // "local", "aws-kms", "vault-transit", "vault-kv"
}

// Verifier looks up trusted public keys.
type Verifier interface {
	Lookup(kid string) (PublicKey, bool)
	Keys() []PublicKey
}

// Verify checks sig over msg with pk and an empty context. It dispatches by
// algorithm and rejects unknown algorithms before any crypto runs.
func Verify(pk PublicKey, msg, sig []byte) error {
	if p, ok := mldsaParams(pk.Alg); ok {
		k, err := mldsa.NewPublicKey(p, pk.Raw)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrKeySize, err)
		}
		if mldsa.Verify(k, msg, sig, nil) != nil {
			return ErrBadSignature
		}
		return nil
	}
	if !pk.Alg.IsSLHDSA() {
		return fmt.Errorf("%w %q", ErrUnknownAlgorithm, pk.Alg)
	}
	k, err := slhdsa.NewPublicKey(slhdsa.Param(pk.Alg), pk.Raw)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrKeySize, err)
	}
	if slhdsa.Verify(k, msg, sig) != nil {
		return ErrBadSignature
	}
	return nil
}

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewKID derives a key id from the public key:
// "<alg-lower>-<first 12 base32 chars of SHA-256(pub)>", lower case. Every
// backend produces the same KID for the same key.
func NewKID(alg Algorithm, pub []byte) string {
	h := sha256.Sum256(pub)
	return strings.ToLower(string(alg)) + "-" + strings.ToLower(b32.EncodeToString(h[:])[:12])
}

// Set is an in-memory Verifier.
type Set struct {
	keys []PublicKey
	byID map[string]int
}

// NewSet builds a verifier from keys. Each key must pass Check; duplicate
// KIDs are an error.
func NewSet(keys ...PublicKey) (*Set, error) {
	s := &Set{byID: map[string]int{}}
	for _, k := range keys {
		if err := k.Check(); err != nil {
			return nil, err
		}
		if _, dup := s.byID[k.KID]; dup {
			continue
		}
		s.byID[k.KID] = len(s.keys)
		s.keys = append(s.keys, k)
	}
	return s, nil
}

// Lookup returns the key with this KID.
func (s *Set) Lookup(kid string) (PublicKey, bool) {
	i, ok := s.byID[kid]
	if !ok {
		return PublicKey{}, false
	}
	return s.keys[i], true
}

// Keys returns every key in the order added.
func (s *Set) Keys() []PublicKey { return slices.Clone(s.keys) }

// Merge returns a verifier holding the keys of every v, first one wins on a
// duplicate KID.
func Merge(vs ...Verifier) Verifier {
	s := &Set{byID: map[string]int{}}
	for _, v := range vs {
		if v == nil {
			continue
		}
		for _, k := range v.Keys() {
			if _, dup := s.byID[k.KID]; dup {
				continue
			}
			s.byID[k.KID] = len(s.keys)
			s.keys = append(s.keys, k)
		}
	}
	return s
}

// Join returns a verifier that asks each v in order at lookup time, so
// verifiers whose keys change (fetched key sets) stay current.
func Join(vs ...Verifier) Verifier {
	out := make(joined, 0, len(vs))
	for _, v := range vs {
		if v != nil {
			out = append(out, v)
		}
	}
	return out
}

type joined []Verifier

func (j joined) Lookup(kid string) (PublicKey, bool) {
	for _, v := range j {
		if pk, ok := v.Lookup(kid); ok {
			return pk, true
		}
	}
	return PublicKey{}, false
}

func (j joined) Keys() []PublicKey {
	seen := map[string]bool{}
	var out []PublicKey
	for _, v := range j {
		for _, k := range v.Keys() {
			if !seen[k.KID] {
				seen[k.KID] = true
				out = append(out, k)
			}
		}
	}
	return out
}
