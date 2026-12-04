// Package keyring stores ML-DSA (FIPS 204) countersigning keys.
//
// Private keys are kept as 32-byte seeds ("<kid>.seed"); public keys as raw
// encodings ("<kid>.pub"). The file "active" names the kid used for new
// signatures. Older keys stay loaded so tokens signed before a rotation still
// verify until they expire.
//
// Production deployments should implement Signer against an HSM or cloud KMS
// instead of seed files on disk; the proxy only depends on the interfaces.
package keyring

import (
	"crypto/mldsa"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Signer produces ML-DSA signatures with the active key.
type Signer interface {
	ActiveKID() string
	Algorithm() string
	Sign(message []byte, context string) ([]byte, error)
}

// Verifier looks up public keys by kid.
type Verifier interface {
	PublicKey(kid string) (*mldsa.PublicKey, bool)
}

// SignVerifier is a key ring that can both sign and verify (the edge role).
type SignVerifier interface {
	Signer
	Verifier
}

// ParseParams maps an algorithm name to ML-DSA parameters.
func ParseParams(alg string) (mldsa.Parameters, error) {
	switch strings.ToUpper(alg) {
	case "ML-DSA-44":
		return mldsa.MLDSA44(), nil
	case "ML-DSA-65", "":
		return mldsa.MLDSA65(), nil
	case "ML-DSA-87":
		return mldsa.MLDSA87(), nil
	}
	return mldsa.Parameters{}, fmt.Errorf("keyring: unknown algorithm %q", alg)
}

// Ring is an in-memory set of keys loaded from a directory.
type Ring struct {
	params mldsa.Parameters
	active string
	priv   map[string]*mldsa.PrivateKey
	pub    map[string]*mldsa.PublicKey
}

// Generate writes a new key to dir and marks it active.
func Generate(dir, alg string) (string, error) {
	params, err := ParseParams(alg)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	sk, err := mldsa.GenerateKey(params)
	if err != nil {
		return "", err
	}
	suffix := make([]byte, 4)
	rand.Read(suffix)
	kid := fmt.Sprintf("%s-%s-%s", strings.ToLower(strings.ReplaceAll(params.String(), "-", "")), time.Now().UTC().Format("20060102"), hex.EncodeToString(suffix))
	if err := os.WriteFile(filepath.Join(dir, kid+".seed"), sk.Bytes(), 0o600); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(dir, kid+".pub"), sk.PublicKey().Bytes(), 0o644); err != nil { //nolint:gosec // public key material and plain metadata, meant to be shared
		return "", err
	}
	if err := os.WriteFile(filepath.Join(dir, "alg"), []byte(params.String()), 0o644); err != nil { //nolint:gosec // public key material and plain metadata, meant to be shared
		return "", err
	}
	return kid, os.WriteFile(filepath.Join(dir, "active"), []byte(kid), 0o644) //nolint:gosec // public key material and plain metadata, meant to be shared
}

// Load reads every key in dir. Seeds are optional: a guard that only verifies
// should be given public keys alone.
func Load(dir string) (*Ring, error) {
	algB, err := readIn(dir, "alg")
	if err != nil {
		return nil, fmt.Errorf("keyring: %w (create a key with: pqproxy keys generate -dir <folder>)", err)
	}
	params, err := ParseParams(strings.TrimSpace(string(algB)))
	if err != nil {
		return nil, err
	}
	r := &Ring{params: params, priv: map[string]*mldsa.PrivateKey{}, pub: map[string]*mldsa.PublicKey{}}
	if b, err := readIn(dir, "active"); err == nil {
		r.active = strings.TrimSpace(string(b))
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		name := e.Name()
		b, err := readIn(dir, name)
		if err != nil {
			return nil, err
		}
		switch {
		case strings.HasSuffix(name, ".seed"):
			sk, err := mldsa.NewPrivateKey(params, b)
			if err != nil {
				return nil, fmt.Errorf("keyring: %s: %w", name, err)
			}
			kid := strings.TrimSuffix(name, ".seed")
			r.priv[kid] = sk
			r.pub[kid] = sk.PublicKey()
		case strings.HasSuffix(name, ".pub"):
			pk, err := mldsa.NewPublicKey(params, b)
			if err != nil {
				return nil, fmt.Errorf("keyring: %s: %w", name, err)
			}
			r.pub[strings.TrimSuffix(name, ".pub")] = pk
		}
	}
	if len(r.pub) == 0 {
		return nil, errors.New("keyring: no keys found in " + dir)
	}
	return r, nil
}

// New builds a ring from an existing key; used by tests and embedders.
func New(kid string, sk *mldsa.PrivateKey) *Ring {
	return &Ring{
		params: sk.PublicKey().Parameters(),
		active: kid,
		priv:   map[string]*mldsa.PrivateKey{kid: sk},
		pub:    map[string]*mldsa.PublicKey{kid: sk.PublicKey()},
	}
}

// ActiveKID returns the key id used for new signatures.
func (r *Ring) ActiveKID() string { return r.active }

// Algorithm returns the ML-DSA parameter set name.
func (r *Ring) Algorithm() string { return r.params.String() }

// CanSign reports whether the active key's private half is loaded.
func (r *Ring) CanSign() bool { _, ok := r.priv[r.active]; return ok }

// Sign signs message with the active key under the given context string.
func (r *Ring) Sign(message []byte, context string) ([]byte, error) {
	sk, ok := r.priv[r.active]
	if !ok {
		return nil, fmt.Errorf("keyring: no private key for active kid %q", r.active)
	}
	return sk.Sign(nil, message, &mldsa.Options{Context: context})
}

// PublicKey returns the public key for kid, if loaded.
func (r *Ring) PublicKey(kid string) (*mldsa.PublicKey, bool) {
	pk, ok := r.pub[kid]
	return pk, ok
}

// KIDs lists loaded key ids in sorted order.
func (r *Ring) KIDs() []string {
	out := make([]string, 0, len(r.pub))
	for k := range r.pub {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ExportPublic copies the public halves of every key in from into to, so a
// guard can verify without being able to sign. Private seeds are never
// copied. Keys already in to are kept, so one guard can trust several
// signers (they must all use the same ML-DSA parameter set).
func ExportPublic(from, to string) error {
	if err := os.MkdirAll(to, 0o755); err != nil { //nolint:gosec // holds public keys only
		return err
	}
	if have, err := readIn(to, "alg"); err == nil {
		want, _ := readIn(from, "alg")
		if strings.TrimSpace(string(have)) != strings.TrimSpace(string(want)) {
			return fmt.Errorf("keyring: %s holds %s keys but %s holds %s keys; use one parameter set per guard", to, strings.TrimSpace(string(have)), from, strings.TrimSpace(string(want)))
		}
	}
	entries, err := os.ReadDir(from)
	if err != nil {
		return err
	}
	for _, e := range entries {
		n := e.Name()
		if strings.HasSuffix(n, ".seed") || n == "active" {
			continue
		}
		b, err := readIn(from, n)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(to, n), b, 0o644); err != nil { //nolint:gosec // public key material and plain metadata, meant to be shared
			return err
		}
	}
	return nil
}

// HasPrivate reports whether any private seed is loaded.
func (r *Ring) HasPrivate() bool { return len(r.priv) > 0 }

// readIn reads dir/name. Both come from the operator's key directory setting.
func readIn(dir, name string) ([]byte, error) {
	return os.ReadFile(filepath.Clean(filepath.Join(dir, name)))
}
