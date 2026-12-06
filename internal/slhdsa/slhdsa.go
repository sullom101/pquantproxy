// Package slhdsa wraps the SLH-DSA (FIPS 205) implementation from
// github.com/cloudflare/circl for the two parameter sets pquantproxy supports:
// SLH-DSA-SHAKE-128s and SLH-DSA-SHAKE-256s.
//
// Signatures are "pure" SLH-DSA (no pre-hash) with an empty context string,
// the convention RFC 9964 uses for JOSE. Signing is hedged: it mixes fresh
// randomness into each signature.
package slhdsa

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	circl "github.com/cloudflare/circl/sign/slhdsa"
)

// Param names a supported parameter set.
type Param string

// Supported parameter sets.
const (
	SHAKE128s Param = "SLH-DSA-SHAKE-128s"
	SHAKE256s Param = "SLH-DSA-SHAKE-256s"
)

// Errors returned by this package.
var (
	ErrParam     = errors.New("slhdsa: unsupported parameter set")
	ErrKeySize   = errors.New("slhdsa: key has the wrong length")
	ErrSignature = errors.New("slhdsa: signature does not verify")
)

type sizes struct{ pub, priv, sig int }

var table = map[Param]struct {
	id circl.ID
	sizes
}{
	SHAKE128s: {circl.SHAKE_128s, sizes{32, 64, 7856}},
	SHAKE256s: {circl.SHAKE_256s, sizes{64, 128, 29792}},
}

func lookup(p Param) (circl.ID, sizes, error) {
	t, ok := table[p]
	if !ok {
		return 0, sizes{}, fmt.Errorf("%w: %q", ErrParam, p)
	}
	return t.id, t.sizes, nil
}

// PublicKeySize returns the encoded public key size for p, or 0.
func PublicKeySize(p Param) int { _, s, _ := lookup(p); return s.pub }

// PrivateKeySize returns the encoded private key size for p, or 0.
func PrivateKeySize(p Param) int { _, s, _ := lookup(p); return s.priv }

// SignatureSize returns the signature size for p, or 0.
func SignatureSize(p Param) int { _, s, _ := lookup(p); return s.sig }

// PrivateKey is an SLH-DSA private key.
type PrivateKey struct {
	param Param
	k     circl.PrivateKey
}

// PublicKey is an SLH-DSA public key.
type PublicKey struct {
	param Param
	k     circl.PublicKey
}

// GenerateKey creates a new key pair from the system random source.
func GenerateKey(p Param) (*PrivateKey, error) {
	return generate(p, rand.Reader)
}

// GenerateKeyFromSeeds derives a key pair from FIPS 205 seeds, in the order
// SK.seed, SK.prf, PK.seed. It exists for the known-answer tests.
func GenerateKeyFromSeeds(p Param, skSeed, skPrf, pkSeed []byte) (*PrivateKey, error) {
	_, s, err := lookup(p)
	if err != nil {
		return nil, err
	}
	n := s.pub / 2
	if len(skSeed) != n || len(skPrf) != n || len(pkSeed) != n {
		return nil, ErrKeySize
	}
	seed := make([]byte, 0, 3*n)
	seed = append(append(append(seed, skSeed...), skPrf...), pkSeed...)
	return generate(p, &fixedReader{b: seed})
}

func generate(p Param, r io.Reader) (*PrivateKey, error) {
	id, _, err := lookup(p)
	if err != nil {
		return nil, err
	}
	_, sk, err := circl.GenerateKey(r, id)
	if err != nil {
		return nil, fmt.Errorf("slhdsa: generate key: %w", err)
	}
	return &PrivateKey{param: p, k: sk}, nil
}

// NewPrivateKey decodes a FIPS 205 private key encoding.
func NewPrivateKey(p Param, b []byte) (*PrivateKey, error) {
	id, s, err := lookup(p)
	if err != nil {
		return nil, err
	}
	if len(b) != s.priv {
		return nil, ErrKeySize
	}
	k := circl.PrivateKey{ID: id}
	if err := k.UnmarshalBinary(b); err != nil {
		return nil, fmt.Errorf("slhdsa: decode private key: %w", err)
	}
	return &PrivateKey{param: p, k: k}, nil
}

// NewPublicKey decodes a FIPS 205 public key encoding.
func NewPublicKey(p Param, b []byte) (*PublicKey, error) {
	id, s, err := lookup(p)
	if err != nil {
		return nil, err
	}
	if len(b) != s.pub {
		return nil, ErrKeySize
	}
	k := circl.PublicKey{ID: id}
	if err := k.UnmarshalBinary(b); err != nil {
		return nil, fmt.Errorf("slhdsa: decode public key: %w", err)
	}
	return &PublicKey{param: p, k: k}, nil
}

// Param returns the key's parameter set.
func (sk *PrivateKey) Param() Param { return sk.param }

// Bytes returns the FIPS 205 private key encoding.
func (sk *PrivateKey) Bytes() []byte {
	b, _ := sk.k.MarshalBinary() // cannot fail for a valid key
	return b
}

// PublicKey returns the matching public key.
func (sk *PrivateKey) PublicKey() *PublicKey {
	return &PublicKey{param: sk.param, k: sk.k.PublicKey()}
}

// Param returns the key's parameter set.
func (pk *PublicKey) Param() Param { return pk.param }

// Bytes returns the FIPS 205 public key encoding.
func (pk *PublicKey) Bytes() []byte {
	b, _ := pk.k.MarshalBinary() // cannot fail for a valid key
	return b
}

// Sign returns a hedged, pure SLH-DSA signature of msg with an empty context.
func Sign(sk *PrivateKey, msg []byte) ([]byte, error) {
	return SignWithContext(sk, msg, nil, false)
}

// SignWithContext signs msg under ctx. With deterministic set, no fresh
// randomness is used; that mode exists for the known-answer tests.
func SignWithContext(sk *PrivateKey, msg, ctx []byte, deterministic bool) ([]byte, error) {
	m := circl.NewMessage(msg)
	if deterministic {
		return circl.SignDeterministic(&sk.k, m, ctx)
	}
	return circl.SignRandomized(&sk.k, rand.Reader, m, ctx)
}

// Verify checks a pure SLH-DSA signature with an empty context.
func Verify(pk *PublicKey, msg, sig []byte) error {
	return VerifyWithContext(pk, msg, sig, nil)
}

// VerifyWithContext checks a pure SLH-DSA signature under ctx.
func VerifyWithContext(pk *PublicKey, msg, sig, ctx []byte) error {
	if len(sig) != SignatureSize(pk.param) || len(ctx) > 255 {
		return ErrSignature
	}
	if !circl.Verify(&pk.k, circl.NewMessage(msg), sig, ctx) {
		return ErrSignature
	}
	return nil
}

// fixedReader returns the given bytes once, then fails.
type fixedReader struct{ b []byte }

func (r *fixedReader) Read(p []byte) (int, error) {
	if len(r.b) == 0 {
		return 0, io.ErrUnexpectedEOF
	}
	n := copy(p, r.b)
	r.b = r.b[n:]
	return n, nil
}
