package keys

import (
	"context"
	"crypto/mldsa"
	"fmt"

	"github.com/sullom101/pquantproxy/internal/slhdsa"
)

// GeneratePrivate creates new private material for alg: a 32-byte seed for
// ML-DSA, the FIPS 205 private key encoding for SLH-DSA.
func GeneratePrivate(alg Algorithm) ([]byte, error) {
	if p, ok := mldsaParams(alg); ok {
		sk, err := mldsa.GenerateKey(p)
		if err != nil {
			return nil, err
		}
		return sk.Bytes(), nil
	}
	if alg.IsSLHDSA() {
		sk, err := slhdsa.GenerateKey(slhdsa.Param(alg))
		if err != nil {
			return nil, err
		}
		return sk.Bytes(), nil
	}
	return nil, fmt.Errorf("%w %q", ErrUnknownAlgorithm, alg)
}

// SoftSigner signs in process memory. The local and Vault KV backends use it
// once they have loaded the private material.
type SoftSigner struct {
	pub     PublicKey
	backend string
	ml      *mldsa.PrivateKey
	slh     *slhdsa.PrivateKey
}

// NewSoftSigner decodes private material for alg (see GeneratePrivate).
func NewSoftSigner(alg Algorithm, priv []byte, backend string) (*SoftSigner, error) {
	s := &SoftSigner{backend: backend}
	var raw []byte
	switch {
	case alg.IsMLDSA():
		p, _ := mldsaParams(alg)
		if len(priv) != mldsa.PrivateKeySize {
			return nil, fmt.Errorf("%w: %s private keys are a %d-byte seed, got %d bytes", ErrKeySize, alg, mldsa.PrivateKeySize, len(priv))
		}
		sk, err := mldsa.NewPrivateKey(p, priv)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrKeySize, err)
		}
		s.ml, raw = sk, sk.PublicKey().Bytes()
	case alg.IsSLHDSA():
		sk, err := slhdsa.NewPrivateKey(slhdsa.Param(alg), priv)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrKeySize, err)
		}
		s.slh, raw = sk, sk.PublicKey().Bytes()
	default:
		return nil, fmt.Errorf("%w %q", ErrUnknownAlgorithm, alg)
	}
	s.pub = PublicKey{KID: NewKID(alg, raw), Alg: alg, Raw: raw, Status: StatusActive}
	return s, nil
}

// KID returns the key id.
func (s *SoftSigner) KID() string { return s.pub.KID }

// Algorithm returns the key's algorithm.
func (s *SoftSigner) Algorithm() Algorithm { return s.pub.Alg }

// Public returns the public key.
func (s *SoftSigner) Public() PublicKey { return s.pub }

// Backend names where the key is stored.
func (s *SoftSigner) Backend() string { return s.backend }

// Sign signs msg with an empty context. ML-DSA and SLH-DSA signing are both
// hedged (they mix in fresh randomness).
func (s *SoftSigner) Sign(ctx context.Context, msg []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.ml != nil {
		return s.ml.Sign(nil, msg, nil)
	}
	return slhdsa.Sign(s.slh, msg)
}
