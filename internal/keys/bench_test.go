package keys

import (
	"context"
	"testing"
)

// Raw ML-DSA verification of a countersignature-sized message (PLAN Task
// 8.2). site/content/docs/operations/sizing.md records the numbers.
func benchVerify(b *testing.B, alg Algorithm) {
	priv, err := GeneratePrivate(alg)
	if err != nil {
		b.Fatal(err)
	}
	s, err := NewSoftSigner(alg, priv, BackendLocal)
	if err != nil {
		b.Fatal(err)
	}
	msg := make([]byte, 1200)
	sig, err := s.Sign(context.Background(), msg)
	if err != nil {
		b.Fatal(err)
	}
	pk := s.Public()
	for b.Loop() {
		if err := Verify(pk, msg, sig); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyMLDSA65(b *testing.B) { benchVerify(b, MLDSA65) }
func BenchmarkVerifyMLDSA87(b *testing.B) { benchVerify(b, MLDSA87) }
