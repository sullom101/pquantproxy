package countersign

import (
	"crypto/mldsa"
	"testing"
	"time"

	"github.com/sullom101/pqproxy/internal/keyring"
)

func benchRing(b *testing.B, p mldsa.Parameters) *keyring.Ring {
	sk, err := mldsa.GenerateKey(p)
	if err != nil {
		b.Fatal(err)
	}
	return keyring.New("k", sk)
}

func BenchmarkWrapMLDSA65(b *testing.B) {
	r := benchRing(b, mldsa.MLDSA65())
	exp := time.Now().Add(time.Hour).Unix()
	for b.Loop() {
		if _, err := Wrap(r, tok, exp); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkUnwrapMLDSA65(b *testing.B) {
	r := benchRing(b, mldsa.MLDSA65())
	now := time.Now()
	w, _ := Wrap(r, tok, now.Add(time.Hour).Unix())
	for b.Loop() {
		if _, err := Unwrap(r, w, now); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkWrapMLDSA87(b *testing.B) {
	r := benchRing(b, mldsa.MLDSA87())
	exp := time.Now().Add(time.Hour).Unix()
	for b.Loop() {
		if _, err := Wrap(r, tok, exp); err != nil {
			b.Fatal(err)
		}
	}
}
