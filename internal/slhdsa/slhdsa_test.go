package slhdsa

import (
	"bytes"
	"errors"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	for _, p := range []Param{SHAKE128s, SHAKE256s} {
		t.Run(string(p), func(t *testing.T) {
			sk, err := GenerateKey(p)
			if err != nil {
				t.Fatal(err)
			}
			if sk.Param() != p || len(sk.Bytes()) != PrivateKeySize(p) || len(sk.PublicKey().Bytes()) != PublicKeySize(p) {
				t.Fatal("wrong sizes")
			}
			msg := []byte("hello")
			sig, err := Sign(sk, msg)
			if err != nil {
				t.Fatal(err)
			}
			if len(sig) != SignatureSize(p) {
				t.Fatalf("signature is %d bytes", len(sig))
			}
			pk, err := NewPublicKey(p, sk.PublicKey().Bytes())
			if err != nil {
				t.Fatal(err)
			}
			if pk.Param() != p {
				t.Fatal("param lost")
			}
			if err := Verify(pk, msg, sig); err != nil {
				t.Fatal(err)
			}
			if err := Verify(pk, []byte("hellO"), sig); !errors.Is(err, ErrSignature) {
				t.Fatalf("changed message verified: %v", err)
			}
			if err := Verify(pk, msg, sig[1:]); !errors.Is(err, ErrSignature) {
				t.Fatal("short signature verified")
			}
			if err := VerifyWithContext(pk, msg, sig, []byte("x")); err == nil {
				t.Fatal("a signature made with the empty context verified under another context")
			}
			sk2, err := NewPrivateKey(p, sk.Bytes())
			if err != nil || !bytes.Equal(sk2.Bytes(), sk.Bytes()) {
				t.Fatal("private key did not round-trip")
			}
			d1, _ := SignWithContext(sk, msg, []byte("c"), true)
			d2, _ := SignWithContext(sk, msg, []byte("c"), true)
			if !bytes.Equal(d1, d2) {
				t.Fatal("deterministic signing differs")
			}
			if bytes.Equal(sig, mustSign(t, sk, msg)) {
				t.Fatal("hedged signing returned the same signature twice")
			}
		})
	}
}

func mustSign(t *testing.T, sk *PrivateKey, msg []byte) []byte {
	t.Helper()
	s, err := Sign(sk, msg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestRejects(t *testing.T) {
	if _, err := GenerateKey("SLH-DSA-SHA2-128s"); !errors.Is(err, ErrParam) {
		t.Fatal(err)
	}
	if _, err := NewPublicKey(SHAKE128s, make([]byte, 31)); !errors.Is(err, ErrKeySize) {
		t.Fatal(err)
	}
	if _, err := NewPrivateKey(SHAKE256s, make([]byte, 64)); !errors.Is(err, ErrKeySize) {
		t.Fatal(err)
	}
	if _, err := NewPublicKey("nope", nil); !errors.Is(err, ErrParam) {
		t.Fatal(err)
	}
	if _, err := NewPrivateKey("nope", nil); !errors.Is(err, ErrParam) {
		t.Fatal(err)
	}
	if _, err := GenerateKeyFromSeeds(SHAKE128s, make([]byte, 16), make([]byte, 16), make([]byte, 15)); !errors.Is(err, ErrKeySize) {
		t.Fatal(err)
	}
	if _, err := GenerateKeyFromSeeds("nope", nil, nil, nil); !errors.Is(err, ErrParam) {
		t.Fatal(err)
	}
	if PublicKeySize("nope") != 0 {
		t.Fatal("size for unknown param")
	}
}

func TestSeedsDeterministic(t *testing.T) {
	s := bytes.Repeat([]byte{1}, 16)
	a, err := GenerateKeyFromSeeds(SHAKE128s, s, s, s)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := GenerateKeyFromSeeds(SHAKE128s, s, s, s)
	if !bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Fatal("same seeds, different keys")
	}
	// FIPS 205: the private key encoding is SK.seed || SK.prf || PK.seed || PK.root.
	if !bytes.Equal(a.Bytes()[:48], bytes.Repeat([]byte{1}, 48)) {
		t.Fatal("seed order wrong")
	}
}

func BenchmarkSign128s(b *testing.B) { benchSign(b, SHAKE128s) }

func BenchmarkVerify128s(b *testing.B) { benchVerify(b, SHAKE128s) }

func BenchmarkVerify256s(b *testing.B) { benchVerify(b, SHAKE256s) }

func benchSign(b *testing.B, p Param) {
	sk, _ := GenerateKey(p)
	for b.Loop() {
		_, _ = Sign(sk, []byte("m"))
	}
}

func benchVerify(b *testing.B, p Param) {
	sk, _ := GenerateKey(p)
	sig, _ := Sign(sk, []byte("m"))
	pk := sk.PublicKey()
	for b.Loop() {
		_ = Verify(pk, []byte("m"), sig)
	}
}
