package demo

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/keys"
)

func TestVerifyNative(t *testing.T) {
	priv, err := keys.GeneratePrivate(keys.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	s, err := keys.NewSoftSigner(keys.MLDSA65, priv, keys.BackendLocal)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tok, err := SignNative(context.Background(), s, map[string]any{"sub": "svc", "exp": now.Add(time.Minute).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	if !IsNative(tok) {
		t.Fatal("IsNative = false for an ML-DSA token")
	}
	claims, err := VerifyNative(s.Public(), tok, now)
	if err != nil || claims["sub"] != "svc" {
		t.Fatalf("%v %v", claims, err)
	}
	if _, err := VerifyNative(s.Public(), tok, now.Add(time.Hour)); err == nil {
		t.Fatal("expired token accepted")
	}
	other, _ := keys.GeneratePrivate(keys.MLDSA65)
	os, _ := keys.NewSoftSigner(keys.MLDSA65, other, keys.BackendLocal)
	if _, err := VerifyNative(os.Public(), tok, now); err == nil {
		t.Fatal("token accepted with the wrong key")
	}
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	rs, _ := SignRS256(rk, "k", map[string]any{"exp": now.Add(time.Minute).Unix()})
	if IsNative(rs) || IsNative("garbage") {
		t.Fatal("IsNative = true for a non-ML-DSA token")
	}
}
