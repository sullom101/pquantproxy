package vaultkv

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/keys/vault"
	"github.com/sullom101/pquantproxy/internal/keys/vault/vaulttest"
)

func client(t *testing.T, f *vaulttest.Server) *vault.Client {
	t.Helper()
	p := filepath.Join(t.TempDir(), "token")
	_ = os.WriteFile(p, []byte(vaulttest.RootToken), 0o600)
	c, err := vault.New(vault.Options{Address: f.URL, TokenFile: p})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestKVSigner(t *testing.T) {
	f := vaulttest.New(t)
	c := client(t, f)
	ctx := context.Background()
	kid1, v, err := Write(ctx, c, "secret", "pquantproxy/edge", keys.MLDSA65)
	if err != nil || v != 1 {
		t.Fatalf("%v %d", err, v)
	}
	s, err := New(ctx, c, "", "pquantproxy/edge", nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.KID() != kid1 || s.Algorithm() != keys.MLDSA65 || s.Backend() != keys.BackendVaultKV || s.Public().KID != kid1 {
		t.Fatal("wrong key")
	}
	msg := []byte("m")
	sig, err := s.Sign(ctx, msg)
	if err != nil || keys.Verify(s.Public(), msg, sig) != nil {
		t.Fatal(err)
	}
	snap := s.Snapshot()
	kid2, v, _ := Write(ctx, c, "secret", "pquantproxy/edge", keys.MLDSA65)
	if err := s.Refresh(ctx); err != nil || s.KID() != kid2 || v != 2 || snap.KID() != kid1 {
		t.Fatalf("rotation: %v", err)
	}
	if err := s.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	rctx, cancel := context.WithCancel(ctx)
	cancel()
	s.Run(rctx)
}

func TestKVRefusals(t *testing.T) {
	f := vaulttest.New(t)
	c := client(t, f)
	ctx := context.Background()
	other, _ := keys.GeneratePrivate(keys.MLDSA44)
	for path, data := range map[string]map[string]any{
		"bad-alg":  {"alg": "RS256", "seed": "AAAA"},
		"bad-seed": {"alg": "ML-DSA-44", "seed": "!!"},
		"short":    {"alg": "ML-DSA-44", "seed": "AAAA"},
		"kid":      {"alg": "ML-DSA-44", "seed": b64(other), "kid": "ml-dsa-44-wrong"},
	} {
		f.PutKV(path, data)
		if _, err := New(ctx, c, "secret", path, nil); err == nil {
			t.Errorf("%s: accepted", path)
		}
	}
	if _, err := New(ctx, c, "secret", "missing", nil); err == nil {
		t.Error("missing secret accepted")
	}
	if _, err := New(ctx, c, "secret", "", nil); err == nil {
		t.Error("empty path accepted")
	}
	if _, _, err := Write(ctx, c, "secret", "x", "RS256"); err == nil {
		t.Error("bad algorithm written")
	}
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
