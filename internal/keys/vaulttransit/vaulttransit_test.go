package vaulttransit

import (
	"context"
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

func TestTransitSigner(t *testing.T) {
	for _, pemKeys := range []bool{false, true} {
		f := vaulttest.New(t)
		f.PEM = pemKeys
		v1 := f.AddTransitKey(t, "edge", keys.MLDSA65)
		ctx := context.Background()
		s, err := New(ctx, client(t, f), "", "edge", nil)
		if err != nil {
			t.Fatal(err)
		}
		if s.KID() != v1.KID() || s.Algorithm() != keys.MLDSA65 || s.Backend() != keys.BackendVaultTransit || s.Public().KID != v1.KID() {
			t.Fatal("wrong key")
		}
		msg := []byte("header.payload")
		sig, err := s.Sign(ctx, msg)
		if err != nil || keys.Verify(s.Public(), msg, sig) != nil {
			t.Fatalf("sign: %v", err)
		}
		// Rotation in Vault: Refresh switches to the new version; a
		// snapshot taken before keeps signing with the old one.
		snap := s.Snapshot()
		v2 := f.AddTransitKey(t, "edge", keys.MLDSA65)
		if err := s.Refresh(ctx); err != nil || s.KID() != v2.KID() {
			t.Fatalf("rotation: %v", err)
		}
		if err := s.Refresh(ctx); err != nil {
			t.Fatal(err)
		}
		sig, err = snap.Sign(ctx, msg)
		if err != nil || snap.KID() != v1.KID() || keys.Verify(v1.Public(), msg, sig) != nil {
			t.Fatalf("old snapshot: %v", err)
		}
		if snap.Algorithm() != keys.MLDSA65 || snap.Public().KID != v1.KID() || snap.Backend() != keys.BackendVaultTransit {
			t.Fatal("snapshot fields")
		}
	}
}

func TestTransitSLHDSARoot(t *testing.T) {
	f := vaulttest.New(t)
	f.AddTransitKey(t, "root", keys.SLHDSASHAKE128s)
	s, err := New(context.Background(), client(t, f), "transit", "root", nil)
	if err != nil || s.Algorithm() != keys.SLHDSASHAKE128s {
		t.Fatalf("%v", err)
	}
}

func TestTransitRefusals(t *testing.T) {
	ctx := context.Background()
	for name, setup := range map[string]func(*vaulttest.Server){
		"missing key":   func(*vaulttest.Server) {},
		"bad signature": func(f *vaulttest.Server) { f.AddTransitKey(t, "edge", keys.MLDSA44); f.BadSig = true },
		"sign fails":    func(f *vaulttest.Server) { f.AddTransitKey(t, "edge", keys.MLDSA44); f.FailSign = true },
		"rsa key": func(f *vaulttest.Server) {
			f.AddTransitKey(t, "edge", keys.MLDSA44)
			f.SetTransitType("edge", "rsa-2048", "")
		},
		"bad param set": func(f *vaulttest.Server) {
			f.AddTransitKey(t, "edge", keys.MLDSA44)
			f.SetTransitType("edge", "ml-dsa", "99")
		},
		"type mismatch": func(f *vaulttest.Server) {
			f.AddTransitKey(t, "edge", keys.MLDSA44)
			f.SetTransitType("edge", "ml-dsa", "65")
		},
		"pem mismatch": func(f *vaulttest.Server) {
			f.AddTransitKey(t, "edge", keys.MLDSA44)
			f.SetTransitType("edge", "ml-dsa", "87")
			f.PEM = true
		},
	} {
		f := vaulttest.New(t)
		setup(f)
		if _, err := New(ctx, client(t, f), "", "edge", nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := New(ctx, nil, "", "", nil); err == nil {
		t.Error("empty key name accepted")
	}
	for _, in := range []string{"-----BEGIN junk", "!!", ""} {
		if _, err := parsePublic(keys.MLDSA44, in); err == nil && in != "" {
			t.Errorf("%q parsed", in)
		}
	}
}

func TestRunStops(t *testing.T) {
	f := vaulttest.New(t)
	f.AddTransitKey(t, "edge", keys.MLDSA44)
	s, err := New(context.Background(), client(t, f), "", "edge", nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s.Run(ctx)
}
