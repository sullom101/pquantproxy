package keyring

import (
	"crypto/mldsa"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateLoadSignExport(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	kid, err := Generate(dir, "ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	r, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if r.ActiveKID() != kid || r.Algorithm() != "ML-DSA-65" || !r.CanSign() || !r.HasPrivate() {
		t.Fatalf("loaded ring: active %q alg %q", r.ActiveKID(), r.Algorithm())
	}
	sig, err := r.Sign([]byte("msg"), "ctx")
	if err != nil {
		t.Fatal(err)
	}
	pk, ok := r.PublicKey(kid)
	if !ok {
		t.Fatal("public key missing")
	}
	if err := mldsa.Verify(pk, []byte("msg"), sig, &mldsa.Options{Context: "ctx"}); err != nil {
		t.Fatal(err)
	}
	if got := r.KIDs(); len(got) != 1 || got[0] != kid {
		t.Fatalf("KIDs %v", got)
	}

	pub := filepath.Join(t.TempDir(), "pub")
	if err := ExportPublic(dir, pub); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(pub)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".seed") || e.Name() == "active" {
			t.Fatalf("export copied %s", e.Name())
		}
	}
	vr, err := Load(pub)
	if err != nil {
		t.Fatal(err)
	}
	if vr.CanSign() || vr.HasPrivate() {
		t.Fatal("exported ring can sign")
	}
	if _, err := vr.Sign([]byte("x"), ""); err == nil {
		t.Fatal("verify-only ring signed")
	}

	// A second export with another parameter set into the same folder fails.
	other := filepath.Join(t.TempDir(), "k87")
	if _, err := Generate(other, "ML-DSA-87"); err != nil {
		t.Fatal(err)
	}
	if err := ExportPublic(other, pub); err == nil {
		t.Fatal("mixed parameter sets accepted")
	}
}

func TestParseParamsAndErrors(t *testing.T) {
	for _, a := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		if _, err := ParseParams(a); err != nil {
			t.Errorf("%s: %v", a, err)
		}
	}
	if _, err := ParseParams("RSA"); err == nil {
		t.Error("RSA accepted")
	}
	if _, err := Generate(t.TempDir(), "RSA"); err == nil {
		t.Error("Generate accepted RSA")
	}
	if _, err := Load(t.TempDir()); err == nil {
		t.Error("Load of empty dir succeeded")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "alg"), []byte("ML-DSA-65"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil {
		t.Error("Load with no keys succeeded")
	}
	if err := os.WriteFile(filepath.Join(dir, "x.pub"), []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil {
		t.Error("Load accepted a truncated public key")
	}
	sk, _ := mldsa.GenerateKey(mldsa.MLDSA44())
	if r := New("k", sk); !r.CanSign() || r.ActiveKID() != "k" {
		t.Error("New")
	}
}
