package local

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/keys"
)

func TestGenerateLoadSign(t *testing.T) {
	for _, alg := range []keys.Algorithm{keys.MLDSA65, keys.SLHDSASHAKE128s} {
		t.Run(string(alg), func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "keys")
			kid, err := Generate(dir, alg)
			if err != nil {
				t.Fatal(err)
			}
			if fi, _ := os.Stat(filepath.Join(dir, kid+".seed")); fi.Mode().Perm() != 0o600 {
				t.Fatalf("seed mode %o", fi.Mode().Perm())
			}
			st, err := Load(dir)
			if err != nil {
				t.Fatal(err)
			}
			if st.ActiveID != kid || !st.CanSign() || !st.HasPrivate() || !st.HasPrivateKey(kid) {
				t.Fatal("active key not loaded")
			}
			s, err := st.Signer()
			if err != nil {
				t.Fatal(err)
			}
			sig, err := s.Sign(context.Background(), []byte("m"))
			if err != nil {
				t.Fatal(err)
			}
			pk, ok := st.Lookup(kid)
			if !ok || pk.Status != keys.StatusActive {
				t.Fatalf("lookup: %v %+v", ok, pk)
			}
			if err := keys.Verify(pk, []byte("m"), sig); err != nil {
				t.Fatal(err)
			}
			// A second generate adds a key but leaves the active one alone.
			kid2, err := Generate(dir, alg)
			if err != nil {
				t.Fatal(err)
			}
			st, _ = Load(dir)
			if st.ActiveID != kid || len(st.Keys()) != 2 {
				t.Fatal("second generate changed the active key")
			}
			if pk, _ := st.Lookup(kid2); pk.Status != keys.StatusRetired {
				t.Fatalf("status %q", pk.Status)
			}
		})
	}
}

func TestLoadRefusesReadableSeed(t *testing.T) {
	dir := t.TempDir()
	kid, err := Generate(dir, keys.MLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	seed := filepath.Join(dir, kid+".seed")
	for _, mode := range []os.FileMode{0o640, 0o604, 0o644} {
		if err := os.Chmod(seed, mode); err != nil {
			t.Fatal(err)
		}
		_, err := Load(dir)
		if err == nil || !strings.Contains(err.Error(), "chmod 600 "+seed) {
			t.Fatalf("mode %o: %v", mode, err)
		}
	}
	if err := os.Chmod(seed, 0o400); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err != nil {
		t.Fatalf("0400 should load: %v", err)
	}
}

func TestStagedRotation(t *testing.T) {
	dir := t.TempDir()
	first, err := Generate(dir, keys.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	if _, _, err := Promote(dir, time.Hour, t0, false); err == nil || !strings.Contains(err.Error(), "no key is staged") {
		t.Fatal(err)
	}
	next, err := Stage(dir, "", t0)
	if err != nil {
		t.Fatal(err)
	}
	st, _ := Load(dir)
	if st.NextID != next || !st.StagedAt.Equal(t0) || st.ActiveID != first {
		t.Fatalf("%+v", st)
	}
	if pk, _ := st.Lookup(next); pk.Status != keys.StatusNext || pk.Alg != keys.MLDSA65 {
		t.Fatalf("%+v", pk)
	}
	if s, _ := st.Signer(); s.KID() != first {
		t.Fatal("staged key signs before promotion")
	}
	if _, err := Stage(dir, "", t0); err == nil || !strings.Contains(err.Error(), "already staged") {
		t.Fatal(err)
	}
	// Too early: max_ttl has not passed.
	if _, _, err := Promote(dir, time.Hour, t0.Add(59*time.Minute), false); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("early promote: %v", err)
	}
	// Forced promotion works early; check the normal path on a copy.
	old, nw, err := Promote(dir, time.Hour, t0.Add(time.Hour), false)
	if err != nil || old != first || nw != next {
		t.Fatalf("%s %s %v", old, nw, err)
	}
	st, _ = Load(dir)
	if st.ActiveID != next || st.NextID != "" {
		t.Fatalf("%+v", st)
	}
	if pk, _ := st.Lookup(first); pk.Status != keys.StatusRetired {
		t.Fatal("old key should stay as retired so old signatures verify")
	}
	third, _ := Stage(dir, keys.MLDSA87, t0)
	if _, n, err := Promote(dir, time.Hour, t0, true); err != nil || n != third {
		t.Fatalf("forced: %v", err)
	}
	// A staging time that cannot be read needs --force.
	if _, err := Stage(dir, "", t0); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, NextFile), []byte(mustNext(t, dir)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Promote(dir, time.Hour, t0.Add(48*time.Hour), false); err == nil || !strings.Contains(err.Error(), "unknown") {
		t.Fatal(err)
	}
}

func mustNext(t *testing.T, dir string) string {
	t.Helper()
	st, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return st.NextID
}

func TestExportNeverCopiesSeeds(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "keys")
	kid, _ := Generate(src, keys.MLDSA65)
	if _, err := Stage(src, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "pub")
	n, err := ExportPublic(src, out)
	if err != nil || n != 2 {
		t.Fatalf("%d %v", n, err)
	}
	entries, _ := os.ReadDir(out)
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".pub") {
			t.Fatalf("copied %s", e.Name())
		}
	}
	st, err := Load(out)
	if err != nil {
		t.Fatal(err)
	}
	if st.HasPrivate() || st.CanSign() || len(st.Keys()) != 2 {
		t.Fatal("public folder can sign")
	}
	if _, err := st.Signer(); err == nil || !strings.Contains(err.Error(), "no active key") {
		t.Fatal(err)
	}
	if _, ok := st.Lookup(kid); !ok {
		t.Fatal("key missing")
	}
	// A second signer's keys can be added to the same trust folder.
	other := filepath.Join(dir, "other")
	if _, err := Generate(other, keys.MLDSA87); err != nil {
		t.Fatal(err)
	}
	if n, err := ExportPublic(other, out); err != nil || n != 1 {
		t.Fatal(err)
	}
	st, _ = Load(out)
	if len(st.Keys()) != 3 {
		t.Fatal("keys from two signers should share a trust folder")
	}
}

func TestLoadErrors(t *testing.T) {
	dir := t.TempDir()
	if _, err := Load(filepath.Join(dir, "none")); err == nil || !strings.Contains(err.Error(), "pquantproxy keys generate") {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "no keys") {
		t.Fatal(err)
	}
	if _, err := Generate(dir, "RS256"); err == nil {
		t.Fatal("generated RS256")
	}
	kid, _ := Generate(dir, keys.MLDSA44)
	cases := map[string]func(){
		"active or next": func() { os.WriteFile(filepath.Join(dir, "active"), []byte("ml-dsa-44-aaaaaaaaaaaa"), 0o600) }, //nolint:errcheck,gosec // test setup
		"0.2 layout":     func() { os.WriteFile(filepath.Join(dir, "alg"), []byte("ML-DSA-65"), 0o600) },                 //nolint:errcheck,gosec // test setup
		"supported algorithm": func() {
			os.WriteFile(filepath.Join(dir, "rsa-abc.pub"), []byte("x"), 0o600) //nolint:errcheck,gosec // test setup
		},
		"not a pquantproxy key id": func() { os.WriteFile(filepath.Join(dir, "x.pub"), []byte("x"), 0o600) }, //nolint:errcheck,gosec // test setup
		"does not match the key": func() {
			b, _ := os.ReadFile(filepath.Join(dir, kid+".pub"))                      //nolint:gosec // test reads inside t.TempDir()
			os.WriteFile(filepath.Join(dir, "ml-dsa-44-bbbbbbbbbbbb.pub"), b, 0o600) //nolint:errcheck,gosec // test setup
		},
		"must match the key": func() {
			b, _ := os.ReadFile(filepath.Join(dir, kid+".seed"))                      //nolint:gosec // test reads inside t.TempDir()
			os.WriteFile(filepath.Join(dir, "ml-dsa-44-cccccccccccc.seed"), b, 0o600) //nolint:errcheck,gosec // test setup
		},
		"wrong length": func() { os.WriteFile(filepath.Join(dir, "ml-dsa-44-dddddddddddd.seed"), []byte("short"), 0o600) }, //nolint:errcheck,gosec // test setup
	}
	for want, setup := range cases {
		t.Run(want, func(t *testing.T) {
			snap := snapshot(t, dir)
			defer restore(t, dir, snap)
			setup()
			if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("want %q, got %v", want, err)
			}
		})
	}
	// Public key file that does not match its seed.
	other := t.TempDir()
	k2, _ := Generate(other, keys.MLDSA44)
	b, _ := os.ReadFile(filepath.Join(other, k2+".pub"))   //nolint:gosec // test reads inside t.TempDir()
	os.WriteFile(filepath.Join(dir, kid+".pub"), b, 0o600) //nolint:errcheck,gosec // test setup
	if _, err := Load(dir); err == nil {
		t.Fatal("mismatched pub loaded")
	}
}

func snapshot(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(dir, e.Name())) //nolint:gosec // test reads inside t.TempDir()
		if err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = b
	}
	return out
}

func restore(t *testing.T, dir string, snap map[string][]byte) {
	t.Helper()
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if _, ok := snap[e.Name()]; !ok {
			os.Remove(filepath.Join(dir, e.Name())) //nolint:errcheck,gosec // test cleanup
		}
	}
	for n, b := range snap {
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o600); err != nil { //nolint:gosec // test writes inside t.TempDir()
			t.Fatal(err)
		}
	}
}
