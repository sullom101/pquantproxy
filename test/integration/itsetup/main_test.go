package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sullom101/pquantproxy/internal/config"
	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/keys/local"
)

// TestGenAndLoad makes a run folder from the committed stack files and
// loads every pquantproxy config in it, with /it/ pointing at the folder, so a
// config mistake shows up without Docker.
func TestGenAndLoad(t *testing.T) {
	src := filepath.Join("..", "..", "..", "deploy", "compose", "integration")
	out := t.TempDir()
	if err := Gen(src, out); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"tls/cert.pem", "edge/root/root.jwk", "edge-vault/root/root.jwk", "rogue-root/root.jwk", "vault-token", "config/guard-inline-strict.yaml", "authelia/configuration.yml", "authelia/oidc.key", "edge-authelia/root/root.jwk", "edge-authentik/root/root.jwk"} {
		if _, err := os.Stat(filepath.Join(out, f)); err != nil {
			t.Error(err)
		}
	}
	if _, err := os.Stat(filepath.Join(out, "config", "guard-authz.yaml.tmpl")); !os.IsNotExist(err) {
		t.Error("template left in the config folder")
	}
	st, err := local.Load(filepath.Join(out, "egress", "keys"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.SignerFor(keys.SLHDSASHAKE128s); err != nil {
		t.Fatal("egress has no break-glass key:", err)
	}
	names, err := filepath.Glob(filepath.Join(out, "config", "*.yaml"))
	if err != nil || len(names) != 9 {
		t.Fatalf("configs: %v %v", names, err)
	}
	for _, n := range names {
		b, err := os.ReadFile(n) //nolint:gosec // files Gen just wrote
		if err != nil {
			t.Fatal(err)
		}
		local := filepath.Join(t.TempDir(), filepath.Base(n))
		if err := os.WriteFile(local, []byte(strings.ReplaceAll(string(b), "/it/", out+"/")), 0o600); err != nil { //nolint:gosec // test temp folder
			t.Fatal(err)
		}
		if _, err := config.Load(local); err != nil {
			t.Errorf("%s: %v", filepath.Base(n), err)
		}
	}
}

func TestStrictVariantNeedsLine(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "guard-inline.yaml"), []byte("version: 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := strictVariant(dir); err == nil {
		t.Fatal("no error for a file without the break-glass line")
	}
}

func TestCopyAndInstall(t *testing.T) {
	from, to := t.TempDir(), filepath.Join(t.TempDir(), "it")
	if err := os.MkdirAll(filepath.Join(from, "a"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(from, "a", "f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Copy(from, to, 0); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(to, "a", "f"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatal(fi, err)
	}
	if err := os.WriteFile(filepath.Join(from, "g"), []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Install(filepath.Join(from, "g"), filepath.Join(to, "a", "f")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(to, "a", "f")); string(b) != "new" { //nolint:gosec // test temp folder
		t.Fatalf("%q", b)
	}
	if v, err := EnvValue(filepath.Join("..", "..", "..", "deploy", "compose", "integration", CredentialsFile), "KC_TEST_USER"); err != nil || v != "alice" {
		t.Fatal(v, err)
	}
	if _, err := EnvValue(filepath.Join(from, "g"), "NOPE"); err == nil {
		t.Fatal("no error for a missing name")
	}
}
