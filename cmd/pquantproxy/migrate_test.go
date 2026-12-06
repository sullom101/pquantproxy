package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sullom101/pquantproxy/internal/cli"
	"github.com/sullom101/pquantproxy/internal/config"
	v1 "github.com/sullom101/pquantproxy/internal/config/v1"
	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/keys/local"
	"github.com/sullom101/pquantproxy/internal/selfsigned"
)

// Every pq-auth-proxy 0.2 example migrates; the output is pinned by golden files,
// and pquantproxy check passes on it once the files it names exist.
func TestMigrateV02Examples(t *testing.T) {
	files, _ := filepath.Glob("../../internal/config/testdata/v1/*.json")
	if len(files) < 6 {
		t.Fatalf("found %d examples", len(files))
	}
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".json")
		data, err := os.ReadFile(filepath.Clean(f))
		if err != nil {
			t.Fatal(err)
		}
		old, err := v1.Decode(data)
		if err != nil {
			t.Fatal(err)
		}
		tenants := []string{""}
		if len(old.Tenants) > 1 {
			// Without -tenant the command explains how to split the file.
			code, _, errOut := runCLI(t, nil, "config", "migrate", "-in", f, "-out", filepath.Join(t.TempDir(), "x.yaml"))
			if code != cli.Usage || !strings.Contains(errOut, "-tenant <name>") || !strings.Contains(errOut, "one tenant per process") {
				t.Fatalf("%s: multi-tenant file: exit %d\n%s", name, code, errOut)
			}
			tenants = nil
			for _, tn := range old.Tenants {
				tenants = append(tenants, tn.Name)
			}
		}
		for _, tenant := range tenants {
			label := name
			args := []string{"config", "migrate", "-in", f, "-out", "-"}
			if tenant != "" {
				label += "--" + tenant
				args = append(args, "-tenant", tenant)
			}
			t.Run(label, func(t *testing.T) {
				code, out, errOut := runCLI(t, nil, args...)
				if code != cli.OK {
					t.Fatalf("exit %d\n%s", code, errOut)
				}
				if !strings.Contains(errOut, "pqv1.") {
					t.Errorf("the notes must say 0.2 countersignatures stop working:\n%s", errOut)
				}
				golden(t, filepath.Join("testdata", "migrate", label+".yaml"), out)
				checkMigrated(t, data, tenant)
			})
		}
	}
}

// checkMigrated converts again with every path moved under a temporary
// folder, creates those files, and runs pquantproxy check on the result.
func checkMigrated(t *testing.T, data []byte, tenant string) {
	t.Helper()
	root := t.TempDir()
	var paths []string
	c, _, err := config.Migrate(data, tenant, func(p string) string {
		np := filepath.Join(root, p)
		paths = append(paths, np)
		return np
	})
	if err != nil {
		t.Fatal(err)
	}
	tlsDir := filepath.Join(t.TempDir(), "tls")
	if err := selfsigned.Write(tlsDir, []string{"localhost"}); err != nil {
		t.Fatal(err)
	}
	certPEM, _ := os.ReadFile(filepath.Clean(filepath.Join(tlsDir, "cert.pem")))
	keyPEM, _ := os.ReadFile(filepath.Clean(filepath.Join(tlsDir, "key.pem")))
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		base := filepath.Base(p)
		switch {
		case strings.Contains(base, "key"), strings.Contains(base, "priv"):
			if filepath.Ext(base) == "" { // a key folder
				if _, err := local.Generate(p, keys.MLDSA65); err != nil {
					t.Fatal(err)
				}
				continue
			}
			if err := os.WriteFile(filepath.Clean(p), keyPEM, 0o600); err != nil { //nolint:gosec // test writes inside t.TempDir()
				t.Fatal(err)
			}
		default:
			if err := os.WriteFile(filepath.Clean(p), certPEM, 0o600); err != nil { //nolint:gosec // test writes inside t.TempDir()
				t.Fatal(err)
			}
		}
	}
	b, err := config.Marshal(c, "yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(root, "pquantproxy.yaml")
	if err := os.WriteFile(filepath.Clean(cfg), b, 0o600); err != nil { //nolint:gosec // test writes inside t.TempDir()
		t.Fatal(err)
	}
	if code, out, _ := runCLI(t, nil, "check", "-offline", "-config", cfg); code != cli.OK {
		t.Fatalf("pquantproxy check on the migrated config: exit %d\n%s\n%s", code, out, b)
	}
}

func TestMigrateFileOutput(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "old", "pquantproxy.json")
	if err := os.MkdirAll(filepath.Dir(in), 0o700); err != nil {
		t.Fatal(err)
	}
	old := `{"listen":":8443","tenants":[{"name":"a","cert":"tls/c.pem","key":"tls/k.pem","keys":"keys","routes":[{"role":"guard","upstreams":["http://127.0.0.1:1"]}]}]}`
	if err := os.WriteFile(in, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "new", "pquantproxy.yaml")
	if err := os.MkdirAll(filepath.Dir(out), 0o700); err != nil {
		t.Fatal(err)
	}
	code, stdout, errOut := runCLI(t, nil, "config", "migrate", "-in", in, "-out", out)
	if code != cli.OK || !strings.Contains(stdout, "Wrote") {
		t.Fatalf("exit %d\n%s%s", code, stdout, errOut)
	}
	b, _ := os.ReadFile(filepath.Clean(out))
	// Paths are rewritten relative to the new file's folder.
	if !strings.Contains(string(b), "../old/tls/c.pem") || !strings.Contains(string(b), "keys_dir: ../old/keys") {
		t.Fatalf("paths not relocated:\n%s", b)
	}
	if code, _, errOut := runCLI(t, nil, "config", "migrate", "-in", in, "-out", out); code != cli.Problem || !strings.Contains(errOut, "already exists") {
		t.Fatalf("overwrote an existing file: %d %s", code, errOut)
	}
	for args, want := range map[string]string{
		"-in " + in + " -out x.toml":                       "extension",
		"-in " + filepath.Join(dir, "no.json") + " -out -": "cannot read",
		"-in " + in + " -out - -tenant zzz":                "no tenant named",
	} {
		_, _, errOut := runCLI(t, nil, append([]string{"config", "migrate"}, strings.Fields(args)...)...)
		if !strings.Contains(errOut, want) {
			t.Errorf("%s: want %q in %s", args, want, errOut)
		}
	}
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"tenants":[{"name":"a","keys":"k","routes":[{"role":"guard","upstreams":["http://x:1"]}]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, errOut := runCLI(t, nil, "config", "migrate", "-in", bad, "-out", "-"); !strings.Contains(errOut, "already invalid") {
		t.Errorf("invalid 0.2 file: %s", errOut)
	}
	if _, _, errOut := runCLI(t, nil, "config", "migrate", "-in", in+"x", "-out", "-"); !strings.Contains(errOut, "cannot read") {
		t.Errorf("%s", errOut)
	}
}
