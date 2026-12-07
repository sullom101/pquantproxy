package main

import (
	"bufio"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sullom101/pquantproxy/internal/cli"
)

// deployDirs maps each gateway to its folder under deploy/ and the folder
// name the files are shown with (it appears in NEXT_STEPS.md).
var deployDirs = map[string]struct{ dir, shownAs string }{
	"envoy":         {"envoy", "pq-guard"},
	"istio":         {"istio", "pq-guard"},
	"envoy-gateway": {"envoy-gateway", "pq-guard"},
	"nginx":         {"nginx", "pq-guard"},
	"traefik":       {"traefik", "pq-guard"},
	"caddy":         {"caddy", "pq-guard"},
	"none":          {"systemd/guard", "/etc/pquantproxy/guard"},
}

// The ready-to-copy configs in deploy/ are exactly what pquantproxy init guard
// writes for each gateway (keys and certificates aside, which are made per
// install). UPDATE_GOLDEN=1 rewrites them.
func TestDeployConfigsMatchInit(t *testing.T) {
	td := t.TempDir()
	edge := filepath.Join(td, "edge")
	if code, _, errOut := runCLI(t, nil, "init", "edge", "-dir", edge, "-idp-url", "http://127.0.0.1:8080", "-idp-name", "corp",
		"-idp-host", "login.example.com", "-issuer", "https://login.example.com/realms/corp", "-listen", ":443"); code != cli.OK {
		t.Fatal(errOut)
	}
	for _, g := range gateways {
		t.Run(g, func(t *testing.T) {
			d, ok := deployDirs[g]
			if !ok {
				t.Fatalf("gateway %s has no folder under deploy/", g)
			}
			dir := filepath.Join(td, "guard-"+g)
			// Ready-to-copy configs log where the systemd unit's
			// LogsDirectory and the docs' report command expect.
			args := []string{"init", "guard", "-dir", dir, "-gateway", g, "-trust", filepath.Join(edge, bundleDir), "-app-host", "api.example.com", "-decision-log", "/var/log/pquantproxy/decisions.jsonl"}
			if g == "none" {
				args = append(args, "-app-url", "http://127.0.0.1:3000")
			}
			if code, _, errOut := runCLI(t, nil, args...); code != cli.OK {
				t.Fatal(errOut)
			}
			want := filepath.Join("..", "..", "deploy", filepath.FromSlash(d.dir))
			var generated []string
			err := filepath.WalkDir(dir, func(path string, e fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				rel, _ := filepath.Rel(dir, path)
				if e.IsDir() {
					if rel == "trust" || rel == "tls" {
						return filepath.SkipDir // made per install
					}
					return nil
				}
				generated = append(generated, rel)
				b, err := os.ReadFile(filepath.Clean(path)) //nolint:gosec // reads files this test just wrote into its own temp dir
				if err != nil {
					return err
				}
				got := strings.ReplaceAll(string(b), dir, d.shownAs)
				golden(t, filepath.Join(want, rel), got)
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			// Nothing stale: every file in the folder is generated, or the
			// folder's README.
			entries, err := os.ReadDir(want)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range entries {
				if !e.IsDir() && e.Name() != "README.md" && !slices.Contains(generated, e.Name()) {
					t.Errorf("deploy/%s/%s is not written by pquantproxy init guard -gateway %s", d.dir, e.Name(), g)
				}
			}
		})
	}
}

// The systemd unit starts pquantproxy the way the CLI expects, with the config
// from deploy/systemd/guard installed in /etc/pquantproxy/guard.
func TestDeploySystemdUnit(t *testing.T) {
	f, err := os.Open(filepath.Join("..", "..", "deploy", "systemd", "pquantproxy@.service"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	settings := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if ok && !strings.HasPrefix(k, "#") {
			settings[k] = v
		}
	}
	exec := strings.Fields(settings["ExecStart"])
	if len(exec) != 4 || exec[1] != "run" || exec[2] != "-config" || exec[3] != "/etc/pquantproxy/%i/pquantproxy.yaml" {
		t.Fatalf("ExecStart = %q", settings["ExecStart"])
	}
	// The flags exist.
	if code, _, errOut := runCLI(t, nil, "run", "-config", filepath.Join(t.TempDir(), "missing.yaml")); code == cli.Usage {
		t.Fatalf("pquantproxy run rejects -config: %s", errOut)
	}
	for k, v := range map[string]string{
		"ExecReload":      "/bin/kill -HUP $MAINPID", // reload without a restart
		"StateDirectory":  "pquantproxy",             // /var/lib/pquantproxy: the default key-set cache
		"User":            "pquantproxy",
		"NoNewPrivileges": "yes",
		"ProtectSystem":   "strict",
	} {
		if settings[k] != v {
			t.Errorf("%s = %q, want %q", k, settings[k], v)
		}
	}
}
