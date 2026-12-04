package main

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sullom101/pqproxy/internal/cli"
)

var update = flag.Bool("update", os.Getenv("UPDATE_GOLDEN") == "1", "rewrite golden files")

// runCLI runs the pqproxy command line in-process.
func runCLI(t *testing.T, env map[string]string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var o, e bytes.Buffer
	lookup := func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	code = app().Main(&cli.Env{Stdout: &o, Stderr: &e, Stdin: strings.NewReader(""), LookupEnv: lookup}, args)
	return code, o.String(), e.String()
}

func golden(t *testing.T, path, got string) {
	t.Helper()
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatalf("%v (run with UPDATE_GOLDEN=1 to create it)", err)
	}
	if got != string(want) {
		t.Errorf("%s changed:\n--- got\n%s--- want\n%s", path, got, want)
	}
}

// Every command answers -h with exit 0, a usage line and one example; the
// whole help text is pinned by a golden file.
func TestHelpForEveryCommand(t *testing.T) {
	var all strings.Builder
	code, out, _ := runCLI(t, nil, "-h")
	if code != cli.OK || !strings.Contains(out, "Commands:") {
		t.Fatalf("pqproxy -h: exit %d\n%s", code, out)
	}
	all.WriteString("$ pqproxy -h\n" + out + "\n")
	n := 0
	app().Walk(func(path string, c *cli.Command) {
		args := append(append([]string{}, strings.Fields(path)[1:]...), "-h")
		code, out, errOut := runCLI(t, nil, args...)
		if code != cli.OK {
			t.Errorf("%s -h: exit %d, want 0\n%s", path, code, errOut)
		}
		if !strings.Contains(out, "Example:") {
			t.Errorf("%s -h shows no example:\n%s", path, out)
		}
		if len(c.Subs) == 0 && !strings.Contains(out, "Usage:\n  "+path) {
			t.Errorf("%s -h shows no usage line:\n%s", path, out)
		}
		all.WriteString("$ " + path + " -h\n" + out + "\n")
		n++
	})
	if n < 20 {
		t.Fatalf("only %d commands", n)
	}
	golden(t, "testdata/help.golden", all.String())
}

func TestExitCodes(t *testing.T) {
	cases := []struct {
		args []string
		want int
	}{
		{nil, cli.Usage},
		{[]string{"chekc"}, cli.Usage},
		{[]string{"check", "-nope"}, cli.Usage},
		{[]string{"check", "-config", filepath.Join(t.TempDir(), "missing.yaml")}, cli.Problem},
		{[]string{"keys"}, cli.Usage},
		{[]string{"keys", "nope"}, cli.Usage},
		{[]string{"keys", "list", "-dir", t.TempDir()}, cli.Problem},
		{[]string{"config", "migrate"}, cli.Usage},
		{[]string{"config", "print-defaults", "-format", "toml"}, cli.Usage},
		{[]string{"init"}, cli.Usage},
		{[]string{"run", "extra-arg"}, cli.Usage},
		{[]string{"scan"}, cli.Problem},
		{[]string{"help", "check"}, cli.OK},
		{[]string{"version"}, cli.OK},
		{[]string{"version", "-json"}, cli.OK},
		{[]string{"config", "schema"}, cli.OK},
		{[]string{"config", "print-defaults"}, cli.OK},
		{[]string{"config", "print-defaults", "-format", "json"}, cli.OK},
	}
	for _, c := range cases {
		if code, out, errOut := runCLI(t, nil, c.args...); code != c.want {
			t.Errorf("pqproxy %s: exit %d, want %d\n%s%s", strings.Join(c.args, " "), code, c.want, out, errOut)
		}
	}
	_, out, _ := runCLI(t, nil, "chekc")
	_, _, errOut := runCLI(t, nil, "chekc")
	if !strings.Contains(out+errOut, `Did you mean "check"?`) {
		t.Errorf("no suggestion for a typo: %s", errOut)
	}
	if code, _, errOut := runCLI(t, map[string]string{"PQPROXY_MAX_TTL": "soon"}, "run", "-role", "edge"); code != cli.Usage || !strings.Contains(errOut, "PQPROXY_MAX_TTL") {
		t.Errorf("bad env value: exit %d %s", code, errOut)
	}
}

func TestPrintDefaultsLoads(t *testing.T) {
	_, out, _ := runCLI(t, nil, "config", "print-defaults")
	dir := t.TempDir()
	p := filepath.Join(dir, "pqproxy.yaml")
	if err := os.WriteFile(p, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	res := check(p, true)
	// The example names files that do not exist here; it must fail only on
	// those, never on the schema.
	if len(res.Problems) == 0 || !strings.Contains(res.Problems[0].Problem, "cannot load the certificate") {
		t.Fatalf("print-defaults output did not parse: %+v", res.Problems)
	}
}

func TestKeysCommands(t *testing.T) {
	dir := t.TempDir()
	keys, pub, tlsDir := filepath.Join(dir, "keys"), filepath.Join(dir, "pub"), filepath.Join(dir, "tls")
	steps := [][]string{
		{"keys", "generate", "-dir", keys, "-tls", tlsDir},
		{"keys", "rotate", "--stage", "-dir", keys},
		{"keys", "rotate", "--promote", "--force", "-dir", keys},
		{"keys", "list", "-dir", keys},
		{"keys", "verify", "-dir", keys},
		{"keys", "export-public", "-dir", keys, "-out", pub},
		{"keys", "verify", "-dir", pub},
	}
	for _, s := range steps {
		if code, out, errOut := runCLI(t, nil, s...); code != cli.OK {
			t.Fatalf("%v: exit %d\n%s%s", s, code, out, errOut)
		}
	}
	_, out, _ := runCLI(t, nil, "keys", "list", "-dir", keys)
	if strings.Count(out, "private") != 2 || strings.Count(out, "active") != 1 {
		t.Fatalf("list after rotate:\n%s", out)
	}
	if m, _ := filepath.Glob(filepath.Join(pub, "*.seed")); len(m) != 0 {
		t.Fatalf("export-public copied private keys: %v", m)
	}
	if _, err := os.Stat(filepath.Join(tlsDir, "cert.pem")); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI(t, nil, "keys", "generate", "-dir", keys, "-alg", "RSA"); code != cli.Problem {
		t.Fatal("bad algorithm accepted")
	}
	// Staged rotation: promoting before max-ttl has passed is refused.
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"keys", "rotate", "-dir", keys}, cli.Usage, "exactly one"},
		{[]string{"keys", "rotate", "--stage", "-dir", keys}, cli.OK, "does not sign yet"},
		{[]string{"keys", "rotate", "--stage", "-dir", keys}, cli.Problem, "already staged"},
		{[]string{"keys", "rotate", "--promote", "-dir", keys}, cli.Problem, "--force"},
		{[]string{"keys", "rotate", "--promote", "-max-ttl", "0s", "-dir", keys}, cli.OK, "signs from now on"},
		{[]string{"keys", "rotate", "--stage", "-alg", "RSA", "-dir", keys}, cli.Problem, "unknown signature algorithm"},
		{[]string{"keys", "generate", "-dir", keys, "-alg", "SLH-DSA-SHAKE-128s"}, cli.OK, "does not sign yet"},
		{[]string{"keys", "list", "-dir", filepath.Join(dir, "none")}, cli.Problem, "cannot read"},
		{[]string{"keys", "verify", "-dir", filepath.Join(dir, "none")}, cli.Problem, "cannot read"},
		{[]string{"keys", "export-public", "-dir", filepath.Join(dir, "none")}, cli.Problem, "cannot read"},
	} {
		code, out, errOut := runCLI(t, nil, c.args...)
		if code != c.code || !strings.Contains(out+errOut, c.want) {
			t.Errorf("%v: exit %d, want %d with %q\n%s%s", c.args, code, c.code, c.want, out, errOut)
		}
	}
	_, out, _ = runCLI(t, nil, "keys", "list", "-dir", keys)
	if strings.Count(out, "SLH-DSA-SHAKE-128s") != 1 || strings.Count(out, "(ML-DSA-65, active") != 1 {
		t.Fatalf("list:\n%s", out)
	}
}

func TestInitThenCheck(t *testing.T) {
	dir := t.TempDir()
	idp, app, scim := filepath.Join(dir, "idp"), filepath.Join(dir, "app"), filepath.Join(dir, "scim")
	mustRun := func(args ...string) {
		t.Helper()
		if code, out, errOut := runCLI(t, nil, args...); code != cli.OK {
			t.Fatalf("%v: exit %d\n%s%s", args, code, out, errOut)
		}
	}
	mustRun("init", "-dir", idp, "-idp", "http://127.0.0.1:9000")
	// The app side cannot be set up without the signer's public keys, and
	// the message must say what to do.
	if code, _, errOut := runCLI(t, nil, "init", "-dir", app, "-app", "http://127.0.0.1:9100"); code == cli.OK || !strings.Contains(errOut, "-trust") {
		t.Fatalf("init -app without -trust should fail and explain: %s", errOut)
	}
	mustRun("init", "-dir", app, "-app", "http://127.0.0.1:9100,http://127.0.0.1:9101", "-trust", filepath.Join(idp, "pub"))
	mustRun("init", "-dir", scim, "-client", "https://scim.example.com")
	mustRun("init", "-dir", filepath.Join(dir, "both"), "-idp", "http://127.0.0.1:9000", "-idp-host", "login.test", "-app", "http://127.0.0.1:9100", "-app-host", "api.test", "-cnsa2", "-enforce")
	// Private seeds never reach the app side.
	if m, _ := filepath.Glob(filepath.Join(app, "trust", "*.seed")); len(m) != 0 {
		t.Fatalf("app proxy was given private seeds: %v", m)
	}
	// Refuses to overwrite an existing setup, unless told to keep it.
	if code, _, _ := runCLI(t, nil, "init", "-dir", idp, "-idp", "http://127.0.0.1:9000"); code == cli.OK {
		t.Fatal("init should not overwrite an existing config")
	}
	mustRun("init", "-dir", idp, "-idp", "http://127.0.0.1:9000", "-keep-existing")

	code, out, _ := runCLI(t, nil, "check", "-offline", "-config", filepath.Join(app, "pqproxy.yaml"))
	if code != cli.OK {
		t.Fatalf("check exit %d:\n%s", code, out)
	}
	for _, want := range []string{"monitor mode", "self-signed", "app or API at http://127.0.0.1:9100 or http://127.0.0.1:9101"} {
		if !strings.Contains(out, want) {
			t.Errorf("check output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "one upstream") {
		t.Errorf("two upstreams were configured, but check warns about a single one:\n%s", out)
	}
	code, out, _ = runCLI(t, nil, "check", "-offline", "-config", filepath.Join(scim, "pqproxy.yaml"))
	if code != cli.OK || !strings.Contains(out, "outgoing calls") {
		t.Fatalf("check scim exit %d:\n%s", code, out)
	}
	code, out, _ = runCLI(t, nil, "check", "-offline", "-json", "-config", filepath.Join(dir, "both", "pqproxy.yaml"))
	if code != cli.OK || !strings.Contains(out, `"will_start": true`) || !strings.Contains(out, "CNSA 2.0") {
		t.Fatalf("check -json exit %d:\n%s", code, out)
	}
	// Two IdPs that share an issuer, one monitored and one enforced.
	appCfg := filepath.Join(app, "pqproxy.yaml")
	b, err := os.ReadFile(filepath.Clean(appCfg))
	if err != nil {
		t.Fatal(err)
	}
	overlap := strings.Replace(string(b), "idps:\n  - name: idp\n", "idps:\n  - name: partner\n    issuers: [https://login.example]\n    countersigned_by: {keys_dir: trust}\n  - name: idp\n    issuers: [https://login.example]\n", 1) +
		"policy:\n  rules:\n    - {name: partners, match: {idp: partner}, mode: monitor}\n    - {name: staff, match: {idp: idp}, mode: enforce}\n"
	overlapCfg := filepath.Clean(filepath.Join(app, "overlap.yaml"))
	if err := os.WriteFile(overlapCfg, []byte(overlap), 0o600); err != nil { //nolint:gosec // test writes inside t.TempDir()
		t.Fatal(err)
	}
	code, out, _ = runCLI(t, nil, "check", "-offline", "-config", overlapCfg)
	if code != cli.OK || !strings.Contains(out, "both IdPs use the issuer https://login.example") {
		t.Fatalf("check should warn about overlapping issuers: exit %d\n%s", code, out)
	}
	// Online check reports an upstream that is not running.
	_, out, _ = runCLI(t, nil, "check", "-config", filepath.Join(idp, "pqproxy.yaml"))
	if !strings.Contains(out, "Could not connect to http://127.0.0.1:9000") {
		t.Errorf("online check should report the missing upstream:\n%s", out)
	}
}

func TestCheckExplainsBrokenConfig(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]string{
		"version: 2\nlistn: \":1\"\n":                                 "did you mean \"listen\"?",
		"version: 2\nroutes: [{role: gaurd}]\n":                       `"gaurd" is not a role`,
		"version: 2\nroutes: [{role: guard, upstreams: [\"x:1\"]}]\n": "is not an upstream URL",
		"listen: \":1\"\n":                                            "version is missing",
	}
	for cfg, want := range cases {
		p := filepath.Join(dir, "c.yaml")
		if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, _ := runCLI(t, nil, "check", "-config", p)
		if code != cli.Problem || !strings.Contains(out, want) || !strings.Contains(out, "Fix:") {
			t.Errorf("config %q\n  exit %d, want 1 and %q in:\n%s", cfg, code, want, out)
		}
	}
	// Valid schema, but the key folder does not exist: Build fails.
	p := filepath.Join(dir, "nokeys.yaml")
	if err := os.WriteFile(p, []byte("version: 2\nlisten: 127.0.0.1:8480\nsigner: {local: {dir: nokeys}}\nroutes: [{role: egress, upstreams: [\"https://x\"]}]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := runCLI(t, nil, "check", "-config", p); code != cli.Problem || !strings.Contains(out, "pqproxy keys generate") {
		t.Errorf("missing keys: exit %d\n%s", code, out)
	}
}
