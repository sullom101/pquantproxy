package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sullom101/pquantproxy/internal/cli"
	"github.com/sullom101/pquantproxy/internal/keys"
)

// genGolden compares the generated text files in dir (not keys or
// certificates) with testdata/init/<name>/, with dir replaced by <dir>.
func genGolden(t *testing.T, dir, name string, files ...string) {
	t.Helper()
	for _, f := range files {
		b, err := os.ReadFile(filepath.Clean(filepath.Join(dir, f)))
		if err != nil {
			t.Fatal(err)
		}
		got := strings.ReplaceAll(string(b), dir, "<dir>")
		golden(t, filepath.Join("testdata", "init", name, strings.ReplaceAll(f, "/", "_")+".golden"), got)
	}
}

func checkOffline(t *testing.T, cfg string) {
	t.Helper()
	if code, out, errOut := runCLI(t, nil, "check", "-offline", "-config", cfg); code != cli.OK {
		t.Fatalf("generated config fails pquantproxy check -offline: exit %d\n%s%s", code, out, errOut)
	}
}

func TestInitGolden(t *testing.T) {
	td := t.TempDir()
	edge := filepath.Join(td, "edge")
	if code, _, errOut := runCLI(t, nil, "init", "edge", "-dir", edge, "-idp-url", "http://127.0.0.1:8080,http://127.0.0.1:8081", "-idp-name", "corp", "-idp-host", "login.example.com", "-issuer", "https://login.example.com/realms/corp", "-listen", ":443"); code != cli.OK {
		t.Fatal(errOut)
	}
	genGolden(t, edge, "edge", configFile, nextStepsFile, bundleDir+"/"+bundleIDPFile, bundleDir+"/README.md")
	checkOffline(t, filepath.Join(edge, configFile))
	for _, f := range []string{"root.jwk", "edge-ca.pem"} {
		if _, err := os.Stat(filepath.Join(edge, bundleDir, f)); err != nil {
			t.Errorf("trust bundle lacks %s", f)
		}
	}

	snippets := map[string][]string{
		"envoy":         {"envoy-ext-authz.yaml"},
		"istio":         {"istio-meshconfig.yaml", "istio-authorizationpolicy.yaml"},
		"envoy-gateway": {"envoy-gateway-securitypolicy.yaml"},
		"nginx":         {"nginx-pquantproxy.conf"},
		"traefik":       {"traefik-pquantproxy.yaml"},
		"caddy":         {"Caddyfile.pquantproxy"},
		"none":          nil,
	}
	for _, g := range gateways {
		t.Run(g, func(t *testing.T) {
			dir := filepath.Join(td, "guard-"+g)
			args := []string{"init", "guard", "-dir", dir, "-gateway", g, "-trust", filepath.Join(edge, bundleDir), "-app-host", "api.example.com"}
			if g == "none" {
				args = append(args, "-app-url", "http://127.0.0.1:3000")
			}
			if code, _, errOut := runCLI(t, nil, args...); code != cli.OK {
				t.Fatal(errOut)
			}
			genGolden(t, dir, "guard-"+g, append([]string{configFile, nextStepsFile}, snippets[g]...)...)
			checkOffline(t, filepath.Join(dir, configFile))
		})
	}

	out := filepath.Join(td, "out")
	if code, _, errOut := runCLI(t, nil, "init", "egress", "-dir", out, "-target", "https://api.partner.example", "-name", "billing-sync"); code != cli.OK {
		t.Fatal(errOut)
	}
	genGolden(t, out, "egress", configFile, nextStepsFile, bundleDir+"/"+bundleIDPFile)
	checkOffline(t, filepath.Join(out, configFile))

	qs := filepath.Join(td, "demo")
	if code, _, errOut := runCLI(t, nil, "init", "quickstart", "-dir", qs); code != cli.OK {
		t.Fatal(errOut)
	}
	genGolden(t, qs, "quickstart", nextStepsFile, "edge/"+configFile, "guard/"+configFile)
	checkOffline(t, filepath.Join(qs, "edge", configFile))
	checkOffline(t, filepath.Join(qs, "guard", configFile))
	if code, _, _ := runCLI(t, nil, "init", "quickstart", "-dir", qs); code == cli.OK {
		t.Fatal("quickstart overwrote an existing folder")
	}
}

func TestInitRemoteSigners(t *testing.T) {
	td := t.TempDir()
	for _, c := range [][]string{
		{"aws-kms", "-kms-key-id", "arn:aws:kms:eu-west-1:111122223333:alias/pquantproxy-edge"},
		{"vault-transit", "-vault-addr", "https://vault.internal:8200", "-vault-key", "pquantproxy-edge"},
		{"vault-kv", "-vault-addr", "https://vault.internal:8200", "-vault-key", "secret/pquantproxy/edge"},
	} {
		dir := filepath.Join(td, c[0])
		args := append([]string{"init", "edge", "-dir", dir, "-idp-url", "http://idp:8080", "-issuer", "https://idp.example", "-signer", c[0]}, c[1:]...)
		if code, _, errOut := runCLI(t, nil, args...); code != cli.OK {
			t.Fatalf("%s: %s", c[0], errOut)
		}
		genGolden(t, dir, "edge-"+c[0], configFile, nextStepsFile)
		_, out, _ := runCLI(t, nil, "check", "-offline", "-config", filepath.Join(dir, configFile))
		if !strings.Contains(out, "not contacted, because of -offline") || strings.Contains(out, "file on this machine") {
			t.Errorf("%s: check -offline:\n%s", c[0], out)
		}
		if _, err := os.Stat(filepath.Join(dir, "keys")); err == nil {
			t.Errorf("%s: a local key folder was created", c[0])
		}
	}
	// A remote signer without its settings asks for them.
	code, _, errOut := runCLI(t, nil, "init", "edge", "-dir", filepath.Join(td, "x"), "-idp-url", "http://idp", "-issuer", "https://idp.example", "-signer", "aws-kms")
	if code != cli.Usage || !strings.Contains(errOut, "-kms-key-id") {
		t.Fatalf("%d %s", code, errOut)
	}
	if code, _, errOut := runCLI(t, nil, "init", "edge", "-dir", filepath.Join(td, "y"), "-idp-url", "http://idp", "-issuer", "https://idp.example", "-signer", "hsm"); code != cli.Usage || !strings.Contains(errOut, "not one of") {
		t.Fatalf("%d %s", code, errOut)
	}
	if code, _, errOut := runCLI(t, nil, "init", "edge", "-dir", filepath.Join(td, "z"), "-idp-url", "http://idp", "-issuer", "https://idp.example", "-signer", "vault-kv", "-vault-addr", "https://v", "-vault-key", "nomount"); code != cli.Problem || !strings.Contains(errOut, "MOUNT/PATH") {
		t.Fatalf("%d %s", code, errOut)
	}
}

// Without -issuer or -saml-entity-id a guard could not tell the IdP's own
// unsigned tokens apart from anyone else's, so an IdP rule would never block
// a forged one: init edge refuses, and accepts either flag.
func TestInitEdgeNeedsIssuer(t *testing.T) {
	td := t.TempDir()
	code, _, errOut := runCLI(t, nil, "init", "edge", "-dir", filepath.Join(td, "a"), "-idp-url", "http://idp")
	if code != cli.Usage || !strings.Contains(errOut, "-issuer") || !strings.Contains(errOut, "-saml-entity-id") {
		t.Fatalf("%d %s", code, errOut)
	}
	if code, _, errOut := runCLI(t, nil, "init", "edge", "-dir", filepath.Join(td, "b"), "-idp-url", "http://idp", "-saml-entity-id", "https://idp.example/saml"); code != cli.OK {
		t.Fatalf("%d %s", code, errOut)
	}
	b, err := os.ReadFile(filepath.Clean(filepath.Join(td, "b", bundleDir, bundleIDPFile)))
	if err != nil || !strings.Contains(string(b), "https://idp.example/saml") {
		t.Fatalf("the trust bundle lacks the SAML entity ID: %s %v", b, err)
	}
}

func TestInitAsksOnATerminal(t *testing.T) {
	saved := isTerminal
	isTerminal = func(io.Reader) bool { return true }
	t.Cleanup(func() { isTerminal = saved })
	td := t.TempDir()
	dir := filepath.Join(td, "edge")
	var o, e bytes.Buffer
	in := strings.NewReader("http://127.0.0.1:8080\nhttps://login.example.com\n")
	code := app().Main(&cli.Env{Stdout: &o, Stderr: &e, Stdin: in, LookupEnv: func(string) (string, bool) { return "", false }}, []string{"init", "edge", "-dir", dir})
	if code != cli.OK || !strings.Contains(o.String(), "Address of your identity provider") {
		t.Fatalf("%d\n%s%s", code, o.String(), e.String())
	}
	b, _ := os.ReadFile(filepath.Clean(filepath.Join(dir, configFile)))
	if !strings.Contains(string(b), "http://127.0.0.1:8080") || !strings.Contains(string(b), "https://login.example.com") {
		t.Fatalf("answer not used:\n%s", b)
	}
	// An empty answer is reported as missing.
	o.Reset()
	e.Reset()
	code = app().Main(&cli.Env{Stdout: &o, Stderr: &e, Stdin: strings.NewReader("\n"), LookupEnv: func(string) (string, bool) { return "", false }}, []string{"init", "guard", "-dir", filepath.Join(td, "g"), "-gateway", "nginx"})
	if code != cli.Usage || !strings.Contains(e.String(), "-trust") {
		t.Fatalf("%d %s", code, e.String())
	}
}

func TestNginxBuffer(t *testing.T) {
	for _, c := range []struct {
		algs []keys.Algorithm
		want int
	}{
		{nil, 16},
		{[]keys.Algorithm{keys.MLDSA44, keys.MLDSA65, keys.MLDSA87}, 16},
		{[]keys.Algorithm{keys.SLHDSASHAKE128s}, 32},
	} {
		if got := nginxBuffer(c.algs); got != c.want {
			t.Errorf("%v: %dk, want %dk", c.algs, got, c.want)
		}
	}
}

// A gateway that refuses requests when no guard answers turns a guard
// outage into a login outage. That is the price of enforcing; a guard that
// only monitors blocks nothing, so its gateway must not pay it. The
// generated snippets once failed closed in both modes.
func TestInitGuardGatewayFailsOpenOnlyWhileMonitoring(t *testing.T) {
	td := t.TempDir()
	edge := filepath.Join(td, "edge")
	if code, _, errOut := runCLI(t, nil, "init", "edge", "-dir", edge, "-idp-url", "http://127.0.0.1:8080", "-idp-name", "corp", "-issuer", "https://login.example.com"); code != cli.OK {
		t.Fatal(errOut)
	}
	for _, c := range []struct{ gateway, file, key string }{
		{"envoy", "envoy-ext-authz.yaml", "failure_mode_allow: "},
		{"istio", "istio-meshconfig.yaml", "failOpen: "},
		{"envoy-gateway", "envoy-gateway-securitypolicy.yaml", "failOpen: "},
	} {
		for _, enforce := range []bool{false, true} {
			dir := filepath.Join(td, c.gateway, map[bool]string{false: "monitor", true: "enforce"}[enforce])
			args := []string{"init", "guard", "-dir", dir, "-gateway", c.gateway, "-trust", filepath.Join(edge, bundleDir)}
			if enforce {
				args = append(args, "-enforce")
			}
			if code, _, errOut := runCLI(t, nil, args...); code != cli.OK {
				t.Fatal(errOut)
			}
			b, err := os.ReadFile(filepath.Join(dir, c.file)) //nolint:gosec // test temp file
			if err != nil {
				t.Fatal(err)
			}
			want := c.key + map[bool]string{false: "true ", true: "false "}[enforce]
			if !strings.Contains(string(b), want) {
				t.Errorf("%s with -enforce=%v: want %q in %s:\n%s", c.gateway, enforce, want, c.file, b)
			}
			steps, err := os.ReadFile(filepath.Join(dir, nextStepsFile)) //nolint:gosec // test temp file
			if err != nil {
				t.Fatal(err)
			}
			if said := strings.Contains(string(steps), "Set it to false before you enforce"); said == enforce {
				t.Errorf("%s with -enforce=%v: %s says to set the switch to false before enforcing: %v", c.gateway, enforce, nextStepsFile, said)
			}
		}
	}
}
