package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInitThenCheck(t *testing.T) {
	dir := t.TempDir()
	idp, app, scim := filepath.Join(dir, "idp"), filepath.Join(dir, "app"), filepath.Join(dir, "scim")

	if code := cmdInit([]string{"-dir", idp, "-idp", "http://127.0.0.1:9000"}); code != 0 {
		t.Fatalf("init -idp exit %d", code)
	}
	// The app side cannot be set up without the signer's public keys, and
	// the message must say what to do.
	if code := cmdInit([]string{"-dir", app, "-app", "http://127.0.0.1:9100"}); code == 0 {
		t.Fatal("init -app without -trust should fail")
	}
	if code := cmdInit([]string{"-dir", app, "-app", "http://127.0.0.1:9100,http://127.0.0.1:9101", "-trust", filepath.Join(idp, "pub")}); code != 0 {
		t.Fatalf("init -app exit %d", code)
	}
	if code := cmdInit([]string{"-dir", scim, "-client", "https://scim.example.com"}); code != 0 {
		t.Fatalf("init -client exit %d", code)
	}
	// Private seeds never reach the app side.
	if m, _ := filepath.Glob(filepath.Join(app, "keys", "*.seed")); len(m) != 0 {
		t.Fatalf("app proxy was given private seeds: %v", m)
	}
	// Refuses to overwrite an existing setup.
	if code := cmdInit([]string{"-dir", idp, "-idp", "http://127.0.0.1:9000"}); code == 0 {
		t.Fatal("init should not overwrite an existing config")
	}

	var out bytes.Buffer
	if code := check(&out, filepath.Join(app, "pqproxy.json"), true); code != 0 {
		t.Fatalf("check exit %d:\n%s", code, out.String())
	}
	for _, want := range []string{"monitor", "self-signed", "All requests: app or API"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("check output lacks %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "one upstream") {
		t.Errorf("two upstreams were configured, but check warns about a single one:\n%s", out.String())
	}

	out.Reset()
	if code := check(&out, filepath.Join(scim, "pqproxy.json"), true); code != 0 || !strings.Contains(out.String(), "outgoing calls") {
		t.Fatalf("check scim exit %d:\n%s", code, out.String())
	}
}

func TestCheckExplainsBrokenConfig(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]string{
		`{"tenants":[{"name":"a","keys":"k","cert":"c","key":"k","routes":[{"role":"gaurd","upstreams":["http://x:1"]}]}]}`: `"role" must be`,
		`{"tenants":[{"name":"a","keys":"k","cert":"c","key":"k","routes":[{"role":"guard","upstreams":["x:1"]}]}]}`:        "must look like http://host:port",
		`{"tenants":[{"name":"a","keys":"k","routes":[{"role":"guard","upstreams":["http://x:1"]}]}]}`:                      `needs "cert" and "key"`,
		`{"listn":":1"}`: "unknown field",
	}
	for cfg, want := range cases {
		p := filepath.Join(dir, "c.json")
		if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if code := check(&out, p, true); code != 1 || !strings.Contains(out.String(), want) {
			t.Errorf("config %s\n  exit %d, want 1 and %q in:\n%s", cfg, code, want, out.String())
		}
	}
}
