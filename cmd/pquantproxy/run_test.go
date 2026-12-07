package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/cli"
	"github.com/sullom101/pquantproxy/internal/config"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func httpGet(t *testing.T, u string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, u, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	waitUpTo(t, 10*time.Second, what, ok)
}

// waitUpTo is waitFor with a chosen deadline.
func waitUpTo(t *testing.T, d time.Duration, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestServeReloadsOnSIGHUP runs the real serve loop with a real SIGHUP:
// a broken file keeps the old config and reports the error, a good file
// clears it, and cancelling stops the process after readiness fails.
func TestServeReloadsOnSIGHUP(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "edge")
	admin := freeAddr(t)
	if code, out, errOut := runCLI(t, nil, "init", "edge", "-dir", dir, "-idp-url", "http://127.0.0.1:9", "-issuer", "https://localhost:8443", "-listen", freeAddr(t), "-admin", admin); code != cli.OK {
		t.Fatalf("init exit %d\n%s%s", code, out, errOut)
	}
	cfgPath := filepath.Join(dir, "pquantproxy.yaml")
	raw, err := os.ReadFile(filepath.Clean(cfgPath))
	if err != nil {
		t.Fatal(err)
	}
	good := append(append([]byte{}, raw...), []byte("drain_delay: 200ms\ndecision_log: {path: decisions.jsonl}\n")...)
	if err := os.WriteFile(filepath.Clean(cfgPath), good, 0o600); err != nil { //nolint:gosec // test writes inside t.TempDir()
		t.Fatal(err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- serve(ctx, log, func() (*config.Config, error) { return config.Load(cfgPath) }) }()

	base := "http://" + admin
	// The edge signs its first key set with an SLH-DSA-SHAKE-256s root
	// before it is ready: well under a second normally, but over 20 s with
	// the race detector.
	waitUpTo(t, 3*time.Minute, "readyz", func() bool { c, _ := httpGet(t, base+"/readyz"); return c == 200 })
	if c, body := httpGet(t, base+"/status"); c != 200 || !strings.Contains(body, `"draining": false`) {
		t.Fatalf("status %d %q", c, body)
	}

	if err := os.WriteFile(cfgPath, []byte("version: 2\nlistn: \":1\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "reload error in /status", func() bool {
		_, body := httpGet(t, base+"/status")
		return strings.Contains(body, "unknown setting")
	})
	if c, _ := httpGet(t, base+"/readyz"); c != 200 {
		t.Fatal("a failed reload made the proxy unready")
	}
	if err := os.WriteFile(filepath.Clean(cfgPath), good, 0o600); err != nil { //nolint:gosec // test writes inside t.TempDir()
		t.Fatal(err)
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	waitUpTo(t, 3*time.Minute, "reload error cleared", func() bool { // the reload signs a key set again
		_, body := httpGet(t, base+"/status")
		return strings.Contains(body, `"last_reload_error": ""`)
	})
	cancel()
	waitFor(t, "readyz to fail while draining", func() bool { c, _ := httpGet(t, base+"/readyz"); return c != 200 })
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve returned %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("serve did not return")
	}
	logged, _ := os.ReadFile(filepath.Clean(filepath.Join(dir, "decisions.jsonl")))
	if !strings.Contains(string(logged), `"type":"policy_change"`) {
		t.Fatalf("decision log lacks policy_change events:\n%s", logged)
	}
}

func TestSingleRouteFlags(t *testing.T) {
	dir := t.TempDir()
	keys := filepath.Join(dir, "keys")
	if code, _, errOut := runCLI(t, nil, "keys", "generate", "-dir", keys, "-tls", filepath.Join(dir, "tls")); code != cli.OK {
		t.Fatal(errOut)
	}
	for _, role := range []string{"edge", "guard", "egress"} {
		s := singleRoute{role: role, listen: "127.0.0.1:0", admin: "127.0.0.1:0", upstreams: "http://127.0.0.1:1", keys: keys, idp: "corp", mode: "monitor", wrap: true, maxTTL: time.Hour, formFields: "none"}
		if role != "egress" {
			s.cert, s.key = filepath.Join(dir, "tls", "cert.pem"), filepath.Join(dir, "tls", "key.pem")
		}
		c, err := s.config()
		if err != nil {
			t.Fatalf("%s: %v", role, err)
		}
		if c.Routes[0].Role != role || len(c.Routes[0].FormFields) != 0 {
			t.Fatalf("%s: %+v", role, c.Routes[0])
		}
	}
	bad := singleRoute{role: "guard", listen: ":1", upstreams: "x"}
	if _, err := bad.config(); err == nil || !strings.Contains(err.Error(), "invalid setup") {
		t.Fatalf("bad flags: %v", err)
	}
	// The env mode: PQUANTPROXY_ROLE etc. reach the flags.
	code, _, errOut := runCLI(t, map[string]string{"PQUANTPROXY_ROLE": "guard", "PQUANTPROXY_UPSTREAM": "not-a-url", "PQUANTPROXY_LISTEN": "127.0.0.1:0"}, "run")
	if code != cli.Problem || !strings.Contains(errOut, "not an upstream URL") {
		t.Fatalf("env mode: exit %d %s", code, errOut)
	}
}
