package main

import (
	"bytes"
	"encoding/json"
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

	"github.com/sullom101/pqproxy/internal/config"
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
	deadline := time.Now().Add(10 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestRunReloadAndDrain starts the real serve loop, checks the admin
// endpoints, reloads on SIGHUP (good and bad config), then shuts down on
// SIGTERM and checks readiness failed before the process stopped.
func TestRunReloadAndDrain(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "edge")
	admin := freeAddr(t)
	if code := cmdInit([]string{"-dir", dir, "-idp", "http://127.0.0.1:9", "-listen", freeAddr(t), "-admin", admin}); code != 0 {
		t.Fatalf("init exit %d", code)
	}
	cfgPath := filepath.Join(dir, "pqproxy.json")
	raw, err := os.ReadFile(filepath.Clean(cfgPath))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m["drain_delay"] = "200ms"
	good, _ := json.MarshalIndent(m, "", "  ")
	if err := os.WriteFile(cfgPath, good, 0o600); err != nil {
		t.Fatal(err)
	}

	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&syncWriter{mu: make(chan struct{}, 1), w: &logs}, nil))
	done := make(chan error, 1)
	go func() { done <- run(log, cfgPath, func() (*config.Config, error) { return config.Load(cfgPath) }) }()

	base := "http://" + admin
	waitFor(t, "readyz", func() bool { c, _ := httpGet(t, base+"/readyz"); return c == 200 })
	if c, body := httpGet(t, base+"/healthz"); c != 200 || !strings.Contains(body, "ok") {
		t.Fatalf("healthz %d %q", c, body)
	}
	if c, body := httpGet(t, base+"/status"); c != 200 || !strings.Contains(body, `"draining":false`) {
		t.Fatalf("status %d %q", c, body)
	}

	// A broken config on SIGHUP keeps the old one and reports the error.
	if err := os.WriteFile(cfgPath, []byte(`{"listn": ":1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "reload error in /status", func() bool {
		_, body := httpGet(t, base+"/status")
		return strings.Contains(body, "unknown field")
	})
	if c, _ := httpGet(t, base+"/readyz"); c != 200 {
		t.Fatal("a failed reload made the proxy unready")
	}
	// Restoring the good file clears the error on the next SIGHUP.
	if err := os.WriteFile(cfgPath, good, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "reload error cleared", func() bool {
		_, body := httpGet(t, base+"/status")
		return strings.Contains(body, `"last_reload_error":""`)
	})

	// SIGTERM: readiness fails first, then run returns.
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "readyz to fail while draining", func() bool { c, _ := httpGet(t, base+"/readyz"); return c == 503 })
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run returned %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("run did not return after SIGTERM")
	}
}

func TestCmdCheckFlags(t *testing.T) {
	if code := cmdCheck([]string{"-nope"}); code != 2 {
		t.Fatalf("bad flag: exit %d, want 2", code)
	}
	if code := cmdCheck([]string{"-config", filepath.Join(t.TempDir(), "missing.json")}); code != 1 {
		t.Fatalf("missing file: exit %d, want 1", code)
	}
	if got := splitList(" a, ,b "); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("splitList %v", got)
	}
}

// syncWriter serialises writes from the server goroutines.
type syncWriter struct {
	mu chan struct{}
	w  io.Writer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu <- struct{}{}
	defer func() { <-s.mu }()
	return s.w.Write(p)
}
