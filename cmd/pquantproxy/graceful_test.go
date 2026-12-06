package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/cli"
	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/keys/local"
	"github.com/sullom101/pquantproxy/internal/runtime"
)

// TestSIGTERMDrainsAndFlushes sends a real SIGTERM to "pquantproxy run"
// (PLAN Task 8.3): readiness fails first, checks are still answered during
// drain_delay, the command exits 0, and every decision made, including
// during the drain, is in the decision log.
func TestSIGTERMDrainsAndFlushes(t *testing.T) {
	dir := t.TempDir()
	if _, err := local.Generate(filepath.Join(dir, "keys"), keys.MLDSA65); err != nil {
		t.Fatal(err)
	}
	if _, err := local.ExportPublic(filepath.Join(dir, "keys"), filepath.Join(dir, "pub")); err != nil {
		t.Fatal(err)
	}
	admin, authz := freeAddr(t), freeAddr(t)
	cfg := fmt.Sprintf(`version: 2
admin: %s
drain_delay: 1s
idps: [{name: corp, countersigned_by: {keys_dir: pub}}]
decision_log: {path: decisions.jsonl}
authz: {http_listen: %q}
routes: [{name: api, role: guard, front: authz, mode: enforce, match: {host: api.example}}]
`, admin, authz)
	path := filepath.Join(dir, "pquantproxy.yaml")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	type result struct {
		code     int
		out, err string
	}
	done := make(chan result, 1)
	go func() {
		code, out, errOut := runCLI(t, nil, "run", "-config", path)
		done <- result{code, out, errOut}
	}()
	waitFor(t, "readyz", func() bool { c, _ := httpGet(t, "http://"+admin+"/readyz"); return c == http.StatusOK })

	ask := func(id string) int {
		req, _ := http.NewRequestWithContext(t.Context(), "GET", "http://"+authz+"/authz", nil)
		req.Header.Set("X-Forwarded-Host", "api.example")
		req.Header.Set("X-Forwarded-Uri", "/orders")
		req.Header.Set("Authorization", "Bearer classical")
		req.Header.Set("X-Request-Id", id)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	for i := range 5 {
		if c := ask("before-" + strconv.Itoa(i)); c != http.StatusUnauthorized {
			t.Fatalf("check %d: %d", i, c)
		}
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "readyz to fail", func() bool { c, _ := httpGet(t, "http://"+admin+"/readyz"); return c == http.StatusServiceUnavailable })
	if c := ask("during-drain"); c != http.StatusUnauthorized {
		t.Fatalf("check during drain_delay: %d, want it answered", c)
	}
	var r result
	select {
	case r = <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("pquantproxy run did not exit after SIGTERM")
	}
	if r.code != cli.OK {
		t.Fatalf("exit %d\n%s%s", r.code, r.out, r.err)
	}
	logged, err := os.ReadFile(filepath.Clean(filepath.Join(dir, "decisions.jsonl")))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"before-0", "before-4", "during-drain"} {
		if !strings.Contains(string(logged), `"request_id":"`+id+`"`) {
			t.Fatalf("decision %s missing from the log after SIGTERM:\n%s", id, logged)
		}
	}
	// The process log says what it did, in order.
	order := []string{"runtime limits", "shutting down: draining", "stopped"}
	at := -1
	for _, msg := range order {
		i := strings.Index(r.err[at+1:], msg)
		if i < 0 {
			t.Fatalf("log line %q missing or out of order in:\n%s", msg, r.err)
		}
		at += i + 1
	}
}

func TestMemoryLimitFrom(t *testing.T) {
	env := func(kv ...string) func(string) (string, bool) {
		m := map[string]string{}
		for pair := range slices.Chunk(kv, 2) {
			m[pair[0]] = pair[len(pair)-1]
		}
		return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
	}
	cases := []struct {
		env     func(string) (string, bool)
		limit   int64
		source  string
		wantErr bool
	}{
		{env(), 0, "", false},
		{env("PQUANTPROXY_MEMORY_LIMIT_MIB", "1000"), 1000 << 20 * 9 / 10, "PQUANTPROXY_MEMORY_LIMIT_MIB", false},
		{env("PQUANTPROXY_MEMORY_LIMIT_MIB", " 512 "), 483183820, "PQUANTPROXY_MEMORY_LIMIT_MIB", false},
		{env("GOMEMLIMIT", "300MiB", "PQUANTPROXY_MEMORY_LIMIT_MIB", "512"), 0, "GOMEMLIMIT", false},
		{env("PQUANTPROXY_MEMORY_LIMIT_MIB", "512Mi"), 0, "", true},
		{env("PQUANTPROXY_MEMORY_LIMIT_MIB", "0"), 0, "", true},
		{env("PQUANTPROXY_MEMORY_LIMIT_MIB", ""), 0, "", false},
	}
	for i, c := range cases {
		limit, source, err := memoryLimitFrom(c.env)
		if limit != c.limit || source != c.source || (err != nil) != c.wantErr {
			t.Errorf("case %d: %d %q %v", i, limit, source, err)
		}
	}
	code, _, errOut := runCLI(t, map[string]string{"PQUANTPROXY_MEMORY_LIMIT_MIB": "lots"}, "run", "-config", "missing.yaml")
	if code != cli.Usage || !strings.Contains(errOut, "whole number of MiB") {
		t.Fatalf("bad value: exit %d\n%s", code, errOut)
	}
}

// TestLimitsReported: /status shows the limits the Go runtime works
// within, and GOMAXPROCS follows the container's CPU limit because go.mod
// asks for Go 1.25 or later (the Go version that turned this on).
func TestLimitsReported(t *testing.T) {
	l := runtime.CurrentLimits()
	b, _ := json.Marshal(l)
	if l.GOMAXPROCS < 1 || l.NumCPU < 1 || !strings.Contains(string(b), `"gomaxprocs":`) {
		t.Fatalf("%s", b)
	}
	mod, err := os.ReadFile(filepath.Join("..", "..", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^go 1\.(\d+)`).FindSubmatch(mod)
	if m == nil {
		t.Fatal("no go line in go.mod")
	}
	if minor, _ := strconv.Atoi(string(m[1])); minor < 25 {
		t.Fatalf("go.mod says go 1.%d; container-aware GOMAXPROCS needs 1.25 or later", minor)
	}
	if v := os.Getenv("GODEBUG"); strings.Contains(v, "containermaxprocs=0") || strings.Contains(v, "updatemaxprocs=0") {
		t.Fatalf("GODEBUG turns container-aware GOMAXPROCS off: %s", v)
	}
}
