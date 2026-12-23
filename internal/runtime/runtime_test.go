package runtime

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"github.com/sullom101/pquantproxy/internal/config"
	"github.com/sullom101/pquantproxy/internal/coverage"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/keys/local"
	"github.com/sullom101/pquantproxy/internal/metrics"
	"github.com/sullom101/pquantproxy/internal/selfsigned"
)

type fixture struct {
	dir, cfg, log string
	reload        chan struct{}
	srv           atomic.Pointer[Server]
	done          chan error
	cancel        context.CancelFunc
	m             *metrics.Set
}

const baseConfig = `version: 2
admin: 127.0.0.1:0
listen: 127.0.0.1:0
drain_delay: 300ms
reload_interval: 1s
tls: {certificates: [{cert: tls/cert.pem, key: tls/key.pem}]}
idps: [{name: corp, countersigned_by: {keys_dir: pub}}]
decision_log: {path: decisions.jsonl}
routes: [{name: app, role: guard, upstreams: ["http://127.0.0.1:1"], mode: %s}]
tunnels: [{mode: out, listen: "127.0.0.1:0", upstream: "127.0.0.1:1"}]
`

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	if _, err := local.Generate(filepath.Join(dir, "keys"), keys.MLDSA65); err != nil {
		t.Fatal(err)
	}
	if _, err := local.ExportPublic(filepath.Join(dir, "keys"), filepath.Join(dir, "pub")); err != nil {
		t.Fatal(err)
	}
	if err := selfsigned.Write(filepath.Join(dir, "tls"), []string{"localhost"}); err != nil {
		t.Fatal(err)
	}
	f := &fixture{dir: dir, cfg: filepath.Join(dir, "pquantproxy.yaml"), log: filepath.Join(dir, "decisions.jsonl"), reload: make(chan struct{}), done: make(chan error, 1), m: metrics.NewSet(metrics.NewRegistry())}
	f.write(t, "monitor")
	return f
}

func (f *fixture) write(t *testing.T, mode string) {
	t.Helper()
	f.writeRaw(t, strings.Replace(baseConfig, "%s", mode, 1))
}

func (f *fixture) writeRaw(t *testing.T, s string) {
	t.Helper()
	if err := os.WriteFile(f.cfg, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	// Make sure the modification time moves even on coarse clocks.
	future := time.Now().Add(time.Duration(len(s)) * time.Millisecond)
	if err := os.Chtimes(f.cfg, future, future); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) start(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	f.cancel = cancel
	ready := make(chan struct{})
	// Each start has its own result channel, so a restarted fixture's
	// cleanups wait for the right run.
	done := make(chan error, 1)
	f.done = done
	go func() {
		done <- Run(ctx, Options{
			Load:    func() (*config.Config, error) { return config.Load(f.cfg) },
			Log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
			Metrics: f.m, Version: "test", Commit: "c0ffee", Reload: f.reload,
			Ready: func(s *Server) { f.srv.Store(s); close(ready) },
		})
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("Run: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("did not start")
	}
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run: %v", err)
		}
	})
}

func (f *fixture) admin(t *testing.T, path string) (int, string) {
	t.Helper()
	req, _ := http.NewRequestWithContext(t.Context(), "GET", "http://"+f.srv.Load().Addrs()["admin"]+path, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func (f *fixture) status(t *testing.T) Status {
	t.Helper()
	_, body := f.admin(t, "/status")
	var s Status
	if err := json.Unmarshal([]byte(body), &s); err != nil {
		t.Fatalf("%v: %s", err, body)
	}
	return s
}

func dial(t *testing.T, addr string, timeout time.Duration) (net.Conn, error) {
	t.Helper()
	d := &net.Dialer{Timeout: timeout}
	return d.DialContext(t.Context(), "tcp", addr)
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestAdminEndpoints(t *testing.T) {
	f := newFixture(t)
	f.start(t)
	if c, body := f.admin(t, "/healthz"); c != 200 || body != "ok\n" {
		t.Fatalf("healthz %d %q", c, body)
	}
	if c, _ := f.admin(t, "/readyz"); c != 200 {
		t.Fatalf("readyz %d", c)
	}
	s := f.status(t)
	if s.Version != "test" || s.Commit != "c0ffee" || len(s.Routes) != 1 || s.Routes[0].Mode != "monitor" || s.LastReloadError != "" || len(s.ConfigHash) != 16 {
		t.Fatalf("status %+v", s)
	}
	if _, ok := s.Upstreams["app"]; !ok {
		t.Fatalf("status lacks upstream health: %+v", s.Upstreams)
	}
	if s.Signer != nil {
		t.Fatalf("a guard-only proxy reports a signer: %+v", s.Signer)
	}
	_, m := f.admin(t, "/metrics")
	for _, want := range []string{
		`pquantproxy_build_info{version="test",commit="c0ffee"`,
		`pquantproxy_policy_mode{rule="default",mode="monitor"} 1`,
		`pquantproxy_policy_mode{rule="route:app",mode="monitor"} 1`,
		`pquantproxy_upstream_up{route="app",upstream="http://127.0.0.1:1"}`,
	} {
		if !strings.Contains(m, want) {
			t.Errorf("/metrics lacks %s:\n%s", want, m)
		}
	}
	// The listener speaks post-quantum TLS and counts the handshake.
	d := &tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}} //nolint:gosec // test against a self-signed certificate
	conn, err := d.DialContext(t.Context(), "tcp", f.srv.Load().Addrs()["inline"])
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	waitFor(t, "handshake metric", func() bool {
		_, m := f.admin(t, "/metrics")
		return strings.Contains(m, `pquantproxy_tls_handshakes_total{listener="inline",group="X25519MLKEM768",pq="true"} 1`)
	})
	if _, ok := f.srv.Load().Addrs()["tunnel/0"]; !ok {
		t.Error("tunnel listener missing")
	}
	if f.srv.Load().Config().Routes[0].Name != "app" {
		t.Error("Config()")
	}
}

func TestStatusShowsSigner(t *testing.T) {
	f := newFixture(t)
	f.writeRaw(t, `version: 2
admin: 127.0.0.1:0
listen: 127.0.0.1:0
signer: {local: {dir: keys}}
routes: [{name: out, role: egress, upstreams: ["https://api.partner.test"]}]
`)
	f.start(t)
	s := f.status(t).Signer
	if s == nil || s.Backend != keys.BackendLocal || s.Algorithm != "ML-DSA-65" || !strings.HasPrefix(s.KID, "ml-dsa-65-") {
		t.Fatalf("status signer %+v", s)
	}
}

func TestReloadSuccessAndPolicyChange(t *testing.T) {
	f := newFixture(t)
	f.start(t)
	f.write(t, "enforce")
	// Picked up by the file poll, without a signal.
	waitFor(t, "reload by file change", func() bool { return f.status(t).Routes[0].Mode == "enforce" })
	if f.m.ConfigReloads.Value("ok") != 1 {
		t.Fatalf("reloads ok = %v", f.m.ConfigReloads.Value("ok"))
	}
	waitFor(t, "policy_change in the log", func() bool {
		b, _ := os.ReadFile(f.log)
		return strings.Contains(string(b), `"rule":"route:app","old_mode":"monitor","new_mode":"enforce"`)
	})
}

func TestReloadFailureKeepsOldConfig(t *testing.T) {
	f := newFixture(t)
	f.start(t)
	f.writeRaw(t, "version: 2\nroutes: [{role: guard, mode: sideways}]\n")
	waitFor(t, "reload error", func() bool { return strings.Contains(f.status(t).LastReloadError, "sideways") })
	if f.m.ConfigReloads.Value("error") != 1 {
		t.Fatalf("errors = %v", f.m.ConfigReloads.Value("error"))
	}
	if c, _ := f.admin(t, "/readyz"); c != 200 {
		t.Fatal("a bad reload made the process unready")
	}
	if f.status(t).Routes[0].Mode != "monitor" {
		t.Fatal("old config replaced")
	}
	// The same broken file is reported once, not on every poll.
	time.Sleep(2500 * time.Millisecond)
	if f.m.ConfigReloads.Value("error") != 1 {
		t.Fatalf("the same failure was counted again: %v", f.m.ConfigReloads.Value("error"))
	}
	// Moving a listener needs a restart, so the reload is refused.
	f.writeRaw(t, strings.Replace(strings.Replace(baseConfig, "%s", "monitor", 1), "listen: 127.0.0.1:0", "listen: 127.0.0.1:1", 1))
	waitFor(t, "listener change refused", func() bool { return strings.Contains(f.status(t).LastReloadError, "restart") })
}

func TestSIGHUPForcesReload(t *testing.T) {
	f := newFixture(t)
	f.start(t)
	f.reload <- struct{}{}
	waitFor(t, "forced reload", func() bool { return f.m.ConfigReloads.Value("ok") == 1 })
}

// Drain order: readiness fails while the listener still accepts
// connections, and only after drain_delay does the listener close. The
// decision log is flushed when Run returns.
func TestDrainOrderAndLogFlush(t *testing.T) {
	f := newFixture(t)
	f.start(t)
	inline := f.srv.Load().Addrs()["inline"]
	adminAddr := f.srv.Load().Addrs()["admin"]
	f.cancel()
	waitFor(t, "readyz to fail", func() bool { c, _ := f.admin(t, "/readyz"); return c == http.StatusServiceUnavailable })
	if !f.status(t).Draining {
		t.Fatal("status does not say draining")
	}
	c, err := dial(t, inline, time.Second)
	if err != nil {
		t.Fatalf("listener closed before drain_delay ended: %v", err)
	}
	_ = c.Close()
	select {
	case err := <-f.done:
		if err != nil {
			t.Fatal(err)
		}
		f.done <- nil // for the cleanup
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return")
	}
	if c, err := dial(t, inline, 200*time.Millisecond); err == nil {
		_ = c.Close()
		t.Fatal("listener still open after Run returned")
	}
	if c, err := dial(t, adminAddr, 200*time.Millisecond); err == nil {
		_ = c.Close()
		t.Fatal("admin still open after Run returned")
	}
	fh, err := os.Open(f.log)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fh.Close() }()
	lines := 0
	sc := bufio.NewScanner(fh)
	for sc.Scan() {
		var e map[string]any
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("bad log line %q", sc.Text())
		}
		lines++
	}
	if lines < 2 {
		t.Fatalf("decision log has %d lines, want the startup policy_change events", lines)
	}
}

func TestStartupFailures(t *testing.T) {
	f := newFixture(t)
	run := func() error {
		return Run(context.Background(), Options{Load: func() (*config.Config, error) { return config.Load(f.cfg) }, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Metrics: metrics.NewSet(metrics.NewRegistry())})
	}
	// Port already taken: startup fails instead of half-starting.
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	f.writeRaw(t, strings.Replace(strings.Replace(baseConfig, "%s", "monitor", 1), "admin: 127.0.0.1:0", "admin: "+ln.Addr().String(), 1))
	if err := run(); err == nil || !strings.Contains(err.Error(), "admin") {
		t.Fatalf("admin port clash: %v", err)
	}
	f.writeRaw(t, strings.Replace(strings.Replace(baseConfig, "%s", "monitor", 1), "listen: 127.0.0.1:0", "listen: "+ln.Addr().String(), 1))
	if err := run(); err == nil || !strings.Contains(err.Error(), "listen") {
		t.Fatalf("listener port clash: %v", err)
	}
	f.writeRaw(t, "version: 2\n")
	if err := run(); err == nil {
		t.Fatal("invalid config started")
	}
	f.writeRaw(t, strings.Replace(strings.Replace(baseConfig, "%s", "monitor", 1), "keys_dir: pub", "keys_dir: nowhere", 1))
	if err := run(); err == nil {
		t.Fatal("missing keys started")
	}
	f.writeRaw(t, strings.Replace(strings.Replace(baseConfig, "%s", "monitor", 1), "path: decisions.jsonl", "path: /dev/null/x/decisions.jsonl", 1))
	if err := run(); err == nil || !strings.Contains(err.Error(), "decision_log") {
		t.Fatalf("unwritable decision log: %v", err)
	}
}

func TestSameListeners(t *testing.T) {
	a := &config.Config{Listen: ":1", Admin: "a", TLS: &config.TLS{Policy: "pq-only"}, Tunnels: []config.Tunnel{{Name: "t"}}}
	for name, b := range map[string]*config.Config{
		"policy":  {Listen: ":1", Admin: "a", TLS: &config.TLS{Policy: "cnsa2"}, Tunnels: []config.Tunnel{{Name: "t"}}},
		"tunnels": {Listen: ":1", Admin: "a", TLS: &config.TLS{Policy: "pq-only"}},
		"tunnel":  {Listen: ":1", Admin: "a", TLS: &config.TLS{Policy: "pq-only"}, Tunnels: []config.Tunnel{{Name: "u"}}},
		"admin":   {Listen: ":1", Admin: "b", TLS: &config.TLS{Policy: "pq-only"}},
	} {
		if sameListeners(a, b) == nil {
			t.Errorf("%s change accepted", name)
		}
	}
	if !isLoopback("localhost:1") || isLoopback("10.0.0.1:1") || isLoopback("nope") {
		t.Error("isLoopback")
	}
}

// A guard decision is counted and written to the decision log.
func TestDecisionsCountedAndLogged(t *testing.T) {
	f := newFixture(t)
	f.write(t, "enforce")
	f.start(t)
	cl := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}}} //nolint:gosec // test against a self-signed certificate
	req, _ := http.NewRequestWithContext(t.Context(), "GET", "https://"+f.srv.Load().Addrs()["inline"]+"/x", nil)
	req.Header.Set("Authorization", "Bearer not-countersigned")
	req.Header.Set("X-Request-Id", "rt-1")
	resp, err := cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("got %d, want 401", resp.StatusCode)
	}
	if v := f.m.Decisions.Value("app", "unknown", "oidc", "deny", "missing", "none"); v != 1 {
		t.Fatalf("pquantproxy_decisions_total = %v", v)
	}
	code, body := f.admin(t, "/coverage")
	var cov coverage.Report
	if err := json.Unmarshal([]byte(body), &cov); code != http.StatusOK || err != nil {
		t.Fatalf("/coverage: %d %v %s", code, err, body)
	}
	for _, w := range []string{coverage.WindowStart, coverage.Window1h, coverage.Window24h} {
		rows := cov.Windows[w]
		if len(rows) != 1 || rows[0].Route != "app" || rows[0].Total != 1 || rows[0].Denied["missing"] != 1 || rows[0].Coverage != 0 {
			t.Fatalf("/coverage %s: %+v", w, rows)
		}
	}
	f.cancel()
	waitFor(t, "decision line", func() bool {
		b, _ := os.ReadFile(f.log)
		return strings.Contains(string(b), `"type":"decision","request_id":"rt-1","route":"app","idp":"unknown","protocol":"oidc","outcome":"deny","reason":"missing","verified_by":"none","rule":"route:app","mode":"enforce","front":"inline","tls_group":"X25519MLKEM768"`)
	})
}

func TestDecisionLogChangeNeedsRestart(t *testing.T) {
	half := 0.5
	a := &config.Config{DecisionLog: config.DecisionLog{Path: "a"}}
	b := &config.Config{DecisionLog: config.DecisionLog{Path: "a", SampleAllowed: config.Float(1)}}
	if err := sameListeners(a, b); err != nil {
		t.Fatalf("same settings refused: %v", err)
	}
	b.DecisionLog.SampleAllowed = &half
	if err := sameListeners(a, b); err == nil || !strings.Contains(err.Error(), "decision_log") {
		t.Fatal(err)
	}
}

func TestSubjectKeyFile(t *testing.T) {
	m := metrics.NewSet(metrics.NewRegistry())
	dir := t.TempDir()
	short := filepath.Join(dir, "k")
	_ = os.WriteFile(short, []byte("short"), 0o600)
	if _, err := openDecisionLog(config.DecisionLog{Path: filepath.Join(dir, "d"), SubjectHMACKeyFile: short}, m, slog.Default()); err == nil || !strings.Contains(err.Error(), "subject_hmac_key_file") {
		t.Fatal(err)
	}
	good := filepath.Join(dir, "g")
	_ = os.WriteFile(good, []byte(strings.Repeat("k", 40)), 0o600)
	l, err := openDecisionLog(config.DecisionLog{Path: filepath.Join(dir, "d"), SubjectHMACKeyFile: good}, m, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(l.Subject("alice"), "hmac-sha256:") {
		t.Fatal(l.Subject("alice"))
	}
	_ = l.Close()
}

const authzConfig = `version: 2
admin: 127.0.0.1:0
drain_delay: 100ms
idps: [{name: corp, countersigned_by: {keys_dir: pub}}]
decision_log: {path: decisions.jsonl}
authz: {grpc_listen: "127.0.0.1:0", http_listen: "127.0.0.1:0"}
routes: [{name: api, role: guard, front: authz, mode: enforce, match: {host: api.example}}]
`

func TestAuthzGRPCFrontDoor(t *testing.T) {
	f := newFixture(t)
	f.writeRaw(t, authzConfig)
	f.start(t)
	addr := f.srv.Load().Addrs()["authz_grpc"]
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	h, err := healthpb.NewHealthClient(conn).Check(t.Context(), &healthpb.HealthCheckRequest{})
	if err != nil || h.GetStatus() != healthpb.HealthCheckResponse_SERVING {
		t.Fatal(err, h)
	}
	resp, err := authv3.NewAuthorizationClient(conn).Check(t.Context(), &authv3.CheckRequest{Attributes: &authv3.AttributeContext{Request: &authv3.AttributeContext_Request{
		Http: &authv3.AttributeContext_HttpRequest{Method: "GET", Host: "api.example", Path: "/orders", Headers: map[string]string{"authorization": "Bearer classical"}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetDeniedResponse().GetStatus().GetCode() != 401 {
		t.Fatalf("%v", resp)
	}
	if v := f.m.Decisions.Value("api", "unknown", "oidc", "deny", "missing", "none"); v != 1 {
		t.Fatalf("decisions = %v", v)
	}
	// The forward-auth door answers too.
	req, _ := http.NewRequestWithContext(t.Context(), "GET", "http://"+f.srv.Load().Addrs()["authz_http"]+"/authz", nil)
	req.Header.Set("X-Forwarded-Uri", "/orders")
	req.Header.Set("X-Forwarded-Host", "api.example")
	req.Header.Set("Authorization", "Bearer classical")
	hr, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = hr.Body.Close()
	if hr.StatusCode != 401 || f.m.Decisions.Value("api", "unknown", "oidc", "deny", "missing", "none") != 2 {
		t.Fatalf("forward-auth: %d", hr.StatusCode)
	}
	// Moving the authz listener needs a restart.
	f.writeRaw(t, strings.Replace(authzConfig, `grpc_listen: "127.0.0.1:0"`, `grpc_listen: "127.0.0.1:1"`, 1))
	f.reload <- struct{}{}
	waitFor(t, "reload refused", func() bool { return f.m.ConfigReloads.Value("error") >= 1 })
}

func TestStatusShowsLimits(t *testing.T) {
	f := newFixture(t)
	f.start(t)
	l := f.status(t).Limits
	if l.GOMAXPROCS < 1 || l.NumCPU < 1 || l.MemoryLimitBytes < 0 {
		t.Fatalf("%+v", l)
	}
}

// With admin_token_file set, the endpoints that describe traffic and
// configuration need the token. Health checks and the signed key set
// stay open.
func TestAdminToken(t *testing.T) {
	f := newFixture(t)
	const token = "0123456789abcdef0123456789abcdef-test-only"
	if err := os.WriteFile(filepath.Join(f.dir, "admin.token"), []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.writeRaw(t, strings.Replace(baseConfig, "%s", "monitor", 1)+"admin_token_file: admin.token\n")
	f.start(t)
	get := func(path, auth string) int {
		req, _ := http.NewRequestWithContext(t.Context(), "GET", "http://"+f.srv.Load().Addrs()["admin"]+path, nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	for _, path := range []string{"/healthz", "/readyz"} {
		if c := get(path, ""); c != http.StatusOK {
			t.Errorf("%s without a token: %d, want 200 (orchestrator probes carry no token)", path, c)
		}
	}
	for _, path := range []string{"/status", "/coverage", "/metrics"} {
		for name, auth := range map[string]string{
			"no token":     "",
			"wrong token":  "Bearer " + strings.Repeat("x", len(token)),
			"prefix":       "Bearer " + token[:len(token)-1],
			"wrong scheme": "Basic " + token,
		} {
			if c := get(path, auth); c != http.StatusUnauthorized {
				t.Errorf("%s with %s: %d, want 401", path, name, c)
			}
		}
		if c := get(path, "Bearer "+token); c != http.StatusOK {
			t.Errorf("%s with the token: %d, want 200", path, c)
		}
	}

	// A token that is too short to resist guessing stops startup.
	if err := os.WriteFile(filepath.Join(f.dir, "short.token"), []byte("hunter2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadAdminToken(filepath.Join(f.dir, "short.token")); err == nil || !strings.Contains(err.Error(), "at least 32") {
		t.Fatalf("short token: %v", err)
	}
	// Changing the token file needs a restart, like moving the listener.
	a := &config.Config{Admin: "a", AdminTokenFile: "one"}
	if sameListeners(a, &config.Config{Admin: "a", AdminTokenFile: "two"}) == nil {
		t.Error("an admin_token_file change was accepted on reload")
	}
}

// Upstream failures and tunnel connections are counted in /metrics, the one
// place operators look. (They used to be expvar counters that no endpoint
// served.)
func TestMetricsCountUpstreamAndTunnelFailures(t *testing.T) {
	f := newFixture(t)
	f.start(t)
	addrs := f.srv.Load().Addrs()
	// The route's only upstream is a closed port: the request is let
	// through (monitor mode) and then fails.
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}}} //nolint:gosec // test against a self-signed certificate
	req, _ := http.NewRequestWithContext(t.Context(), "GET", "https://"+addrs["inline"]+"/", nil)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status %d, want 502", resp.StatusCode)
	}
	if got := f.m.UpstreamErrors.Value("app"); got != 1 {
		t.Fatalf("pquantproxy_upstream_errors_total{route=app} = %v, want 1", got)
	}
	// The tunnel's upstream is a closed port too.
	conn, err := dial(t, addrs["tunnel/0"], time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	waitFor(t, "tunnel metric", func() bool {
		_, m := f.admin(t, "/metrics")
		return strings.Contains(m, `pquantproxy_tunnel_connections_total{tunnel="`) && strings.Contains(m, `result="upstream_failed"} 1`)
	})
}
