package runtime

// Failure behaviour (PLAN Task 8.1). Each test simulates one row of the
// failure table with in-process servers and checks the outcome in monitor
// and enforce mode. Phase 9 repeats the key rows against a real Envoy.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"

	"github.com/sullom101/pquantproxy/internal/authz/extauthz"
	"github.com/sullom101/pquantproxy/internal/config"
	"github.com/sullom101/pquantproxy/internal/decision"
	"github.com/sullom101/pquantproxy/internal/demo"
	"github.com/sullom101/pquantproxy/internal/jose"
	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/keys/local"
	"github.com/sullom101/pquantproxy/internal/keyset"
	"github.com/sullom101/pquantproxy/internal/proxy"
)

const (
	issuer   = "https://login.example"
	audience = "api://orders"
)

// world is a guard behind the forward-auth door that trusts an edge
// through a fetched key set and an IdP's native ML-DSA tokens through its
// JWKS. The key-set server and the JWKS can be taken down.
type world struct {
	*fixture
	edge, fallback, native keys.Signer
	ks, idp                *httptest.Server
	ksDown, jwksDown       atomic.Bool
}

// worldConfig is the guard's config; %[1]s is the mode, %[2]s the key-set
// URL, %[3]s the JWKS URL.
const worldConfig = `version: 2
admin: 127.0.0.1:0
drain_delay: 100ms
reload_interval: 1h
clock_skew: 60s
idps:
  - name: corp
    issuers: ["` + issuer + `"]
    countersigned_by: {keyset_url: "%[2]s", roots: [root.jwk], cache_dir: keyset-cache}
    native: {jwks_url: "%[3]s", audiences: ["` + audience + `"], algorithms: [ML-DSA-65], cache_dir: jwks-cache}
decision_log: {path: decisions.jsonl}
authz: {http_listen: "127.0.0.1:0"}
routes: [{name: api, role: guard, front: authz, mode: %[1]s, match: {host: api.example}}]
`

// testRoots lets key sets be signed with a fast ML-DSA-44 root: SLH-DSA
// roots take seconds per signature under the race detector. keyset's own
// tests check the production rules with a real SLH-DSA root.
func testRoots(t *testing.T) {
	t.Helper()
	saved := keyset.RootAlgorithms
	keyset.RootAlgorithms = append(slices.Clone(saved), keys.MLDSA44)
	t.Cleanup(func() { keyset.RootAlgorithms = saved })
}

func softSigner(t *testing.T, alg keys.Algorithm) keys.Signer {
	t.Helper()
	priv, err := keys.GeneratePrivate(alg)
	if err != nil {
		t.Fatal(err)
	}
	s, err := keys.NewSoftSigner(alg, priv, keys.BackendLocal)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newWorld(t *testing.T, mode string) *world {
	t.Helper()
	testRoots(t)
	w := &world{fixture: newFixture(t), fallback: softSigner(t, keys.MLDSA65), native: softSigner(t, keys.MLDSA65)}
	st, err := local.Load(filepath.Join(w.dir, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	if w.edge, err = st.Signer(); err != nil {
		t.Fatal(err)
	}
	root := softSigner(t, keys.MLDSA44)
	if err := keyset.WriteRootPublic(filepath.Join(w.dir, "root.jwk"), root.Public()); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	p := keyset.Payload{Issuer: "https://edge.test", IDP: "corp", Seq: 1, IAT: now.Unix(), Exp: now.Add(24 * time.Hour).Unix()}
	for _, s := range []keys.Signer{w.edge, w.fallback} {
		pk := s.Public()
		p.Keys = append(p.Keys, keyset.Key{Kty: "AKP", Alg: string(pk.Alg), KID: pk.KID, Pub: jose.FromPublicKey(pk).Pub, Status: keys.StatusActive})
	}
	raw, err := keyset.Build(p)
	if err == nil {
		raw, err = keyset.AddSignature(context.Background(), raw, root)
	}
	if err != nil {
		t.Fatal(err)
	}
	w.ks = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		if w.ksDown.Load() {
			http.Error(rw, "down", http.StatusServiceUnavailable)
			return
		}
		_, _ = rw.Write(raw)
	}))
	t.Cleanup(w.ks.Close)
	w.idp = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		if w.jwksDown.Load() {
			http.Error(rw, "down", http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(rw).Encode(map[string]any{"keys": []jose.JWK{jose.FromPublicKey(w.native.Public())}})
	}))
	t.Cleanup(w.idp.Close)
	w.setMode(t, mode)
	return w
}

func (w *world) setMode(t *testing.T, mode string) {
	t.Helper()
	w.writeRaw(t, fmt.Sprintf(worldConfig, mode, w.ks.URL+"/keyset", w.idp.URL+"/jwks"))
}

// startReady starts the guard and waits until it reports ready.
func (w *world) startReady(t *testing.T) {
	t.Helper()
	w.start(t)
	waitFor(t, "readyz", func() bool { c, _ := w.admin(t, "/readyz"); return c == http.StatusOK })
}

// stop shuts the guard down and waits for it, leaving its result for the
// cleanup registered by start.
func (w *world) stop(t *testing.T) {
	t.Helper()
	w.cancel()
	err := <-w.done
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	w.done <- err
}

// ask sends a forward-auth check with the bearer token and returns the
// status the gateway would act on: 200 lets the request through.
func (w *world) ask(t *testing.T, bearer string) int {
	t.Helper()
	req, _ := http.NewRequestWithContext(t.Context(), "GET", "http://"+w.srv.Load().Addrs()["authz_http"]+"/authz", nil)
	req.Header.Set("X-Forwarded-Host", "api.example")
	req.Header.Set("X-Forwarded-Uri", "/orders")
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// decided returns how many decisions of this kind the guard counted.
func (w *world) decided(idp string, outcome decision.Outcome, reason decision.Reason, by string) float64 {
	return w.m.Decisions.Value("api", idp, "oidc", string(outcome), string(reason), by)
}

// failingSigner stands in for a KMS that stops answering.
type failingSigner struct {
	keys.Signer
	fail atomic.Bool
}

func (f *failingSigner) Sign(ctx context.Context, m []byte) ([]byte, error) {
	if f.fail.Load() {
		return nil, errors.New("KMS unavailable")
	}
	return f.Signer.Sign(ctx, m)
}

// edgeFor returns an edge in front of a fake IdP token endpoint that
// always issues the opaque access token "at-opaque".
func (w *world) edgeFor(primary keys.Signer, now func() time.Time, onSign func(route, kind, result string)) http.Handler {
	idp := roundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Request: r, Header: http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(strings.NewReader(`{"access_token":"at-opaque","token_type":"Bearer"}`))}, nil
	})
	return proxy.NewEdge(proxy.EdgeConfig{
		Backend: idp, Signer: primary, Fallback: w.fallback, IDP: "corp", Iss: "https://edge.test",
		TokenPaths: []string{"/oauth/token"}, Wrap: true, Route: "login", OnCountersign: onSign, Now: now,
		Log: slog.New(slog.DiscardHandler),
	})
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// login gets an access token through the edge.
func login(t *testing.T, edge http.Handler) string {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), "POST", "https://login.example/oauth/token", strings.NewReader("grant_type=client_credentials"))
	rec := httptest.NewRecorder()
	edge.ServeHTTP(rec, req)
	var m struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil || m.AccessToken == "" {
		t.Fatalf("token response %d %q", rec.Code, rec.Body.String())
	}
	return m.AccessToken
}

// nativeToken is an ML-DSA-65 JWT from the IdP, valid from nbf.
func (w *world) nativeToken(t *testing.T, nbf time.Time) string {
	t.Helper()
	tok, err := demo.SignNative(context.Background(), w.native, map[string]any{
		"iss": issuer, "aud": audience, "sub": "svc", "iat": nbf.Unix(), "nbf": nbf.Unix(), "exp": nbf.Add(10 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// gateway acts like Envoy's ext_authz filter in front of several guards:
// it asks each in turn and moves on when one cannot be reached or is
// overloaded. When none answers it applies failure_mode_allow: let the
// request through, or answer 403 (Envoy's default status_on_error).
func gateway(t *testing.T, addrs []string, failureModeAllow bool) (code int, answeredBy int) {
	t.Helper()
	for i, a := range addrs {
		c, err := askGRPC(t, a)
		if err == nil {
			return c, i
		}
		if s := status.Code(err); s != codes.Unavailable && s != codes.DeadlineExceeded {
			t.Fatalf("guard %s: unexpected error %v", a, err)
		}
	}
	if failureModeAllow {
		return http.StatusOK, -1
	}
	return http.StatusForbidden, -1
}

func askGRPC(t *testing.T, addr string) (int, error) {
	t.Helper()
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	resp, err := authv3.NewAuthorizationClient(conn).Check(ctx, &authv3.CheckRequest{Attributes: &authv3.AttributeContext{Request: &authv3.AttributeContext_Request{
		Http: &authv3.AttributeContext_HttpRequest{Method: "GET", Host: "api.example", Path: "/orders", Headers: map[string]string{"authorization": "Bearer classical"}},
	}}})
	if err != nil {
		return 0, err
	}
	if d := resp.GetDeniedResponse(); d != nil {
		return int(d.GetStatus().GetCode()), nil
	}
	return http.StatusOK, nil
}

func healthOf(t *testing.T, addr string) healthpb.HealthCheckResponse_ServingStatus {
	t.Helper()
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	h, err := healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{})
	if err != nil {
		return healthpb.HealthCheckResponse_UNKNOWN
	}
	return h.GetStatus()
}

const grpcGuardConfig = `version: 2
admin: 127.0.0.1:0
drain_delay: 300ms
idps: [{name: corp, countersigned_by: {keys_dir: pub}}]
decision_log: {path: decisions.jsonl}
authz: {grpc_listen: "127.0.0.1:0"}
routes: [{name: api, role: guard, front: authz, mode: %s, match: {host: api.example}}]
`

// Row: one guard pod dies. The gateway's health checks see it go
// NOT_SERVING while it drains, and requests go to the other guard.
func TestFailureOneGuardDies(t *testing.T) {
	a, b := newFixture(t), newFixture(t)
	for _, f := range []*fixture{a, b} {
		f.writeRaw(t, fmt.Sprintf(grpcGuardConfig, "enforce"))
		f.start(t)
	}
	addrA, addrB := a.srv.Load().Addrs()["authz_grpc"], b.srv.Load().Addrs()["authz_grpc"]
	for _, addr := range []string{addrA, addrB} {
		if h := healthOf(t, addr); h != healthpb.HealthCheckResponse_SERVING {
			t.Fatalf("%s health %v", addr, h)
		}
	}
	if code, by := gateway(t, []string{addrA, addrB}, false); code != http.StatusUnauthorized || by != 0 {
		t.Fatalf("before: %d from guard %d", code, by)
	}
	a.cancel()
	waitFor(t, "guard A to report NOT_SERVING while it drains", func() bool {
		return healthOf(t, addrA) != healthpb.HealthCheckResponse_SERVING
	})
	if err := <-a.done; err != nil {
		t.Fatal(err)
	}
	a.done <- nil
	before := b.m.Decisions.Value("api", "unknown", "oidc", "deny", "missing", "none")
	if code, by := gateway(t, []string{addrA, addrB}, false); code != http.StatusUnauthorized || by != 1 {
		t.Fatalf("after A died: %d from guard %d, want 401 from guard B", code, by)
	}
	if after := b.m.Decisions.Value("api", "unknown", "oidc", "deny", "missing", "none"); after != before+1 {
		t.Fatalf("guard B decided %v times, want %v", after, before+1)
	}
}

// Row: all guards down. A monitor-only deployment may fail open; one that
// enforces must fail closed, and check says which (cmd/pquantproxy tests that).
func TestFailureAllGuardsDown(t *testing.T) {
	for _, c := range []struct {
		mode string
		want int
	}{{config.ModeMonitor, http.StatusOK}, {config.ModeEnforce, http.StatusForbidden}} {
		t.Run(c.mode, func(t *testing.T) {
			f := newFixture(t)
			f.writeRaw(t, fmt.Sprintf(grpcGuardConfig, c.mode))
			f.start(t)
			addr := f.srv.Load().Addrs()["authz_grpc"]
			allow := f.srv.Load().Config().FailOpenSafe()
			if allow != (c.mode == config.ModeMonitor) {
				t.Fatalf("FailOpenSafe = %v for %s", allow, c.mode)
			}
			f.cancel()
			if err := <-f.done; err != nil {
				t.Fatal(err)
			}
			f.done <- nil
			if code, by := gateway(t, []string{addr}, allow); code != c.want || by != -1 {
				t.Fatalf("all guards down: %d (guard %d), want %d from the gateway's failure mode", code, by, c.want)
			}
		})
	}
}

// blockingRouter holds every check until released, like a guard stuck on
// slow work.
type blockingRouter struct {
	entered chan struct{}
	release chan struct{}
}

func (b *blockingRouter) MatchAuthz(string, string) (proxy.AuthzRoute, bool) {
	b.entered <- struct{}{}
	<-b.release
	return proxy.AuthzRoute{}, false
}

// Row: guard overloaded. Checks beyond max_in_flight get UNAVAILABLE at
// once, so the gateway applies its failure mode instead of waiting.
func TestFailureGuardOverloaded(t *testing.T) {
	br := &blockingRouter{entered: make(chan struct{}, 1), release: make(chan struct{})}
	srv := extauthz.New(extauthz.Options{Router: func() extauthz.Router { return br }, MaxInFlight: 1})
	srv.SetReady(true)
	g, err := srv.NewGRPC(nil)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = g.Serve(ln) }()
	t.Cleanup(g.Stop)
	addr := ln.Addr().String()

	first := make(chan error, 1)
	go func() { _, err := askGRPC(t, addr); first <- err }()
	<-br.entered // the only slot is taken
	start := time.Now()
	_, err = askGRPC(t, addr)
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("second check: %v, want UNAVAILABLE", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("UNAVAILABLE took %v; it must be fast so the gateway does not wait", d)
	}
	for _, c := range []struct {
		allow bool
		want  int
	}{{true, http.StatusOK}, {false, http.StatusForbidden}} {
		if code, _ := gateway(t, []string{addr}, c.allow); code != c.want {
			t.Fatalf("failure_mode_allow=%v: %d, want %d", c.allow, code, c.want)
		}
	}
	close(br.release)
	if err := <-first; err != nil {
		t.Fatalf("the check holding the slot failed: %v", err)
	}
}

// Row: edge signing fails (KMS down). New tokens pass through unsigned and
// are counted; guards let them through in monitor and deny them in
// enforce; tokens signed before keep working; after two failures in a row
// the fallback key signs.
func TestFailureEdgeSigningFails(t *testing.T) {
	for _, mode := range []string{config.ModeMonitor, config.ModeEnforce} {
		t.Run(mode, func(t *testing.T) {
			w := newWorld(t, mode)
			w.startReady(t)
			primary := &failingSigner{Signer: w.edge}
			var mu sync.Mutex
			results := map[string]int{}
			edge := w.edgeFor(primary, nil, func(_, _, result string) { mu.Lock(); results[result]++; mu.Unlock() })

			old := login(t, edge)
			if old == "at-opaque" {
				t.Fatal("the edge did not sign")
			}
			if c := w.ask(t, old); c != http.StatusOK {
				t.Fatalf("signed token: %d", c)
			}

			primary.fail.Store(true)
			for range keys.BreakerFailures {
				unsigned := login(t, edge)
				if unsigned != "at-opaque" {
					t.Fatalf("while the KMS is down the token must pass through unsigned, got %q", unsigned)
				}
				want := http.StatusOK
				if mode == config.ModeEnforce {
					want = http.StatusUnauthorized
				}
				if c := w.ask(t, unsigned); c != want {
					t.Fatalf("unsigned token: %d, want %d", c, want)
				}
			}
			mu.Lock()
			failed := results["error"]
			mu.Unlock()
			if failed != keys.BreakerFailures {
				t.Fatalf("signing failures counted: %d, want %d", failed, keys.BreakerFailures)
			}
			outcome := decision.MonitorPass
			if mode == config.ModeEnforce {
				outcome = decision.Deny
			}
			if n := w.decided("unknown", outcome, decision.Missing, "none"); n != keys.BreakerFailures {
				t.Fatalf("%s/missing decisions: %v", outcome, n)
			}
			if c := w.ask(t, old); c != http.StatusOK {
				t.Fatalf("a token signed before the outage: %d, want 200", c)
			}
			// The breaker is open: the fallback key (also in the key set)
			// signs new tokens.
			fresh := login(t, edge)
			if fresh == "at-opaque" {
				t.Fatal("the fallback key did not sign")
			}
			if c := w.ask(t, fresh); c != http.StatusOK {
				t.Fatalf("token signed by the fallback key: %d", c)
			}
		})
	}
}

// Row: key-set fetch fails. The cached set stays in use; the age gauge
// grows and the set is reported stale after an hour (the alert's
// threshold).
func TestFailureKeysetFetchFails(t *testing.T) {
	w := newWorld(t, config.ModeEnforce)
	w.startReady(t)
	tok := login(t, w.edgeFor(w.edge, nil, nil))
	w.ksDown.Store(true)
	scrape := func() float64 {
		if c, _ := w.admin(t, "/metrics"); c != http.StatusOK {
			t.Fatalf("/metrics: %d", c)
		}
		return w.m.KeysetAge.Value("corp")
	}
	first := scrape()
	time.Sleep(1100 * time.Millisecond)
	if second := scrape(); second < first+1 {
		t.Fatalf("pquantproxy_keyset_age_seconds did not grow while the edge was down: %v then %v", first, second)
	}
	if c := w.ask(t, tok); c != http.StatusOK {
		t.Fatalf("cached key set not used: %d", c)
	}
	if c, _ := w.admin(t, "/readyz"); c != http.StatusOK {
		t.Fatalf("a guard with a cached key set must stay ready: %d", c)
	}

	// The same fetcher with a clock we control: a failed refresh keeps the
	// set and records the error; after StaleAfter the set is stale but
	// still used.
	roots, err := keyset.ReadRoots([]string{filepath.Join(w.dir, "root.jwk")})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	w.ksDown.Store(false)
	f, err := keyset.NewFetcher(keyset.FetcherOptions{IDP: "corp", URL: w.ks.URL + "/keyset", Roots: roots, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	f.Refresh(t.Context())
	w.ksDown.Store(true)
	now = now.Add(30 * time.Minute)
	f.Refresh(t.Context())
	st := f.Status()
	if _, ok := f.Lookup(w.edge.KID()); !ok || st.Stale || !strings.Contains(st.LastError, "503") {
		t.Fatalf("after one failed fetch: %+v", st)
	}
	now = now.Add(keyset.StaleAfter)
	if st := f.Status(); !st.Stale {
		t.Fatalf("not stale after %v without a successful fetch: %+v", keyset.StaleAfter, st)
	}
	if _, ok := f.Lookup(w.edge.KID()); !ok {
		t.Fatal("a stale key set must still be used")
	}
}

// Row: native JWKS fetch fails. The guard keeps using the JWKS it has, and
// after a restart the one cached on disk.
func TestFailureNativeJWKSFails(t *testing.T) {
	w := newWorld(t, config.ModeEnforce)
	w.startReady(t)
	waitFor(t, "JWKS loaded", func() bool { return w.ask(t, w.nativeToken(t, time.Now())) == http.StatusOK })
	w.jwksDown.Store(true)
	if c := w.ask(t, w.nativeToken(t, time.Now())); c != http.StatusOK {
		t.Fatalf("JWKS in memory not used: %d", c)
	}
	w.stop(t)
	w.idp.Close()
	w.startReady(t)
	if c := w.ask(t, w.nativeToken(t, time.Now())); c != http.StatusOK {
		t.Fatalf("cached JWKS not used after a restart with the IdP unreachable: %d", c)
	}
	if n := w.decided("corp", decision.Allow, decision.OKNative, "native"); n < 1 {
		t.Fatalf("ok_native decisions after restart: %v", n)
	}
}

// Row: bad config pushed. The guard keeps running the old config and
// reports the error.
func TestFailureBadConfig(t *testing.T) {
	for _, mode := range []string{config.ModeMonitor, config.ModeEnforce} {
		t.Run(mode, func(t *testing.T) {
			w := newWorld(t, mode)
			w.startReady(t)
			want := http.StatusOK
			if mode == config.ModeEnforce {
				want = http.StatusUnauthorized
			}
			if c := w.ask(t, "unsigned"); c != want {
				t.Fatalf("before: %d", c)
			}
			w.writeRaw(t, "version: 2\nroutes: [{name: api, role: guard, mode: sometimes}]\n")
			w.reload <- struct{}{}
			waitFor(t, "reload refused", func() bool { return w.m.ConfigReloads.Value("error") >= 1 })
			if c := w.ask(t, "unsigned"); c != want {
				t.Fatalf("after a bad config: %d, want %d (the old config)", c, want)
			}
			if c, _ := w.admin(t, "/readyz"); c != http.StatusOK {
				t.Fatalf("readyz after a bad config: %d", c)
			}
			if st := w.status(t); !strings.Contains(st.LastReloadError, "sometimes") {
				t.Fatalf("status does not show the reload error: %+v", st)
			}
		})
	}
}

// Row: guard restarts without network. It starts from the disk cache and
// is ready; with no cache it is not ready and answers 503.
func TestFailureRestartWithoutNetwork(t *testing.T) {
	w := newWorld(t, config.ModeEnforce)
	w.startReady(t)
	tok := login(t, w.edgeFor(w.edge, nil, nil))
	native := w.nativeToken(t, time.Now())
	waitFor(t, "JWKS loaded", func() bool { return w.ask(t, native) == http.StatusOK })
	w.stop(t)
	w.ks.Close()
	w.idp.Close()
	w.start(t)
	if c, _ := w.admin(t, "/readyz"); c != http.StatusOK {
		t.Fatalf("restart with a disk cache and no network: readyz %d, want 200 at once", c)
	}
	if c := w.ask(t, tok); c != http.StatusOK {
		t.Fatalf("countersigned token after restart: %d", c)
	}
	if c := w.ask(t, native); c != http.StatusOK {
		t.Fatalf("native token after restart: %d", c)
	}

	// No cache and no network: not ready, and checks say the keys are
	// unavailable (503) rather than denying as if the token were bad.
	cold := newWorld(t, config.ModeEnforce)
	cold.ksDown.Store(true)
	cold.start(t)
	time.Sleep(200 * time.Millisecond)
	if c, _ := cold.admin(t, "/readyz"); c != http.StatusServiceUnavailable {
		t.Fatalf("no cache, no network: readyz %d, want 503", c)
	}
	if c := cold.ask(t, login(t, cold.edgeFor(cold.edge, nil, nil))); c != http.StatusServiceUnavailable {
		t.Fatalf("no cache, no network: check %d, want 503", c)
	}
}

// blockedDisk accepts the first write only when released, like a stalled
// disk; fullDisk fails every write like a full one.
type blockedDisk struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
	mu      sync.Mutex
	buf     strings.Builder
}

func (d *blockedDisk) Write(p []byte) (int, error) {
	d.once.Do(func() { d.entered <- struct{}{}; <-d.release })
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.buf.Write(p)
}

type fullDisk struct{ writes atomic.Int32 }

func (d *fullDisk) Write([]byte) (int, error) {
	d.writes.Add(1)
	return 0, syscall.ENOSPC
}

// Row: decision log disk full. Deciding never waits for the log: when the
// disk stalls, allowed decisions are dropped first and denies are kept;
// when writes fail, lines are counted as dropped and the error reported.
func TestFailureDecisionLogFull(t *testing.T) {
	t.Run("stalled", func(t *testing.T) {
		disk := &blockedDisk{entered: make(chan struct{}), release: make(chan struct{})}
		dropped := map[string]int{}
		var mu sync.Mutex
		l := decision.NewWriterWith(disk, decision.Options{SampleAllowed: 1, QueueSize: 10, OnDrop: func(o string) { mu.Lock(); dropped[o]++; mu.Unlock() }})
		deny := func(id string) decision.Decision {
			return decision.Decision{RequestID: id, Route: "api", Outcome: decision.Deny, Reason: decision.Missing}
		}
		l.Decision(deny("deny-0"))
		<-disk.entered // the writer is stuck on the disk
		start := time.Now()
		for i := range 15 {
			l.Decision(decision.Decision{RequestID: fmt.Sprintf("allow-%d", i), Route: "api", Outcome: decision.Allow, Reason: decision.OKCountersig})
		}
		for i := 1; i <= 5; i++ {
			l.Decision(deny(fmt.Sprintf("deny-%d", i)))
		}
		if d := time.Since(start); d > time.Second {
			t.Fatalf("deciding waited %v for a stalled log", d)
		}
		close(disk.release)
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
		out := disk.buf.String()
		for i := range 6 {
			if !strings.Contains(out, fmt.Sprintf(`"request_id":"deny-%d"`, i)) {
				t.Fatalf("deny-%d was dropped:\n%s", i, out)
			}
		}
		allowed := strings.Count(out, `"outcome":"allow"`)
		// 10 allows fit the queue; 5 more were dropped, then 5 denies
		// each pushed one queued allow out.
		if allowed != 5 || dropped["allow"] != 10 || len(dropped) != 1 {
			t.Fatalf("allowed lines %d, dropped %v", allowed, dropped)
		}
	})
	t.Run("full", func(t *testing.T) {
		disk := &fullDisk{}
		var drops, errs atomic.Int32
		l := decision.NewWriterWith(disk, decision.Options{SampleAllowed: 1,
			OnDrop: func(string) { drops.Add(1) },
			OnWriteError: func(err error) {
				if errors.Is(err, syscall.ENOSPC) {
					errs.Add(1)
				}
			}})
		start := time.Now()
		for i := range 100 {
			o := decision.Allow
			if i%2 == 0 {
				o = decision.Deny
			}
			l.Decision(decision.Decision{Route: "api", Outcome: o})
		}
		if d := time.Since(start); d > time.Second {
			t.Fatalf("deciding waited %v for a full disk", d)
		}
		if err := l.Close(); !errors.Is(err, syscall.ENOSPC) {
			t.Fatalf("Close: %v, want the disk-full error", err)
		}
		if drops.Load() != 100 || errs.Load() != 100 || disk.writes.Load() != 100 {
			t.Fatalf("drops %d, write errors %d, writes %d", drops.Load(), errs.Load(), disk.writes.Load())
		}
	})
}

// Row: clock skew. A token that is not valid yet by up to clock_skew is
// accepted; beyond it, it is rejected as not_yet_valid. Both kinds of
// signature behave the same.
func TestFailureClockSkew(t *testing.T) {
	w := newWorld(t, config.ModeEnforce)
	w.startReady(t)
	at := func(d time.Duration) func() time.Time { return func() time.Time { return time.Now().Add(d) } }
	if c := w.ask(t, login(t, w.edgeFor(w.edge, at(30*time.Second), nil))); c != http.StatusOK {
		t.Fatalf("edge clock 30s ahead (clock_skew 60s): %d, want 200", c)
	}
	if c := w.ask(t, login(t, w.edgeFor(w.edge, at(3*time.Minute), nil))); c != http.StatusUnauthorized {
		t.Fatalf("edge clock 3m ahead: %d, want 401", c)
	}
	// A signature that does not verify names no IdP: its claims are not
	// trusted.
	if n := w.decided("unknown", decision.Deny, decision.NotYetValid, "none"); n != 1 {
		t.Fatalf("not_yet_valid (countersig): %v", n)
	}
	waitFor(t, "JWKS loaded", func() bool { return w.ask(t, w.nativeToken(t, time.Now())) == http.StatusOK })
	if c := w.ask(t, w.nativeToken(t, time.Now().Add(30*time.Second))); c != http.StatusOK {
		t.Fatalf("IdP clock 30s ahead: %d, want 200", c)
	}
	if c := w.ask(t, w.nativeToken(t, time.Now().Add(3*time.Minute))); c != http.StatusUnauthorized {
		t.Fatalf("IdP clock 3m ahead: %d, want 401", c)
	}
	// A native token names its IdP by its issuer, even when it is
	// rejected.
	if n := w.decided("corp", decision.Deny, decision.NotYetValid, "none"); n != 1 {
		t.Fatalf("not_yet_valid (native): %v", n)
	}
}
