package keyset

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/keys/local"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// serve publishes whatever doc() returns, with an ETag of its seq.
func serve(t *testing.T, doc func() *Set) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		s := doc()
		if s == nil {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		etag := fmt.Sprintf("%q", fmt.Sprint(s.Payload.Seq))
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", etag)
		_, _ = w.Write(s.Raw)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func load(t *testing.T, dir string) *local.Store {
	t.Helper()
	st, err := local.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// TestStagedRotation: stage next → guards see it → promote → old tokens
// still verify until max_ttl → retired key removed.
func TestStagedRotation(t *testing.T) {
	a, _ := roots(t)
	dir := t.TempDir()
	clk := &clock{t: time.Unix(1_800_000_000, 0)}
	const maxTTL = time.Hour
	k1, err := local.Generate(dir, keys.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	pub := &Publisher{Source: load(t, dir), Root: a, Issuer: "https://edge.test", IDP: "okta",
		Validity: 168 * time.Hour, MaxTTL: maxTTL, SeqDir: dir, Now: clk.Now}
	ctx := context.Background()
	if _, err := pub.Publish(ctx); err != nil {
		t.Fatal(err)
	}
	srv, _ := serve(t, pub.Current)
	var results []string
	g, err := NewFetcher(FetcherOptions{IDP: "okta", URL: srv.URL, Roots: []keys.PublicKey{a.Public()}, Now: clk.Now,
		OnFetch: func(_, r string) { results = append(results, r) }})
	if err != nil {
		t.Fatal(err)
	}
	has := func(kid string) bool { _, ok := g.Lookup(kid); return ok }
	g.Refresh(ctx)
	if !has(k1) {
		t.Fatal("guard does not have the first key")
	}

	// 1. Stage: published as next before it signs anything.
	k2, err := local.Stage(dir, "", clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	pub.Source = load(t, dir)
	seqBefore := pub.Current().Payload.Seq
	if _, err := pub.Publish(ctx); err != nil {
		t.Fatal(err)
	}
	if pub.Current().Payload.Seq <= seqBefore {
		t.Fatal("seq did not grow after a key change")
	}
	g.Refresh(ctx)
	if !has(k1) || !has(k2) {
		t.Fatal("guard does not see the staged key")
	}

	// 2. Promote once max_ttl has passed since staging.
	clk.Add(maxTTL)
	if _, _, err := local.Promote(dir, maxTTL, clk.Now(), false); err != nil {
		t.Fatal(err)
	}
	pub.Source = load(t, dir)
	if _, err := pub.Publish(ctx); err != nil {
		t.Fatal(err)
	}
	g.Refresh(ctx)
	if pk, ok := g.Lookup(k1); !ok || pk.Status != StatusRetired {
		t.Fatalf("old key must still verify after promotion: %+v %v", pk, ok)
	}
	if pk, _ := g.Lookup(k2); pk.Status != StatusActive {
		t.Fatalf("new key status %q", pk.Status)
	}

	// 3. After max_ttl the retired key is dropped.
	clk.Add(maxTTL)
	if _, err := pub.Publish(ctx); err != nil {
		t.Fatal(err)
	}
	g.Refresh(ctx)
	if has(k1) || !has(k2) {
		t.Fatal("retired key not removed after max_ttl")
	}
	for _, r := range results {
		if r != "ok" {
			t.Fatalf("fetch results %v", results)
		}
	}
}

func TestPublisherResign(t *testing.T) {
	a, _ := roots(t)
	dir := t.TempDir()
	if _, err := local.Generate(dir, keys.MLDSA65); err != nil {
		t.Fatal(err)
	}
	clk := &clock{t: time.Unix(1_800_000_000, 0)}
	p := &Publisher{Source: load(t, dir), Root: a, IDP: "okta", Validity: 10 * time.Hour, SeqDir: dir, Now: clk.Now}
	ctx := context.Background()
	s1, err := p.Publish(ctx)
	if err != nil {
		t.Fatal(err)
	}
	clk.Add(4 * time.Hour)
	if s, _ := p.Publish(ctx); s != s1 {
		t.Fatal("re-signed before half validity with no key change")
	}
	clk.Add(time.Hour)
	s2, err := p.Publish(ctx)
	if err != nil || s2 == s1 || s2.Payload.Seq <= s1.Payload.Seq {
		t.Fatal("not re-signed at half validity")
	}
	// The seq survives a restart (a new publisher), even with the clock
	// set back.
	clk.Add(-24 * time.Hour)
	p2 := &Publisher{Source: load(t, dir), Root: a, IDP: "okta", SeqDir: dir, Now: clk.Now}
	s3, err := p2.Publish(ctx)
	if err != nil || s3.Payload.Seq != s2.Payload.Seq+1 {
		t.Fatalf("seq after restart: %d, want %d (%v)", s3.Payload.Seq, s2.Payload.Seq+1, err)
	}
	// Run re-checks on its own and stops with the context.
	rctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { p2.Run(rctx, time.Millisecond); close(done) }()
	time.Sleep(10 * time.Millisecond)
	cancel()
	<-done
	// No seq folder: seq is the clock, and an unwritable folder only warns.
	p3 := &Publisher{Source: load(t, dir), Root: a, IDP: "okta", Now: clk.Now}
	if s, err := p3.Publish(ctx); err != nil || s.Payload.Seq != 1_800_000_000-24*3600+5*3600 {
		t.Fatalf("clock seq: %v", err)
	}
	p4 := &Publisher{Source: load(t, dir), Root: a, IDP: "okta", Now: clk.Now, SeqDir: filepath.Join(dir, "missing")}
	if _, err := p4.Publish(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestFetcher(t *testing.T) {
	a, b := roots(t)
	pin := []keys.PublicKey{a.Public()}
	cache := t.TempDir()
	var mu sync.Mutex
	cur, _ := Parse(signed(t, payload(10, edgeKey(t, StatusActive)), a), false)
	first := cur
	srv, hits := serve(t, func() *Set { mu.Lock(); defer mu.Unlock(); return cur })
	set := func(s *Set) { mu.Lock(); cur = s; mu.Unlock() }
	var results []string
	var loaded []uint64
	f, err := NewFetcher(FetcherOptions{IDP: "okta", URL: srv.URL, Roots: pin, CacheDir: cache,
		OnFetch: func(_, r string) { results = append(results, r) },
		OnLoad:  func(s *Set) { loaded = append(loaded, s.Payload.Seq) }})
	if err != nil {
		t.Fatal(err)
	}
	if f.Loaded() || f.Keys() != nil {
		t.Fatal("loaded before any fetch")
	}
	ctx := context.Background()
	f.Refresh(ctx)
	f.Refresh(ctx) // 304
	if !f.Loaded() || f.Status().Seq != 10 || hits.Load() != 2 {
		t.Fatalf("%+v", f.Status())
	}
	// Rollback, bad root and errors keep the set in use.
	old, _ := Parse(signed(t, payload(9, edgeKey(t, StatusActive)), a), false)
	set(old)
	f.Refresh(ctx)
	other, _ := Parse(signed(t, payload(11, edgeKey(t, StatusActive)), b), false)
	set(other)
	f.Refresh(ctx)
	if f.Status().Seq != 10 || !strings.Contains(f.Status().LastError, "no pinned root") {
		t.Fatalf("%+v", f.Status())
	}
	want := []string{"ok", "ok", "rollback", "rejected_signature"}
	if fmt.Sprint(results) != fmt.Sprint(want) {
		t.Fatalf("results %v, want %v", results, want)
	}
	// Only a newly used sequence number counts as a load.
	newer, _ := Parse(signed(t, payload(12, edgeKey(t, StatusActive)), a), false)
	set(newer)
	f.Refresh(ctx)
	f.Refresh(ctx)
	if fmt.Sprint(loaded) != "[10 12]" {
		t.Fatalf("loads %v", loaded)
	}
	// A restart with no network loads the cache, including its seq.
	var cacheLoads []uint64
	f2, err := NewFetcher(FetcherOptions{IDP: "okta", URL: "http://127.0.0.1:1/keyset", Roots: pin, CacheDir: cache,
		OnLoad: func(s *Set) { cacheLoads = append(cacheLoads, s.Payload.Seq) }})
	if err != nil {
		t.Fatal(err)
	}
	f2.Refresh(ctx)
	if !f2.Loaded() || f2.Status().Seq != 12 || f2.Status().LastError == "" || fmt.Sprint(cacheLoads) != "[12]" {
		t.Fatalf("cache: %+v, loads %v", f2.Status(), cacheLoads)
	}
	// A cache signed by another root is ignored.
	_ = os.WriteFile(filepath.Join(cache, "okta.keyset.json"), other.Raw, 0o600)
	f3, _ := NewFetcher(FetcherOptions{IDP: "okta", URL: srv.URL, Roots: pin, CacheDir: cache})
	if f3.Loaded() {
		t.Fatal("cache with a bad signature loaded")
	}
	// Start polls in the background and stops with the context.
	set(first)
	sctx, cancel := context.WithCancel(ctx)
	f3.o.Interval = time.Millisecond
	f3.Start(sctx)
	deadline := time.Now().Add(5 * time.Second)
	for !f3.Loaded() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if !f3.Loaded() {
		t.Fatal("Start did not fetch")
	}
}

// TestFetcherRetriesFirstFetchSoon: a guard that starts before its edge
// must not wait a whole poll interval for its first key set.
func TestFetcherRetriesFirstFetchSoon(t *testing.T) {
	a, _ := roots(t)
	s, _ := Parse(signed(t, payload(10, edgeKey(t, StatusActive)), a), false)
	var up atomic.Bool
	srv, _ := serve(t, func() *Set {
		if !up.Load() {
			return nil
		}
		return s
	})
	f, err := NewFetcher(FetcherOptions{IDP: "okta", URL: srv.URL, Roots: []keys.PublicKey{a.Public()}, Interval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.Start(ctx)
	time.Sleep(100 * time.Millisecond)
	if f.Loaded() {
		t.Fatal("loaded while the edge was down")
	}
	up.Store(true)
	deadline := time.Now().Add(5 * time.Second)
	for !f.Loaded() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !f.Loaded() {
		t.Fatal("first key set not fetched within 5s although the interval is 1h")
	}
}

func TestFetcherRefuses(t *testing.T) {
	a, _ := roots(t)
	pin := []keys.PublicKey{a.Public()}
	if _, err := NewFetcher(FetcherOptions{IDP: "okta", URL: "http://edge.example.com/keyset", Roots: pin}); err == nil {
		t.Fatal("plain http to a remote host accepted")
	}
	if _, err := NewFetcher(FetcherOptions{IDP: "okta", URL: "https://edge.example.com/keyset"}); err == nil {
		t.Fatal("no roots accepted")
	}
	if _, err := NewFetcher(FetcherOptions{IDP: "okta", URL: "https://edge.example.com/keyset", Roots: pin, CA: "/nonexistent"}); err == nil {
		t.Fatal("missing CA accepted")
	}
	redirect := httptest.NewServer(http.RedirectHandler("http://127.0.0.1:1/", http.StatusFound))
	defer redirect.Close()
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(make([]byte, MaxSize+10))
	}))
	defer big.Close()
	notFound := httptest.NewServer(http.NotFoundHandler())
	defer notFound.Close()
	for name, u := range map[string]string{"redirect": redirect.URL, "too large": big.URL, "404": notFound.URL} {
		f, err := NewFetcher(FetcherOptions{IDP: "okta", URL: u, Roots: pin})
		if err != nil {
			t.Fatal(err)
		}
		f.Refresh(context.Background())
		if f.Loaded() || f.Status().LastError == "" {
			t.Errorf("%s: %+v", name, f.Status())
		}
	}
}

func TestRootFiles(t *testing.T) {
	a, _ := roots(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "root.pub")
	if err := WriteRootPublic(p, a.Public()); err != nil {
		t.Fatal(err)
	}
	got, err := ReadRoots([]string{p})
	if err != nil || got[0].KID != a.KID() {
		t.Fatalf("%v %v", got, err)
	}
	ml := edgeKey(t, "")
	_ = os.WriteFile(filepath.Join(dir, "junk.pub"), []byte("hello"), 0o600)
	for _, f := range []string{"junk.pub", "missing.pub"} {
		if _, err := ReadRoot(filepath.Join(dir, f)); err == nil {
			t.Errorf("%s accepted as a root", f)
		}
	}
	// A static (offline-signed) key set.
	raw := signed(t, payload(1, edgeKey(t, StatusActive)), a)
	sp := filepath.Join(dir, "keyset.json")
	_ = os.WriteFile(sp, raw, 0o600)
	if s, err := LoadStatic(sp, got); err != nil || s.Set.Payload.Seq != 1 {
		t.Fatal(err)
	}
	if _, err := LoadStatic(sp, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadStatic(sp, []keys.PublicKey{ml}); err == nil {
		t.Fatal("static set accepted with the wrong root")
	}
	if _, err := LoadStatic(filepath.Join(dir, "none.json"), nil); err == nil {
		t.Fatal("missing file accepted")
	}
}

// TestFirstKeysetMustBeCurrent: a guard with no key set has no sequence
// number to compare with, so whoever controls the key set URL could hand
// it an old signed set that still lists a key removed since. An expired
// set is therefore refused as the first one, and kept once in use.
func TestFirstKeysetMustBeCurrent(t *testing.T) {
	a, _ := roots(t)
	old, _ := Parse(signed(t, payload(10, edgeKey(t, StatusActive)), a), false)
	clk := &clock{t: old.ExpiresAt().Add(time.Hour)}
	srv, _ := serve(t, func() *Set { return old })
	var results []string
	opts := FetcherOptions{IDP: "okta", URL: srv.URL, Roots: []keys.PublicKey{a.Public()}, Now: clk.Now, CacheDir: t.TempDir(),
		OnFetch: func(_, r string) { results = append(results, r) }}
	fresh, err := NewFetcher(opts)
	if err != nil {
		t.Fatal(err)
	}
	fresh.Refresh(context.Background())
	if fresh.Loaded() || results[0] != "rollback" || !strings.Contains(fresh.Status().LastError, "expired") {
		t.Fatalf("a new guard took an expired key set: loaded=%v %v %q", fresh.Loaded(), results, fresh.Status().LastError)
	}

	// A guard that loaded the set while it was current keeps it after it
	// expires, across refreshes and a restart.
	clk.t = old.IssuedAt().Add(time.Minute)
	running, _ := NewFetcher(opts)
	running.Refresh(context.Background())
	clk.t = old.ExpiresAt().Add(time.Hour)
	running.Refresh(context.Background())
	if !running.Loaded() || !running.Status().Expired {
		t.Fatalf("a running guard dropped its expired key set: %+v", running.Status())
	}
	if restarted, _ := NewFetcher(opts); !restarted.Loaded() {
		t.Fatal("a restarted guard did not load its cached key set")
	}
}

// The key set is fetched over TLS 1.3 only: the edge that serves it never
// speaks anything older.
func TestKeysetFetchNeedsTLS13(t *testing.T) {
	for _, tc := range []struct {
		max  uint16
		good bool
	}{{tls.VersionTLS12, false}, {tls.VersionTLS13, true}} {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
		srv.TLS = &tls.Config{MaxVersion: tc.max, MinVersion: tls.VersionTLS12} //nolint:gosec // a deliberately old server, to prove it is refused
		srv.StartTLS()
		ca := filepath.Join(t.TempDir(), "ca.pem")
		if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := newClient(ca)
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
		resp, err := c.Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		srv.Close()
		if tc.good && err != nil {
			t.Fatalf("TLS 1.3 refused: %v", err)
		}
		if !tc.good && (err == nil || !strings.Contains(err.Error(), "protocol version")) {
			t.Fatalf("a TLS 1.2 server was accepted: %v", err)
		}
	}
}
