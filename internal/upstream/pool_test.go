package upstream

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func get(t *testing.T, p *Pool, method, body string) (*http.Response, error) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, _ := http.NewRequestWithContext(context.Background(), method, "http://upstream.invalid/x", rd)
	return p.RoundTrip(req)
}

func TestFailoverToLiveTarget(t *testing.T) {
	var hits atomic.Int32
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		b, _ := io.ReadAll(r.Body)
		_, _ = w.Write(b)
	}))
	defer live.Close()
	p, _ := New([]string{"http://127.0.0.1:1", live.URL, "http://127.0.0.1:2"}, Options{})
	for i := 0; i < 6; i++ {
		// POST with a body: safe to retry because the dead target never
		// accepted the connection, and the body is replayed intact.
		resp, err := get(t, p, "POST", "payload")
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if string(b) != "payload" {
			t.Fatalf("request %d: body %q", i, b)
		}
	}
	if up, total := p.Health(); up != 1 || total != 3 {
		t.Fatalf("health = %d/%d, want 1/3", up, total)
	}
	if hits.Load() != 6 {
		t.Fatalf("live target saw %d requests, want 6", hits.Load())
	}
}

func TestPostIsNotRepeatedAfterItWasSent(t *testing.T) {
	var a, b atomic.Int32
	// First target accepts the request, then drops the connection.
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		a.Add(1)
		c, _, _ := w.(http.Hijacker).Hijack()
		_ = c.Close()
	}))
	defer bad.Close()
	good := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { b.Add(1) }))
	defer good.Close()

	p, _ := New([]string{bad.URL}, Options{})
	p.targets = append(p.targets, &target{scheme: "http", host: strings.TrimPrefix(good.URL, "http://")})
	p.next.Store(^uint32(0)) // next request starts at target 0

	if resp, err := get(t, p, "POST", "create-user"); err == nil {
		_ = resp.Body.Close()
		t.Fatal("want an error: a POST that may have been processed must not be sent twice")
	}
	if b.Load() != 0 {
		t.Fatal("POST was replayed on a second target")
	}
	// A GET is safe to repeat, so it fails over.
	p.next.Store(^uint32(0))
	resp, err := get(t, p, "GET", "")
	if err != nil {
		t.Fatalf("GET should fail over: %v", err)
	}
	_ = resp.Body.Close()
	if b.Load() != 1 {
		t.Fatalf("good target saw %d GETs, want 1", b.Load())
	}
}

func TestHealthCheckBringsTargetBack(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	p, _ := New([]string{srv.URL}, Options{HealthInterval: 20 * time.Millisecond, HealthPath: "/healthz"})
	p.targets[0].down.Store(true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p.Start(ctx)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if up, _ := p.Health(); up == 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("target was not marked healthy again")
}
