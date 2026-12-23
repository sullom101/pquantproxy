package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/config"
	"github.com/sullom101/pquantproxy/internal/countersign"
	"github.com/sullom101/pquantproxy/internal/decision"
	"github.com/sullom101/pquantproxy/internal/jose"
	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/policy"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// tokenIDP answers every request with a token response and records the
// last request it saw.
func tokenIDP(last *http.Request) rtFunc {
	return func(r *http.Request) (*http.Response, error) {
		*last = *r
		return &http.Response{
			StatusCode: 200, Request: r,
			Header: http.Header{"Content-Type": {"application/json"}},
			Body:   io.NopCloser(strings.NewReader(`{"access_token":"at-123","token_type":"Bearer"}`)),
		}, nil
	}
}

type flaky struct {
	keys.Signer
	mu   sync.Mutex
	fail bool
}

func (f *flaky) Sign(ctx context.Context, m []byte) ([]byte, error) {
	f.mu.Lock()
	fail := f.fail
	f.mu.Unlock()
	if fail {
		return nil, errors.New("signing service unavailable")
	}
	return f.Signer.Sign(ctx, m)
}

type counts struct {
	mu sync.Mutex
	m  map[string]int
}

func (c *counts) add(route, kind, result string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]int{}
	}
	c.m[route+"/"+kind+"/"+result]++
}

func (c *counts) get(k string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.m[k]
}

func soft(t testing.TB, alg keys.Algorithm) *keys.SoftSigner {
	t.Helper()
	priv, _ := keys.GeneratePrivate(alg)
	s, err := keys.NewSoftSigner(alg, priv, keys.BackendLocal)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func edgeToken(t *testing.T, h http.Handler) map[string]any {
	t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), "POST", "https://login.test/oauth/token", strings.NewReader("grant_type=client_credentials"))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("%d %q", rec.Code, rec.Body.String())
	}
	return m
}

func TestEdgeSignFailureAndFallback(t *testing.T) {
	var last http.Request
	primary := &flaky{Signer: soft(t, keys.MLDSA65)}
	fallback := soft(t, keys.MLDSA65)
	var c counts
	h := NewEdge(EdgeConfig{
		Backend: tokenIDP(&last), Signer: primary, Fallback: fallback, IDP: "okta", Iss: "https://login.test",
		TokenPaths: []string{"/oauth/token"}, Wrap: true, Route: "login", OnCountersign: c.add,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	kidOf := func(m map[string]any) string {
		at, _ := m["access_token"].(string)
		_, jws, err := countersign.Unwrap(at)
		if err != nil {
			return ""
		}
		var hdr struct{ Kid string }
		b, _ := jsonPart(jws, 0)
		_ = json.Unmarshal(b, &hdr)
		return hdr.Kid
	}
	if kid := kidOf(edgeToken(t, h)); kid != primary.KID() {
		t.Fatalf("signed with %q, want the primary", kid)
	}
	primary.mu.Lock()
	primary.fail = true
	primary.mu.Unlock()
	// Signing fails: the IdP's response passes through unsigned.
	for range keys.BreakerFailures {
		if m := edgeToken(t, h); m["access_token"] != "at-123" {
			t.Fatalf("failed signing should pass the token through unchanged: %v", m)
		}
	}
	if n := c.get("login/access_token/error"); n != keys.BreakerFailures {
		t.Fatalf("error count %d", n)
	}
	// Two failures in a row: the fallback key signs.
	if kid := kidOf(edgeToken(t, h)); kid != fallback.KID() {
		t.Fatalf("signed with %q, want the fallback", kid)
	}
	if n := c.get("login/access_token/ok"); n != 2 {
		t.Fatalf("ok count %d", n)
	}
}

func TestEgressSCIM(t *testing.T) {
	s := soft(t, keys.MLDSA65)
	now := time.Unix(1_800_000_000, 0)
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	var seen []string
	backend := rtFunc(func(r *http.Request) (*http.Response, error) {
		seen = append(seen, r.Header.Get(HeaderCountersig))
		return &http.Response{StatusCode: 204, Request: r, Body: http.NoBody, Header: http.Header{}}, nil
	})
	var c counts
	h := NewEgress(EgressConfig{Backend: backend, Signer: s, IDP: "scim-sync", TTL: 10 * time.Minute,
		Route: "out", OnCountersign: c.add, Now: clock, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	send := func() {
		req := httptest.NewRequestWithContext(context.Background(), "POST", "http://127.0.0.1/scim/v2/Users", nil)
		req.Header.Set("Authorization", "Bearer scim-secret")
		h.ServeHTTP(httptest.NewRecorder(), req)
	}
	send()
	set, _ := keys.NewSet(s.Public())
	res, err := countersign.Verify(set, []byte("scim-secret"), seen[0], countersign.Expect{Now: now, Algs: keys.Algorithms()})
	if err != nil || res.Use != countersign.UseSCIM || res.IDP != "scim-sync" {
		t.Fatalf("%+v %v", res, err)
	}
	// Reused until 80% of the lifetime, then renewed.
	mu.Lock()
	now = now.Add(8*time.Minute - time.Second)
	mu.Unlock()
	send()
	mu.Lock()
	now = now.Add(time.Second)
	mu.Unlock()
	send()
	if seen[1] != seen[0] || seen[2] == seen[0] {
		t.Fatal("cache did not renew at 80% of egress_ttl")
	}
	if c.get("out/scim/ok") != 2 {
		t.Fatalf("%v", c.m)
	}
}

func TestSLHDSAOnlyWhenListed(t *testing.T) {
	slh := soft(t, keys.SLHDSASHAKE128s)
	set, _ := keys.NewSet(slh.Public())
	now := time.Now()
	tok := []byte("scim-secret")
	cs, err := countersign.Sign(context.Background(), slh, tok, countersign.Claims{Use: countersign.UseSCIM, IAT: now.Unix(), Exp: now.Add(time.Minute).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(cs); n < 10_000 || n > 11_500 {
		t.Fatalf("SLH-DSA-SHAKE-128s header is %d bytes; docs say about 10.6 KB", n)
	}
	check := func(algs []keys.Algorithm) decision.Reason {
		g := NewGuardCore(GuardOptions{
			Verifier: set, Algs: algs, KeyOwners: OwnerMap(map[string][]string{slh.KID(): {"scim-sync"}}),
			Policy: policy.NewFromRules(policy.Rule{Name: "r", Mode: config.ModeEnforce, Accept: []string{config.AcceptCountersig}}),
		})
		return g.Check(context.Background(), GuardRequest{Method: "POST", Path: "/scim/v2/Users",
			Header: hdr("Authorization", "Bearer "+string(tok), HeaderCountersig, cs)}).Decision.Reason
	}
	if r := check([]keys.Algorithm{keys.MLDSA44, keys.MLDSA65, keys.MLDSA87}); r != decision.AlgNotAllowed {
		t.Fatalf("default algorithms: %s", r)
	}
	if r := check([]keys.Algorithm{keys.MLDSA65, keys.SLHDSASHAKE128s}); r != decision.OKCountersig {
		t.Fatalf("listed: %s", r)
	}
}

// jsonPart decodes part i of a compact JWS.
func jsonPart(jws string, i int) ([]byte, error) {
	return jose.DecodeB64URL(strings.Split(jws, ".")[i])
}

func TestNoIDPClaimUsesSingleOwner(t *testing.T) {
	s := soft(t, keys.MLDSA65)
	set, _ := keys.NewSet(s.Public())
	now := time.Now()
	tok := []byte("scim-secret")
	cs, _ := countersign.Sign(context.Background(), s, tok, countersign.Claims{Use: countersign.UseSCIM, IAT: now.Unix(), Exp: now.Add(time.Minute).Unix()})
	check := func(owners []string) decision.Decision {
		g := NewGuardCore(GuardOptions{
			Verifier: set, KeyOwners: OwnerMap(map[string][]string{s.KID(): owners}),
			Policy: policy.NewFromRules(policy.Rule{Name: "r", Mode: config.ModeEnforce, Accept: []string{config.AcceptCountersig}}),
		})
		return g.Check(context.Background(), GuardRequest{Method: "POST", Path: "/scim/v2/Users",
			Header: hdr("Authorization", "Bearer "+string(tok), HeaderCountersig, cs)}).Decision
	}
	if d := check([]string{"scim-sync"}); d.Outcome != decision.Allow || d.IDP != "scim-sync" {
		t.Fatalf("one owner: %+v", d)
	}
	if d := check([]string{"a", "b"}); d.Reason != decision.UnknownKID {
		t.Fatalf("two owners, no idp claim: %+v", d)
	}
}

// gateSigner counts signatures and holds each one until release is closed,
// reporting how many are in progress at once.
type gateSigner struct {
	keys.Signer
	release  chan struct{}
	mu       sync.Mutex
	signs    int
	inFlight int
	most     int
}

func (g *gateSigner) Sign(ctx context.Context, m []byte) ([]byte, error) {
	g.mu.Lock()
	g.signs++
	g.inFlight++
	g.most = max(g.most, g.inFlight)
	g.mu.Unlock()
	<-g.release
	g.mu.Lock()
	g.inFlight--
	g.mu.Unlock()
	return g.Signer.Sign(ctx, m)
}

func (g *gateSigner) state() (signs, most int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.signs, g.most
}

// A slow signature for one token does not hold up requests with other
// tokens, and requests with the same token share one signature.
func TestEgressSignsTokensInParallel(t *testing.T) {
	g := &gateSigner{Signer: soft(t, keys.MLDSA65), release: make(chan struct{})}
	backend := rtFunc(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get(HeaderCountersig) == "" {
			t.Error("a request was forwarded without a countersignature")
		}
		return &http.Response{StatusCode: 204, Request: r, Body: http.NoBody, Header: http.Header{}}, nil
	})
	h := NewEgress(EgressConfig{Backend: backend, Signer: g, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	const tokens, perToken = 4, 3
	var wg sync.WaitGroup
	for i := range tokens * perToken {
		wg.Go(func() {
			req := httptest.NewRequestWithContext(context.Background(), "POST", "http://127.0.0.1/scim/v2/Users", nil)
			req.Header.Set("Authorization", "Bearer token-"+strconv.Itoa(i%tokens))
			h.ServeHTTP(httptest.NewRecorder(), req)
		})
	}
	// All four tokens are being signed at once while the signer is held.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, most := g.state(); most == tokens {
			break
		}
		if time.Now().After(deadline) {
			_, most := g.state()
			close(g.release)
			t.Fatalf("%d signatures ran at once, want %d: signing is serialized", most, tokens)
		}
		time.Sleep(5 * time.Millisecond)
	}
	close(g.release)
	wg.Wait()
	if signs, _ := g.state(); signs != tokens {
		t.Fatalf("%d signatures for %d tokens: requests with the same token did not share one", signs, tokens)
	}
}
