package forward

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/config"
	"github.com/sullom101/pquantproxy/internal/countersign"
	"github.com/sullom101/pquantproxy/internal/decision"
	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/policy"
	"github.com/sullom101/pquantproxy/internal/proxy"
)

type routes map[string]proxy.AuthzRoute

func (r routes) MatchAuthz(host, path string) (proxy.AuthzRoute, bool) {
	for p, rt := range r {
		if host == "api.example" && strings.HasPrefix(path, p) {
			return rt, true
		}
	}
	return proxy.AuthzRoute{}, false
}

type fixture struct {
	h      http.Handler
	signer *keys.SoftSigner
	got    []decision.Decision
}

func newFixture(t testing.TB) *fixture {
	t.Helper()
	priv, _ := keys.GeneratePrivate(keys.MLDSA44)
	signer, err := keys.NewSoftSigner(keys.MLDSA44, priv, keys.BackendLocal)
	if err != nil {
		t.Fatal(err)
	}
	set, _ := keys.NewSet(signer.Public())
	f := &fixture{signer: signer}
	both := []string{config.AcceptCountersig, config.AcceptNative}
	mk := func(mode string) *proxy.Guard {
		return proxy.NewGuardCore(proxy.GuardOptions{Verifier: set, FormFields: []string{"SAMLResponse"},
			Policy:     policy.NewFromRules(policy.Rule{Name: mode, Mode: mode, Accept: both}),
			OnDecision: func(d decision.Decision) { f.got = append(f.got, d) }})
	}
	r := routes{"/api": {Name: "api", Guard: mk(config.ModeEnforce)}, "/beta": {Name: "beta", Guard: mk(config.ModeMonitor)}}
	trusted, err := ParsePrefixes([]string{"127.0.0.1", "10.0.0.0/8", "::1/128"})
	if err != nil {
		t.Fatal(err)
	}
	f.h = Handler(Options{Router: func() Router { return r }, TrustedProxies: trusted, MaxRequestBody: 1024, TLSGroupHeader: true})
	return f
}

func (f *fixture) wrapped(t *testing.T, tok string) string {
	t.Helper()
	now := time.Now()
	cs, _ := countersign.Sign(context.Background(), f.signer, []byte(tok), countersign.Claims{Use: countersign.UseAccessToken, IDP: "idp", IAT: now.Unix(), Exp: now.Add(time.Hour).Unix()})
	return countersign.Wrap([]byte(tok), cs)
}

func (f *fixture) do(remote string, h map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(context.Background(), "GET", "/authz", nil)
	r.RemoteAddr = remote
	for k, v := range h {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	return w
}

func TestDialects(t *testing.T) {
	f := newFixture(t)
	tok := f.wrapped(t, "orig-token")
	dialects := map[string]map[string]string{
		"traefik/caddy": {"X-Forwarded-Method": "GET", "X-Forwarded-Uri": "/api/orders?x=1", "X-Forwarded-Host": "api.example"},
		"nginx":         {"X-Original-Method": "GET", "X-Original-URI": "/api/orders", "X-Original-Host": "API.example:443"},
	}
	for name, h := range dialects {
		h["Authorization"] = "Bearer " + tok
		h["X-PQ-TLS-Group"] = "X25519MLKEM768"
		w := f.do("127.0.0.1:5555", h)
		if w.Code != 200 || w.Header().Get("Authorization") != "Bearer orig-token" || w.Header().Get(HeaderPQAuthorization) != "Bearer orig-token" ||
			w.Header().Get("PQ-Verified-KID") != f.signer.KID() || w.Header().Get("PQ-Verified-By") != "countersig" || w.Header().Get("PQ-IdP") != "idp" {
			t.Errorf("%s: %d %v", name, w.Code, w.Header())
		}
	}
	if d := f.got[0]; d.Front != decision.FrontHTTP || d.Route != "api" || d.TLSGroup != "X25519MLKEM768" {
		t.Fatalf("%+v", d)
	}
}

func TestDenyMonitorAndNoRoute(t *testing.T) {
	f := newFixture(t)
	w := f.do("10.1.2.3:1", map[string]string{"X-Forwarded-Uri": "/api", "X-Forwarded-Host": "api.example", "Authorization": "Bearer classical"})
	var b decision.DenyBody
	if w.Code != 401 || json.Unmarshal(w.Body.Bytes(), &b) != nil || b.Reason != decision.Missing || !strings.Contains(w.Header().Get("WWW-Authenticate"), "pq signature missing") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	w = f.do("[::1]:1", map[string]string{"X-Forwarded-Uri": "/beta", "X-Forwarded-Host": "api.example", "Authorization": "Bearer classical"})
	if w.Code != 200 || w.Header().Get("PQ-Monitor-Reason") != "missing" || w.Header().Get("Authorization") != "" {
		t.Fatalf("%d %v", w.Code, w.Header())
	}
	w = f.do("127.0.0.1:1", map[string]string{"X-Forwarded-Uri": "/api", "X-Forwarded-Host": "other.example", "Authorization": "Bearer x"})
	if w.Code != 403 {
		t.Fatalf("no route: %d", w.Code)
	}
	// Nothing to check: allowed, no headers.
	w = f.do("127.0.0.1:1", map[string]string{"X-Forwarded-Uri": "/api/logo.png", "X-Forwarded-Host": "api.example"})
	if w.Code != 200 || w.Header().Get("PQ-Verified-KID") != "" {
		t.Fatalf("%d %v", w.Code, w.Header())
	}
}

func TestTrustedProxies(t *testing.T) {
	f := newFixture(t)
	h := map[string]string{"X-Forwarded-Uri": "/api", "X-Forwarded-Host": "api.example", "Authorization": "Bearer " + f.wrapped(t, "t")}
	for _, remote := range []string{"192.168.1.5:1", "11.0.0.1:2", "[2001:db8::1]:3", "garbage"} {
		if w := f.do(remote, h); w.Code != 400 || !strings.Contains(w.Body.String(), "trusted_proxies") {
			t.Errorf("%s: %d", remote, w.Code)
		}
	}
	if w := f.do("[::ffff:10.0.0.9]:1", h); w.Code != 200 {
		t.Fatalf("v4-mapped: %d", w.Code)
	}
	if w := f.do("127.0.0.1:1", map[string]string{"Authorization": "Bearer x"}); w.Code != 400 || !strings.Contains(w.Body.String(), "X-Original-URI") {
		t.Fatalf("no original request: %d %s", w.Code, w.Body)
	}
	if w := f.do("127.0.0.1:1", map[string]string{"X-Forwarded-Uri": "http://evil/"}); w.Code != 400 {
		t.Fatal(w.Code)
	}
	if _, err := ParsePrefixes([]string{"nope"}); err == nil {
		t.Fatal("bad prefix accepted")
	}
	if _, err := ParsePrefixes([]string{"10.0.0.0/99"}); err == nil {
		t.Fatal("bad prefix accepted")
	}
}

func TestBodies(t *testing.T) {
	f := newFixture(t)
	post := func(body string) int {
		r := httptest.NewRequestWithContext(context.Background(), "POST", "/authz", strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:1"
		r.Header.Set("X-Forwarded-Method", "POST")
		r.Header.Set("X-Forwarded-Uri", "/api/acs")
		r.Header.Set("X-Forwarded-Host", "api.example")
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		f.h.ServeHTTP(w, r)
		return w.Code
	}
	if c := post("SAMLResponse=PHg%2B"); c != 401 {
		t.Fatalf("unsigned form: %d", c)
	}
	if c := post("SAMLResponse=" + strings.Repeat("A", 2000)); c != 413 {
		t.Fatalf("large form: %d", c)
	}
}

func FuzzForwardAuthRequest(f *testing.F) {
	fx := newFixture(f)
	f.Add("127.0.0.1:1", "GET", "/api/x", "api.example", "Bearer pqw2.AA.BB", "", "")
	f.Add("10.0.0.1:1", "POST", "/api/acs", "api.example", "", "application/x-www-form-urlencoded", "SAMLResponse=x&PQCountersig=y")
	f.Add("1.2.3.4:5", "GET", "//x/../api", "API.EXAMPLE", "bearer a.b.c", "", "")
	f.Fuzz(func(t *testing.T, remote, method, uri, host, authz, ct, body string) {
		r := httptest.NewRequestWithContext(context.Background(), "POST", "/authz", strings.NewReader(body))
		r.RemoteAddr = remote
		r.Header.Set("X-Forwarded-Method", method)
		r.Header.Set("X-Forwarded-Uri", uri)
		r.Header.Set("X-Forwarded-Host", host)
		r.Header.Set("Authorization", authz)
		r.Header.Set("Content-Type", ct)
		w := httptest.NewRecorder()
		fx.h.ServeHTTP(w, r)
		if w.Header().Get("PQ-Verified-KID") != "" {
			t.Fatalf("verified without a signature")
		}
	})
}
