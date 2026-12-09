package native

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/decision"
	"github.com/sullom101/pquantproxy/internal/demo"
	"github.com/sullom101/pquantproxy/internal/jose"
	"github.com/sullom101/pquantproxy/internal/keys"
)

func signer(t testing.TB, alg keys.Algorithm) *keys.SoftSigner {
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

// idpServer publishes OIDC discovery and a JWKS that tests can change.
type idpServer struct {
	*httptest.Server
	mu      sync.Mutex
	keys    []keys.PublicKey
	fetches atomic.Int32
	down    atomic.Bool
}

func newIDP(t *testing.T, ks ...keys.PublicKey) *idpServer {
	t.Helper()
	s := &idpServer{keys: ks}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.down.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": s.URL, "jwks_uri": s.URL + "/jwks"})
		case "/jwks":
			s.fetches.Add(1)
			s.mu.Lock()
			var out []jose.JWK
			for _, k := range s.keys {
				out = append(out, jose.FromPublicKey(k))
			}
			s.mu.Unlock()
			// An RSA key and an unaccepted algorithm are ignored.
			out = append(out, jose.JWK{Kty: "RSA", KID: "rsa", N: "AQAB", E: "AQAB"})
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": out})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *idpServer) setKeys(ks ...keys.PublicKey) {
	s.mu.Lock()
	s.keys = ks
	s.mu.Unlock()
}

func newVerifier(t *testing.T, idp *idpServer, mod func(*IDP, *Options)) *Verifier {
	t.Helper()
	c := IDP{Name: "entra", Issuers: []string{idp.URL}, Audiences: []string{"api://orders"}, Algorithms: []keys.Algorithm{keys.MLDSA65, keys.MLDSA87}}
	o := Options{Refresh: time.Hour, MinRefetch: time.Hour, RequestWait: 2 * time.Second}
	if mod != nil {
		mod(&c, &o)
	}
	v, err := New([]IDP{c}, o)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func token(t testing.TB, s keys.Signer, claims map[string]any) []byte {
	t.Helper()
	tok, err := demo.SignNative(context.Background(), s, claims)
	if err != nil {
		t.Fatal(err)
	}
	return []byte(tok)
}

func claimsFor(iss string, now time.Time) map[string]any {
	return map[string]any{"iss": iss, "aud": []string{"other", "api://orders"}, "sub": "svc", "iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(10 * time.Minute).Unix()}
}

func TestVerifyAndRotate(t *testing.T) {
	k1, k2 := signer(t, keys.MLDSA65), signer(t, keys.MLDSA87)
	idp := newIDP(t, k1.Public())
	v := newVerifier(t, idp, func(_ *IDP, o *Options) { o.MinRefetch = time.Nanosecond })
	now := time.Now()
	ctx := context.Background()
	res, err := v.Verify(ctx, token(t, k1, claimsFor(idp.URL, now)), now)
	if err != nil || !res.Applies || res.IDP != "entra" || res.KID != k1.KID() || res.Alg != "ML-DSA-65" {
		t.Fatalf("%v %+v", err, res)
	}
	// The IdP rotates to a new key: the unknown kid triggers one refresh.
	idp.setKeys(k1.Public(), k2.Public())
	if _, err := v.Verify(ctx, token(t, k2, claimsFor(idp.URL, now)), now); err != nil {
		t.Fatal(err)
	}
	if st := v.Status(); len(st) != 1 || st[0].Keys != 2 || st[0].FetchedAt.IsZero() {
		t.Fatalf("%+v", st)
	}
}

func TestUnknownKIDRateLimit(t *testing.T) {
	k1, other := signer(t, keys.MLDSA65), signer(t, keys.MLDSA65)
	idp := newIDP(t, k1.Public())
	v := newVerifier(t, idp, func(_ *IDP, o *Options) { o.MinRefetch = time.Hour })
	now := time.Now()
	ctx := context.Background()
	if _, err := v.Verify(ctx, token(t, k1, claimsFor(idp.URL, now)), now); err != nil {
		t.Fatal(err) // first use: fetches
	}
	for range 5 {
		if _, err := v.Verify(ctx, token(t, other, claimsFor(idp.URL, now)), now); !errors.Is(err, ErrUnknownKID) {
			t.Fatal(err)
		}
	}
	if n := idp.fetches.Load(); n != 1 {
		t.Fatalf("%d JWKS fetches, want 1 (unknown kids are rate limited)", n)
	}
}

func TestRequestWaitIsBounded(t *testing.T) {
	k := signer(t, keys.MLDSA65)
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(time.Second)
		http.Error(w, "slow", http.StatusServiceUnavailable)
	}))
	defer slow.Close()
	v, err := New([]IDP{{Name: "slow", Issuers: []string{"https://idp.example"}, JWKSURL: slow.URL + "/jwks", Audiences: []string{"a"}, Algorithms: []keys.Algorithm{keys.MLDSA65}}},
		Options{RequestWait: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err = v.Verify(context.Background(), token(t, k, claimsFor("https://idp.example", start)), start)
	if !errors.Is(err, ErrKeysetUnavailable) || time.Since(start) > 500*time.Millisecond {
		t.Fatalf("%v after %v", err, time.Since(start))
	}
}

func TestStaleAndDiskCache(t *testing.T) {
	k := signer(t, keys.MLDSA65)
	idp := newIDP(t, k.Public())
	dir := t.TempDir()
	v := newVerifier(t, idp, func(c *IDP, _ *Options) { c.CacheDir = dir })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	v.Start(ctx)
	waitFor(t, func() bool { return v.Status()[0].Keys == 1 })
	now := time.Now()
	idp.down.Store(true)
	v.refresh(ctx, v.idps[0])
	st := v.Status()[0]
	if st.Keys != 1 || !strings.Contains(st.LastError, "503") {
		t.Fatalf("%+v", st)
	}
	if _, err := v.Verify(ctx, token(t, k, claimsFor(idp.URL, now)), now); err != nil {
		t.Fatalf("last good set not used: %v", err)
	}
	// A restart with the IdP unreachable still verifies from the cache.
	v2 := newVerifier(t, idp, func(c *IDP, _ *Options) { c.CacheDir = dir })
	if v2.Status()[0].Keys != 1 {
		t.Fatal("cache not loaded")
	}
	if _, err := v2.Verify(ctx, token(t, k, claimsFor(idp.URL, now)), now); err != nil {
		t.Fatal(err)
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for range 200 {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out")
}

func TestClaimChecks(t *testing.T) {
	k, k44 := signer(t, keys.MLDSA65), signer(t, keys.MLDSA44)
	idp := newIDP(t, k.Public(), k44.Public())
	v := newVerifier(t, idp, nil)
	now := time.Now()
	ctx := context.Background()
	mod := func(f func(map[string]any)) []byte {
		c := claimsFor(idp.URL, now)
		f(c)
		return token(t, k, c)
	}
	cases := map[string]struct {
		tok  []byte
		want decision.Reason
	}{
		"wrong issuer":   {mod(func(c map[string]any) { c["iss"] = "https://evil.example" }), decision.IssuerMismatch},
		"wrong audience": {mod(func(c map[string]any) { c["aud"] = "api://billing" }), decision.AudienceMismatch},
		"no audience":    {mod(func(c map[string]any) { delete(c, "aud") }), decision.AudienceMismatch},
		"expired":        {mod(func(c map[string]any) { c["exp"] = now.Add(-2 * time.Minute).Unix() }), decision.Expired},
		"no exp":         {mod(func(c map[string]any) { delete(c, "exp") }), decision.Malformed},
		"nbf future":     {mod(func(c map[string]any) { c["nbf"] = now.Add(5 * time.Minute).Unix() }), decision.NotYetValid},
		"iat future":     {mod(func(c map[string]any) { c["iat"] = now.Add(5 * time.Minute).Unix() }), decision.NotYetValid},
		"alg not taken":  {token(t, k44, claimsFor(idp.URL, now)), decision.AlgNotAllowed},
	}
	for name, c := range cases {
		res, err := v.Verify(ctx, c.tok, now)
		var e *Error
		if !res.Applies || !errors.As(err, &e) || e.Reason() != c.want {
			t.Errorf("%s: %+v %v, want %s", name, res, err, c.want)
		}
	}
	// Within the clock skew is fine.
	if _, err := v.Verify(ctx, mod(func(c map[string]any) { c["exp"] = now.Add(-30 * time.Second).Unix() }), now); err != nil {
		t.Fatal(err)
	}
	// A flipped signature byte.
	good := token(t, k, claimsFor(idp.URL, now))
	bad := []byte(string(good[:len(good)-3]) + flip(good[len(good)-3]) + string(good[len(good)-2:]))
	if _, err := v.Verify(ctx, bad, now); !errors.Is(err, ErrBadSignature) && !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
}

func flip(b byte) string {
	if b == 'A' {
		return "B"
	}
	return "A"
}

func TestNotNative(t *testing.T) {
	idp := newIDP(t)
	v := newVerifier(t, idp, nil)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	classical, _ := demo.SignRS256(rsaKey, "k", map[string]any{"iss": idp.URL})
	composite := mustJWT(`{"alg":"ML-DSA-65-ES256","kid":"x"}`, `{"iss":"x"}`)
	slh := mustJWT(`{"alg":"SLH-DSA-SHAKE-128s","kid":"x"}`, `{}`)
	for name, tok := range map[string]string{"opaque": "abc", "classical": classical, "composite": composite, "slh-dsa": slh, "bad header": "!!.e30.AA", "two parts": "a.b"} {
		if res, err := v.Verify(context.Background(), []byte(tok), time.Now()); res.Applies || err != nil {
			t.Errorf("%s: %+v %v", name, res, err)
		}
	}
	// No keys could be loaded at all.
	k := signer(t, keys.MLDSA65)
	idp.down.Store(true)
	if _, err := v.Verify(context.Background(), token(t, k, claimsFor(idp.URL, time.Now())), time.Now()); !errors.Is(err, ErrKeysetUnavailable) {
		t.Fatal(err)
	}
}

func mustJWT(h, p string) string {
	return b64enc(h) + "." + b64enc(p) + ".c2ln"
}

func TestHTTPSRequired(t *testing.T) {
	if _, err := get(context.Background(), http.DefaultClient, "http://idp.example/jwks", 10); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatal(err)
	}
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(make([]byte, 100)) }))
	defer big.Close()
	if _, err := get(context.Background(), http.DefaultClient, big.URL, 10); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Fatal(err)
	}
	if _, err := New([]IDP{{Name: "x", CA: "/nonexistent"}}, Options{}); err == nil {
		t.Fatal("missing CA accepted")
	}
}

func b64enc(s string) string { return base64URL.EncodeToString([]byte(s)) }

var base64URL = base64.RawURLEncoding

// A request that arrives while the first fetch is running waits for it.
func TestWaitsForRunningFetch(t *testing.T) {
	k := signer(t, keys.MLDSA65)
	release := make(chan struct{})
	idp := newIDP(t, k.Public())
	gate := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		req, _ := http.NewRequestWithContext(r.Context(), "GET", idp.URL+"/jwks", nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		_, _ = io.Copy(w, resp.Body)
	}))
	defer gate.Close()
	v := newVerifier(t, idp, func(c *IDP, _ *Options) { c.JWKSURL = gate.URL })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	v.Start(ctx)
	waitFor(t, func() bool { v.idps[0].mu.Lock(); defer v.idps[0].mu.Unlock(); return v.idps[0].inflight != nil })
	time.AfterFunc(50*time.Millisecond, func() { close(release) })
	now := time.Now()
	if _, err := v.Verify(ctx, token(t, k, claimsFor(idp.URL, now)), now); err != nil {
		t.Fatal(err)
	}
}

// The JWKS is fetched over TLS 1.3 only, unless the IdP entry allows 1.2.
func TestJWKSFetchNeedsTLS13(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
	srv.TLS = &tls.Config{MaxVersion: tls.VersionTLS12, MinVersion: tls.VersionTLS12} //nolint:gosec // a deliberately old server, to prove it is refused
	srv.StartTLS()
	defer srv.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	get := func(allow12 bool) error {
		c, err := newClient(ca, allow12)
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
		resp, err := c.Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}
	if err := get(false); err == nil || !strings.Contains(err.Error(), "protocol version") {
		t.Fatalf("a TLS 1.2 IdP was accepted by default: %v", err)
	}
	if err := get(true); err != nil {
		t.Fatalf("allow_tls12 did not allow TLS 1.2: %v", err)
	}
}
