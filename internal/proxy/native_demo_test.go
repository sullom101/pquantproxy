package proxy

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/config"
	"github.com/sullom101/pquantproxy/internal/decision"
	"github.com/sullom101/pquantproxy/internal/demo"
	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/selfsigned"
)

// An IdP that signs access tokens with ML-DSA itself: the guard verifies
// them through OIDC discovery and its JWKS, with no edge in the path.
func TestNativeTokensWithoutEdge(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	priv, _ := keys.GeneratePrivate(keys.MLDSA65)
	ns, err := keys.NewSoftSigner(keys.MLDSA65, priv, keys.BackendLocal)
	if err != nil {
		t.Fatal(err)
	}
	idp := &demo.IDP{Key: key, Native: ns}
	idpSrv := httptest.NewServer(idp.Handler())
	t.Cleanup(idpSrv.Close)
	idp.Issuer = idpSrv.URL
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = fmt.Fprintf(w, "%s|%s", r.Header.Get(HeaderVerifiedBy), r.Header.Get(HeaderIDP)) //nolint:gosec // test app echoes headers as plain text
	}))
	t.Cleanup(app.Close)

	yaml := fmt.Sprintf(`
version: 2
listen: 127.0.0.1:0
tls: {certificates: [{cert: tls/cert.pem, key: tls/key.pem}]}
idps: [{name: pq-idp, issuers: [%q], native: {audiences: [orders-api], cache_dir: cache}}]
policy: {default: {mode: enforce}}
routes: [{name: api, role: guard, upstreams: [%q]}]
`, idpSrv.URL, app.URL)
	dir := t.TempDir()
	if err := selfsigned.Write(filepath.Join(dir, "tls"), []string{"localhost"}); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse([]byte(yaml), "yaml", dir, func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var got []decision.Decision
	fetches := map[string]int{}
	rt, err := Build(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), Hooks{
		OnDecision:  func(d decision.Decision) { mu.Lock(); got = append(got, d); mu.Unlock() },
		OnJWKSFetch: func(idp, result string) { mu.Lock(); fetches[idp+"/"+result]++; mu.Unlock() },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rt.Close)
	guard := httptest.NewServer(rt.Handler)
	t.Cleanup(guard.Close)

	treq, _ := http.NewRequestWithContext(context.Background(), "POST", idpSrv.URL+"/oauth/token", strings.NewReader(url.Values{"grant_type": {"client_credentials"}}.Encode()))
	treq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := http.DefaultClient.Do(treq)
	if err != nil {
		t.Fatal(err)
	}
	var tr struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&tr)
	_ = resp.Body.Close()
	if !strings.HasPrefix(tr.AccessToken, "eyJ") {
		t.Fatalf("token %q", tr.AccessToken)
	}
	call := func(tok string) (int, string) {
		req, _ := http.NewRequestWithContext(context.Background(), "GET", guard.URL+"/orders", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Body.Close() }()
		b, _ := io.ReadAll(r.Body)
		return r.StatusCode, string(b)
	}
	if code, body := call(tr.AccessToken); code != 200 || body != "native|pq-idp" {
		t.Fatalf("native token: %d %s", code, body)
	}
	// A classical token for the same issuer has no post-quantum signature.
	classical, _ := demo.SignRS256(key, "k", map[string]any{"iss": idpSrv.URL, "aud": "orders-api", "exp": time.Now().Add(time.Hour).Unix()})
	if code, body := call(classical); code != 401 || !strings.Contains(body, `"reason":"missing"`) {
		t.Fatalf("classical token: %d %s", code, body)
	}
	mu.Lock()
	defer mu.Unlock()
	if got[0].Reason != decision.OKNative || got[0].IDP != "pq-idp" || got[0].VerifiedBy != "native" || got[1].IDP != "pq-idp" {
		t.Fatalf("%+v", got)
	}
	if fetches["pq-idp/ok"] < 1 {
		t.Fatalf("%v", fetches)
	}
	if st := rt.NativeStatus(); len(st) != 1 || st[0].Keys != 1 {
		t.Fatalf("%+v", st)
	}
}
