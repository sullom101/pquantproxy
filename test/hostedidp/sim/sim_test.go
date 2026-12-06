package sim

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/demo"
)

func newIDP(t *testing.T, p Profile) *IDP {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return &IDP{Profile: p, Host: "corp.test", Key: k, KID: "k1", ClientID: "c", Secret: "s"}
}

func do(t *testing.T, h http.Handler, r *http.Request) (int, map[string]any) {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var m map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &m)
	return w.Code, m
}

func TestOktaShape(t *testing.T) {
	p := newIDP(t, Okta)
	h := p.Handler()
	code, disc := do(t, h, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/oauth2/default/.well-known/openid-configuration", nil))
	if code != 200 || disc["issuer"] != "https://corp.test/oauth2/default" || disc["token_endpoint"] != "https://corp.test/oauth2/default/v1/token" {
		t.Fatalf("discovery %d %v", code, disc)
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/oauth2/default/v1/token", strings.NewReader(url.Values{"grant_type": {"client_credentials"}, "scope": {"orders.read"}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetBasicAuth("c", "s")
	code, body := do(t, h, r)
	if code != 200 {
		t.Fatalf("token %d %v", code, body)
	}
	claims, err := demo.VerifyRS256(&p.Key.PublicKey, body["access_token"].(string), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if claims["iss"] != p.Issuer() || claims["cid"] != "c" || claims["aud"] != "api://default" {
		t.Fatalf("claims %v", claims)
	}
	// Okta refuses JSON bodies and wrong secrets.
	j := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/oauth2/default/v1/token", strings.NewReader(`{"grant_type":"client_credentials"}`))
	j.Header.Set("Content-Type", "application/json")
	if code, _ := do(t, h, j); code != 400 {
		t.Fatalf("JSON body got %d, want 400", code)
	}
	r = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/oauth2/default/v1/token", strings.NewReader("grant_type=client_credentials"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetBasicAuth("c", "wrong")
	if code, _ := do(t, h, r); code != 401 {
		t.Fatalf("wrong secret got %d, want 401", code)
	}
	// The SAML page posts to the ACS URL.
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/app/pqdemo/exk1pqdemo/sso/saml?acs=https://app/acs", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `action="https://app/acs"`) || !strings.Contains(w.Body.String(), "SAMLResponse") {
		t.Fatalf("SAML page %d %s", w.Code, w.Body)
	}
}

func TestAuth0Shape(t *testing.T) {
	p := newIDP(t, Auth0)
	h := p.Handler()
	if p.Issuer() != "https://corp.test/" {
		t.Fatalf("issuer %q, want a trailing slash", p.Issuer())
	}
	code, disc := do(t, h, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/.well-known/openid-configuration", nil))
	if code != 200 || disc["jwks_uri"] != "https://corp.test/.well-known/jwks.json" {
		t.Fatalf("discovery %d %v", code, disc)
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/oauth/token", strings.NewReader(`{"grant_type":"client_credentials","client_id":"c","client_secret":"s"}`))
	r.Header.Set("Content-Type", "application/json")
	if code, _ := do(t, h, r); code != 403 {
		t.Fatalf("no audience got %d, want 403", code)
	}
	r = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/oauth/token", strings.NewReader(`{"grant_type":"client_credentials","client_id":"c","client_secret":"s","audience":"https://api"}`))
	r.Header.Set("Content-Type", "application/json")
	code, body := do(t, h, r)
	if code != 200 {
		t.Fatalf("token %d %v", code, body)
	}
	claims, err := demo.VerifyRS256(&p.Key.PublicKey, body["access_token"].(string), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if claims["sub"] != "c@clients" || claims["aud"] != "https://api" || claims["gty"] != "client-credentials" {
		t.Fatalf("claims %v", claims)
	}
	// The leaked key is served only when asked for.
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/demo/leaked-signing-key", nil))
	if w.Code != 404 {
		t.Fatalf("leaked key served without LeakKey: %d", w.Code)
	}
	p.LeakKey = true
	w = httptest.NewRecorder()
	p.Handler().ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/demo/leaked-signing-key", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "RSA PRIVATE KEY") {
		t.Fatalf("leaked key %d", w.Code)
	}
}
