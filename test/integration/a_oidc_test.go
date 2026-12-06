//go:build integration

package integration

import (
	"crypto/sha256"
	"encoding/base64"
	"html"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/decision"
	"github.com/sullom101/pquantproxy/pkg/verify"
)

// Test files are named so Go runs them in plan order (a_ to z_): the log
// and report test must run last.

func decodeSeg(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

// edgeKeys loads the edge's public keys as exported at setup.
func edgeKeys(t *testing.T) *verify.KeySet {
	t.Helper()
	ks, err := verify.LoadDir(filepath.Join(runDir, "edge", "pub"))
	if err != nil {
		t.Fatal(err)
	}
	return ks
}

// unwrap returns the IdP's own token inside a wrapped one, checking the
// countersignature on the way.
func unwrap(t *testing.T, wrapped string) string {
	t.Helper()
	inner, _, err := verify.Unwrap(edgeKeys(t), wrapped, verify.Options{Uses: verify.BearerUses})
	if err != nil {
		t.Fatalf("unwrap: %v", err)
	}
	return string(inner)
}

// 1.
func TestClientCredentialsWrapped(t *testing.T) {
	at := clientCredentials(t, "https://edge:8443").str("access_token")
	if !strings.HasPrefix(at, "pqw2.") {
		t.Fatalf("access token is not wrapped: %.20s", at)
	}
	inner := unwrap(t, at)
	if strings.Count(inner, ".") != 2 {
		t.Fatalf("inner token is not a JWT: %.20s", inner)
	}
	r := get(t, newClient(), "https://guard-inline:9443/orders", bearer(at))
	want(t, r, http.StatusOK)
	e := r.echo(t)
	if e.Headers["authorization"] != "Bearer "+inner {
		t.Fatal("echo-api did not receive the original Keycloak token")
	}
	if e.Headers["pq-verified-by"] != decision.ByCountersig || e.Headers["pq-idp"] != "keycloak" {
		t.Fatalf("guard headers: %v %v", e.Headers["pq-verified-by"], e.Headers["pq-idp"])
	}
}

// 2.
func TestTokenBypassingEdgeRejected(t *testing.T) {
	at := clientCredentials(t, "http://keycloak:8080").str("access_token")
	if strings.HasPrefix(at, "pqw2.") {
		t.Fatal("Keycloak itself wrapped the token?")
	}
	c := newClient()
	wantDeny(t, get(t, c, "https://guard-inline:9443/orders", bearer(at)), http.StatusUnauthorized, decision.Missing)
	r := get(t, c, "https://guard-inline:9443/monitor/orders", bearer(at))
	want(t, r, http.StatusOK)
	if got := r.echo(t).Headers["pq-monitor-reason"]; got != string(decision.Missing) {
		t.Fatalf("PQ-Monitor-Reason = %q", got)
	}
}

var (
	loginFormRE = regexp.MustCompile(`(?is)<form[^>]*\bid="kc-form-login"[^>]*>`)
	actionRE    = regexp.MustCompile(`(?i)\baction="([^"]+)"`)
)

// login submits Keycloak's login form if the page shows one, and returns
// the answer to the submit (or the page itself if it was not a login page).
func login(t *testing.T, c *http.Client, page response) response {
	t.Helper()
	tag := loginFormRE.Find(page.Body)
	if tag == nil {
		return page
	}
	m := actionRE.FindSubmatch(tag)
	if m == nil {
		t.Fatalf("login form without action: %s", tag)
	}
	return postForm(t, c, html.UnescapeString(string(m[1])), url.Values{
		"username": {cred(t, "KC_TEST_USER")}, "password": {cred(t, "KC_TEST_PASSWORD")}, "credentialId": {""},
	}, nil)
}

// 3.
func TestAuthCodePKCE(t *testing.T) {
	c := withJar(newClient())
	verifier := randomString(t) + randomString(t)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	redirect := "http://localhost:65000/cb"
	state := randomString(t)
	q := url.Values{
		"client_id": {"web-app"}, "response_type": {"code"}, "scope": {"openid"}, "redirect_uri": {redirect},
		"state": {state}, "code_challenge": {challenge}, "code_challenge_method": {"S256"},
	}
	page := get(t, c, "https://edge:8443"+realm+"/protocol/openid-connect/auth?"+q.Encode(), nil)
	want(t, page, http.StatusOK)
	r := login(t, c, page)
	if r.Status != http.StatusFound {
		t.Fatalf("login answered %d, want a redirect: %.300s", r.Status, r.Body)
	}
	loc, err := url.Parse(r.Header.Get("Location"))
	if err != nil || !strings.HasPrefix(loc.String(), redirect) || loc.Query().Get("state") != state {
		t.Fatalf("redirect %q", r.Header.Get("Location"))
	}
	code := loc.Query().Get("code")
	tr := postForm(t, c, "https://edge:8443"+tokenPath, url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirect},
		"client_id": {"web-app"}, "code_verifier": {verifier},
	}, nil)
	want(t, tr, http.StatusOK)
	var tok tokenResponse
	if err := jsonUnmarshal(tr.Body, &tok); err != nil {
		t.Fatal(err)
	}
	remember(tok.str("access_token"), tok.str("id_token"))
	id, cs := tok.str("id_token"), tok.str(verify.IDTokenField)
	if strings.Count(id, ".") != 2 || strings.HasPrefix(id, "pqw2.") {
		t.Fatalf("id_token changed: %.20s", id)
	}
	if cs == "" {
		t.Fatalf("no %s in the token response", verify.IDTokenField)
	}
	// The countersignature covers the exact id_token bytes, so a valid one
	// proves the edge left the token unchanged.
	res, err := verify.Verify(edgeKeys(t), []byte(id), cs, verify.Options{})
	if err != nil {
		t.Fatalf("id_token countersignature: %s", verify.Reason(err))
	}
	if res.IDP != "keycloak" {
		t.Fatalf("countersignature names IdP %q", res.IDP)
	}
	if !strings.HasPrefix(tok.str("access_token"), "pqw2.") {
		t.Fatal("access token not wrapped")
	}
}

// 4.
func TestDetachedMode(t *testing.T) {
	tr := clientCredentials(t, "https://edge-detached:8443")
	at, cs := tr.str("access_token"), tr.str(verify.AccessTokenField)
	if strings.HasPrefix(at, "pqw2.") || cs == "" {
		t.Fatalf("want an unwrapped token and %s", verify.AccessTokenField)
	}
	h := bearer(at)
	h[verify.Header] = cs
	r := get(t, newClient(), "https://guard-inline:9443/orders", h)
	want(t, r, http.StatusOK)
	e := r.echo(t)
	if e.Headers["authorization"] != "Bearer "+at {
		t.Fatal("token changed on the way")
	}
	if _, ok := e.Headers["pq-countersig"]; ok {
		t.Fatal("the guard passed PQ-Countersig to the app")
	}
}

// 5.
func TestTamperedCountersig(t *testing.T) {
	a := clientCredentials(t, "https://edge-detached:8443")
	b := clientCredentials(t, "https://edge-detached:8443")
	at, cs := a.str("access_token"), a.str(verify.AccessTokenField)
	// Flip one character inside the signature (the last part).
	i := len(cs) - 5
	flip := byte('A')
	if cs[i] == 'A' {
		flip = 'B'
	}
	bad := cs[:i] + string(flip) + cs[i+1:]
	c := newClient()
	h := bearer(at)
	h[verify.Header] = bad
	wantDeny(t, get(t, c, "https://guard-inline:9443/orders", h), http.StatusUnauthorized, decision.BadSignature)
	// Another token's countersignature does not fit this token.
	h = bearer(at)
	h[verify.Header] = b.str(verify.AccessTokenField)
	wantDeny(t, get(t, c, "https://guard-inline:9443/orders", h), http.StatusUnauthorized, decision.TokenMismatch)
}

// 6.
func TestExpiredCountersig(t *testing.T) {
	at := clientCredentials(t, "https://edge-short:8443").str("access_token")
	c := newClient()
	want(t, get(t, c, "https://guard-inline:9443/orders", bearer(at)), http.StatusOK)
	// max_ttl is 5s on edge-short and the guard allows 2s of clock skew.
	time.Sleep(8 * time.Second)
	wantDeny(t, get(t, c, "https://guard-inline:9443/orders", bearer(at)), http.StatusUnauthorized, decision.Expired)
}
