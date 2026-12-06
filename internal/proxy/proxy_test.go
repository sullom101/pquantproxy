package proxy

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"encoding/json"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/config"
	"github.com/sullom101/pquantproxy/internal/countersign"
	"github.com/sullom101/pquantproxy/internal/demo"
	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/pqtls"
	"github.com/sullom101/pquantproxy/internal/upstream"
)

type stack struct {
	edge, guard *httptest.Server
	egress      *httptest.Server
	client      *http.Client
	idpKey      *rsa.PrivateKey
	signer      *keys.SoftSigner
}

func newStack(t *testing.T, mode GuardMode, wrap bool) *stack {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	idpKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	idp := httptest.NewServer((&demo.IDP{Key: idpKey, Issuer: "test"}).Handler())
	t.Cleanup(idp.Close)
	api := httptest.NewServer((&demo.API{IDPKey: &idpKey.PublicKey, SCIMToken: "scim-secret"}).Handler())
	t.Cleanup(api.Close)

	priv, err := keys.GeneratePrivate(keys.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := keys.NewSoftSigner(keys.MLDSA65, priv, keys.BackendLocal)
	if err != nil {
		t.Fatal(err)
	}
	set, err := keys.NewSet(signer.Public())
	if err != nil {
		t.Fatal(err)
	}
	pool := func(urls ...string) *upstream.Pool {
		p, err := upstream.New(urls, upstream.Options{})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}

	pqServer := func(h http.Handler) *httptest.Server {
		s := httptest.NewUnstartedServer(h)
		groups, _ := pqtls.PQOnly.Groups()
		s.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: groups}
		s.StartTLS()
		t.Cleanup(s.Close)
		return s
	}
	st := &stack{
		edge: pqServer(NewEdge(EdgeConfig{
			Backend: pool(idp.URL), Signer: signer, Keys: set, Iss: "https://edge.test", IDP: "test-idp",
			TokenPaths: []string{"/oauth/token"}, Wrap: wrap, MaxTTL: time.Hour,
			FormFields: []string{"SAMLResponse"}, Log: log,
		})),
		// The guard's pool lists a dead address first, so every test
		// also exercises failover.
		guard: pqServer(NewGuard(GuardConfig{
			Backend: pool("http://127.0.0.1:1", api.URL), Verifier: set, Mode: mode, MaxLifetime: MaxCountersigLifetime,
			FormFields: []string{"SAMLResponse"}, Log: log,
		})),
		idpKey: idpKey,
		signer: signer,
	}
	// Egress: a plain local listener that calls the guard over PQ-only TLS.
	gcfg, _ := pqtls.ClientConfig("", pqtls.PQOnly)
	gcfg.RootCAs = st.guard.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	epool, err := upstream.New([]string{st.guard.URL}, upstream.Options{TLS: gcfg})
	if err != nil {
		t.Fatal(err)
	}
	st.egress = httptest.NewServer(NewEgress(EgressConfig{Backend: epool, Signer: signer, Log: log}))
	t.Cleanup(st.egress.Close)
	// A client that, like pqclient, offers only post-quantum groups.
	cl := st.edge.Client()
	groups, _ := pqtls.PQOnly.Groups()
	cl.Transport.(*http.Transport).TLSClientConfig.CurvePreferences = groups
	st.client = cl
	return st
}

func (s *stack) token(t *testing.T) map[string]any {
	t.Helper()
	resp, err := postForm(t, s.client, s.edge.URL+"/oauth/token", url.Values{"grant_type": {"client_credentials"}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if !pqtls.IsPostQuantum(resp.TLS.CurveID) {
		t.Fatalf("edge negotiated %v, want an ML-KEM group", resp.TLS.CurveID)
	}
	var m map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

func (s *stack) call(t *testing.T, bearer string, extra map[string]string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), "GET", s.guard.URL+"/orders", nil)
	req.Header.Set("Authorization", "Bearer "+bearer)
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var m map[string]any
	// Only successful answers (from the demo API) are decoded; the
	// guard's JSON deny bodies are checked by the guard policy tests.
	if resp.StatusCode < 300 {
		if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
			t.Fatal(err)
		}
	}
	return resp.StatusCode, m
}

func TestWrappedTokenFlow(t *testing.T) {
	s := newStack(t, Enforce, true)
	tok := s.token(t)
	at := tok["access_token"].(string)
	if !countersign.IsWrapped(at) {
		t.Fatalf("access token not wrapped: %.40s", at)
	}
	if tok["pq_id_token_countersig"] == nil {
		t.Fatal("missing id token countersignature")
	}
	code, body := s.call(t, at, nil)
	if code != 200 || body["pq_verified"] != true || body["pq_kid"] != s.signer.KID() {
		t.Fatalf("got %d %v", code, body)
	}
	if g, _ := body["client_tls_kex"].(string); !strings.Contains(g, "MLKEM") {
		t.Fatalf("guard did not report an ML-KEM group upstream: %q", g)
	}
}

func TestDetachedTokenFlow(t *testing.T) {
	s := newStack(t, Enforce, false)
	tok := s.token(t)
	at := tok["access_token"].(string)
	cs, _ := tok["pq_access_token_countersig"].(string)
	if countersign.IsWrapped(at) || cs == "" {
		t.Fatal("expected a plain access token plus a detached countersignature")
	}
	if code, _ := s.call(t, at, map[string]string{HeaderCountersig: cs}); code != 200 {
		t.Fatalf("with countersig: got %d", code)
	}
	if code, _ := s.call(t, at, nil); code != 401 {
		t.Fatalf("without countersig: got %d, want 401", code)
	}
}

// The core claim: a token with a perfectly valid RS256 signature, as a
// quantum attacker could mint after recovering the IdP's RSA key, is
// rejected because it carries no post-quantum countersignature.
func TestForgedClassicalTokenRejected(t *testing.T) {
	s := newStack(t, Enforce, true)
	forged, _ := demo.SignRS256(s.idpKey, "legacy-rsa-1", map[string]any{
		"sub": "attacker", "aud": "orders-api", "scope": "orders:admin", "exp": time.Now().Add(time.Hour).Unix(),
	})
	if code, _ := s.call(t, forged, nil); code != 401 {
		t.Fatalf("forged token: got %d, want 401", code)
	}
	// Re-using a real countersignature for the forged token fails too.
	at := s.token(t)["access_token"].(string)
	p := strings.Split(at, ".")
	if code, _ := s.call(t, forged, map[string]string{HeaderCountersig: strings.Join(p[2:], ".")}); code != 401 {
		t.Fatalf("borrowed countersig: got %d, want 401", code)
	}
}

func TestSpoofedHeadersStripped(t *testing.T) {
	s := newStack(t, Enforce, true)
	at := s.token(t)["access_token"].(string)
	_, body := s.call(t, at, map[string]string{HeaderVerifiedKID: "spoofed", HeaderTLSGroup: "spoofed"})
	if body["pq_kid"] != s.signer.KID() || body["client_tls_kex"] == "spoofed" {
		t.Fatalf("client-supplied PQ headers leaked upstream: %v", body)
	}
}

func TestMonitorModeForwards(t *testing.T) {
	s := newStack(t, Monitor, true)
	forged, _ := demo.SignRS256(s.idpKey, "legacy-rsa-1", map[string]any{"sub": "x", "exp": time.Now().Add(time.Hour).Unix()})
	code, body := s.call(t, forged, nil)
	if code != 200 || body["pq_verified"] != false {
		t.Fatalf("monitor mode: got %d %v", code, body)
	}
}

func TestClassicalHandshakeRefused(t *testing.T) {
	s := newStack(t, Enforce, true)
	cl := s.guard.Client()
	cl.Transport.(*http.Transport).TLSClientConfig.CurvePreferences = []tls.CurveID{tls.X25519}
	if resp, err := getURL(t, cl, s.guard.URL+"/orders"); err == nil {
		_ = resp.Body.Close()
		t.Fatal("classical-only client completed a handshake under pq-only policy")
	}
}

func TestPublishesKeys(t *testing.T) {
	s := newStack(t, Enforce, true)
	resp, err := getURL(t, s.client, s.edge.URL+"/.well-known/pq-keys")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var doc struct {
		Active string
		Keys   []struct{ KID, Alg, Pub string }
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	if doc.Active != s.signer.KID() || len(doc.Keys) != 1 || doc.Keys[0].Alg != "ML-DSA-65" {
		t.Fatalf("got %+v", doc)
	}
}

// samlForm fetches the IdP's login page through the edge and returns the
// fields a browser would post.
func (s *stack) samlForm(t *testing.T) url.Values {
	t.Helper()
	resp, err := getURL(t, s.client, s.edge.URL+"/saml/sso?RelayState=/home&acs="+url.QueryEscape(s.guard.URL+"/saml/acs"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	page, _ := io.ReadAll(resp.Body)
	vals := url.Values{}
	for _, m := range regexp.MustCompile(`name="([^"]+)" value="([^"]*)"`).FindAllStringSubmatch(string(page), -1) {
		vals.Add(m[1], html.UnescapeString(m[2]))
	}
	return vals
}

func (s *stack) postACS(t *testing.T, form url.Values) (int, map[string]any) {
	t.Helper()
	resp, err := postForm(t, s.client, s.guard.URL+"/saml/acs", form)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var m map[string]any
	if resp.StatusCode < 300 { // rejections are plain text
		if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
			t.Fatal(err)
		}
	}
	return resp.StatusCode, m
}

func TestSAMLFlow(t *testing.T) {
	s := newStack(t, Enforce, true)
	form := s.samlForm(t)
	if form.Get(FormCountersig) == "" {
		t.Fatalf("edge did not add %s to the login form: %v", FormCountersig, form)
	}
	code, body := s.postACS(t, form)
	if code != 200 || body["saml_subject"] != "alice@example.com" || body["pq_verified"] != true || body["relay_state"] != "/home" {
		t.Fatalf("got %d %v", code, body)
	}
	// The app must receive the form the IDP produced, nothing more.
	if body["extra_fields_seen_by_app"] != float64(0) {
		t.Fatalf("countersignature field leaked to the app: %v", body)
	}
}

// An assertion with a valid RSA signature but no countersignature, as an
// attacker holding the IdP's recovered RSA key could produce.
func TestForgedSAMLRejected(t *testing.T) {
	s := newStack(t, Enforce, true)
	forged := demo.NewSAMLResponse(s.idpKey, "test", "admin@example.com", time.Now())
	if code, _ := s.postACS(t, url.Values{"SAMLResponse": {forged}}); code != 401 {
		t.Fatalf("no countersignature: got %d, want 401", code)
	}
	// Borrowing the countersignature of a genuine login fails too.
	genuine := s.samlForm(t)
	if code, _ := s.postACS(t, url.Values{"SAMLResponse": {forged}, FormCountersig: genuine[FormCountersig]}); code != 401 {
		t.Fatalf("borrowed countersignature: got %d, want 401", code)
	}
	// Other form posts are not affected.
	resp, err := postForm(t, s.client, s.guard.URL+"/anything", url.Values{"q": {"x"}})
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode == 401 && resp.Header.Get("WWW-Authenticate") != "" {
		t.Fatal("guard rejected an ordinary form post")
	}
}

// A SAML countersignature must not be accepted for a bearer token, even if
// someone sends the SAML value itself as the token.
func TestCountersigUseChecked(t *testing.T) {
	s := newStack(t, Enforce, false)
	form := s.samlForm(t)
	code, _ := s.call(t, form.Get("SAMLResponse"), map[string]string{HeaderCountersig: form.Get(FormCountersig)})
	if code != 401 {
		t.Fatalf("SAML countersignature accepted for a bearer token: got %d", code)
	}
	// The edge records the IDP name and its own URL in every countersignature.
	set, err := keys.NewSet(s.signer.Public())
	if err != nil {
		t.Fatal(err)
	}
	res, err := countersign.Verify(set, []byte(form.Get("SAMLResponse")), form.Get(FormCountersig), countersign.Expect{
		Uses: countersign.FormUses, Now: time.Now(), Algs: keys.Algorithms(),
	})
	if err != nil || res.IDP != "test-idp" || res.Iss != "https://edge.test" || res.Use != countersign.UseSAML {
		t.Fatalf("%+v %v", res, err)
	}
}

// SCIM: a legacy provisioning client with a static bearer token talks plain
// HTTP to the egress proxy, which reaches the app through its guard.
func TestSCIMThroughEgress(t *testing.T) {
	s := newStack(t, Enforce, true)
	post := func(base string, c *http.Client) (int, map[string]any) {
		req, _ := http.NewRequestWithContext(context.Background(), "POST", base+"/scim/v2/Users", strings.NewReader(`{"userName":"bob@example.com"}`))
		req.Header.Set("Authorization", "Bearer scim-secret")
		req.Header.Set("Content-Type", "application/scim+json")
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var m map[string]any
		if resp.StatusCode < 300 { // rejections are plain text
			if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
				t.Fatal(err)
			}
		}
		return resp.StatusCode, m
	}
	code, body := post(s.egress.URL, http.DefaultClient)
	if code != 201 || body["userName"] != "bob@example.com" || body["pq_verified"] != true {
		t.Fatalf("through egress: got %d %v", code, body)
	}
	if g, _ := body["client_tls_kex"].(string); !strings.Contains(g, "MLKEM") {
		t.Fatalf("egress hop was not post-quantum: %q", g)
	}
	// The same token sent straight to the guard, as a thief would.
	if code, _ := post(s.guard.URL, s.client); code != 401 {
		t.Fatalf("stolen SCIM token without countersignature: got %d, want 401", code)
	}
}

// postForm posts a form with the test's context.
func postForm(t *testing.T, c *http.Client, u string, form url.Values) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, u, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return c.Do(req)
}

// getURL sends a GET with the test's context.
func getURL(t *testing.T, c *http.Client, u string) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	return c.Do(req)
}

func TestTokenPathMatcher(t *testing.T) {
	m := tokenPathMatcher(config.DefaultTokenPaths)
	for path, want := range map[string]bool{
		"/protocol/openid-connect/token":                       true,
		"/realms/pquantproxy/protocol/openid-connect/token":    true, // Keycloak
		"/contoso.onmicrosoft.com/oauth2/v2.0/token":           true, // Entra ID
		"/oauth2/default/v1/token":                             true, // Okta
		"/oauth/token":                                         true, // Auth0
		"/realms/pquantproxy/protocol/openid-connect/userinfo": false,
		"/realms/pquantproxy/protocol/openid-connect/tokens":   false,
		"/mytoken": false,
		"/":        false,
	} {
		if got := m(path); got != want {
			t.Errorf("%s: got %v, want %v", path, got, want)
		}
	}
	custom := tokenPathMatcher([]string{"as/token.oauth2", ""})
	if !custom("/as/token.oauth2") || !custom("/ping/as/token.oauth2") || custom("/xas/token.oauth2") {
		t.Error("a path without a leading slash must match at a / boundary")
	}
}
