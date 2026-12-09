package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/demo"
	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/upstream"
)

// TestEdgeWarnsUnlistedIssuer checks that the edge warns, once per value,
// when it countersigns a login whose issuer the IdP does not list: guards
// cannot match a forged copy of such a login to the IdP, so a rule that
// enforces the IdP would not block it. A SAML login from an IdP with no
// saml_entity_ids once stayed forgeable after enforce with no warning.
func TestEdgeWarnsUnlistedIssuer(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	jwt := func(iss string) string {
		tok, err := demo.SignRS256(key, "k1", map[string]any{"iss": iss, "sub": "alice", "exp": now.Add(time.Hour).Unix()})
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	var tokIss, samlIss string
	backend := rtFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/token" {
			return &http.Response{StatusCode: 200, Request: r, Header: http.Header{"Content-Type": {"application/json"}},
				Body: io.NopCloser(strings.NewReader(`{"access_token":"` + jwt(tokIss) + `","id_token":"` + jwt(tokIss) + `"}`))}, nil
		}
		page := `<form method="post"><input type="hidden" name="SAMLResponse" value="` + demo.NewSAMLResponse(key, samlIss, "alice", now) + `"></form>`
		return &http.Response{StatusCode: 200, Request: r, Header: http.Header{"Content-Type": {"text/html"}},
			Body: io.NopCloser(strings.NewReader(page))}, nil
	})
	var logs bytes.Buffer
	h := NewEdge(EdgeConfig{
		Backend: backend, Signer: soft(t, keys.MLDSA65), IDP: "corp", Iss: "https://edge.test",
		TokenPaths: []string{"/token"}, Wrap: true, FormFields: []string{"SAMLResponse"},
		Issuers: []string{"https://login.test"}, SAMLIssuers: []string{"https://login.test/saml"},
		Log: slog.New(slog.NewTextHandler(&logs, nil)),
	})
	call := func(path string) {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodPost, "https://edge.test"+path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d", path, rec.Code)
		}
	}

	tokIss, samlIss = "https://login.test", "https://login.test/saml"
	call("/token")
	call("/sso")
	if strings.Contains(logs.String(), "Countersigned a login") {
		t.Fatalf("listed issuers should not warn:\n%s", logs.String())
	}

	tokIss, samlIss = "https://other.test", "https://other.test/saml"
	for range 2 {
		call("/token")
		call("/sso")
	}
	out := logs.String()
	for _, want := range []string{
		`not in IdP corp's issuers`, "issuer=https://other.test\n",
		`not in IdP corp's saml_entity_ids`, `issuer=https://other.test/saml`, `-saml-entity-id`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("logs lack %q:\n%s", want, out)
		}
	}
	if n := strings.Count(out, "Countersigned a login"); n != 2 {
		t.Errorf("want one warning per unlisted issuer (2), got %d:\n%s", n, out)
	}
}

// TestEdgeFormPaths: with form_paths set, the edge countersigns a login
// form only on those IdP paths. A page elsewhere that shows the same field
// (one that echoes a request parameter, say) gets no countersignature.
func TestEdgeFormPaths(t *testing.T) {
	const page = `<form method="post" action="https://sp/acs"><input type="hidden" name="SAMLResponse" value="PHNhbWw+"/></form>`
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, page)
	}))
	t.Cleanup(idp.Close)
	priv, _ := keys.GeneratePrivate(keys.MLDSA44)
	signer, err := keys.NewSoftSigner(keys.MLDSA44, priv, keys.BackendLocal)
	if err != nil {
		t.Fatal(err)
	}
	set, _ := keys.NewSet(signer.Public())
	pool, err := upstream.New([]string{idp.URL}, upstream.Options{})
	if err != nil {
		t.Fatal(err)
	}
	signed := func(paths []string, path string) bool {
		t.Helper()
		edge := httptest.NewServer(NewEdge(EdgeConfig{
			Backend: pool, Signer: signer, Keys: set, IDP: "idp", FormFields: []string{"SAMLResponse"}, FormPaths: paths,
			Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		}))
		defer edge.Close()
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, edge.URL+path, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return strings.Contains(string(b), FormCountersig)
	}
	limited := []string{"/protocol/saml"}
	if !signed(limited, "/realms/corp/protocol/saml") {
		t.Error("the login form on a listed path was not countersigned")
	}
	if signed(limited, "/realms/corp/account/error") {
		t.Error("a form on a path outside form_paths was countersigned")
	}
	if !signed(nil, "/realms/corp/account/error") {
		t.Error("with no form_paths, every path is countersigned")
	}
}
