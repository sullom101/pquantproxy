package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/jose"
	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/keys/local"
	"github.com/sullom101/pquantproxy/internal/keyset"
)

func do(t *testing.T, h http.Handler, method, path, ctype, body string, hdr map[string]string) (int, Echo) {
	t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), method, path, strings.NewReader(body))
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var e Echo
	_ = json.Unmarshal(rec.Body.Bytes(), &e)
	return rec.Code, e
}

func TestEcho(t *testing.T) {
	h := (&app{}).handler()
	code, e := do(t, h, "GET", "/orders/1", "", "", map[string]string{"Authorization": "Bearer abc", "X-PQ-Authorization": "Bearer abc"})
	if code != 200 || e.Path != "/orders/1" || e.Headers["authorization"] != "Bearer abc" || e.Headers["x-pq-authorization"] != "Bearer abc" {
		t.Fatalf("%d %+v", code, e)
	}
	saml := base64.StdEncoding.EncodeToString([]byte(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><saml:Assertion><saml:Subject><saml:NameID> alice </saml:NameID></saml:Subject></saml:Assertion></samlp:Response>`))
	form := url.Values{"SAMLResponse": {saml}, "RelayState": {"x"}}
	code, e = do(t, h, "POST", "/saml/acs", "application/x-www-form-urlencoded", form.Encode(), nil)
	if code != 200 || e.NameID != "alice" || !slices.Equal(e.FormFields, []string{"RelayState", "SAMLResponse"}) {
		t.Fatalf("%d %+v", code, e)
	}
	if nameID("%%%") != "" || nameID(base64.StdEncoding.EncodeToString([]byte("<a>"))) != "" {
		t.Fatal("bad SAML must give no NameID")
	}
	if code, _ := do(t, h, "POST", "/scim/v2/Users", "application/scim+json", `{"userName":"bob"}`, nil); code != http.StatusCreated {
		t.Fatalf("SCIM create: %d", code)
	}
}

func TestKeysetCopyAndRogue(t *testing.T) {
	saved := keyset.RootAlgorithms
	keyset.RootAlgorithms = append(slices.Clone(saved), keys.MLDSA44)
	t.Cleanup(func() { keyset.RootAlgorithms = saved })
	dir := t.TempDir()
	mk := func(name string) keys.Signer {
		if _, err := local.Generate(filepath.Join(dir, name), keys.MLDSA44); err != nil {
			t.Fatal(err)
		}
		st, _ := local.Load(filepath.Join(dir, name))
		s, err := st.Signer()
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	good, rogue, edgeKey := mk("good"), mk("rogue"), mk("edge")
	now := time.Now()
	pk := edgeKey.Public()
	raw, err := keyset.Build(keyset.Payload{Issuer: "https://edge", IDP: "keycloak", Seq: 3, IAT: now.Unix(), Exp: now.Add(time.Hour).Unix(),
		Keys: []keyset.Key{{Kty: "AKP", Alg: string(pk.Alg), KID: pk.KID, Pub: jose.FromPublicKey(pk).Pub, Status: keys.StatusActive}}})
	if err == nil {
		raw, err = keyset.AddSignature(context.Background(), raw, good)
	}
	if err != nil {
		t.Fatal(err)
	}
	edge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(raw) }))
	defer edge.Close()
	a := &app{keysetURL: edge.URL, client: edge.Client(), rogue: rogue}
	h := a.handler()
	get := func() []byte {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), "GET", "/keyset", nil))
		if rec.Code != 200 {
			t.Fatalf("/keyset %d %s", rec.Code, rec.Body)
		}
		return rec.Body.Bytes()
	}
	if _, err := keyset.Verify(get(), []keys.PublicKey{good.Public()}, keyset.Expect{IDP: "keycloak"}); err != nil {
		t.Fatalf("copy: %v", err)
	}
	if code, _ := do(t, h, "POST", "/keyset/rogue", "", "", nil); code != http.StatusNoContent {
		t.Fatal(code)
	}
	bad := get()
	if _, err := keyset.Verify(bad, []keys.PublicKey{good.Public()}, keyset.Expect{IDP: "keycloak"}); err == nil {
		t.Fatal("rogue key set verified with the pinned root")
	}
	s, err := keyset.Verify(bad, []keys.PublicKey{rogue.Public()}, keyset.Expect{IDP: "keycloak"})
	if err != nil || s.Payload.Seq != 1003 {
		t.Fatalf("rogue: %v %+v", err, s)
	}
	do(t, h, "POST", "/keyset/good", "", "", nil)
	if _, err := keyset.Verify(get(), []keys.PublicKey{good.Public()}, keyset.Expect{IDP: "keycloak"}); err != nil {
		t.Fatalf("back to good: %v", err)
	}
	if code, _ := do(t, (&app{}).handler(), "POST", "/keyset/rogue", "", "", nil); code != http.StatusNotFound {
		t.Fatal("rogue without a root")
	}
}
