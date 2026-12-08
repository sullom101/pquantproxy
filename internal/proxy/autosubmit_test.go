package proxy

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/demo"
	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/upstream"
)

// TestAutoSubmitCountersigned checks the JSON form of a login page that
// authentik's flow API returns when the login has an interactive step:
// the edge adds PQCountersig to "attrs", and the guard accepts the posted
// fields. Without it, the guard refuses them.
func TestAutoSubmitCountersigned(t *testing.T) {
	s := newStack(t, Enforce, true)
	samlResp := demo.NewSAMLResponse(s.idpKey, "test", "alice@example.com", time.Now())
	var reply []byte
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(reply)
	}))
	t.Cleanup(idp.Close)
	set, err := keys.NewSet(s.signer.Public())
	if err != nil {
		t.Fatal(err)
	}
	pool, err := upstream.New([]string{idp.URL}, upstream.Options{})
	if err != nil {
		t.Fatal(err)
	}
	edge := httptest.NewServer(NewEdge(EdgeConfig{
		Backend: pool, Signer: s.signer, Keys: set, Iss: "https://edge.test", IDP: "test-idp",
		FormFields: []string{"SAMLResponse", "wresult"}, FormTTL: time.Minute, MaxTTL: time.Hour,
		Log: slog.New(slog.DiscardHandler),
	}))
	t.Cleanup(edge.Close)
	fetch := func(body any) map[string]any {
		t.Helper()
		var err error
		if reply, err = json.Marshal(body); err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequestWithContext(t.Context(), "GET", edge.URL+"/api/v3/flows/executor/consent/", nil)
		resp, err := edge.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(resp.Body)
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("edge answered %s: %v", raw, err)
		}
		return m
	}

	got := fetch(map[string]any{
		"component": "ak-stage-autosubmit", "url": s.guard.URL + "/saml/acs", "title": "Redirecting",
		"attrs": map[string]string{"SAMLResponse": samlResp, "RelayState": "/home"},
	})
	if got["url"] != s.guard.URL+"/saml/acs" || got["title"] != "Redirecting" {
		t.Fatalf("the edge changed other fields: %v", got)
	}
	attrs, _ := got["attrs"].(map[string]any)
	form := url.Values{}
	for k, v := range attrs {
		str, _ := v.(string)
		form.Set(k, str)
	}
	if form.Get(FormCountersig) == "" || form.Get("SAMLResponse") != samlResp || form.Get("RelayState") != "/home" {
		t.Fatalf("attrs after the edge: %v", attrs)
	}
	if code, body := s.postACS(t, form); code != 200 || body["saml_subject"] != "alice@example.com" {
		t.Fatalf("guard answered %d %v", code, body)
	}
	form.Del(FormCountersig)
	if code, _ := s.postACS(t, form); code != 401 {
		t.Fatalf("without the countersignature the guard answered %d, want 401", code)
	}

	// Other JSON from the IdP, and auto-submit steps without a protected
	// field, pass through unchanged.
	for _, body := range []map[string]any{
		{"component": "ak-stage-identification", "attrs": map[string]string{"SAMLResponse": samlResp}},
		{"component": "ak-stage-autosubmit", "url": "https://sp.test/", "attrs": map[string]string{"code": "abc"}},
		{"component": "ak-stage-autosubmit", "url": "https://sp.test/"},
	} {
		got := fetch(body)
		if attrs, _ := got["attrs"].(map[string]any); attrs[FormCountersig] != nil {
			t.Errorf("the edge countersigned %v", body)
		}
	}
}
