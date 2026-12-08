package proxy

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/config"
	"github.com/sullom101/pquantproxy/internal/countersign"
	"github.com/sullom101/pquantproxy/internal/decision"
)

// TestGuardFormBypass checks that a posted SAML or WS-Federation field is
// checked however the request carries it. The guard once checked only
// urlencoded POST bodies that Go parsed without error, so a forged
// SAMLResponse sent as multipart, with one bad escape, with a semicolon or
// in the query string reached the app unchecked in enforce mode; most SAML
// libraries read the field from all of those.
func TestGuardFormBypass(t *testing.T) {
	g, _ := coreFixture(t, config.ModeEnforce, nil)
	const forged = "PHNhbWxwOlJlc3BvbnNlLz4=" // base64 of <samlp:Response/>
	mp := func(disposition, value string) string {
		return "--B\r\nContent-Disposition: form-data; " + disposition + "\r\n\r\n" + value + "\r\n--B--\r\n"
	}
	form := "application/x-www-form-urlencoded"
	cases := []struct {
		name, method, query, ct, enc, body string
		tooLarge                           bool
		want                               decision.Reason
	}{
		{name: "plain form", method: "POST", ct: form, body: "SAMLResponse=" + forged, want: decision.Missing},
		{name: "bad escape", method: "POST", ct: form, body: "SAMLResponse=" + forged + "&x=%zz", want: decision.Missing},
		{name: "semicolon", method: "POST", ct: form, body: "SAMLResponse=" + forged + ";x=1", want: decision.Missing},
		{name: "other letter case", method: "POST", ct: form, body: "samlresponse=" + forged, want: decision.Missing},
		{name: "escaped name", method: "POST", ct: form, body: "SAML%52esponse=" + forged, want: decision.Missing},
		{name: "odd content type", method: "POST", ct: form + ";;", body: "SAMLResponse=" + forged, want: decision.Missing},
		{name: "no content type", method: "POST", body: "SAMLResponse=" + forged, want: decision.Missing},
		{name: "PUT", method: "PUT", ct: form, body: "SAMLResponse=" + forged, want: decision.Missing},
		{name: "compressed", method: "POST", ct: form, enc: "gzip", body: "\x1f\x8b\x08\x00", want: decision.Missing},
		{name: "multipart", method: "POST", ct: "multipart/form-data; boundary=B", body: mp(`name="SAMLResponse"`, forged), want: decision.Missing},
		{name: "multipart wresult", method: "POST", ct: "multipart/form-data; boundary=B", body: mp(`name="wresult"`, "<t/>"), want: decision.Missing},
		{name: "multipart encoded name", method: "POST", ct: "multipart/form-data; boundary=B", body: mp(`name*=utf-8''SAML%52esponse`, forged), want: decision.Missing},
		{name: "multipart broken", method: "POST", ct: "multipart/form-data; boundary=B", body: "--B\r\nContent-Disposition: form-data; name=\"SAMLResponse\"\r\n\r\n" + forged, want: decision.Missing},
		{name: "query on GET", method: "GET", query: "SAMLResponse=" + forged, want: decision.Missing},
		{name: "query on POST", method: "POST", query: "SAMLResponse=" + forged, ct: form, body: "RelayState=x", want: decision.Missing},
		{name: "multipart too large", method: "POST", ct: "multipart/form-data; boundary=B", tooLarge: true, want: decision.TooLarge},
		{name: "no content type too large", method: "POST", tooLarge: true, want: decision.TooLarge},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := hdr("Content-Type", c.ct, "Content-Encoding", c.enc)
			if c.ct == "" {
				h.Del("Content-Type")
			}
			res := g.Check(context.Background(), GuardRequest{Method: c.method, Path: "/acs", Query: c.query, Header: h, Body: []byte(c.body), BodyTooLarge: c.tooLarge})
			if !res.Checked || res.Decision.Outcome != decision.Deny || res.Decision.Reason != c.want {
				t.Fatalf("got checked=%v %s/%s, want deny/%s", res.Checked, res.Decision.Outcome, res.Decision.Reason, c.want)
			}
		})
	}

	// Requests that only mention the names in their content, not as a
	// field, carry nothing to check.
	for name, r := range map[string]GuardRequest{
		"json":        {Method: "POST", Header: hdr("Content-Type", "application/json"), Body: []byte(`{"note":"SAMLResponse=abc"}`)},
		"upload":      {Method: "POST", Header: hdr("Content-Type", "multipart/form-data; boundary=B"), Body: []byte(mp(`name="file"; filename="log.txt"`, "SAMLResponse=abc wresult"))},
		"other field": {Method: "POST", Header: hdr("Content-Type", form), Body: []byte("note=SAMLResponse")},
		"large json":  {Method: "POST", Header: hdr("Content-Type", "application/json"), BodyTooLarge: true},
		"plain query": {Method: "GET", Query: "q=wresult"},
	} {
		if res := g.Check(context.Background(), r); res.Checked {
			t.Errorf("%s: checked (%s/%s), want nothing to check", name, res.Decision.Outcome, res.Decision.Reason)
		}
	}
}

// TestGuardFormSigned checks that a countersigned form still passes, and
// that a second copy of the field in another letter case is refused:
// some frameworks read form names without regard to case.
func TestGuardFormSigned(t *testing.T) {
	g, s := coreFixture(t, config.ModeEnforce, nil)
	const v = "PHNhbWxwOlJlc3BvbnNlLz4="
	now := time.Now()
	cs, err := countersign.Sign(context.Background(), s, []byte(v), countersign.Claims{Use: countersign.UseSAML, IDP: "idp", IAT: now.Unix(), Exp: now.Add(time.Minute).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	signed := url.Values{"SAMLResponse": {v}, FormCountersig: {cs}}.Encode()
	h := hdr("Content-Type", "application/x-www-form-urlencoded")
	if res := g.Check(context.Background(), GuardRequest{Method: "POST", Header: h, Body: []byte(signed)}); res.Decision.Outcome != decision.Allow {
		t.Fatalf("signed form: %s/%s", res.Decision.Outcome, res.Decision.Reason)
	}
	if res := g.Check(context.Background(), GuardRequest{Method: "POST", Header: h, Body: []byte(signed + "&samlresponse=forged")}); res.Decision.Outcome != decision.Deny {
		t.Fatalf("signed form plus a case variant: %s/%s", res.Decision.Outcome, res.Decision.Reason)
	}
}

// TestInlineGuardReadsMultipart checks that the inline guard hands
// multipart and query fields to the check, and still forwards other posts.
func TestInlineGuardReadsMultipart(t *testing.T) {
	g, _ := coreFixture(t, config.ModeEnforce, nil)
	reached := 0
	backend := rtFunc(func(r *http.Request) (*http.Response, error) {
		reached++
		return &http.Response{StatusCode: 200, Request: r, Header: http.Header{}, Body: http.NoBody}, nil
	})
	h := NewInlineGuard(g, "app", backend, true, slog.New(slog.DiscardHandler))
	send := func(method, target, ct, body string) int {
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(context.Background(), method, target, strings.NewReader(body))
		req.Header.Set("Content-Type", ct)
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := send("POST", "https://app.test/acs", "multipart/form-data; boundary=B",
		"--B\r\nContent-Disposition: form-data; name=\"SAMLResponse\"\r\n\r\nPHNhbWw+\r\n--B--\r\n"); code != http.StatusUnauthorized {
		t.Errorf("multipart SAMLResponse: status %d, want 401", code)
	}
	if code := send("GET", "https://app.test/acs?SAMLResponse=PHNhbWw%2B", "", ""); code != http.StatusUnauthorized {
		t.Errorf("SAMLResponse in the query: status %d, want 401", code)
	}
	if code := send("POST", "https://app.test/upload", "multipart/form-data; boundary=B",
		"--B\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n\r\nhello\r\n--B--\r\n"); code != http.StatusOK || reached != 1 {
		t.Errorf("ordinary upload: status %d, reached app %d times", code, reached)
	}
}
