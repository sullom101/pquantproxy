//go:build integration

package integration

import (
	"html"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/sullom101/pquantproxy/internal/decision"
	"github.com/sullom101/pquantproxy/pkg/verify"
)

type field struct{ name, value string }

var (
	postFormRE = regexp.MustCompile(`(?is)<form[^>]*>`)
	inputRE    = regexp.MustCompile(`(?is)<input[^>]*>`)
	nameRE     = regexp.MustCompile(`(?i)\bname="([^"]*)"`)
	valueRE    = regexp.MustCompile(`(?i)\bvalue="([^"]*)"`)
)

// samlLogin logs alice in through the edge with IdP-initiated SSO and
// returns the auto-post page's target and fields, in page order.
func samlLogin(t *testing.T) (string, []field) {
	t.Helper()
	c := withJar(newClient())
	page := get(t, c, "https://edge:8443"+realm+"/protocol/saml/clients/saml-sp", nil)
	want(t, page, http.StatusOK)
	r := login(t, c, page)
	want(t, r, http.StatusOK)
	form := postFormRE.Find(r.Body)
	m := actionRE.FindSubmatch(form)
	if m == nil {
		t.Fatalf("no auto-post form: %.400s", r.Body)
	}
	var fields []field
	for _, in := range inputRE.FindAll(r.Body, -1) {
		n, v := nameRE.FindSubmatch(in), valueRE.FindSubmatch(in)
		if n == nil || v == nil {
			continue
		}
		fields = append(fields, field{string(n[1]), html.UnescapeString(string(v[1]))})
	}
	for _, f := range fields {
		if f.name == "SAMLResponse" {
			remember(f.value)
		}
	}
	return html.UnescapeString(string(m[1])), fields
}

func index(fs []field, name string) int {
	return slices.IndexFunc(fs, func(f field) bool { return f.name == name })
}

func formOf(fs []field, skip string) url.Values {
	v := url.Values{}
	for _, f := range fs {
		if f.name != skip {
			v.Add(f.name, f.value)
		}
	}
	return v
}

// 7.
func TestSAMLIdPInitiated(t *testing.T) {
	action, fs := samlLogin(t)
	if action != "https://guard-inline:9443/saml/acs" {
		t.Fatalf("auto-post goes to %q", action)
	}
	sr, pq := index(fs, "SAMLResponse"), index(fs, verify.FormField)
	if sr < 0 || pq != sr+1 {
		t.Fatalf("want %s right after SAMLResponse, got fields %v", verify.FormField, fs)
	}
	r := postForm(t, newClient(), action, formOf(fs, ""), nil)
	want(t, r, http.StatusOK)
	e := r.echo(t)
	if e.NameID != cred(t, "KC_TEST_USER") {
		t.Fatalf("NameID %q", e.NameID)
	}
	if slices.Contains(e.FormFields, verify.FormField) {
		t.Fatal("the guard passed PQCountersig to the app")
	}
}

// 8.
func TestSAMLStrippedCountersig(t *testing.T) {
	action, fs := samlLogin(t)
	r := postForm(t, newClient(), action, formOf(fs, verify.FormField), nil)
	wantDeny(t, r, http.StatusUnauthorized, decision.Missing)
}

// 9. Envoy checks the form through ext_authz with the request body, but a
// gateway cannot change the body, so the app sees PQCountersig too. Apps
// behind a gateway ignore unknown form fields.
func TestSAMLViaEnvoy(t *testing.T) {
	_, fs := samlLogin(t)
	r := postForm(t, newClient(), "https://envoy:10000/saml/acs", formOf(fs, ""), nil)
	want(t, r, http.StatusOK)
	e := r.echo(t)
	if e.NameID != cred(t, "KC_TEST_USER") {
		t.Fatalf("NameID %q", e.NameID)
	}
	if !slices.Contains(e.FormFields, verify.FormField) {
		t.Fatalf("expected the app to see %s through Envoy, got %v", verify.FormField, e.FormFields)
	}
	r = postForm(t, newClient(), "https://envoy:10000/saml/acs", formOf(fs, verify.FormField), nil)
	want(t, r, http.StatusUnauthorized)
}

// 10. A real SAML response without its countersignature, sent in a form
// the guard does not verify (multipart, a malformed escape, the query
// string), is still refused: through the inline guard and through Envoy.
// These once reached the app unchecked in enforce mode.
func TestSAMLOtherEncodingsRefused(t *testing.T) {
	_, fs := samlLogin(t)
	form := formOf(fs, verify.FormField)
	var mp strings.Builder
	w := multipart.NewWriter(&mp)
	for k, vs := range form {
		for _, v := range vs {
			if err := w.WriteField(k, v); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	for _, acs := range []string{"https://guard-inline:9443/saml/acs", "https://envoy:10000/saml/acs"} {
		r := send(t, newClient(), http.MethodPost, acs, map[string]string{"Content-Type": w.FormDataContentType()}, strings.NewReader(mp.String()))
		wantDeny(t, r, http.StatusUnauthorized, decision.Missing)
		r = send(t, newClient(), http.MethodPost, acs, map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, strings.NewReader(form.Encode()+"&x=%zz"))
		wantDeny(t, r, http.StatusUnauthorized, decision.Missing)
		r = send(t, newClient(), http.MethodGet, acs+"?"+form.Encode(), nil, nil)
		wantDeny(t, r, http.StatusUnauthorized, decision.Missing)
	}
}
