//go:build integration

package integration

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"html"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/sullom101/pquantproxy/internal/decision"
	"github.com/sullom101/pquantproxy/pkg/verify"
)

const authentikBase = "https://authentik.pq.test:8443"

// authentikChallenge is one step of authentik's flow executor API, which
// its login pages use: the page asks the API what to show next, and posts
// what the user typed back as JSON.
type authentikChallenge struct {
	Component    string            `json:"component"`
	To           string            `json:"to"`
	URL          string            `json:"url"`
	Attrs        map[string]string `json:"attrs"`
	PasswordFlds bool              `json:"password_fields"`
	Token        string            `json:"token"`
}

// authentikSAMLLogin signs the test user in to authentik and starts
// IdP-initiated SAML SSO for the given application, through the edge,
// the way authentik's own login page does. It returns the page's
// auto-submit target and fields: authentik's page turns them into a form
// and posts it to the service provider.
func authentikSAMLLogin(t *testing.T, app string) (string, map[string]string) {
	t.Helper()
	const user = "pq-saml-user"
	pass := cred(t, "AUTHENTIK_TEST_USER_PASSWORD")
	c := withJar(newClient())
	next := authentikBase + "/application/saml/" + app + "/sso/binding/init/"
	for hop := 0; hop < 20; hop++ {
		r := get(t, c, next, nil)
		if r.Status == http.StatusOK && bytes.Contains(r.Body, []byte("SAMLResponse")) {
			return autoPostForm(t, r.Body)
		}
		loc := r.Header.Get("Location")
		if r.Status < 300 || r.Status > 399 || loc == "" {
			t.Fatalf("GET %s: status %d, expected a redirect into an authentik flow: %.400s", next, r.Status, r.Body)
		}
		to, err := url.Parse(next)
		if err != nil {
			t.Fatal(err)
		}
		if to, err = to.Parse(loc); err != nil {
			t.Fatal(err)
		}
		slug, ok := strings.CutPrefix(to.Path, "/if/flow/")
		if !ok {
			next = to.String()
			continue
		}
		api := authentikBase + "/api/v3/flows/executor/" + strings.TrimSuffix(slug, "/") + "/?query=" + url.QueryEscape(to.RawQuery)
		ch := authentikStep(t, c, api, nil)
		for step := 0; ; step++ {
			if step > 10 {
				t.Fatalf("authentik flow %s did not finish", slug)
			}
			switch ch.Component {
			case "ak-stage-identification":
				body := map[string]any{"component": ch.Component, "uid_field": user}
				if ch.PasswordFlds {
					body["password"] = pass
				}
				ch = authentikStep(t, c, api, body)
				continue
			case "ak-stage-password":
				ch = authentikStep(t, c, api, map[string]any{"component": ch.Component, "password": pass})
				continue
			case "ak-stage-consent":
				ch = authentikStep(t, c, api, map[string]any{"component": ch.Component, "token": ch.Token})
				continue
			case "ak-stage-autosubmit":
				return ch.URL, ch.Attrs
			case "xak-flow-redirect":
				next = ch.To
				if u, err := url.Parse(authentikBase + "/"); err == nil {
					if u, err = u.Parse(ch.To); err == nil {
						next = u.String()
					}
				}
			default:
				t.Fatalf("authentik flow %s: unexpected step %q", slug, ch.Component)
			}
			break
		}
	}
	t.Fatal("authentik SSO did not reach the auto-submit step")
	return "", nil
}

// authentikStep reads (body nil) or answers one flow executor step.
func authentikStep(t *testing.T, c *http.Client, api string, body map[string]any) authentikChallenge {
	t.Helper()
	// Like a browser on authentik's page: same-origin Referer and Origin,
	// and the CSRF cookie echoed in a header, which authentik checks once
	// the user is signed in.
	hdr := map[string]string{"Accept": "application/json", "Referer": authentikBase + "/", "Origin": authentikBase}
	if u, err := url.Parse(authentikBase); err == nil {
		for _, ck := range c.Jar.Cookies(u) {
			if ck.Name == "authentik_csrf" {
				hdr["X-authentik-CSRF"] = ck.Value
			}
		}
	}
	method, rd := http.MethodGet, (*bytes.Reader)(nil)
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		method, rd = http.MethodPost, bytes.NewReader(b)
		hdr["Content-Type"] = "application/json"
	}
	var r response
	if rd == nil {
		r = send(t, c, method, api, hdr, http.NoBody)
	} else {
		r = send(t, c, method, api, hdr, rd)
	}
	// authentik answers a POST with a redirect back to the executor.
	for i := 0; i < 5 && r.Status == http.StatusFound; i++ {
		loc := r.Header.Get("Location")
		r = send(t, c, http.MethodGet, authentikBase+loc, map[string]string{"Accept": "application/json"}, http.NoBody)
	}
	want(t, r, http.StatusOK)
	var ch authentikChallenge
	if err := json.Unmarshal(r.Body, &ch); err != nil {
		t.Fatalf("authentik flow executor answered %.400s: %v", r.Body, err)
	}
	return ch
}

// TestAuthentikSAML runs real SAML logins from authentik, in both forms
// authentik's login page delivers them: an HTML auto-post page when the
// flow needs nothing more from the user (pq-saml), and a JSON answer from
// authentik's flow API, from which its page builds the form, after an
// interactive step such as consent (pq-saml-consent). The edge
// countersigns both; the guard accepts the posted fields and refuses them
// without the countersignature.
func TestAuthentikSAML(t *testing.T) {
	applyAuthentikBlueprint(t)
	for _, app := range []string{"pq-saml", "pq-saml-consent"} {
		t.Run(app, func(t *testing.T) {
			action, attrs := authentikSAMLLogin(t, app)
			if action != "https://guard-inline:9443/saml/acs" {
				t.Fatalf("authentik posts the SAML response to %q", action)
			}
			doc, err := base64.StdEncoding.DecodeString(attrs["SAMLResponse"])
			if err != nil || len(doc) == 0 {
				t.Fatalf("no SAMLResponse in authentik's auto-submit step (fields %v): %v", keysOf(attrs), err)
			}
			remember(attrs["SAMLResponse"])
			// The guard config lists this issuer for authentik.
			if !bytes.Contains(doc, []byte(">https://authentik.pq.test:8443/saml/pq-saml</saml:Issuer>")) {
				t.Fatalf("unexpected SAML issuer: %.300s", doc)
			}
			if attrs[verify.FormField] == "" {
				t.Fatalf("the edge did not countersign authentik's SAML response (fields %v)", keysOf(attrs))
			}
			form := url.Values{}
			for k, v := range attrs {
				form.Set(k, v)
			}
			r := postForm(t, newClient(), action, form, nil)
			want(t, r, http.StatusOK)
			if e := r.echo(t); e.NameID != "pq-saml-user" {
				t.Fatalf("NameID %q", e.NameID)
			}
			form.Del(verify.FormField)
			r = postForm(t, newClient(), action, form, nil)
			wantDeny(t, r, http.StatusUnauthorized, decision.Missing)
		})
	}
}

// autoPostForm reads the target and fields of an auto-submitting HTML form.
func autoPostForm(t *testing.T, page []byte) (string, map[string]string) {
	t.Helper()
	m := actionRE.FindSubmatch(postFormRE.Find(page))
	if m == nil {
		t.Fatalf("no auto-post form: %.400s", page)
	}
	fields := map[string]string{}
	for _, in := range inputRE.FindAll(page, -1) {
		n, v := nameRE.FindSubmatch(in), valueRE.FindSubmatch(in)
		if n != nil && v != nil {
			fields[string(n[1])] = html.UnescapeString(string(v[1]))
		}
	}
	return html.UnescapeString(string(m[1])), fields
}

func keysOf(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
