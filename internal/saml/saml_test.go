package saml

import (
	"bytes"
	"encoding/base64"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sample(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", filepath.Base(name))) //nolint:gosec // test reads its own testdata files
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestReadSamples(t *testing.T) {
	cases := map[string]Info{
		"keycloak-response.xml":   {"https://keycloak.example.test/realms/staff", "https://app.example.test/saml/metadata", "alice"},
		"okta-response.xml":       {"http://www.okta.com/exkFAKE0000000000001", "https://app.example.test/okta", "alice@example.test"},
		"adfs-wsfed-response.xml": {"http://adfs.example.test/adfs/services/trust", "urn:app:example", `EXAMPLE\bob`},
	}
	for f, want := range cases {
		got, err := Read(sample(t, f))
		if err != nil || got != want {
			t.Errorf("%s: %+v %v", f, got, err)
		}
	}
	// Issuer works on the base64 form value, with the line breaks some IdPs add.
	b64 := base64.StdEncoding.EncodeToString(sample(t, "okta-response.xml"))
	var wrapped strings.Builder
	for i := 0; i < len(b64); i += 76 {
		wrapped.WriteString(b64[i:min(i+76, len(b64))] + "\r\n")
	}
	if iss, err := Issuer(wrapped.String()); err != nil || iss != "http://www.okta.com/exkFAKE0000000000001" {
		t.Fatal(iss, err)
	}
}

func TestReadRejects(t *testing.T) {
	deep := strings.Repeat("<a>", MaxDepth+1) + strings.Repeat("</a>", MaxDepth+1)
	cases := map[string]string{
		"doctype":         `<!DOCTYPE r [<!ENTITY x "y">]><Response><Issuer>&x;</Issuer></Response>`,
		"external entity": `<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><Response><Issuer>&x;</Issuer></Response>`,
		"unknown entity":  `<Response><Issuer>&x;</Issuer></Response>`,
		"too deep":        deep,
		"unclosed":        `<Response><Issuer>a</Issuer>`,
		"not xml":         `hello`,
	}
	for name, doc := range cases {
		if _, err := Read([]byte(doc)); !errors.Is(err, ErrXML) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Read(make([]byte, MaxDecoded+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatal(err)
	}
	if _, err := Issuer(base64.StdEncoding.EncodeToString(make([]byte, MaxDecoded+10))); !errors.Is(err, ErrTooLarge) {
		t.Fatal(err)
	}
	if _, err := Issuer("!!!"); !errors.Is(err, ErrXML) {
		t.Fatal(err)
	}
	if _, err := Issuer(base64.StdEncoding.EncodeToString([]byte("<Response/>"))); !errors.Is(err, ErrNoIssuer) {
		t.Fatal(err)
	}
	// Predefined entities are fine.
	if in, err := Read([]byte(`<R><Issuer>a&amp;b</Issuer></R>`)); err != nil || in.Issuer != "a&b" {
		t.Fatal(in, err)
	}
}

const page = `<html><body onload="document.forms[0].submit()"><form method="post" action="https://app/acs">
<input type="hidden" name="SAMLResponse" value="PHg+&#43;"/>
<input data-name="SAMLResponse" value="decoy"/>
<input type=hidden name=RelayState value=/home>
<INPUT TYPE='hidden' NAME='wresult' VALUE='&lt;t:RSTR/&gt;'>
<input type="hidden" name="SAMLResponse" value=""/>
</form></body></html>`

func TestFindAndInject(t *testing.T) {
	fs := FindFields([]byte(page), []string{"SAMLResponse", "wresult"})
	if len(fs) != 2 || fs[0].Name != "SAMLResponse" || fs[0].Value != "PHg++" || fs[1].Name != "wresult" || fs[1].Value != "<t:RSTR/>" {
		t.Fatalf("%+v", fs)
	}
	if rs := FindFields([]byte(page), []string{"relaystate"}); len(rs) != 1 || rs[0].Value != "/home" {
		t.Fatalf("%+v", rs)
	}
	out := InjectAfter([]byte(page), fs[0], "PQCountersig", `a"b<c`)
	want := `value="PHg+&#43;"/><input type="hidden" name="PQCountersig" value="a&#34;b&lt;c"/>`
	if !strings.Contains(string(out), want) {
		t.Fatalf("%s", out)
	}
	// Nothing else changed.
	if string(out[:fs[0].End]) != page[:fs[0].End] || string(out[fs[0].End+len(out)-len(page):]) != page[fs[0].End:] {
		t.Fatal("page changed outside the inserted field")
	}
}

func TestStrip(t *testing.T) {
	body := "SAMLResponse=PHg%2B%2B+x&PQCountersig=abc&RelayState=%2Fhome&PQ%43ountersig=def&x"
	got := string(Strip([]byte(body), "PQCountersig"))
	if got != "SAMLResponse=PHg%2B%2B+x&RelayState=%2Fhome&x" {
		t.Fatal(got)
	}
	if string(Strip([]byte("a=1"), "b")) != "a=1" || len(Strip(nil, "a")) != 0 {
		t.Fatal("strip changed an unrelated body")
	}
}

func FuzzSAMLForm(f *testing.F) {
	f.Add([]byte(page), []byte("SAMLResponse=PHg%2B&PQCountersig=x&RelayState=y"))
	f.Add(sample(f, "okta-response.xml"), []byte("wresult=%3Cx%2F%3E&PQCountersig=1"))
	f.Add([]byte(`<input name="SAMLResponse" value='x'>`), []byte("&&=&PQCountersig"))
	f.Fuzz(func(t *testing.T, pg, body []byte) {
		for _, fl := range FindFields(pg, []string{"SAMLResponse", "wresult"}) {
			out := InjectAfter(pg, fl, "PQCountersig", "cs")
			if !bytes.Equal(out[:fl.End], pg[:fl.End]) || !bytes.Equal(out[len(out)-(len(pg)-fl.End):], pg[fl.End:]) {
				t.Fatal("inject changed the page")
			}
		}
		stripped := Strip(body, "PQCountersig")
		if vals, err := url.ParseQuery(string(stripped)); err == nil && vals.Has("PQCountersig") {
			t.Fatalf("field left in %q", stripped)
		}
		// Every kept field is byte-identical to one in the input.
		orig := map[string]bool{}
		for _, p := range bytes.Split(body, []byte("&")) {
			orig[string(p)] = true
		}
		for _, p := range bytes.Split(stripped, []byte("&")) {
			if len(stripped) > 0 && !orig[string(p)] {
				t.Fatalf("field %q was changed", p)
			}
		}
		_, _ = Read(pg)
	})
}
