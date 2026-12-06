package scan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/cbom"
	"github.com/sullom101/pquantproxy/internal/jose"
	"github.com/sullom101/pquantproxy/internal/keys"
)

// tlsServer starts an https server that accepts only the given groups.
func tlsServer(t *testing.T, h http.Handler, groups ...tls.CurveID) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{CurvePreferences: groups, MinVersion: tls.VersionTLS12}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // failed handshakes are the point
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return srv, pool
}

func rowsFor(r *Result, check string) []Row {
	var out []Row
	for _, row := range r.Rows {
		if row.Check == check {
			out = append(out, row)
		}
	}
	return out
}

func dump(r *Result) string {
	var b strings.Builder
	for _, row := range r.Rows {
		fmt.Fprintf(&b, "%-8s %-5s %s: %s\n", row.Check, row.Status, row.Target, row.Text)
	}
	for _, n := range r.Needs {
		fmt.Fprintf(&b, "need: %s\n", n)
	}
	return b.String()
}

func TestTLSGroups(t *testing.T) {
	ok := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	for _, c := range []struct {
		name   string
		groups []tls.CurveID
		want   string // accepted list in the OK/WARN row
		pq     bool
	}{
		{"hybrid-x25519", []tls.CurveID{tls.X25519MLKEM768}, "X25519MLKEM768", true},
		{"hybrid-p256", []tls.CurveID{tls.SecP256r1MLKEM768}, "SecP256r1MLKEM768", true},
		{"hybrid-p384", []tls.CurveID{tls.SecP384r1MLKEM1024}, "SecP384r1MLKEM1024", true},
		{"x25519-only", []tls.CurveID{tls.X25519}, "", false},
		{"p256-only", []tls.CurveID{tls.CurveP256}, "", false},
		{"mixed", []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}, "X25519MLKEM768", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv, pool := tlsServer(t, ok, c.groups...)
			r := Run(context.Background(), Options{Endpoints: []string{srv.URL}, RootCAs: pool, Client: srv.Client()})
			rows := rowsFor(r, "tls")
			if len(rows) == 0 || r.Failed {
				t.Fatalf("rows:\n%s", dump(r))
			}
			if c.pq {
				if rows[0].Status != OK || rows[0].Text != "Accepts post-quantum key exchange: "+c.want+"." {
					t.Fatalf("got:\n%s", dump(r))
				}
			} else if rows[0].Status != Warn || !strings.Contains(strings.Join(r.Needs, "\n"), "Turn on X25519MLKEM768") {
				t.Fatalf("got:\n%s", dump(r))
			}
			// Exactly the server's groups were accepted.
			var got []string
			for _, row := range rows {
				got = append(got, row.Text)
			}
			for _, g := range Groups {
				served := false
				for _, sg := range c.groups {
					served = served || sg == g
				}
				if strings.Contains(strings.Join(got, "\n"), groupName(g)+",") || strings.Contains(strings.Join(got, "\n"), groupName(g)+".") || strings.Contains(strings.Join(got, "\n"), groupName(g)+" (") {
					if !served {
						t.Errorf("%s reported but not served:\n%s", groupName(g), dump(r))
					}
				} else if served {
					t.Errorf("%s served but not reported:\n%s", groupName(g), dump(r))
				}
			}
			if len(rowsFor(r, "tls-cert")) != 1 {
				t.Errorf("no certificate row:\n%s", dump(r))
			}
		})
	}
}

func TestTLSUnreachable(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	u := srv.URL
	srv.Close()
	r := Run(context.Background(), Options{Endpoints: []string{u}, Timeout: 2 * time.Second})
	if !r.Failed || !strings.HasPrefix(rowsFor(r, "tls")[0].Text, "Could not check: ") {
		t.Fatalf("got:\n%s", dump(r))
	}
}

func rsaJWK(t *testing.T, bits int, kid string) map[string]string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding
	return map[string]string{"kty": "RSA", "kid": kid, "alg": "RS256", "use": "sig", "n": b64.EncodeToString(k.N.Bytes()), "e": b64.EncodeToString(big.NewInt(int64(k.E)).Bytes())}
}

func akpJWK(t *testing.T) jose.JWK {
	t.Helper()
	priv, err := keys.GeneratePrivate(keys.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	s, err := keys.NewSoftSigner(keys.MLDSA65, priv, keys.BackendLocal)
	if err != nil {
		t.Fatal(err)
	}
	return jose.FromPublicKey(s.Public())
}

// idp serves a discovery document and a key set.
func idp(t *testing.T, algs []string, jwks []any) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/realms/corp/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("scan sent credentials")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": srv.URL + "/realms/corp", "jwks_uri": srv.URL + "/realms/corp/certs", "id_token_signing_alg_values_supported": algs})
	})
	mux.HandleFunc("/realms/corp/certs", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": jwks})
	})
	srv, pool := tlsServer(t, mux, tls.X25519MLKEM768, tls.X25519)
	return srv, pool
}

func TestOIDCClassical(t *testing.T) {
	srv, pool := idp(t, []string{"RS256", "ES256"}, []any{rsaJWK(t, 2048, "rsa1"), rsaJWK(t, 1024, "weak"), map[string]string{"kty": "oct", "k": "c2VjcmV0"}})
	r := Run(context.Background(), Options{Issuer: srv.URL + "/realms/corp", RootCAs: pool, Client: srv.Client()})
	got := dump(r)
	for _, want := range []string{
		"oidc     WARN  " + srv.URL + "/realms/corp: ID tokens are signed with RS256, ES256 only. A quantum computer could forge these signatures.",
		"jwks     WARN  " + srv.URL + "/realms/corp: Signing key rsa1: RSA, 2048 bits (classical; a quantum computer could forge its signatures).",
		"Signing key weak: RSA, 1024 bits. This is too small even against today's computers",
		"tls      OK    " + strings.TrimPrefix(srv.URL, "https://") + ": Accepts post-quantum key exchange: X25519MLKEM768.",
		"need: Put a pquantproxy edge in front of the identity provider so its tokens get a post-quantum (ML-DSA) countersignature",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if r.Failed {
		t.Errorf("failed:\n%s", got)
	}
}

func TestOIDCPostQuantum(t *testing.T) {
	srv, pool := idp(t, []string{"ML-DSA-65"}, []any{akpJWK(t)})
	r := Run(context.Background(), Options{Issuer: srv.URL + "/realms/corp", RootCAs: pool, Client: srv.Client()})
	got := dump(r)
	if !strings.Contains(got, "oidc     OK    ") || !strings.Contains(got, "(post-quantum).") || strings.Contains(got, "need: Put a pquantproxy edge") {
		t.Fatalf("got:\n%s", got)
	}
	bom, err := r.BOM.JSON(testMeta())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(bom), `"crypto:algorithm:ML-DSA-65"`) || !strings.Contains(string(bom), `"crypto:protocol:tls:`) {
		t.Fatalf("BOM:\n%s", bom)
	}
}

func TestOIDCErrors(t *testing.T) {
	srv, pool := tlsServer(t, http.NotFoundHandler(), tls.X25519MLKEM768)
	r := Run(context.Background(), Options{Issuer: srv.URL, RootCAs: pool, Client: srv.Client()})
	if !r.Failed || !strings.Contains(dump(r), "answered 404 Not Found") {
		t.Fatalf("got:\n%s", dump(r))
	}
	r = Run(context.Background(), Options{Issuer: "https://user:pw@login.example.com"}) //nolint:gosec // a fake URL that must be refused
	if !r.Failed || !strings.Contains(dump(r), "user name or password") {
		t.Fatalf("got:\n%s", dump(r))
	}
	if _, err := CheckURL("ftp://x"); err == nil {
		t.Error("ftp accepted")
	}
	if _, err := CheckURL("https://u@x"); !errors.Is(err, ErrCredentials) {
		t.Error("user accepted")
	}
}

func selfSigned(t *testing.T, cn string, notAfter time.Time) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

func TestSAMLMetadata(t *testing.T) {
	signing := selfSigned(t, "idp-signing", time.Now().Add(10*24*time.Hour))
	enc := selfSigned(t, "idp-encryption", time.Now().Add(365*24*time.Hour))
	meta := `<?xml version="1.0"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" entityID="https://idp.example.com">
  <md:Extensions>
    <alg:SigningMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
    <alg:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"/>
  </md:Extensions>
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>
` + signing + `
    </ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:KeyDescriptor use="encryption"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + enc + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>`
	mux := http.NewServeMux()
	mux.HandleFunc("/metadata", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(meta)) })
	mux.HandleFunc("/dtd", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e "boom">]><x>&e;</x>`))
	})
	srv, pool := tlsServer(t, mux, tls.X25519MLKEM768)
	r := Run(context.Background(), Options{SAMLMetadata: srv.URL + "/metadata", RootCAs: pool, Client: srv.Client()})
	got := dump(r)
	for _, want := range []string{
		"Assertions are signed with a ECDSA-P256 key (classical; a quantum computer could forge them).",
		`The signing certificate "idp-signing" expires on`,
		"Signature method http://www.w3.org/2001/04/xmldsig-more#rsa-sha256 (RSA-SHA256, classical).",
		"saml     WARN  " + srv.URL + "/metadata: Digest method http://www.w3.org/2000/09/xmldsig#sha1: SHA-1 is broken today.",
		"so its SAML assertions get a post-quantum",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "idp-encryption") || strings.Count(got, "Assertions are signed") != 1 {
		t.Errorf("encryption certificate reported as a signing one:\n%s", got)
	}
	r = Run(context.Background(), Options{SAMLMetadata: srv.URL + "/dtd", RootCAs: pool, Client: srv.Client()})
	if !r.Failed || !strings.Contains(dump(r), "uses a DTD") {
		t.Fatalf("DTD accepted:\n%s", dump(r))
	}
}

func TestProbeHeaders(t *testing.T) {
	// limited acts like a gateway with a header limit of n bytes.
	limited := func(n int) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if len(r.Header.Get("PQ-Countersig")) > n {
				w.WriteHeader(http.StatusRequestHeaderFieldsTooLarge)
			}
		})
	}
	run := func(h http.Handler, probe bool) (*Result, string) {
		srv, pool := tlsServer(t, h, tls.X25519MLKEM768)
		return Run(context.Background(), Options{Endpoints: []string{srv.URL}, ProbeHeaders: probe, RootCAs: pool, Client: srv.Client()}), strings.TrimPrefix(srv.URL, "https://")
	}

	r, host := run(limited(8<<10), true)
	got := dump(r)
	for _, want := range []string{
		"headers  WARN  " + host + ": The largest test header accepted was 7 KB. Too small for ML-DSA-65 (about 7.8 KB), ML-DSA-87 (about 9.5 KB).",
		"need: Raise the request header limit to 16k on " + host + " (32k if you use SLH-DSA).",
		"headers  INFO  " + host + ": SLH-DSA-SHAKE-128s needs about 13.7 KB, more than the largest test header (11 KB). If you use it, make sure the limit is at least 32k.",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}

	r, host = run(limited(4<<10), true)
	if got := dump(r); !strings.Contains(got, host+": The largest test header accepted was none of the test headers. Too small for ML-DSA-65 (about 7.8 KB), ML-DSA-87 (about 9.5 KB).") {
		t.Errorf("got:\n%s", got)
	}

	r, host = run(limited(1<<20), true)
	if got := dump(r); !strings.Contains(got, "headers  OK    "+host+": Accepted a 11 KB test header") || strings.Contains(got, "need: Raise") {
		t.Errorf("got:\n%s", got)
	}

	r, _ = run(limited(1<<20), false)
	if len(rowsFor(r, "headers")) != 0 || !strings.Contains(dump(r), "-probe-headers") {
		t.Errorf("probed without -probe-headers:\n%s", dump(r))
	}
}

func testMeta() cbom.Meta {
	return cbom.Meta{Tool: "pquantproxy", Version: "test", Time: time.Unix(1_800_000_000, 0), Serial: "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79"}
}

func TestPlainHTTP(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	r := Run(context.Background(), Options{Endpoints: []string{srv.URL}})
	if !strings.Contains(dump(r), "uses plain http") {
		t.Fatalf("got:\n%s", dump(r))
	}
}

func TestTLSGroupsFIPSMode(t *testing.T) {
	saved := fipsMode
	t.Cleanup(func() { fipsMode = saved })
	fipsMode = func() bool { return true }
	ok := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	srv, pool := tlsServer(t, ok, tls.X25519MLKEM768, tls.CurveP256)
	r := Run(context.Background(), Options{Endpoints: []string{srv.URL}, RootCAs: pool, Client: srv.Client()})
	rows := rowsFor(r, "tls")
	if len(rows) < 3 || rows[0].Status != Info || !strings.Contains(rows[0].Text, "FIPS 140-3 mode") {
		t.Fatalf("want the FIPS note first:\n%s", dump(r))
	}
	if rows[1].Status != OK || rows[2].Text != "Also accepts classical key exchange: P-256 (needed for older clients)." {
		t.Fatalf("got:\n%s", dump(r))
	}
}
