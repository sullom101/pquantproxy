package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sullom101/pquantproxy/internal/cli"
)

func scanServer(t *testing.T, h http.Handler, groups ...tls.CurveID) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{CurvePreferences: groups, MinVersion: tls.VersionTLS12}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestScanCLI(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding
	jwk := map[string]string{"kty": "RSA", "kid": "corp-2026", "alg": "RS256", "n": b64.EncodeToString(k.N.Bytes()), "e": b64.EncodeToString(big.NewInt(int64(k.E)).Bytes())}
	var idp *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/realms/corp/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": idp.URL + "/realms/corp", "jwks_uri": idp.URL + "/realms/corp/certs", "id_token_signing_alg_values_supported": []string{"RS256"}})
	})
	mux.HandleFunc("/realms/corp/certs", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{jwk}})
	})
	idp = scanServer(t, mux, tls.X25519MLKEM768, tls.X25519, tls.CurveP256)
	api := scanServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header.Get("PQ-Countersig")) > 8<<10 { // like NGINX's default 8k buffers
			w.WriteHeader(http.StatusRequestHeaderFieldsTooLarge)
		}
	}), tls.X25519, tls.CurveP256)

	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: idp.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	bom := filepath.Join(dir, "crypto.cdx.json")
	code, out, errOut := runCLI(t, nil, "scan", "-issuer", idp.URL+"/realms/corp", "-endpoint", api.URL, "-probe-headers", "-ca", ca, "-cbom", bom)
	if code != cli.OK {
		t.Fatalf("exit %d: %s%s", code, out, errOut)
	}
	r := strings.NewReplacer(strings.TrimPrefix(idp.URL, "https://"), "<idp>", strings.TrimPrefix(api.URL, "https://"), "<api>", bom, "<bom>")
	golden(t, "testdata/scan/report.golden", r.Replace(out))

	raw, err := os.ReadFile(bom) //nolint:gosec // test temp file
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		BOMFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Components  []struct {
			Ref string `json:"bom-ref"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || doc.BOMFormat != "CycloneDX" || doc.SpecVersion != "1.6" || len(doc.Components) == 0 {
		t.Fatalf("BOM: %v\n%s", err, raw)
	}

	code, out, _ = runCLI(t, nil, "scan", "-endpoint", api.URL, "-ca", ca, "-json")
	var res struct {
		Rows []struct{ Status string } `json:"rows"`
	}
	if code != cli.OK || json.Unmarshal([]byte(out), &res) != nil || len(res.Rows) == 0 {
		t.Fatalf("json exit %d: %s", code, out)
	}
}

func TestScanCLIErrors(t *testing.T) {
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"scan"}, cli.Usage, "needs something to scan"},
		{[]string{"scan", "-issuer", "https://me:secret@login.example.com"}, cli.Usage, "never sends credentials"},
		{[]string{"scan", "-endpoint", "ftp://files.example.com"}, cli.Usage, "is not an http or https URL"},
		{[]string{"scan", "-issuer", "https://login.example.com", "-ca", "/no/such/ca.pem"}, cli.Usage, "cannot read the -ca file /no/such/ca.pem: it does not exist"},
		{[]string{"scan", "-endpoint", "https://127.0.0.1:1", "-timeout", "1s"}, cli.Problem, "Could not check"},
	} {
		code, out, errOut := runCLI(t, nil, c.args...)
		if code != c.code || !strings.Contains(out+errOut, c.want) {
			t.Errorf("%v: exit %d, output %s%s", c.args, code, out, errOut)
		}
	}
}
