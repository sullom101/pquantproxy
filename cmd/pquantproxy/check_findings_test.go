package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/coverage"
	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/keys/local"
	"github.com/sullom101/pquantproxy/internal/keyset"
	"github.com/sullom101/pquantproxy/internal/selfsigned"
)

// writeCert writes a certificate signed by its own key, valid until
// notAfter, with a name that is not the self-signed test certificate's.
func writeCert(t *testing.T, dir, name string, hosts []string, notAfter time.Time) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: hosts[0]}, DNSNames: hosts,
		NotBefore: notAfter.Add(-365 * 24 * time.Hour), NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(k)
	_ = os.WriteFile(filepath.Join(dir, name+".pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	_ = os.WriteFile(filepath.Join(dir, name+"-key.pem"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600)
}

func coverageServer(t *testing.T, rows []coverage.Row) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(coverage.Report{Since: time.Now().Add(-48 * time.Hour), Now: time.Now(), Windows: map[string][]coverage.Row{coverage.Window24h: rows}})
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// keysetServer serves a key set signed by an ML-DSA-44 test root that
// expires after validity, and writes the root's public key to dir/root.jwk.
// keysetServer serves a key set issued issuedAgo ago that expires in left.
func keysetServer(t *testing.T, dir string, issuedAgo, left time.Duration) string {
	t.Helper()
	saved := keyset.RootAlgorithms
	keyset.RootAlgorithms = append(slices.Clone(saved), keys.MLDSA44)
	t.Cleanup(func() { keyset.RootAlgorithms = saved })
	rootDir := filepath.Join(dir, "ksroot")
	if _, err := local.Generate(rootDir, keys.MLDSA44); err != nil {
		t.Fatal(err)
	}
	rs, _ := local.Load(rootDir)
	root, _ := rs.Signer()
	if err := keyset.WriteRootPublic(filepath.Join(dir, "root.jwk"), root.Public()); err != nil {
		t.Fatal(err)
	}
	st, _ := local.Load(filepath.Join(dir, "keys"))
	now := time.Now()
	var ks []keyset.Key
	for _, pk := range st.Keys() {
		ks = append(ks, keyset.Key{Kty: "AKP", Alg: string(pk.Alg), KID: pk.KID, Pub: pubB64(pk), Status: keys.StatusActive})
	}
	raw, err := keyset.Build(keyset.Payload{V: keyset.Version, Issuer: "https://edge.test", IDP: "corp", Seq: 1, IAT: now.Add(-issuedAgo).Unix(), Exp: now.Add(left).Unix(), Keys: ks})
	if err != nil {
		t.Fatal(err)
	}
	if raw, err = keyset.AddSignature(context.Background(), raw, root); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(raw) }))
	t.Cleanup(srv.Close)
	return srv.URL
}

var dateRE = regexp.MustCompile(`\b\d{1,2} [A-Z][a-z]{2} \d{4}\b`)

// TestCheckFindings pins the wording of every check, one config each.
func TestCheckFindings(t *testing.T) {
	td := t.TempDir()
	if _, err := local.Generate(filepath.Join(td, "keys"), keys.MLDSA65); err != nil {
		t.Fatal(err)
	}
	if _, err := local.ExportPublic(filepath.Join(td, "keys"), filepath.Join(td, "pub")); err != nil {
		t.Fatal(err)
	}
	if err := selfsigned.Write(filepath.Join(td, "tls"), []string{"localhost"}); err != nil {
		t.Fatal(err)
	}
	writeCert(t, td, "real", []string{"api.example.com"}, time.Now().Add(365*24*time.Hour))
	writeCert(t, td, "soon", []string{"api.example.com"}, time.Now().Add(5*24*time.Hour))
	writeCert(t, td, "old", []string{"api.example.com"}, time.Now().Add(-24*time.Hour))
	_ = os.WriteFile(filepath.Join(td, "nginx-pquantproxy.conf"), []byte("large_client_header_buffers 4 8k;\n"), 0o600)
	loose := filepath.Join(td, "loose")
	_ = os.MkdirAll(loose, 0o750)
	if _, err := local.Generate(loose, keys.MLDSA65); err != nil {
		t.Fatal(err)
	}
	seeds, _ := filepath.Glob(filepath.Join(loose, "*.seed"))
	_ = os.Chmod(seeds[0], 0o644) //nolint:gosec // the test makes a key readable on purpose

	const trust = "idps: [{name: corp, countersigned_by: {keys_dir: pub}}]\n"
	guard := func(extra string) string {
		return "version: 2\nlisten: 127.0.0.1:8443\ntls: {certificates: [{cert: tls/cert.pem, key: tls/key.pem}]}\n" + trust +
			"routes: [{name: app, role: guard, mode: enforce, upstreams: [\"http://127.0.0.1:1\", \"http://127.0.0.1:2\"]}]\n" + extra
	}
	authz := func(extra string) string {
		return "version: 2\nauthz: {http_listen: 127.0.0.1:8080}\n" + trust + "routes: [{name: app, role: guard, front: authz, mode: enforce}]\n" + extra
	}
	cases := []struct {
		name, cfg string
		opts      checkOptions
		id        string
	}{
		{"tls-pq-preferred", strings.Replace(guard(""), "tls: {", "tls: {policy: pq-preferred, ", 1), checkOptions{}, "tls-pq-preferred"},
		{"cert-expiring", strings.Replace(guard(""), "tls/cert.pem, key: tls/key.pem", "soon.pem, key: soon-key.pem", 1), checkOptions{}, "cert-expiry"},
		{"cert-expired", strings.Replace(guard(""), "tls/cert.pem, key: tls/key.pem", "old.pem, key: old-key.pem", 1), checkOptions{}, "cert-expiry"},
		{"cert-host", strings.Replace(guard(""), "{cert: tls/cert.pem, key: tls/key.pem}", "{hosts: [login.example.com], cert: real.pem, key: real-key.pem}", 1), checkOptions{}, "cert-host"},
		{"plain-listener", "version: 2\nlisten: 0.0.0.0:8480\nsigner: {local: {dir: keys}}\nroutes: [{name: out, role: egress, upstreams: [\"https://api.partner.example\"]}]\n", checkOptions{}, "plain-listener"},
		{"private-keys-in-trust", strings.Replace(guard(""), "keys_dir: pub", "keys_dir: keys", 1), checkOptions{}, "private-keys-in-trust"},
		{"monitor-mode", strings.Replace(guard(""), "mode: enforce", "mode: monitor", 1), checkOptions{}, "monitor-mode"},
		{"single-upstream", strings.Replace(guard(""), `, "http://127.0.0.1:2"`, "", 1), checkOptions{}, "single-upstream"},
		{"plain-upstream", strings.Replace(guard(""), `"http://127.0.0.1:2"`, `"http://10.0.0.9:80"`, 1), checkOptions{}, "plain-upstream"},
		{"upstream-unreachable", guard(""), checkOptions{offline: false}, "upstream-unreachable"},
		{"plain-tunnel", guard("tunnels: [{name: ldap, mode: out, listen: \"0.0.0.0:3389\", upstream: \"ldap.example.com:636\"}]\n"), checkOptions{}, "plain-tunnel"},
		{"trusted-proxies", strings.Replace(authz(""), "http_listen: 127.0.0.1:8080", "http_listen: 127.0.0.1:8080, trusted_proxies: [0.0.0.0/0]", 1), checkOptions{}, "trusted-proxies"},
		{"header-limit-flag", authz(""), checkOptions{gatewayLimit: "8k"}, "header-limit"},
		{"header-limit-nginx", authz(""), checkOptions{}, "header-limit"},
		{"cnsa2", "version: 2\nprofile: cnsa2\n" + strings.TrimPrefix(authz(""), "version: 2\n"), checkOptions{}, "cnsa2"},
		{"decision-log-stdout", strings.Replace(guard(""), "tls/cert.pem, key: tls/key.pem", "real.pem, key: real-key.pem", 1), checkOptions{}, "decision-log-stdout"},
		{"replicas", guard(""), checkOptions{replicas: 1}, "replicas"},
		{"enforce-coverage", guard(""), checkOptions{admin: coverageServer(t, []coverage.Row{{IDP: "corp", Route: "app", Protocol: "oidc", Total: 10, MonitorPass: 3}, {IDP: "corp", Route: "app", Protocol: "saml", Total: 2, MonitorPass: 1}})}, "enforce-coverage"},
		{"coverage-unknown", guard(""), checkOptions{admin: "http://127.0.0.1:1"}, "coverage-unknown"},
		{"keyset-fetch", strings.Replace(guard(""), "keys_dir: pub", "keyset_url: \"http://127.0.0.1:1/keyset\", roots: [root.jwk]", 1), checkOptions{}, "keyset-fetch"},
		{"keyset-expiring", strings.Replace(guard(""), "keys_dir: pub", "keyset_url: \""+keysetServer(t, td, 87*24*time.Hour, 3*24*time.Hour)+"\", roots: [root.jwk]", 1), checkOptions{}, "keyset-expiring"},
		{"issuer-overlap", strings.Replace(guard("policy:\n  rules:\n    - {name: partners, match: {idp: partner}, mode: monitor}\n    - {name: staff, match: {idp: corp}, mode: enforce}\n"),
			"idps: [{name: corp, countersigned_by: {keys_dir: pub}}]", "idps: [{name: corp, issuers: [https://login.example], countersigned_by: {keys_dir: pub}}, {name: partner, issuers: [https://login.example], countersigned_by: {keys_dir: pub}}]", 1), checkOptions{}, "issuer-overlap"},
		{"idp-no-issuers", guard(""), checkOptions{}, "idp-no-issuers"},
		{"rule-shadowed", strings.Replace(guard("policy:\n  rules:\n    - {name: staff, match: {idp: corp}, mode: enforce}\n"), "mode: enforce, upstreams", "mode: monitor, upstreams", 1), checkOptions{}, "rule-shadowed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := filepath.Join(td, c.name+".yaml")
			if err := os.WriteFile(p, []byte(c.cfg), 0o600); err != nil {
				t.Fatal(err)
			}
			o := c.opts
			o.path = p
			if c.id != "upstream-unreachable" && c.id != "keyset-fetch" && c.id != "keyset-expiring" {
				o.offline = true
			}
			res := check(o)
			if !res.WillStart {
				t.Fatalf("does not start: %+v", res.Problems)
			}
			var b strings.Builder
			for _, f := range res.Advice {
				if f.Check == c.id {
					fmt.Fprintf(&b, "%s\nFix: %s\n", f.Problem, f.Fix)
				}
			}
			if b.Len() == 0 {
				t.Fatalf("no %s finding in %+v", c.id, res.Advice)
			}
			got := strings.ReplaceAll(b.String(), td, "<dir>")
			if o.admin != "" {
				got = strings.ReplaceAll(got, o.admin, "<admin>")
			}
			got = dateRE.ReplaceAllString(got, "<date>")
			golden(t, filepath.Join("testdata", "check", "findings", c.name+".golden"), got)
		})
	}
	// A private key others can read stops the start, with the chmod fix.
	perm := filepath.Join(td, "perm.yaml")
	_ = os.WriteFile(perm, []byte("version: 2\nlisten: 127.0.0.1:8480\nsigner: {local: {dir: loose}}\nroutes: [{name: out, role: egress, upstreams: [\"https://api.partner.example\"]}]\n"), 0o600)
	if res := check(checkOptions{path: perm, offline: true}); res.WillStart || len(res.Problems) == 0 || !strings.Contains(res.Problems[0].Problem, "chmod 600") {
		t.Fatalf("readable key: %+v", res)
	}
	// A setup without problems says so, and has no stray findings.
	clean := filepath.Join(td, "clean.yaml")
	cleanCfg := strings.Replace(guard("decision_log: {path: decisions.jsonl}\n"), "tls/cert.pem, key: tls/key.pem", "real.pem, key: real-key.pem", 1)
	cleanCfg = strings.Replace(cleanCfg, "{name: corp, ", "{name: corp, issuers: [https://login.example], ", 1)
	_ = os.WriteFile(clean, []byte(cleanCfg), 0o600)
	code, out, _ := runCLI(t, nil, "check", "-offline", "-config", clean, "-replicas", "3", "-gateway-limit", "64k")
	if code != 0 || !strings.Contains(out, "nothing needs a look") {
		t.Fatalf("clean config:\n%s", out)
	}
	// A broken config still prints all three parts.
	broken := filepath.Join(td, "broken.yaml")
	_ = os.WriteFile(broken, []byte("version: 2\nroutes: [{role: gaurd}]\n"), 0o600)
	_, out, _ = runCLI(t, nil, "check", "-config", broken)
	golden(t, filepath.Join("testdata", "check", "broken.golden"), strings.ReplaceAll(out, td, "<dir>"))
}

func TestParseSize(t *testing.T) {
	for in, want := range map[string]int{"8192": 8192, "8k": 8192, "8K": 8192, "16KiB": 16384, "1m": 1 << 20} {
		if got, err := parseSize(in); err != nil || got != want {
			t.Errorf("%s: %d %v", in, got, err)
		}
	}
	for _, in := range []string{"", "k", "-1", "big"} {
		if _, err := parseSize(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

// TestCheckExplainsGatewayFailureMode: check says what a gateway should do
// when every guard is down ("All guards down").
func TestCheckExplainsGatewayFailureMode(t *testing.T) {
	td := t.TempDir()
	if _, err := local.Generate(filepath.Join(td, "keys"), keys.MLDSA65); err != nil {
		t.Fatal(err)
	}
	if _, err := local.ExportPublic(filepath.Join(td, "keys"), filepath.Join(td, "pub")); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ mode, want string }{
		{"monitor", "the gateway may let requests through (Envoy/Istio failure_mode_allow: true)"},
		{"enforce", "the gateway must block requests (Envoy/Istio failure_mode_allow: false)"},
	} {
		p := filepath.Join(td, c.mode+".yaml")
		cfg := "version: 2\nauthz: {grpc_listen: 127.0.0.1:9191}\nidps: [{name: corp, countersigned_by: {keys_dir: pub}}]\nroutes: [{name: app, role: guard, front: authz, mode: " + c.mode + "}]\n"
		if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		res := check(checkOptions{path: p, offline: true})
		if !slices.ContainsFunc(res.Summary, func(s string) bool { return strings.Contains(s, c.want) }) {
			t.Fatalf("%s: summary %q does not say %q", c.mode, res.Summary, c.want)
		}
	}
}
