package proxy

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sullom101/pquantproxy/internal/config"
	"github.com/sullom101/pquantproxy/internal/demo"
	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/keys/local"
	"github.com/sullom101/pquantproxy/internal/pqtls"
	"github.com/sullom101/pquantproxy/internal/selfsigned"
)

// managed builds one gateway process for one organisation: an edge in front
// of its IdP and a guard in front of its API, routed by host name behind one
// listener. Two organisations run two processes.
type managed struct {
	url    string
	cfg    *config.Config
	client func(serverName string) *http.Client
}

func gatewayConfig(t *testing.T, name, idpURL, apiURL string) (*config.Config, string) {
	t.Helper()
	td := filepath.Join(t.TempDir(), name)
	if _, err := local.Generate(filepath.Join(td, "keys"), keys.MLDSA65); err != nil {
		t.Fatal(err)
	}
	if _, err := local.ExportPublic(filepath.Join(td, "keys"), filepath.Join(td, "pub")); err != nil {
		t.Fatal(err)
	}
	login, apiHost := "login."+name+".test", "api."+name+".test"
	if err := selfsigned.Write(filepath.Join(td, "tls"), []string{login, apiHost}); err != nil {
		t.Fatal(err)
	}
	yaml := fmt.Sprintf(`
version: 2
listen: 127.0.0.1:0
tls:
  certificates:
    - {hosts: [%[1]s, %[2]s], cert: tls/cert.pem, key: tls/key.pem}
signer: {local: {dir: keys}}
idps: [{name: %[3]s, countersigned_by: {keys_dir: pub}}]
policy: {default: {mode: enforce}}
routes:
  - {name: login, role: edge, idp: %[3]s, match: {host: %[1]s}, upstreams: [%[4]q]}
  - {name: api, role: guard, match: {host: %[2]s}, upstreams: ["http://127.0.0.1:1", %[5]q]}
`, login, apiHost, name, idpURL, apiURL)
	cfg, err := config.Parse([]byte(yaml), "yaml", td, func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	return cfg, td
}

func newManaged(t *testing.T, name string) *managed {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	roots := x509.NewCertPool()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	idp := httptest.NewServer((&demo.IDP{Key: key, Issuer: name}).Handler())
	api := httptest.NewServer((&demo.API{IDPKey: &key.PublicKey}).Handler())
	t.Cleanup(idp.Close)
	t.Cleanup(api.Close)
	cfg, td := gatewayConfig(t, name, idp.URL, api.URL)
	pem, _ := os.ReadFile(filepath.Clean(filepath.Join(td, "tls", "cert.pem")))
	roots.AppendCertsFromPEM(pem)
	rt, err := Build(cfg, log, Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rt.Close)
	tcfg, _ := pqtls.ServerConfigFunc(rt.GetCertificate, pqtls.PQOnly)
	srv := httptest.NewUnstartedServer(rt.Handler)
	srv.TLS = tcfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	return &managed{url: srv.URL, cfg: cfg, client: func(sni string) *http.Client {
		ccfg, _ := pqtls.ClientConfig("", pqtls.PQOnly)
		ccfg.RootCAs, ccfg.ServerName = roots, sni
		return &http.Client{Transport: &http.Transport{
			TLSClientConfig: ccfg,
			// Every test host name resolves to the one gateway.
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			},
		}}
	}}
}

func (m *managed) token(t *testing.T, tenant string) string {
	t.Helper()
	host := "login." + tenant + ".test"
	resp, err := postForm(t, m.client(host), "https://"+host+"/oauth/token", url.Values{"grant_type": {"client_credentials"}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	at, _ := body["access_token"].(string)
	if !strings.HasPrefix(at, "pqw2.") {
		t.Fatalf("tenant %s: token not countersigned: %v", tenant, body)
	}
	return at
}

func (m *managed) orders(t *testing.T, sni, host, bearer string) int {
	t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), "GET", "https://"+sni+"/orders", nil)
	req.Host = host
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := m.client(sni).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestGatewayRoutesByHost(t *testing.T) {
	for _, tenant := range []string{"acme", "globex"} {
		m := newManaged(t, tenant)
		host := "api." + tenant + ".test"
		if code := m.orders(t, host, host, m.token(t, tenant)); code != 200 {
			t.Fatalf("tenant %s: got %d", tenant, code)
		}
	}
}

func TestOrganisationsAreIsolated(t *testing.T) {
	acmeGW, globexGW := newManaged(t, "acme"), newManaged(t, "globex")
	acme := acmeGW.token(t, "acme")
	// A token countersigned with acme's key is worthless at globex.
	if code := globexGW.orders(t, "api.globex.test", "api.globex.test", acme); code != 401 {
		t.Fatalf("acme token at globex: got %d, want 401", code)
	}
	// Connecting for the login host (TLS server name) while asking for the
	// API (Host).
	if code := acmeGW.orders(t, "login.acme.test", "api.acme.test", acme); code != http.StatusMisdirectedRequest {
		t.Fatalf("server name / host mismatch: got %d, want 421", code)
	}
	// Unknown host.
	req, _ := http.NewRequestWithContext(context.Background(), "GET", "https://api.acme.test/", nil)
	req.Host = "nobody.test"
	resp, err := acmeGW.client("api.acme.test").Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Fatalf("unknown host: got %d, want 404", resp.StatusCode)
	}
}

func TestBuildExplainsMissingSeed(t *testing.T) {
	cfg, td := gatewayConfig(t, "acme", "http://127.0.0.1:1", "http://127.0.0.1:2")
	cfg.Signer.Local.Dir = filepath.Join(td, "pub") // public keys only, but there is an edge route
	_, err := Build(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), Hooks{})
	if err == nil || !strings.Contains(err.Error(), "pquantproxy keys generate") {
		t.Fatalf("want an error that says how to create a key, got %v", err)
	}
	cfg.Signer.Type = "aws-kms"
	if _, err := Build(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), Hooks{}); err == nil {
		t.Fatal("unsupported signer type accepted")
	}
}

func TestRouteMode(t *testing.T) {
	c := &config.Config{Policy: config.Policy{Default: config.PolicyDefault{Mode: "enforce"}, Rules: []config.Rule{
		{Name: "x", Match: config.Match{Route: "a", PathPrefix: "/h"}, Mode: "off"},
		{Name: "y", Match: config.Match{Route: "a"}, Mode: "monitor"},
		{Name: "z", Match: config.Match{Route: "b"}, Mode: "off"},
	}}}
	for _, tc := range []struct{ route, mode, want string }{
		{"a", "", "monitor"}, {"a", "enforce", "enforce"}, {"b", "", "off"}, {"c", "", "enforce"},
	} {
		if got := RouteMode(c, &config.Route{Name: tc.route, Mode: tc.mode}); got != tc.want {
			t.Errorf("route %s mode %q: got %s, want %s", tc.route, tc.mode, got, tc.want)
		}
	}
}

func TestBuildEgressAlgorithm(t *testing.T) {
	td := t.TempDir()
	if _, err := local.Generate(filepath.Join(td, "keys"), keys.MLDSA65); err != nil {
		t.Fatal(err)
	}
	yaml := `
version: 2
listen: 127.0.0.1:0
signer: {local: {dir: keys}}
routes:
  - {name: out, role: egress, countersign_algorithm: SLH-DSA-SHAKE-128s, upstreams: ["https://127.0.0.1:1"]}
`
	cfg, err := config.Parse([]byte(yaml), "yaml", td, func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if _, err := Build(cfg, log, Hooks{}); err == nil || !strings.Contains(err.Error(), "-alg SLH-DSA-SHAKE-128s") {
		t.Fatalf("missing SLH-DSA key: %v", err)
	}
	if _, err := local.Generate(filepath.Join(td, "keys"), keys.SLHDSASHAKE128s); err != nil {
		t.Fatal(err)
	}
	rt, err := Build(cfg, log, Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	rt.Close()
}
