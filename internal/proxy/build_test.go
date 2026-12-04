package proxy

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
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

	"github.com/sullom101/pqproxy/internal/config"
	"github.com/sullom101/pqproxy/internal/demo"
	"github.com/sullom101/pqproxy/internal/keyring"
	"github.com/sullom101/pqproxy/internal/pqtls"
	"github.com/sullom101/pqproxy/internal/selfsigned"
)

// managed builds a two-tenant gateway (the managed-SaaS shape): each tenant
// has its own certificate, signing key, IdP and API, all behind one listener.
type managed struct {
	url    string
	cfg    *config.Config
	client func(serverName string) *http.Client
}

func newManaged(t *testing.T) *managed {
	t.Helper()
	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	roots := x509.NewCertPool()
	cfg := &config.Config{Listen: "127.0.0.1:0"}
	for _, name := range []string{"acme", "globex"} {
		key, _ := rsa.GenerateKey(rand.Reader, 2048)
		idp := httptest.NewServer((&demo.IDP{Key: key, Issuer: name}).Handler())
		api := httptest.NewServer((&demo.API{IDPKey: &key.PublicKey}).Handler())
		t.Cleanup(idp.Close)
		t.Cleanup(api.Close)
		td := filepath.Join(dir, name)
		if _, err := keyring.Generate(filepath.Join(td, "keys"), "ML-DSA-65"); err != nil {
			t.Fatal(err)
		}
		login, apiHost := "login."+name+".test", "api."+name+".test"
		if err := selfsigned.Write(filepath.Join(td, "tls"), []string{login, apiHost}); err != nil {
			t.Fatal(err)
		}
		pem, _ := os.ReadFile(filepath.Clean(filepath.Join(td, "tls", "cert.pem")))
		roots.AppendCertsFromPEM(pem)
		cfg.Tenants = append(cfg.Tenants, config.Tenant{
			Name: name, Hosts: []string{login, apiHost},
			Cert: filepath.Join(td, "tls", "cert.pem"), Key: filepath.Join(td, "tls", "key.pem"),
			Keys: filepath.Join(td, "keys"),
			Routes: []config.Route{
				{Host: login, Role: config.RoleEdge, Upstreams: []string{idp.URL}},
				{Host: apiHost, Role: config.RoleGuard, Upstreams: []string{"http://127.0.0.1:1", api.URL}},
			},
		})
	}
	if err := cfg.Finish(); err != nil {
		t.Fatal(err)
	}
	rt, err := Build(cfg, log)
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
	if !strings.HasPrefix(at, "pqv1.") {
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

func TestManagedGatewayRoutesByHost(t *testing.T) {
	m := newManaged(t)
	for _, tenant := range []string{"acme", "globex"} {
		host := "api." + tenant + ".test"
		if code := m.orders(t, host, host, m.token(t, tenant)); code != 200 {
			t.Fatalf("tenant %s: got %d", tenant, code)
		}
	}
}

func TestTenantsAreIsolated(t *testing.T) {
	m := newManaged(t)
	acme := m.token(t, "acme")
	// A token countersigned with acme's key is worthless at globex.
	if code := m.orders(t, "api.globex.test", "api.globex.test", acme); code != 401 {
		t.Fatalf("acme token at globex: got %d, want 401", code)
	}
	// Connecting as acme (TLS server name) while asking for globex (Host).
	if code := m.orders(t, "api.acme.test", "api.globex.test", acme); code != http.StatusMisdirectedRequest {
		t.Fatalf("server name / host mismatch: got %d, want 421", code)
	}
	// Unknown host.
	req, _ := http.NewRequestWithContext(context.Background(), "GET", "https://api.acme.test/", nil)
	req.Host = "nobody.test"
	resp, err := m.client("api.acme.test").Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Fatalf("unknown host: got %d, want 404", resp.StatusCode)
	}
}

func TestBuildExplainsMissingSeed(t *testing.T) {
	m := newManaged(t)
	c := *m.cfg
	pub := filepath.Join(t.TempDir(), "pub")
	if err := keyring.ExportPublic(c.Tenants[0].Keys, pub); err != nil {
		t.Fatal(err)
	}
	c.Tenants = []config.Tenant{c.Tenants[0]}
	c.Tenants[0].Keys = pub // public keys only, but the tenant has an edge route
	_, err := Build(&c, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err == nil || !strings.Contains(err.Error(), "pqkeygen") {
		t.Fatalf("want an error that says how to create a key, got %v", err)
	}
}
