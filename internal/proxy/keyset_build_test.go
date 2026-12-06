package proxy

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/config"
	"github.com/sullom101/pquantproxy/internal/countersign"
	"github.com/sullom101/pquantproxy/internal/decision"
	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/keys/local"
	"github.com/sullom101/pquantproxy/internal/keyset"
	"github.com/sullom101/pquantproxy/internal/selfsigned"
)

func parseCfg(t *testing.T, td, yaml string) *config.Config {
	t.Helper()
	cfg, err := config.Parse([]byte(yaml), "yaml", td, func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestKeysetPublishAndFetch(t *testing.T) {
	td := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if _, err := local.Generate(filepath.Join(td, "keys"), keys.MLDSA65); err != nil {
		t.Fatal(err)
	}
	if _, err := local.ExportPublic(filepath.Join(td, "keys"), filepath.Join(td, "pub")); err != nil {
		t.Fatal(err)
	}
	rootKID, err := local.Generate(filepath.Join(td, "root"), keys.SLHDSASHAKE128s)
	if err != nil {
		t.Fatal(err)
	}
	rs, _ := local.Load(filepath.Join(td, "root"))
	rpk, _ := rs.Lookup(rootKID)
	if err := keyset.WriteRootPublic(filepath.Join(td, "edge-root.jwk"), rpk); err != nil {
		t.Fatal(err)
	}
	if err := selfsigned.Write(filepath.Join(td, "tls"), []string{"login.test"}); err != nil {
		t.Fatal(err)
	}
	edgeCfg := parseCfg(t, td, `
version: 2
listen: 127.0.0.1:0
tls: {certificates: [{hosts: [login.test], cert: tls/cert.pem, key: tls/key.pem}]}
signer: {local: {dir: keys}}
keyset: {publish: {root: {dir: root}}}
idps: [{name: okta, countersigned_by: {keys_dir: pub}}]
routes:
  - {name: login, role: edge, idp: okta, match: {host: login.test}, upstreams: ["http://127.0.0.1:1", "http://127.0.0.1:2"]}
`)
	edge, err := Build(edgeCfg, log, Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	defer edge.Close()
	if edge.PublishedKeyset() == nil || edge.KeysetPath() != "/.well-known/pquantproxy/keyset" {
		t.Fatal("edge does not publish")
	}
	srv := httptest.NewServer(edge.Handler)
	defer srv.Close()
	// ETag: a second request with If-None-Match gets 304.
	resp, err := getURL(t, srv.Client(), srv.URL+edge.KeysetPath())
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	_ = resp.Body.Close()
	req, _ := http.NewRequestWithContext(context.Background(), "GET", srv.URL+edge.KeysetPath(), nil)
	req.Header.Set("If-None-Match", resp.Header.Get("ETag"))
	if r2, err := srv.Client().Do(req); err != nil || r2.StatusCode != http.StatusNotModified {
		t.Fatalf("etag: %v %v", r2, err)
	} else {
		_ = r2.Body.Close()
	}

	guardYAML := `
version: 2
authz: {http_listen: 127.0.0.1:0}
idps: [{name: okta, countersigned_by: {keyset_url: %q, roots: [edge-root.jwk], cache_dir: %s}}]
routes:
  - {name: api, role: guard, front: authz, mode: enforce, match: {host: api.test}}
`
	st, _ := local.Load(filepath.Join(td, "keys"))
	signer, _ := st.Signer()
	now := time.Now()
	tok := []byte("opaque-token")
	cs, _ := countersign.Sign(context.Background(), signer, tok, countersign.Claims{Use: countersign.UseAccessToken, IDP: "okta", IAT: now.Unix(), Exp: now.Add(time.Hour).Unix()})
	check := func(rt *Runtime) decision.Decision {
		ar, ok := rt.MatchAuthz("api.test", "/")
		if !ok {
			t.Fatal("no authz route")
		}
		return ar.Guard.Check(context.Background(), GuardRequest{Method: "GET", Path: "/", Header: hdr("Authorization", "Bearer "+string(tok), HeaderCountersig, cs)}).Decision
	}

	// Edge unreachable and no cache: not ready, and 503 keyset_unavailable.
	var fetches []string
	down, err := Build(parseCfg(t, td, fmt.Sprintf(guardYAML, "http://127.0.0.1:1/keyset", filepath.Join(td, "cache-none"))), log,
		Hooks{OnKeysetFetch: func(_, r string) { fetches = append(fetches, r) }})
	if err != nil {
		t.Fatal(err)
	}
	defer down.Close()
	if down.KeysReady() {
		t.Fatal("ready with no key set")
	}
	if d := check(down); d.Reason != decision.KeysetUnavailable || decision.Status(d.Reason) != http.StatusServiceUnavailable {
		t.Fatalf("%+v", d)
	}

	// Edge reachable: the guard fetches, caches and allows.
	cache := filepath.Join(td, "cache")
	up, err := Build(parseCfg(t, td, fmt.Sprintf(guardYAML, srv.URL+edge.KeysetPath(), cache)), log, Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for !up.KeysReady() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if d := check(up); d.Outcome != decision.Allow || d.IDP != "okta" {
		t.Fatalf("%+v %+v", d, up.KeysetStatus())
	}
	up.Close()
	// Restart with the edge gone: the disk cache is loaded at start.
	srv.Close()
	again, err := Build(parseCfg(t, td, fmt.Sprintf(guardYAML, "http://127.0.0.1:1/keyset", cache)), log, Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if !again.KeysReady() || check(again).Outcome != decision.Allow {
		t.Fatal("cached key set not used after restart")
	}
}
