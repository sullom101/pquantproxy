package main

import (
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/keys/local"
	"github.com/sullom101/pquantproxy/internal/keyset"
	"github.com/sullom101/pquantproxy/internal/selfsigned"
)

// Hosts are the TLS names inside the stack: the two simulated tenants, the
// two edges and the guard.
var Hosts = []string{"corp.okta.test", "corp.auth0.test", "okta-pq.test", "auth0-pq.test", "guard", "localhost"}

// Tenant is one IdP the demo puts an edge in front of.
type Tenant struct {
	Name     string // pquantproxy IdP name, for example okta-staff
	Kind     string // okta or auth0
	Issuer   string // the iss claim, exactly as the IdP writes it
	EdgeHost string // the host name clients use instead of the IdP's
	SAML     string // SAML entity ID, if the demo logs in with SAML too
	Real     bool   // a real tenant on the internet, not the simulator
}

// Upstream is the IdP's own origin, which the edge forwards to.
func (t Tenant) Upstream() string {
	u, _ := url.Parse(t.Issuer)
	return u.Scheme + "://" + u.Host
}

// TokenPath is the IdP's token endpoint path.
func (t Tenant) TokenPath() string {
	if t.Kind == "auth0" {
		return "/oauth/token"
	}
	u, _ := url.Parse(t.Issuer)
	return strings.TrimSuffix(u.Path, "/") + "/v1/token"
}

// Tenants reads the tenants from the environment. With no HI_*_ISSUER set,
// both are the simulators in the stack.
func Tenants() []Tenant {
	okta := Tenant{Name: "okta-staff", Kind: "okta", Issuer: "https://corp.okta.test:8443/oauth2/default",
		EdgeHost: "okta-pq.test", SAML: "http://www.okta.com/exk1pqdemo"}
	auth0 := Tenant{Name: "auth0-customers", Kind: "auth0", Issuer: "https://corp.auth0.test:8443/", EdgeHost: "auth0-pq.test"}
	if v := os.Getenv("HI_OKTA_ISSUER"); v != "" {
		okta.Issuer, okta.SAML, okta.Real = v, "", true
	}
	if v := os.Getenv("HI_AUTH0_ISSUER"); v != "" {
		auth0.Issuer, auth0.Real = v, true
	}
	return []Tenant{okta, auth0}
}

// Setup writes fresh keys, the TLS certificate and the configs into dir.
func Setup(dir string, uid int, ts []Tenant) error {
	if _, err := os.Stat(filepath.Join(dir, "config", "guard.yaml")); err == nil { //nolint:gosec // demo tool: dir is the stack's own volume
		fmt.Println("hostedwalk: already set up; keeping the keys and configs")
		return chown(dir, uid)
	}
	if err := selfsigned.Write(filepath.Join(dir, "tls"), Hosts); err != nil {
		return err
	}
	for _, t := range ts {
		if _, err := local.Generate(filepath.Join(dir, "edge-"+t.Kind, "keys"), keys.MLDSA65); err != nil {
			return err
		}
		if err := root(filepath.Join(dir, "edge-"+t.Kind, "root")); err != nil {
			return err
		}
		if err := write(filepath.Join(dir, "config", "edge-"+t.Kind+".yaml"), EdgeConfig(t)); err != nil {
			return err
		}
	}
	for _, d := range []string{"logs", "cache"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o750); err != nil { //nolint:gosec // demo tool: dir is the stack's own volume
			return err
		}
	}
	if err := write(filepath.Join(dir, "config", "guard.yaml"), GuardConfig(ts)); err != nil {
		return err
	}
	return chown(dir, uid)
}

// root makes the SLH-DSA key set root, as `pquantproxy root init` does,
// with the faster SLH-DSA-SHAKE-128s so the demo starts quickly.
func root(dir string) error {
	kid, err := local.Generate(dir, keys.SLHDSASHAKE128s)
	if err != nil {
		return err
	}
	st, err := local.Load(dir)
	if err != nil {
		return err
	}
	pk, _ := st.Lookup(kid)
	return keyset.WriteRootPublic(filepath.Join(dir, "root.jwk"), pk)
}

// EdgeConfig is the edge in front of one IdP. The edge has its own host
// name; it forwards to the IdP with the IdP's own Host header
// (preserve_host: false), because a hosted IdP answers only to its name.
func EdgeConfig(t Tenant) string {
	ca := "\n    upstream_ca: /hi/tls/cert.pem"
	if t.Real {
		ca = "" // a real tenant has a public certificate
	}
	saml := ""
	if t.SAML != "" {
		saml = fmt.Sprintf("\n    saml_entity_ids: [%q]", t.SAML)
	}
	return fmt.Sprintf(`# Edge in front of the %[1]s tenant %[2]s. Written by hostedwalk setup.
version: 2
admin: 0.0.0.0:9090
listen: 0.0.0.0:8443
tls: {certificates: [{cert: /hi/tls/cert.pem, key: /hi/tls/key.pem}]}
signer: {type: local, local: {dir: /hi/edge-%[1]s/keys}}
keyset:
  publish:
    root: {type: local, dir: /hi/edge-%[1]s/root}
idps:
  - name: %[3]s
    issuers: [%[4]q]%[5]s
decision_log: {path: /hi/logs/edge-%[1]s.jsonl}
routes:
  - name: %[1]s-login
    role: edge
    idp: %[3]s
    upstreams: [%[6]q]%[7]s
    preserve_host: false
    token_paths: [%[8]s]
`, t.Kind, t.Upstream(), t.Name, t.Issuer, saml, t.Upstream(), ca, t.TokenPath())
}

// GuardConfig is the inline guard in front of the orders API. Both IdPs
// start in monitor mode, in block-style rules so `pquantproxy enforce` can
// change them.
func GuardConfig(ts []Tenant) string {
	var b strings.Builder
	b.WriteString(`# Inline guard in front of the orders API. Written by hostedwalk setup;
# pquantproxy enforce and monitor change the policy rules below.
version: 2
admin: 0.0.0.0:9090
listen: 0.0.0.0:9443
reload_interval: 2s
tls: {certificates: [{cert: /hi/tls/cert.pem, key: /hi/tls/key.pem}]}
idps:
`)
	for _, t := range ts {
		saml := ""
		if t.SAML != "" {
			saml = fmt.Sprintf("\n    saml_entity_ids: [%q]", t.SAML)
		}
		fmt.Fprintf(&b, `  - name: %[1]s
    issuers: [%[2]q]%[3]s
    countersigned_by:
      keyset_url: https://%[4]s:8443/.well-known/pquantproxy/keyset
      roots: [/hi/edge-%[5]s/root/root.jwk]
      ca: /hi/tls/cert.pem
      cache_dir: /hi/cache/%[5]s
`, t.Name, t.Issuer, saml, t.EdgeHost, t.Kind)
	}
	b.WriteString("policy:\n  default: {mode: monitor}\n  rules:\n")
	for _, t := range ts {
		fmt.Fprintf(&b, "    - name: %s\n      match:\n        idp: %s\n      mode: monitor\n", t.Name, t.Name)
	}
	b.WriteString(`decision_log: {path: /hi/logs/guard.jsonl}
routes:
  - {name: orders, role: guard, match: {path_prefix: /}, upstreams: ["http://orders-api:8080"]}
`)
	return b.String()
}

func write(path, s string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil { //nolint:gosec // demo tool: path is inside the stack's own volume
		return err
	}
	return os.WriteFile(path, []byte(s), 0o600) //nolint:gosec // demo tool: path is inside the stack's own volume
}

func chown(dir string, uid int) error {
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error { //nolint:gosec // demo tool: dir is the stack's own volume
		if err != nil {
			return err
		}
		mode := os.FileMode(0o600)
		if d.IsDir() {
			mode = 0o750
		}
		if strings.HasSuffix(p, ".pem") && !strings.HasSuffix(p, "key.pem") {
			mode = 0o644
		}
		if err := os.Chmod(p, mode); err != nil { //nolint:gosec // demo tool: dir is the stack's own volume
			return err
		}
		if uid > 0 {
			return os.Lchown(p, uid, uid) //nolint:gosec // demo tool: dir is the stack's own volume
		}
		return nil
	})
}
