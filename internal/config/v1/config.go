// Package v1 reads pq-auth-proxy 0.2 (version 1) configuration files. It exists
// only so "pquantproxy config migrate" can convert them to version 2; nothing
// runs from a version 1 config any more.
//
// Original description of the format:
//
// One file describes one proxy process: a post-quantum TLS listener, one or
// more tenants (each with its own certificate and ML-DSA keys), the routes
// each tenant exposes, and optional TCP tunnels. The same schema covers every
// deployment mode: a sidecar is one tenant with one route, a gateway is one
// tenant with many routes, and a managed edge is many tenants.
package v1

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Duration is a time.Duration written as a string such as "30s" or "1h".
type Duration time.Duration

// UnmarshalJSON reads a duration string such as "30s".
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return errors.New(`durations are strings such as "30s" or "1h"`)
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// MarshalJSON writes the duration as a string such as "30s".
func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }

// D returns the value as a time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

// Roles a route can play.
const (
	RoleEdge   = "edge"   // in front of an identity provider: countersigns what it issues
	RoleGuard  = "guard"  // in front of an app or API: requires countersignatures
	RoleEgress = "egress" // beside a legacy client: upgrades outbound calls
)

// Config is a whole v0.2 configuration file.
type Config struct {
	Listen         string   `json:"listen"`
	Admin          string   `json:"admin,omitempty"`
	TLSPolicy      string   `json:"tls_policy,omitempty"`
	DrainDelay     Duration `json:"drain_delay,omitempty"`
	ReloadInterval Duration `json:"reload_interval,omitempty"`
	Tenants        []Tenant `json:"tenants,omitempty"`
	Tunnels        []Tunnel `json:"tunnels,omitempty"`
}

// Tenant is one customer (or one team) with its own keys and certificate.
type Tenant struct {
	Name   string   `json:"name"`
	Hosts  []string `json:"hosts,omitempty"` // TLS server names served with Cert
	Cert   string   `json:"cert,omitempty"`
	Key    string   `json:"key,omitempty"`
	Keys   string   `json:"keys"` // ML-DSA key directory
	Routes []Route  `json:"routes"`
}

// Route is one host/path the proxy handles and the role it plays there.
type Route struct {
	Host      string   `json:"host,omitempty"` // empty matches any host
	Path      string   `json:"path,omitempty"` // prefix, default "/"
	Role      string   `json:"role"`
	Upstreams []string `json:"upstreams"`

	UpstreamTLSPolicy string   `json:"upstream_tls_policy,omitempty"`
	UpstreamCA        string   `json:"upstream_ca,omitempty"`
	HealthPath        string   `json:"health_path,omitempty"` // empty: TCP connect check
	HealthInterval    Duration `json:"health_interval,omitempty"`
	ResponseTimeout   Duration `json:"response_timeout,omitempty"`
	PreserveHost      *bool    `json:"preserve_host,omitempty"`

	// Edge.
	TokenPaths []string `json:"token_paths,omitempty"`
	Wrap       *bool    `json:"wrap,omitempty"`
	MaxTTL     Duration `json:"max_ttl,omitempty"`
	// Edge and guard: browser-posted form fields that carry signed
	// assertions (SAML, WS-Federation).
	FormFields []string `json:"form_fields,omitempty"`
	FormTTL    Duration `json:"form_ttl,omitempty"`

	// Guard.
	Mode string `json:"mode,omitempty"` // enforce (default) or monitor

	// Egress.
	EgressTTL Duration `json:"egress_ttl,omitempty"`
}

// Tunnel carries a non-HTTP protocol (LDAP, RADIUS over TCP, Kerberos over
// TCP, database logins) through post-quantum TLS.
type Tunnel struct {
	Name       string `json:"name"`
	Mode       string `json:"mode"` // "in": PQ TLS listener to plain TCP. "out": plain TCP listener to PQ TLS.
	Listen     string `json:"listen"`
	Upstream   string `json:"upstream"` // host:port
	Cert       string `json:"cert,omitempty"`
	Key        string `json:"key,omitempty"`
	CA         string `json:"ca,omitempty"`
	ServerName string `json:"server_name,omitempty"`
	TLSPolicy  string `json:"tls_policy,omitempty"`
}

// Default token endpoint paths and SAML/WS-Fed form fields the edge countersigns.
var (
	DefaultTokenPaths = []string{"/oauth/token", "/oauth2/token", "/token", "/oauth2/v1/token", "/oauth2/default/v1/token", "/oauth2/v2.0/token", "/protocol/openid-connect/token"}
	DefaultFormFields = []string{"SAMLResponse", "wresult"}
)

// Decode reads a version 1 file strictly (unknown fields are errors) without
// defaults, path resolution or validation, so a migration can copy only the
// values that were written.
func Decode(b []byte) (*Config, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, err
	}
	return &c, nil
}

// Load reads, defaults and validates a config file. Relative paths inside
// the file are resolved against the file's directory.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	c.resolve(filepath.Dir(path))
	if err := c.Finish(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

func (c *Config) resolve(dir string) {
	abs := func(p *string) {
		if *p != "" && !filepath.IsAbs(*p) {
			*p = filepath.Join(dir, *p)
		}
	}
	for i := range c.Tenants {
		t := &c.Tenants[i]
		abs(&t.Cert)
		abs(&t.Key)
		abs(&t.Keys)
		for j := range t.Routes {
			abs(&t.Routes[j].UpstreamCA)
		}
	}
	for i := range c.Tunnels {
		abs(&c.Tunnels[i].Cert)
		abs(&c.Tunnels[i].Key)
		abs(&c.Tunnels[i].CA)
	}
}

// Finish applies defaults and validates. Every message says what to change.
func (c *Config) Finish() error {
	if c.Listen == "" && len(c.Tenants) > 0 {
		c.Listen = ":8443"
	}
	if c.TLSPolicy == "" {
		c.TLSPolicy = "pq-only"
	}
	if c.DrainDelay == 0 {
		c.DrainDelay = Duration(5 * time.Second)
	}
	if c.ReloadInterval == 0 {
		c.ReloadInterval = Duration(30 * time.Second)
	}
	if len(c.Tenants) == 0 && len(c.Tunnels) == 0 {
		return errors.New(`nothing to run: add at least one entry under "tenants" or "tunnels"`)
	}
	names := map[string]bool{}
	for i := range c.Tenants {
		t := &c.Tenants[i]
		if t.Name == "" {
			t.Name = fmt.Sprintf("tenant-%d", i+1)
		}
		if names[t.Name] {
			return fmt.Errorf("tenant name %q is used twice", t.Name)
		}
		names[t.Name] = true
		if (t.Cert == "") != (t.Key == "") {
			return fmt.Errorf(`tenant %q: set both "cert" and "key", or neither`, t.Name)
		}
		if len(t.Routes) == 0 {
			return fmt.Errorf(`tenant %q has no routes`, t.Name)
		}
		for j := range t.Routes {
			r := &t.Routes[j]
			where := fmt.Sprintf("tenant %q route %d", t.Name, j+1)
			if err := r.finish(); err != nil {
				return fmt.Errorf("%s: %w", where, err)
			}
			if t.Keys == "" {
				return fmt.Errorf(`tenant %q: "keys" is required (create keys with: pqkeygen -keys <dir>)`, t.Name)
			}
			if r.Role != RoleEgress && t.Cert == "" {
				return fmt.Errorf(`%s: role %q accepts client connections, so the tenant needs "cert" and "key"`, where, r.Role)
			}
		}
	}
	if c.HasTLS() {
		for _, t := range c.Tenants {
			if t.Cert == "" {
				return fmt.Errorf(`tenant %q has only egress routes and no certificate, but other tenants serve TLS: run egress in its own process`, t.Name)
			}
		}
	}
	for i := range c.Tunnels {
		t := &c.Tunnels[i]
		if t.Name == "" {
			t.Name = fmt.Sprintf("tunnel-%d", i+1)
		}
		if t.TLSPolicy == "" {
			t.TLSPolicy = "pq-only"
		}
		if t.Listen == "" || t.Upstream == "" {
			return fmt.Errorf(`tunnel %q: "listen" and "upstream" are required`, t.Name)
		}
		if _, _, err := net.SplitHostPort(t.Upstream); err != nil {
			return fmt.Errorf(`tunnel %q: "upstream" must be host:port`, t.Name)
		}
		switch t.Mode {
		case "in":
			if t.Cert == "" || t.Key == "" {
				return fmt.Errorf(`tunnel %q: mode "in" terminates TLS, so it needs "cert" and "key"`, t.Name)
			}
		case "out":
		default:
			return fmt.Errorf(`tunnel %q: "mode" must be "in" or "out"`, t.Name)
		}
	}
	return nil
}

func (r *Route) finish() error {
	if r.Path == "" {
		r.Path = "/"
	}
	if !strings.HasPrefix(r.Path, "/") {
		return fmt.Errorf(`"path" must start with "/"`)
	}
	r.Host = strings.ToLower(r.Host)
	switch r.Role {
	case RoleEdge, RoleGuard, RoleEgress:
	default:
		return fmt.Errorf(`"role" must be "edge" (in front of your identity provider), "guard" (in front of an app or API) or "egress" (beside a client that calls out)`)
	}
	if len(r.Upstreams) == 0 {
		return errors.New(`"upstreams" needs at least one URL, for example ["http://127.0.0.1:8080"]`)
	}
	for _, u := range r.Upstreams {
		pu, err := url.Parse(u)
		if err != nil || pu.Host == "" || (pu.Scheme != "http" && pu.Scheme != "https") {
			return fmt.Errorf("upstream %q must look like http://host:port or https://host", u)
		}
		if pu.Path != "" && pu.Path != "/" {
			return fmt.Errorf("upstream %q must not include a path", u)
		}
	}
	if r.UpstreamTLSPolicy == "" {
		// An egress route exists to make the outbound hop post-quantum.
		// Behind an edge or guard the upstream is usually legacy.
		r.UpstreamTLSPolicy = "pq-preferred"
		if r.Role == RoleEgress {
			r.UpstreamTLSPolicy = "pq-only"
		}
	}
	if r.HealthInterval == 0 {
		r.HealthInterval = Duration(5 * time.Second)
	}
	if r.ResponseTimeout == 0 {
		r.ResponseTimeout = Duration(30 * time.Second)
	}
	if r.PreserveHost == nil {
		v := r.Role != RoleEgress
		r.PreserveHost = &v
	}
	if r.Wrap == nil {
		v := true
		r.Wrap = &v
	}
	if r.MaxTTL == 0 {
		r.MaxTTL = Duration(time.Hour)
	}
	if r.FormTTL == 0 {
		r.FormTTL = Duration(5 * time.Minute)
	}
	if r.EgressTTL == 0 {
		r.EgressTTL = Duration(5 * time.Minute)
	}
	if r.TokenPaths == nil {
		r.TokenPaths = DefaultTokenPaths
	}
	if r.FormFields == nil {
		r.FormFields = DefaultFormFields
	}
	switch r.Mode {
	case "":
		r.Mode = "enforce"
	case "enforce", "monitor":
	default:
		return errors.New(`"mode" must be "enforce" (reject) or "monitor" (log and allow)`)
	}
	return nil
}

// HasTLS reports whether the HTTP listener serves TLS. It is plaintext only
// when every tenant is egress-only.
func (c *Config) HasTLS() bool {
	for _, t := range c.Tenants {
		if t.Cert != "" {
			return true
		}
	}
	return false
}

// Fingerprint changes when the config file or any file it points to changes,
// so the proxy can reload after a key rotation or certificate renewal.
func Fingerprint(path string, c *Config) string {
	h := sha256.New()
	stat := func(p string) {
		if p == "" {
			return
		}
		if fi, err := os.Stat(p); err == nil {
			_, _ = fmt.Fprintf(h, "%s|%d|%d\n", p, fi.Size(), fi.ModTime().UnixNano())
		} else {
			_, _ = fmt.Fprintf(h, "%s|missing\n", p)
		}
	}
	if path != "" {
		if b, err := os.ReadFile(filepath.Clean(path)); err == nil {
			h.Write(b)
		}
	}
	for _, t := range c.Tenants {
		stat(t.Cert)
		stat(t.Key)
		if entries, err := os.ReadDir(t.Keys); err == nil {
			names := make([]string, 0, len(entries))
			for _, e := range entries {
				names = append(names, e.Name())
			}
			sort.Strings(names)
			for _, n := range names {
				stat(filepath.Join(t.Keys, n))
			}
		}
		for _, r := range t.Routes {
			stat(r.UpstreamCA)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}
