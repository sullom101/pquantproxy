package proxy

import (
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sort"
	"strings"

	"github.com/sullom101/pqproxy/internal/config"
	"github.com/sullom101/pqproxy/internal/keyring"
	"github.com/sullom101/pqproxy/internal/pqtls"
	"github.com/sullom101/pqproxy/internal/upstream"
)

// Runtime is everything built from one config: the request router, the
// certificates, and the upstream pools. A new Runtime is built on every
// reload and swapped in whole, so a bad config never half-applies.
type Runtime struct {
	Handler http.Handler
	certs   map[string]*tls.Certificate // by server name
	defCert *tls.Certificate
	pools   map[string]*upstream.Pool
	cancel  context.CancelFunc
}

type route struct {
	host, path string
	h          http.Handler
}

// Build validates everything a config points at (certificates, keys,
// upstream URLs) and returns a Runtime, or an error that names the problem.
// Only inline routes get a handler here; authz routes are served by the
// gateway front doors.
func Build(c *config.Config, log *slog.Logger) (*Runtime, error) {
	ctx, cancel := context.WithCancel(context.Background())
	rt := &Runtime{certs: map[string]*tls.Certificate{}, pools: map[string]*upstream.Pool{}, cancel: cancel}
	ok := false
	defer func() {
		if !ok {
			cancel()
		}
	}()
	if c.TLS != nil {
		for i, cc := range c.TLS.Certificates {
			cert, err := tls.LoadX509KeyPair(cc.Cert, cc.Key)
			if err != nil {
				return nil, fmt.Errorf("tls.certificates[%d]: cannot load the certificate: %w", i, err)
			}
			if rt.defCert == nil {
				rt.defCert = &cert
			}
			for _, h := range cc.Hosts {
				rt.certs[strings.ToLower(h)] = &cert
			}
		}
	}
	var signer *keyring.Ring
	if c.Signer != nil && c.Signs() {
		var err error
		if signer, err = loadSigner(c.Signer); err != nil {
			return nil, err
		}
	}
	verifier, err := loadVerifier(c, log)
	if err != nil {
		return nil, err
	}

	var routes []route
	for i := range c.Routes {
		r := &c.Routes[i]
		if !r.Inline() {
			continue
		}
		rlog := log.With("route", r.Name)
		opts := upstream.Options{
			HealthPath: r.HealthPath, HealthInterval: r.HealthInterval.D(),
			ResponseTimeout: r.ResponseTimeout.D(), Log: rlog,
		}
		if hasHTTPS(r.Upstreams) {
			pol, err := pqtls.ParsePolicy(r.UpstreamTLSPolicy)
			if err != nil {
				return nil, fmt.Errorf("route %q: %w", r.Name, err)
			}
			if opts.TLS, err = pqtls.ClientConfig(r.UpstreamCA, pol); err != nil {
				return nil, fmt.Errorf("route %q: %w", r.Name, err)
			}
		}
		pool, err := upstream.New(r.Upstreams, opts)
		if err != nil {
			return nil, fmt.Errorf("route %q: %w", r.Name, err)
		}
		pool.Start(ctx)
		rt.pools[r.Name] = pool

		var h http.Handler
		switch r.Role {
		case config.RoleEdge:
			h = NewEdge(EdgeConfig{
				Backend: pool, PreserveHost: *r.PreserveHost, Signer: signer, KIDs: signer.KIDs(),
				TokenPaths: r.TokenPaths, Wrap: *r.Wrap, MaxTTL: r.MaxTTL.D(),
				FormFields: r.FormFields, FormTTL: r.FormTTL.D(), Log: rlog,
			})
		case config.RoleGuard:
			mode := GuardMode(RouteMode(c, r))
			if mode == Monitor {
				rlog.Warn("guard is in monitor mode: it logs but does not block. Switch to enforce once pqproxy_decisions_total{decision=\"monitor_pass\"} stays at zero")
			}
			h = NewGuard(GuardConfig{
				Backend: pool, PreserveHost: *r.PreserveHost, Verifier: verifier,
				Mode: mode, FormFields: r.FormFields, Log: rlog,
			})
		case config.RoleEgress:
			if !hasHTTPS(r.Upstreams) {
				rlog.Warn("egress upstream is plain http, so the outbound hop is not encrypted at all")
			}
			h = NewEgress(EgressConfig{Backend: pool, Signer: signer, TTL: r.EgressTTL.D(), Log: rlog})
		}
		routes = append(routes, route{r.Match.Host, r.Match.PathPrefix, h})
	}
	// Most specific first: routes with a host, then longer paths.
	sort.SliceStable(routes, func(i, j int) bool {
		if (routes[i].host != "") != (routes[j].host != "") {
			return routes[i].host != ""
		}
		return len(routes[i].path) > len(routes[j].path)
	})
	rt.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := hostOnly(r.Host)
		for _, rr := range routes {
			if rr.host != "" && rr.host != host {
				continue
			}
			if !strings.HasPrefix(r.URL.Path, rr.path) {
				continue
			}
			// The certificate was chosen by TLS server name and the
			// route by Host header. If they disagree, a connection made
			// for one host is being used to reach another host's route.
			if rr.host != "" && r.TLS != nil && r.TLS.ServerName != "" && !strings.EqualFold(r.TLS.ServerName, host) {
				http.Error(w, "TLS server name and Host header do not match", http.StatusMisdirectedRequest)
				return
			}
			rr.h.ServeHTTP(w, r)
			return
		}
		http.Error(w, "no route for this host and path", http.StatusNotFound)
	})
	ok = true
	return rt, nil
}

// RouteMode is the guard mode for a route until the policy engine decides
// per request: the route's own mode, else the first rule that names only
// this route, else the policy default. Off is treated as monitor for now
// (log, never block).
func RouteMode(c *config.Config, r *config.Route) string {
	m := r.Mode
	if m == "" {
		m = c.Policy.Default.Mode
		for _, rule := range c.Policy.Rules {
			if rule.Match == (config.Match{Route: r.Name}) {
				m = rule.Mode
				break
			}
		}
	}
	if m == config.ModeOff {
		m = config.ModeMonitor
	}
	return m
}

func loadSigner(s *config.Signer) (*keyring.Ring, error) {
	if s.Type != config.SignerLocal {
		return nil, fmt.Errorf("signer.type %q is not supported by this build yet; use signer.type: local", s.Type)
	}
	ring, err := keyring.Load(s.Local.Dir)
	if err != nil {
		return nil, fmt.Errorf("signer.local.dir: %w", err)
	}
	if !ring.CanSign() {
		return nil, fmt.Errorf("signer.local.dir: %s has no private key for the active key %q, so this proxy cannot sign. Create one with: pqproxy keys generate -dir %s", s.Local.Dir, ring.ActiveKID(), s.Local.Dir)
	}
	return ring, nil
}

// multiVerifier looks a key ID up in every trusted key folder.
type multiVerifier []*keyring.Ring

func (m multiVerifier) PublicKey(kid string) (*mldsa.PublicKey, bool) {
	for _, r := range m {
		if k, ok := r.PublicKey(kid); ok {
			return k, true
		}
	}
	return nil, false
}

func loadVerifier(c *config.Config, log *slog.Logger) (multiVerifier, error) {
	var m multiVerifier
	for _, d := range c.IDPs {
		cb := d.CountersignedBy
		if cb == nil || cb.KeysDir == "" {
			continue
		}
		ring, err := keyring.Load(cb.KeysDir)
		if err != nil {
			return nil, fmt.Errorf("IdP %q countersigned_by.keys_dir: %w", d.Name, err)
		}
		if ring.HasPrivate() {
			log.Warn("a trusted key folder holds private signing seeds; give guards public keys only (pqproxy keys export-public)", "idp", d.Name, "keys_dir", cb.KeysDir)
		}
		m = append(m, ring)
	}
	return m, nil
}

// GetCertificate picks a tenant certificate by TLS server name.
func (rt *Runtime) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if c, ok := rt.certs[strings.ToLower(hello.ServerName)]; ok {
		return c, nil
	}
	if rt.defCert == nil {
		return nil, fmt.Errorf("no certificate configured")
	}
	return rt.defCert, nil
}

// Health reports, per route, how many upstream targets are up.
func (rt *Runtime) Health() map[string]map[string]int {
	out := map[string]map[string]int{}
	for name, p := range rt.pools {
		up, total := p.Health()
		out[name] = map[string]int{"up": up, "total": total}
	}
	return out
}

// Upstreams reports every upstream target per route name.
func (rt *Runtime) Upstreams() map[string][]upstream.TargetHealth {
	out := map[string][]upstream.TargetHealth{}
	for name, p := range rt.pools {
		out[name] = p.Targets()
	}
	return out
}

// HasInline reports whether any inline route was built.
func (rt *Runtime) HasInline() bool { return len(rt.pools) > 0 }

// Close stops health checks and idle connections of a replaced Runtime.
func (rt *Runtime) Close() { rt.cancel() }

func hasHTTPS(urls []string) bool {
	for _, u := range urls {
		if strings.HasPrefix(u, "https://") {
			return true
		}
	}
	return false
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return strings.ToLower(h)
	}
	return strings.ToLower(hostport)
}
