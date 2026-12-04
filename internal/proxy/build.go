package proxy

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sort"
	"strings"

	"github.com/sullom101/pq-auth-proxy/internal/config"
	"github.com/sullom101/pq-auth-proxy/internal/keyring"
	"github.com/sullom101/pq-auth-proxy/internal/pqtls"
	"github.com/sullom101/pq-auth-proxy/internal/upstream"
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
func Build(c *config.Config, log *slog.Logger) (*Runtime, error) {
	ctx, cancel := context.WithCancel(context.Background())
	rt := &Runtime{certs: map[string]*tls.Certificate{}, pools: map[string]*upstream.Pool{}, cancel: cancel}
	ok := false
	defer func() {
		if !ok {
			cancel()
		}
	}()
	var routes []route
	for _, t := range c.Tenants {
		tlog := log.With("tenant", t.Name)
		if t.Cert != "" {
			cert, err := tls.LoadX509KeyPair(t.Cert, t.Key)
			if err != nil {
				return nil, fmt.Errorf("tenant %q: loading TLS certificate: %w", t.Name, err)
			}
			if rt.defCert == nil {
				rt.defCert = &cert
			}
			for _, h := range t.Hosts {
				rt.certs[strings.ToLower(h)] = &cert
			}
		}
		ring, err := keyring.Load(t.Keys)
		if err != nil {
			return nil, fmt.Errorf("tenant %q: %w", t.Name, err)
		}
		signs := false
		for _, r := range t.Routes {
			signs = signs || r.Role != config.RoleGuard
		}
		for i, r := range t.Routes {
			host := r.Host
			if host == "" {
				host = "*"
			}
			name := fmt.Sprintf("%s:%s%s", t.Name, host, r.Path)
			opts := upstream.Options{
				HealthPath: r.HealthPath, HealthInterval: r.HealthInterval.D(),
				ResponseTimeout: r.ResponseTimeout.D(), Log: tlog.With("route", name),
			}
			if hasHTTPS(r.Upstreams) {
				pol, err := pqtls.ParsePolicy(r.UpstreamTLSPolicy)
				if err != nil {
					return nil, fmt.Errorf("tenant %q route %d: %w", t.Name, i+1, err)
				}
				if opts.TLS, err = pqtls.ClientConfig(r.UpstreamCA, pol); err != nil {
					return nil, fmt.Errorf("tenant %q route %d: %w", t.Name, i+1, err)
				}
			}
			pool, err := upstream.New(r.Upstreams, opts)
			if err != nil {
				return nil, fmt.Errorf("tenant %q route %d: %w", t.Name, i+1, err)
			}
			pool.Start(ctx)
			rt.pools[name] = pool

			var h http.Handler
			switch r.Role {
			case config.RoleEdge:
				if !ring.CanSign() {
					return nil, fmt.Errorf("tenant %q: an edge route signs tokens, so %s must hold the private seed for key %q (create one with: pqkeygen -keys %s)", t.Name, t.Keys, ring.ActiveKID(), t.Keys)
				}
				h = NewEdge(EdgeConfig{
					Backend: pool, PreserveHost: *r.PreserveHost, Signer: ring, KIDs: ring.KIDs(),
					TokenPaths: r.TokenPaths, Wrap: *r.Wrap, MaxTTL: r.MaxTTL.D(),
					FormFields: r.FormFields, FormTTL: r.FormTTL.D(), Log: tlog,
				})
			case config.RoleGuard:
				if ring.HasPrivate() && !signs {
					tlog.Warn("this guard can read private signing seeds; give guards public keys only (pqkeygen -keys <dir> -public <dir>)", "keys", t.Keys)
				}
				if r.Mode == string(Monitor) {
					tlog.Warn("guard is in monitor mode: it logs but does not block. Switch to enforce once pq_passed_in_monitor_mode stays at zero", "route", name)
				}
				h = NewGuard(GuardConfig{
					Backend: pool, PreserveHost: *r.PreserveHost, Verifier: ring,
					Mode: GuardMode(r.Mode), FormFields: r.FormFields, Log: tlog,
				})
			case config.RoleEgress:
				if !ring.CanSign() {
					return nil, fmt.Errorf("tenant %q: an egress route signs requests, so %s must hold a private seed (create one with: pqkeygen -keys %s)", t.Name, t.Keys, t.Keys)
				}
				if !hasHTTPS(r.Upstreams) {
					tlog.Warn("egress upstream is plain http, so the outbound hop is not encrypted at all", "route", name)
				}
				h = NewEgress(EgressConfig{Backend: pool, Signer: ring, TTL: r.EgressTTL.D(), Log: tlog})
			}
			routes = append(routes, route{r.Host, r.Path, h})
		}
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
			// route by Host header. If they disagree, one tenant's
			// connection is being used to reach another tenant's route.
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
