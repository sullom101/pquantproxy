package proxy

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/sullom101/pqproxy/internal/config"
	"github.com/sullom101/pqproxy/internal/decision"
	"github.com/sullom101/pqproxy/internal/keys"
	"github.com/sullom101/pqproxy/internal/keys/local"
	"github.com/sullom101/pqproxy/internal/policy"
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
// onDecision (may be nil) receives every guard decision.
// Only inline routes get a handler here; authz routes are served by the
// gateway front doors.
func Build(c *config.Config, log *slog.Logger, onDecision func(decision.Decision)) (*Runtime, error) {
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
	var signer keys.Signer
	var ownKeys keys.Verifier
	if c.Signer != nil && c.Signs() {
		var err error
		if signer, ownKeys, err = loadSigner(c.Signer); err != nil {
			return nil, err
		}
	}
	verifier, owners, algs, err := loadVerifier(c, log)
	if err != nil {
		return nil, err
	}
	engine, registry := policy.New(c), policy.NewRegistry(c.IDPs)
	if onDecision == nil {
		onDecision = func(decision.Decision) {}
	}
	skew := c.ClockSkew.D()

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
				Backend: pool, PreserveHost: *r.PreserveHost, Signer: signer, Keys: ownKeys,
				Iss: issuerURL(r), IDP: r.IDP,
				TokenPaths: r.TokenPaths, Wrap: *r.Wrap, MaxTTL: r.MaxTTL.D(),
				FormFields: r.FormFields, FormTTL: r.FormTTL.D(), Log: rlog,
			})
		case config.RoleGuard:
			h = NewGuard(GuardConfig{
				Backend: pool, PreserveHost: *r.PreserveHost, Verifier: verifier,
				Route: r.Name, Policy: engine, Registry: registry, KeyOwners: owners, OnDecision: onDecision,
				FormFields: r.FormFields, Log: rlog,
				Algs: algs, Skew: skew, MaxLifetime: MaxCountersigLifetime,
			})
		case config.RoleEgress:
			if !hasHTTPS(r.Upstreams) {
				rlog.Warn("egress upstream is plain http, so the outbound hop is not encrypted at all")
			}
			h = NewEgress(EgressConfig{Backend: pool, Signer: signer, Iss: issuerURL(r), TTL: r.EgressTTL.D(), Log: rlog})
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

// RouteMode is the mode most requests on a route get, for summaries: the
// route's own mode, else the first rule that names only this route, else
// the policy default. Requests are decided one by one by the policy engine.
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
	return m
}

// MaxCountersigLifetime is the longest countersignature lifetime a guard
// accepts. It matches the largest max_ttl an edge may be configured with.
const MaxCountersigLifetime = 24 * time.Hour

// issuerURL is the "iss" an edge or egress route writes: its public URL.
func issuerURL(r *config.Route) string {
	if r.Match.Host == "" {
		return ""
	}
	return "https://" + r.Match.Host
}

func loadSigner(s *config.Signer) (keys.Signer, keys.Verifier, error) {
	if s.Type != config.SignerLocal {
		return nil, nil, fmt.Errorf("signer.type %q is not supported by this build yet; use signer.type: local", s.Type)
	}
	st, err := local.Load(s.Local.Dir)
	if err != nil {
		return nil, nil, fmt.Errorf("signer.local.dir: %w", err)
	}
	sg, err := st.Signer()
	if err != nil {
		return nil, nil, fmt.Errorf("signer.local.dir: %w. Create a key with: pqproxy keys generate -dir %s", err, s.Local.Dir)
	}
	return sg, st, nil
}

// loadVerifier merges the trusted keys of every IdP. Each IDP contributes
// only keys of the algorithms it accepts. It also returns, for every key,
// the IdPs that trust it, and every accepted algorithm.
func loadVerifier(c *config.Config, log *slog.Logger) (keys.Verifier, map[string][]string, []keys.Algorithm, error) {
	var vs []keys.Verifier
	var algs []keys.Algorithm
	owners := map[string][]string{}
	for _, d := range c.IDPs {
		cb := d.CountersignedBy
		if cb == nil || cb.KeysDir == "" {
			continue
		}
		st, err := local.Load(cb.KeysDir)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("IDP %q countersigned_by.keys_dir: %w", d.Name, err)
		}
		if st.HasPrivate() {
			log.Warn("a trusted key folder holds private signing keys; give guards public keys only (pqproxy keys export-public)", "idp", d.Name, "keys_dir", cb.KeysDir)
		}
		accept := cb.Algorithms
		if len(accept) == 0 {
			accept = config.DefaultCountersigAlgorithms
		}
		var allowed []keys.Algorithm
		for _, a := range accept {
			alg := keys.Algorithm(a)
			allowed = append(allowed, alg)
			if !slices.Contains(algs, alg) {
				algs = append(algs, alg)
			}
		}
		var pks []keys.PublicKey
		for _, pk := range st.Keys() {
			if slices.Contains(allowed, pk.Alg) {
				pks = append(pks, pk)
				owners[pk.KID] = append(owners[pk.KID], d.Name)
			}
		}
		set, err := keys.NewSet(pks...)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("IDP %q countersigned_by.keys_dir: %w", d.Name, err)
		}
		vs = append(vs, set)
	}
	return keys.Merge(vs...), owners, algs, nil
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
