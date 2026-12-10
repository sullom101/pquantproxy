package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sullom101/pquantproxy/internal/config"
	"github.com/sullom101/pquantproxy/internal/decision"
	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/keys/local"
	"github.com/sullom101/pquantproxy/internal/keyset"
	"github.com/sullom101/pquantproxy/internal/native"
	"github.com/sullom101/pquantproxy/internal/policy"
	"github.com/sullom101/pquantproxy/internal/pqtls"
	"github.com/sullom101/pquantproxy/internal/upstream"
)

// Runtime is everything built from one config: the request router, the
// certificates, and the upstream pools. A new Runtime is built on every
// reload and swapped in whole, so a bad config never half-applies.
type Runtime struct {
	Handler http.Handler
	certs   map[string]*tls.Certificate // by server name
	defCert *tls.Certificate
	pools   map[string]*upstream.Pool
	authz   []AuthzRoute // most specific first
	native  *native.Verifier
	cancel  context.CancelFunc

	fetchers  []*keyset.Fetcher
	publisher *keyset.Publisher
	static    *keyset.Set
	publishAt string
	signers   *signerSet
}

// Hooks lets the caller count and log what the runtime does.
type Hooks struct {
	OnDecision    func(decision.Decision)
	OnJWKSFetch   func(idp, result string)
	OnCountersign func(route, kind, result string)
	OnKeysetFetch func(idp, result string)
	OnKeysetLoad  func(*keyset.Set)
	// OnUpstreamError (optional) counts a request that no upstream target
	// of the route could answer.
	OnUpstreamError func(route string)
}

// countErrors reports each request that backend could not answer. A
// request the caller gave up on is not the upstream's fault and is not
// counted.
type countErrors struct {
	backend http.RoundTripper
	onError func()
}

func (c countErrors) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := c.backend.RoundTrip(r)
	if err != nil && r.Context().Err() == nil {
		c.onError()
	}
	return resp, err
}

// KeysetStatus describes every key set this guard fetches.
func (rt *Runtime) KeysetStatus() []keyset.Status {
	out := make([]keyset.Status, 0, len(rt.fetchers))
	for _, f := range rt.fetchers {
		out = append(out, f.Status())
	}
	return out
}

// KeysReady reports whether every fetched key set is loaded (from the
// network or the disk cache). An expired set still counts: an expired key
// set must not cause an outage.
func (rt *Runtime) KeysReady() bool {
	for _, f := range rt.fetchers {
		if !f.Loaded() {
			return false
		}
	}
	return true
}

// PublishedKeyset returns the key set this edge publishes, or nil.
func (rt *Runtime) PublishedKeyset() *keyset.Set {
	if rt.publisher != nil {
		return rt.publisher.Current()
	}
	return rt.static
}

// KeysetPath is the URL path the key set is served at ("" if none).
func (rt *Runtime) KeysetPath() string { return rt.publishAt }

// ServeKeyset writes the published key set.
func (rt *Runtime) ServeKeyset(w http.ResponseWriter, r *http.Request) {
	s := rt.PublishedKeyset()
	if s == nil {
		http.Error(w, "no key set is published yet", http.StatusServiceUnavailable)
		return
	}
	etag := fmt.Sprintf("%q", strconv.FormatUint(s.Payload.Seq, 10))
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "public, max-age=60")
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(s.Raw)
}

// nativeAdapter lets a *native.Verifier serve as the guard's NativeVerifier.
type nativeAdapter struct{ v *native.Verifier }

func (a nativeAdapter) Verify(ctx context.Context, token []byte, now time.Time) (NativeResult, error) {
	r, err := a.v.Verify(ctx, token, now)
	return NativeResult{Applies: r.Applies, IDP: r.IDP, Alg: r.Alg, KID: r.KID}, err
}

// NativeStatus describes the native JWKS of every IdP that signs natively.
func (rt *Runtime) NativeStatus() []native.Status {
	if rt.native == nil {
		return nil
	}
	return rt.native.Status()
}

type route struct {
	host, path string
	h          http.Handler
}

// AuthzRoute is a guard route served through a gateway front door.
type AuthzRoute struct {
	Name, Host, Path string
	Guard            *Guard
}

// MatchAuthz returns the most specific authz route for host and path.
func (rt *Runtime) MatchAuthz(host, path string) (AuthzRoute, bool) {
	host = strings.ToLower(hostOnly(host))
	for _, r := range rt.authz {
		if r.Host != "" && !strings.EqualFold(r.Host, host) {
			continue
		}
		if strings.HasPrefix(path, r.Path) {
			return r, true
		}
	}
	return AuthzRoute{}, false
}

// Build validates everything a config points at (certificates, keys,
// upstream URLs) and returns a Runtime, or an error that names the problem.
// Hooks (all may be nil) receive guard decisions and key fetch results.
// Only inline routes get a handler here; authz routes are served by the
// gateway front doors.
func Build(c *config.Config, log *slog.Logger, hooks Hooks) (*Runtime, error) {
	onDecision := hooks.OnDecision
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
	var signer, fallback keys.Signer
	var ownKeys keys.Verifier
	var store *local.Store
	var sset *signerSet
	if c.Signer != nil && (c.Signs() || (c.Keyset != nil && c.Keyset.Publish != nil)) {
		var err error
		if sset, err = loadSigners(ctx, c.Signer, log); err != nil {
			return nil, err
		}
		signer, fallback, store, ownKeys = sset.primary, sset.fallback, sset.store, sset.own
		for _, run := range sset.runners {
			go run(ctx)
		}
		rt.signers = sset
		in := sset.info()
		log.Info("signing key loaded", "backend", in.Backend, "kid", in.KID, "algorithm", in.Algorithm, "fallback_kid", in.Fallback)
	}
	verifier, owners, algs, fetchers, err := loadVerifier(c, log, hooks.OnKeysetFetch, hooks.OnKeysetLoad)
	if err != nil {
		return nil, err
	}
	rt.fetchers = fetchers
	for _, f := range fetchers {
		f.Start(ctx)
	}
	unavailable := func(idp string) bool {
		for _, f := range fetchers {
			if f.IDP() == idp {
				return !f.Loaded()
			}
		}
		return false
	}
	if err := rt.loadPublisher(ctx, c, sset, log); err != nil {
		return nil, err
	}
	skew := c.ClockSkew.D()
	engine, registry := policy.New(c), policy.NewRegistry(c.IDPs)
	var nat NativeVerifier
	if nv, err := loadNative(c, log, skew, hooks.OnJWKSFetch); err != nil {
		return nil, err
	} else if nv != nil {
		rt.native = nv
		nv.Start(ctx)
		nat = nativeAdapter{nv}
	}
	if onDecision == nil {
		onDecision = func(decision.Decision) {}
	}

	var routes []route
	guardOpts := func(r *config.Route) GuardOptions {
		return GuardOptions{
			Verifier: verifier, KeyOwners: owners, Unavailable: unavailable, Native: nat, Policy: engine, Registry: registry, OnDecision: onDecision,
			FormFields: r.FormFields, Algs: algs, Skew: skew, MaxLifetime: MaxCountersigLifetime,
			Log: log.With("route", r.Name),
		}
	}
	for i := range c.Routes {
		r := &c.Routes[i]
		if !r.Inline() {
			rt.authz = append(rt.authz, AuthzRoute{Name: r.Name, Host: r.Match.Host, Path: r.Match.PathPrefix, Guard: NewGuardCore(guardOpts(r))})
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
		var backend http.RoundTripper = pool
		if hooks.OnUpstreamError != nil {
			backend = countErrors{pool, func() { hooks.OnUpstreamError(r.Name) }}
		}

		var h http.Handler
		switch r.Role {
		case config.RoleEdge:
			var iss, samlIss []string
			if d, ok := c.IDPByName(r.IDP); ok {
				iss, samlIss = d.Issuers, d.SAMLEntityIDs
			}
			h = NewEdge(EdgeConfig{
				Issuers: iss, SAMLIssuers: samlIss,
				Backend: backend, PreserveHost: *r.PreserveHost, Signer: signer, Fallback: fallback, Keys: ownKeys,
				Iss: issuerURL(r), IDP: r.IDP,
				TokenPaths: r.TokenPaths, Wrap: *r.Wrap, MaxTTL: r.MaxTTL.D(),
				FormFields: r.FormFields, FormPaths: r.FormPaths, FormTTL: r.FormTTL.D(), Log: rlog,
				Route: r.Name, OnCountersign: hooks.OnCountersign,
			})
		case config.RoleGuard:
			h = NewInlineGuard(NewGuardCore(guardOpts(r)), r.Name, backend, *r.PreserveHost, rlog)
		case config.RoleEgress:
			if !hasHTTPS(r.Upstreams) {
				rlog.Warn("egress upstream is plain http, so the outbound hop is not encrypted at all")
			}
			es, efb := signer, fallback
			if r.CountersignAlgorithm != "" {
				if store == nil {
					return nil, fmt.Errorf("route %q countersign_algorithm: SLH-DSA egress keys are only supported with signer.type local", r.Name)
				}
				efb = nil
				if es, err = store.SignerFor(keys.Algorithm(r.CountersignAlgorithm)); err != nil {
					return nil, fmt.Errorf("route %q countersign_algorithm: %w. Create one with: pquantproxy keys generate -dir %s -alg %s", r.Name, err, c.Signer.Local.Dir, r.CountersignAlgorithm)
				}
			}
			h = NewEgress(EgressConfig{
				Backend: backend, Signer: es, Fallback: efb, Iss: issuerURL(r), IDP: r.IDP, TTL: r.EgressTTL.D(), Log: rlog,
				Route: r.Name, OnCountersign: hooks.OnCountersign,
			})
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
	sort.SliceStable(rt.authz, func(i, j int) bool {
		if (rt.authz[i].Host != "") != (rt.authz[j].Host != "") {
			return rt.authz[i].Host != ""
		}
		return len(rt.authz[i].Path) > len(rt.authz[j].Path)
	})
	rt.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rt.publishAt != "" && r.URL.Path == rt.publishAt && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			rt.ServeKeyset(w, r)
			return
		}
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

// loadVerifier joins the trusted keys of every IdP: key folders and fetched
// key sets. Each IdP contributes only keys of the algorithms it accepts. It
// also returns who trusts each key, every accepted algorithm, and the key
// set fetchers (not started).
func loadVerifier(c *config.Config, log *slog.Logger, onFetch func(idp, result string), onLoad func(*keyset.Set)) (keys.Verifier, func(string) []string, []keys.Algorithm, []*keyset.Fetcher, error) {
	var vs []keys.Verifier
	var algs []keys.Algorithm
	var fetchers []*keyset.Fetcher
	owners := map[string][]string{}
	for _, d := range c.IDPs {
		cb := d.CountersignedBy
		if cb == nil {
			continue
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
		switch {
		case cb.KeysDir != "":
			st, err := local.Load(cb.KeysDir)
			if err != nil {
				return nil, nil, nil, nil, fmt.Errorf("IDP %q countersigned_by.keys_dir: %w", d.Name, err)
			}
			if st.HasPrivate() {
				log.Warn("a trusted key folder holds private signing keys; give guards public keys only (pquantproxy keys export-public)", "idp", d.Name, "keys_dir", cb.KeysDir)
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
				return nil, nil, nil, nil, fmt.Errorf("IDP %q countersigned_by.keys_dir: %w", d.Name, err)
			}
			vs = append(vs, set)
		case cb.KeysetURL != "":
			roots, err := keyset.ReadRoots(cb.Roots)
			if err != nil {
				return nil, nil, nil, nil, fmt.Errorf("IDP %q countersigned_by.roots: %w", d.Name, err)
			}
			cache := cb.CacheDir
			if cache == "" {
				cache = DefaultCacheDir(filepath.Dir(c.File))
			}
			f, err := keyset.NewFetcher(keyset.FetcherOptions{
				IDP: d.Name, URL: cb.KeysetURL, Roots: roots, Algs: allowed, CacheDir: cache, CA: cb.CA,
				Skew: c.ClockSkew.D(), Log: log, OnFetch: onFetch, OnLoad: onLoad,
			})
			if err != nil {
				return nil, nil, nil, nil, fmt.Errorf("IDP %q countersigned_by: %w", d.Name, err)
			}
			fetchers = append(fetchers, f)
			vs = append(vs, f)
		}
	}
	ownersOf := func(kid string) []string {
		out := slices.Clone(owners[kid])
		for _, f := range fetchers {
			if _, ok := f.Lookup(kid); ok && !slices.Contains(out, f.IDP()) {
				out = append(out, f.IDP())
			}
		}
		return out
	}
	return keys.Join(vs...), ownersOf, algs, fetchers, nil
}

// DefaultCacheDir is where fetched key sets are cached when cache_dir is not
// set: /var/lib/pquantproxy if it exists and is writable, else cache/ in
// base, the config file's folder, so it does not depend on where the proxy
// was started from.
func DefaultCacheDir(base string) string {
	const sys = "/var/lib/pquantproxy"
	if fi, err := os.Stat(sys); err == nil && fi.IsDir() {
		if f, err := os.CreateTemp(sys, ".probe-*"); err == nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
			return sys
		}
	}
	return filepath.Join(base, "cache")
}

// loadPublisher sets up key-set publishing on an edge.
func (rt *Runtime) loadPublisher(ctx context.Context, c *config.Config, ss *signerSet, log *slog.Logger) error {
	if c.Keyset == nil || c.Keyset.Publish == nil {
		return nil
	}
	p := c.Keyset.Publish
	rt.publishAt = p.Path
	var edge *config.Route
	maxTTL := time.Duration(0)
	for i := range c.Routes {
		r := &c.Routes[i]
		if r.Role == config.RoleEdge {
			if edge == nil {
				edge = r
			}
			maxTTL = max(maxTTL, r.MaxTTL.D(), r.FormTTL.D())
		}
	}
	if edge == nil {
		return errors.New("keyset.publish: there is no edge route")
	}
	if p.Root.File != "" {
		st, err := keyset.LoadStatic(p.Root.File, nil)
		if err != nil {
			return fmt.Errorf("keyset.publish.root.file: %w", err)
		}
		rt.static = st.Set
		if ss != nil {
			if active := ss.primary.KID(); !slices.ContainsFunc(st.Set.Payload.Keys, func(k keyset.Key) bool { return k.KID == active }) {
				log.Warn("the pre-signed key set does not list the active signing key, so guards that use it will refuse new logins; sign a new one with pquantproxy root sign", "file", p.Root.File, "active", active)
			}
		}
		return nil
	}
	if ss == nil {
		return errors.New("keyset.publish: the signer's keys are needed to build the key set")
	}
	root, err := rootSigner(ctx, c, p.Root, ss.vault, log)
	if err != nil {
		return err
	}
	pub := &keyset.Publisher{
		Source: ss.source, Root: root, Issuer: issuerURL(edge), IDP: edge.IDP,
		Validity: p.Validity.D(), MaxTTL: maxTTL, SeqDir: ss.seqDir, Log: log,
	}
	if _, err := pub.Publish(ctx); err != nil {
		return fmt.Errorf("keyset.publish: %w", err)
	}
	rt.publisher = pub
	go pub.Run(ctx, time.Minute)
	return nil
}

// loadNative builds the verifier for IdPs that sign tokens with ML-DSA
// themselves, or returns nil if there are none.
func loadNative(c *config.Config, log *slog.Logger, skew time.Duration, onFetch func(string, string)) (*native.Verifier, error) {
	var idps []native.IDP
	for _, d := range c.IDPs {
		n := d.Native
		if n == nil {
			continue
		}
		ni := native.IDP{Name: d.Name, Issuers: d.Issuers, JWKSURL: n.JWKSURL, Audiences: n.Audiences, CA: n.CA, CacheDir: n.CacheDir, AllowTLS12: n.AllowTLS12}
		for _, a := range n.Algorithms {
			ni.Algorithms = append(ni.Algorithms, keys.Algorithm(a))
		}
		idps = append(idps, ni)
	}
	if len(idps) == 0 {
		return nil, nil
	}
	return native.New(idps, native.Options{Skew: skew, Log: log, OnFetch: onFetch})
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
