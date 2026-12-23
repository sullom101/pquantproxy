// Package runtime wires a pquantproxy process together: it builds the request
// handlers from the config, opens the listeners, reloads on SIGHUP or when
// files change, drains on shutdown, and serves the admin endpoints.
//
// Reloads are all-or-nothing: a new set of handlers is built from the new
// config and swapped in whole. If the new config is invalid, the old one
// keeps running and the reason is shown at /status.
//
// What it trusts: the config file and the files it names. The admin server
// exposes status and metrics; keep it on a private address.
package runtime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	goruntime "runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sullom101/pquantproxy/internal/config"
	"github.com/sullom101/pquantproxy/internal/coverage"
	"github.com/sullom101/pquantproxy/internal/decision"
	"github.com/sullom101/pquantproxy/internal/keyset"
	"github.com/sullom101/pquantproxy/internal/metrics"
	"github.com/sullom101/pquantproxy/internal/pqtls"
	"github.com/sullom101/pquantproxy/internal/proxy"
	"github.com/sullom101/pquantproxy/internal/tunnel"
)

// ShutdownTimeout bounds how long in-flight requests may take to finish
// after the listeners close.
const ShutdownTimeout = 30 * time.Second

// Options configure Run.
type Options struct {
	// Load reads and validates the config. It is called at start and on
	// every reload.
	Load func() (*config.Config, error)
	Log  *slog.Logger
	// Metrics defaults to metrics.Default.
	Metrics *metrics.Set
	Version string
	Commit  string
	// Reload triggers an immediate reload (SIGHUP).
	Reload <-chan struct{}
	// Ready, if set, is called with the server once every listener is
	// open (tests use it to learn addresses).
	Ready func(*Server)
}

// state is everything built from one config.
type state struct {
	cfg   *config.Config
	rt    *proxy.Runtime
	fp    string // fingerprint of the config and the files it names
	modes map[string]string
	at    time.Time
}

// Server is a running pquantproxy process.
type Server struct {
	opts     Options
	log      *slog.Logger
	m        *metrics.Set
	cur      atomic.Pointer[state]
	draining atomic.Bool
	lastErr  atomic.Pointer[string]
	dlog     *decision.Log
	cov      *coverage.Counter

	mu       sync.Mutex
	inlineLn net.Listener
	adminLn  net.Listener
	// adminToken guards /status, /coverage and /metrics; empty means open.
	adminToken []byte
	tunnelLns  []net.Listener
	authz      *authzServers
}

// Run starts pquantproxy and blocks until ctx is cancelled and the drain
// sequence has finished: /readyz fails, then after drain_delay the
// listeners close, in-flight requests get up to 30 s, and the decision log
// is flushed.
func Run(ctx context.Context, opts Options) error {
	if opts.Log == nil {
		opts.Log = slog.Default()
	}
	if opts.Metrics == nil {
		opts.Metrics = metrics.Default
	}
	cfg, err := opts.Load()
	if err != nil {
		return err
	}
	s := &Server{opts: opts, log: opts.Log, m: opts.Metrics, cov: coverage.NewCounter(nil)}
	lim := CurrentLimits()
	s.log.Info("runtime limits", "gomaxprocs", lim.GOMAXPROCS, "num_cpu", lim.NumCPU, "memory_limit_bytes", lim.MemoryLimitBytes)
	empty := ""
	s.lastErr.Store(&empty)
	dlog, err := openDecisionLog(cfg.DecisionLog, s.m, s.log)
	if err != nil {
		return err
	}
	s.dlog = dlog
	rt, err := proxy.Build(cfg, opts.Log, s.hooks())
	if err != nil {
		_ = dlog.Close()
		return err
	}
	st := &state{cfg: cfg, rt: rt, fp: config.Fingerprint(cfg), modes: policyModes(cfg), at: time.Now()}
	s.cur.Store(st)
	s.recordPolicy(nil, st.modes)
	s.m.SetBuildInfo(opts.Version, opts.Commit)
	s.m.Registry.BeforeWrite(s.refreshGauges)

	runCtx, cancelRun := context.WithCancel(context.Background())
	defer cancelRun()

	// Open every listener before serving anything, so a port clash stops
	// startup instead of leaving a half-working process.
	inline, err := s.openInline(cfg)
	if err != nil {
		s.closeAll(rt)
		return err
	}
	az, err := s.openAuthz(cfg)
	if err != nil {
		s.closeAll(rt)
		return err
	}
	s.mu.Lock()
	s.authz = az
	s.mu.Unlock()
	var tunnelServes []func(context.Context)
	for _, t := range cfg.Tunnels {
		ln, serve, err := tunnel.Listen(t, s.log, func(name, result string) { s.m.TunnelConnections.Inc(name, result) })
		if err != nil {
			s.closeAll(rt)
			return err
		}
		s.mu.Lock()
		s.tunnelLns = append(s.tunnelLns, ln)
		s.mu.Unlock()
		tunnelServes = append(tunnelServes, serve)
	}
	var admin *http.Server
	if cfg.AdminEnabled() {
		if cfg.AdminTokenFile != "" {
			tok, err := ReadAdminToken(cfg.AdminTokenFile)
			if err != nil {
				s.closeAll(rt)
				return fmt.Errorf("admin_token_file: %w", err)
			}
			s.adminToken = tok
		} else if !isLoopback(cfg.Admin) {
			s.log.Warn("the admin server is reachable from other machines and has no token: anyone who can connect can read /status, /coverage and /metrics. Set admin_token_file, or keep admin on 127.0.0.1",
				"admin", cfg.Admin)
		}
		ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", cfg.Admin)
		if err != nil {
			s.closeAll(rt)
			return fmt.Errorf("admin: cannot listen on %s: %w", cfg.Admin, err)
		}
		s.mu.Lock()
		s.adminLn = ln
		s.mu.Unlock()
		admin = &http.Server{Handler: s.AdminHandler(), ReadHeaderTimeout: 10 * time.Second}
		go func() {
			if err := admin.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.log.Error("admin server stopped", "err", err)
			}
		}()
		s.log.Info("admin listening", "addr", ln.Addr().String())
	}
	for _, serve := range tunnelServes {
		go serve(runCtx)
	}
	serveErr := make(chan error, 4)
	if inline != nil {
		go func() {
			if err := inline.srv.Serve(inline.ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				serveErr <- err
			}
		}()
	}
	az.serve(serveErr)
	go s.reloadLoop(runCtx, cfg.ReloadInterval.D())
	if opts.Ready != nil {
		opts.Ready(s)
	}

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-serveErr:
		s.log.Error("listener failed", "err", runErr)
	}

	// Drain: fail readiness first so load balancers stop sending new
	// connections, then stop accepting, then let requests finish.
	s.draining.Store(true)
	az.drain()
	delay := s.cur.Load().cfg.DrainDelay.D()
	s.log.Info("shutting down: draining", "delay", delay.String())
	time.Sleep(delay)
	sctx, cancel := context.WithTimeout(context.Background(), ShutdownTimeout)
	defer cancel()
	cancelRun() // stops tunnels and the reload loop
	if inline != nil {
		if err := inline.srv.Shutdown(sctx); err != nil {
			s.log.Warn("some requests did not finish before shutdown", "err", err)
		}
	}
	az.shutdown(sctx)
	if admin != nil {
		_ = admin.Shutdown(sctx)
	}
	s.cur.Load().rt.Close()
	if err := s.dlog.Close(); err != nil {
		s.log.Warn("could not flush the decision log", "err", err)
	}
	s.log.Info("stopped")
	return runErr
}

type inlineServer struct {
	srv *http.Server
	ln  net.Listener
}

func (s *Server) openInline(cfg *config.Config) (*inlineServer, error) {
	if !cfg.HasInline() {
		return nil, nil
	}
	srv := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.cur.Load().rt.Handler.ServeHTTP(w, r) }),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10, // countersignatures add several kilobytes to a header
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", cfg.Listen)
	if err != nil {
		return nil, fmt.Errorf("listen: cannot listen on %s: %w", cfg.Listen, err)
	}
	if cfg.TLS != nil {
		pol, err := pqtls.ParsePolicy(cfg.TLS.Policy)
		if err != nil {
			_ = ln.Close()
			return nil, err
		}
		tcfg, err := pqtls.ServerConfigFunc(func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return s.cur.Load().rt.GetCertificate(h)
		}, pol)
		if err != nil {
			_ = ln.Close()
			return nil, err
		}
		tcfg.VerifyConnection = func(cs tls.ConnectionState) error {
			pq := "false"
			if pqtls.IsPostQuantum(cs.CurveID) {
				pq = "true"
			}
			s.m.TLSHandshakes.Inc("inline", pqtls.GroupName(cs.CurveID), pq)
			return nil
		}
		srv.TLSConfig = tcfg
		ln = tls.NewListener(ln, tcfg)
		groups, _ := pol.Groups()
		s.log.Info("listening", "addr", ln.Addr().String(), "tls_policy", string(pol), "groups", fmt.Sprint(groups))
	} else {
		if !isLoopback(cfg.Listen) {
			s.log.Warn("egress listener is reachable from other machines: anyone who can connect gets their requests countersigned. Bind it to 127.0.0.1", "addr", cfg.Listen)
		}
		s.log.Info("listening without TLS, for local egress clients", "addr", ln.Addr().String())
	}
	s.mu.Lock()
	s.inlineLn = ln
	s.mu.Unlock()
	return &inlineServer{srv: srv, ln: ln}, nil
}

func (s *Server) closeAll(rt *proxy.Runtime) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ln := range append(s.tunnelLns, s.inlineLn, s.adminLn) {
		if ln != nil {
			_ = ln.Close()
		}
	}
	if s.authz != nil {
		s.authz.close()
	}
	rt.Close()
	_ = s.dlog.Close()
}

// Addrs returns the addresses of the open listeners ("inline", "admin",
// "tunnel/<i>").
func (s *Server) Addrs() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]string{}
	if s.inlineLn != nil {
		out["inline"] = s.inlineLn.Addr().String()
	}
	if s.adminLn != nil {
		out["admin"] = s.adminLn.Addr().String()
	}
	for i, ln := range s.tunnelLns {
		out[fmt.Sprintf("tunnel/%d", i)] = ln.Addr().String()
	}
	s.authz.addrs(out)
	return out
}

// Ready reports whether the process should receive traffic: a config is
// loaded, its keys were loaded, and it is not shutting down.
// For guards that fetch key sets, a set must be loaded (fetched or from the
// disk cache); an expired set still counts.
func (s *Server) Ready() bool {
	st := s.cur.Load()
	return !s.draining.Load() && st != nil && st.rt.KeysReady()
}

// Config returns the running config.
func (s *Server) Config() *config.Config { return s.cur.Load().cfg }

func (s *Server) reloadLoop(ctx context.Context, every time.Duration) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.opts.Reload:
			s.Reload("SIGHUP", true)
		case <-tick.C:
			s.Reload("files changed", false)
		}
	}
}

// Reload loads the config again and swaps it in if it is valid. Without
// force, nothing happens unless the config or a file it names changed.
func (s *Server) Reload(why string, force bool) {
	old := s.cur.Load()
	cfg, err := s.opts.Load()
	if err == nil && !force && config.Fingerprint(cfg) == old.fp {
		return
	}
	var rt *proxy.Runtime
	if err == nil {
		err = sameListeners(old.cfg, cfg)
	}
	if err == nil {
		rt, err = proxy.Build(cfg, s.log, s.hooks())
	}
	if err != nil {
		msg := err.Error()
		if prev := s.lastErr.Load(); prev != nil && *prev == msg && !force {
			return // already reported
		}
		s.lastErr.Store(&msg)
		s.m.ConfigReloads.Inc("error")
		s.log.Error("reload failed; still running the previous configuration", "why", why, "err", msg)
		return
	}
	next := &state{cfg: cfg, rt: rt, fp: config.Fingerprint(cfg), modes: policyModes(cfg), at: time.Now()}
	s.cur.Store(next)
	empty := ""
	s.lastErr.Store(&empty)
	s.m.ConfigReloads.Inc("ok")
	s.recordPolicy(old.modes, next.modes)
	s.log.Info("configuration reloaded", "why", why)
	// Let requests already in flight finish on the old upstream pools.
	time.AfterFunc(time.Minute, old.rt.Close)
}

// openDecisionLog opens the decision log described by the config.
func openDecisionLog(c config.DecisionLog, m *metrics.Set, log *slog.Logger) (*decision.Log, error) {
	var lastWarn atomic.Int64
	o := decision.Options{
		Path: c.Path, MaxSize: int64(c.MaxSize), MaxFiles: c.MaxFiles, SampleAllowed: 1,
		OnDrop: func(outcome string) { m.DecisionLogDropped.Inc(outcome) },
		// A full disk must not stop decisions: lines are counted as
		// dropped, and a warning is logged at most once a minute.
		OnWriteError: func(err error) {
			now := time.Now().Unix()
			if last := lastWarn.Load(); now-last >= 60 && lastWarn.CompareAndSwap(last, now) {
				log.Warn("cannot write the decision log; decisions continue but their log lines are lost (see pquantproxy_decision_log_dropped_total)", "path", c.Path, "err", err)
			}
		},
	}
	if c.SampleAllowed != nil {
		o.SampleAllowed = *c.SampleAllowed
	}
	if c.SubjectHMACKeyFile != "" {
		k, err := decision.ReadSubjectKey(c.SubjectHMACKeyFile)
		if err != nil {
			return nil, fmt.Errorf("decision_log.subject_hmac_key_file: %w", err)
		}
		o.SubjectKey = k
	}
	l, err := decision.Open(o)
	if err != nil {
		return nil, fmt.Errorf("decision_log.path: cannot open %s: %w", c.Path, err)
	}
	return l, nil
}

func (s *Server) hooks() proxy.Hooks {
	return proxy.Hooks{
		OnDecision:    s.record,
		OnJWKSFetch:   func(idp, result string) { s.m.NativeJWKSFetch.Inc(idp, result) },
		OnKeysetFetch: func(idp, result string) { s.m.KeysetFetch.Inc(idp, result) },
		OnKeysetLoad:  s.keysetLoaded,
		OnCountersign: func(route, kind, result string) {
			s.m.Countersign.Inc(route, kind, result)
		},
		OnUpstreamError: func(route string) { s.m.UpstreamErrors.Inc(route) },
	}
}

// keysetLoaded logs a key set the guard started using.
func (s *Server) keysetLoaded(ks *keyset.Set) {
	p := ks.Payload
	kids := make([]string, len(p.Keys))
	for i, k := range p.Keys {
		kids[i] = k.KID
	}
	var algs []string
	for _, sig := range ks.Doc.Signatures {
		if !slices.Contains(algs, sig.Alg) {
			algs = append(algs, sig.Alg)
		}
	}
	s.dlog.KeysetLoaded(p.IDP, p.Seq, time.Unix(p.IAT, 0), time.Unix(p.Exp, 0), kids, strings.Join(algs, ","))
}

// record counts and logs one guard decision.
func (s *Server) record(d decision.Decision) {
	s.m.Decisions.Inc(d.Route, d.IDP, d.Protocol, string(d.Outcome), string(d.Reason), d.VerifiedBy)
	s.m.ClientDecisions.Inc(d.IDP, d.ClientID, string(d.Outcome))
	if !d.Time.IsZero() {
		s.m.DecisionSeconds.Observe(time.Since(d.Time).Seconds(), d.Front)
	}
	s.cov.Add(d)
	s.dlog.Decision(d)
}

func sameDecisionLog(a, b config.DecisionLog) bool {
	sa, sb := 1.0, 1.0
	if a.SampleAllowed != nil {
		sa = *a.SampleAllowed
	}
	if b.SampleAllowed != nil {
		sb = *b.SampleAllowed
	}
	return a.Path == b.Path && a.MaxSize == b.MaxSize && a.MaxFiles == b.MaxFiles && sa == sb &&
		a.SubjectHMACKeyFile == b.SubjectHMACKeyFile
}

// sameListeners refuses reloads that move a listener or change the
// decision log: those need a restart.
func sameListeners(a, b *config.Config) error {
	if !sameDecisionLog(a.DecisionLog, b.DecisionLog) {
		return errors.New("decision_log changed; restart pquantproxy to apply that change")
	}
	if a.AdminTokenFile != b.AdminTokenFile {
		return errors.New("admin_token_file changed; restart pquantproxy to apply that change")
	}
	if a.Listen != b.Listen || a.Admin != b.Admin || (a.TLS == nil) != (b.TLS == nil) || a.HasInline() != b.HasInline() {
		return errors.New("listen, admin or tls was added, removed or moved; restart pquantproxy to apply that change")
	}
	if !sameAuthz(a.Authz, b.Authz) {
		return errors.New("authz changed; restart pquantproxy to apply that change")
	}
	if a.TLS != nil && a.TLS.Policy != b.TLS.Policy {
		return errors.New("tls.policy changed; restart pquantproxy to apply that change")
	}
	if len(a.Tunnels) != len(b.Tunnels) {
		return errors.New("tunnels changed; restart pquantproxy to apply that change")
	}
	for i := range a.Tunnels {
		if a.Tunnels[i] != b.Tunnels[i] {
			return errors.New("tunnels changed; restart pquantproxy to apply that change")
		}
	}
	return nil
}

// policyModes lists the mode of every policy rule, the default, and every
// route-level shorthand, for policy_change events and the mode gauge.
func policyModes(c *config.Config) map[string]string {
	m := map[string]string{"default": c.Policy.Default.Mode}
	for _, r := range c.Policy.Rules {
		m[r.Name] = r.Mode
	}
	for _, r := range c.Routes {
		if r.Role == config.RoleGuard && r.Mode != "" {
			m["route:"+r.Name] = r.Mode
		}
	}
	return m
}

func (s *Server) recordPolicy(old, next map[string]string) {
	s.m.PolicyMode.Reset()
	names := slices.Sorted(maps.Keys(next))
	for _, n := range names {
		s.m.PolicyMode.Set(1, n, next[n])
		if old == nil || old[n] != next[n] {
			s.dlog.PolicyChange(n, old[n], next[n])
		}
	}
	for _, n := range slices.Sorted(maps.Keys(old)) {
		if _, ok := next[n]; !ok {
			s.dlog.PolicyChange(n, old[n], "")
		}
	}
}

func (s *Server) refreshGauges() {
	st := s.cur.Load()
	if st == nil {
		return
	}
	s.m.UpstreamUp.Reset()
	for route, targets := range st.rt.Upstreams() {
		for _, t := range targets {
			v := 0.0
			if t.Up {
				v = 1
			}
			s.m.UpstreamUp.Set(v, route, t.URL)
		}
	}
	s.m.KeysetAge.Reset()
	s.m.KeysetExpiresIn.Reset()
	for _, n := range st.rt.NativeStatus() {
		if !n.FetchedAt.IsZero() {
			s.m.KeysetAge.Set(time.Since(n.FetchedAt).Seconds(), n.IDP)
		}
	}
	for _, k := range st.rt.KeysetStatus() {
		if !k.CurrentAt.IsZero() {
			s.m.KeysetAge.Set(time.Since(k.CurrentAt).Seconds(), k.IDP)
		}
		if !k.ExpiresAt.IsZero() {
			s.m.KeysetExpiresIn.Set(time.Until(k.ExpiresAt).Seconds(), k.IDP)
		}
	}
}

// MinAdminTokenSize is the shortest admin token accepted.
const MinAdminTokenSize = 32

// ReadAdminToken reads the admin token file. Line ends are dropped.
func ReadAdminToken(path string) ([]byte, error) {
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	b = bytes.TrimSpace(b)
	if len(b) < MinAdminTokenSize {
		return nil, fmt.Errorf("%s holds %d characters; use at least %d random ones (for example: head -c 32 /dev/urandom | base64 > %s)", path, len(b), MinAdminTokenSize, path)
	}
	return b, nil
}

// needsToken wraps an admin endpoint that tells a reader about traffic or
// configuration. With no token configured it serves everyone, as before.
func (s *Server) needsToken(h http.Handler) http.Handler {
	if len(s.adminToken) == 0 {
		return h
	}
	want := sha256.Sum256(s.adminToken)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		got := sha256.Sum256([]byte(tok))
		// Hashing first makes the comparison take the same time whatever
		// the length of what was sent.
		if !ok || subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="pquantproxy admin"`)
			http.Error(w, "this endpoint needs the admin token: send the header Authorization: Bearer <token> (the token is in admin_token_file)", http.StatusUnauthorized)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// AdminHandler serves /healthz, /readyz, /status, /coverage, /metrics and
// /keyset. With an admin token, /status, /coverage and /metrics need it.
// Health checks stay open for the orchestrator, and /keyset holds only
// signed public keys.
func (s *Server) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	// Liveness: the process is running. Never depends on upstreams, so an
	// IdP outage does not make the orchestrator restart healthy proxies.
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !s.Ready() {
			why := "shutting down"
			if !s.draining.Load() {
				why = "waiting for the first key set (see /status)"
			}
			http.Error(w, "not ready: "+why, http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ready\n"))
	})
	mux.Handle("GET /status", s.needsToken(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(s.Status())
	})))
	mux.Handle("GET /coverage", s.needsToken(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(s.Coverage())
	})))
	mux.Handle("GET /metrics", s.needsToken(s.m.Registry.Handler()))
	mux.HandleFunc("GET /keyset", func(w http.ResponseWriter, r *http.Request) {
		s.cur.Load().rt.ServeKeyset(w, r)
	})
	return mux
}

// Coverage returns the decision counts served at /coverage.
func (s *Server) Coverage() *coverage.Report {
	if s.cov == nil {
		return coverage.NewCounter(nil).Report()
	}
	return s.cov.Report()
}

// RouteStatus describes one route at /status.
type RouteStatus struct {
	Name  string `json:"name"`
	Role  string `json:"role"`
	Front string `json:"front,omitempty"`
	Host  string `json:"host,omitempty"`
	Path  string `json:"path"`
	Mode  string `json:"mode,omitempty"`
}

// Status is the JSON document at /status.
type Status struct {
	Version         string            `json:"version"`
	Commit          string            `json:"commit"`
	ConfigFile      string            `json:"config_file,omitempty"`
	ConfigHash      string            `json:"config_hash"`
	LoadedAt        time.Time         `json:"loaded_at"`
	Ready           bool              `json:"ready"`
	Draining        bool              `json:"draining"`
	Routes          []RouteStatus     `json:"routes"`
	Upstreams       map[string]any    `json:"upstreams"`
	Keysets         map[string]any    `json:"keysets"`
	Signer          *proxy.SignerInfo `json:"signer,omitempty"`
	LastReloadError string            `json:"last_reload_error"`
	Limits          Limits            `json:"limits"`
}

// Limits are the CPU and memory limits the Go runtime works within.
type Limits struct {
	// GOMAXPROCS is how many threads run Go code at once. Since Go 1.25
	// it follows the container's CPU limit (cgroup) on Linux.
	GOMAXPROCS int `json:"gomaxprocs"`
	NumCPU     int `json:"num_cpu"`
	// MemoryLimitBytes is the soft memory limit (GOMEMLIMIT); 0 means none.
	MemoryLimitBytes int64 `json:"memory_limit_bytes"`
}

// CurrentLimits reads the limits from the Go runtime.
func CurrentLimits() Limits {
	l := Limits{GOMAXPROCS: goruntime.GOMAXPROCS(0), NumCPU: goruntime.NumCPU()}
	if m := debug.SetMemoryLimit(-1); m != math.MaxInt64 {
		l.MemoryLimitBytes = m
	}
	return l
}

// Status describes the running process.
func (s *Server) Status() Status {
	st := s.cur.Load()
	routes := make([]RouteStatus, 0, len(st.cfg.Routes))
	for i := range st.cfg.Routes {
		r := &st.cfg.Routes[i]
		rs := RouteStatus{Name: r.Name, Role: r.Role, Front: r.Front, Host: r.Match.Host, Path: r.Match.PathPrefix}
		if r.Role == config.RoleGuard {
			rs.Mode = proxy.RouteMode(st.cfg, r)
		}
		routes = append(routes, rs)
	}
	ups := map[string]any{}
	for k, v := range st.rt.Upstreams() {
		ups[k] = v
	}
	keysets := map[string]any{}
	for _, n := range st.rt.NativeStatus() {
		keysets[n.IDP] = map[string]any{"kind": "native_jwks", "keys": n.Keys, "fetched_at": n.FetchedAt, "last_error": n.LastError}
	}
	for _, k := range st.rt.KeysetStatus() {
		keysets[k.IDP] = map[string]any{"kind": "keyset", "url": k.URL, "seq": k.Seq, "keys": k.Keys, "issued_at": k.IssuedAt,
			"expires_at": k.ExpiresAt, "expired": k.Expired, "current_at": k.CurrentAt, "checked_at": k.CheckedAt, "stale": k.Stale, "last_error": k.LastError}
	}
	if p := st.rt.PublishedKeyset(); p != nil {
		keysets["published"] = map[string]any{"kind": "published", "idp": p.Payload.IDP, "seq": p.Payload.Seq,
			"issued_at": p.IssuedAt().UTC(), "expires_at": p.ExpiresAt().UTC(), "expired": p.Expired(time.Now())}
	}
	return Status{
		Version: s.opts.Version, Commit: s.opts.Commit, ConfigFile: st.cfg.File,
		ConfigHash: st.fp[:16], LoadedAt: st.at.UTC(), Ready: s.Ready(), Draining: s.draining.Load(),
		Routes: routes, Upstreams: ups, Keysets: keysets, Signer: st.rt.Signer(), LastReloadError: *s.lastErr.Load(),
		Limits: CurrentLimits(),
	}
}

func isLoopback(addr string) bool {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
