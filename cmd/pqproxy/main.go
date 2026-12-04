// Command pqproxy is the post-quantum auth proxy.
//
//	pqproxy init  -idp http://127.0.0.1:9000      create keys, a certificate and a config
//	pqproxy check -config pq/pqproxy.json         explain the config and list problems
//	pqproxy       -config pq/pqproxy.json         run
//
// Without -config, flags describe a single route:
//
//	pqproxy -role edge  -upstream http://idp:9000 -cert c.pem -key k.pem -keys ./keys
//	pqproxy -role guard -upstream http://api:9100 -cert c.pem -key k.pem -keys ./pub
//
// Every flag can also be set with an environment variable: PQPROXY_ plus the
// flag name in capitals with dashes as underscores (PQPROXY_TLS_POLICY).
package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"expvar"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sullom101/pqproxy/internal/config"
	"github.com/sullom101/pqproxy/internal/pqtls"
	"github.com/sullom101/pqproxy/internal/proxy"
	"github.com/sullom101/pqproxy/internal/tunnel"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "init":
			os.Exit(cmdInit(os.Args[2:]))
		case "check":
			os.Exit(cmdCheck(os.Args[2:]))
		case "run":
			os.Args = append(os.Args[:1], os.Args[2:]...)
		}
	}
	var (
		cfgPath    = flag.String("config", "", "config file (JSON). When set, the single-route flags below are ignored")
		role       = flag.String("role", "edge", "edge (in front of an IdP), guard (in front of an app) or egress (beside a client)")
		listen     = flag.String("listen", ":8443", "listener address")
		admin      = flag.String("admin", "127.0.0.1:9901", "address for /healthz, /readyz, /status and /debug/vars (empty to disable)")
		upstreams  = flag.String("upstream", "", "URL of the protected service; comma-separate several copies for failover")
		certFile   = flag.String("cert", "", "TLS certificate (PEM)")
		keyFile    = flag.String("key", "", "TLS private key (PEM)")
		keysDir    = flag.String("keys", "./keys", "ML-DSA key directory (seeds for edge and egress, public keys for guard)")
		policy     = flag.String("tls-policy", "pq-only", "pq-only, cnsa2 or pq-preferred")
		upPolicy   = flag.String("upstream-tls-policy", "", "key exchange policy for an https upstream (default pq-preferred; pq-only for egress)")
		upCA       = flag.String("upstream-ca", "", "CA bundle for an https upstream (default: system roots)")
		healthPath = flag.String("health-path", "", "upstream health check path (default: TCP connect)")
		mode       = flag.String("mode", "enforce", "guard only: enforce or monitor")
		wrap       = flag.Bool("wrap", true, "edge only: wrap access tokens (false adds a detached countersignature field instead)")
		tokenPaths = flag.String("token-paths", "", "edge only: token endpoint paths to countersign (default: common IdP paths)")
		formFields = flag.String("form-fields", "", "form fields carrying assertions (default SAMLResponse,wresult; \"none\" to disable)")
		maxTTL     = flag.Duration("max-ttl", time.Hour, "edge only: longest countersignature lifetime")
	)
	envDefaults()
	flag.Parse()
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))

	load := func() (*config.Config, error) {
		if *cfgPath != "" {
			return config.Load(*cfgPath)
		}
		r := config.Route{
			Role: *role, Upstreams: splitList(*upstreams), UpstreamTLSPolicy: *upPolicy, UpstreamCA: *upCA,
			HealthPath: *healthPath, Mode: *mode, Wrap: wrap, MaxTTL: config.Duration(*maxTTL),
			TokenPaths: splitList(*tokenPaths), FormFields: splitList(*formFields),
		}
		if *formFields == "none" {
			r.FormFields = []string{}
		}
		c := &config.Config{
			Listen: *listen, Admin: *admin, TLSPolicy: *policy,
			Tenants: []config.Tenant{{Name: "default", Cert: *certFile, Key: *keyFile, Keys: *keysDir, Routes: []config.Route{r}}},
		}
		return c, c.Finish()
	}
	if err := run(log, *cfgPath, load); err != nil {
		log.Error("pqproxy cannot start", "err", err.Error(), "hint", "run `pqproxy check -config <file>` for a plain-language report")
		os.Exit(1)
	}
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func run(log *slog.Logger, cfgPath string, load func() (*config.Config, error)) error {
	cfg, err := load()
	if err != nil {
		return err
	}
	pol, err := pqtls.ParsePolicy(cfg.TLSPolicy)
	if err != nil {
		return err
	}
	rt, err := proxy.Build(cfg, log)
	if err != nil {
		return err
	}
	var (
		current   atomic.Pointer[proxy.Runtime]
		draining  atomic.Bool
		reloads   = expvar.NewInt("pq_config_reloads")
		reloadErr = expvar.NewInt("pq_config_reload_errors")
		lastErr   atomic.Value // string
	)
	current.Store(rt)
	lastErr.Store("")
	expvar.Publish("pq_upstreams", expvar.Func(func() any { return current.Load().Health() }))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Tunnels (LDAP, RADIUS, ...). Opened before serving so that a port
	// clash stops startup.
	for _, t := range cfg.Tunnels {
		_, serve, err := tunnel.Listen(t, log)
		if err != nil {
			return err
		}
		go serve(ctx)
	}

	// Reload on SIGHUP, and whenever the config, a certificate or a key
	// file changes. A reload that fails keeps the running configuration.
	// state names what is on disk right now, valid or not.
	state := func() (*config.Config, string, error) {
		c, err := load()
		if err != nil {
			raw, _ := os.ReadFile(filepath.Clean(cfgPath))
			return nil, fmt.Sprintf("invalid:%x", sha256.Sum256(raw)), err
		}
		return c, config.Fingerprint(cfgPath, c), nil
	}
	running := config.Fingerprint(cfgPath, cfg)
	failed := "" // the on-disk state that last failed, so it is reported once
	reload := func(why string) {
		c, fp, err := state()
		if fp == running && why != "SIGHUP" {
			if failed != "" {
				failed = ""
				lastErr.Store("")
				log.Info("files are back to the running configuration")
			}
			return
		}
		if fp == failed && why != "SIGHUP" {
			return
		}
		var next *proxy.Runtime
		if err == nil {
			next, err = proxy.Build(c, log)
		}
		if err != nil {
			failed = fp
			reloadErr.Add(1)
			lastErr.Store(err.Error())
			log.Error("reload failed; still running the previous configuration", "why", why, "err", err.Error())
			return
		}
		old := current.Swap(next)
		running, failed = fp, ""
		reloads.Add(1)
		lastErr.Store("")
		log.Info("configuration reloaded", "why", why)
		// Let requests already in flight finish on the old upstream pools.
		time.AfterFunc(time.Minute, old.Close)
	}
	go func() {
		hup := make(chan os.Signal, 1)
		signal.Notify(hup, syscall.SIGHUP)
		tick := time.NewTicker(cfg.ReloadInterval.D())
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-hup:
				reload("SIGHUP")
			case <-tick.C:
				reload("files changed")
			}
		}
	}()

	if cfg.Admin != "" {
		go serveAdmin(log, cfg.Admin, &current, &draining, &lastErr)
	}
	if len(cfg.Tenants) == 0 {
		<-ctx.Done() // tunnels only
		return nil
	}

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { current.Load().Handler.ServeHTTP(w, r) }),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10, // wrapped tokens carry a ~4.4 KB ML-DSA-65 signature
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	go func() {
		<-ctx.Done()
		// Fail readiness first so load balancers stop sending new
		// connections, then finish the requests in flight.
		draining.Store(true)
		log.Info("shutting down: draining", "delay", cfg.DrainDelay.D().String())
		time.Sleep(cfg.DrainDelay.D())
		sctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := srv.Shutdown(sctx); err != nil {
			log.Warn("shutdown did not finish cleanly", "err", err)
		}
	}()

	if cfg.HasTLS() {
		srv.TLSConfig, err = pqtls.ServerConfigFunc(func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return current.Load().GetCertificate(h)
		}, pol)
		if err != nil {
			return err
		}
		groups, _ := pol.Groups()
		log.Info("listening", "addr", cfg.Listen, "tls_policy", string(pol), "groups", fmt.Sprint(groups), "tenants", len(cfg.Tenants))
		err = srv.ListenAndServeTLS("", "")
	} else {
		// Egress only: a plaintext listener for local legacy clients.
		if !isLoopback(cfg.Listen) {
			log.Warn("egress listener is reachable from other machines: anyone who can connect gets their requests countersigned. Bind it to 127.0.0.1", "addr", cfg.Listen)
		}
		log.Info("listening (plaintext, egress only)", "addr", cfg.Listen)
		err = srv.ListenAndServe()
	}
	if !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func isLoopback(addr string) bool {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func serveAdmin(log *slog.Logger, addr string, cur *atomic.Pointer[proxy.Runtime], draining *atomic.Bool, lastErr *atomic.Value) {
	mux := http.NewServeMux()
	// Liveness: the process is running. Never depends on upstreams, so an
	// IdP outage does not make the orchestrator restart healthy proxies.
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	// Readiness: stop receiving traffic while shutting down.
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if draining.Load() {
			http.Error(w, "draining", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ready\n"))
	})
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"draining": draining.Load(), "upstreams": cur.Load().Health(), "last_reload_error": lastErr.Load(),
		})
	})
	mux.Handle("GET /debug/vars", expvar.Handler())
	log.Info("admin listening", "addr", addr)
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	if err := srv.ListenAndServe(); err != nil {
		log.Error("admin server", "err", err)
	}
}

// envDefaults lets PQPROXY_* environment variables set flag defaults.
func envDefaults() {
	flag.VisitAll(func(f *flag.Flag) {
		if v, ok := os.LookupEnv("PQPROXY_" + strings.ToUpper(strings.ReplaceAll(f.Name, "-", "_"))); ok {
			if err := f.Value.Set(v); err != nil {
				fmt.Fprintf(os.Stderr, "Environment variable PQPROXY_%s has a bad value: %v\n", strings.ToUpper(strings.ReplaceAll(f.Name, "-", "_")), err)
				os.Exit(2)
			}
		}
	})
}
