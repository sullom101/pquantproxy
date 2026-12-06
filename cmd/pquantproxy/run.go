package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/sullom101/pquantproxy/internal/cli"
	"github.com/sullom101/pquantproxy/internal/config"
	"github.com/sullom101/pquantproxy/internal/runtime"
)

// singleRoute holds the flags of the container mode: one route described
// by flags or PQUANTPROXY_* environment variables instead of a config file.
type singleRoute struct {
	role, listen, admin, upstreams, cert, key, keys, idp string
	tlsPolicy, upPolicy, upCA, healthPath, mode          string
	tokenPaths, formFields                               string
	wrap                                                 bool
	maxTTL                                               time.Duration
}

func runCommand() *cli.Command {
	return &cli.Command{
		Name:    "run",
		Summary: "run the proxy",
		Usage:   "-config FILE  |  -role edge|guard|egress -upstream URL [flags]",
		Example: "pquantproxy run -config pquantproxy.yaml",
		Flags: func(fs *flag.FlagSet) func(*cli.Env, []string) int {
			cfgPath := fs.String("config", "", "config file (YAML or JSON). When set, the single-route flags are ignored")
			var s singleRoute
			fs.StringVar(&s.role, "role", "edge", "single-route mode: edge (in front of an IdP), guard (in front of an app) or egress (beside a client)")
			fs.StringVar(&s.listen, "listen", ":8443", "single-route mode: listener address")
			fs.StringVar(&s.admin, "admin", "127.0.0.1:9090", "single-route mode: admin address for /healthz, /readyz, /status and /metrics")
			fs.StringVar(&s.upstreams, "upstream", "", "single-route mode: URL of the protected service; comma-separate several copies for failover")
			fs.StringVar(&s.cert, "cert", "", "single-route mode: TLS certificate (PEM)")
			fs.StringVar(&s.key, "key", "", "single-route mode: TLS private key (PEM)")
			fs.StringVar(&s.keys, "keys", "./keys", "single-route mode: key folder (private keys for edge and egress, public keys for guard)")
			fs.StringVar(&s.idp, "idp", "default", "single-route mode: IdP name used in countersignatures, logs and metrics")
			fs.StringVar(&s.tlsPolicy, "tls-policy", "", "single-route mode: pq-only, cnsa2 or pq-preferred (default pq-only)")
			fs.StringVar(&s.upPolicy, "upstream-tls-policy", "", "single-route mode: key exchange policy for an https upstream")
			fs.StringVar(&s.upCA, "upstream-ca", "", "single-route mode: CA bundle for an https upstream (default: system roots)")
			fs.StringVar(&s.healthPath, "health-path", "", "single-route mode: upstream health check path (default: TCP connect)")
			fs.StringVar(&s.mode, "mode", "enforce", "single-route mode, guard only: enforce, monitor or off")
			fs.BoolVar(&s.wrap, "wrap", true, "single-route mode, edge only: wrap access tokens (false adds a detached countersignature field instead)")
			fs.StringVar(&s.tokenPaths, "token-paths", "", "single-route mode, edge only: token endpoint paths to countersign (default: common IdP paths)")
			fs.StringVar(&s.formFields, "form-fields", "", "single-route mode: form fields carrying assertions (default SAMLResponse,wresult; \"none\" to disable)")
			fs.DurationVar(&s.maxTTL, "max-ttl", time.Hour, "single-route mode, edge only: longest countersignature lifetime")
			return func(env *cli.Env, args []string) int {
				if len(args) > 0 {
					env.Errorf("pquantproxy run: unexpected argument %q. Did you mean: pquantproxy run -config %s\n", args[0], args[0])
					return cli.Usage
				}
				if code := envDefaults(env, fs); code != cli.OK {
					return code
				}
				if err := applyMemoryLimit(env.LookupEnv); err != nil {
					env.Errorf("pquantproxy run: %v\n", err)
					return cli.Usage
				}
				log := slog.New(slog.NewJSONHandler(env.Stderr, nil))
				load := func() (*config.Config, error) {
					if *cfgPath != "" {
						return config.Load(*cfgPath)
					}
					return s.config()
				}
				ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
				defer stop()
				if err := serve(ctx, log, load); err != nil {
					log.Error("pquantproxy cannot start", "err", err.Error(), "hint", "run `pquantproxy check -config <file>` for a plain-language report")
					return cli.Problem
				}
				return cli.OK
			}
		},
	}
}

// serve runs the proxy until ctx is cancelled, reloading on SIGHUP.
func serve(ctx context.Context, log *slog.Logger, load func() (*config.Config, error)) error {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	reload := make(chan struct{})
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-hup:
				select {
				case reload <- struct{}{}:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return runtime.Run(ctx, runtime.Options{Load: load, Log: log, Version: version, Commit: commit, Reload: reload})
}

// envDefaults lets PQUANTPROXY_<FLAG> environment variables set flags that were
// not given on the command line.
func envDefaults(env *cli.Env, fs *flag.FlagSet) int {
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	code := cli.OK
	fs.VisitAll(func(f *flag.Flag) {
		name := "PQUANTPROXY_" + strings.ToUpper(strings.ReplaceAll(f.Name, "-", "_"))
		if v, ok := env.LookupEnv(name); ok && !given[f.Name] {
			if err := f.Value.Set(v); err != nil {
				env.Errorf("Environment variable %s has a bad value: %v\n", name, err)
				code = cli.Usage
			}
		}
	})
	return code
}

func abs(p string) string {
	if p == "" {
		return ""
	}
	if a, err := filepath.Abs(p); err == nil {
		return a
	}
	return p
}

// config maps the single-route flags onto a version 2 config.
func (s *singleRoute) config() (*config.Config, error) {
	c := &config.Config{Version: 2, Admin: s.admin, Listen: s.listen}
	if s.cert != "" || s.key != "" {
		c.TLS = &config.TLS{Policy: s.tlsPolicy, Certificates: []config.Certificate{{Cert: abs(s.cert), Key: abs(s.key)}}}
	}
	r := config.Route{
		Name: "default", Role: s.role, Upstreams: cli.SplitList(s.upstreams),
		UpstreamTLSPolicy: s.upPolicy, UpstreamCA: abs(s.upCA), HealthPath: s.healthPath,
		TokenPaths: cli.SplitList(s.tokenPaths), FormFields: cli.SplitList(s.formFields),
	}
	if s.formFields == "none" {
		r.FormFields = []string{}
	}
	switch s.role {
	case config.RoleEdge:
		c.Signer = &config.Signer{Local: &config.LocalSigner{Dir: abs(s.keys)}}
		c.IDPs = []config.IDP{{Name: s.idp, CountersignedBy: &config.CountersignedBy{KeysDir: abs(s.keys)}}}
		r.IDP, r.Wrap, r.MaxTTL = s.idp, &s.wrap, config.Duration(s.maxTTL)
	case config.RoleGuard:
		c.IDPs = []config.IDP{{Name: s.idp, CountersignedBy: &config.CountersignedBy{KeysDir: abs(s.keys)}}}
		r.Front, r.Mode = config.FrontInline, s.mode
	case config.RoleEgress:
		c.Signer = &config.Signer{Local: &config.LocalSigner{Dir: abs(s.keys)}}
	}
	c.Routes = []config.Route{r}
	if err := c.Finish(); err != nil {
		return nil, fmt.Errorf("the flags describe an invalid setup: %w", err)
	}
	return c, nil
}
