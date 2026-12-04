package main

import (
	"flag"
	"os"
	"path/filepath"

	"github.com/sullom101/pqproxy/internal/cli"
	"github.com/sullom101/pqproxy/internal/config"
	"github.com/sullom101/pqproxy/internal/keys"
	"github.com/sullom101/pqproxy/internal/keys/local"
	"github.com/sullom101/pqproxy/internal/selfsigned"
)

const initHelp = `Say what you want to protect:

  Your identity provider (Keycloak, ADFS, your own login service):
    pqproxy init -idp http://127.0.0.1:8080

  An app or API that accepts tokens or SAML logins:
    pqproxy init -app http://127.0.0.1:3000 -trust ./pq-idp/pub

  Both, behind one gateway (needs a host name for each):
    pqproxy init -idp http://idp:8080 -idp-host login.example.com \
                 -app http://api:3000 -app-host api.example.com

  A program that calls another service (SCIM provisioning, backend jobs):
    pqproxy init -client https://scim.vendor.example`

func initCommand() *cli.Command {
	return &cli.Command{
		Name:    "init",
		Summary: "create keys, a TLS certificate and a config file",
		Usage:   "(-idp URL | -app URL -trust DIR | -client URL) [flags]\n\n" + initHelp,
		Example: "pqproxy init -dir ./pq-idp -idp http://127.0.0.1:8080",
		Flags:   initFlags,
	}
}

type initOptions struct {
	dir, idp, app, client, idpHost, appHost, trust, cert, key string
	listen, admin, caFile, idpName                            string
	enforce, keep, cnsa2                                      bool
}

func initFlags(fs *flag.FlagSet) func(*cli.Env, []string) int {
	var o initOptions
	fs.StringVar(&o.dir, "dir", "./pq", "folder to create")
	fs.StringVar(&o.idp, "idp", "", "address of your identity provider; comma-separate several copies")
	fs.StringVar(&o.app, "app", "", "address of the app or API to protect; comma-separate several copies")
	fs.StringVar(&o.client, "client", "", "address of a remote service your program calls")
	fs.StringVar(&o.idpHost, "idp-host", "", "public host name of the identity provider")
	fs.StringVar(&o.appHost, "app-host", "", "public host name of the app or API")
	fs.StringVar(&o.idpName, "name", "idp", "short name for the identity provider, used in logs and policy rules")
	fs.StringVar(&o.trust, "trust", "", "with -app only: the pub folder created by `pqproxy init -idp`; comma-separate several")
	fs.StringVar(&o.cert, "cert", "", "your TLS certificate (default: a self-signed one for testing)")
	fs.StringVar(&o.key, "key", "", "your TLS private key")
	fs.StringVar(&o.listen, "listen", "", "listener address (default :8443, or 127.0.0.1:8480 for -client)")
	fs.StringVar(&o.admin, "admin", "127.0.0.1:9090", "address for health checks and metrics")
	fs.StringVar(&o.caFile, "client-ca", "", "with -client: CA file for the remote service, if it is not publicly trusted")
	fs.BoolVar(&o.enforce, "enforce", false, "with -app: block unsigned logins from the start (default: monitor first)")
	fs.BoolVar(&o.keep, "keep-existing", false, "do nothing if the folder is already set up")
	fs.BoolVar(&o.cnsa2, "cnsa2", false, "use the CNSA 2.0 suite (ML-KEM-1024, ML-DSA-87)")
	return func(env *cli.Env, _ []string) int { return o.run(env, fs) }
}

func (o *initOptions) run(env *cli.Env, fs *flag.FlagSet) int {
	fail := func(format string, a ...any) int {
		env.Errorf("pqproxy init: "+format+"\n", a...)
		return cli.Problem
	}
	if o.idp == "" && o.app == "" && o.client == "" {
		fs.Usage()
		return cli.Usage
	}
	if o.client != "" && (o.idp != "" || o.app != "") {
		return fail("-client runs as its own process. Run init once for -client and once for -idp/-app, with different -dir folders.")
	}
	if o.idp != "" && o.app != "" && (o.idpHost == "" || o.appHost == "") {
		return fail("to protect both from one proxy it needs to tell their traffic apart. Add -idp-host and -app-host, for example:\n  -idp-host login.example.com -app-host api.example.com")
	}
	if o.app != "" && o.idp == "" && o.trust == "" {
		return fail("the app's proxy needs the public keys of whoever signs logins.\nRun `pqproxy init -idp ...` first (on the identity provider's side), then pass its pub folder:\n  pqproxy init -app %s -trust <that folder>/pub", o.app)
	}
	if (o.cert == "") != (o.key == "") {
		return fail("pass both -cert and -key, or neither")
	}
	cfgPath := filepath.Join(o.dir, "pqproxy.yaml")
	if _, err := os.Stat(cfgPath); err == nil {
		if o.keep {
			env.Printf("%s is already set up; leaving it as it is.\n", o.dir)
			return cli.OK
		}
		return fail("%s already has a pqproxy.yaml. Pick another -dir, or delete it to start again.", o.dir)
	}
	if err := os.MkdirAll(o.dir, 0o700); err != nil {
		return fail("%v", err)
	}

	c := &config.Config{Version: 2, Admin: o.admin}
	alg := "ML-DSA-65"
	if o.cnsa2 {
		c.Profile, alg = config.ProfileCNSA2, "ML-DSA-87"
	}
	var steps []string
	if o.idp != "" || o.client != "" {
		kid, err := local.Generate(filepath.Join(o.dir, "keys"), keys.Algorithm(alg))
		if err != nil {
			return fail("%v", err)
		}
		if _, err := local.ExportPublic(filepath.Join(o.dir, "keys"), filepath.Join(o.dir, "pub")); err != nil {
			return fail("%v", err)
		}
		c.Signer = &config.Signer{Local: &config.LocalSigner{Dir: "keys"}}
		env.Printf("Created signing key %s (%s).\n", kid, alg)
		env.Printf("  %s   private: keep it on this machine only\n", filepath.Join(o.dir, "keys"))
		env.Printf("  %s    public: copy this folder to every app proxy\n", filepath.Join(o.dir, "pub"))
	}
	if o.idp != "" {
		c.IDPs = []config.IDP{{Name: o.idpName, CountersignedBy: &config.CountersignedBy{KeysDir: "pub"}}}
	} else if o.app != "" {
		for _, src := range cli.SplitList(o.trust) {
			if _, err := local.ExportPublic(src, filepath.Join(o.dir, "trust")); err != nil {
				return fail("could not read the public keys in %s: %v", src, err)
			}
			env.Printf("Copied public keys from %s.\n", src)
		}
		c.IDPs = []config.IDP{{Name: o.idpName, CountersignedBy: &config.CountersignedBy{KeysDir: "trust"}}}
	}

	if o.client != "" {
		c.Listen = firstNonEmpty(o.listen, "127.0.0.1:8480")
		c.Routes = append(c.Routes, config.Route{Name: "outbound", Role: config.RoleEgress, Upstreams: cli.SplitList(o.client), UpstreamCA: abs(o.caFile)})
		steps = append(steps,
			"Point your program at http://"+c.Listen+" instead of "+o.client+".",
			"On the receiving side, the app proxy must trust this key: copy "+filepath.Join(o.dir, "pub")+" there and pass it to `pqproxy init -app ... -trust`.")
	} else {
		c.Listen = firstNonEmpty(o.listen, ":8443")
		hosts := []string{"localhost", "127.0.0.1"}
		if o.idp != "" {
			c.Routes = append(c.Routes, config.Route{Name: "login", Role: config.RoleEdge, IDP: o.idpName, Match: config.RouteMatch{Host: o.idpHost}, Upstreams: cli.SplitList(o.idp)})
			if o.idpHost != "" {
				hosts = append(hosts, o.idpHost)
			}
		}
		if o.app != "" {
			// Start in monitor mode so nothing breaks on day one.
			mode := config.ModeMonitor
			if o.enforce {
				mode = config.ModeEnforce
			}
			c.Routes = append(c.Routes, config.Route{Name: "app", Role: config.RoleGuard, Front: config.FrontInline, Mode: mode, Match: config.RouteMatch{Host: o.appHost}, Upstreams: cli.SplitList(o.app)})
			if o.appHost != "" {
				hosts = append(hosts, o.appHost)
			}
			if !o.enforce {
				steps = append(steps, "The app proxy starts in monitor mode: it logs logins that lack a post-quantum signature but lets them through. When pqproxy_decisions_total{decision=\"monitor_pass\"} stays at 0 on the admin /metrics page, switch it on with: pqproxy enforce -config "+cfgPath+" -route app")
			}
		}
		cert := config.Certificate{Hosts: hosts[2:]}
		if o.cert != "" {
			cert.Cert, cert.Key = abs(o.cert), abs(o.key)
		} else {
			if err := selfsigned.Write(filepath.Join(o.dir, "tls"), hosts); err != nil {
				return fail("%v", err)
			}
			cert.Cert, cert.Key = "tls/cert.pem", "tls/key.pem"
			env.Printf("Created a self-signed certificate in %s (testing only).\n", filepath.Join(o.dir, "tls"))
			steps = append(steps, "Before real traffic, replace the self-signed certificate: set cert and key under tls.certificates in pqproxy.yaml to your real ones (for example from Let's Encrypt).")
		}
		c.TLS = &config.TLS{Certificates: []config.Certificate{cert}}
		steps = append(steps, "Send traffic to this proxy (it listens on "+c.Listen+") instead of straight to the service: point DNS or your load balancer at it, and make sure the service itself is not reachable from outside.")
	}

	b, err := config.Marshal(c, "yaml")
	if err != nil {
		return fail("%v", err)
	}
	if err := os.WriteFile(cfgPath, b, 0o600); err != nil {
		return fail("%v", err)
	}
	if _, err := config.Load(cfgPath); err != nil {
		return fail("the generated config is not valid (this is a bug): %v", err)
	}
	env.Printf("Wrote %s.\n\nNext:\n", cfgPath)
	env.Printf("  1. Check it:  pqproxy check -config %s\n", cfgPath)
	env.Printf("  2. Run it:    pqproxy run -config %s\n", cfgPath)
	for i, s := range steps {
		env.Printf("  %d. %s\n", i+3, s)
	}
	return cli.OK
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
