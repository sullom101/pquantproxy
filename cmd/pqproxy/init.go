package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/sullom101/pq-auth-proxy/internal/config"
	"github.com/sullom101/pq-auth-proxy/internal/keyring"
	"github.com/sullom101/pq-auth-proxy/internal/selfsigned"
)

const initHelp = `pqproxy init creates everything needed to run: signing keys, a TLS
certificate and a config file. Say what you want to protect:

  Your identity provider (Keycloak, ADFS, your own login service):
    pqproxy init -idp http://127.0.0.1:8080

  An app or API that accepts tokens or SAML logins:
    pqproxy init -app http://127.0.0.1:3000 -trust ./pq-idp/pub

  Both, behind one gateway (needs a host name for each):
    pqproxy init -idp http://idp:8080 -idp-host login.example.com \
                 -app http://api:3000 -app-host api.example.com

  A program that calls another service (SCIM provisioning, backend jobs):
    pqproxy init -client https://scim.vendor.example

Flags:
`

func cmdInit(args []string) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, initHelp); fs.PrintDefaults() }
	var (
		dir     = fs.String("dir", "./pq", "folder to create")
		idp     = fs.String("idp", "", "address of your identity provider; comma-separate several copies")
		app     = fs.String("app", "", "address of the app or API to protect; comma-separate several copies")
		client  = fs.String("client", "", "address of a remote service your program calls")
		idpHost = fs.String("idp-host", "", "public host name of the identity provider")
		appHost = fs.String("app-host", "", "public host name of the app or API")
		trust   = fs.String("trust", "", "with -app only: the pub folder created by `pqproxy init -idp`; comma-separate several")
		cert    = fs.String("cert", "", "your TLS certificate (default: a self-signed one for testing)")
		key     = fs.String("key", "", "your TLS private key")
		listen  = fs.String("listen", "", "listener address (default :8443, or 127.0.0.1:8480 for -client)")
		admin   = fs.String("admin", "127.0.0.1:9901", "address for health and metrics")
		caFile  = fs.String("client-ca", "", "with -client: CA file for the remote service, if it is not publicly trusted")
		enforce = fs.Bool("enforce", false, "with -app: block unsigned logins from the start (default: monitor first)")
		keep    = fs.Bool("keep-existing", false, "do nothing if the folder is already set up")
		cnsa2   = fs.Bool("cnsa2", false, "use the CNSA 2.0 parameter sets (ML-KEM-1024, ML-DSA-87)")
	)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	fail := func(format string, a ...any) int {
		fmt.Fprintf(os.Stderr, "pqproxy init: "+format+"\n", a...)
		return 1
	}
	if *idp == "" && *app == "" && *client == "" {
		fs.Usage()
		return 2
	}
	if *client != "" && (*idp != "" || *app != "") {
		return fail("-client runs as its own process. Run init once for -client and once for -idp/-app, with different -dir folders.")
	}
	if *idp != "" && *app != "" && (*idpHost == "" || *appHost == "") {
		return fail("to protect both from one proxy it needs to tell their traffic apart. Add -idp-host and -app-host, for example:\n  -idp-host login.example.com -app-host api.example.com")
	}
	if *app != "" && *idp == "" && *trust == "" {
		return fail("the app's proxy needs the public keys of whoever signs logins.\nRun `pqproxy init -idp ...` first (on the identity provider's side), then pass its pub folder:\n  pqproxy init -app %s -trust <that folder>/pub", *app)
	}
	if (*cert == "") != (*key == "") {
		return fail("pass both -cert and -key, or neither")
	}
	if _, err := os.Stat(filepath.Join(*dir, "pqproxy.json")); err == nil {
		if *keep {
			fmt.Printf("%s is already set up; leaving it as it is.\n", *dir)
			return 0
		}
		return fail("%s already has a pqproxy.json. Pick another -dir, or delete it to start again.", *dir)
	}
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		return fail("%v", err)
	}

	alg := "ML-DSA-65"
	c := config.Config{TLSPolicy: "pq-only", Admin: *admin}
	if *cnsa2 {
		alg, c.TLSPolicy = "ML-DSA-87", "cnsa2"
	}
	t := config.Tenant{Name: "default", Keys: "keys"}
	var steps []string
	signs := *idp != "" || *client != ""

	if signs {
		kid, err := keyring.Generate(filepath.Join(*dir, "keys"), alg)
		if err != nil {
			return fail("%v", err)
		}
		if err := keyring.ExportPublic(filepath.Join(*dir, "keys"), filepath.Join(*dir, "pub")); err != nil {
			return fail("%v", err)
		}
		fmt.Printf("Created signing key %s (%s).\n", kid, alg)
		fmt.Printf("  %s   private: keep it on this machine only\n", filepath.Join(*dir, "keys"))
		fmt.Printf("  %s    public: copy this folder to every app proxy\n", filepath.Join(*dir, "pub"))
	} else {
		for _, src := range splitList(*trust) {
			if err := keyring.ExportPublic(src, filepath.Join(*dir, "keys")); err != nil {
				return fail("could not read the public keys in %s: %v", src, err)
			}
			fmt.Printf("Copied public keys from %s.\n", src)
		}
	}

	if *client != "" {
		c.Listen = "127.0.0.1:8480"
		t.Routes = append(t.Routes, config.Route{Role: config.RoleEgress, Upstreams: splitList(*client), UpstreamCA: absIfSet(*caFile)})
		steps = append(steps,
			fmt.Sprintf("Point your program at http://%s instead of %s.", firstNonEmpty(*listen, c.Listen), *client),
			"On the receiving side, the app proxy must trust this key: copy "+filepath.Join(*dir, "pub")+" there and pass it to `pqproxy init -app ... -trust`.")
	} else {
		c.Listen = ":8443"
		hosts := []string{"localhost", "127.0.0.1"}
		if *idp != "" {
			t.Routes = append(t.Routes, config.Route{Host: *idpHost, Role: config.RoleEdge, Upstreams: splitList(*idp)})
			if *idpHost != "" {
				hosts = append(hosts, *idpHost)
			}
		}
		if *app != "" {
			// Start in monitor mode so nothing breaks on day one.
			mode := "monitor"
			if *enforce {
				mode = "enforce"
			}
			t.Routes = append(t.Routes, config.Route{Host: *appHost, Role: config.RoleGuard, Upstreams: splitList(*app), Mode: mode})
			if *appHost != "" {
				hosts = append(hosts, *appHost)
			}
		}
		if *app != "" && !*enforce {
			steps = append(steps, `The app proxy starts in "monitor" mode: it logs logins that lack a post-quantum signature but lets them through. When pq_passed_in_monitor_mode stays at 0 in /debug/vars, change "mode" to "enforce" in pqproxy.json. The proxy picks the change up by itself.`)
		}
		t.Hosts = hosts[2:]
		if *cert != "" {
			t.Cert, t.Key = mustAbs(*cert), mustAbs(*key)
		} else {
			if err := selfsigned.Write(filepath.Join(*dir, "tls"), hosts); err != nil {
				return fail("%v", err)
			}
			t.Cert, t.Key = "tls/cert.pem", "tls/key.pem"
			fmt.Printf("Created a self-signed certificate in %s (testing only).\n", filepath.Join(*dir, "tls"))
			steps = append(steps, "Before real traffic, replace the self-signed certificate: set \"cert\" and \"key\" in pqproxy.json to your real ones (for example from Let's Encrypt).")
		}
		steps = append(steps, "Send traffic to this proxy (it listens on "+firstNonEmpty(*listen, c.Listen)+") instead of straight to the service: point DNS or your load balancer at it, and make sure the service itself is not reachable from outside.")
	}
	if *listen != "" {
		c.Listen = *listen
	}
	c.Tenants = []config.Tenant{t}

	b, _ := json.MarshalIndent(c, "", "  ")
	cfgPath := filepath.Join(*dir, "pqproxy.json")
	if err := os.WriteFile(cfgPath, append(b, '\n'), 0o644); err != nil {
		return fail("%v", err)
	}
	if _, err := config.Load(cfgPath); err != nil {
		return fail("the generated config is not valid (this is a bug): %v", err)
	}
	fmt.Printf("Wrote %s.\n\nNext:\n", cfgPath)
	fmt.Printf("  1. Check it:  pqproxy check -config %s\n", cfgPath)
	fmt.Printf("  2. Run it:    pqproxy -config %s\n", cfgPath)
	for i, s := range steps {
		fmt.Printf("  %d. %s\n", i+3, s)
	}
	return 0
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func mustAbs(p string) string {
	if a, err := filepath.Abs(p); err == nil {
		return a
	}
	return p
}

func absIfSet(p string) string {
	if p == "" {
		return ""
	}
	return mustAbs(p)
}
