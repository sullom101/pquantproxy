package main

import (
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sullom101/pq-auth-proxy/internal/config"
	"github.com/sullom101/pq-auth-proxy/internal/keyring"
	"github.com/sullom101/pq-auth-proxy/internal/proxy"
	"github.com/sullom101/pq-auth-proxy/internal/selfsigned"
)

// cmdCheck explains a config in plain language and lists what to fix.
// Exit code 0: fine (maybe with advice). 1: it will not start.
func cmdCheck(args []string) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	path := fs.String("config", "pq/pqproxy.json", "config file to check")
	offline := fs.Bool("offline", false, "do not try to connect to upstream services")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	return check(os.Stdout, *path, *offline)
}

func check(w io.Writer, path string, offline bool) int {
	cfg, err := config.Load(path)
	if err != nil {
		fmt.Fprintf(w, "PROBLEM  %v\n\nThe proxy will not start until this is fixed.\n", err)
		return 1
	}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	rt, err := proxy.Build(cfg, quiet)
	if err != nil {
		fmt.Fprintf(w, "PROBLEM  %v\n\nThe proxy will not start until this is fixed.\n", err)
		return 1
	}
	rt.Close()

	var advice []string
	add := func(format string, a ...any) { advice = append(advice, fmt.Sprintf(format, a...)) }

	fmt.Fprintf(w, "What this proxy will do\n\n")
	if len(cfg.Tenants) > 0 {
		if cfg.HasTLS() {
			fmt.Fprintf(w, "  Listens on %s. %s\n", cfg.Listen, describePolicy(cfg.TLSPolicy))
		} else {
			fmt.Fprintf(w, "  Listens on %s without encryption, for programs on this machine only.\n", cfg.Listen)
			if !isLoopback(cfg.Listen) {
				add("The listener %s can be reached from other machines, and anything that connects gets its requests signed. Change \"listen\" to 127.0.0.1:<port>.", cfg.Listen)
			}
		}
		if cfg.TLSPolicy == "pq-preferred" {
			add(`"tls_policy" is "pq-preferred", so old clients can still connect without post-quantum protection. Watch pq_tls_handshakes_by_group and switch to "pq-only" when only MLKEM groups appear.`)
		}
	}
	for _, t := range cfg.Tenants {
		if len(cfg.Tenants) > 1 {
			fmt.Fprintf(w, "\n  Tenant %s\n", t.Name)
		}
		if t.Cert != "" {
			checkCert(t, add)
		}
		ring, _ := keyring.Load(t.Keys)
		signs := false
		for _, r := range t.Routes {
			signs = signs || r.Role != config.RoleGuard
		}
		if ring != nil && ring.HasPrivate() {
			if !signs {
				add("%s holds private signing keys, but this proxy only checks signatures. Give it the pub folder instead, so a break-in here cannot be used to forge logins.", t.Keys)
			}
			checkSeedPerms(t.Keys, add)
		}
		for _, r := range t.Routes {
			from, r2 := r.Host, r
			if from == "" && r.Path == "/" {
				from, r2.Path = "All requests", ""
			} else if from == "" {
				from = "Any host"
			}
			r = r2
			label := from + r.Path
			if from == "All requests" {
				label = "This route"
			}
			ups := strings.Join(r.Upstreams, " or ")
			switch r.Role {
			case config.RoleEdge:
				fmt.Fprintf(w, "  - %s%s: identity provider at %s.\n      Adds a post-quantum signature to every token and SAML login it issues.\n", from, r.Path, ups)
			case config.RoleGuard:
				what := "Blocks tokens and SAML logins that lack a valid post-quantum signature."
				if r.Mode == "monitor" {
					what = "Only logs tokens and SAML logins that lack a post-quantum signature (monitor mode). Nothing is blocked yet."
					add(`%s is in "monitor" mode, so it does not protect yet. When pq_passed_in_monitor_mode stays at 0, set "mode": "enforce".`, label)
				}
				fmt.Fprintf(w, "  - %s%s: app or API at %s.\n      %s\n", from, r.Path, ups, what)
			case config.RoleEgress:
				fmt.Fprintf(w, "  - %s%s: outgoing calls to %s.\n      Sends them over post-quantum TLS and signs the access token.\n", from, r.Path, ups)
			}
			if len(r.Upstreams) == 1 && r.Role != config.RoleEgress {
				add("%s has one upstream (%s). If that stops, logins through it stop too. List a second copy in \"upstreams\" for automatic failover.", label, r.Upstreams[0])
			}
			for _, u := range r.Upstreams {
				pu, _ := url.Parse(u)
				if pu.Scheme == "http" && !isLoopback(hostPort(pu)) {
					add("Traffic between this proxy and %s is not encrypted and leaves this machine. Run the proxy on the same machine (or pod) as the service, or use an https upstream.", u)
				}
				if !offline {
					c, err := net.DialTimeout("tcp", hostPort(pu), 2*time.Second)
					if err != nil {
						add("Could not connect to %s right now (%v). Is the service running, and is the address right?", u, rootCause(err))
					} else {
						c.Close()
					}
				}
			}
		}
	}
	for _, t := range cfg.Tunnels {
		if t.Mode == "in" {
			fmt.Fprintf(w, "  - Tunnel %s: accepts post-quantum TLS on %s and passes the bytes to %s.\n", t.Name, t.Listen, t.Upstream)
		} else {
			fmt.Fprintf(w, "  - Tunnel %s: accepts plain connections on %s and sends them to %s over post-quantum TLS.\n", t.Name, t.Listen, t.Upstream)
			if !isLoopback(t.Listen) {
				add("Tunnel %s listens on %s without encryption. Bind it to 127.0.0.1 so only local programs can use it.", t.Name, t.Listen)
			}
		}
	}

	if len(advice) == 0 {
		fmt.Fprintf(w, "\nOK  No problems found.\n")
		return 0
	}
	fmt.Fprintf(w, "\nOK  It will start. %d thing(s) to look at:\n\n", len(advice))
	for i, a := range advice {
		fmt.Fprintf(w, "  %d. %s\n", i+1, a)
	}
	return 0
}

func describePolicy(p string) string {
	switch p {
	case "cnsa2":
		return "Clients must use post-quantum key exchange at the CNSA 2.0 level (ML-KEM-1024)."
	case "pq-preferred":
		return "Clients use post-quantum key exchange when they can, and classical when they cannot."
	}
	return "Clients must use post-quantum key exchange (ML-KEM); others are refused."
}

func checkCert(t config.Tenant, add func(string, ...any)) {
	b, err := os.ReadFile(t.Cert)
	if err != nil {
		return
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return
	}
	if c.Subject.CommonName == selfsigned.Subject {
		add("%s is the self-signed test certificate. Browsers and clients will not trust it. Replace \"cert\" and \"key\" with a real certificate before going live.", t.Cert)
	}
	switch left := time.Until(c.NotAfter); {
	case left < 0:
		add("The certificate %s expired on %s. Clients will refuse to connect.", t.Cert, c.NotAfter.Format("2 Jan 2006"))
	case left < 14*24*time.Hour:
		add("The certificate %s expires on %s. Renew it; the proxy loads the new file by itself.", t.Cert, c.NotAfter.Format("2 Jan 2006"))
	}
	for _, h := range t.Hosts {
		if c.VerifyHostname(h) != nil {
			add("The certificate %s does not cover the host name %s.", t.Cert, h)
		}
	}
}

func checkSeedPerms(dir string, add func(string, ...any)) {
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".seed") {
			continue
		}
		if fi, err := e.Info(); err == nil && fi.Mode().Perm()&0o077 != 0 {
			add("The private key %s can be read by other users on this machine. Run: chmod 600 %s", filepath.Join(dir, e.Name()), filepath.Join(dir, e.Name()))
		}
	}
}

func hostPort(u *url.URL) string {
	if u.Port() != "" {
		return u.Host
	}
	if u.Scheme == "https" {
		return net.JoinHostPort(u.Hostname(), "443")
	}
	return net.JoinHostPort(u.Hostname(), "80")
}

func rootCause(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i >= 0 {
		return s[i+2:]
	}
	return s
}
