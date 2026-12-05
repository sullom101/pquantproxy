package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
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

	"github.com/sullom101/pqproxy/internal/cli"
	"github.com/sullom101/pqproxy/internal/config"
	"github.com/sullom101/pqproxy/internal/keys"
	"github.com/sullom101/pqproxy/internal/keys/local"
	"github.com/sullom101/pqproxy/internal/keyset"
	"github.com/sullom101/pqproxy/internal/policy"
	"github.com/sullom101/pqproxy/internal/proxy"
	"github.com/sullom101/pqproxy/internal/selfsigned"
)

func checkCommand() *cli.Command {
	return &cli.Command{
		Name:    "check",
		Summary: "explain what a config does and list what to fix",
		Usage:   "-config FILE [-offline] [-json]",
		Example: "pqproxy check -config pqproxy.yaml",
		Flags: func(fs *flag.FlagSet) func(*cli.Env, []string) int {
			path := fs.String("config", "pqproxy.yaml", "config file to check")
			offline := fs.Bool("offline", false, "do not connect to upstream services")
			asJSON := fs.Bool("json", false, "print the result as JSON")
			return func(env *cli.Env, _ []string) int {
				res := check(*path, *offline)
				if *asJSON {
					enc := json.NewEncoder(env.Stdout)
					enc.SetIndent("", "  ")
					_ = enc.Encode(res)
				} else {
					res.print(env.Stdout)
				}
				if !res.WillStart {
					return cli.Problem
				}
				return cli.OK
			}
		},
	}
}

// checkResult is what pqproxy check found.
type checkResult struct {
	File      string           `json:"file"`
	WillStart bool             `json:"will_start"`
	Problems  []config.Problem `json:"problems"`
	Summary   []string         `json:"summary"`
	Advice    []string         `json:"advice"`
}

func (r *checkResult) print(w io.Writer) {
	say := func(format string, a ...any) { _, _ = fmt.Fprintf(w, format, a...) }
	if !r.WillStart {
		say("PROBLEM  %s will not start until this is fixed:\n\n", r.File)
		for _, p := range r.Problems {
			say("  - %s\n", p)
		}
		return
	}
	say("What this proxy will do\n\n")
	for _, s := range r.Summary {
		say("  %s\n", s)
	}
	if len(r.Advice) == 0 {
		say("\nOK  No problems found.\n")
		return
	}
	say("\nOK  It will start. %d thing(s) to look at:\n\n", len(r.Advice))
	for i, a := range r.Advice {
		say("  %d. %s\n", i+1, a)
	}
}

func check(path string, offline bool) *checkResult {
	res := &checkResult{File: path, Problems: []config.Problem{}, Summary: []string{}, Advice: []string{}}
	cfg, err := config.Load(path)
	if err != nil {
		var ce *config.Error
		if errors.As(err, &ce) {
			res.Problems = ce.Problems
		} else {
			res.Problems = []config.Problem{{Problem: err.Error(), Fix: "check the path to the config file"}}
		}
		return res
	}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	rt, err := proxy.Build(cfg, quiet, proxy.Hooks{})
	if err != nil {
		res.Problems = []config.Problem{{Problem: err.Error(), Fix: "see the message for what to change"}}
		return res
	}
	si := rt.Signer()
	rt.Close()
	res.WillStart = true
	sum := func(format string, a ...any) { res.Summary = append(res.Summary, fmt.Sprintf(format, a...)) }
	add := func(format string, a ...any) { res.Advice = append(res.Advice, fmt.Sprintf(format, a...)) }
	if si != nil {
		sum("Signs with key %s (%s), %s.", si.KID, si.Algorithm, describeSigner(cfg.Signer))
		if si.Fallback != "" {
			sum("If that key fails twice in a row, signs with the fallback key %s for 60 seconds.", si.Fallback)
		}
		if si.Backend == keys.BackendLocal && hasEdge(cfg) {
			add("Your signing key is a file on this machine. Anyone who copies it can sign logins. Use a KMS or Vault: see docs/keys.")
		}
	}

	if cfg.HasInline() {
		if cfg.TLS != nil {
			sum("Listens on %s. %s", cfg.Listen, describePolicy(cfg.TLS.Policy))
			if cfg.TLS.Policy == "pq-preferred" {
				add(`tls.policy is pq-preferred, so old clients can still connect without post-quantum protection. Watch pqproxy_tls_handshakes_total{pq="false"} and set tls.policy: pq-only when it stays at 0.`)
			}
			for _, c := range cfg.TLS.Certificates {
				checkCert(c, add)
			}
		} else {
			sum("Listens on %s without encryption, for programs on this machine only.", cfg.Listen)
			if !isLoopback(cfg.Listen) {
				add("The listener %s can be reached from other machines, and anything that connects gets its requests signed. Set listen: 127.0.0.1:<port>.", cfg.Listen)
			}
		}
	}
	if a := cfg.Authz; a != nil {
		if a.GRPCListen != "" {
			sum("Answers Envoy ext_authz checks (gRPC) on %s.", a.GRPCListen)
		}
		if a.HTTPListen != "" {
			sum("Answers forward-auth checks from NGINX, Traefik or Caddy on %s/authz.", a.HTTPListen)
		}
	}
	if s := cfg.Signer; s != nil && s.Type == config.SignerLocal && cfg.Signs() {
		checkSeedPerms(s.Local.Dir, add)
	}
	for _, d := range cfg.IDPs {
		if cb := d.CountersignedBy; cb != nil && cb.KeysDir != "" {
			if st, err := local.Load(cb.KeysDir); err == nil && st.HasPrivate() && (cfg.Signer == nil || cfg.Signer.Local == nil || cfg.Signer.Local.Dir != cb.KeysDir) {
				add("%s (trusted for IdP %s) holds private signing keys, but this proxy only needs public keys there. Copy only the public keys: pqproxy keys export-public -dir %s -out <folder>", cb.KeysDir, d.Name, cb.KeysDir)
			}
		}
	}
	for i := range cfg.Routes {
		r := &cfg.Routes[i]
		where := r.Match.Host + r.Match.PathPrefix
		if r.Match.Host == "" {
			where = "any host" + r.Match.PathPrefix
		}
		ups := strings.Join(r.Upstreams, " or ")
		switch r.Role {
		case config.RoleEdge:
			sum("- Route %s (%s): identity provider %s at %s.\n      Adds a post-quantum countersignature to every token and SAML login it issues.", r.Name, where, r.IDP, ups)
		case config.RoleGuard:
			mode := proxy.RouteMode(cfg, r)
			what := "Blocks logins and API calls without a valid post-quantum signature."
			if mode == config.ModeOff {
				what = "Not checked (mode off): requests pass unchanged."
			}
			if mode == config.ModeMonitor {
				what = "Only logs logins and API calls without a post-quantum signature (monitor mode). Nothing is blocked yet."
				add(`Route %s is in monitor mode, so it does not protect yet. When pqproxy_decisions_total{route="%s",decision="monitor_pass"} stays at 0, switch it on with: pqproxy enforce -config %s -route %s`, r.Name, r.Name, path, r.Name)
			}
			if r.Front == config.FrontAuthz {
				sum("- Route %s (%s): checked for a gateway. %s", r.Name, where, what)
			} else {
				sum("- Route %s (%s): app or API at %s.\n      %s", r.Name, where, ups, what)
			}
		case config.RoleEgress:
			sum("- Route %s (%s): outgoing calls to %s.\n      Sends them over post-quantum TLS and countersigns the access token.", r.Name, where, ups)
		}
		if len(r.Upstreams) == 1 && r.Role != config.RoleEgress {
			add("Route %s has one upstream (%s). If it stops, traffic through this route stops too. List a second copy in upstreams for automatic failover.", r.Name, r.Upstreams[0])
		}
		for _, u := range r.Upstreams {
			pu, _ := url.Parse(u)
			if pu.Scheme == "http" && !isLoopback(hostPort(pu)) {
				add("Traffic between this proxy and %s is not encrypted and leaves this machine. Run the proxy on the same machine (or pod) as the service, or use an https upstream.", u)
			}
			if !offline {
				d := net.Dialer{Timeout: 2 * time.Second}
				c, err := d.DialContext(context.Background(), "tcp", hostPort(pu))
				if err != nil {
					add("Could not connect to %s right now (%v). Is the service running, and is the address right?", u, rootCause(err))
				} else {
					_ = c.Close()
				}
			}
		}
	}
	for _, w := range policy.OverlapWarnings(cfg) {
		add("%s", w)
	}
	if cfg.Keyset != nil && cfg.Keyset.Publish != nil && cfg.Keyset.Publish.Root.File != "" {
		checkStaticKeyset(cfg.Keyset.Publish.Root.File, add)
	}
	for _, t := range cfg.Tunnels {
		if t.Mode == "in" {
			sum("- Tunnel %s: accepts post-quantum TLS on %s and passes the bytes to %s.", t.Name, t.Listen, t.Upstream)
		} else {
			sum("- Tunnel %s: accepts plain connections on %s and sends them to %s over post-quantum TLS.", t.Name, t.Listen, t.Upstream)
			if !isLoopback(t.Listen) {
				add("Tunnel %s listens on %s without encryption. Bind it to 127.0.0.1 so only local programs can use it.", t.Name, t.Listen)
			}
		}
	}
	return res
}

// describeSigner says in plain words where the signing key is kept.
func describeSigner(s *config.Signer) string {
	switch s.Type {
	case config.SignerAWSKMS:
		return "kept in AWS KMS as " + s.AWSKMS.KeyID
	case config.SignerVaultTransit:
		return fmt.Sprintf("kept in Vault Transit as %s/%s (the private key never leaves Vault)", orDefault(s.Vault.Transit.Mount, "transit"), s.Vault.Transit.Key)
	case config.SignerVaultKV:
		return fmt.Sprintf("read from the Vault KV secret %s/%s every minute", orDefault(s.Vault.KV.Mount, "secret"), s.Vault.KV.Path)
	}
	return "stored as a file in " + s.Local.Dir
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

func hasEdge(cfg *config.Config) bool {
	for i := range cfg.Routes {
		if cfg.Routes[i].Role == config.RoleEdge {
			return true
		}
	}
	return false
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

func checkCert(cc config.Certificate, add func(string, ...any)) {
	b, err := os.ReadFile(filepath.Clean(cc.Cert))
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
		add("%s is the self-signed test certificate. Browsers and clients will not trust it. Replace cert and key under tls.certificates with a real certificate before going live.", cc.Cert)
	}
	switch left := time.Until(c.NotAfter); {
	case left < 0:
		add("The certificate %s expired on %s. Clients will refuse to connect.", cc.Cert, c.NotAfter.Format("2 Jan 2006"))
	case left < 14*24*time.Hour:
		add("The certificate %s expires on %s. Renew it; the proxy loads the new file by itself.", cc.Cert, c.NotAfter.Format("2 Jan 2006"))
	}
	for _, h := range cc.Hosts {
		if c.VerifyHostname(h) != nil {
			add("The certificate %s does not cover the host name %s.", cc.Cert, h)
		}
	}
}

// checkStaticKeyset warns before an offline-signed key set expires.
func checkStaticKeyset(path string, add func(string, ...any)) {
	st, err := keyset.LoadStatic(path, nil)
	if err != nil {
		return // Build reports it
	}
	exp := st.Set.ExpiresAt()
	switch left := time.Until(exp); {
	case left <= 0:
		add("The key set %s expired on %s. Guards keep using it, but sign a new one now with: pqproxy root sign", path, exp.Format("2 Jan 2006"))
	case left < keysetWarnBefore:
		add("The key set %s expires on %s. Sign a new one with pqproxy root sign and replace the file before then.", path, exp.Format("2 Jan 2006"))
	}
}

func checkSeedPerms(dir string, add func(string, ...any)) {
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".seed") {
			continue
		}
		if fi, err := e.Info(); err == nil && fi.Mode().Perm()&0o077 != 0 {
			p := filepath.Join(dir, e.Name())
			add("The private key %s can be read by other users on this machine. Run: chmod 600 %s", p, p)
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
