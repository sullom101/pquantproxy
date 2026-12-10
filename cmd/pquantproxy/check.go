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
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sullom101/pquantproxy/internal/cli"
	"github.com/sullom101/pquantproxy/internal/config"
	"github.com/sullom101/pquantproxy/internal/coverage"
	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/keys/local"
	"github.com/sullom101/pquantproxy/internal/keyset"
	"github.com/sullom101/pquantproxy/internal/policy"
	"github.com/sullom101/pquantproxy/internal/proxy"
	"github.com/sullom101/pquantproxy/internal/selfsigned"
)

func checkCommand() *cli.Command {
	return &cli.Command{
		Name:    "check",
		Summary: "explain what a config does and list what to fix",
		Usage:   "-config FILE [-offline] [-json] [-gateway-limit 8k] [-replicas N] [-admin URL[,URL...]]",
		Example: "pquantproxy check -config pquantproxy.yaml",
		Flags: func(fs *flag.FlagSet) func(*cli.Env, []string) int {
			var o checkOptions
			fs.StringVar(&o.path, "config", "pquantproxy.yaml", "config file to check")
			fs.BoolVar(&o.offline, "offline", false, "do not connect to upstreams, key sets, KMS or Vault")
			asJSON := fs.Bool("json", false, "print the result as JSON (for CI)")
			fs.StringVar(&o.gatewayLimit, "gateway-limit", "", "largest request header your gateway accepts, for example 8k (default: read from nginx-pquantproxy.conf next to the config, if there)")
			fs.IntVar(&o.replicas, "replicas", 0, "how many copies of this proxy run (with the Helm chart: guard.replicas)")
			fs.StringVar(&o.admin, "admin", "", "admin address of running guards (http://host:9090); before enforce, warns if they still let unsigned requests through")
			return func(env *cli.Env, _ []string) int {
				res := check(o)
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

type checkOptions struct {
	path, gatewayLimit, admin string
	offline                   bool
	replicas                  int
}

// finding is one thing to look at, with its fix.
type finding struct {
	Check   string `json:"check"` // stable ID, for CI filters
	Problem string `json:"problem"`
	Fix     string `json:"fix"`
}

// checkResult is what pquantproxy check found.
type checkResult struct {
	File      string           `json:"file"`
	WillStart bool             `json:"will_start"`
	Summary   []string         `json:"summary"`
	Problems  []config.Problem `json:"problems"`
	Advice    []finding        `json:"advice"`
}

func (r *checkResult) print(w io.Writer) {
	say := func(format string, a ...any) { _, _ = fmt.Fprintf(w, format, a...) }
	say("What this proxy will do\n\n")
	if len(r.Summary) == 0 {
		say("  It cannot tell until the problems below are fixed.\n")
	}
	for _, s := range r.Summary {
		say("  %s\n", s)
	}
	say("\nProblems that stop it from starting\n\n")
	if len(r.Problems) == 0 {
		say("  None.\n")
	}
	for _, p := range r.Problems {
		say("  - %s\n", p)
	}
	say("\nThings to look at\n\n")
	if len(r.Advice) == 0 {
		say("  None.\n")
	}
	for i, a := range r.Advice {
		say("  %d. %s\n     Fix: %s\n", i+1, a.Problem, a.Fix)
	}
	switch {
	case !r.WillStart:
		say("\nPROBLEM  %s will not start until the problems above are fixed.\n", r.File)
	case len(r.Advice) == 0:
		say("\nOK  It will start, and nothing needs a look.\n")
	default:
		say("\nOK  It will start. %d thing(s) to look at.\n", len(r.Advice))
	}
}

func check(o checkOptions) *checkResult {
	res := &checkResult{File: o.path, Problems: []config.Problem{}, Summary: []string{}, Advice: []finding{}}
	cfg, err := config.Load(o.path)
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
	buildCfg, cleanup, err := offlineConfig(cfg, o.offline)
	if err != nil {
		res.Problems = []config.Problem{{Problem: err.Error(), Fix: "see the message for what to change"}}
		return res
	}
	defer cleanup()
	rt, err := proxy.Build(buildCfg, quiet, proxy.Hooks{})
	if err != nil {
		res.Problems = []config.Problem{{Problem: err.Error(), Fix: "see the message for what to change"}}
		return res
	}
	si := rt.Signer()
	rt.Close()
	res.WillStart = true
	sum := func(format string, a ...any) { res.Summary = append(res.Summary, fmt.Sprintf(format, a...)) }
	add := func(id, problem, fix string) {
		res.Advice = append(res.Advice, finding{Check: id, Problem: problem, Fix: fix})
	}

	if si != nil && buildCfg != cfg {
		sum("Signs with an %s key %s (not contacted, because of -offline).", si.Algorithm, describeSigner(cfg.Signer))
	} else if si != nil {
		sum("Signs with key %s (%s), %s.", si.KID, si.Algorithm, describeSigner(cfg.Signer))
		if si.Fallback != "" {
			sum("If that key fails twice in a row, signs with the fallback key %s for 60 seconds.", si.Fallback)
		}
		if si.Backend == keys.BackendLocal && hasRole(cfg, config.RoleEdge) {
			add("local-key", "Your signing key is a file on this machine. Anyone who copies it can sign logins.", "Use a KMS or Vault: see docs/keys.")
		}
	}

	if cfg.HasInline() {
		if cfg.TLS != nil {
			sum("Listens on %s. %s", cfg.Listen, describePolicy(cfg.TLS.Policy))
			if cfg.TLS.Policy == "pq-preferred" {
				add("tls-pq-preferred", "tls.policy is pq-preferred, so old clients can still connect without post-quantum protection.",
					`Watch pquantproxy_tls_handshakes_total{pq="false"} and set tls.policy: pq-only when it stays at 0.`)
			}
			for _, c := range cfg.TLS.Certificates {
				checkCert(c, add)
			}
		} else {
			sum("Listens on %s without encryption, for programs on this machine only.", cfg.Listen)
			if !isLoopback(cfg.Listen) {
				add("plain-listener", fmt.Sprintf("The listener %s can be reached from other machines, and anything that connects gets its requests signed.", cfg.Listen), "Set listen: 127.0.0.1:<port>.")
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
		if cfg.FailOpenSafe() {
			sum("If every guard is down, the gateway may let requests through (Envoy/Istio failure_mode_allow: true), because nothing here enforces yet.")
		} else {
			sum("If every guard is down, the gateway must block requests (Envoy/Istio failure_mode_allow: false), because some rules enforce. Break-glass: switch the rules to monitor (pquantproxy monitor -config FILE -route NAME) and redeploy; the Helm chart then lets the gateway fail open.")
		}
		checkTrustedProxies(a, add)
	}
	for _, g := range cfg.PolicyGaps() {
		add(g.Kind, g.Problem, g.Fix)
	}
	for _, d := range cfg.IDPs {
		if cb := d.CountersignedBy; cb != nil && cb.KeysDir != "" {
			if st, err := local.Load(cb.KeysDir); err == nil && st.HasPrivate() && (cfg.Signer == nil || cfg.Signer.Local == nil || cfg.Signer.Local.Dir != cb.KeysDir) {
				add("private-keys-in-trust", fmt.Sprintf("%s (trusted for IdP %s) holds private signing keys, but this proxy only needs public keys there.", cb.KeysDir, d.Name),
					fmt.Sprintf("Copy only the public keys: pquantproxy keys export-public -dir %s -out <folder>", cb.KeysDir))
			}
		}
	}
	checkRoutes(cfg, o, sum, add)
	for _, w := range policy.OverlapWarnings(cfg) {
		p, _ := strings.CutSuffix(w, " Give each IdP its own issuers.")
		add("issuer-overlap", p, "Give each IdP its own issuers.")
	}
	if cfg.Keyset != nil && cfg.Keyset.Publish != nil && cfg.Keyset.Publish.Root.File != "" {
		checkStaticKeyset(cfg.Keyset.Publish.Root.File, add)
	}
	if !o.offline {
		checkFetchedKeysets(cfg, add)
	}
	for _, t := range cfg.Tunnels {
		if t.Mode == "in" {
			sum("- Tunnel %s: accepts post-quantum TLS on %s and passes the bytes to %s.", t.Name, t.Listen, t.Upstream)
		} else {
			sum("- Tunnel %s: accepts plain connections on %s and sends them to %s over post-quantum TLS.", t.Name, t.Listen, t.Upstream)
			if !isLoopback(t.Listen) {
				add("plain-tunnel", fmt.Sprintf("Tunnel %s listens on %s without encryption.", t.Name, t.Listen), "Bind it to 127.0.0.1 so only local programs can use it.")
			}
		}
	}
	if cfg.AdminEnabled() && cfg.AdminTokenFile == "" && !isLoopback(cfg.Admin) {
		add("open-admin", fmt.Sprintf("The admin server %s can be reached from other machines and has no token, so anyone who connects can read /status, /coverage and /metrics.", cfg.Admin),
			"Set admin_token_file (Helm: admin.tokenSecret), or set admin: 127.0.0.1:9090.")
	}
	for _, d := range cfg.IDPs {
		if d.Native != nil && d.Native.AllowTLS12 {
			add("native-tls12", fmt.Sprintf("IdP %s allows TLS 1.2 when its signing keys are fetched. Those keys are trusted because of that connection.", d.Name),
				"Remove native.allow_tls12 once the IdP serves TLS 1.3.")
		}
	}
	checkHeaderLimit(cfg, o, add)
	checkCNSA2(cfg, add)
	checkDecisionLog(cfg, add)
	if o.replicas == 1 {
		add("replicas", "Only 1 copy of this proxy runs. When it stops or restarts, logins through it stop too.", "Run at least 2 copies behind the load balancer (Helm: guard.replicas: 2).")
	}
	if o.admin != "" {
		checkCoverage(cfg, o.admin, add)
	}
	return res
}

type addFunc func(id, problem, fix string)

func checkRoutes(cfg *config.Config, o checkOptions, sum func(string, ...any), add addFunc) {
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
			rules, enforced := narrowRules(cfg, r)
			if mode == config.ModeMonitor {
				what = "Only logs logins and API calls without a post-quantum signature (monitor mode). Nothing is blocked yet."
				problem := fmt.Sprintf("Route %s is in monitor mode, so it does not protect yet.", r.Name)
				if len(enforced) > 0 {
					what = "Only logs logins and API calls without a post-quantum signature (monitor mode), except where a rule below says otherwise."
					problem = fmt.Sprintf("Route %s blocks only what rule %s covers; other logins and API calls on it are only logged (monitor mode).", r.Name, strings.Join(enforced, ", "))
				}
				add("monitor-mode", problem,
					fmt.Sprintf(`When pquantproxy_decisions_total{route="%s",decision="monitor_pass"} stays at 0, switch it on with: pquantproxy enforce -config %s -route %s`, r.Name, o.path, r.Name))
			}
			if len(rules) > 0 {
				what += "\n      " + strings.Join(rules, "\n      ")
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
			add("single-upstream", fmt.Sprintf("Route %s has one upstream (%s). If it stops, traffic through this route stops too.", r.Name, r.Upstreams[0]), "List a second copy in upstreams for automatic failover.")
		}
		for _, u := range r.Upstreams {
			pu, _ := url.Parse(u)
			if pu.Scheme == "http" && !isLoopback(hostPort(pu)) {
				add("plain-upstream", fmt.Sprintf("Traffic between this proxy and %s is not encrypted and leaves this machine.", u), "Run the proxy on the same machine (or pod) as the service, or use an https upstream.")
			}
			if !o.offline {
				d := net.Dialer{Timeout: 2 * time.Second}
				c, err := d.DialContext(context.Background(), "tcp", hostPort(pu))
				if err != nil {
					add("upstream-unreachable", fmt.Sprintf("Could not connect to %s right now (%v).", u, rootCause(err)), "Start the service, or correct the address in upstreams.")
				} else {
					_ = c.Close()
				}
			}
		}
	}
}

// narrowRules describes the policy rules that apply to only part of a
// guard route's traffic (an IdP, a protocol, a client), and names those
// that enforce. A route with its own mode ignores policy rules, and a rule
// for the whole route is already its mode, so neither is listed.
func narrowRules(cfg *config.Config, r *config.Route) (lines, enforced []string) {
	if r.Mode != "" {
		return nil, nil
	}
	for _, ru := range cfg.Policy.Rules {
		m := ru.Match
		if (m.Route != "" && m.Route != r.Name) || m == (config.Match{Route: r.Name}) {
			continue
		}
		var who []string
		for _, f := range []struct{ label, v string }{
			{"IdP", m.IDP}, {"protocol", m.Protocol}, {"client", m.ClientID}, {"host", m.Host}, {"path", m.PathPrefix},
		} {
			if f.v != "" {
				who = append(who, f.label+" "+f.v)
			}
		}
		does := map[string]string{
			config.ModeEnforce: "blocks those without a valid post-quantum signature",
			config.ModeMonitor: "only logs those without a post-quantum signature",
			config.ModeOff:     "does not check them",
		}[ru.Mode]
		lines = append(lines, fmt.Sprintf("Rule %s, for %s: %s.", ru.Name, strings.Join(who, ", "), does))
		if ru.Mode == config.ModeEnforce {
			enforced = append(enforced, ru.Name)
		}
	}
	return lines, enforced
}

// checkTrustedProxies warns when forward-auth trusts X-Forwarded-* headers
// from too many addresses.
func checkTrustedProxies(a *config.Authz, add addFunc) {
	if a.HTTPListen == "" {
		return
	}
	for _, c := range a.TrustedProxies {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			continue // validation reports it
		}
		if (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && !p.Addr().Is4In6() && p.Bits() < 16) {
			add("trusted-proxies", fmt.Sprintf("authz.trusted_proxies includes %s, so almost any machine can send X-Forwarded-* headers and choose which host, path and client a request is checked as.", c),
				"List only your gateways' addresses, for example 10.0.12.5/32.")
		}
	}
}

// checkHeaderLimit compares the gateway's header limit with the largest
// header a countersignature the guard accepts needs.
func checkHeaderLimit(cfg *config.Config, o checkOptions, add addFunc) {
	if !hasRole(cfg, config.RoleGuard) {
		return
	}
	limit, from := 0, ""
	if o.gatewayLimit != "" {
		n, err := parseSize(o.gatewayLimit)
		if err != nil {
			add("header-limit", fmt.Sprintf("-gateway-limit %q is not a size.", o.gatewayLimit), "Write it like 8k or 16384.")
			return
		}
		limit, from = n, "-gateway-limit"
	} else if n, ok := nginxLimit(filepath.Join(filepath.Dir(o.path), "nginx-pquantproxy.conf")); ok {
		limit, from = n, "nginx-pquantproxy.conf"
	}
	if limit == 0 {
		return
	}
	var worst keys.Algorithm
	for _, a := range guardAlgorithms(cfg) {
		if worst == "" || headerNeed(a) > headerNeed(worst) {
			worst = a
		}
	}
	if worst == "" || headerNeed(worst) <= limit {
		return
	}
	want := nginxBuffer([]keys.Algorithm{worst})
	add("header-limit", fmt.Sprintf("The gateway accepts request headers up to %s (from %s), but a token countersigned with %s needs about %d bytes. Such requests would fail before pquantproxy sees them.", humanSize(limit), from, worst, headerNeed(worst)),
		fmt.Sprintf("Raise the gateway's header limit to %dk (NGINX: large_client_header_buffers 4 %dk;), or accept only smaller algorithms in countersigned_by.algorithms.", want, want))
}

var nginxBufRE = regexp.MustCompile(`(?m)^\s*large_client_header_buffers\s+\d+\s+(\d+[kKmM]?)\s*;`)

func nginxLimit(path string) (int, bool) {
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return 0, false
	}
	m := nginxBufRE.FindSubmatch(b)
	if m == nil {
		return 0, false
	}
	n, err := parseSize(string(m[1]))
	return n, err == nil
}

// parseSize reads 8192, 8k, 8K, 8KiB or 1m.
func parseSize(s string) (int, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	mult := 1
	for suf, m := range map[string]int{"kib": 1024, "kb": 1024, "k": 1024, "mib": 1 << 20, "mb": 1 << 20, "m": 1 << 20} {
		if v, ok := strings.CutSuffix(s, suf); ok && v != "" && v[len(v)-1] >= '0' && v[len(v)-1] <= '9' {
			s, mult = v, m
			break
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%q is not a size", s)
	}
	return n * mult, nil
}

func humanSize(n int) string {
	if n%1024 == 0 {
		return fmt.Sprintf("%dk", n/1024)
	}
	return fmt.Sprintf("%d bytes", n)
}

// checkCNSA2 warns about settings that weaken a cnsa2 profile without
// stopping the start.
func checkCNSA2(cfg *config.Config, add addFunc) {
	if cfg.Profile != config.ProfileCNSA2 {
		return
	}
	for _, d := range cfg.IDPs {
		var weak []string
		if cb := d.CountersignedBy; cb != nil {
			weak = append(weak, slices.DeleteFunc(slices.Clone(cb.Algorithms), func(a string) bool { return a == "ML-DSA-87" })...)
		}
		if n := d.Native; n != nil {
			for _, a := range n.Algorithms {
				if a != "ML-DSA-87" && !slices.Contains(weak, a) {
					weak = append(weak, a)
				}
			}
		}
		if len(weak) > 0 {
			add("cnsa2", fmt.Sprintf("The profile is cnsa2, but IdP %s also accepts %s, which CNSA 2.0 does not allow.", d.Name, strings.Join(weak, ", ")),
				"Set algorithms: [ML-DSA-87] under countersigned_by (and native) for this IdP.")
		}
	}
	for _, r := range cfg.Routes {
		if r.CountersignAlgorithm != "" && r.CountersignAlgorithm != "ML-DSA-87" {
			add("cnsa2", fmt.Sprintf("The profile is cnsa2, but route %s countersigns with %s.", r.Name, r.CountersignAlgorithm), "Remove countersign_algorithm so the route uses ML-DSA-87.")
		}
	}
}

// checkDecisionLog warns when a production-looking setup writes decisions
// only to standard output.
func checkDecisionLog(cfg *config.Config, add addFunc) {
	if p := cfg.DecisionLog.Path; p != "" && p != "stdout" {
		return
	}
	prod := false
	if cfg.TLS != nil {
		for _, c := range cfg.TLS.Certificates {
			if !isSelfSigned(c.Cert) {
				prod = true
			}
		}
	}
	if a := cfg.Authz; a != nil && ((a.GRPCListen != "" && !isLoopback(a.GRPCListen)) || (a.HTTPListen != "" && !isLoopback(a.HTTPListen))) {
		prod = true
	}
	if prod && hasRole(cfg, config.RoleGuard) {
		add("decision-log-stdout", "Decisions go to standard output only. The evidence report (pquantproxy report) reads decision log files, and lines lost from the console are lost from the evidence.",
			"Set decision_log.path to a file such as /var/log/pquantproxy/decisions.jsonl, or make sure your log collector keeps these lines for your audit period.")
	}
}

// checkCoverage reads /coverage from running guards and warns about
// enforced targets that still see unsigned traffic.
func checkCoverage(cfg *config.Config, admins string, add addFunc) {
	type target struct{ route, idp string }
	enforced := map[target]string{} // → rule name
	for _, r := range cfg.Routes {
		if r.Role == config.RoleGuard && proxy.RouteMode(cfg, &r) == config.ModeEnforce {
			enforced[target{route: r.Name}] = "route " + r.Name
		}
	}
	for _, ru := range cfg.Policy.Rules {
		if ru.Mode == config.ModeEnforce && ru.Match.IDP != "" && ru.Match.Route == "" {
			enforced[target{idp: ru.Match.IDP}] = "rule " + ru.Name
		}
	}
	for _, a := range cli.SplitList(admins) {
		rep, err := coverage.Fetch(context.Background(), a, nil)
		if err != nil {
			add("coverage-unknown", fmt.Sprintf("Could not read coverage from %s (%v), so it is unknown whether enforcing blocks real traffic.", a, rootCause(err)), "Pass the admin address of a running guard, for example -admin http://10.0.0.5:9090.")
			continue
		}
		passes := map[string]int64{}
		var order []string
		for _, row := range rep.Windows[coverage.Window24h] {
			for t, name := range enforced {
				if row.MonitorPass > 0 && ((t.route != "" && t.route == row.Route) || (t.idp != "" && t.idp == row.IDP)) {
					if passes[name] == 0 {
						order = append(order, name)
					}
					passes[name] += row.MonitorPass
				}
			}
		}
		slices.Sort(order)
		for _, name := range order {
			add("enforce-coverage", fmt.Sprintf("This config enforces %s, but the guard at %s let %d request(s) through without a valid post-quantum signature in the last 24 hours (monitor passes). Enforcing will block them.", name, a, passes[name]),
				fmt.Sprintf("Find those clients with: pquantproxy coverage -admin %s. Get them post-quantum signatures first, or keep %s in monitor.", a, name))
		}
	}
}

// checkFetchedKeysets fetches and verifies each key set a guard depends on.
func checkFetchedKeysets(cfg *config.Config, add addFunc) {
	for _, d := range cfg.IDPs {
		cb := d.CountersignedBy
		if cb == nil || cb.KeysetURL == "" {
			continue
		}
		roots, err := keyset.ReadRoots(cb.Roots)
		if err != nil {
			continue // Build reports it
		}
		f, err := keyset.NewFetcher(keyset.FetcherOptions{IDP: d.Name, URL: cb.KeysetURL, Roots: roots, CA: cb.CA, Log: slog.New(slog.DiscardHandler)})
		if err != nil {
			continue
		}
		f.Refresh(context.Background())
		st := f.Status()
		if !f.Loaded() {
			add("keyset-fetch", fmt.Sprintf("Could not get a valid key set for IdP %s from %s (%s). The guard reports not ready until it gets one.", d.Name, cb.KeysetURL, st.LastError),
				"Check that the edge is running and reachable from here, and that roots lists the edge's root.jwk.")
			continue
		}
		set := f.Set()
		switch left := time.Until(set.ExpiresAt()); {
		case left <= 0:
			add("keyset-expiring", fmt.Sprintf("The key set for IdP %s expired on %s.", d.Name, set.ExpiresAt().Format("2 Jan 2006")), "The edge must publish a new one: check its logs, or sign a new file with pquantproxy root sign.")
		case left < keysetWarnBefore(set):
			add("keyset-expiring", fmt.Sprintf("The key set for IdP %s expires on %s.", d.Name, set.ExpiresAt().Format("2 Jan 2006")), "Make sure the edge re-signs it before then (an online root does this by itself; for a file, run pquantproxy root sign).")
		}
	}
}

// offlineConfig returns the config to build. With -offline, a signer or
// key-set root in KMS or Vault is replaced by a throwaway local key of the
// same algorithm, so nothing is contacted and the rest is still checked.
func offlineConfig(cfg *config.Config, offline bool) (*config.Config, func(), error) {
	remoteSigner := cfg.Signer != nil && cfg.Signer.Type != "" && cfg.Signer.Type != config.SignerLocal
	remoteRoot := cfg.Keyset != nil && cfg.Keyset.Publish != nil && cfg.Keyset.Publish.Root.Type == config.SignerVaultTransit
	if !offline || (!remoteSigner && !remoteRoot) {
		return cfg, func() {}, nil
	}
	tmp, err := os.MkdirTemp("", "pquantproxy-check-")
	if err != nil {
		return nil, nil, err
	}
	cleanup := func() { _ = os.RemoveAll(tmp) }
	c := *cfg
	if remoteSigner {
		s := *cfg.Signer
		alg := keys.Algorithm(s.Algorithm)
		if alg == "" {
			alg = keys.MLDSA65
		}
		if _, err := local.Generate(filepath.Join(tmp, "keys"), alg); err != nil {
			cleanup()
			return nil, nil, err
		}
		s.Type, s.Local, s.AWSKMS, s.Vault = config.SignerLocal, &config.LocalSigner{Dir: filepath.Join(tmp, "keys")}, nil, nil
		c.Signer = &s
	}
	if remoteRoot {
		ks, pub := *cfg.Keyset, *cfg.Keyset.Publish
		if _, err := local.Generate(filepath.Join(tmp, "root"), keys.SLHDSASHAKE128s); err != nil {
			cleanup()
			return nil, nil, err
		}
		pub.Root = config.Root{Dir: filepath.Join(tmp, "root")}
		ks.Publish = &pub
		c.Keyset = &ks
	}
	return &c, cleanup, nil
}

// describeSigner says in plain words where the signing key is kept.
func describeSigner(s *config.Signer) string {
	switch s.Type {
	case config.SignerAWSKMS:
		return "kept in AWS KMS as " + s.AWSKMS.KeyID
	case config.SignerVaultTransit:
		return fmt.Sprintf("kept in Vault Transit as %s/%s, where the private key never leaves Vault", orDefault(s.Vault.Transit.Mount, "transit"), s.Vault.Transit.Key)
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

func hasRole(cfg *config.Config, role string) bool {
	for i := range cfg.Routes {
		if cfg.Routes[i].Role == role {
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

func readCert(path string) *x509.Certificate {
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil
	}
	return c
}

func isSelfSigned(path string) bool {
	c := readCert(path)
	return c != nil && c.Subject.CommonName == selfsigned.Subject
}

func checkCert(cc config.Certificate, add addFunc) {
	c := readCert(cc.Cert)
	if c == nil {
		return
	}
	if c.Subject.CommonName == selfsigned.Subject {
		add("self-signed-cert", fmt.Sprintf("%s is the self-signed test certificate. Browsers and clients will not trust it.", cc.Cert), "Replace cert and key under tls.certificates with a real certificate before going live.")
	}
	switch left := time.Until(c.NotAfter); {
	case left < 0:
		add("cert-expiry", fmt.Sprintf("The certificate %s expired on %s. Clients will refuse to connect.", cc.Cert, c.NotAfter.Format("2 Jan 2006")), "Renew it; the proxy loads the new file by itself.")
	case left < 14*24*time.Hour:
		add("cert-expiry", fmt.Sprintf("The certificate %s expires on %s.", cc.Cert, c.NotAfter.Format("2 Jan 2006")), "Renew it; the proxy loads the new file by itself.")
	}
	for _, h := range cc.Hosts {
		if c.VerifyHostname(h) != nil {
			add("cert-host", fmt.Sprintf("The certificate %s does not cover the host name %s.", cc.Cert, h), fmt.Sprintf("Use a certificate that lists %s, or remove it from hosts.", h))
		}
	}
}

// checkStaticKeyset warns before an offline-signed key set expires.
func checkStaticKeyset(path string, add addFunc) {
	st, err := keyset.LoadStatic(path, nil)
	if err != nil {
		return // Build reports it
	}
	exp := st.Set.ExpiresAt()
	switch left := time.Until(exp); {
	case left <= 0:
		add("keyset-expiring", fmt.Sprintf("The key set %s expired on %s. Guards keep using it, but not for long.", path, exp.Format("2 Jan 2006")), "Sign a new one now with pquantproxy root sign and replace the file.")
	case left < keysetWarnBefore(st.Set):
		add("keyset-expiring", fmt.Sprintf("The key set %s expires on %s.", path, exp.Format("2 Jan 2006")), "Sign a new one with pquantproxy root sign and replace the file before then.")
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

// readProblem says in plain words why a file could not be read.
func readProblem(what, path string, err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return fmt.Sprintf("cannot read %s %s: it does not exist", what, path)
	case errors.Is(err, fs.ErrPermission):
		return fmt.Sprintf("cannot read %s %s: permission denied (check who owns it and who may read it)", what, path)
	default:
		return fmt.Sprintf("cannot read %s %s: %s", what, path, rootCause(err))
	}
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
