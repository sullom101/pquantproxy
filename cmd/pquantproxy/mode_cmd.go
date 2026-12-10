package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/sullom101/pquantproxy/internal/cli"
	"github.com/sullom101/pquantproxy/internal/config"
	"github.com/sullom101/pquantproxy/internal/coverage"
	"github.com/sullom101/pquantproxy/internal/policy"
)

func enforceCommand() *cli.Command {
	return modeCommand("enforce", "switch a route or IdP from monitor to enforce",
		"-config FILE (-route NAME | -idp NAME | -rule NAME) [-admin URL[,URL...]] [-replicas N | -helm-values FILE] [-force]",
		"pquantproxy enforce -config pquantproxy.yaml -route billing")
}

func monitorCommand() *cli.Command {
	return modeCommand("monitor", "switch a route or IdP back to monitor (log, do not block)",
		"-config FILE (-route NAME | -idp NAME | -rule NAME)",
		"pquantproxy monitor -config pquantproxy.yaml -route billing")
}

type modeOptions struct {
	path, helmValues string
	target           modeTarget
	admins           listFlag
	replicas         int
	force            bool
}

func modeCommand(mode, summary, usage, example string) *cli.Command {
	return &cli.Command{
		Name: mode, Summary: summary, Usage: usage, Example: example,
		Flags: func(fs *flag.FlagSet) func(*cli.Env, []string) int {
			var o modeOptions
			fs.StringVar(&o.path, "config", "pquantproxy.yaml", "config file to change")
			fs.StringVar(&o.target.route, "route", "", "route name")
			fs.StringVar(&o.target.idp, "idp", "", "IdP name: changes the policy rule for that IdP (added if missing)")
			fs.StringVar(&o.target.rule, "rule", "", "policy rule name")
			if mode == "enforce" {
				fs.Var(&o.admins, "admin", "admin address of each guard (http://host:9090); default: the admin address in the config")
				fs.IntVar(&o.replicas, "replicas", 0, "how many guard copies run (default: how many guards answered on -admin)")
				fs.StringVar(&o.helmValues, "helm-values", "", "Helm values file to read the guard count from (guard.replicas, or replicaCount)")
				fs.BoolVar(&o.force, "force", false, "enforce even if the guards still let unsigned requests through, or run fewer than 2 copies")
			}
			return func(env *cli.Env, _ []string) int {
				n := 0
				for _, s := range []string{o.target.route, o.target.idp, o.target.rule} {
					if s != "" {
						n++
					}
				}
				if n != 1 {
					env.Errorf("pquantproxy %s needs exactly one of -route, -idp or -rule, for example:\n  %s\n", mode, example)
					return cli.Usage
				}
				return runMode(env, mode, o)
			}
		},
	}
}

func runMode(env *cli.Env, mode string, o modeOptions) int {
	format, err := config.FormatOf(o.path)
	if err != nil {
		env.Errorf("pquantproxy %s: %v\n", mode, err)
		return cli.Usage
	}
	data, err := os.ReadFile(o.path) //nolint:gosec // the operator names the file
	if err != nil {
		env.Errorf("pquantproxy %s: %s\n", mode, readProblem("the config file", o.path, err))
		return cli.Problem
	}
	cfg, err := config.Load(o.path)
	if err != nil {
		env.Errorf("pquantproxy %s: %s has problems; fix them first (pquantproxy check -config %s shows them):\n%v\n", mode, o.path, o.path, err)
		return cli.Problem
	}
	ed, err := editMode(data, format, o.target, mode)
	if err != nil {
		env.Errorf("pquantproxy %s: %v\n", mode, err)
		return cli.Problem
	}
	if !ed.added && ed.from == mode {
		env.Printf("%s is already in %s mode. Nothing changed.\n", capitalize(o.target.String()), mode)
		return cli.OK
	}
	next, err := config.Parse(ed.out, format, filepath.Dir(o.path), env.LookupEnv)
	if err != nil {
		env.Errorf("pquantproxy %s: the changed config would not load, so nothing was written (please report this):\n%v\n", mode, err)
		return cli.Problem
	}

	var seen string
	if mode == "enforce" {
		blockers, s := enforceGate(o, cfg, next)
		seen = s
		if len(blockers) > 0 {
			if !o.force {
				env.Errorf("Not switching %s to enforce:\n", o.target)
				for _, b := range blockers {
					env.Errorf("  - %s\n", b)
				}
				env.Errorf("Fix these first, or run again with -force if you accept the risk. Nothing was changed.\n")
				return cli.Problem
			}
			env.Printf("Enforcing despite (-force):\n")
			for _, b := range blockers {
				env.Printf("  - %s\n", b)
			}
		}
	}

	if err := writeAtomic(o.path, ed.out); err != nil {
		env.Errorf("pquantproxy %s: could not write %s: %v\n", mode, o.path, err)
		return cli.Problem
	}

	from := ed.from
	if from == "" {
		from = "not set"
	}
	if ed.added {
		env.Printf("Added policy rule idp-%s with mode %s to %s.\n", o.target.idp, mode, o.path)
	} else {
		env.Printf("%s: %s -> %s in %s.\n", capitalize(o.target.String()), from, mode, o.path)
	}
	if seen != "" {
		env.Printf("%s\n", seen)
	}
	if mode == "enforce" {
		env.Printf("From now on, requests for %s without a valid post-quantum signature are blocked (401 or 403) instead of passing.\n", o.target)
	} else {
		env.Printf("From now on, requests for %s without a valid post-quantum signature pass and are logged as monitor_pass.\n", o.target)
	}
	for _, w := range ed.warnings {
		env.Printf("Note: %s\n", w)
	}
	if note := gatewayFailNote(o.path, cfg, next); note != "" {
		env.Printf("\n%s\n", note)
	}
	other := "monitor"
	if mode == "monitor" {
		other = "enforce"
	}
	flagName, val := targetFlag(o.target)
	env.Printf("\nA running pquantproxy re-reads %s within %s. To apply it now:\n  kill -HUP $(pgrep -x pquantproxy)\nOn Kubernetes:\n  helm upgrade pquantproxy charts/pquantproxy -n pquantproxy --reuse-values --set-file config=%s\nTo undo:\n  pquantproxy %s -config %s -%s %s\n",
		o.path, cfg.ReloadInterval.D(), o.path, other, o.path, flagName, val)
	return cli.OK
}

// gatewayFailNote says what to do with the gateway's failure switch when a
// change is the first to enforce, or leaves nothing enforcing. Only Envoy
// ext_authz gateways have the switch (NGINX, Traefik and Caddy refuse
// requests when the guard does not answer), and pquantproxy cannot set it:
// left to fail open in front of an enforcing guard, the gateway would let
// unsigned logins through whenever the guards are down.
func gatewayFailNote(path string, cfg, next *config.Config) string {
	if next.Authz == nil || next.Authz.GRPCListen == "" || cfg.FailOpenSafe() == next.FailOpenSafe() {
		return ""
	}
	if next.FailOpenSafe() {
		return fmt.Sprintf("Gateway: nothing in %s enforces any more, so the gateway may let requests through when no guard answers (Envoy failure_mode_allow: true; Istio and Envoy Gateway failOpen: true). A guard outage then cannot stop logins. With the Helm chart, helm upgrade sets it (for Istio, it prints the value to set).", path)
	}
	return fmt.Sprintf("Gateway: this is the first change in %s that enforces, so the gateway must now refuse requests when no guard answers. Set Envoy failure_mode_allow: false (Istio and Envoy Gateway failOpen: false) and reload the gateway; with the Helm chart, helm upgrade sets it (for Istio, it prints the value to set). Until you do, unsigned logins pass whenever the guards are down.", path)
}

func targetFlag(t modeTarget) (string, string) {
	switch {
	case t.route != "":
		return "route", t.route
	case t.idp != "":
		return "idp", t.idp
	}
	return "rule", t.rule
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// enforceGate returns the reasons not to enforce yet, and a sentence on
// what the guards saw in the last 24 hours. next is the config as it
// would be after the change.
func enforceGate(o modeOptions, cfg, next *config.Config) (blockers []string, seen string) {
	// A rule that cannot block a forged login is worse than no change: the
	// operator and the evidence report would believe it enforces.
	idp, rule := o.target.idp, o.target.rule
	if rule != "" {
		for _, r := range next.Policy.Rules {
			if r.Name == rule {
				idp = r.Match.IDP
			}
		}
	}
	for _, g := range config.GapsFor(next.PolicyGaps(), idp, rule) {
		blockers = append(blockers, fmt.Sprintf("This change would not block forged logins. %s Fix: %s", g.Problem, g.Fix))
	}
	admins := []string(o.admins)
	if len(admins) == 0 && cfg.Admin != "" {
		admins = []string{cfg.Admin}
	}
	var reps []*coverage.Report
	if len(admins) == 0 {
		blockers = append(blockers, "No guard admin address is known, so pquantproxy cannot tell who would be blocked. Pass -admin http://guard:9090 (one per guard).")
	}
	for _, a := range admins {
		r, err := coverage.Fetch(context.Background(), a, nil)
		if err != nil {
			blockers = append(blockers, fmt.Sprintf("Could not read coverage from %s (%s), so pquantproxy cannot tell who would be blocked.", a, rootCause(err)))
			continue
		}
		reps = append(reps, r)
	}
	replicas, from := o.replicas, "-replicas"
	if replicas == 0 && o.helmValues != "" {
		n, key, err := helmReplicas(o.helmValues)
		if err != nil {
			blockers = append(blockers, fmt.Sprintf("Could not read the guard replica count from %s: %v.", o.helmValues, err))
		}
		replicas, from = n, key+" in "+o.helmValues
	}
	if replicas == 0 {
		replicas, from = len(reps), "guards that answered"
	}
	if replicas < 2 {
		blockers = append(blockers, fmt.Sprintf("Only %s (%s). With enforce, logins fail while that guard restarts or is down; run at least 2.", plural(replicas, "guard copy runs", "guard copies run"), from))
	}
	if len(reps) == 0 {
		return blockers, ""
	}
	// Guards keep coverage in memory only, so a guard that restarted
	// recently cannot vouch for the whole day: a forged login seen before
	// the restart would no longer stop the change.
	for _, r := range reps {
		if age := r.Now.Sub(r.Since); age < coverageWindow {
			blockers = append(blockers, fmt.Sprintf("Guard %s started %s ago. A guard forgets what it saw when it restarts, so it cannot show who would be blocked over the last 24 hours. Run again after %s, or check the decision logs first with pquantproxy report -logs FILES -since 24h.", r.Guard, roughly(age), r.Since.Add(coverageWindow).UTC().Format("2006-01-02 15:04 UTC")))
		}
	}
	var checked, passes, unknown int64
	var clients []string
	for _, r := range coverage.Merge(reps).Windows[coverage.Window24h] {
		// Unsigned tokens that matched no IdP: for an IdP target they may
		// well be that IdP's, and its rule will not block them.
		if idp != "" && r.IDP == policy.UnknownIDP && r.MonitorPass > 0 && routeOverlaps(r.Route, o.target, next) {
			unknown += r.MonitorPass
		}
		if !rowMatches(r, o.target, cfg) {
			continue
		}
		checked += r.Total - r.Off
		passes += r.MonitorPass
		for _, c := range r.TopClients {
			if c.MonitorPass > 0 {
				clients = append(clients, fmt.Sprintf("%s (%d)", c.ID, c.MonitorPass))
			}
		}
	}
	if unknown > 0 {
		blockers = append(blockers, fmt.Sprintf("In the last 24 hours, %s had a token that matched no IdP in the config (IdP unknown) and passed only because of monitor mode. A rule for IdP %s does not block them, even if they claim to come from it. The decision log shows their issuer (grep '\"idp\":\"unknown\"' and read the issuer field); add it under that IdP's issuers (or saml_entity_ids for SAML), or enforce the whole route with -route.", plural(int(unknown), "request", "requests"), idp))
	}
	switch {
	case checked == 0:
		blockers = append(blockers, fmt.Sprintf("The guards checked no requests for %s in the last 24 hours, so pquantproxy cannot tell who would be blocked.", o.target))
	case passes > 0:
		who := ""
		if len(clients) > 0 {
			who = " From: " + strings.Join(clients, ", ") + "."
		}
		blockers = append(blockers, fmt.Sprintf("In the last 24 hours, %s for %s had no valid post-quantum signature and passed only because of monitor mode. Enforce would block them.%s", plural(int(passes), "request", "requests"), o.target, who))
		seen = fmt.Sprintf("In the last 24 hours the guards checked %s for it; %d would now be blocked.", plural(int(checked), "request", "requests"), passes)
	default:
		seen = fmt.Sprintf("In the last 24 hours the guards checked %s for it, all with a valid post-quantum signature: nothing seen would have been blocked.", plural(int(checked), "request", "requests"))
	}
	return blockers, seen
}

// coverageWindow is how much guard history enforce needs.
const coverageWindow = 24 * time.Hour

// roughly says how long d is in whole minutes or hours.
func roughly(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "less than a minute"
	case d < time.Hour:
		return plural(int(d/time.Minute), "minute", "minutes")
	}
	return plural(int(d/time.Hour), "hour", "hours")
}

// routeOverlaps reports whether a rule for the target can apply on route.
func routeOverlaps(route string, t modeTarget, cfg *config.Config) bool {
	if t.rule == "" {
		return true
	}
	for _, r := range cfg.Policy.Rules {
		if r.Name == t.rule {
			return r.Match.Route == "" || r.Match.Route == route
		}
	}
	return false
}

// rowMatches reports whether a coverage row belongs to the target. For a
// rule, the route, IdP and protocol of its match are compared (client,
// host and path are not in coverage rows).
func rowMatches(r coverage.Row, t modeTarget, cfg *config.Config) bool {
	switch {
	case t.route != "":
		return r.Route == t.route
	case t.idp != "":
		return r.IDP == t.idp
	}
	for _, rule := range cfg.Policy.Rules {
		if rule.Name != t.rule {
			continue
		}
		m := rule.Match
		return (m.Route == "" || m.Route == r.Route) && (m.IDP == "" || m.IDP == r.IDP) && (m.Protocol == "" || m.Protocol == r.Protocol)
	}
	return false
}

func helmReplicas(path string) (n int, key string, err error) {
	b, err := os.ReadFile(path) //nolint:gosec // the operator names the file
	if err != nil {
		return 0, "", err
	}
	// The chart sets guard.replicas; replicaCount is the usual name in
	// other charts, so it is read too.
	var v struct {
		Guard struct {
			Replicas *int `yaml:"replicas"`
		} `yaml:"guard"`
		ReplicaCount *int `yaml:"replicaCount"`
	}
	if err := yaml.Unmarshal(b, &v); err != nil {
		return 0, "", err
	}
	switch {
	case v.Guard.Replicas != nil:
		return *v.Guard.Replicas, "guard.replicas", nil
	case v.ReplicaCount != nil:
		return *v.ReplicaCount, "replicaCount", nil
	}
	return 0, "guard.replicas", fmt.Errorf("it sets no guard.replicas (pass -replicas N instead)")
}

// writeAtomic replaces path with data, keeping its permissions.
func writeAtomic(path string, data []byte) error {
	mode := os.FileMode(0o600)
	if st, err := os.Stat(path); err == nil {
		mode = st.Mode().Perm()
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
