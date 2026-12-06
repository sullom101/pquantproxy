package policy

import (
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/sullom101/pquantproxy/internal/config"
	"github.com/sullom101/pquantproxy/internal/decision"
)

var both = []string{config.AcceptCountersig, config.AcceptNative}

func TestDecideTable(t *testing.T) {
	cs := Verification{Valid: true, Kind: decision.ByCountersig, Alg: "ML-DSA-65", KID: "k1"}
	nat := Verification{Valid: true, Kind: decision.ByNative, Alg: "ML-DSA-87", KID: "n1"}
	bad := Verification{Reason: decision.BadSignature}
	none := Verification{}
	cases := []struct {
		mode    string
		accept  []string
		v       Verification
		outcome decision.Outcome
		reason  decision.Reason
		by      string
	}{
		{config.ModeEnforce, both, cs, decision.Allow, decision.OKCountersig, decision.ByCountersig},
		{config.ModeEnforce, both, nat, decision.Allow, decision.OKNative, decision.ByNative},
		{config.ModeEnforce, both, bad, decision.Deny, decision.BadSignature, decision.ByNone},
		{config.ModeEnforce, both, none, decision.Deny, decision.Missing, decision.ByNone},
		{config.ModeMonitor, both, cs, decision.Allow, decision.OKCountersig, decision.ByCountersig},
		{config.ModeMonitor, both, bad, decision.MonitorPass, decision.BadSignature, decision.ByNone},
		{config.ModeMonitor, both, none, decision.MonitorPass, decision.Missing, decision.ByNone},
		{config.ModeOff, both, cs, decision.Off, decision.PolicyOff, decision.ByCountersig},
		{config.ModeOff, both, none, decision.Off, decision.PolicyOff, decision.ByNone},
		// A valid signature of a kind the rule does not accept.
		{config.ModeEnforce, []string{config.AcceptCountersig}, nat, decision.Deny, decision.AlgNotAllowed, decision.ByNone},
		{config.ModeMonitor, []string{config.AcceptNative}, cs, decision.MonitorPass, decision.AlgNotAllowed, decision.ByNone},
		{"bogus", both, none, decision.Deny, decision.Missing, decision.ByNone},
	}
	for i, c := range cases {
		e := NewFromRules(Rule{Name: "r", Mode: c.mode, Accept: c.accept})
		d := e.Decide(Input{Route: "api", IDP: "okta", Protocol: ProtoOIDC, ClientID: "app"}, c.v)
		if d.Outcome != c.outcome || d.Reason != c.reason || d.VerifiedBy != c.by || d.Rule != "r" || d.Mode != c.mode || d.Route != "api" || d.IDP != "okta" || d.ClientID != "app" {
			t.Errorf("case %d: %+v", i, d)
		}
		if c.by != decision.ByNone && d.KID != c.v.KID {
			t.Errorf("case %d: kid %q", i, d.KID)
		}
	}
}

func cfg() *config.Config {
	return &config.Config{
		Routes: []config.Route{
			{Name: "billing", Role: config.RoleGuard, Mode: config.ModeEnforce},
			{Name: "edge", Role: config.RoleEdge, Mode: config.ModeOff}, // not a guard: no rule
			{Name: "hr", Role: config.RoleGuard},
		},
		IDPs: []config.IDP{
			{Name: "okta-staff", Issuers: []string{"https://okta.example"}},
			{Name: "partner", Issuers: []string{"https://partner.example", "https://okta.example"}},
			{Name: "other", Issuers: []string{"https://other.example"}},
		},
		Policy: config.Policy{
			Default: config.PolicyDefault{Mode: config.ModeMonitor, Accept: both},
			Rules: []config.Rule{
				{Name: "billing-monitor", Match: config.Match{Route: "billing"}, Mode: config.ModeMonitor},
				{Name: "staff", Match: config.Match{IDP: "okta-staff"}, Mode: config.ModeEnforce, Accept: []string{config.AcceptNative}},
				{Name: "partner", Match: config.Match{IDP: "partner"}, Mode: config.ModeMonitor},
				{Name: "scim-path", Match: config.Match{Protocol: ProtoSCIM, PathPrefix: "/scim/", Host: "Api.Example"}, Mode: config.ModeOff},
				{Name: "app", Match: config.Match{ClientID: "mobile"}, Mode: config.ModeEnforce},
			},
		},
	}
}

func TestEvaluateOrderAndShorthand(t *testing.T) {
	e := New(cfg())
	var names []string
	for _, r := range e.Rules() {
		names = append(names, r.Name)
	}
	if got := strings.Join(names, ","); got != "route:billing,billing-monitor,staff,partner,scim-path,app,default" {
		t.Fatal(got)
	}
	cases := map[string]Input{
		"route:billing": {Route: "billing", IDP: "partner"}, // the route shorthand beats every rule
		"staff":         {Route: "hr", IDP: "okta-staff", ClientID: "mobile"},
		"partner":       {Route: "hr", IDP: "partner"},
		"scim-path":     {Route: "hr", Protocol: ProtoSCIM, Path: "/scim/Users", Host: "api.example"},
		"app":           {Route: "hr", Protocol: ProtoSCIM, Path: "/scim/Users", Host: "other", ClientID: "mobile"},
		"default":       {Route: "hr", IDP: UnknownIDP},
	}
	for want, in := range cases {
		if got := e.Evaluate(in).Name; got != want {
			t.Errorf("%+v: got %s, want %s", in, got, want)
		}
	}
	if r := e.Evaluate(Input{Route: "hr", IDP: "okta-staff"}); len(r.Accept) != 1 {
		t.Fatal("rule accept list lost")
	}
	if r := e.Evaluate(Input{Route: "hr", IDP: "partner"}); len(r.Accept) != 2 {
		t.Fatal("default accept list not inherited")
	}
	// An engine with no matching rule enforces.
	if r := NewFromRules().Evaluate(Input{}); r.Mode != config.ModeEnforce {
		t.Fatal(r)
	}
}

func TestOverlapWarnings(t *testing.T) {
	w := OverlapWarnings(cfg())
	if len(w) != 1 || !strings.Contains(w[0], "Rule partner (monitor)") || !strings.Contains(w[0], "rule staff (enforce)") || !strings.Contains(w[0], "https://okta.example") {
		t.Fatalf("%q", w)
	}
	c := cfg()
	c.IDPs[1].Issuers = []string{"https://partner.example"}
	if w := OverlapWarnings(c); len(w) != 0 {
		t.Fatalf("%q", w)
	}
}

// Whatever the rules, a request with no valid signature is never allowed.
func TestPropertyNoSignatureNeverAllowed(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // a fixed seed keeps the property test repeatable; nothing secret is drawn
	pick := func(xs ...string) string { return xs[rng.IntN(len(xs))] }
	modes := []string{config.ModeEnforce, config.ModeMonitor, config.ModeOff, "", "junk"}
	reasons := decision.Reasons()
	for range 20000 {
		var rules []Rule
		for range rng.IntN(6) {
			rules = append(rules, Rule{
				Name:   pick("a", "b", "c"),
				Match:  Match{Route: pick("", "r1", "r2"), IDP: pick("", "i1", UnknownIDP), Protocol: pick("", ProtoOIDC, ProtoSAML), PathPrefix: pick("", "/", "/x")},
				Mode:   pick(modes...),
				Accept: [][]string{nil, both, {config.AcceptNative}, {config.AcceptCountersig}}[rng.IntN(4)],
			})
		}
		in := Input{Route: pick("r1", "r2", ""), IDP: pick("i1", UnknownIDP), Protocol: pick(ProtoOIDC, ProtoSAML), Path: pick("/", "/x/y")}
		v := Verification{Reason: reasons[rng.IntN(len(reasons))], Kind: pick("", decision.ByCountersig)}
		if d := NewFromRules(rules...).Decide(in, v); d.Outcome == decision.Allow {
			t.Fatalf("allowed without a signature: rules %+v input %+v → %+v", rules, in, d)
		}
	}
}
