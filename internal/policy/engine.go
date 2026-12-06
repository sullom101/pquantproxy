package policy

import (
	"fmt"
	"slices"
	"strings"

	"github.com/sullom101/pquantproxy/internal/config"
	"github.com/sullom101/pquantproxy/internal/decision"
)

// Input is what a rule can match on.
type Input struct {
	Route, Host, Path, Method string
	Protocol, IDP, ClientID   string
}

// Match selects requests. Empty fields match anything.
type Match = config.Match

// Rule is one policy rule.
type Rule struct {
	Name   string
	Match  Match
	Mode   string
	Accept []string
}

// Verification is what the guard found when it checked the post-quantum
// signature.
type Verification struct {
	Valid    bool            // a signature verified
	Kind     string          // countersig | native, when Valid
	Reason   decision.Reason // why not, when !Valid (default: missing)
	Alg, KID string
}

// Engine holds the rules in the order they are checked.
type Engine struct {
	rules []Rule
}

// DefaultRule is the name of the rule used when nothing else matches.
const DefaultRule = "default"

// RouteRulePrefix starts the name of a rule made from a route's mode.
const RouteRulePrefix = "route:"

// New builds the engine from the config: one rule per guard route that sets
// mode (checked first, in route order), then policy.rules in order, then the
// default.
func New(c *config.Config) *Engine {
	e := &Engine{}
	def := c.Policy.Default
	for _, r := range c.Routes {
		if r.Role == config.RoleGuard && r.Mode != "" {
			e.rules = append(e.rules, Rule{Name: RouteRulePrefix + r.Name, Match: Match{Route: r.Name}, Mode: r.Mode, Accept: def.Accept})
		}
	}
	for _, r := range c.Policy.Rules {
		acc := r.Accept
		if acc == nil {
			acc = def.Accept
		}
		e.rules = append(e.rules, Rule{Name: r.Name, Match: r.Match, Mode: r.Mode, Accept: acc})
	}
	e.rules = append(e.rules, Rule{Name: DefaultRule, Mode: def.Mode, Accept: def.Accept})
	return e
}

// NewFromRules builds an engine from explicit rules. The last rule should
// match everything; if none matches, Evaluate returns an enforce rule.
func NewFromRules(rules ...Rule) *Engine { return &Engine{rules: rules} }

// Rules returns the rules in evaluation order.
func (e *Engine) Rules() []Rule { return slices.Clone(e.rules) }

func matches(m Match, in Input) bool {
	return (m.Route == "" || m.Route == in.Route) &&
		(m.IDP == "" || m.IDP == in.IDP) &&
		(m.Protocol == "" || m.Protocol == in.Protocol) &&
		(m.ClientID == "" || m.ClientID == in.ClientID) &&
		(m.PathPrefix == "" || strings.HasPrefix(in.Path, m.PathPrefix)) &&
		(m.Host == "" || strings.EqualFold(m.Host, in.Host))
}

// Evaluate returns the first rule that matches. If none does, it returns a
// rule that enforces, so a gap in the rules never lets a request through.
func (e *Engine) Evaluate(in Input) Rule {
	for _, r := range e.rules {
		if matches(r.Match, in) {
			return r
		}
	}
	return Rule{Name: DefaultRule, Mode: config.ModeEnforce, Accept: []string{config.AcceptCountersig, config.AcceptNative}}
}

// Decide applies the matching rule to the verification result.
//
//	mode     valid signature of an accepted kind   no or invalid signature
//	enforce  allow (ok_*)                          deny (reason)
//	monitor  allow (ok_*)                          monitor_pass (reason)
//	off      off (policy_off)                      off (policy_off)
//
// A valid signature of a kind the rule does not accept counts as
// alg_not_allowed.
func (e *Engine) Decide(in Input, v Verification) decision.Decision {
	rule := e.Evaluate(in)
	d := decision.Decision{
		Route: in.Route, IDP: in.IDP, Protocol: in.Protocol, ClientID: in.ClientID,
		Rule: rule.Name, Mode: rule.Mode, VerifiedBy: decision.ByNone,
	}
	accepted := v.Valid && slices.Contains(rule.Accept, v.Kind)
	switch {
	case accepted:
		d.VerifiedBy, d.Alg, d.KID = v.Kind, v.Alg, v.KID
		d.Reason = decision.OKCountersig
		if v.Kind == decision.ByNative {
			d.Reason = decision.OKNative
		}
	case v.Valid:
		d.Reason = decision.AlgNotAllowed
	case v.Reason == "":
		d.Reason = decision.Missing
	default:
		d.Reason = v.Reason
	}
	switch {
	case rule.Mode == config.ModeOff:
		d.Outcome, d.Reason = decision.Off, decision.PolicyOff
	case accepted:
		d.Outcome = decision.Allow
	case rule.Mode == config.ModeMonitor:
		d.Outcome = decision.MonitorPass
	default: // enforce, and anything unexpected
		d.Outcome = decision.Deny
	}
	return d
}

// OverlapWarnings lists monitor rules that target an IdP whose issuers or
// SAML entity IDs are also used by an IdP that an enforce rule targets. A
// request is matched to an IdP by its unverified issuer when it has no
// valid signature, so with an overlap a token could pick the weaker rule.
func OverlapWarnings(c *config.Config) []string {
	ids := func(name string) []string {
		d, ok := c.IDPByName(name)
		if !ok {
			return nil
		}
		return append(slices.Clone(d.Issuers), d.SAMLEntityIDs...)
	}
	var out []string
	rules := New(c).Rules()
	for _, m := range rules {
		if m.Mode != config.ModeMonitor || m.Match.IDP == "" {
			continue
		}
		for _, en := range rules {
			if en.Mode != config.ModeEnforce || en.Match.IDP == "" || en.Match.IDP == m.Match.IDP {
				continue
			}
			for _, i := range ids(m.Match.IDP) {
				if slices.Contains(ids(en.Match.IDP), i) {
					out = append(out, fmt.Sprintf("Rule %s (monitor) is for IdP %s and rule %s (enforce) is for IdP %s, but both IdPs use the issuer %s. A login without a post-quantum signature that names this issuer could be handled by the monitor rule and let through. Give each IdP its own issuers.",
						m.Name, m.Match.IDP, en.Name, en.Match.IDP, i))
					break
				}
			}
		}
	}
	return out
}
