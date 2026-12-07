package config

import (
	"fmt"
	"slices"
	"strings"
)

// Kinds of PolicyGap.
const (
	// GapNoIssuers: an IdP that an edge countersigns for lists no issuers
	// or SAML entity IDs, so its unsigned tokens count as IdP unknown.
	GapNoIssuers = "idp-no-issuers"
	// GapShadowed: a policy rule never applies on some guard routes,
	// because those routes set their own mode, which is checked first.
	GapShadowed = "rule-shadowed"
)

// PolicyGap is a reason a config does not do what its policy rules say:
// a rule that looks like it enforces but cannot block a forged login.
// The config still loads; these are mistakes in meaning, not syntax.
type PolicyGap struct {
	Kind    string `json:"kind"`
	IDP     string `json:"idp,omitempty"`  // the IdP concerned, if any
	Rule    string `json:"rule,omitempty"` // the policy rule concerned, if any
	Problem string `json:"problem"`
	Fix     string `json:"fix"`
}

// PolicyGaps lists the gaps in a loaded config. It looks only at guard
// routes: edges and egress proxies do not apply policy.
func (c *Config) PolicyGaps() []PolicyGap {
	var guards []Route
	for _, r := range c.Routes {
		if r.Role == RoleGuard {
			guards = append(guards, r)
		}
	}
	if len(guards) == 0 {
		return nil
	}
	var gaps []PolicyGap
	for _, d := range c.IDPs {
		if d.CountersignedBy == nil || len(d.Issuers) > 0 || len(d.SAMLEntityIDs) > 0 {
			continue
		}
		gaps = append(gaps, PolicyGap{
			Kind: GapNoIssuers, IDP: d.Name,
			Problem: fmt.Sprintf("IdP %s lists no issuers or saml_entity_ids. A token from it that has no countersignature (a forged one, for example) cannot be matched to %s, so it counts as IdP unknown: a rule that enforces %s never blocks it, and coverage and reports count it under unknown.", d.Name, d.Name, d.Name),
			Fix:     fmt.Sprintf("Add the iss value of %s's tokens under issuers, and the <Issuer> of its SAML responses under saml_entity_ids. If its tokens are opaque (no iss, as with many SCIM tokens), enforce them with a rule that matches the protocol, client or route instead of the IdP.", d.Name),
		})
	}
	for _, ru := range c.Policy.Rules {
		var hidden []string
		for _, r := range guards {
			if ru.Match.Route != "" && ru.Match.Route != r.Name {
				continue
			}
			if r.Mode != "" && r.Mode != ru.Mode {
				hidden = append(hidden, fmt.Sprintf("%s (mode: %s)", r.Name, r.Mode))
			}
		}
		if len(hidden) == 0 {
			continue
		}
		slices.Sort(hidden)
		gaps = append(gaps, PolicyGap{
			Kind: GapShadowed, IDP: ru.Match.IDP, Rule: ru.Name,
			Problem: fmt.Sprintf("Rule %s (mode %s) never applies on route %s: a route's own mode is checked before policy rules.", ru.Name, ru.Mode, strings.Join(hidden, ", ")),
			Fix:     "Remove mode from the route and set policy.default.mode instead, so the rules decide; or switch the whole route with pquantproxy enforce -route NAME.",
		})
	}
	return gaps
}

// GapsFor returns the gaps that concern an IdP or a rule: those naming
// it, and for an IdP, shadowed rules that match it.
func GapsFor(gaps []PolicyGap, idp, rule string) []PolicyGap {
	var out []PolicyGap
	for _, g := range gaps {
		if (idp != "" && g.IDP == idp) || (rule != "" && g.Rule == rule) {
			out = append(out, g)
		}
	}
	return out
}
