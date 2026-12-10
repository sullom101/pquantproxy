package config

import (
	"fmt"
	"strings"
	"time"
)

// Defaults that are not obvious from the field docs.
var (
	// DefaultTokenPaths are the token endpoints of common IdPs. An edge
	// countersigns the responses of these paths.
	DefaultTokenPaths = []string{"/oauth/token", "/oauth2/token", "/token", "/oauth2/v1/token", "/oauth2/default/v1/token", "/oauth2/v2.0/token", "/protocol/openid-connect/token"}
	// DefaultFormFields are browser-posted fields that carry signed
	// assertions (SAML and WS-Federation).
	DefaultFormFields = []string{"SAMLResponse", "wresult"}
	// DefaultCountersigAlgorithms are accepted from an edge unless the IdP
	// entry lists others.
	DefaultCountersigAlgorithms = []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}
	// DefaultNativeAlgorithms are accepted in native tokens unless the IdP
	// entry lists others.
	DefaultNativeAlgorithms = []string{"ML-DSA-65", "ML-DSA-87"}
	// DefaultTrustedProxies may send X-Forwarded-* headers to forward-auth.
	DefaultTrustedProxies = []string{"127.0.0.1/32", "::1/128"}
)

// DefaultTunnelMaxConnections is how many connections a tunnel holds open
// unless max_connections says otherwise.
const DefaultTunnelMaxConnections = 1024

// DefaultAlgorithm is the signing algorithm of a profile.
func DefaultAlgorithm(profile string) string {
	if profile == ProfileCNSA2 {
		return "ML-DSA-87"
	}
	return "ML-DSA-65"
}

// DefaultTLSPolicy is the TLS policy of a profile.
func DefaultTLSPolicy(profile string) string {
	if profile == ProfileCNSA2 {
		return "cnsa2"
	}
	return "pq-only"
}

func setDur(d *Duration, v time.Duration) {
	if *d == 0 {
		*d = Duration(v)
	}
}

func setStr(s *string, v string) {
	if *s == "" {
		*s = v
	}
}

// applyDefaults fills every field left empty. It never overrides a value
// that is set, so validation can still reject bad explicit values.
func (c *Config) applyDefaults() {
	setStr(&c.Profile, ProfileDefault)
	setStr(&c.Admin, "127.0.0.1:9090")
	setDur(&c.DrainDelay, 5*time.Second)
	setDur(&c.ReloadInterval, 30*time.Second)
	setDur(&c.ClockSkew, 60*time.Second)
	if c.TLS != nil {
		setStr(&c.TLS.Policy, DefaultTLSPolicy(c.Profile))
	}
	if c.Authz != nil {
		if c.Authz.TrustedProxies == nil {
			c.Authz.TrustedProxies = DefaultTrustedProxies
		}
		if c.Authz.MaxRequestBody == 0 {
			c.Authz.MaxRequestBody = 64 << 10
		}
		if c.Authz.MaxInFlight == 0 {
			c.Authz.MaxInFlight = 4096
		}
	}
	if c.Signer != nil {
		setStr(&c.Signer.Type, SignerLocal)
		setStr(&c.Signer.Algorithm, DefaultAlgorithm(c.Profile))
		if v := c.Signer.Vault; v != nil {
			setStr(&v.Auth.Method, "token")
			setStr(&v.Auth.Mount, v.Auth.Method)
			if v.Transit != nil {
				setStr(&v.Transit.Mount, "transit")
			}
			if v.KV != nil {
				setStr(&v.KV.Mount, "secret")
			}
		}
	}
	if c.Keyset != nil && c.Keyset.Publish != nil {
		p := c.Keyset.Publish
		setStr(&p.Path, "/.well-known/pquantproxy/keyset")
		setDur(&p.Validity, 168*time.Hour)
		setStr(&p.Root.Type, SignerLocal)
		if p.Root.Transit != nil {
			setStr(&p.Root.Transit.Mount, "transit")
		}
	}
	for i := range c.IDPs {
		d := &c.IDPs[i]
		if cb := d.CountersignedBy; cb != nil && cb.Algorithms == nil {
			cb.Algorithms = DefaultCountersigAlgorithms
		}
		if n := d.Native; n != nil && n.Algorithms == nil {
			n.Algorithms = DefaultNativeAlgorithms
		}
	}
	setStr(&c.Policy.Default.Mode, ModeMonitor)
	if c.Policy.Default.Accept == nil {
		c.Policy.Default.Accept = []string{AcceptCountersig, AcceptNative}
	}
	for i := range c.Policy.Rules {
		r := &c.Policy.Rules[i]
		setStr(&r.Name, fmt.Sprintf("rule-%d", i+1))
		if r.Accept == nil {
			r.Accept = c.Policy.Default.Accept
		}
	}
	for i := range c.Routes {
		c.Routes[i].applyDefaults(c, i)
	}
	setStr(&c.DecisionLog.Path, "stdout")
	if c.DecisionLog.MaxSize == 0 {
		c.DecisionLog.MaxSize = 100 << 20
	}
	if c.DecisionLog.MaxFiles == 0 {
		c.DecisionLog.MaxFiles = 10
	}
	if c.DecisionLog.SampleAllowed == nil {
		c.DecisionLog.SampleAllowed = Float(1)
	}
	for i := range c.Tunnels {
		t := &c.Tunnels[i]
		setStr(&t.Name, fmt.Sprintf("tunnel-%d", i+1))
		pol := DefaultTLSPolicy(c.Profile)
		if c.TLS != nil {
			pol = c.TLS.Policy
		}
		setStr(&t.TLSPolicy, pol)
		if t.MaxConnections == 0 {
			t.MaxConnections = DefaultTunnelMaxConnections
		}
		setDur(&t.IdleTimeout, time.Hour)
	}
}

func (r *Route) applyDefaults(c *Config, i int) {
	setStr(&r.Name, fmt.Sprintf("route-%d", i+1))
	setStr(&r.Match.PathPrefix, "/")
	r.Match.Host = strings.ToLower(r.Match.Host)
	if r.Role == RoleGuard && r.Front == "" {
		r.Front = FrontInline
		if c.Authz != nil && c.Listen == "" {
			r.Front = FrontAuthz
		}
	}
	if r.Role == RoleGuard && r.FormFields == nil {
		r.FormFields = DefaultFormFields
	}
	if r.Role == RoleGuard && r.Front == FrontAuthz {
		return // the gateway owns the upstream connection
	}
	pol := "pq-preferred"
	if r.Role == RoleEgress {
		// An egress route exists to make the outbound hop post-quantum.
		// Behind an edge or guard the upstream is usually legacy.
		pol = "pq-only"
		if c.Profile == ProfileCNSA2 {
			pol = "cnsa2"
		}
	}
	setStr(&r.UpstreamTLSPolicy, pol)
	setDur(&r.HealthInterval, 5*time.Second)
	setDur(&r.ResponseTimeout, 30*time.Second)
	if r.PreserveHost == nil {
		r.PreserveHost = Bool(r.Role != RoleEgress)
	}
	switch r.Role {
	case RoleEdge:
		if r.Wrap == nil {
			r.Wrap = Bool(true)
		}
		setDur(&r.MaxTTL, time.Hour)
		setDur(&r.FormTTL, 5*time.Minute)
		if r.TokenPaths == nil {
			r.TokenPaths = DefaultTokenPaths
		}
		if r.FormFields == nil {
			r.FormFields = DefaultFormFields
		}
	case RoleEgress:
		setDur(&r.EgressTTL, 5*time.Minute)
	}
}
