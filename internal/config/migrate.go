package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	v1 "github.com/sullom101/pquantproxy/internal/config/v1"
)

// ErrMultiTenant is returned when a version 1 file has several tenants and
// no tenant was chosen.
var ErrMultiTenant = errors.New("pquantproxy 0.3 runs one tenant per process")

// Migrate converts a pq-auth-proxy 0.2 (version 1) config file to version 2.
// tenant picks one tenant from a multi-tenant file. mapPath rewrites each
// path (relative to the old file) so it is right from the new file's folder.
// It returns the new config and notes for the person running the migration.
func Migrate(data []byte, tenant string, mapPath func(string) string) (*Config, []string, error) {
	old, err := v1.Decode(data)
	if err != nil {
		return nil, nil, fmt.Errorf("this is not a valid pq-auth-proxy 0.2 config: %w", err)
	}
	// Validate a copy with the 0.2 rules, so a broken file is reported in
	// 0.2 terms before it is converted.
	var check v1.Config
	_ = json.Unmarshal(data, &check)
	if err := check.Finish(); err != nil {
		return nil, nil, fmt.Errorf("this pq-auth-proxy 0.2 config was already invalid: %w", err)
	}
	if mapPath == nil {
		mapPath = func(p string) string { return p }
	}
	mp := func(p string) string {
		if p == "" {
			return ""
		}
		return mapPath(p)
	}

	var t *v1.Tenant
	switch {
	case tenant != "":
		var names []string
		for i := range old.Tenants {
			names = append(names, tenantName(old, i))
			if tenantName(old, i) == tenant {
				t = &old.Tenants[i]
			}
		}
		if t == nil {
			return nil, nil, fmt.Errorf("there is no tenant named %q; the tenants are: %s", tenant, strings.Join(names, ", "))
		}
	case len(old.Tenants) > 1:
		var names []string
		for i := range old.Tenants {
			names = append(names, tenantName(old, i))
		}
		return nil, nil, fmt.Errorf("%w. This file has %d tenants (%s). Split it with: pquantproxy config migrate -in old.json -tenant <name> -out <name>.yaml", ErrMultiTenant, len(old.Tenants), strings.Join(names, ", "))
	case len(old.Tenants) == 1:
		t = &old.Tenants[0]
	}

	c := &Config{
		Version:        2,
		Admin:          old.Admin,
		DrainDelay:     Duration(old.DrainDelay),
		ReloadInterval: Duration(old.ReloadInterval),
	}
	notes := []string{
		"Tokens countersigned by pq-auth-proxy 0.2 (values starting with pqv1.) are no longer accepted. Upgrade guards first (they accept the new format at once), then edges.",
	}
	for _, tu := range old.Tunnels {
		c.Tunnels = append(c.Tunnels, Tunnel{
			Name: tu.Name, Mode: tu.Mode, Listen: tu.Listen, Upstream: tu.Upstream,
			Cert: mp(tu.Cert), Key: mp(tu.Key), CA: mp(tu.CA), ServerName: tu.ServerName, TLSPolicy: tu.TLSPolicy,
		})
	}
	if t == nil {
		return c, notes, nil
	}
	c.Listen = old.Listen
	if t.Cert != "" {
		c.TLS = &TLS{Policy: old.TLSPolicy, Certificates: []Certificate{{Hosts: t.Hosts, Cert: mp(t.Cert), Key: mp(t.Key)}}}
	}
	if c.Listen == "" {
		c.Listen = ":8443"
	}

	idp := "migrated-1"
	signs, guards := false, false
	for _, r := range t.Routes {
		signs = signs || r.Role != v1.RoleGuard
		guards = guards || r.Role == v1.RoleGuard
	}
	if signs {
		c.Signer = &Signer{Local: &LocalSigner{Dir: mp(t.Keys)}}
	}
	// One IdP entry holds the tenant's key folder. Edges name it in their
	// countersignatures; guards trust its public keys.
	if signs || guards {
		c.IDPs = []IDP{{Name: idp, CountersignedBy: &CountersignedBy{KeysDir: mp(t.Keys)}}}
		notes = append(notes, fmt.Sprintf("The key folder %s became the IdP entry %q. Rename it (and add its issuers) so logs and policy rules read well.", t.Keys, idp))
	}
	for i, r := range t.Routes {
		nr := Route{
			Name:              fmt.Sprintf("route-%d", i+1),
			Role:              r.Role,
			Match:             RouteMatch{Host: r.Host, PathPrefix: r.Path},
			Upstreams:         r.Upstreams,
			UpstreamTLSPolicy: r.UpstreamTLSPolicy,
			UpstreamCA:        mp(r.UpstreamCA),
			HealthPath:        r.HealthPath,
			HealthInterval:    Duration(r.HealthInterval),
			ResponseTimeout:   Duration(r.ResponseTimeout),
			PreserveHost:      r.PreserveHost,
			FormFields:        r.FormFields,
		}
		switch r.Role {
		case v1.RoleEdge:
			nr.IDP = idp
			nr.TokenPaths, nr.Wrap, nr.MaxTTL, nr.FormTTL = r.TokenPaths, r.Wrap, Duration(r.MaxTTL), Duration(r.FormTTL)
		case v1.RoleGuard:
			nr.Front = FrontInline
			// 0.2 guards enforced unless told otherwise.
			nr.Mode = r.Mode
			if nr.Mode == "" {
				nr.Mode = ModeEnforce
			}
		case v1.RoleEgress:
			nr.EgressTTL = Duration(r.EgressTTL)
			nr.FormFields = nil
		}
		c.Routes = append(c.Routes, nr)
	}
	if guards && signs {
		notes = append(notes, "This process both signs and checks with the same keys. In 0.3, run edges and guards as separate processes where you can, so a guard never holds private keys.")
	}
	if slices.ContainsFunc(c.Routes, func(r Route) bool { return r.Role == RoleGuard }) {
		notes = append(notes, "Guard routes keep their 0.2 mode as a route-level mode. Move them into policy.rules when you add more IdPs.")
	}
	return c, notes, nil
}

func tenantName(c *v1.Config, i int) string {
	if c.Tenants[i].Name != "" {
		return c.Tenants[i].Name
	}
	return fmt.Sprintf("tenant-%d", i+1)
}
