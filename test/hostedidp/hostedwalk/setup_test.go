package main

import (
	"testing"

	"github.com/sullom101/pquantproxy/internal/config"
)

func TestTenantsFromEnv(t *testing.T) {
	t.Setenv("HI_OKTA_ISSUER", "https://dev-1.okta.com/oauth2/aus1")
	t.Setenv("HI_AUTH0_ISSUER", "")
	ts := Tenants()
	if ts[0].Upstream() != "https://dev-1.okta.com" || ts[0].TokenPath() != "/oauth2/aus1/v1/token" || !ts[0].Real || ts[0].SAML != "" {
		t.Fatalf("okta tenant %+v", ts[0])
	}
	if ts[1].Upstream() != "https://corp.auth0.test:8443" || ts[1].TokenPath() != "/oauth/token" || ts[1].Real {
		t.Fatalf("auth0 tenant %+v", ts[1])
	}
}

// The configs setup writes must load. Paths under /hi do not exist here,
// so only the parse and validation are checked.
func TestConfigsLoad(t *testing.T) {
	dir := t.TempDir()
	ts := Tenants()
	for _, tn := range ts {
		if _, err := config.Parse([]byte(EdgeConfig(tn)), "yaml", dir, noEnv); err != nil {
			t.Errorf("edge config for %s: %v\n%s", tn.Kind, err, EdgeConfig(tn))
		}
	}
	if _, err := config.Parse([]byte(GuardConfig(ts)), "yaml", dir, noEnv); err != nil {
		t.Errorf("guard config: %v\n%s", err, GuardConfig(ts))
	}
}

func noEnv(string) (string, bool) { return "", false }
