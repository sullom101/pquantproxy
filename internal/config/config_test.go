package config

import (
	"path/filepath"
	"testing"
)

// Every shipped example must be a valid config.
func TestExamplesAreValid(t *testing.T) {
	files, _ := filepath.Glob("../../examples/*/*.json")
	if len(files) < 5 {
		t.Fatalf("found only %d example configs", len(files))
	}
	for _, f := range files {
		if _, err := Load(f); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}

func TestDefaults(t *testing.T) {
	c := Config{Tenants: []Tenant{{Keys: "k", Cert: "c", Key: "k", Routes: []Route{
		{Role: RoleGuard, Upstreams: []string{"http://127.0.0.1:1"}},
	}}, {Name: "out", Keys: "k", Cert: "c", Key: "k", Routes: []Route{
		{Role: RoleEgress, Upstreams: []string{"https://x.example"}},
	}}}}
	if err := c.Finish(); err != nil {
		t.Fatal(err)
	}
	g, e := c.Tenants[0].Routes[0], c.Tenants[1].Routes[0]
	if c.TLSPolicy != "pq-only" || g.Mode != "enforce" || !*g.PreserveHost || len(g.FormFields) == 0 {
		t.Errorf("guard defaults: policy=%s %+v", c.TLSPolicy, g)
	}
	// The whole point of egress is a post-quantum outbound hop.
	if e.UpstreamTLSPolicy != "pq-only" || *e.PreserveHost {
		t.Errorf("egress defaults: %+v", e)
	}
}
