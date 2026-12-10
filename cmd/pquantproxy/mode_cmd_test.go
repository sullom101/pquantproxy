package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/cli"
	"github.com/sullom101/pquantproxy/internal/decision"
)

func TestEnforceAndMonitor(t *testing.T) {
	signed := decision.Decision{IDP: "corp", Route: "billing", Protocol: "oidc", ClientID: "web", Outcome: decision.Allow, Reason: decision.OKCountersig}
	unsigned := decision.Decision{IDP: "corp", Route: "billing", Protocol: "oidc", ClientID: "nightly-batch", Outcome: decision.MonitorPass, Reason: decision.Missing}
	clean1 := fakeGuard(t, many(80, signed)...)
	clean2 := fakeGuard(t, many(70, signed)...)
	dirty := fakeGuard(t, append(many(40, signed), many(4, unsigned)...)...)
	restarted := guardUp(t, 3*time.Minute, many(20, signed)...)
	fixture := readGuardFixture(t)

	run := func(t *testing.T, fixture string, args ...string) (int, string, string, string) {
		t.Helper()
		path := setupModeDir(t, fixture)
		code, out, errOut := runCLI(t, nil, append([]string{args[0], "-config", path}, args[1:]...)...)
		b, err := os.ReadFile(path) //nolint:gosec // test temp file
		if err != nil {
			t.Fatal(err)
		}
		r := strings.NewReplacer(path, "<config>", clean1, "<guard-1>", clean2, "<guard-2>", dirty, "<guard-dirty>", restarted, "<guard-restarted>", filepath.Dir(path), "<dir>")
		return code, r.Replace(out), r.Replace(errOut), string(b)
	}

	for _, c := range []struct {
		name    string
		args    []string
		code    int
		changed bool
		prep    func(string) string // changes the fixture first, if set
	}{
		{"enforce-ok", []string{"enforce", "-route", "billing", "-admin", clean1 + "," + clean2}, cli.OK, true, nil},
		{"enforce-monitor-passes", []string{"enforce", "-route", "billing", "-admin", clean1 + "," + dirty}, cli.Problem, false, nil},
		{"enforce-one-replica", []string{"enforce", "-route", "billing", "-admin", clean1}, cli.Problem, false, nil},
		{"enforce-replicas-flag", []string{"enforce", "-route", "billing", "-admin", clean1, "-replicas", "3"}, cli.OK, true, nil},
		{"enforce-guard-down", []string{"enforce", "-route", "billing", "-admin", clean1 + ",http://127.0.0.1:1"}, cli.Problem, false, nil},
		{"enforce-no-traffic", []string{"enforce", "-route", "reports", "-admin", clean1 + "," + clean2}, cli.Problem, false, nil},
		// A guard that restarted forgot what it saw before, perhaps a
		// forged login: enforce once went ahead after a restart.
		{"enforce-restarted", []string{"enforce", "-route", "billing", "-admin", clean1 + "," + restarted}, cli.Problem, false, nil},
		{"enforce-force", []string{"enforce", "-route", "billing", "-admin", clean1 + "," + dirty, "-force"}, cli.OK, true, nil},
		// The fixture's corp has no issuers and route billing sets its own
		// mode, so an IdP rule could not block a forged login: refused.
		{"enforce-idp", []string{"enforce", "-idp", "corp", "-admin", clean1 + "," + clean2}, cli.Problem, false, nil},
		{"enforce-idp-ready", []string{"enforce", "-idp", "corp", "-admin", clean1 + "," + clean2}, cli.OK, true, func(f string) string {
			f = strings.Replace(f, "  - name: corp\n", "  - name: corp\n    issuers: [https://login.example.com]\n", 1)
			return strings.Replace(f, "    mode: \"monitor\" # switch with pquantproxy enforce\n", "", 1)
		}},
		// Behind Envoy ext_authz the gateway has a failure switch that
		// pquantproxy cannot set. The first enforce and the last monitor
		// say which way it must now point.
		{"enforce-grpc-first", []string{"enforce", "-route", "billing", "-admin", clean1 + "," + clean2}, cli.OK, true, func(f string) string {
			return strings.Replace(f, "http_listen: 127.0.0.1:8080", "grpc_listen: 127.0.0.1:9191", 1)
		}},
		{"monitor-grpc-last", []string{"monitor", "-route", "billing"}, cli.OK, true, func(f string) string {
			f = strings.Replace(f, "http_listen: 127.0.0.1:8080", "grpc_listen: 127.0.0.1:9191", 1)
			return strings.Replace(f, "mode: \"monitor\" # switch", "mode: \"enforce\" # switch", 1)
		}},
		{"monitor-rule", []string{"monitor", "-rule", "okta-users"}, cli.OK, false, nil},
		{"monitor-route", []string{"monitor", "-route", "reports"}, cli.OK, true, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			fixture := fixture
			if c.prep != nil {
				fixture = c.prep(fixture)
			}
			code, out, errOut, after := run(t, fixture, c.args...)
			if code != c.code {
				t.Fatalf("exit %d, want %d\n%s%s", code, c.code, out, errOut)
			}
			if changed := after != fixture; changed != c.changed {
				t.Errorf("config changed: %v, want %v", changed, c.changed)
			}
			golden(t, "testdata/mode/cli-"+c.name+".golden", out+errOut)
		})
	}

	// Helm values give the replica count.
	values := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(values, []byte("guard:\n  replicas: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut, _ := run(t, fixture, "enforce", "-route", "billing", "-admin", clean1+","+clean2, "-helm-values", values); code != cli.Problem || !strings.Contains(errOut, "Only 1 guard copy runs (guard.replicas in ") {
		t.Errorf("helm values: %d %s", code, errOut)
	}
	// replicaCount, the usual key in other charts, is read too.
	if err := os.WriteFile(values, []byte("replicaCount: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut, _ := run(t, fixture, "enforce", "-route", "billing", "-admin", clean1+","+clean2, "-helm-values", values); code != cli.Problem || !strings.Contains(errOut, "Only 1 guard copy runs (replicaCount in ") {
		t.Errorf("helm values replicaCount: %d %s", code, errOut)
	}

	for _, args := range [][]string{
		{"enforce"},
		{"enforce", "-route", "a", "-idp", "b"},
		{"monitor", "-config", "pquantproxy.toml", "-route", "a"},
	} {
		if code, _, _ := runCLI(t, nil, args...); code != cli.Usage {
			t.Errorf("%v: exit %d", args, code)
		}
	}
	if code, _, errOut := runCLI(t, nil, "monitor", "-config", filepath.Join(t.TempDir(), "missing.yaml"), "-route", "a"); code != cli.Problem {
		t.Errorf("missing file: %d %s", code, errOut)
	}
	broken := setupModeDir(t, "version: 2\nroutes: [{role: nonsense}]\n")
	if code, _, errOut := runCLI(t, nil, "monitor", "-config", broken, "-route", "route-1"); code != cli.Problem || !strings.Contains(errOut, "fix them first") {
		t.Errorf("broken config: %d %s", code, errOut)
	}
}
