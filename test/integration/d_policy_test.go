//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/coverage"
	"github.com/sullom101/pquantproxy/internal/decision"
)

// 15. On /policy the route sets no mode, so the policy rules decide:
// Keycloak falls to the default (enforce), demo-native has a monitor rule.
func TestPerIdPPolicy(t *testing.T) {
	c := newClient()
	kc := clientCredentials(t, "http://keycloak:8080").str("access_token")
	wantDeny(t, get(t, c, "https://guard-inline:9443/policy/orders", bearer(kc)), http.StatusUnauthorized, decision.Missing)

	demo := demoToken(t)
	// The demo IdP signs ID tokens with RS256 only: no post-quantum signature.
	// The demo-native monitor rule lets it through; the default would block it.
	monitored := map[string]string{"route": "policy", "idp": "demo-native", "decision": "monitor_pass", "reason": "missing"}
	passes := metric(t, "guard-inline", "pquantproxy_decisions_total", monitored)
	r := get(t, c, "https://guard-inline:9443/policy/orders", bearer(demo.str("id_token")))
	want(t, r, http.StatusOK)
	// PQ-IdP is set on allow only: here the IdP name comes from a token
	// nobody verified, so the app must not be told it.
	if e := r.echo(t); e.Headers["pq-monitor-reason"] != string(decision.Missing) || e.Headers["pq-idp"] != "" {
		t.Fatalf("unsigned demo token: monitor reason %q, IdP %q (want missing, none)", e.Headers["pq-monitor-reason"], e.Headers["pq-idp"])
	}
	if got := metric(t, "guard-inline", "pquantproxy_decisions_total", monitored); got != passes+1 {
		t.Fatalf("demo-native monitor passes went from %v to %v", passes, got)
	}
	before := metric(t, "guard-inline", "pquantproxy_decisions_total", map[string]string{"route": "policy", "idp": "demo-native", "decision": "allow", "reason": "ok_native"})
	r = get(t, c, "https://guard-inline:9443/policy/orders", bearer(demo.str("access_token")))
	want(t, r, http.StatusOK)
	if e := r.echo(t); e.Headers["pq-verified-by"] != decision.ByNative || e.Headers["pq-monitor-reason"] != "" {
		t.Fatalf("native token: verified by %q, monitor reason %q", e.Headers["pq-verified-by"], e.Headers["pq-monitor-reason"])
	}
	after := metric(t, "guard-inline", "pquantproxy_decisions_total", map[string]string{"route": "policy", "idp": "demo-native", "decision": "allow", "reason": "ok_native"})
	if after != before+1 {
		t.Fatalf("ok_native decisions went from %v to %v", before, after)
	}
}

// guardCoverage reads guard-inline's /coverage.
func guardCoverage(t *testing.T) *coverage.Report {
	t.Helper()
	r, err := coverage.Fetch(t.Context(), admins["guard-inline"], nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// execIn runs a command in a running service's container.
func execIn(t *testing.T, service string, args ...string) (string, error) {
	t.Helper()
	base := []string{"compose", "-p", "pquantproxy-it", "-f", filepath.Join(repoRoot, stackDir, "compose.yaml"),
		"--env-file", filepath.Join(repoRoot, stackDir, credentials), "exec", "-T", service}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", append(base, args...)...).CombinedOutput() //nolint:gosec // fixed test command
	return string(out), err
}

// 17.
func TestCoverageEndpoint(t *testing.T) {
	// Totals: /coverage counts every decision since the guard started, as
	// the decisions metric does.
	var total int64
	for _, row := range guardCoverage(t).Windows[coverage.WindowStart] {
		total += row.Total
	}
	if m := metric(t, "guard-inline", "pquantproxy_decisions_total", nil); int64(m) != total || total == 0 {
		t.Fatalf("/coverage total %d, decisions metric %v", total, m)
	}

	conf := "/it/config/guard-inline.yaml"
	if out, err := execIn(t, "guard-inline", "itsetup", "install", conf, conf+".before-coverage-test"); err != nil {
		t.Fatal(out)
	}
	t.Cleanup(func() {
		if out, err := execIn(t, "guard-inline", "itsetup", "install", conf+".before-coverage-test", conf); err != nil {
			t.Error(out)
		}
	})
	enforce := []string{"pquantproxy", "enforce", "-config", conf, "-idp", "demo-native", "-admin", "http://127.0.0.1:9090", "-replicas", "2"}
	out, err := execIn(t, "guard-inline", enforce...)
	if err == nil || !strings.Contains(out, "passed only because of monitor mode") {
		t.Fatalf("enforce should refuse while demo-native has monitor passes:\n%s", out)
	}

	demo := demoToken(t).str("id_token")
	c := newClient()
	reloads := metric(t, "guard-inline", "pquantproxy_config_reloads_total", map[string]string{"result": "ok"})
	if out, err := execIn(t, "guard-inline", append(enforce, "-force")...); err != nil {
		t.Fatalf("enforce -force: %v\n%s", err, out)
	}
	start := time.Now()
	// reload_interval is 2s; allow a few intervals for the file check.
	waitFor(t, "the guard to enforce demo-native", 10*time.Second, func() bool {
		return get(t, c, "https://guard-inline:9443/policy/orders", bearer(demo)).Status == http.StatusUnauthorized
	})
	t.Logf("enforce took effect after %s", time.Since(start).Round(100*time.Millisecond))
	if metric(t, "guard-inline", "pquantproxy_config_reloads_total", map[string]string{"result": "ok"}) <= reloads {
		t.Fatal("no successful reload was counted")
	}
	if out, err := execIn(t, "guard-inline", "pquantproxy", "monitor", "-config", conf, "-idp", "demo-native"); err != nil {
		t.Fatalf("monitor: %v\n%s", err, out)
	}
	waitFor(t, "the guard to monitor demo-native again", 10*time.Second, func() bool {
		return get(t, c, "https://guard-inline:9443/policy/orders", bearer(demo)).Status == http.StatusOK
	})
}

// decodeJSON is shared by the report test.
func decodeJSON(t *testing.T, s string, v any) {
	t.Helper()
	if err := json.Unmarshal([]byte(s), v); err != nil {
		t.Fatalf("%v: %.500s", err, s)
	}
}
