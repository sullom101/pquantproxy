package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/cli"
	"github.com/sullom101/pquantproxy/internal/coverage"
	"github.com/sullom101/pquantproxy/internal/decision"
)

// fakeGuard serves the coverage of the given decisions at /coverage. The
// guard started two days before it saw them, so it has a full day of
// history.
func fakeGuard(t *testing.T, ds ...decision.Decision) string {
	t.Helper()
	return guardUp(t, 48*time.Hour, ds...)
}

// guardUp is fakeGuard for a guard that started up ago.
func guardUp(t *testing.T, up time.Duration, ds ...decision.Decision) string {
	t.Helper()
	at := time.Date(2026, 12, 5, 9, 0, 0, 0, time.UTC)
	now := at.Add(-up)
	c := coverage.NewCounter(func() time.Time { return now })
	now = at
	for _, d := range ds {
		c.Add(d)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/coverage" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(c.Report())
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func many(n int, d decision.Decision) []decision.Decision {
	out := make([]decision.Decision, n)
	for i := range out {
		out[i] = d
	}
	return out
}

func TestCoverageCLI(t *testing.T) {
	signed := func(idp, route, client string) decision.Decision {
		return decision.Decision{IDP: idp, Route: route, Protocol: "oidc", ClientID: client, Outcome: decision.Allow, Reason: decision.OKCountersig}
	}
	unsigned := decision.Decision{IDP: "corp", Route: "billing", Protocol: "oidc", ClientID: "nightly-batch", Outcome: decision.MonitorPass, Reason: decision.Missing}
	saml := decision.Decision{IDP: "corp", Route: "portal", Protocol: "saml", ClientID: "portal-sp", Outcome: decision.Allow, Reason: decision.OKCountersig}
	denied := decision.Decision{IDP: "okta", Route: "admin", Protocol: "oidc", ClientID: "ops", Outcome: decision.Deny, Reason: decision.BadSignature}

	g1 := fakeGuard(t, append(append(many(70, signed("corp", "billing", "web")), many(3, unsigned)...), many(60, saml)...)...)
	g2 := fakeGuard(t, append(append(many(70, signed("corp", "billing", "web")), many(50, saml)...), append(many(30, signed("okta", "admin", "ops")), denied)...)...)

	code, out, errOut := runCLI(t, nil, "coverage", "-admin", g1+","+g2)
	if code != cli.OK {
		t.Fatalf("exit %d: %s%s", code, out, errOut)
	}
	r := strings.NewReplacer(g1, "<guard-1>", g2, "<guard-2>")
	golden(t, "testdata/coverage/two-guards.golden", r.Replace(out))

	clean := fakeGuard(t, many(150, signed("corp", "billing", "web"))...)
	code, out, _ = runCLI(t, nil, "coverage", "-admin", clean, "-window", "1h")
	if code != cli.OK {
		t.Fatalf("exit %d", code)
	}
	golden(t, "testdata/coverage/ready.golden", strings.ReplaceAll(out, clean, "<guard>"))

	empty := fakeGuard(t)
	if _, out, _ = runCLI(t, nil, "coverage", "-admin", empty); !strings.Contains(out, "No requests were checked in this window yet.") {
		t.Errorf("empty: %s", out)
	}

	code, out, _ = runCLI(t, nil, "coverage", "-admin", clean, "-json")
	var m coverage.Report
	if code != cli.OK || json.Unmarshal([]byte(out), &m) != nil || m.Windows[coverage.Window24h][0].Total != 150 {
		t.Errorf("json: %d %s", code, out)
	}

	// One guard down: show what the others report, exit 1.
	code, out, errOut = runCLI(t, nil, "coverage", "-admin", clean+",http://127.0.0.1:1")
	if code != cli.Problem || !strings.Contains(errOut, "Could not read coverage from http://127.0.0.1:1") || !strings.Contains(out, "from 1 guard") {
		t.Errorf("one down: %d %s %s", code, out, errOut)
	}
	if code, _, _ = runCLI(t, nil, "coverage", "-admin", "http://127.0.0.1:1"); code != cli.Problem {
		t.Errorf("all down: exit %d", code)
	}
	for _, args := range [][]string{{"coverage"}, {"coverage", "-admin", clean, "-window", "7d"}} {
		if code, _, _ = runCLI(t, nil, args...); code != cli.Usage {
			t.Errorf("%v: exit %d", args, code)
		}
	}
}
