//go:build integration

package integration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/coverage"
	"github.com/sullom101/pquantproxy/internal/report"
)

// collectLogs copies the decision logs out of the stack's volume.
func collectLogs(t *testing.T, dir string) []string {
	t.Helper()
	// docker compose cp does not create the destination folder.
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	var files []string
	for _, svc := range []string{"guard-inline", "guard-authz-1", "guard-authz-2", "edge", "egress"} {
		dst := filepath.Join(dir, svc+".jsonl")
		compose(t, "cp", svc+":/it/logs/"+svc+".jsonl", dst)
		files = append(files, dst)
	}
	return files
}

// secretParts are the pieces of a token that must never be logged: the
// whole token and, for JWTs and countersignatures, the signature.
func secretParts(tok string) []string {
	out := []string{tok}
	if i := strings.LastIndexByte(tok, '.'); i >= 0 && len(tok)-i > 20 {
		out = append(out, tok[i+1:])
	}
	return out
}

// 16. Runs last (file z_): the report built from guard-inline's decision
// log must count, per IdP, what the guard counted while the tests ran.
func TestDecisionLogAndReport(t *testing.T) {
	dir := t.TempDir()
	// The guard's config, with /it/ pointing at the run folder on the host.
	b, err := os.ReadFile(filepath.Join(runDir, "config", "guard-inline.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(dir, "guard-inline.yaml")
	if err := os.WriteFile(conf, []byte(strings.ReplaceAll(string(b), "/it/", runDir+"/")), 0o600); err != nil { //nolint:gosec // test temp folder
		t.Fatal(err)
	}

	want := map[string]int64{}
	for _, row := range guardCoverage(t).Windows[coverage.WindowStart] {
		want[row.IDP] += row.Total - row.Off
	}
	for _, idp := range []string{"keycloak", "keycloak-vault", "demo-native", "scim-egress"} {
		if want[idp] == 0 {
			t.Errorf("guard-inline counted no requests for %s; earlier tests should have sent some", idp)
		}
	}

	var rep report.Report
	var files []string
	var out string
	// Lines are written in the background; give the last ones a moment.
	waitFor(t, "the report to match the guard's counts", 20*time.Second, func() bool {
		files = collectLogs(t, filepath.Join(dir, "logs"))
		out, err = pquantproxyCLI(t, nil, "report", "-logs", files[0], "-config", conf, "-since", "1d", "-format", "json")
		if err != nil {
			t.Fatalf("report: %v\n%s", err, out)
		}
		rep = report.Report{}
		decodeJSON(t, out, &rep)
		got := map[string]int64{}
		for _, row := range rep.Coverage {
			got[row.IDP] += row.Checked
		}
		for idp, n := range want {
			if got[idp] != n {
				t.Logf("IdP %s: report %d, guard %d", idp, got[idp], n)
				return false
			}
		}
		return len(got) == len(want)
	})

	tokensMu.Lock()
	defer tokensMu.Unlock()
	if len(tokens) == 0 {
		t.Fatal("no tokens were recorded")
	}
	texts := map[string]string{"report": out}
	for _, f := range files {
		b, err := os.ReadFile(f) //nolint:gosec // log files this test just copied
		if err != nil {
			t.Fatal(err)
		}
		texts[filepath.Base(f)] = string(b)
	}
	for name, text := range texts {
		for _, tok := range tokens {
			for _, p := range secretParts(tok) {
				if strings.Contains(text, p) {
					t.Errorf("%s contains token text %.12s...", name, p)
				}
			}
		}
	}
}
