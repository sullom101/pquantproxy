package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/cli"
)

func TestReportCLI(t *testing.T) {
	reportNow = func() time.Time { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) }
	t.Cleanup(func() { reportNow = time.Now })
	cfg := setupModeDir(t, readGuardFixture(t))
	logs := "../../internal/report/testdata/decisions*.jsonl"
	edge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"config_hash": "x", "signer": map[string]string{"backend": "aws-kms", "kid": "kms-1", "algorithm": "ML-DSA-65"}})
	}))
	defer edge.Close()

	dir := t.TempDir()
	for _, f := range []string{"report.md", "report.html", "report.json"} {
		out := filepath.Join(dir, f)
		code, stdout, errOut := runCLI(t, nil, "report", "-logs", logs, "-config", cfg, "-out", out, "-status", edge.URL)
		if code != cli.OK || !strings.Contains(stdout, "Wrote the evidence report") {
			t.Fatalf("%s: exit %d %s%s", f, code, stdout, errOut)
		}
		b, err := os.ReadFile(out) //nolint:gosec // test temp file
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), "aws-kms") || strings.Contains(string(b), "alice@example.com") {
			t.Errorf("%s: signer missing or subject leaked", f)
		}
	}
	// Markdown to the terminal; the period is the 30 days before now.
	code, stdout, _ := runCLI(t, nil, "report", "-logs", logs, "-config", cfg)
	if code != cli.OK || !strings.Contains(stdout, "## 8. Method and limits") || !strings.Contains(stdout, "2026-11-01 to 2026-11-30") {
		t.Errorf("stdout: %d %s", code, stdout)
	}

	key := filepath.Join(dir, "subject.key")
	_ = os.WriteFile(key, []byte(strings.Repeat("k", 40)), 0o600)
	if code, stdout, _ = runCLI(t, nil, "report", "-logs", logs, "-config", cfg, "-include-subjects", "-subject-key", key); code != cli.OK || !strings.Contains(stdout, "hmac:") || strings.Contains(stdout, "svc-batch") {
		t.Errorf("subjects: %d", code)
	}

	for _, c := range []struct {
		args []string
		code int
	}{
		{[]string{"report"}, cli.Usage},
		{[]string{"report", "-logs", logs, "-since", "soon"}, cli.Usage},
		{[]string{"report", "-logs", logs, "-format", "pdf"}, cli.Usage},
		{[]string{"report", "-logs", logs, "-include-subjects"}, cli.Usage},
		{[]string{"report", "-logs", filepath.Join(dir, "none*.jsonl"), "-config", cfg}, cli.Problem},
		{[]string{"report", "-logs", logs, "-config", filepath.Join(dir, "missing.yaml")}, cli.Problem},
	} {
		if code, _, errOut := runCLI(t, nil, c.args...); code != c.code {
			t.Errorf("%v: exit %d %s", c.args, code, errOut)
		}
	}
	if d, err := parseSince("72h"); err != nil || d != 72*time.Hour {
		t.Errorf("72h: %v %v", d, err)
	}
	if _, err := parseSince("0d"); err == nil {
		t.Error("0d accepted")
	}
}
