package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sullom101/pquantproxy/internal/cli"
)

func TestGenDocsCLI(t *testing.T) {
	out := filepath.Join(t.TempDir(), "cli.md")
	if code, _, errOut := runCLI(t, nil, "gen-docs", "-out", out, "-check"); code != cli.Problem || !strings.Contains(errOut, "out of date") {
		t.Fatalf("-check on a missing file: exit %d\n%s", code, errOut)
	}
	if code, stdout, errOut := runCLI(t, nil, "gen-docs", "-out", out); code != cli.OK || !strings.Contains(stdout, "wrote") {
		t.Fatalf("exit %d\n%s", code, errOut)
	}
	b, err := os.ReadFile(filepath.Clean(out))
	if err != nil {
		t.Fatal(err)
	}
	page := string(b)
	for _, want := range []string{"title: \"CLI reference\"", "## pquantproxy scan\n", "## pquantproxy keys rotate\n", "Usage:\n  pquantproxy report"} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	for _, hidden := range []string{"## pquantproxy probe", "## pquantproxy gen-docs"} {
		if strings.Contains(page, hidden) {
			t.Errorf("page shows hidden command %q", hidden)
		}
	}
	if code, _, errOut := runCLI(t, nil, "gen-docs", "-out", out, "-check"); code != cli.OK {
		t.Fatalf("-check right after writing: exit %d\n%s", code, errOut)
	}
	if code, _, _ := runCLI(t, nil, "gen-docs", "-out", filepath.Join(t.TempDir(), "no", "such", "dir", "cli.md")); code != cli.Problem {
		t.Fatalf("writing into a missing folder: exit %d", code)
	}
	// The committed page is current.
	if code, _, errOut := runCLI(t, nil, "gen-docs", "-out", "../../site/content/docs/reference/cli.md", "-check"); code != cli.OK {
		t.Fatalf("site/content/docs/reference/cli.md is stale (run make docs-gen): %s", errOut)
	}
}
