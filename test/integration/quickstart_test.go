//go:build integration

package integration

import (
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/test/quickstart/docblocks"
)

// TestQuickstart runs the quickstart page's commands verbatim (fenced
// blocks tagged {data-test="quickstart"}) from the repository root, so the
// page always works as written. It uses its own compose project, apart
// from the integration stack, and always cleans up.
func TestQuickstart(t *testing.T) {
	blocks, err := docblocks.Extract("../../site/content/docs/quickstart/_index.md", "quickstart")
	if err != nil || len(blocks) == 0 {
		t.Fatalf("no tested blocks on the quickstart page: %v", err)
	}
	t.Cleanup(func() {
		_ = exec.Command("docker", "compose", "-f", "deploy/compose/quickstart/compose.yaml", "down", "-v").Run() //nolint:noctx // cleanup after the context is gone
	})
	var out strings.Builder
	for i, b := range blocks {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
		cmd := exec.CommandContext(ctx, "bash", "-euo", "pipefail", "-c", b) //nolint:gosec // runs the commands printed on our own quickstart page, which is the point of the test
		cmd.Dir = "../.."
		got, err := cmd.CombinedOutput()
		cancel()
		out.Write(got)
		if err != nil {
			t.Fatalf("quickstart block %d failed: %v\n--- block\n%s--- output\n%s", i+1, err, b, got)
		}
	}
	for _, want := range []string{"ALLOWED  200", "BLOCKED  401", "PASSED (monitor)  200", "quickstart: done"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("quickstart output lacks %q:\n%s", want, out.String())
		}
	}
}
