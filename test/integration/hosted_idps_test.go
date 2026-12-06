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

// TestHostedIdPs runs the hosted-IdP demo page's commands verbatim (fenced
// blocks tagged {data-test="hosted-idps"}): an Okta-style and an
// Auth0-style tenant, an edge in front of each, and a guard. It uses its own
// compose project and always cleans up.
func TestHostedIdPs(t *testing.T) {
	blocks, err := docblocks.Extract("../../site/content/docs/quickstart/hosted-idps.md", "hosted-idps")
	if err != nil || len(blocks) == 0 {
		t.Fatalf("no tested blocks on the hosted-IdP page: %v", err)
	}
	t.Cleanup(func() {
		_ = exec.Command("docker", "compose", "-f", "deploy/compose/hosted-idps/compose.yaml", "down", "-v").Run() //nolint:noctx // cleanup after the context is gone
	})
	var out strings.Builder
	for i, b := range blocks {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
		cmd := exec.CommandContext(ctx, "bash", "-euo", "pipefail", "-c", b) //nolint:gosec // runs the commands printed on our own demo page, which is the point of the test
		cmd.Dir = "../.."
		got, err := cmd.CombinedOutput()
		cancel()
		out.Write(got)
		if err != nil {
			t.Fatalf("hosted-IdP block %d failed: %v\n--- block\n%s--- output\n%s", i+1, err, b, got)
		}
	}
	for _, want := range []string{
		`200 PASSED, LOGGED: monitor mode, reason "missing"`,
		"200 ALLOWED: post-quantum countersignature checked",
		`401 BLOCKED: reason "missing"`,
		"hostedwalk: done",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("hosted-IdP output lacks %q:\n%s", want, out.String())
		}
	}
}
