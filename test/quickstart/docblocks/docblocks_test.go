package docblocks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExtract(t *testing.T) {
	page := filepath.Join(t.TempDir(), "p.md")
	body := "intro\n```bash {data-test=\"quickstart\"}\necho one\necho two\n```\n\n```bash\nnot tested\n```\n```sh {data-test=\"other\"}\nno\n```\n```bash {data-test=\"quickstart\"}\necho three\n```\n"
	if err := os.WriteFile(page, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := Extract(page, "quickstart")
	if err != nil || len(got) != 2 || got[0] != "echo one\necho two\n" || got[1] != "echo three\n" {
		t.Fatalf("%q %v", got, err)
	}
	if err := os.WriteFile(page, []byte("```bash {data-test=\"quickstart\"}\necho\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Extract(page, "quickstart"); err == nil || !strings.Contains(err.Error(), "not closed") {
		t.Fatalf("unclosed block: %v", err)
	}
	if _, err := Extract(filepath.Join(t.TempDir(), "none.md"), "quickstart"); err == nil {
		t.Fatal("missing file accepted")
	}
}

// The quickstart page has runnable blocks, and they use the stack that is
// in the repository.
func TestQuickstartPage(t *testing.T) {
	blocks, err := Extract("../../../site/content/docs/quickstart/_index.md", "quickstart")
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) < 2 {
		t.Fatalf("the quickstart page has %d tested blocks, want at least 2 (run and clean up)", len(blocks))
	}
	all := strings.Join(blocks, "")
	for _, want := range []string{"deploy/compose/quickstart/compose.yaml run --build --rm client", "down -v"} {
		if !strings.Contains(all, want) {
			t.Errorf("tested blocks lack %q:\n%s", want, all)
		}
	}
	if _, err := os.Stat("../../../deploy/compose/quickstart/compose.yaml"); err != nil {
		t.Fatal(err)
	}
}
