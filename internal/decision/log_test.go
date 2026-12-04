package decision

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPolicyChangeLines(t *testing.T) {
	var b bytes.Buffer
	l := NewWriter(&b)
	l.now = func() time.Time { return time.Date(2026, 12, 4, 8, 0, 0, 0, time.UTC) }
	l.PolicyChange("enforce-staff", "monitor", "enforce")
	l.PolicyChange("new-rule", "", "monitor")
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	want := `{"ts":"2026-12-04T08:00:00Z","type":"policy_change","rule":"enforce-staff","old_mode":"monitor","new_mode":"enforce"}
{"ts":"2026-12-04T08:00:00Z","type":"policy_change","rule":"new-rule","new_mode":"monitor"}
`
	if b.String() != want {
		t.Fatalf("got\n%s", b.String())
	}
}

func TestOpen(t *testing.T) {
	for _, p := range []string{"", "stdout", "stderr"} {
		l, err := Open(p)
		if err != nil || l.Close() != nil {
			t.Fatalf("%q: %v", p, err)
		}
	}
	p := filepath.Join(t.TempDir(), "logs", "d.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	l.PolicyChange("r", "off", "enforce")
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil { // closing twice is harmless
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Clean(p))
	if err != nil {
		t.Fatal(err)
	}
	var e Event
	if err := json.Unmarshal(bytes.TrimSpace(b), &e); err != nil || e.Rule != "r" {
		t.Fatalf("%v %s", err, b)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Fatalf("log file mode %v, want 0600", fi.Mode().Perm())
	}
	if _, err := Open("/dev/null/nope/d.jsonl"); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("want an error: %v", err)
	}
}
