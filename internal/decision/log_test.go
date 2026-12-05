package decision

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 4, 8, 0, 0, 123e6, time.UTC)

func TestPolicyChangeLines(t *testing.T) {
	var b bytes.Buffer
	l := NewWriter(&b)
	l.now = func() time.Time { return t0 }
	l.PolicyChange("enforce-staff", "monitor", "enforce")
	l.PolicyChange("new-rule", "", "monitor")
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	want := `{"ts":"2026-12-04T08:00:00.123Z","type":"policy_change","rule":"enforce-staff","old_mode":"monitor","new_mode":"enforce"}
{"ts":"2026-12-04T08:00:00.123Z","type":"policy_change","rule":"new-rule","new_mode":"monitor"}
`
	if b.String() != want {
		t.Fatalf("got\n%s", b.String())
	}
}

func TestKeysetLoadedLine(t *testing.T) {
	var b bytes.Buffer
	l := NewWriter(&b)
	l.now = func() time.Time { return t0 }
	l.KeysetLoaded("corp", 7, t0.Add(-time.Hour), t0.Add(30*24*time.Hour), []string{"k1", "k2"}, "SLH-DSA-SHAKE-256s")
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	want := `{"ts":"2026-12-04T08:00:00.123Z","type":"keyset_loaded","idp":"corp","seq":7,"issued_at":"2026-12-04T07:00:00.123Z","expires_at":"2027-01-03T08:00:00.123Z","kids":["k1","k2"],"root_alg":"SLH-DSA-SHAKE-256s"}
`
	if b.String() != want {
		t.Fatalf("got\n%s", b.String())
	}
}

func TestDecisionLine(t *testing.T) {
	var b bytes.Buffer
	l := NewWriter(&b)
	l.Decision(Decision{Time: t0, RequestID: "9f3c", Route: "billing", IDP: "okta-staff", Protocol: "oidc", ClientID: "mobile-app",
		Subject: "alice", Outcome: Deny, Reason: Missing, VerifiedBy: ByNone, Rule: "enforce-staff", Mode: "enforce",
		Front: FrontGRPC, TLSGroup: "X25519MLKEM768"})
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	// The example line from the plan, exactly. No subject without a key.
	want := `{"ts":"2026-12-04T08:00:00.123Z","type":"decision","request_id":"9f3c","route":"billing","idp":"okta-staff","protocol":"oidc","client_id":"mobile-app","outcome":"deny","reason":"missing","verified_by":"none","rule":"enforce-staff","mode":"enforce","front":"authz_grpc","tls_group":"X25519MLKEM768"}` + "\n"
	if b.String() != want {
		t.Fatalf("got\n%s", b.String())
	}
}

func TestOpen(t *testing.T) {
	for _, p := range []string{"", "stdout", "stderr"} {
		l, err := Open(Options{Path: p})
		if err != nil || l.Close() != nil {
			t.Fatalf("%q: %v", p, err)
		}
	}
	p := filepath.Join(t.TempDir(), "logs", "d.jsonl")
	l, err := Open(Options{Path: p, SampleAllowed: 1})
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
	l.PolicyChange("late", "", "") // after close: dropped, no panic
	b, err := os.ReadFile(filepath.Clean(p))
	if err != nil {
		t.Fatal(err)
	}
	var e Line
	if err := json.Unmarshal(bytes.TrimSpace(b), &e); err != nil || e.Rule != "r" {
		t.Fatalf("%v %s", err, b)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Fatalf("log file mode %v, want 0600", fi.Mode().Perm())
	}
	if _, err := Open(Options{Path: "/dev/null/nope/d.jsonl"}); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("want an error: %v", err)
	}
	if _, err := Open(Options{SubjectKey: []byte("short")}); err == nil {
		t.Fatal("short subject key accepted")
	}
}

func TestRotation(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "d.jsonl")
	l, err := Open(Options{Path: p, MaxSize: 1000, MaxFiles: 2, SampleAllowed: 1})
	if err != nil {
		t.Fatal(err)
	}
	for range 100 { // about 130 bytes a line: 13 KB in all
		l.Decision(Decision{Time: t0, Outcome: Deny, Reason: Missing, Route: "r", Rule: "x", Mode: "enforce"})
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(p + "*")
	if len(files) != 3 { // d.jsonl, d.jsonl.1, d.jsonl.2
		t.Fatalf("%v", files)
	}
	for _, f := range files {
		fi, _ := os.Stat(f)
		if fi.Size() > 1000 || fi.Size() == 0 {
			t.Errorf("%s is %d bytes", f, fi.Size())
		}
		b, _ := os.ReadFile(filepath.Clean(f))
		for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			if !json.Valid([]byte(line)) {
				t.Fatalf("%s: broken line %q", f, line)
			}
		}
	}
	// Reopening appends to the existing file.
	before, _ := os.Stat(p)
	l, _ = Open(Options{Path: p, MaxSize: 1 << 20, MaxFiles: 2})
	l.PolicyChange("r", "", "monitor")
	_ = l.Close()
	if after, _ := os.Stat(p); after.Size() <= before.Size() {
		t.Fatal("reopen truncated the log")
	}
	// max_files 0: the old file is simply replaced.
	p0 := filepath.Join(dir, "zero.jsonl")
	l, _ = Open(Options{Path: p0, MaxSize: 300, MaxFiles: 0})
	for range 10 {
		l.PolicyChange("a-fairly-long-rule-name", "monitor", "enforce")
	}
	_ = l.Close()
	if files, _ := filepath.Glob(p0 + "*"); len(files) != 1 {
		t.Fatalf("%v", files)
	}
}

func TestSampling(t *testing.T) {
	var b bytes.Buffer
	l := start(&b, nil, Options{SampleAllowed: 0.25})
	n := 0
	l.rnd = func() float64 { n++; return float64(n%4) / 4 } // 0.25, 0.5, 0.75, 0, ...
	for range 400 {
		l.Decision(Decision{Outcome: Allow})
	}
	for range 10 {
		l.Decision(Decision{Outcome: Deny})
		l.Decision(Decision{Outcome: MonitorPass})
	}
	_ = l.Close()
	if a := strings.Count(b.String(), `"outcome":"allow"`); a != 100 {
		t.Fatalf("%d allowed lines, want 100", a)
	}
	if strings.Count(b.String(), `"outcome":"deny"`) != 10 || strings.Count(b.String(), `"outcome":"monitor_pass"`) != 10 {
		t.Fatal("denies and monitor passes must never be sampled")
	}
	var none bytes.Buffer
	l = start(&none, nil, Options{SampleAllowed: 0})
	l.Decision(Decision{Outcome: Allow})
	_ = l.Close()
	if none.Len() != 0 {
		t.Fatal("sample_allowed 0 wrote an allowed decision")
	}
}

// blockingWriter holds the writer goroutine until released.
type blockingWriter struct {
	release chan struct{}
	once    sync.Once
	mu      sync.Mutex
	b       bytes.Buffer
}

func (w *blockingWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { <-w.release })
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func TestDropOrder(t *testing.T) {
	w := &blockingWriter{release: make(chan struct{})}
	var mu sync.Mutex
	dropped := map[string]int{}
	l := start(w, nil, Options{SampleAllowed: 1, OnDrop: func(o string) { mu.Lock(); dropped[o]++; mu.Unlock() }})
	l.mu.Lock()
	l.cap = 4
	l.mu.Unlock()
	// The first line is taken by the writer, which then blocks on it.
	l.Decision(Decision{Outcome: Deny, RequestID: "first"})
	for {
		l.mu.Lock()
		empty := len(l.q) == 0
		l.mu.Unlock()
		if empty {
			break
		}
		time.Sleep(time.Millisecond)
	}
	for i := range 4 {
		l.Decision(Decision{Outcome: Allow, RequestID: "a" + string(rune('0'+i))})
	}
	l.Decision(Decision{Outcome: Allow, RequestID: "a-extra"})  // full: dropped
	l.Decision(Decision{Outcome: Deny, RequestID: "d1"})        // evicts a0
	l.Decision(Decision{Outcome: MonitorPass, RequestID: "m1"}) // evicts a1
	l.Decision(Decision{Outcome: Deny, RequestID: "d2"})        // evicts a2
	l.Decision(Decision{Outcome: Deny, RequestID: "d3"})        // evicts a3
	l.Decision(Decision{Outcome: MonitorPass, RequestID: "m2"}) // no allow left: dropped
	l.Decision(Decision{Outcome: Deny, RequestID: "d4"})        // never dropped
	l.PolicyChange("r", "monitor", "enforce")                   // never dropped
	close(w.release)
	_ = l.Close()
	out := w.b.String()
	for _, id := range []string{"first", "d1", "m1", "d2", "d3", "d4"} {
		if !strings.Contains(out, `"request_id":"`+id+`"`) {
			t.Errorf("%s missing", id)
		}
	}
	for _, id := range []string{"a0", "a1", "a2", "a3", "a-extra", "m2"} {
		if strings.Contains(out, `"request_id":"`+id+`"`) {
			t.Errorf("%s should have been dropped", id)
		}
	}
	if !strings.Contains(out, "policy_change") {
		t.Error("policy change dropped")
	}
	if dropped["allow"] != 5 || dropped["monitor_pass"] != 1 || dropped["deny"] != 0 {
		t.Fatalf("dropped %v", dropped)
	}
}

func TestRedaction(t *testing.T) {
	const planted = "eyJhbGciOiJSUzI1NiJ9.PLANTED-TOKEN-7f3a.c2ln"
	var b bytes.Buffer
	l := NewWriter(&b)
	l.Decision(Decision{Outcome: Allow, Subject: planted, Headers: map[string]string{"Authorization": "Bearer " + planted}, UserMessage: planted})
	var kb bytes.Buffer
	keyed := start(&kb, nil, Options{SampleAllowed: 1, SubjectKey: bytes.Repeat([]byte{7}, 32)})
	keyed.Decision(Decision{Outcome: Deny, Subject: planted, Headers: map[string]string{"x": planted}})
	_ = l.Close()
	_ = keyed.Close()
	all := b.String() + kb.String()
	if strings.Contains(all, "PLANTED") {
		t.Fatalf("token leaked into the log:\n%s", all)
	}
	if strings.Count(all, `"subject":"hmac-sha256:`) != 1 {
		t.Fatalf("keyed subject not hashed:\n%s", all)
	}
	if keyed.Subject("") != "" || l.Subject("x") != "" {
		t.Fatal("subject without key or value")
	}
	first, again := keyed.Subject("alice"), keyed.Subject("alice")
	if first == keyed.Subject("bob") || first != again {
		t.Fatal("hmac not stable")
	}
}

func TestReadSubjectKey(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "k")
	_ = os.WriteFile(good, append(bytes.Repeat([]byte("k"), 32), '\n'), 0o600)
	if k, err := ReadSubjectKey(good); err != nil || len(k) != 32 {
		t.Fatal(err, len(k))
	}
	short := filepath.Join(dir, "s")
	_ = os.WriteFile(short, []byte("short\n"), 0o600)
	if _, err := ReadSubjectKey(short); err == nil || !strings.Contains(err.Error(), "at least 32") {
		t.Fatal(err)
	}
	if _, err := ReadSubjectKey(filepath.Join(dir, "none")); err == nil {
		t.Fatal("missing file accepted")
	}
}
