package metrics

import (
	"bytes"
	"flag"
	"math"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

var update = flag.Bool("update", os.Getenv("UPDATE_GOLDEN") == "1", "rewrite golden files")

func golden(t *testing.T, name, got string) {
	t.Helper()
	p := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(p, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(filepath.Clean(p))
	if err != nil {
		t.Fatalf("%v (run with UPDATE_GOLDEN=1)", err)
	}
	if got != string(want) {
		t.Errorf("output changed:\n--- got\n%s--- want\n%s", got, want)
	}
}

func TestExpositionGolden(t *testing.T) {
	r := NewRegistry()
	c := r.NewCounter("test_requests_total", "Requests seen.", []string{"route", "code"})
	g := r.NewGauge("test_temperature", "A gauge with \\ and\nnewline in help.", nil)
	h := r.NewHistogram("test_seconds", "Latency.", []string{"front"}, Buckets(0.1, 1))
	r.NewCounter("test_unused_total", "Never touched.", []string{"x"})
	c.Inc("billing", "200")
	c.Add(2, "billing", "200")
	c.Inc("hr", "401")
	c.Inc(`we"ird\`+"\n", "500")
	c.Add(-5, "hr", "401") // ignored: counters only go up
	g.Set(21.5)
	g.Add(-0.5)
	h.Observe(0.05, "authz_grpc")
	h.Observe(0.5, "authz_grpc")
	h.Observe(3, "authz_grpc")
	var b bytes.Buffer
	if err := r.Write(&b); err != nil {
		t.Fatal(err)
	}
	golden(t, "exposition.golden", b.String())
	if c.Value("billing", "200") != 3 || g.Value() != 21 || h.Count("authz_grpc") != 3 {
		t.Fatal("values")
	}
}

func TestPQuantProxySetGolden(t *testing.T) {
	s := NewSet(NewRegistry())
	s.Decisions.Inc("billing", "okta-staff", "oidc", "deny", "missing", "none")
	s.Decisions.Inc("billing", "okta-staff", "oidc", "allow", "ok_countersig", "countersig")
	s.ConfigReloads.Inc("ok")
	s.BuildInfo.Set(1, "0.3.0", "abc123", "go1.27.4", "false")
	s.PolicyMode.Set(1, "enforce-staff", "enforce")
	var b bytes.Buffer
	if err := s.Registry.Write(&b); err != nil {
		t.Fatal(err)
	}
	golden(t, "pquantproxy.golden", b.String())
	promtool(t, b.Bytes())
}

func TestOverflowFoldsIntoOther(t *testing.T) {
	r := NewRegistry()
	c := r.NewCounter("test_clients_total", "Per client.", []string{"client_id", "decision"}, MaxSeries(3))
	for _, id := range []string{"a", "b", "c", "d", "e"} {
		c.Inc(id, "allow")
	}
	c.Inc("a", "allow") // existing series still counts
	if c.Value("a", "allow") != 2 {
		t.Fatalf("a = %v", c.Value("a", "allow"))
	}
	if c.Value(Other, Other) != 2 {
		t.Fatalf("other = %v", c.Value(Other, Other))
	}
	var b bytes.Buffer
	_ = r.Write(&b)
	out := b.String()
	if !strings.Contains(out, `pquantproxy_metrics_label_overflow_total{metric="test_clients_total"} 2`) {
		t.Fatalf("overflow not counted:\n%s", out)
	}
	if strings.Contains(out, `client_id="d"`) || strings.Contains(out, `client_id="e"`) {
		t.Fatalf("values past the cap leaked:\n%s", out)
	}
}

func TestConcurrentUse(t *testing.T) {
	r := NewRegistry()
	c := r.NewCounter("test_total", "x", []string{"k"})
	h := r.NewHistogram("test_h", "x", nil)
	var wg sync.WaitGroup
	keys := []string{"a", "b", "c", "d", "e", "f", "g", "h"}
	for _, k := range keys {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 1000 {
				c.Inc(k)
				h.Observe(0.01)
			}
			_ = r.Write(&bytes.Buffer{})
		}()
	}
	wg.Wait()
	total := 0.0
	for _, k := range keys {
		total += c.Value(k)
	}
	if total != 8000 || h.Count() != 8000 {
		t.Fatalf("total = %v, count = %d", total, h.Count())
	}
}

func TestHandlerAndMisuse(t *testing.T) {
	r := NewRegistry()
	r.NewGauge("test_g", "x", nil).Set(1)
	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), "GET", "/metrics", nil))
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain; version=0.0.4") {
		t.Fatalf("content type %q", ct)
	}
	if !strings.Contains(rec.Body.String(), "test_g 1\n") {
		t.Fatal(rec.Body.String())
	}
	g := r.NewGauge("test_reset", "x", []string{"a"})
	g.Set(1, "x")
	g.Reset()
	var b bytes.Buffer
	_ = r.Write(&b)
	if strings.Contains(b.String(), `test_reset{a="x"}`) {
		t.Fatal("reset gauge still shows the old series")
	}
	for name, fn := range map[string]func(){
		"duplicate":   func() { r.NewGauge("test_g", "x", nil) },
		"label count": func() { g.Set(1) },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: want a panic", name)
				}
			}()
			fn()
		}()
	}
	for v, want := range map[float64]string{math.Inf(1): "+Inf", math.Inf(-1): "-Inf", math.NaN(): "NaN", 0.25: "0.25"} {
		if got := formatFloat(v); got != want {
			t.Errorf("formatFloat(%v) = %q", v, got)
		}
	}
}

func TestBuildInfo(t *testing.T) {
	s := NewSet(NewRegistry())
	s.SetBuildInfo("1.2.3", "deadbeef")
	var b bytes.Buffer
	_ = s.Registry.Write(&b)
	if !strings.Contains(b.String(), `pquantproxy_build_info{version="1.2.3",commit="deadbeef"`) {
		t.Fatal(b.String())
	}
}

// promtool checks the output when it is installed; it is optional.
func promtool(t *testing.T, out []byte) {
	t.Helper()
	path, err := exec.LookPath("promtool")
	if err != nil {
		t.Log("promtool not installed; skipping its check")
		return
	}
	cmd := exec.CommandContext(t.Context(), path, "check", "metrics") //nolint:gosec // path comes from LookPath of a fixed tool name
	cmd.Stdin = bytes.NewReader(out)
	if msg, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("promtool: %v\n%s", err, msg)
	}
}
