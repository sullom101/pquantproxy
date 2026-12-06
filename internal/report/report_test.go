package report

import (
	"compress/gzip"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/config"
	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/keys/local"
)

var update = flag.Bool("update", os.Getenv("UPDATE_GOLDEN") == "1", "rewrite golden files")

const guardYAML = `version: 2
authz:
  http_listen: 127.0.0.1:8080
idps:
  - name: corp
    countersigned_by:
      keys_dir: pub
routes:
  - name: billing
    role: guard
    front: authz
    match: {path_prefix: /billing}
    mode: monitor
  - name: portal
    role: guard
    front: authz
    match: {path_prefix: /portal}
  - name: health
    role: guard
    front: authz
    match: {path_prefix: /healthz}
policy:
  default:
    mode: monitor
  rules:
    - name: corp-saml
      match: {idp: corp, protocol: saml}
      mode: enforce
    - name: health-off
      match: {route: health}
      mode: off
`

// fixture returns options over the committed logs (the second one
// gzipped) and a config that loads.
func fixture(t *testing.T) Options {
	t.Helper()
	td := t.TempDir()
	if _, err := local.Generate(filepath.Join(td, "keys"), keys.MLDSA65); err != nil {
		t.Fatal(err)
	}
	if _, err := local.ExportPublic(filepath.Join(td, "keys"), filepath.Join(td, "pub")); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(td, "pquantproxy.yaml")
	if err := os.WriteFile(cfgPath, []byte(guardYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	day3, err := os.ReadFile("testdata/decisions-day3.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	gzPath := filepath.Join(td, "decisions.jsonl.1.gz")
	f, err := os.Create(gzPath) //nolint:gosec // test temp file
	if err != nil {
		t.Fatal(err)
	}
	zw := gzip.NewWriter(f)
	_, _ = zw.Write(day3)
	_ = zw.Close()
	_ = f.Close()
	return Options{
		Logs: []string{"testdata/decisions.jsonl", gzPath}, Config: cfg,
		From: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), To: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		Generated: time.Date(2026, 12, 5, 6, 0, 0, 0, time.UTC),
	}
}

var hashRE = regexp.MustCompile(`[0-9a-f]{64}|sha256:[0-9a-f]+`)

func normalize(o Options, s string) string {
	s = strings.ReplaceAll(s, o.Config.File, "<config>")
	return hashRE.ReplaceAllString(s, "<hash>")
}

func goldenFile(t *testing.T, path, got string) {
	t.Helper()
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != got {
		t.Errorf("%s changed (UPDATE_GOLDEN=1 rewrites it):\n%s", path, got)
	}
}

// secrets are values in the fixture logs that must never reach a report.
var secrets = []string{"alice@example.com", "bob@example.com", "mallory@example.com", "svc-batch", "req-", "subject"}

func TestMarkdownGolden(t *testing.T) {
	o := fixture(t)
	r, err := Build(o)
	if err != nil {
		t.Fatal(err)
	}
	md := normalize(o, string(r.Markdown()))
	goldenFile(t, "testdata/report.md.golden", md)
	for _, s := range secrets {
		if strings.Contains(md, s) {
			t.Errorf("report contains %q", s)
		}
	}
	if r.Lines != 24 || r.BadLines != 1 {
		t.Errorf("lines %d, skipped %d", r.Lines, r.BadLines)
	}
}

func TestNumbers(t *testing.T) {
	r, err := Build(fixture(t))
	if err != nil {
		t.Fatal(err)
	}
	var oidc, saml CoverageRow
	for _, c := range r.Coverage {
		switch {
		case c.IDP == "corp" && c.Protocol == "oidc":
			oidc = c
		case c.IDP == "corp" && c.Protocol == "saml":
			saml = c
		}
	}
	if oidc.Checked != 18 || oidc.PQ != 16 || oidc.MonitorPass != 2 || oidc.Countersig != 16 {
		t.Errorf("oidc %+v", oidc)
	}
	if saml.Checked != 2 || saml.PQ != 1 || saml.Denied != 1 || saml.Native != 1 || saml.Share != 0.5 {
		t.Errorf("saml %+v", saml)
	}
	if len(r.Keysets) != 2 || r.NextExpiry[0].Seq != 5 {
		t.Errorf("keysets %+v %+v", r.Keysets, r.NextExpiry)
	}
	for _, e := range r.Enforcement {
		if e.Rule == "corp-saml" && e.Since != "2026-11-02T12:00:00Z" {
			t.Errorf("enforced since %q", e.Since)
		}
	}
	if r.Remaining[0].Client != "nightly-batch" || r.Remaining[0].Unsigned != 2 {
		t.Errorf("remaining %+v", r.Remaining)
	}
	if r.Inventory.TLSPQShare != 16.0/18.0 {
		t.Errorf("tls share %v", r.Inventory.TLSPQShare)
	}
}

func TestSubjectsOnlyAsHMAC(t *testing.T) {
	o := fixture(t)
	o.SubjectKey = []byte("0123456789abcdef0123456789abcdef")
	r, err := Build(o)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Subjects) != 1 || !strings.HasPrefix(r.Subjects[0].Name, "hmac:") || r.Subjects[0].Count != 2 {
		t.Fatalf("subjects %+v", r.Subjects)
	}
	j, _ := r.JSON()
	md := r.Markdown()
	h, _ := r.HTML()
	for _, out := range []string{string(j), string(md), string(h)} {
		for _, s := range []string{"alice@example.com", "svc-batch", "req-"} {
			if strings.Contains(out, s) {
				t.Errorf("output contains %q", s)
			}
		}
		if !strings.Contains(out, r.Subjects[0].Name) {
			t.Error("HMAC subject missing")
		}
	}
	// Without a key, no subject section at all.
	r2, _ := Build(fixture(t))
	if r2.Subjects != nil {
		t.Error("subjects without a key")
	}
}

var (
	tagRE  = regexp.MustCompile(`<(/?)([a-zA-Z][a-zA-Z0-9]*)([^>]*)>`)
	voidEl = map[string]bool{"meta": true, "br": true, "hr": true, "img": true, "link": true, "input": true}
)

// TestHTMLWellFormed parses the page: one doctype, every element closed in
// order, no scripts, and nothing loaded from elsewhere.
func TestHTMLWellFormed(t *testing.T) {
	o := fixture(t)
	r, err := Build(o)
	if err != nil {
		t.Fatal(err)
	}
	b, err := r.HTML()
	if err != nil {
		t.Fatal(err)
	}
	page := string(b)
	if !strings.HasPrefix(page, "<!DOCTYPE html>\n<html lang=\"en\">") {
		t.Fatal("no doctype")
	}
	var stack []string
	for _, m := range tagRE.FindAllStringSubmatch(page, -1) {
		name := strings.ToLower(m[2])
		switch {
		case voidEl[name]:
		case m[1] == "":
			stack = append(stack, name)
		default:
			if len(stack) == 0 || stack[len(stack)-1] != name {
				t.Fatalf("</%s> does not close %v", name, stack)
			}
			stack = stack[:len(stack)-1]
		}
		if name == "script" || name == "iframe" || strings.Contains(m[3], "src=") || strings.Contains(m[3], "href=") {
			t.Errorf("external or active content: %s", m[0])
		}
	}
	if len(stack) != 0 {
		t.Fatalf("unclosed: %v", stack)
	}
	// Text is escaped: no raw "<" inside cells from the data.
	if strings.Contains(page, "<config>") || !strings.Contains(page, "nightly-batch") {
		t.Error("escaping or content")
	}
	for _, s := range secrets {
		if strings.Contains(page, s) {
			t.Errorf("page contains %q", s)
		}
	}
	var doc map[string]any
	j, _ := r.JSON()
	if err := json.Unmarshal(j, &doc); err != nil || doc["questionnaire_mapping"] == nil {
		t.Errorf("json: %v", err)
	}
}

func TestMappingCoversSections(t *testing.T) {
	m, err := LoadMapping()
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Themes) < 7 || !strings.Contains(m.Source, "November 2026") {
		t.Fatalf("%+v", m)
	}
	for _, th := range m.Themes {
		if th.Theme == "" || th.Evidence == "" || len(th.Sections) == 0 {
			t.Errorf("incomplete theme %+v", th)
		}
		for _, n := range th.Sections {
			if n < 1 || n > 8 {
				t.Errorf("%s: no section %d", th.Theme, n)
			}
		}
	}
}

func TestCNSA2Findings(t *testing.T) {
	r := &Report{Profile: "cnsa2", Inventory: Inventory{Algorithms: []Count{{"ML-DSA-65", 3}}, TLSGroups: []Count{{"X25519MLKEM768", 2}, {"SecP384r1MLKEM1024", 5}}}}
	f := cnsa2(r)
	if len(f) != 2 || !strings.Contains(f[0], "ML-DSA-65") || !strings.Contains(f[1], "X25519MLKEM768") {
		t.Errorf("%q", f)
	}
	r = &Report{Profile: "cnsa2", Inventory: Inventory{Algorithms: []Count{{"ML-DSA-87", 3}}}}
	if f := cnsa2(r); len(f) != 1 || !strings.Contains(f[0], "every algorithm") {
		t.Errorf("%q", f)
	}
}
