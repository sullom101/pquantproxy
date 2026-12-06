// Package mdlinks checks the relative links in the Markdown files people
// read on GitHub (README, CHANGELOG, deploy/, the chart README...): every
// linked file exists, and every #anchor into a Markdown file names one of
// its headings. The docs site under site/ is checked by htmltest instead.
package mdlinks

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode"
)

var (
	link    = regexp.MustCompile(`\]\(([^)\s]+)\)`)
	heading = regexp.MustCompile(`(?m)^#{1,6}\s+(.+?)\s*$`)
	fence   = regexp.MustCompile("(?ms)^```.*?^```")
)

// files lists the Markdown files rendered on GitHub, relative to the root.
func files(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	for _, pattern := range []string{"*.md", ".github/*.md", "deploy/*.md", "deploy/*/*.md", "deploy/*/*/*.md", "charts/*/README.md", "oss-fuzz/*.md", "docs/*/*.md"} {
		m, err := filepath.Glob(filepath.Join(root, pattern))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, m...)
	}
	return out
}

// slug is GitHub's anchor for a heading: lower case, punctuation and
// symbols dropped, spaces to hyphens.
func slug(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	var b strings.Builder
	for _, r := range h {
		switch {
		case r == ' ':
			b.WriteRune('-')
		case r == '-' || r == '_' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			b.WriteRune(r)
		case r > 127 && (unicode.IsLetter(r) || unicode.IsNumber(r)):
			b.WriteRune(r)
		}
	}
	return b.String()
}

func anchors(t *testing.T, file string) map[string]bool {
	t.Helper()
	b, err := os.ReadFile(filepath.Clean(file)) //nolint:gosec // a Markdown file in this repository, linked from another
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, m := range heading.FindAllStringSubmatch(fence.ReplaceAllString(string(b), ""), -1) {
		h := strings.NewReplacer("`", "", "*", "").Replace(m[1])
		out[slug(h)] = true
	}
	return out
}

func TestRelativeLinks(t *testing.T) {
	root := filepath.Join("..", "..")
	list := files(t, root)
	if len(list) < 10 {
		t.Fatalf("found only %d Markdown files", len(list))
	}
	for _, f := range list {
		b, err := os.ReadFile(filepath.Clean(f))
		if err != nil {
			t.Fatal(err)
		}
		text := fence.ReplaceAllString(string(b), "")
		for _, m := range link.FindAllStringSubmatch(text, -1) {
			target := m[1]
			if strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
				continue
			}
			path, anchor, _ := strings.Cut(target, "#")
			dest := f
			if path != "" {
				dest = filepath.Join(filepath.Dir(f), filepath.FromSlash(path))
				if _, err := os.Stat(dest); err != nil { //nolint:gosec // checking that a link in a repository file points to an existing file is the point of the test
					t.Errorf("%s: link to %s: no such file", rel(root, f), target)
					continue
				}
			}
			if anchor != "" && strings.HasSuffix(dest, ".md") && !anchors(t, dest)[anchor] {
				t.Errorf("%s: link to %s: no heading with that anchor", rel(root, f), target)
			}
		}
	}
}

func TestSlug(t *testing.T) {
	for in, want := range map[string]string{
		"Can signatures wait?":                "can-signatures-wait",
		"Enforce · Policy · Evidence":         "enforce--policy--evidence",
		"OAuth 2.0 and OpenID Connect":        "oauth-20-and-openid-connect",
		"`pquantproxy check` looks like this": "pquantproxy-check-looks-like-this",
	} {
		if got := slug(strings.ReplaceAll(in, "`", "")); got != want {
			t.Errorf("slug(%q) = %q, want %q", in, got, want)
		}
	}
}

func rel(root, f string) string {
	r, err := filepath.Rel(root, f)
	if err != nil {
		return f
	}
	return r
}
