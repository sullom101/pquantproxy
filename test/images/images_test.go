// Package images checks the Dockerfiles: every image must run as a
// numeric non-root user. Kubernetes cannot resolve a user name like
// "nonroot", so a pod with runAsNonRoot: true (the chart's default)
// refuses to start an image whose USER is a name.
package images

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var numericUser = regexp.MustCompile(`^USER\s+([1-9][0-9]*)(:[0-9]+)?\s*$`)

func TestDockerfilesUseNumericNonRootUser(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "Dockerfile*"))
	if err != nil || len(files) < 3 {
		t.Fatalf("found %d Dockerfiles (%v)", len(files), err)
	}
	for _, f := range files {
		b, err := os.ReadFile(filepath.Clean(f))
		if err != nil {
			t.Fatal(err)
		}
		var last string
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "USER") {
				last = line
			}
		}
		if !numericUser.MatchString(last) {
			t.Errorf("%s: last USER line is %q; use a numeric non-root user such as USER 65532:65532", filepath.Base(f), last)
		}
	}
}
