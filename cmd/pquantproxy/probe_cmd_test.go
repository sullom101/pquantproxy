package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/keys/local"
)

func TestProbeCLI(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/readyz" {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()
	if code, out, _ := runCLI(t, nil, "probe", "-url", srv.URL+"/readyz"); code != 0 || !strings.Contains(out, "200 OK") {
		t.Fatalf("%d %q", code, out)
	}
	if code, _, errOut := runCLI(t, nil, "probe", "-url", srv.URL+"/other"); code != 1 || !strings.Contains(errOut, "503") {
		t.Fatalf("%d %q", code, errOut)
	}
	if code, _, errOut := runCLI(t, nil, "probe", "-url", "http://127.0.0.1:1/readyz", "-timeout", "1s"); code != 1 || !strings.Contains(errOut, "no answer") {
		t.Fatalf("%d %q", code, errOut)
	}
	if code, _, _ := runCLI(t, nil, "probe", "-url", "http://bad host/"); code != 2 {
		t.Fatalf("bad URL: %d", code)
	}
	// Hidden from the command list.
	if _, out, _ := runCLI(t, nil, "help"); strings.Contains(out, "probe") {
		t.Fatal("probe is listed in help")
	}
}

func TestKeysCopyCLI(t *testing.T) {
	src := filepath.Join(t.TempDir(), "src")
	if _, err := local.Generate(src, keys.MLDSA44); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "dst")
	code, out, errOut := runCLI(t, nil, "keys", "copy", "-from", src, "-dir", dst)
	if code != 0 || !strings.Contains(out, "readable only by this user") {
		t.Fatalf("%d %q %q", code, out, errOut)
	}
	if code, _, errOut := runCLI(t, nil, "keys", "copy", "-dir", dst); code != 2 || !strings.Contains(errOut, "-from is required") {
		t.Fatalf("%d %q", code, errOut)
	}
	if code, _, _ := runCLI(t, nil, "keys", "copy", "-from", filepath.Join(src, "missing"), "-dir", dst); code != 1 {
		t.Fatalf("missing folder: %d", code)
	}
}
