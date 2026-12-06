package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sullom101/pquantproxy/internal/cli"
)

// File problems are explained in plain words, not as raw Go errors.
func TestReadProblem(t *testing.T) {
	for err, want := range map[error]string{
		&fs.PathError{Op: "open", Path: "p.yaml", Err: fs.ErrNotExist}:   "cannot read the config file p.yaml: it does not exist",
		&fs.PathError{Op: "open", Path: "p.yaml", Err: fs.ErrPermission}: "cannot read the config file p.yaml: permission denied (check who owns it and who may read it)",
		errors.New("read p.yaml: is a directory"):                        "cannot read the config file p.yaml: is a directory",
	} {
		if got := readProblem("the config file", "p.yaml", err); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	missing := filepath.Join(t.TempDir(), "missing.yaml")
	for _, args := range [][]string{
		{"enforce", "-config", missing, "-route", "app"},
		{"monitor", "-config", missing, "-route", "app"},
		{"keyset", "show", "-file", missing},
	} {
		code, _, errOut := runCLI(t, nil, args...)
		if code != cli.Problem || !strings.Contains(errOut, "it does not exist") || strings.Contains(errOut, "no such file") {
			t.Errorf("%v: exit %d\n%s", args, code, errOut)
		}
	}
}

// /dev/null is a character device, but nobody is there to answer a prompt.
func TestIsTerminalDevNull(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Skip(err)
	}
	defer func() { _ = f.Close() }()
	if isTerminal(f) {
		t.Fatal("isTerminal(/dev/null) = true")
	}
	if isTerminal(strings.NewReader("")) {
		t.Fatal("isTerminal(a string reader) = true")
	}
}
