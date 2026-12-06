package main

import (
	"encoding/json"
	"net"
	"strings"
	"testing"

	"github.com/sullom101/pquantproxy/cmd/pquantproxy/loadtest"
	"github.com/sullom101/pquantproxy/internal/authz/extauthz"
	"github.com/sullom101/pquantproxy/internal/cli"
	"github.com/sullom101/pquantproxy/internal/proxy"
)

type noRoutes struct{}

func (noRoutes) MatchAuthz(string, string) (proxy.AuthzRoute, bool) { return proxy.AuthzRoute{}, false }

func TestBenchAuthzCLI(t *testing.T) {
	srv := extauthz.New(extauthz.Options{Router: func() extauthz.Router { return noRoutes{} }})
	g, err := srv.NewGRPC(nil)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = g.Serve(ln) }()
	t.Cleanup(g.Stop)
	port := ln.Addr().(*net.TCPAddr).Port

	// A guard with no matching route denies every check.
	code, out, errOut := runCLI(t, nil, "bench-authz", "-target", ":"+itoa(port), "-rps", "100", "-duration", "200ms", "-header", "Authorization: Bearer a,b")
	if code != cli.OK || !strings.Contains(out, "Sent 20 checks") || !strings.Contains(out, "Allowed 0, denied 20, failed 0.") || !strings.Contains(out, "Latency: p50 ") {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}
	code, out, _ = runCLI(t, nil, "bench-authz", "-target", ln.Addr().String(), "-rps", "50", "-duration", "100ms", "-json")
	var r loadtest.Result
	if err := json.Unmarshal([]byte(out), &r); code != cli.OK || err != nil || r.Denied != 5 {
		t.Fatalf("exit %d %v\n%s", code, err, out)
	}

	for _, args := range [][]string{
		{"bench-authz"},
		{"bench-authz", "-target", ":1", "-rps", "0"},
		{"bench-authz", "-target", ":1", "-header", "no colon"},
	} {
		if code, _, _ := runCLI(t, nil, args...); code != cli.Usage {
			t.Errorf("%v: exit %d, want %d", args, code, cli.Usage)
		}
	}
	if code, _, errOut := runCLI(t, nil, "bench-authz", "-target", "127.0.0.1:1", "-duration", "100ms"); code != cli.Problem || !strings.Contains(errOut, "first check") {
		t.Errorf("unreachable guard: exit %d\n%s", code, errOut)
	}

	// Hidden: not in the command list, not suggested, but documented by -h.
	_, top, _ := runCLI(t, nil, "-h")
	if strings.Contains(top, "bench-authz") {
		t.Error("bench-authz is listed in pquantproxy -h")
	}
	if _, _, errOut := runCLI(t, nil, "bench-auth"); strings.Contains(errOut, "bench-authz") {
		t.Errorf("hidden command suggested: %s", errOut)
	}
}

// Help goes to stdout once; after a bad flag the help goes to stderr only.
func TestHelpPrintedOnce(t *testing.T) {
	code, out, errOut := runCLI(t, nil, "version", "-h")
	if code != cli.OK || strings.Count(out, "Usage:") != 1 || errOut != "" {
		t.Fatalf("-h: exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	code, out, errOut = runCLI(t, nil, "version", "-nope")
	if code != cli.Usage || out != "" || !strings.Contains(errOut, "-nope") || strings.Count(errOut, "Usage:") != 1 {
		t.Fatalf("bad flag: exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
