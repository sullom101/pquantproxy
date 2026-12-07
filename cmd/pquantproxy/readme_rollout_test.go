package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/cli"
	"github.com/sullom101/pquantproxy/internal/config"
	"github.com/sullom101/pquantproxy/internal/decision"
	"github.com/sullom101/pquantproxy/internal/demo"
	"github.com/sullom101/pquantproxy/internal/proxy"
)

// readmeRollout returns the commands of the README's "Roll out in six
// commands" block, one per line, without trailing comments.
func readmeRollout(t *testing.T) [][]string {
	t.Helper()
	b, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(b), "## Roll out in six commands")
	if !ok {
		t.Fatal(`README.md has no "Roll out in six commands" section`)
	}
	_, rest, _ = strings.Cut(rest, "```sh\n")
	block, _, _ := strings.Cut(rest, "```")
	var cmds [][]string
	for line := range strings.Lines(block) {
		line, _, _ = strings.Cut(line, "#")
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "pquantproxy" {
			continue
		}
		for i := range f {
			f[i] = strings.Trim(f[i], `'`)
		}
		cmds = append(cmds, f[1:])
	}
	if len(cmds) != 6 {
		t.Fatalf("expected 6 commands in the README block, found %d: %q", len(cmds), cmds)
	}
	return cmds
}

// TestReadmeRollout follows the README's six commands with the README's
// own flags, and checks that at the end a forged login (classically
// signed, no countersignature, claiming to be from the IdP) is blocked,
// both as a token and as a SAML form post. Following the README once left
// forged tokens passing while enforce and the report said the IdP was
// enforced, because init edge wrote no issuers and init guard put monitor
// on the route; later forged SAML still passed, because nothing set
// saml_entity_ids.
//
// scan and coverage need live services, so they are not run here; enforce
// gets -force because no guard runs to report coverage.
func TestReadmeRollout(t *testing.T) {
	cmds := readmeRollout(t)
	td := t.TempDir()
	at := func(dir string) string { return filepath.Join(td, dir) }

	var issuer, idp string
	for _, c := range cmds {
		if c[0] != "init" {
			continue
		}
		args := append([]string{}, c...)
		for i := 0; i+1 < len(args); i++ {
			switch args[i] {
			case "-dir", "-trust":
				args[i+1] = at(args[i+1])
			case "-issuer":
				issuer = args[i+1]
			case "-idp-name":
				idp = args[i+1]
			}
		}
		if code, out, errOut := runCLI(t, nil, args...); code != cli.OK {
			t.Fatalf("%q: exit %d\n%s%s", c, code, out, errOut)
		}
	}
	if issuer == "" || idp == "" {
		t.Fatalf("the README's init edge line lacks -issuer or -idp-name: %q", cmds)
	}
	cfgPath := filepath.Join(at("pq-guard"), configFile)

	// forged sends a classically signed login with no countersignature,
	// claiming to come from the IdP: a bearer token, or a SAML form post.
	forged := func(t *testing.T, saml bool) decision.Decision {
		t.Helper()
		cfg, err := config.Load(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		rt, err := proxy.Build(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), proxy.Hooks{})
		if err != nil {
			t.Fatal(err)
		}
		defer rt.Close()
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		tok, err := demo.SignRS256(key, "attacker", map[string]any{"iss": issuer, "sub": "mallory", "aud": "orders-api", "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix()})
		if err != nil {
			t.Fatal(err)
		}
		r, ok := rt.MatchAuthz("api.example.com", "/orders")
		if !ok {
			t.Fatal("no guard route covers the request")
		}
		req := proxy.GuardRequest{
			Route: r.Name, Method: http.MethodGet, Host: "api.example.com", Path: "/orders",
			Header: http.Header{"Authorization": {"Bearer " + tok}}, Front: decision.FrontHTTP,
		}
		if saml {
			form := url.Values{"SAMLResponse": {demo.NewSAMLResponse(key, issuer, "mallory", now)}}.Encode()
			req.Method, req.Path, req.Body = http.MethodPost, "/saml/acs", []byte(form)
			req.Header = http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}
		}
		res := r.Guard.Check(context.Background(), req)
		if !res.Checked {
			t.Fatal("the guard did not check a request with a bearer token")
		}
		return res.Decision
	}

	// Monitor first: the forged login passes, but is counted against the IdP.
	for _, saml := range []bool{false, true} {
		if d := forged(t, saml); d.Outcome != decision.MonitorPass || d.IDP != idp {
			t.Fatalf("before enforce (saml %v): outcome %s for IdP %q, want monitor_pass for %s", saml, d.Outcome, d.IDP, idp)
		}
	}

	for _, c := range cmds {
		if c[0] != "enforce" {
			continue
		}
		args := append([]string{}, c...)
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "-config" {
				args[i+1] = cfgPath
			}
		}
		code, out, errOut := runCLI(t, nil, append(args, "-force")...)
		if code != cli.OK || strings.Contains(out+errOut, "would not block forged logins") {
			t.Fatalf("%q: exit %d\n%s%s", c, code, out, errOut)
		}
	}

	// SAML too: the README passes only -issuer, and a SAML login whose
	// countersignature was removed once still reached the app.
	for _, saml := range []bool{false, true} {
		if d := forged(t, saml); d.Outcome != decision.Deny || d.Reason != decision.Missing || d.IDP != idp {
			t.Fatalf("after enforce (saml %v): outcome %s reason %s for IdP %q, want deny/missing for %s", saml, d.Outcome, d.Reason, d.IDP, idp)
		}
	}
	// check says what is now blocked: it once said "Nothing is blocked
	// yet" after an IdP rule enforced.
	_, out, _ := runCLI(t, nil, "check", "-config", cfgPath, "-offline")
	if strings.Contains(out, "Nothing is blocked yet") || !strings.Contains(out, "for IdP "+idp+": blocks those without a valid post-quantum signature") {
		t.Fatalf("check after enforce does not say the rule for %s blocks:\n%s", idp, out)
	}
	// And check has nothing to say about the policy.
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if gaps := cfg.PolicyGaps(); len(gaps) > 0 {
		t.Fatalf("the config the README produces has policy gaps: %+v", gaps)
	}
}
