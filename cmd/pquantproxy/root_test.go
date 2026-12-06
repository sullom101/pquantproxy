package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/cli"
	"github.com/sullom101/pquantproxy/internal/jose"
	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/keys/local"
	"github.com/sullom101/pquantproxy/internal/keyset"
)

func TestRootCommands(t *testing.T) {
	td := t.TempDir()
	root, root2, kd := filepath.Join(td, "root"), filepath.Join(td, "root2"), filepath.Join(td, "keys")
	out := filepath.Join(td, "keyset.json")
	must := func(want int, args ...string) string {
		t.Helper()
		code, o, e := runCLI(t, nil, args...)
		if code != want {
			t.Fatalf("pquantproxy %s: exit %d, want %d\n%s%s", strings.Join(args, " "), code, want, o, e)
		}
		return o + e
	}
	must(cli.Usage, "root", "init", "-dir", root, "-alg", "ML-DSA-65")
	o := must(cli.OK, "root", "init", "-dir", root, "-alg", "SLH-DSA-SHAKE-128s")
	if !strings.Contains(o, "root.jwk") {
		t.Fatal(o)
	}
	must(cli.Problem, "root", "init", "-dir", root, "-alg", "SLH-DSA-SHAKE-128s")
	must(cli.OK, "root", "init", "-dir", root2, "-alg", "SLH-DSA-SHAKE-128s")
	if _, err := local.Generate(kd, keys.MLDSA65); err != nil {
		t.Fatal(err)
	}

	must(cli.Usage, "root", "sign", "-dir", root, "-out", out)
	must(cli.Problem, "root", "sign", "-dir", kd, "-keys", kd, "-idp", "okta", "-out", out) // not an SLH-DSA root
	o = must(cli.OK, "root", "sign", "-dir", root, "-keys", kd, "-idp", "okta", "-issuer", "https://edge.test", "-out", out)
	if !strings.Contains(o, "expires") {
		t.Fatal(o)
	}
	pub, pub2 := filepath.Join(root, "root.jwk"), filepath.Join(root2, "root.jwk")
	o = must(cli.OK, "root", "verify", "-roots", pub, "-in", out)
	if !strings.Contains(o, "Signature: OK") || !strings.Contains(o, "IdP:     okta") {
		t.Fatal(o)
	}
	must(cli.Problem, "root", "verify", "-roots", pub2, "-in", out)
	must(cli.Problem, "root", "verify", "-roots", pub, "-in", out, "-idp", "entra")
	must(cli.Usage, "root", "verify", "-in", out)

	// A second root signs the same file (root rotation).
	must(cli.OK, "root", "sign", "-dir", root2, "-keyset-in", out, "-out", out)
	must(cli.OK, "root", "verify", "-roots", pub2, "-in", out)
	must(cli.OK, "root", "verify", "-roots", pub, "-in", out)

	o = must(cli.OK, "keyset", "show", "-file", out)
	if !strings.Contains(o, "not checked") {
		t.Fatal(o)
	}
	raw, _ := os.ReadFile(filepath.Clean(out))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(raw) }))
	defer srv.Close()
	must(cli.OK, "keyset", "show", "-url", srv.URL, "-roots", pub)
	must(cli.Problem, "keyset", "show", "-url", "http://example.com/keyset")
	must(cli.Usage, "keyset", "show")
	must(cli.Problem, "keyset", "show", "-file", filepath.Join(td, "none.json"))
}

func TestStaticKeysetWarnings(t *testing.T) {
	td := t.TempDir()
	priv, _ := keys.GeneratePrivate(keys.SLHDSASHAKE128s)
	root, _ := keys.NewSoftSigner(keys.SLHDSASHAKE128s, priv, keys.BackendLocal)
	kpriv, _ := keys.GeneratePrivate(keys.MLDSA65)
	k, _ := keys.NewSoftSigner(keys.MLDSA65, kpriv, keys.BackendLocal)
	now := time.Now()
	for name, exp := range map[string]time.Time{"soon": now.Add(48 * time.Hour), "expired": now.Add(-time.Hour), "fine": now.Add(30 * 24 * time.Hour)} {
		pk := k.Public()
		raw, err := keyset.Build(keyset.Payload{IDP: "okta", Seq: 1, IAT: exp.Add(-60 * 24 * time.Hour).Unix(), Exp: exp.Unix(),
			Keys: []keyset.Key{{Kty: "AKP", Alg: string(pk.Alg), KID: pk.KID, Pub: pubB64(pk), Status: "active"}}})
		if err != nil {
			t.Fatal(err)
		}
		if raw, err = keyset.AddSignature(context.Background(), raw, root); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(td, name+".json")
		_ = os.WriteFile(p, raw, 0o600)
		var got []string
		checkStaticKeyset(p, func(_, problem, _ string) { got = append(got, problem) })
		if (name == "fine") != (len(got) == 0) {
			t.Errorf("%s: warnings %v", name, got)
		}
		_, o, _ := runCLI(t, nil, "keyset", "show", "-file", p)
		if (name == "fine") == strings.Contains(o, "Warning") {
			t.Errorf("keyset show %s:\n%s", name, o)
		}
	}
	checkStaticKeyset(filepath.Join(td, "none.json"), func(string, string, string) { t.Error("warned about a missing file") })
}

func pubB64(pk keys.PublicKey) string { return jose.FromPublicKey(pk).Pub }
