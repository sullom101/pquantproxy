package vault_test

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/keys/vault"
	"github.com/sullom101/pquantproxy/internal/keys/vault/vaulttest"
)

func file(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte(content+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func TestLoginMethods(t *testing.T) {
	f := vaulttest.New(t)
	f.PutKV("x", map[string]any{"a": "b"})
	ctx := context.Background()
	clk := &clock{t: time.Unix(1_800_000_000, 0)}
	get := func(c *vault.Client) error { return c.Do(ctx, http.MethodGet, "/v1/secret/data/x", nil, nil) }

	tok, err := vault.New(vault.Options{Address: f.URL, TokenFile: file(t, vaulttest.RootToken)})
	if err != nil {
		t.Fatal(err)
	}
	if err := get(tok); err != nil {
		t.Fatal(err)
	}
	k8s, err := vault.New(vault.Options{Address: f.URL, Method: "kubernetes", Role: "pquantproxy", JWTFile: file(t, vaulttest.JWT), Now: clk.now})
	if err != nil {
		t.Fatal(err)
	}
	if err := get(k8s); err != nil || f.Logins != 1 {
		t.Fatalf("%v logins %d", err, f.Logins)
	}
	// Renewed at two thirds of the lease, not logged in again.
	clk.add(41 * time.Minute)
	if err := get(k8s); err != nil || f.Renewals != 1 || f.Logins != 1 {
		t.Fatalf("%v renewals %d logins %d", err, f.Renewals, f.Logins)
	}
	ar, err := vault.New(vault.Options{Address: f.URL, Method: "approle", RoleID: vaulttest.RoleID, SecretIDFile: file(t, vaulttest.SecretID)})
	if err != nil {
		t.Fatal(err)
	}
	if err := get(ar); err != nil || f.Logins != 2 {
		t.Fatalf("%v logins %d", err, f.Logins)
	}
	// Wrong credentials.
	bad, _ := vault.New(vault.Options{Address: f.URL, Method: "approle", RoleID: "nope", SecretIDFile: file(t, "nope")})
	if err := get(bad); err == nil {
		t.Fatal("bad approle accepted")
	}
	badTok, _ := vault.New(vault.Options{Address: f.URL, TokenFile: file(t, "wrong")})
	var ve *vault.Error
	if err := get(badTok); err == nil || !asVault(err, &ve) || ve.Status != 403 {
		t.Fatalf("bad token: %v", err)
	}
	// Missing secret: a 404 with Vault's error text.
	if err := tok.Do(ctx, http.MethodGet, "/v1/secret/data/none", nil, nil); err == nil {
		t.Fatal("missing secret")
	}
}

func asVault(err error, target **vault.Error) bool {
	var e *vault.Error
	ok := errors.As(err, &e)
	if ok {
		*target = e
	}
	return ok
}

func TestOptionsChecked(t *testing.T) {
	for name, o := range map[string]vault.Options{
		"no address":     {},
		"plain http":     {Address: "http://vault.example.com:8200", TokenFile: "x"},
		"no token file":  {Address: "https://vault:8200"},
		"k8s no role":    {Address: "https://vault:8200", Method: "kubernetes"},
		"approle no ids": {Address: "https://vault:8200", Method: "approle"},
		"bad method":     {Address: "https://vault:8200", Method: "ldap"},
		"missing CA":     {Address: "https://vault:8200", TokenFile: "x", CA: "/nonexistent"},
	} {
		if _, err := vault.New(o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := vault.New(vault.Options{Address: "https://vault:8200/", TokenFile: "x", CA: file(t, "not pem")}); err == nil {
		t.Error("CA without PEM accepted")
	}
	c, err := vault.New(vault.Options{Address: "https://vault:8200", TokenFile: "/nonexistent"})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Do(context.Background(), http.MethodGet, "/v1/x", nil, nil); err == nil {
		t.Fatal("missing token file accepted")
	}
}
