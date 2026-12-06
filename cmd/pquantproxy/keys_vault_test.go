package main

import (
	"strings"
	"testing"

	"github.com/sullom101/pquantproxy/internal/keys/vault/vaulttest"
)

func TestKeysGenerateVaultKV(t *testing.T) {
	v := vaulttest.New(t)
	env := map[string]string{"VAULT_ADDR": v.URL, "VAULT_TOKEN": vaulttest.RootToken}
	code, out, errOut := runCLI(t, env, "keys", "generate", "-vault-kv", "secret/pquantproxy/edge", "-alg", "ML-DSA-44")
	if code != 0 || !strings.Contains(out, "version 1 of secret/pquantproxy/edge") {
		t.Fatalf("%d %q %q", code, out, errOut)
	}
	code, out, _ = runCLI(t, env, "keys", "generate", "-vault-kv", "secret/pquantproxy/edge")
	if code != 0 || !strings.Contains(out, "version 2") || v.KVVersions("pquantproxy/edge") != 2 {
		t.Fatalf("%d %q", code, out)
	}
	for name, c := range map[string]struct {
		env  map[string]string
		path string
		want string
	}{
		"no env":     {map[string]string{}, "secret/x", "VAULT_ADDR"},
		"bad path":   {env, "secret", "MOUNT/PATH"},
		"bad token":  {map[string]string{"VAULT_ADDR": v.URL, "VAULT_TOKEN": "nope"}, "secret/x", "403"},
		"plain http": {map[string]string{"VAULT_ADDR": "http://vault.example:8200", "VAULT_TOKEN": "t"}, "secret/x", "https"},
	} {
		code, _, errOut := runCLI(t, c.env, "keys", "generate", "-vault-kv", c.path)
		if code == 0 || !strings.Contains(errOut, c.want) {
			t.Errorf("%s: %d %q", name, code, errOut)
		}
	}
}
