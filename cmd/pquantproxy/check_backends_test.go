package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/sullom101/pquantproxy/internal/cli"
	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/keys/awskms/kmstest"
	"github.com/sullom101/pquantproxy/internal/keys/local"
	"github.com/sullom101/pquantproxy/internal/keys/vault/vaulttest"
	"github.com/sullom101/pquantproxy/internal/selfsigned"
)

var kidRE = regexp.MustCompile(`(ml|slh)-dsa-[a-z0-9-]*?-[a-z2-7]{12}\b`)

// TestCheckBackends pins what pquantproxy check says for each signer backend.
func TestCheckBackends(t *testing.T) {
	kms := kmstest.New(t, keys.MLDSA65)
	t.Setenv("AWS_ENDPOINT_URL_KMS", kms.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", kmstest.AccessKey)
	t.Setenv("AWS_SECRET_ACCESS_KEY", kmstest.SecretKey)
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_CONFIG_FILE", os.DevNull)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", os.DevNull)

	v := vaulttest.New(t)
	v.AddTransitKey(t, "edge", keys.MLDSA65)
	if code, _, errOut := runCLI(t, map[string]string{"VAULT_ADDR": v.URL, "VAULT_TOKEN": vaulttest.RootToken}, "keys", "generate", "-vault-kv", "secret/pquantproxy/edge"); code != cli.OK {
		t.Fatal(errOut)
	}

	// Online check (it contacts KMS and Vault); the upstreams are up.
	upA := httptest.NewServer(http.NotFoundHandler())
	upB := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(upA.Close)
	t.Cleanup(upB.Close)
	td := t.TempDir()
	if err := selfsigned.Write(filepath.Join(td, "tls"), []string{"login.test"}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(td, "vault-token"), []byte(vaulttest.RootToken), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := local.Generate(filepath.Join(td, "keys"), keys.MLDSA65); err != nil {
		t.Fatal(err)
	}
	vaultSec := fmt.Sprintf("address: %s, token_file: vault-token", v.URL)
	backends := map[string]string{
		"local":         `{local: {dir: keys}}`,
		"aws-kms":       `{type: aws-kms, aws_kms: {key_id: alias/pquantproxy-edge, region: us-west-1}}`,
		"vault-transit": `{type: vault-transit, vault: {` + vaultSec + `, transit: {key: edge}}}`,
		"vault-kv":      `{type: vault-kv, vault: {` + vaultSec + `, kv: {path: pquantproxy/edge}}}`,
	}
	for name, signer := range backends {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(td, name+".yaml")
			cfg := fmt.Sprintf(`version: 2
listen: 127.0.0.1:8443
tls: {certificates: [{hosts: [login.test], cert: tls/cert.pem, key: tls/key.pem}]}
signer: %s
idps: [{name: okta, issuers: ["https://okta.test"], native: {jwks_url: "https://okta.test/jwks", audiences: [api]}}]
routes:
  - {name: login, role: edge, idp: okta, match: {host: login.test}, upstreams: ["%s", "%s"]}
`, signer, upA.URL, upB.URL)
			if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
				t.Fatal(err)
			}
			code, out, errOut := runCLI(t, nil, "check", "-config", p)
			if code != cli.OK {
				t.Fatalf("exit %d\n%s%s", code, out, errOut)
			}
			out = kidRE.ReplaceAllString(strings.NewReplacer(td, "<dir>", v.URL, "<vault>", upA.URL, "<idp-a>", upB.URL, "<idp-b>").Replace(out), "<kid>")
			golden(t, filepath.Join("testdata", "check", name+".golden"), out)
		})
	}
}
