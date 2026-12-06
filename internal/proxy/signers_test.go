package proxy

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/keys/awskms/kmstest"
	"github.com/sullom101/pquantproxy/internal/keys/vault/vaulttest"
	"github.com/sullom101/pquantproxy/internal/keys/vaultkv"
	"github.com/sullom101/pquantproxy/internal/keyset"
	"github.com/sullom101/pquantproxy/internal/selfsigned"
)

func backendConfig(t *testing.T, td, signer, extra string) string {
	t.Helper()
	if err := selfsigned.Write(filepath.Join(td, "tls"), []string{"login.test"}); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf(`
version: 2
listen: 127.0.0.1:0
tls: {certificates: [{hosts: [login.test], cert: tls/cert.pem, key: tls/key.pem}]}
signer: %s
%s
idps: [{name: okta, issuers: ["https://okta.test"], native: {jwks_url: "https://okta.test/jwks", audiences: [api]}}]
routes:
  - {name: login, role: edge, idp: okta, match: {host: login.test}, upstreams: ["http://127.0.0.1:1", "http://127.0.0.1:2"]}
`, signer, extra)
}

func discard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestBuildAWSKMS(t *testing.T) {
	f := kmstest.New(t, keys.MLDSA65)
	t.Setenv("AWS_ENDPOINT_URL_KMS", f.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", kmstest.AccessKey)
	t.Setenv("AWS_SECRET_ACCESS_KEY", kmstest.SecretKey)
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_CONFIG_FILE", os.DevNull)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", os.DevNull)
	td := t.TempDir()
	cfg := parseCfg(t, td, backendConfig(t, td, `{type: aws-kms, aws_kms: {key_id: alias/edge, region: us-west-1, fallback_key_id: "arn:aws:kms:eu-south-1:111122223333:key/fake"}}`, ""))
	rt, err := Build(cfg, discard(), Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	in := rt.Signer()
	if in.Backend != keys.BackendAWSKMS || in.KID != f.Signer.KID() || in.Fallback == "" || in.Algorithm != "ML-DSA-65" {
		t.Fatalf("%+v", in)
	}
	// The profile's algorithm must match the key.
	cfg.Signer.Algorithm = "ML-DSA-87"
	if _, err := Build(cfg, discard(), Hooks{}); err == nil || !strings.Contains(err.Error(), "signer.algorithm") {
		t.Fatalf("algorithm mismatch: %v", err)
	}
	if got := kmsRegion("alias/x", "us-east-1"); got != "us-east-1" {
		t.Fatal(got)
	}
}

func TestBuildVaultBackends(t *testing.T) {
	f := vaulttest.New(t)
	edge := f.AddTransitKey(t, "edge", keys.MLDSA65)
	// SLH-DSA signing takes many seconds under the race detector, so this
	// test allows an ML-DSA-44 root (as the keyset tests do);
	// TestTransitSLHDSARoot in vaulttransit covers a real SLH-DSA key.
	saved := keyset.RootAlgorithms
	keyset.RootAlgorithms = append(slices.Clone(saved), keys.MLDSA44)
	t.Cleanup(func() { keyset.RootAlgorithms = saved })
	f.AddTransitKey(t, "root", keys.MLDSA44)
	td := t.TempDir()
	tok := filepath.Join(td, "vault-token")
	if err := os.WriteFile(tok, []byte(vaulttest.RootToken), 0o600); err != nil {
		t.Fatal(err)
	}
	vaultCfg := fmt.Sprintf(`address: %s, token_file: vault-token`, f.URL)

	// Transit for signing, and a Transit root for the key set.
	cfg := parseCfg(t, td, backendConfig(t, td,
		fmt.Sprintf(`{type: vault-transit, vault: {%s, transit: {key: edge}}}`, vaultCfg),
		`keyset: {publish: {root: {type: vault-transit, transit: {key: root}}}}`))
	rt, err := Build(cfg, discard(), Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	if rt.Signer().Backend != keys.BackendVaultTransit || rt.Signer().KID != edge.KID() {
		t.Fatalf("%+v", rt.Signer())
	}
	ks := rt.PublishedKeyset()
	if ks == nil || len(ks.Payload.Keys) != 1 || ks.Payload.Keys[0].KID != edge.KID() || ks.Payload.Keys[0].Status != keys.StatusActive {
		t.Fatalf("key set: %+v", ks)
	}
	rt.Close()
	// A root that is not a root algorithm (ML-DSA-65) is refused.
	cfg.Keyset.Publish.Root.Transit.Key = "edge"
	if _, err := Build(cfg, discard(), Hooks{}); err == nil || !strings.Contains(err.Error(), "SLH-DSA") {
		t.Fatalf("ML-DSA root: %v", err)
	}

	// KV.
	c, _ := vaultClient(cfg.Signer.Vault)
	kid, _, err := vaultkv.Write(context.Background(), c, "secret", "pquantproxy/edge", keys.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	cfg = parseCfg(t, td, backendConfig(t, td, fmt.Sprintf(`{type: vault-kv, vault: {%s, kv: {path: pquantproxy/edge}}}`, vaultCfg), ""))
	rt, err = Build(cfg, discard(), Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	if rt.Signer().Backend != keys.BackendVaultKV || rt.Signer().KID != kid {
		t.Fatalf("%+v", rt.Signer())
	}
	// Unreachable Vault: a clear startup error.
	cfg.Signer.Vault.Address = "http://127.0.0.1:1"
	if _, err := Build(cfg, discard(), Hooks{}); err == nil || !strings.Contains(err.Error(), "signer.vault.kv") {
		t.Fatalf("unreachable vault: %v", err)
	}
}

func TestSeenKeys(t *testing.T) {
	a, b := soft(t, keys.MLDSA44), soft(t, keys.MLDSA44)
	sk := &seenKeys{signers: []keys.Signer{a, b}}
	got := sk.Keys()
	if len(got) != 2 || got[0].Status != keys.StatusActive || got[1].Status != keys.StatusNext {
		t.Fatalf("%+v", got)
	}
	// The primary changes (a Vault rotation): the old key stays as retired.
	c := soft(t, keys.MLDSA44)
	sk.signers[0] = c
	if pk, ok := sk.Lookup(a.KID()); !ok || pk.Status != keys.StatusRetired {
		t.Fatalf("%+v %v", pk, ok)
	}
	if pk, _ := sk.Lookup(c.KID()); pk.Status != keys.StatusActive {
		t.Fatal(pk.Status)
	}
	if _, ok := sk.Lookup("nope"); ok {
		t.Fatal("unknown key")
	}
}
