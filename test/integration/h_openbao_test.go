//go:build integration

package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/countersign"
	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/keys/vault"
	"github.com/sullom101/pquantproxy/internal/keys/vaulttransit"
)

const openbaoAddr = "http://127.0.0.1:18201"

// bao calls the OpenBao API with the stack's test-only root token.
func bao(t *testing.T, method, path string, body any) {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, openbaoAddr+path, bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Vault-Token", cred(t, "OPENBAO_DEV_ROOT_TOKEN"))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		var msg bytes.Buffer
		_, _ = msg.ReadFrom(resp.Body)
		t.Fatalf("%s %s: status %d: %s", method, path, resp.StatusCode, msg.String())
	}
}

// TestOpenBaoTransitSigner runs the vault-transit signer against a real
// OpenBao: it creates an ML-DSA Transit key of each size, starts the signer
// (which signs and checks a probe), and checks that a countersignature it
// makes verifies with the key's public half.
func TestOpenBaoTransitSigner(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	bao(t, http.MethodPost, "/v1/sys/mounts/transit", map[string]string{"type": "transit"})
	c, err := vault.New(vault.Options{Address: openbaoAddr, Token: cred(t, "OPENBAO_DEV_ROOT_TOKEN")})
	if err != nil {
		t.Fatal(err)
	}
	for _, alg := range []keys.Algorithm{keys.MLDSA44, keys.MLDSA65, keys.MLDSA87} {
		t.Run(string(alg), func(t *testing.T) {
			name := fmt.Sprintf("pq-edge-%d", alg.SignatureSize())
			typ := map[keys.Algorithm]string{keys.MLDSA44: "mldsa-44", keys.MLDSA65: "mldsa-65", keys.MLDSA87: "mldsa-87"}[alg]
			bao(t, http.MethodPost, "/v1/transit/keys/"+name, map[string]string{"type": typ})
			s, err := vaulttransit.New(ctx, c, "transit", name, nil)
			if err != nil {
				t.Fatalf("start the vault-transit signer on OpenBao: %v", err)
			}
			if s.Algorithm() != alg {
				t.Fatalf("signer algorithm %s, want %s", s.Algorithm(), alg)
			}
			set, err := keys.NewSet(s.Public())
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			tok := []byte("header.payload.signature")
			cs, err := countersign.Sign(ctx, s, tok, countersign.Claims{Use: countersign.UseAccessToken, IDP: "corp", IAT: now.Unix(), Exp: now.Add(time.Minute).Unix()})
			if err != nil {
				t.Fatalf("countersign with OpenBao Transit: %v", err)
			}
			if _, err := countersign.Verify(set, tok, cs, countersign.Expect{Uses: countersign.BearerUses, Now: now, Skew: time.Minute, Algs: []keys.Algorithm{alg}}); err != nil {
				t.Fatalf("countersignature made with OpenBao Transit does not verify: %v", err)
			}
		})
	}
}
