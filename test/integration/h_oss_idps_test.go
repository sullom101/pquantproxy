//go:build integration

package integration

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/countersign"
	"github.com/sullom101/pquantproxy/internal/decision"
)

// ossToken gets an access token with the client credentials grant from an
// IdP in the stack, through the edge, and checks that the edge
// countersigned it. It returns the wrapped token and the IdP's original.
func ossToken(t *testing.T, tokenURL, clientID, secret string, form url.Values) (wrapped, original string) {
	t.Helper()
	form.Set("grant_type", "client_credentials")
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(clientID)+":"+url.QueryEscape(secret)))
	r := postForm(t, newClient(), tokenURL, form, map[string]string{"Authorization": basic})
	want(t, r, http.StatusOK)
	var tr tokenResponse
	if err := json.Unmarshal(r.Body, &tr); err != nil {
		t.Fatal(err)
	}
	wrapped = tr.str("access_token")
	if !countersign.IsWrapped(wrapped) {
		t.Fatalf("the edge did not countersign the access token: %.40s", wrapped)
	}
	orig, _, err := countersign.Unwrap(wrapped)
	if err != nil {
		t.Fatal(err)
	}
	remember(wrapped, string(orig))
	return wrapped, string(orig)
}

// jwtIssuer reads the unverified iss claim of a JWT.
func jwtIssuer(t *testing.T, tok string) string {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %.20s", tok)
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		Iss string `json:"iss"`
	}
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	return c.Iss
}

// checkThroughGuard sends the countersigned token and the IdP's original
// to the enforcing inline guard: the first reaches the app, named as idp;
// the second is refused, because it has no post-quantum signature.
func checkThroughGuard(t *testing.T, idp, wrapped, original string) {
	t.Helper()
	r := get(t, newClient(), "https://guard-inline:9443/orders", bearer(wrapped))
	want(t, r, http.StatusOK)
	if e := r.echo(t); e.Headers["pq-verified-by"] != decision.ByCountersig || e.Headers["pq-idp"] != idp {
		t.Fatalf("guard headers: verified-by %q, idp %q; want countersig, %s", e.Headers["pq-verified-by"], e.Headers["pq-idp"], idp)
	}
	r = get(t, newClient(), "https://guard-inline:9443/orders", bearer(original))
	wantDeny(t, r, http.StatusUnauthorized, decision.Missing)
}

// TestAutheliaClientCredentials runs a real Authelia (OpenID Connect,
// client credentials, RS256 JWT access tokens) behind the edge.
func TestAutheliaClientCredentials(t *testing.T) {
	wrapped, original := ossToken(t, "https://authelia.pq.test:8443/api/oidc/token", "pq-batch", "test-only-authelia-client-secret",
		url.Values{"scope": {"authelia.bearer.authz"}, "audience": {"https://orders.pq.test"}})
	if iss := jwtIssuer(t, original); iss != "https://authelia.pq.test:8443" {
		t.Fatalf("Authelia token iss %q; the guard config lists https://authelia.pq.test:8443", iss)
	}
	checkThroughGuard(t, "authelia", wrapped, original)
}

// applyAuthentikBlueprint applies authentik/pq-orders.yaml with
// authentik's own command, so its errors show up in the test. authentik
// needs a minute or two to finish its first start before that works.
func applyAuthentikBlueprint(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(4 * time.Minute)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		out, err := exec.CommandContext(ctx, "docker", "compose", "-p", "pquantproxy-it", //nolint:gosec // fixed test command
			"-f", filepath.Join(repoRoot, stackDir, "compose.yaml"), "--env-file", filepath.Join(repoRoot, stackDir, credentials),
			"exec", "-T", "authentik-worker", "ak", "apply_blueprint", "/blueprints/pq-it/pq-orders.yaml").CombinedOutput()
		cancel()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("authentik did not apply the blueprint: %v\n%s", err, out)
		}
		time.Sleep(10 * time.Second)
	}
}

// TestAuthentikClientCredentials runs a real authentik (OpenID Connect,
// client credentials with an automatic service account, RS256 JWTs) behind
// the edge.
func TestAuthentikClientCredentials(t *testing.T) {
	applyAuthentikBlueprint(t)
	wrapped, original := ossToken(t, "https://authentik.pq.test:8443/application/o/token/", "pq-batch", "test-only-authentik-client-secret", url.Values{})
	if iss := jwtIssuer(t, original); iss != "https://authentik.pq.test:8443/application/o/pq-orders/" {
		t.Fatalf("authentik token iss %q; the guard config lists https://authentik.pq.test:8443/application/o/pq-orders/", iss)
	}
	checkThroughGuard(t, "authentik", wrapped, original)
}
