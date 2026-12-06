//go:build integration

package integration

import (
	"crypto/tls"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/decision"
)

// 10.
func TestEnvoyExtAuthz(t *testing.T) {
	at := clientCredentials(t, "https://edge:8443").str("access_token")
	c := newClient()
	r := get(t, c, "https://envoy:10000/orders", bearer(at))
	want(t, r, http.StatusOK)
	e := r.echo(t)
	if e.Headers["authorization"] != "Bearer "+unwrap(t, at) {
		t.Fatal("the app did not receive the original token through Envoy")
	}
	if e.Headers["pq-verified-kid"] == "" || e.Headers["pq-verified-by"] != decision.ByCountersig || e.Headers["pq-idp"] != "keycloak" {
		t.Fatalf("the app did not receive the guard's headers through Envoy: %v", e.Headers)
	}
	plain := clientCredentials(t, "http://keycloak:8080").str("access_token")
	wantDeny(t, get(t, c, "https://envoy:10000/orders", bearer(plain)), http.StatusUnauthorized, decision.Missing)
	// Envoy accepts only hybrid post-quantum key exchange.
	classical := newClient(tls.X25519)
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://envoy:10000/orders", nil)
	if resp, err := classical.Do(req); err == nil {
		_ = resp.Body.Close()
		t.Fatal("a client offering only X25519 got through Envoy")
	}
}

// 11.
func TestEnvoyGuardFailover(t *testing.T) {
	at := clientCredentials(t, "https://edge:8443").str("access_token")
	c := newClient()
	t.Cleanup(func() {
		compose(t, "start", "guard-authz-1", "guard-authz-2")
		waitFor(t, "Envoy to reach the guards again", 90*time.Second, func() bool {
			return get(t, c, "https://envoy:10000/orders", bearer(at)).Status == http.StatusOK
		})
	})
	compose(t, "stop", "guard-authz-1")
	// Envoy's health checks run every second; give them a moment.
	time.Sleep(3 * time.Second)
	for i := range 20 {
		if r := get(t, c, "https://envoy:10000/orders", bearer(at)); r.Status != http.StatusOK {
			t.Fatalf("request %d with one guard down: %d %s", i, r.Status, r.Body)
		}
	}
	compose(t, "stop", "guard-authz-2")
	time.Sleep(2 * time.Second)
	r := get(t, c, "https://envoy:10000/orders", bearer(at))
	if !slices.Contains([]int{http.StatusForbidden, http.StatusServiceUnavailable}, r.Status) {
		t.Fatalf("with every guard down Envoy answered %d, want 403 or 503 (failure_mode_allow is false)", r.Status)
	}
}

// forwardAuth checks a forward-auth gateway (NGINX or Traefik).
func forwardAuth(t *testing.T, base string) {
	t.Helper()
	at := clientCredentials(t, "https://edge:8443").str("access_token")
	c := newClient()
	r := get(t, c, base+"/orders", bearer(at))
	want(t, r, http.StatusOK)
	e := r.echo(t)
	if e.Headers["authorization"] != "Bearer "+unwrap(t, at) {
		t.Fatal("the app did not receive the original token")
	}
	if e.Headers["pq-idp"] != "keycloak" {
		t.Fatalf("PQ-IdP = %q", e.Headers["pq-idp"])
	}
	plain := clientCredentials(t, "http://keycloak:8080").str("access_token")
	want(t, get(t, c, base+"/orders", bearer(plain)), http.StatusUnauthorized)
	want(t, get(t, c, base+"/orders", nil), http.StatusOK) // no login at all is not checked
}

// 12.
func TestNginxForwardAuth(t *testing.T) { forwardAuth(t, "http://nginx:8080") }

// 13.
func TestTraefikForwardAuth(t *testing.T) { forwardAuth(t, "http://traefik:8081") }

// 14.
func TestForwardedHeadersUntrusted(t *testing.T) {
	at := clientCredentials(t, "https://edge:8443").str("access_token")
	h := bearer(at)
	h["X-Forwarded-Host"] = "orders.example"
	h["X-Forwarded-Uri"] = "/orders"
	r := get(t, newClient(), "http://guard-authz-1:8080/authz", h)
	want(t, r, http.StatusBadRequest)
}
