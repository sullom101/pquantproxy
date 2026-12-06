//go:build integration

package integration

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/keyset"
)

// wrappedKID is the signing key named in a wrapped token.
func wrappedKID(t *testing.T, wrapped string) string {
	t.Helper()
	parts := strings.SplitN(wrapped, ".", 3)
	if len(parts) != 3 {
		t.Fatalf("not a wrapped token: %.20s", wrapped)
	}
	return countersigKID(t, parts[2])
}

// hup makes services reload at once (and guards fetch key sets again).
func hup(t *testing.T, services ...string) {
	t.Helper()
	compose(t, append([]string{"kill", "-s", "HUP"}, services...)...)
}

// hupEvery returns a func for polling loops that sends HUP at most every
// 10 seconds, so a guard is nudged to fetch without reloading constantly.
func hupEvery(t *testing.T, services ...string) func() {
	t.Helper()
	var last time.Time
	return func() {
		if time.Since(last) >= 10*time.Second {
			hup(t, services...)
			last = time.Now()
		}
	}
}

// 18.
func TestVaultKVSigner(t *testing.T) {
	c := newClient()
	old := clientCredentials(t, "https://edge-vault:8444").str("access_token")
	oldKID := signerKID(t, "edge-vault")
	if wrappedKID(t, old) != oldKID {
		t.Fatalf("token signed by %s, edge-vault reports %s", wrappedKID(t, old), oldKID)
	}
	r := get(t, c, "https://guard-inline:9443/orders", bearer(old))
	want(t, r, http.StatusOK)
	if idp := r.echo(t).Headers["pq-idp"]; idp != "keycloak-vault" {
		t.Fatalf("PQ-IdP = %q", idp)
	}

	// A new seed version in Vault; edge-vault checks the secret every 60s.
	out, err := pquantproxyCLI(t, []string{"VAULT_ADDR=http://127.0.0.1:18200", "VAULT_TOKEN=" + cred(t, "VAULT_DEV_ROOT_TOKEN")},
		"keys", "generate", "-vault-kv", "secret/pquantproxy/edge-vault")
	if err != nil {
		t.Fatalf("keys generate -vault-kv: %v\n%s", err, out)
	}
	var newKID string
	waitFor(t, "edge-vault to pick up the new seed", 100*time.Second, func() bool {
		newKID = signerKID(t, "edge-vault")
		return newKID != oldKID
	})
	nudge := hupEvery(t, "guard-inline")
	waitFor(t, "guard-inline to fetch edge-vault's new key", 100*time.Second, func() bool {
		if slices.Contains(keysetKIDs(t, "guard-inline", "keycloak-vault"), newKID) {
			return true
		}
		nudge()
		return false
	})
	fresh := clientCredentials(t, "https://edge-vault:8444").str("access_token")
	if wrappedKID(t, fresh) != newKID {
		t.Fatalf("new token signed by %s, want %s", wrappedKID(t, fresh), newKID)
	}
	want(t, get(t, c, "https://guard-inline:9443/orders", bearer(fresh)), http.StatusOK)
	want(t, get(t, c, "https://guard-inline:9443/orders", bearer(old)), http.StatusOK)
}

// edgeKeyset fetches and parses the edge's published key set.
func edgeKeyset(t *testing.T) keyset.Payload {
	t.Helper()
	r := get(t, newClient(), "https://edge:8443/.well-known/pquantproxy/keyset", nil)
	want(t, r, http.StatusOK)
	s, err := keyset.Parse(r.Body, true)
	if err != nil {
		t.Fatal(err)
	}
	return s.Payload
}

func keyStatus(p keyset.Payload, kid string) string {
	for _, k := range p.Keys {
		if k.KID == kid {
			return k.Status
		}
	}
	return ""
}

// 19.
func TestKeysetRotation(t *testing.T) {
	c := newClient()
	old := clientCredentials(t, "https://edge:8443").str("access_token")
	oldKID := wrappedKID(t, old)
	before := edgeKeyset(t)

	if out, err := execIn(t, "edge", "pquantproxy", "keys", "rotate", "-dir", "/it/edge/keys", "--stage"); err != nil {
		t.Fatalf("stage: %v\n%s", err, out)
	}
	hup(t, "edge")
	var next string
	waitFor(t, "the edge to publish the staged key", 30*time.Second, func() bool {
		for _, k := range edgeKeyset(t).Keys {
			if k.Status == keys.StatusNext && keyStatus(before, k.KID) == "" {
				next = k.KID
				return true
			}
		}
		return false
	})
	nudge := hupEvery(t, "guard-inline")
	waitFor(t, "guard-inline to fetch the staged key", 100*time.Second, func() bool {
		if slices.Contains(keysetKIDs(t, "guard-inline", "keycloak"), next) {
			return true
		}
		nudge()
		return false
	})
	// -force: the test does not wait max_ttl (1h) between the two steps.
	if out, err := execIn(t, "edge", "pquantproxy", "keys", "rotate", "-dir", "/it/edge/keys", "--promote", "--force"); err != nil {
		t.Fatalf("promote: %v\n%s", err, out)
	}
	hup(t, "edge")
	waitFor(t, "the edge to sign with the new key", 30*time.Second, func() bool { return signerKID(t, "edge") == next })
	fresh := clientCredentials(t, "https://edge:8443").str("access_token")
	if wrappedKID(t, fresh) != next {
		t.Fatalf("new token signed by %s, want %s", wrappedKID(t, fresh), next)
	}
	want(t, get(t, c, "https://guard-inline:9443/orders", bearer(fresh)), http.StatusOK)
	want(t, get(t, c, "https://guard-inline:9443/orders", bearer(old)), http.StatusOK)
	// The old key is now retired: still published so its tokens verify
	// until they expire, but no longer signing.
	p := edgeKeyset(t)
	if keyStatus(p, oldKID) != keys.StatusRetired || keyStatus(p, next) != keys.StatusActive {
		t.Fatalf("key set after promote: old %s is %q, new %s is %q", oldKID, keyStatus(p, oldKID), next, keyStatus(p, next))
	}
}

// 20. guard-authz fetches the Keycloak key set through echo-api, which can
// re-sign it with a root the guards do not trust.
func TestKeysetRootPinning(t *testing.T) {
	// Start from a settled state: guard-authz-1 already holds the key the
	// edge signs with (an earlier test may have just rotated it), so the
	// only key set left to fetch is the rogue one.
	signing := signerKID(t, "edge")
	settle := hupEvery(t, "guard-authz-1")
	waitFor(t, "guard-authz-1 to hold the edge's current key", 100*time.Second, func() bool {
		if slices.Contains(keysetKIDs(t, "guard-authz-1", "keycloak"), signing) {
			return true
		}
		settle()
		return false
	})
	labels := map[string]string{"idp": "keycloak", "result": "rejected_signature"}
	before := metric(t, "guard-authz-1", "pquantproxy_keyset_fetch_total", labels)
	kidsBefore := keysetKIDs(t, "guard-authz-1", "keycloak")
	if len(kidsBefore) == 0 {
		t.Fatal("guard-authz-1 holds no Keycloak keys")
	}
	c := newClient()
	want(t, send(t, c, http.MethodPost, "http://echo-api:8080/keyset/rogue", nil, nil), http.StatusNoContent)
	t.Cleanup(func() {
		want(t, send(t, c, http.MethodPost, "http://echo-api:8080/keyset/good", nil, nil), http.StatusNoContent)
		hup(t, "guard-authz-1", "guard-authz-2")
	})
	nudge := hupEvery(t, "guard-authz-1")
	waitFor(t, "guard-authz-1 to reject the rogue key set", 100*time.Second, func() bool {
		if metric(t, "guard-authz-1", "pquantproxy_keyset_fetch_total", labels) > before {
			return true
		}
		nudge()
		return false
	})
	if got := keysetKIDs(t, "guard-authz-1", "keycloak"); !slices.Equal(got, kidsBefore) {
		t.Fatalf("keys changed after a rejected key set: %v -> %v", kidsBefore, got)
	}
	at := clientCredentials(t, "https://edge:8443").str("access_token")
	want(t, get(t, c, "http://nginx:8080/orders", bearer(at)), http.StatusOK)
}
