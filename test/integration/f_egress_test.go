//go:build integration

package integration

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/decision"
)

// A legacy SCIM client's own token: opaque, no post-quantum signature.
const scimToken = "legacy-scim-token-for-tests" //nolint:gosec // fake token for tests, protects nothing

func scimUser() *strings.Reader {
	return strings.NewReader(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"bob@example.test"}`)
}

// 21.
func TestSCIMThroughEgress(t *testing.T) {
	remember(scimToken)
	c := newClient()
	h := bearer(scimToken)
	h["Content-Type"] = "application/scim+json"
	r := send(t, c, http.MethodPost, "http://egress:8480/scim/v2/Users", h, scimUser())
	want(t, r, http.StatusCreated)
	e := r.echo(t)
	if e.Headers["authorization"] != "Bearer "+scimToken || e.Headers["pq-idp"] != "scim-egress" {
		t.Fatalf("app saw authorization %q, PQ-IdP %q", e.Headers["authorization"], e.Headers["pq-idp"])
	}
	// The same token sent straight to the guard has no countersignature.
	r = send(t, c, http.MethodPost, "https://guard-inline:9443/scim/v2/Users", h, scimUser())
	wantDeny(t, r, http.StatusUnauthorized, decision.Missing)
}

// 22. The egress route /slh/ countersigns with SLH-DSA-SHAKE-128s. The
// guard's scim-egress entry allows it (break-glass); the strict variant of
// the config does not.
func TestSLHDSABreakGlass(t *testing.T) {
	c := newClient()
	call := func() response {
		return send(t, c, http.MethodPost, "http://egress:8480/slh/v2/Users", bearer(scimToken), scimUser())
	}
	want(t, call(), http.StatusOK)

	conf := "/it/config/guard-inline.yaml"
	if out, err := execIn(t, "guard-inline", "itsetup", "install", conf, conf+".before-slh-test"); err != nil {
		t.Fatal(out)
	}
	t.Cleanup(func() {
		if out, err := execIn(t, "guard-inline", "itsetup", "install", conf+".before-slh-test", conf); err != nil {
			t.Error(out)
		}
		waitFor(t, "the break-glass config to come back", 15*time.Second, func() bool { return call().Status == http.StatusOK })
	})
	if out, err := execIn(t, "guard-inline", "itsetup", "install", "/it/config/guard-inline-strict.yaml", conf); err != nil {
		t.Fatal(out)
	}
	var last response
	waitFor(t, "the guard to load the strict config", 15*time.Second, func() bool {
		last = call()
		return last.Status == http.StatusUnauthorized
	})
	wantDeny(t, last, http.StatusUnauthorized, decision.AlgNotAllowed)
}
