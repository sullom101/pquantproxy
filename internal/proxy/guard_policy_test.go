package proxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/config"
	"github.com/sullom101/pquantproxy/internal/countersign"
	"github.com/sullom101/pquantproxy/internal/decision"
	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/policy"
	"github.com/sullom101/pquantproxy/internal/upstream"
)

type policyGuard struct {
	url    string
	signer *keys.SoftSigner
	mu     sync.Mutex
	got    []decision.Decision
}

func (g *policyGuard) decisions() []decision.Decision {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]decision.Decision(nil), g.got...)
}

// newPolicyGuard starts an app that echoes the Authorization header it
// receives, behind a guard with the given engine.
func newPolicyGuard(t *testing.T, engine *policy.Engine, owners map[string][]string, sink func(decision.Decision)) *policyGuard {
	t.Helper()
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, r.Header.Get("Authorization")) //nolint:gosec // test app echoes the header as plain text so tests can see what reached it
	}))
	t.Cleanup(app.Close)
	priv, _ := keys.GeneratePrivate(keys.MLDSA44)
	signer, err := keys.NewSoftSigner(keys.MLDSA44, priv, keys.BackendLocal)
	if err != nil {
		t.Fatal(err)
	}
	set, _ := keys.NewSet(signer.Public())
	pool, err := upstream.New([]string{app.URL}, upstream.Options{})
	if err != nil {
		t.Fatal(err)
	}
	g := &policyGuard{signer: signer}
	if owners != nil {
		owners[signer.KID()] = []string{"okta-staff"}
	}
	reg := policy.NewRegistry([]config.IDP{
		{Name: "okta-staff", Issuers: []string{"https://okta.example"}},
		{Name: "partner", Issuers: []string{"https://partner.example"}},
	})
	h := NewGuard(GuardConfig{
		Backend: pool, Verifier: set, Route: "api", Policy: engine, Registry: reg, KeyOwners: OwnerMap(owners),
		OnDecision: func(d decision.Decision) {
			g.mu.Lock()
			g.got = append(g.got, d)
			g.mu.Unlock()
			if sink != nil {
				sink(d)
			}
		},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	g.url = srv.URL
	return g
}

func fakeJWT(claims string) string {
	e := base64.RawURLEncoding.EncodeToString
	return e([]byte(`{"alg":"RS256"}`)) + "." + e([]byte(claims)) + ".ZmFrZS1zaWduYXR1cmU"
}

func (g *policyGuard) wrap(t *testing.T, tok, idp string) string {
	t.Helper()
	now := time.Now()
	cs, err := countersign.Sign(context.Background(), g.signer, []byte(tok), countersign.Claims{
		Use: countersign.UseAccessToken, IDP: idp, Iss: "https://edge.test", IAT: now.Unix(), Exp: now.Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return countersign.Wrap([]byte(tok), cs)
}

func (g *policyGuard) get(t *testing.T, authz string) (int, http.Header, string) {
	t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), "GET", g.url+"/orders", nil)
	if authz != "" {
		req.Header.Set("Authorization", "Bearer "+authz)
	}
	req.Header.Set("X-Request-Id", "req-1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(b)
}

func enforceAll() *policy.Engine {
	return policy.NewFromRules(policy.Rule{Name: "default", Mode: config.ModeEnforce, Accept: []string{config.AcceptCountersig, config.AcceptNative}})
}

func TestGuardDenyBody(t *testing.T) {
	g := newPolicyGuard(t, enforceAll(), nil, nil)
	code, h, body := g.get(t, fakeJWT(`{"iss":"https://okta.example","azp":"mobile"}`))
	if code != 401 || h.Get("WWW-Authenticate") != `Bearer error="invalid_token", error_description="pq signature missing"` {
		t.Fatalf("%d %v", code, h)
	}
	var b decision.DenyBody
	if err := json.Unmarshal([]byte(body), &b); err != nil || b.Error != "pq_signature_required" || b.Reason != decision.Missing || b.RequestID != "req-1" {
		t.Fatalf("%v %s", err, body)
	}
	d := g.decisions()
	if len(d) != 1 || d[0].IDP != "okta-staff" || d[0].ClientID != "mobile" || d[0].Protocol != policy.ProtoOIDC ||
		d[0].Outcome != decision.Deny || d[0].Front != decision.FrontInline || d[0].Route != "api" || d[0].RequestID != "req-1" {
		t.Fatalf("%+v", d)
	}
	// Valid: the app gets the original token.
	tok := fakeJWT(`{"iss":"https://okta.example"}`)
	if code, _, body := g.get(t, g.wrap(t, tok, "okta-staff")); code != 200 || body != "Bearer "+tok {
		t.Fatalf("%d %q", code, body)
	}
	if d := g.decisions()[1]; d.Outcome != decision.Allow || d.Reason != decision.OKCountersig || d.KID != g.signer.KID() || d.Alg != "ML-DSA-44" {
		t.Fatalf("%+v", d)
	}
	// Nothing to check: forwarded, no decision.
	if code, _, _ := g.get(t, ""); code != 200 || len(g.decisions()) != 2 {
		t.Fatal(code, len(g.decisions()))
	}
}

func TestGuardKeyBelongsToIDP(t *testing.T) {
	g := newPolicyGuard(t, enforceAll(), map[string][]string{}, nil)
	tok := fakeJWT(`{"iss":"https://okta.example"}`)
	code, _, body := g.get(t, g.wrap(t, tok, "partner")) // okta-staff's key speaking for partner
	if code != 401 || !strings.Contains(body, `"reason":"unknown_kid"`) {
		t.Fatalf("%d %s", code, body)
	}
	if code, _, _ := g.get(t, g.wrap(t, tok, "okta-staff")); code != 200 {
		t.Fatal(code)
	}
}

// A countersignature made by one IdP's edge must not carry a login that
// names another IdP's issuer: the weakest IdP could otherwise get a token
// forged in the name of the strongest one countersigned.
func TestGuardCountersigIssuerBelongsToIDP(t *testing.T) {
	g := newPolicyGuard(t, enforceAll(), nil, nil)
	forged := fakeJWT(`{"iss":"https://partner.example","sub":"admin"}`)
	code, _, body := g.get(t, g.wrap(t, forged, "okta-staff")) // okta-staff's edge signed a partner token
	if code != 401 || !strings.Contains(body, `"reason":"issuer_mismatch"`) {
		t.Fatalf("%d %s", code, body)
	}
	if d := g.decisions()[0]; d.Outcome != decision.Deny || d.Reason != decision.IssuerMismatch {
		t.Fatalf("%+v", d)
	}
	// Opaque tokens and issuers no IdP lists carry nothing to compare.
	for _, tok := range []string{"opaque-token", fakeJWT(`{"iss":"https://unlisted.example"}`), fakeJWT(`{"iss":"https://okta.example"}`)} {
		if code, _, body := g.get(t, g.wrap(t, tok, "okta-staff")); code != 200 || body != "Bearer "+tok {
			t.Fatalf("%s: %d %s", tok, code, body)
		}
	}
}

// A forged token must not reach the app beside, or in place of, a checked
// one: in a second Authorization header, under another scheme, or as an
// access_token parameter.
func TestGuardChecksEveryTokenLocation(t *testing.T) {
	g := newPolicyGuard(t, enforceAll(), nil, nil)
	genuine := fakeJWT(`{"iss":"https://okta.example","sub":"user"}`)
	forged := fakeJWT(`{"iss":"https://okta.example","sub":"admin"}`)
	wrapped := g.wrap(t, genuine, "okta-staff")
	do := func(path string, auth ...string) (int, string) {
		t.Helper()
		req, _ := http.NewRequestWithContext(context.Background(), "GET", g.url+path, nil)
		for _, a := range auth {
			req.Header.Add("Authorization", a)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	for name, tc := range map[string]struct {
		path string
		auth []string
	}{
		"two bearer headers":         {"/orders", []string{"Bearer " + wrapped, "Bearer " + forged}},
		"another scheme first":       {"/orders", []string{"Basic Zm9vOmJhcg==", "Bearer " + forged}},
		"DPoP scheme":                {"/orders", []string{"DPoP " + forged}},
		"query parameter":            {"/orders?access_token=" + forged, nil},
		"encoded query parameter":    {"/orders?x=1&access%5Ftoken=" + forged, nil},
		"header and query parameter": {"/orders?access_token=" + forged, []string{"Bearer " + wrapped}},
	} {
		if code, body := do(tc.path, tc.auth...); code != 401 || !strings.Contains(body, `"reason":"missing"`) {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}
	// A wrapped DPoP token goes on under its own scheme.
	if code, body := do("/orders", "DPoP "+wrapped); code != 200 || body != "DPoP "+genuine {
		t.Fatalf("%d %q", code, body)
	}
	// Basic alone carries no token: nothing to check.
	n := len(g.decisions())
	if code, _ := do("/orders", "Basic Zm9vOmJhcg=="); code != 200 || len(g.decisions()) != n {
		t.Fatal(code, len(g.decisions()))
	}
}

func TestGuardRulesByIDP(t *testing.T) {
	both := []string{config.AcceptCountersig, config.AcceptNative}
	engine := policy.NewFromRules(
		policy.Rule{Name: "partner-monitor", Match: policy.Match{IDP: "partner"}, Mode: config.ModeMonitor, Accept: both},
		policy.Rule{Name: "native-only", Match: policy.Match{IDP: "okta-staff"}, Mode: config.ModeEnforce, Accept: []string{config.AcceptNative}},
		policy.Rule{Name: "default", Mode: config.ModeOff, Accept: both},
	)
	g := newPolicyGuard(t, engine, nil, nil)
	partner := fakeJWT(`{"iss":"https://partner.example"}`)
	if code, _, body := g.get(t, partner); code != 200 || body != "Bearer "+partner {
		t.Fatalf("monitor: %d %s", code, body)
	}
	// A countersignature where the rule accepts only native tokens.
	staff := fakeJWT(`{"iss":"https://okta.example"}`)
	if code, _, body := g.get(t, g.wrap(t, staff, "okta-staff")); code != 401 || !strings.Contains(body, "alg_not_allowed") {
		t.Fatalf("accept: %d %s", code, body)
	}
	// Off: an unknown issuer passes unchanged, but a valid wrapped token is
	// still unwrapped.
	other := fakeJWT(`{"iss":"https://other.example"}`)
	if code, _, body := g.get(t, g.wrap(t, other, "unknown")); code != 200 || body != "Bearer "+other {
		t.Fatalf("off: %d %s", code, body)
	}
	if code, _, body := g.get(t, "garbage"); code != 200 || body != "Bearer garbage" {
		t.Fatalf("off: %d %s", code, body)
	}
	var got []string
	for _, d := range g.decisions() {
		got = append(got, d.Rule+"/"+string(d.Outcome)+"/"+string(d.Reason))
	}
	want := "partner-monitor/monitor_pass/missing native-only/deny/alg_not_allowed default/off/policy_off default/off/policy_off"
	if strings.Join(got, " ") != want {
		t.Fatalf("got  %s\nwant %s", strings.Join(got, " "), want)
	}
}

// A token planted in every field an attacker controls must never reach the
// decision log.
func TestGuardLogRedaction(t *testing.T) {
	var buf bytes.Buffer
	l := decision.NewWriter(&buf)
	g := newPolicyGuard(t, enforceAll(), nil, l.Decision)
	planted := fakeJWT(`{"iss":"https://okta.example","sub":"PLANTED-SUBJECT","azp":"mobile"}`)
	g.get(t, planted)
	g.get(t, g.wrap(t, planted, "okta-staff"))
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Count(out, "\n") != 2 {
		t.Fatalf("want 2 lines:\n%s", out)
	}
	for _, secret := range []string{planted, "PLANTED", "pqw2.", strings.Split(planted, ".")[1]} {
		if strings.Contains(out, secret) {
			t.Fatalf("log contains %q:\n%s", secret, out)
		}
	}
}
