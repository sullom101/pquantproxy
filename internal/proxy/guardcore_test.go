package proxy

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/config"
	"github.com/sullom101/pquantproxy/internal/countersign"
	"github.com/sullom101/pquantproxy/internal/decision"
	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/policy"
)

type fakeNative struct {
	res NativeResult
	err error
}

func (f fakeNative) Verify(context.Context, []byte, time.Time) (NativeResult, error) {
	return f.res, f.err
}

type reasonErr decision.Reason

func (r reasonErr) Error() string           { return string(r) }
func (r reasonErr) Reason() decision.Reason { return decision.Reason(r) }

func coreFixture(t *testing.T, mode string, nat NativeVerifier) (*Guard, *keys.SoftSigner) {
	t.Helper()
	priv, _ := keys.GeneratePrivate(keys.MLDSA44)
	s, err := keys.NewSoftSigner(keys.MLDSA44, priv, keys.BackendLocal)
	if err != nil {
		t.Fatal(err)
	}
	set, _ := keys.NewSet(s.Public())
	both := []string{config.AcceptCountersig, config.AcceptNative}
	return NewGuardCore(GuardOptions{
		Verifier: set, Native: nat, FormFields: []string{"SAMLResponse"},
		Policy: policy.NewFromRules(policy.Rule{Name: "r", Mode: mode, Accept: both}),
	}), s
}

func hdr(kv ...string) http.Header {
	h := http.Header{}
	for i := 0; i+1 < len(kv); i += 2 {
		h.Set(kv[i], kv[i+1])
	}
	return h
}

func TestGuardCoreHeaders(t *testing.T) {
	g, s := coreFixture(t, config.ModeEnforce, nil)
	now := time.Now()
	tok := []byte("opaque-access-token")
	cs, _ := countersign.Sign(context.Background(), s, tok, countersign.Claims{Use: countersign.UseAccessToken, IDP: "idp", IAT: now.Unix(), Exp: now.Add(time.Hour).Unix()})

	// Wrapped: the original token goes to the app with the verified headers.
	res := g.Check(context.Background(), GuardRequest{Method: "GET", Path: "/", Header: hdr("Authorization", "Bearer "+countersign.Wrap(tok, cs), HeaderVerifiedKID, "spoofed")})
	if !res.Checked || res.Decision.Outcome != decision.Allow {
		t.Fatalf("%+v", res.Decision)
	}
	if res.SetHeaders["Authorization"] != "Bearer "+string(tok) || res.SetHeaders[HeaderVerifiedKID] != s.KID() ||
		res.SetHeaders[HeaderVerifiedBy] != "countersig" || res.SetHeaders[HeaderIDP] != "idp" {
		t.Fatalf("%v", res.SetHeaders)
	}
	for _, h := range spoofable {
		if !slices.Contains(res.RemoveHeaders, h) {
			t.Errorf("%s not removed", h)
		}
	}
	// Detached: Authorization is already the original, so it is not set.
	res = g.Check(context.Background(), GuardRequest{Method: "GET", Header: hdr("Authorization", "Bearer "+string(tok), HeaderCountersig, cs)})
	if res.Decision.Outcome != decision.Allow || res.SetHeaders["Authorization"] != "" {
		t.Fatalf("%+v %v", res.Decision, res.SetHeaders)
	}
	// Countersignature with no token, and nothing at all.
	if res := g.Check(context.Background(), GuardRequest{Method: "GET", Header: hdr(HeaderCountersig, cs)}); res.Decision.Reason != decision.Missing || res.SetHeaders != nil {
		t.Fatalf("%+v", res)
	}
	if res := g.Check(context.Background(), GuardRequest{Method: "GET", Header: hdr()}); res.Checked || len(res.RemoveHeaders) == 0 {
		t.Fatalf("%+v", res)
	}
	// Form too large in enforce mode.
	if res := g.Check(context.Background(), GuardRequest{Method: "POST", Header: hdr("Content-Type", "application/x-www-form-urlencoded"), BodyTooLarge: true}); res.Decision.Reason != decision.TooLarge {
		t.Fatalf("%+v", res.Decision)
	}
}

func TestGuardCoreMonitorAndOff(t *testing.T) {
	g, _ := coreFixture(t, config.ModeMonitor, nil)
	res := g.Check(context.Background(), GuardRequest{Method: "GET", Header: hdr("Authorization", "Bearer x")})
	if res.Decision.Outcome != decision.MonitorPass || res.SetHeaders[HeaderMonitorReason] != "missing" || res.SetHeaders[HeaderVerifiedKID] != "" {
		t.Fatalf("%+v %v", res.Decision, res.SetHeaders)
	}
	g, _ = coreFixture(t, config.ModeOff, nil)
	res = g.Check(context.Background(), GuardRequest{Method: "GET", Header: hdr("Authorization", "Bearer x")})
	if res.Decision.Outcome != decision.Off || len(res.SetHeaders) != 0 {
		t.Fatalf("%+v %v", res.Decision, res.SetHeaders)
	}
}

func TestGuardCoreNative(t *testing.T) {
	ok := fakeNative{res: NativeResult{Applies: true, IDP: "entra", Alg: "ML-DSA-65", KID: "n1"}}
	g, _ := coreFixture(t, config.ModeEnforce, ok)
	res := g.Check(context.Background(), GuardRequest{Method: "GET", Header: hdr("Authorization", "Bearer native.jwt.here")})
	if res.Decision.Outcome != decision.Allow || res.Decision.Reason != decision.OKNative || res.Decision.IDP != "entra" || res.SetHeaders[HeaderVerifiedBy] != "native" {
		t.Fatalf("%+v %v", res.Decision, res.SetHeaders)
	}
	g, _ = coreFixture(t, config.ModeEnforce, fakeNative{res: NativeResult{Applies: true}, err: reasonErr(decision.AudienceMismatch)})
	if res := g.Check(context.Background(), GuardRequest{Method: "GET", Header: hdr("Authorization", "Bearer x")}); res.Decision.Reason != decision.AudienceMismatch {
		t.Fatalf("%+v", res.Decision)
	}
	g, _ = coreFixture(t, config.ModeEnforce, fakeNative{res: NativeResult{Applies: true}, err: errors.New("boom")})
	if res := g.Check(context.Background(), GuardRequest{Method: "GET", Header: hdr("Authorization", "Bearer x")}); res.Decision.Reason != decision.BadSignature {
		t.Fatalf("%+v", res.Decision)
	}
	// Classical token: not native, so no post-quantum signature.
	g, _ = coreFixture(t, config.ModeEnforce, fakeNative{})
	if res := g.Check(context.Background(), GuardRequest{Method: "GET", Header: hdr("Authorization", "Bearer x")}); res.Decision.Reason != decision.Missing {
		t.Fatalf("%+v", res.Decision)
	}
}

// TestGuardCoreUnknownIssuer checks that a token matching no IdP has its
// (unverified, clipped) issuer on the decision, so the operator can see
// which IdP to add it to.
func TestGuardCoreUnknownIssuer(t *testing.T) {
	g, _ := coreFixture(t, config.ModeMonitor, nil)
	jwt := func(iss string) string {
		return "eyJhbGciOiJSUzI1NiJ9." + base64URL(`{"iss":"`+iss+`","sub":"x"}`) + ".c2ln"
	}
	res := g.Check(context.Background(), GuardRequest{Method: "GET", Header: hdr("Authorization", "Bearer "+jwt("https://other.example"))})
	if res.Decision.IDP != policy.UnknownIDP || res.Decision.Issuer != "https://other.example" {
		t.Fatalf("idp %q issuer %q", res.Decision.IDP, res.Decision.Issuer)
	}
	long := "https://" + strings.Repeat("a", 1000)
	res = g.Check(context.Background(), GuardRequest{Method: "GET", Header: hdr("Authorization", "Bearer "+jwt(long))})
	if len(res.Decision.Issuer) != maxLoggedIssuer {
		t.Fatalf("issuer not clipped: %d bytes", len(res.Decision.Issuer))
	}
}

func base64URL(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
