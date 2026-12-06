package extauthz

import (
	"context"
	"testing"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"

	"github.com/sullom101/pquantproxy/internal/config"
	"github.com/sullom101/pquantproxy/internal/countersign"
	"github.com/sullom101/pquantproxy/internal/decision"
	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/policy"
	"github.com/sullom101/pquantproxy/internal/proxy"
)

// BenchmarkCheck runs one ext_authz Check in-process (no network) for a
// request with a wrapped ML-DSA-65 countersigned token on an enforce
// route: parse, verify, decide and build the response (PLAN Task 8.2).
func BenchmarkCheck(b *testing.B) {
	priv, _ := keys.GeneratePrivate(keys.MLDSA65)
	signer, err := keys.NewSoftSigner(keys.MLDSA65, priv, keys.BackendLocal)
	if err != nil {
		b.Fatal(err)
	}
	set, _ := keys.NewSet(signer.Public())
	g := proxy.NewGuardCore(proxy.GuardOptions{
		Verifier:   set,
		Policy:     policy.NewFromRules(policy.Rule{Name: "api", Mode: config.ModeEnforce, Accept: []string{config.AcceptCountersig}}),
		OnDecision: func(decision.Decision) {},
	})
	r := routes{"/": {Name: "api", Guard: g}}
	srv := New(Options{Router: func() Router { return r }})
	now := time.Now()
	tok := "opaque-access-token-0123456789"
	cs, err := countersign.Sign(context.Background(), signer, []byte(tok), countersign.Claims{Use: countersign.UseAccessToken, IDP: "corp", IAT: now.Unix(), Exp: now.Add(time.Hour).Unix()})
	if err != nil {
		b.Fatal(err)
	}
	req := &authv3.CheckRequest{Attributes: &authv3.AttributeContext{Request: &authv3.AttributeContext_Request{
		Http: &authv3.AttributeContext_HttpRequest{Method: "GET", Host: "api.example", Path: "/orders",
			Headers: map[string]string{"authorization": "Bearer " + countersign.Wrap([]byte(tok), cs)}},
	}}}
	for b.Loop() {
		resp, err := srv.Check(context.Background(), req)
		if err != nil || resp.GetOkResponse() == nil {
			b.Fatal(err, resp)
		}
	}
}
