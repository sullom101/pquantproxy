package loadtest

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/authz/extauthz"
	"github.com/sullom101/pquantproxy/internal/config"
	"github.com/sullom101/pquantproxy/internal/countersign"
	"github.com/sullom101/pquantproxy/internal/decision"
	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/policy"
	"github.com/sullom101/pquantproxy/internal/proxy"
)

type oneRoute struct{ r proxy.AuthzRoute }

func (o oneRoute) MatchAuthz(string, string) (proxy.AuthzRoute, bool) { return o.r, true }

// guard starts an ext_authz server on a loopback port with one enforce
// route that trusts an ML-DSA-65 key, and returns its address and a
// request header carrying a token countersigned with that key.
func guard(t *testing.T) (string, map[string]string) {
	t.Helper()
	priv, _ := keys.GeneratePrivate(keys.MLDSA65)
	signer, err := keys.NewSoftSigner(keys.MLDSA65, priv, keys.BackendLocal)
	if err != nil {
		t.Fatal(err)
	}
	set, _ := keys.NewSet(signer.Public())
	g := proxy.NewGuardCore(proxy.GuardOptions{
		Verifier:   set,
		Policy:     policy.NewFromRules(policy.Rule{Name: "api", Mode: config.ModeEnforce, Accept: []string{config.AcceptCountersig}}),
		OnDecision: func(decision.Decision) {},
	})
	srv := extauthz.New(extauthz.Options{Router: func() extauthz.Router { return oneRoute{proxy.AuthzRoute{Name: "api", Guard: g}} }})
	srv.SetReady(true)
	gs, err := srv.NewGRPC(nil)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = gs.Serve(ln) }()
	t.Cleanup(gs.Stop)
	now := time.Now()
	tok := "opaque-access-token-0123456789"
	cs, err := countersign.Sign(context.Background(), signer, []byte(tok), countersign.Claims{Use: countersign.UseAccessToken, IDP: "corp", IAT: now.Unix(), Exp: now.Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	return ln.Addr().String(), map[string]string{"authorization": "Bearer " + countersign.Wrap([]byte(tok), cs)}
}

func TestRunCounts(t *testing.T) {
	addr, hdr := guard(t)
	res, err := Run(t.Context(), Options{Target: addr, RPS: 200, Duration: 500 * time.Millisecond, Host: "api.example", Headers: hdr})
	if err != nil {
		t.Fatal(err)
	}
	if res.Sent+res.Skipped != 100 || res.Allowed != res.Sent || res.Errors != 0 {
		t.Fatalf("%+v", res)
	}
	if res.P50 <= 0 || res.P50 > res.P95 || res.P95 > res.P99 || res.P99 > res.Max {
		t.Fatalf("percentiles out of order: %+v", res)
	}
	// A token without a post-quantum signature is denied on the same route.
	res, err = Run(t.Context(), Options{Target: addr, RPS: 100, Duration: 200 * time.Millisecond, Host: "api.example", Headers: map[string]string{"authorization": "Bearer classical"}})
	if err != nil || res.Denied != res.Sent || res.Allowed != 0 {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestRunErrors(t *testing.T) {
	if _, err := Run(t.Context(), Options{Target: "127.0.0.1:1", RPS: 10, Duration: time.Second}); err == nil {
		t.Fatal("no error for a guard that is not there")
	}
	if _, err := Run(t.Context(), Options{Target: "127.0.0.1:1"}); err == nil {
		t.Fatal("no error for rps 0")
	}
}

func TestPercentile(t *testing.T) {
	var d []time.Duration
	for i := 1; i <= 100; i++ {
		d = append(d, time.Duration(i))
	}
	for p, want := range map[int]time.Duration{50: 50, 95: 95, 99: 99, 100: 100} {
		if got := percentile(d, p); got != want {
			t.Errorf("p%d = %v, want %v", p, got, want)
		}
	}
	if percentile(nil, 99) != 0 || percentile([]time.Duration{7}, 50) != 7 {
		t.Fatal("edge cases")
	}
}

// TestLatencyBudget: an in-process guard answers ext_authz checks with a
// p99 under 2 ms at 1,000 checks per second (PLAN Task 8.2). Skipped with
// -short and under the race detector, which slow everything down.
func TestLatencyBudget(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("latency budget: skipped with -short and with -race")
	}
	addr, hdr := guard(t)
	res, err := Run(t.Context(), Options{Target: addr, RPS: 1000, Duration: 5 * time.Second, Host: "api.example", Headers: hdr})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("p50 %v, p95 %v, p99 %v, max %v, %.0f checks/s", res.P50, res.P95, res.P99, res.Max, res.Achieved)
	if res.Errors != 0 || res.Skipped != 0 || res.Allowed != 5000 {
		t.Fatalf("%+v", res)
	}
	if res.P99 >= 2*time.Millisecond {
		t.Fatalf("p99 %v, budget 2ms", res.P99)
	}
}
