package policy

import (
	"fmt"
	"testing"

	"github.com/sullom101/pquantproxy/internal/config"
	"github.com/sullom101/pquantproxy/internal/decision"
)

// BenchmarkEvaluate decides with 20 rules where only the last matches,
// close to the worst case for a realistic policy (PLAN Task 8.2).
func BenchmarkEvaluate(b *testing.B) {
	var rules []Rule
	for i := range 19 {
		rules = append(rules, Rule{Name: fmt.Sprintf("r%d", i), Mode: config.ModeMonitor,
			Match: Match{Route: fmt.Sprintf("route-%d", i), IDP: "corp", PathPrefix: "/api/"}})
	}
	rules = append(rules, Rule{Name: DefaultRule, Mode: config.ModeEnforce, Accept: []string{config.AcceptCountersig, config.AcceptNative}})
	e := NewFromRules(rules...)
	in := Input{Route: "orders", Host: "api.example.com", Path: "/api/orders/42", Method: "GET", Protocol: "oidc", IDP: "corp", ClientID: "billing"}
	v := Verification{Valid: true, Kind: config.AcceptCountersig, Alg: "ML-DSA-65", KID: "k1"}
	for b.Loop() {
		if d := e.Decide(in, v); d.Outcome != decision.Allow {
			b.Fatal(d)
		}
	}
}
