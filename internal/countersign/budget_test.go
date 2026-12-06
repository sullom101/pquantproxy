package countersign

import (
	"context"
	"strings"
	"testing"

	"github.com/sullom101/pquantproxy/internal/keys"
)

// A real wrapped header over a 2 KiB token must fit the budget for every
// algorithm, or the gateway sizes init and check advise would be too small.
func TestHeaderBudgetHolds(t *testing.T) {
	token := []byte(strings.Repeat("a", 2048))
	c := claims()
	c.IDP = strings.Repeat("i", 64)
	c.Iss = "https://" + strings.Repeat("e", 120) + ".example.com"
	for _, alg := range keys.Algorithms() {
		if alg.IsSLHDSA() && testing.Short() {
			continue
		}
		s := newSigner(t, alg)
		jws, err := Sign(context.Background(), s, token, c)
		if err != nil {
			t.Fatal(err)
		}
		header := "Authorization: Bearer " + Wrap(token, jws)
		t.Logf("%s: detached %s header %d bytes, wrapped bearer header over a 2 KiB token %d bytes", alg, Header, len(Header)+2+len(jws), len(header))
		if got, budget := len(header), HeaderBudget(alg); got > budget {
			t.Errorf("%s: header is %d bytes, budget %d", alg, got, budget)
		}
	}
}
