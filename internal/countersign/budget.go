package countersign

import "github.com/sullom101/pquantproxy/internal/keys"

// budgetToken is the token size HeaderBudget plans for: most ID and access
// tokens are under 2 KiB.
const budgetToken = 2048

// HeaderBudget estimates the largest request header a countersignature
// with alg produces, in bytes: a wrapped Authorization header carries the
// original token (budgeted at 2 KiB, base64url-encoded), the base64url
// signature and about 800 bytes of header name, protected header and
// payload. Gateways must accept headers at least this large.
func HeaderBudget(alg keys.Algorithm) int {
	return b64len(budgetToken) + b64len(alg.SignatureSize()) + 800
}

func b64len(n int) int { return (n*4 + 2) / 3 }
