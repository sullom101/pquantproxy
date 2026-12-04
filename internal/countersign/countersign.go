// Package countersign adds an ML-DSA (FIPS 204) signature on top of a token
// that an existing identity provider already signed classically (RS256,
// ES256, ...). A verifier that requires the countersignature rejects tokens a
// quantum attacker forged by recovering the classical signing key, because
// the attacker cannot also produce the ML-DSA signature.
//
// Two encodings share one signature construction:
//
//   - Wrapped:  pqv1.<kid>.<exp>.<b64url(token)>.<b64url(sig)>
//     Replaces the access token. Transparent to clients that treat access
//     tokens as opaque (RFC 6749 says they should). The guard unwraps it
//     and forwards the original token upstream.
//   - Detached: pqv1.<kid>.<exp>.<b64url(sig)>
//     Travels beside an unchanged token, for tokens clients must parse
//     (ID tokens) or headers that cannot grow.
//
// The signed message is "pqv1." + kid + "." + exp + "." + token, under the
// ML-DSA context string Context, so a countersignature can't be replayed for
// another purpose or another token.
package countersign

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/sullom101/pqproxy/internal/keyring"
)

// Prefix starts every v1 wrapped token; Context is the ML-DSA context string.
const (
	Prefix  = "pqv1"
	Context = "pqproxy/countersig/v1"
)

// Errors returned by Unwrap and Verify.
var (
	ErrMalformed  = errors.New("countersign: malformed countersignature")
	ErrUnknownKID = errors.New("countersign: unknown key id")
	ErrExpired    = errors.New("countersign: countersignature expired")
	ErrBadSig     = errors.New("countersign: signature does not verify")
)

var b64 = base64.RawURLEncoding

func message(kid string, exp int64, token string) []byte {
	return []byte(Prefix + "." + kid + "." + strconv.FormatInt(exp, 10) + "." + token)
}

// Expiry picks the countersignature lifetime: the token's own "exp" claim if
// it is a JWT with one, capped at now+maxTTL.
func Expiry(token string, now time.Time, maxTTL time.Duration) int64 {
	limit := now.Add(maxTTL).Unix()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return limit
	}
	raw, err := b64.DecodeString(parts[1])
	if err != nil {
		return limit
	}
	var claims struct {
		Exp int64 `json:"exp"`
	}
	if json.Unmarshal(raw, &claims) != nil || claims.Exp == 0 || claims.Exp > limit {
		return limit
	}
	return claims.Exp
}

// Wrap returns the wrapped form of token.
func Wrap(s keyring.Signer, token string, exp int64) (string, error) {
	sig, err := s.Sign(message(s.ActiveKID(), exp, token), Context)
	if err != nil {
		return "", err
	}
	return strings.Join([]string{Prefix, s.ActiveKID(), strconv.FormatInt(exp, 10), b64.EncodeToString([]byte(token)), b64.EncodeToString(sig)}, "."), nil
}

// Detached returns a countersignature to send beside token.
func Detached(s keyring.Signer, token string, exp int64) (string, error) {
	sig, err := s.Sign(message(s.ActiveKID(), exp, token), Context)
	if err != nil {
		return "", err
	}
	return strings.Join([]string{Prefix, s.ActiveKID(), strconv.FormatInt(exp, 10), b64.EncodeToString(sig)}, "."), nil
}

// IsWrapped reports whether a bearer value looks like a wrapped token.
func IsWrapped(v string) bool { return strings.HasPrefix(v, Prefix+".") && strings.Count(v, ".") == 4 }

// Result describes a verified countersignature.
type Result struct {
	KID   string
	Exp   time.Time
	Token string // the original, classically signed token
}

// Unwrap verifies a wrapped token and returns the original.
func Unwrap(v keyring.Verifier, wrapped string, now time.Time) (Result, error) {
	p := strings.Split(wrapped, ".")
	if len(p) != 5 || p[0] != Prefix {
		return Result{}, ErrMalformed
	}
	tok, err := b64.DecodeString(p[3])
	if err != nil {
		return Result{}, ErrMalformed
	}
	return verify(v, p[1], p[2], string(tok), p[4], now)
}

// VerifyDetached checks a detached countersignature against token.
func VerifyDetached(v keyring.Verifier, token, cs string, now time.Time) (Result, error) {
	p := strings.Split(cs, ".")
	if len(p) != 4 || p[0] != Prefix {
		return Result{}, ErrMalformed
	}
	return verify(v, p[1], p[2], token, p[3], now)
}

func verify(v keyring.Verifier, kid, expS, token, sigS string, now time.Time) (Result, error) {
	exp, err := strconv.ParseInt(expS, 10, 64)
	if err != nil {
		return Result{}, ErrMalformed
	}
	sig, err := b64.DecodeString(sigS)
	if err != nil {
		return Result{}, ErrMalformed
	}
	pk, ok := v.PublicKey(kid)
	if !ok {
		return Result{}, fmt.Errorf("%w: %q", ErrUnknownKID, kid)
	}
	// Check the signature before expiry so a forged value never reports
	// "expired" and leaks timing about which check failed first.
	if err := mldsa.Verify(pk, message(kid, exp, token), sig, &mldsa.Options{Context: Context}); err != nil {
		return Result{}, ErrBadSig
	}
	if now.Unix() >= exp {
		return Result{}, ErrExpired
	}
	return Result{KID: kid, Exp: time.Unix(exp, 0), Token: token}, nil
}
