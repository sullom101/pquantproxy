// Package countersign adds a post-quantum signature (ML-DSA or SLH-DSA) on
// top of a token or form value that an identity provider already signed
// classically (RS256, ES256, ...). A guard that requires the
// countersignature rejects values a quantum attacker forged by recovering
// the classical signing key, because the attacker cannot also produce the
// post-quantum signature.
//
// Wire format (version 2) is a compact JWS:
//
//	header:  {"alg":"ML-DSA-65","kid":"ml-dsa-65-abcdefghijkl","typ":"pqcs+jwt"}
//	payload: {"v":2,"use":"access_token","th":"<b64url SHA-384(token)>",
//	          "idp":"okta-staff","iss":"https://edge.example.com","iat":...,"exp":...}
//
// It travels detached (PQ-Countersig header, PQCountersig form field,
// pq_*_countersig token-response fields) or wrapped together with the token
// as pqw2.<b64url(token)>.<jws> for clients that can send one header only.
package countersign

import (
	"context"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sullom101/pquantproxy/internal/jose"
	"github.com/sullom101/pquantproxy/internal/keys"
)

// Wire constants.
const (
	Version    = 2
	Typ        = "pqcs+jwt"
	WrapPrefix = "pqw2"

	Header             = "PQ-Countersig"
	FormField          = "PQCountersig"
	AccessTokenField   = "pq_access_token_countersig" //nolint:gosec // a JSON field name, not a credential
	IDTokenField       = "pq_id_token_countersig"     //nolint:gosec // a JSON field name, not a credential
	MaxTokenSize       = 64 << 10                     // largest token or form value we countersign
	maxWrappedOverhead = 8
)

// Uses: what the countersigned value is.
const (
	UseAccessToken = "access_token"
	UseIDToken     = "id_token"
	UseSAML        = "saml"
	UseWSFed       = "wsfed"
	UseSCIM        = "scim"
)

// AllUses lists every valid use.
func AllUses() []string {
	return []string{UseAccessToken, UseIDToken, UseSAML, UseWSFed, UseSCIM}
}

// Uses accepted by where the value was found.
var (
	BearerUses = []string{UseAccessToken, UseSCIM}
	FormUses   = []string{UseSAML, UseWSFed}
)

// Errors map one-to-one to decision reasons; Reason returns the name.
var (
	ErrMalformed       = errors.New("malformed")
	ErrAlgNotAllowed   = errors.New("alg_not_allowed")
	ErrUnknownKID      = errors.New("unknown_kid")
	ErrBadSignature    = errors.New("bad_signature")
	ErrTokenMismatch   = errors.New("token_mismatch")
	ErrWrongUse        = errors.New("wrong_use")
	ErrExpired         = errors.New("expired")
	ErrNotYetValid     = errors.New("not_yet_valid")
	ErrLifetimeTooLong = errors.New("lifetime_too_long")

	// ErrV1 is a pq-auth-proxy 0.2 value. It counts as malformed.
	ErrV1 = fmt.Errorf("%w: %s", ErrMalformed, V1Hint)
)

// V1Prefix starts every pq-auth-proxy 0.2 countersignature and wrapped token.
const V1Prefix = "pqv1."

// V1Hint is logged when a pq-auth-proxy 0.2 value arrives.
const V1Hint = "this is a pq-auth-proxy 0.2 countersignature; upgrade the edge"

// IsV1 reports whether v is a pq-auth-proxy 0.2 countersignature or wrapped token.
func IsV1(v string) bool { return strings.HasPrefix(v, V1Prefix) }

var reasons = []error{ErrMalformed, ErrAlgNotAllowed, ErrUnknownKID, ErrBadSignature, ErrTokenMismatch, ErrWrongUse, ErrExpired, ErrNotYetValid, ErrLifetimeTooLong}

// Reason returns the decision reason for an error from Verify or Unwrap,
// or "" if err is nil or not one of ours.
func Reason(err error) string {
	for _, r := range reasons {
		if errors.Is(err, r) {
			return r.Error()
		}
	}
	return ""
}

func fail(reason error, format string, a ...any) error {
	return fmt.Errorf("%w: %s", reason, fmt.Sprintf(format, a...))
}

var b64 = base64.RawURLEncoding.Strict() // Strict: only the canonical encoding decodes

// Claims are the signed fields. TH is set by Sign from the token bytes.
type Claims struct {
	Use, IDP, Iss string
	IAT, Exp      int64
	TH            []byte
}

type payload struct {
	V   int    `json:"v"`
	Use string `json:"use"`
	TH  string `json:"th"`
	IDP string `json:"idp,omitempty"`
	Iss string `json:"iss,omitempty"`
	IAT int64  `json:"iat"`
	Exp int64  `json:"exp"`
}

// TokenHash returns SHA-384 of the token bytes.
func TokenHash(token []byte) []byte {
	h := sha512.Sum384(token)
	return h[:]
}

// Sign countersigns token. c.TH is ignored; the hash of token is used.
func Sign(ctx context.Context, s keys.Signer, token []byte, c Claims) (string, error) {
	if !slices.Contains(AllUses(), c.Use) {
		return "", fmt.Errorf("countersign: unknown use %q", c.Use)
	}
	if c.Exp <= c.IAT {
		return "", errors.New("countersign: exp must be after iat")
	}
	if len(token) > MaxTokenSize {
		return "", fmt.Errorf("countersign: value is %d bytes, larger than the %d byte limit", len(token), MaxTokenSize)
	}
	p, err := json.Marshal(payload{V: Version, Use: c.Use, TH: b64.EncodeToString(TokenHash(token)), IDP: c.IDP, Iss: c.Iss, IAT: c.IAT, Exp: c.Exp})
	if err != nil {
		return "", err
	}
	h := jose.Header{Alg: string(s.Algorithm()), KID: s.KID(), Typ: Typ}
	return jose.Sign(h, p, func(in []byte) ([]byte, error) { return s.Sign(ctx, in) })
}

// Wrap joins a token and its countersignature into one value.
func Wrap(token []byte, jws string) string {
	return WrapPrefix + "." + b64.EncodeToString(token) + "." + jws
}

// IsWrapped reports whether v looks like a wrapped value.
func IsWrapped(v string) bool {
	return strings.HasPrefix(v, WrapPrefix+".") && strings.Count(v, ".") == 4
}

// Unwrap splits a wrapped value. It does not verify anything.
func Unwrap(v string) (token []byte, jws string, err error) {
	if len(v) > b64.EncodedLen(MaxTokenSize)+jose.MaxCompactSize+maxWrappedOverhead {
		return nil, "", fail(ErrMalformed, "wrapped value too large")
	}
	if IsV1(v) {
		return nil, "", ErrV1
	}
	parts := strings.Split(v, ".")
	if len(parts) != 5 || parts[0] != WrapPrefix {
		return nil, "", fail(ErrMalformed, "a wrapped value is %s.<token>.<header>.<payload>.<signature>", WrapPrefix)
	}
	token, err = jose.DecodeB64URL(parts[1])
	if err != nil || len(token) == 0 {
		return nil, "", fail(ErrMalformed, "wrapped token is not base64url")
	}
	return token, strings.Join(parts[2:], "."), nil
}

// Expect says what Verify accepts.
type Expect struct {
	Uses        []string // empty: any use
	Now         time.Time
	Skew        time.Duration
	MaxLifetime time.Duration // 0: no limit
	Algs        []keys.Algorithm
}

// Result describes a verified countersignature.
type Result struct {
	KID      string
	Alg      keys.Algorithm
	IDP, Iss string
	Use      string
	Exp      time.Time
}

// Verify checks jws against token. Errors wrap one of the Err* reasons.
func Verify(v keys.Verifier, token []byte, jws string, e Expect) (Result, error) {
	if IsV1(jws) {
		return Result{}, ErrV1
	}
	allowed := make([]string, 0, len(e.Algs))
	for _, a := range e.Algs {
		allowed = append(allowed, string(a))
	}
	j, err := jose.ParseCompact(jws, allowed)
	switch {
	case errors.Is(err, jose.ErrAlgNotAllowed):
		return Result{}, fail(ErrAlgNotAllowed, "%v", err)
	case err != nil:
		return Result{}, fail(ErrMalformed, "%v", err)
	}
	if j.Header.Typ != Typ {
		return Result{}, fail(ErrMalformed, "typ is %q, want %q", j.Header.Typ, Typ)
	}
	var p payload
	if err := jose.DecodeStrict(j.Payload, &p); err != nil {
		return Result{}, fail(ErrMalformed, "payload: %v", err)
	}
	if p.V != Version {
		return Result{}, fail(ErrMalformed, "version %d, want %d", p.V, Version)
	}
	th, err := jose.DecodeB64URL(p.TH)
	if err != nil || len(th) != sha512.Size384 {
		return Result{}, fail(ErrMalformed, "th is not a base64url SHA-384 hash")
	}
	if p.Exp <= p.IAT {
		return Result{}, fail(ErrMalformed, "exp is not after iat")
	}
	pk, ok := v.Lookup(j.Header.KID)
	if !ok {
		return Result{}, fail(ErrUnknownKID, "no trusted key %q", j.Header.KID)
	}
	// The trusted key's algorithm decides how to verify, never the header.
	if string(pk.Alg) != j.Header.Alg {
		return Result{}, fail(ErrAlgNotAllowed, "key %s is %s but the header says %s", pk.KID, pk.Alg, j.Header.Alg)
	}
	if err := keys.Verify(pk, j.SigningInput(), j.Signature); err != nil {
		return Result{}, fail(ErrBadSignature, "%v", err)
	}
	if subtle.ConstantTimeCompare(th, TokenHash(token)) != 1 {
		return Result{}, fail(ErrTokenMismatch, "the countersignature was made for a different value")
	}
	if len(e.Uses) > 0 && !slices.Contains(e.Uses, p.Use) {
		return Result{}, fail(ErrWrongUse, "use %q is not accepted here (accepted: %s)", p.Use, strings.Join(e.Uses, ", "))
	}
	now := e.Now.Unix()
	skew := int64(e.Skew / time.Second)
	if p.IAT > now+skew {
		return Result{}, fail(ErrNotYetValid, "issued at %d, now %d", p.IAT, now)
	}
	if p.Exp+skew <= now {
		return Result{}, fail(ErrExpired, "expired at %d, now %d", p.Exp, now)
	}
	if e.MaxLifetime > 0 && p.Exp-p.IAT > int64(e.MaxLifetime/time.Second) {
		return Result{}, fail(ErrLifetimeTooLong, "lifetime %ds is over the %s limit", p.Exp-p.IAT, e.MaxLifetime)
	}
	return Result{KID: pk.KID, Alg: pk.Alg, IDP: p.IDP, Iss: p.Iss, Use: p.Use, Exp: time.Unix(p.Exp, 0)}, nil
}

// Expiry picks a countersignature expiry: the token's own "exp" claim if it
// is a JWT with one, capped at now+maxTTL.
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
	if json.Unmarshal(raw, &claims) != nil || claims.Exp <= now.Unix() || claims.Exp > limit {
		return limit
	}
	return claims.Exp
}

// PeekIDP returns the idp claim of jws without verifying anything. Use it
// only to choose between two refusals (for example unknown_kid and
// keyset_unavailable), never to accept a request.
func PeekIDP(jws string) string {
	parts := strings.Split(jws, ".")
	if len(parts) != 3 || len(parts[1]) > jose.MaxCompactSize {
		return ""
	}
	b, err := jose.DecodeB64URL(parts[1])
	if err != nil {
		return ""
	}
	var p struct {
		IDP string `json:"idp"`
	}
	if json.Unmarshal(b, &p) != nil {
		return ""
	}
	return p.IDP
}
