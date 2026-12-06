// Package demo holds a deliberately tiny "legacy" RS256 JWT implementation
// used by the demo IdP and API. It stands in for whatever classical identity
// stack a customer already runs. Do not use it for anything real.
package demo

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/sullom101/pquantproxy/internal/jose"
	"github.com/sullom101/pquantproxy/internal/keys"
)

var b64 = base64.RawURLEncoding

// SignRS256 issues a JWT signed with RSA PKCS#1 v1.5 + SHA-256.
func SignRS256(key *rsa.PrivateKey, kid string, claims map[string]any) (string, error) {
	h, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": kid})
	c, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signing := b64.EncodeToString(h) + "." + b64.EncodeToString(c)
	d := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(nil, key, crypto.SHA256, d[:])
	if err != nil {
		return "", err
	}
	return signing + "." + b64.EncodeToString(sig), nil
}

// VerifyRS256 checks signature and expiry and returns the claims.
func VerifyRS256(pub *rsa.PublicKey, token string, now time.Time) (map[string]any, error) {
	p := strings.Split(token, ".")
	if len(p) != 3 {
		return nil, errors.New("jwt: malformed")
	}
	sig, err := b64.DecodeString(p[2])
	if err != nil {
		return nil, errors.New("jwt: malformed signature")
	}
	d := sha256.Sum256([]byte(p[0] + "." + p[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, d[:], sig); err != nil {
		return nil, errors.New("jwt: bad signature")
	}
	raw, err := b64.DecodeString(p[1])
	if err != nil {
		return nil, errors.New("jwt: malformed claims")
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		return nil, err
	}
	if exp, ok := claims["exp"].(float64); !ok || now.Unix() >= int64(exp) {
		return nil, errors.New("jwt: expired")
	}
	return claims, nil
}

// SignNative signs claims as an ML-DSA JWT (RFC 9964) with s.
func SignNative(ctx context.Context, s keys.Signer, claims map[string]any) (string, error) {
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	pub := s.Public()
	return jose.Sign(jose.Header{Alg: string(pub.Alg), KID: pub.KID, Typ: "at+jwt"}, payload, func(in []byte) ([]byte, error) {
		return s.Sign(ctx, in)
	})
}

// VerifyNative checks an ML-DSA JWT from SignNative against pub, and its
// expiry, and returns the claims. It is how the demo API stands in for an
// app that already understands post-quantum tokens.
func VerifyNative(pub keys.PublicKey, token string, now time.Time) (map[string]any, error) {
	j, err := jose.ParseCompact(token, []string{string(pub.Alg)})
	if err != nil {
		return nil, err
	}
	if err := keys.Verify(pub, j.SigningInput(), j.Signature); err != nil {
		return nil, errors.New("jwt: bad signature")
	}
	var claims map[string]any
	if err := json.Unmarshal(j.Payload, &claims); err != nil {
		return nil, err
	}
	if exp, ok := claims["exp"].(float64); !ok || now.Unix() >= int64(exp) {
		return nil, errors.New("jwt: expired")
	}
	return claims, nil
}

// IsNative reports whether token's header names an ML-DSA algorithm.
func IsNative(token string) bool {
	h, _, ok := strings.Cut(token, ".")
	if !ok {
		return false
	}
	raw, err := b64.DecodeString(h)
	if err != nil {
		return false
	}
	var hdr struct {
		Alg string `json:"alg"`
	}
	return json.Unmarshal(raw, &hdr) == nil && strings.HasPrefix(hdr.Alg, "ML-DSA-")
}
