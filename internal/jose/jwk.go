package jose

import (
	"encoding/json"
	"fmt"
	"slices"

	"github.com/sullom101/pquantproxy/internal/keys"
)

// JWK is a public JSON Web Key. Only "AKP" keys can become verification
// keys; "RSA", "EC" and "OKP" are kept for reporting.
type JWK struct {
	Kty string `json:"kty"`
	Alg string `json:"alg,omitempty"`
	KID string `json:"kid,omitempty"`
	Use string `json:"use,omitempty"`
	Pub string `json:"pub,omitempty"` // AKP
	N   string `json:"n,omitempty"`   // RSA
	E   string `json:"e,omitempty"`   // RSA
	Crv string `json:"crv,omitempty"` // EC, OKP
	X   string `json:"x,omitempty"`   // EC, OKP
	Y   string `json:"y,omitempty"`   // EC
}

// privateMembers would carry private key material; a public JWK with any of
// them is refused so secrets are never accepted from (or echoed to) a URL.
var privateMembers = []string{"priv", "d", "p", "q", "dp", "dq", "qi", "k", "oth", "seed"}

// ParseJWK parses one public JWK.
func ParseJWK(b []byte) (JWK, error) {
	if len(b) > MaxJWKSSize {
		return JWK{}, ErrTooLarge
	}
	var raw map[string]json.RawMessage
	if err := DecodeStrict(b, &raw); err != nil {
		return JWK{}, err
	}
	return fromRaw(raw)
}

func fromRaw(raw map[string]json.RawMessage) (JWK, error) {
	for _, m := range privateMembers {
		if _, ok := raw[m]; ok {
			return JWK{}, fmt.Errorf("%w: the key contains private material (%q); publish only public keys", ErrMalformed, m)
		}
	}
	b, _ := json.Marshal(raw)
	var k JWK
	if err := json.Unmarshal(b, &k); err != nil {
		return JWK{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	switch k.Kty {
	case "AKP":
		if k.Alg == "" || k.Pub == "" {
			return JWK{}, fmt.Errorf("%w: an AKP key needs alg and pub", ErrMalformed)
		}
	case "RSA":
		if k.N == "" || k.E == "" {
			return JWK{}, fmt.Errorf("%w: an RSA key needs n and e", ErrMalformed)
		}
	case "EC", "OKP":
		if k.Crv == "" || k.X == "" {
			return JWK{}, fmt.Errorf("%w: an %s key needs crv and x", ErrMalformed, k.Kty)
		}
	default:
		return JWK{}, fmt.Errorf("%w: unsupported key type %q", ErrMalformed, k.Kty)
	}
	return k, nil
}

// ParseJWKS parses a JWK set ({"keys":[...]}). Keys of an unsupported type
// are skipped, as RFC 7517 section 5 asks; a key with private material or a
// malformed supported key fails the whole set.
func ParseJWKS(b []byte) ([]JWK, error) {
	if len(b) > MaxJWKSSize {
		return nil, ErrTooLarge
	}
	var doc struct {
		Keys []map[string]json.RawMessage `json:"keys"`
	}
	if err := DecodeStrict(b, &doc); err != nil {
		return nil, err
	}
	if doc.Keys == nil {
		return nil, fmt.Errorf("%w: a JWK set needs a \"keys\" list", ErrMalformed)
	}
	out := make([]JWK, 0, len(doc.Keys))
	for _, raw := range doc.Keys {
		var kty string
		_ = json.Unmarshal(raw["kty"], &kty)
		if !slices.Contains([]string{"AKP", "RSA", "EC", "OKP"}, kty) {
			continue
		}
		k, err := fromRaw(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, nil
}

// PublicKey turns an AKP JWK into a verification key. The algorithm must be
// in allowed and the key must have the right length. The KID is the JWK's
// kid, or the derived KID if it has none.
func (k JWK) PublicKey(allowed []keys.Algorithm) (keys.PublicKey, error) {
	if k.Kty != "AKP" {
		return keys.PublicKey{}, fmt.Errorf("%w: only AKP keys can verify, this is %q", ErrAlgNotAllowed, k.Kty)
	}
	alg := keys.Algorithm(k.Alg)
	if !slices.Contains(allowed, alg) {
		return keys.PublicKey{}, fmt.Errorf("%w: %q", ErrAlgNotAllowed, k.Alg)
	}
	raw, err := DecodeB64URL(k.Pub)
	if err != nil {
		return keys.PublicKey{}, fmt.Errorf("%w: pub is not base64url", ErrMalformed)
	}
	kid := k.KID
	if kid == "" {
		kid = keys.NewKID(alg, raw)
	}
	pk := keys.PublicKey{KID: kid, Alg: alg, Raw: raw}
	pk2 := pk
	pk2.KID = keys.NewKID(alg, raw) // Check validates the key; the KID may be the IdP's own
	if err := pk2.Check(); err != nil {
		return keys.PublicKey{}, err
	}
	return pk, nil
}

// FromPublicKey builds the AKP JWK for pk.
func FromPublicKey(pk keys.PublicKey) JWK {
	return JWK{Kty: "AKP", Alg: string(pk.Alg), KID: pk.KID, Pub: b64.EncodeToString(pk.Raw)}
}
