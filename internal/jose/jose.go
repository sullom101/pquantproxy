// Package jose is the small subset of JOSE that pquantproxy needs: compact JWS
// with a strict protected header, and JWK parsing for post-quantum "AKP"
// keys (RFC 9964). RSA and EC JWKs are parsed only so `pquantproxy scan` can
// report them; they are never used to verify anything.
//
// Every parser here rejects input before any cryptography runs when it is
// too large, has duplicate JSON keys, uses alg "none" or an algorithm not on
// the caller's allowlist, or carries "crit" or "b64" header parameters.
package jose

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

// Size limits.
const (
	// MaxCompactSize bounds a compact JWS. The largest supported signature
	// (SLH-DSA-SHAKE-256s, 29,792 bytes) is about 40 KB in base64url.
	MaxCompactSize = 128 << 10
	// MaxHeaderSize bounds the decoded protected header.
	MaxHeaderSize = 4 << 10
	// MaxJWKSSize bounds a JWK set document.
	MaxJWKSSize = 1 << 20
	// MaxJSONDepth bounds nesting in any JSON this package reads.
	MaxJSONDepth = 16
)

// Errors. ErrAlgNotAllowed is separate so callers can report it as its own
// reason.
var (
	ErrMalformed     = errors.New("malformed JOSE value")
	ErrAlgNotAllowed = errors.New("algorithm not allowed")
	ErrTooLarge      = errors.New("JOSE value too large")
)

var b64 = base64.RawURLEncoding.Strict() // Strict: only the canonical encoding decodes

// DecodeB64URL decodes unpadded base64url. Unlike encoding/base64 it refuses
// line breaks and every other character outside the alphabet, so each value
// has exactly one accepted spelling.
func DecodeB64URL(s string) ([]byte, error) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return nil, fmt.Errorf("%w: character %q is not base64url", ErrMalformed, c)
		}
	}
	return b64.DecodeString(s)
}

// Header is the protected header pquantproxy reads and writes.
type Header struct {
	Alg string `json:"alg"`
	KID string `json:"kid,omitempty"`
	Typ string `json:"typ,omitempty"`
}

// JWS is a parsed compact JWS. Its signature has not been checked.
type JWS struct {
	Header     Header
	RawHeader  string // base64url, as received
	RawPayload string // base64url, as received
	Payload    []byte
	Signature  []byte
}

// SigningInput returns ASCII(b64url(header) "." b64url(payload)).
func (j *JWS) SigningInput() []byte {
	return []byte(j.RawHeader + "." + j.RawPayload)
}

// ParseCompact splits and decodes a compact JWS. The header's alg must be
// in allowed; "none" is always refused.
func ParseCompact(s string, allowed []string) (*JWS, error) {
	if len(s) > MaxCompactSize {
		return nil, ErrTooLarge
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: a compact JWS has 3 parts, got %d", ErrMalformed, len(parts))
	}
	if len(parts[0]) > b64.EncodedLen(MaxHeaderSize) {
		return nil, ErrTooLarge
	}
	hb, err := DecodeB64URL(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: header is not base64url", ErrMalformed)
	}
	h, err := parseHeader(hb, allowed)
	if err != nil {
		return nil, err
	}
	payload, err := DecodeB64URL(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: payload is not base64url", ErrMalformed)
	}
	sig, err := DecodeB64URL(parts[2])
	if err != nil || len(sig) == 0 {
		return nil, fmt.Errorf("%w: signature is not base64url", ErrMalformed)
	}
	return &JWS{Header: h, RawHeader: parts[0], RawPayload: parts[1], Payload: payload, Signature: sig}, nil
}

func parseHeader(b []byte, allowed []string) (Header, error) {
	var raw map[string]json.RawMessage
	if err := DecodeStrict(b, &raw); err != nil {
		return Header{}, err
	}
	for _, banned := range []string{"crit", "b64"} {
		if _, ok := raw[banned]; ok {
			return Header{}, fmt.Errorf("%w: header parameter %q is not supported", ErrMalformed, banned)
		}
	}
	var h Header
	if err := json.Unmarshal(b, &h); err != nil {
		return Header{}, fmt.Errorf("%w: header: %w", ErrMalformed, err)
	}
	if h.Alg == "" {
		return Header{}, fmt.Errorf("%w: header has no alg", ErrMalformed)
	}
	if strings.EqualFold(h.Alg, "none") || !slices.Contains(allowed, h.Alg) {
		return Header{}, fmt.Errorf("%w: %q", ErrAlgNotAllowed, h.Alg)
	}
	return h, nil
}

// Sign builds a compact JWS. sign receives the signing input.
func Sign(h Header, payload []byte, sign func([]byte) ([]byte, error)) (string, error) {
	hb, err := json.Marshal(h)
	if err != nil {
		return "", err
	}
	input := b64.EncodeToString(hb) + "." + b64.EncodeToString(payload)
	sig, err := sign([]byte(input))
	if err != nil {
		return "", err
	}
	return input + "." + b64.EncodeToString(sig), nil
}

// DecodeStrict unmarshals JSON into v after checking that no object has a
// duplicate key, nesting stays under MaxJSONDepth, and nothing follows the
// value.
func DecodeStrict(b []byte, v any) error {
	if err := CheckJSON(b); err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return nil
}

// CheckJSON reports duplicate object keys, excess nesting and trailing data.
func CheckJSON(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := walk(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("%w: data after the JSON value", ErrMalformed)
	}
	return nil
}

func walk(dec *json.Decoder, depth int) error {
	if depth > MaxJSONDepth {
		return fmt.Errorf("%w: JSON nested too deeply", ErrMalformed)
	}
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return fmt.Errorf("%w: %w", ErrMalformed, err)
			}
			k, _ := kt.(string)
			if seen[k] {
				return fmt.Errorf("%w: duplicate JSON key %q", ErrMalformed, k)
			}
			seen[k] = true
			if err := walk(dec, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := walk(dec, depth+1); err != nil {
				return err
			}
		}
	}
	if _, err := dec.Token(); err != nil { // closing delimiter
		return fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return nil
}
