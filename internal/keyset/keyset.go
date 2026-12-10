// Package keyset is the signed key-set document an edge publishes so guards
// can fetch its public keys:
//
//	{"payload": "<b64url(JSON)>", "signatures": [{"alg", "kid", "sig"}]}
//
// Each signature is over the ASCII bytes "pquantproxy-keyset-v1." + payload,
// made by an SLH-DSA root key whose public half guards pin. A document is
// valid if at least one signature verifies with a pinned root, so a root
// can be replaced by publishing with both the old and the new root for a
// while.
package keyset

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/sullom101/pquantproxy/internal/jose"
	"github.com/sullom101/pquantproxy/internal/keys"
)

// Format constants.
const (
	Version       = 1
	SigningPrefix = "pquantproxy-keyset-v1."
	MaxSize       = 1 << 20 // largest document accepted
	MaxKeys       = 64
	MaxSignatures = 8
)

// Key statuses.
const (
	StatusActive  = keys.StatusActive
	StatusNext    = keys.StatusNext
	StatusRetired = keys.StatusRetired
)

// Errors. Fetch results map them to metric labels with Result.
var (
	ErrMalformed    = errors.New("the key set is malformed")
	ErrBadSignature = errors.New("no pinned root signed this key set")
	ErrRollback     = errors.New("the key set is older than the one already in use (seq went down)")
	ErrIDPMismatch  = errors.New("the key set is for a different IdP")
	// ErrExpiredFirst refuses an expired key set as the first one a guard
	// loads. A guard with no key set has no sequence number to compare
	// with, so without this anyone who controls the key set URL could hand
	// it an old signed set that still lists a key removed since.
	ErrExpiredFirst = errors.New("the key set has expired, and this guard has no earlier one to compare it with; sign a new one (pquantproxy root sign) and publish it on the edge")
)

// Result maps an error to a pquantproxy_keyset_fetch_total result label.
func Result(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, ErrBadSignature):
		return "rejected_signature"
	case errors.Is(err, ErrRollback), errors.Is(err, ErrExpiredFirst):
		return "rollback"
	}
	return "error"
}

var b64 = base64.RawURLEncoding.Strict()

// Document is the published JSON.
type Document struct {
	Payload    string      `json:"payload"`
	Signatures []Signature `json:"signatures"`
}

// Signature is one root signature.
type Signature struct {
	Alg string `json:"alg"`
	KID string `json:"kid"`
	Sig string `json:"sig"`
}

// Payload is the signed content.
type Payload struct {
	V      int    `json:"v"`
	Issuer string `json:"issuer"`
	IDP    string `json:"idp"`
	Seq    uint64 `json:"seq"`
	IAT    int64  `json:"iat"`
	Exp    int64  `json:"exp"`
	Keys   []Key  `json:"keys"`
}

// Key is one published public key.
type Key struct {
	Kty    string `json:"kty"`
	Alg    string `json:"alg"`
	KID    string `json:"kid"`
	Pub    string `json:"pub"`
	Status string `json:"status"`
	NBF    int64  `json:"nbf,omitempty"`
}

// Set is a parsed (and, from Verify, verified) key set.
type Set struct {
	Raw     []byte
	Doc     Document
	Payload Payload
	keys    []keys.PublicKey // same order as Payload.Keys
}

func fail(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrMalformed, fmt.Sprintf(format, a...))
}

func decodeStrict(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if d.More() {
		return errors.New("extra data after the JSON object")
	}
	return nil
}

// Parse checks a document's structure. It does not check signatures. With
// unsigned, a document with no signatures is accepted (input to root sign).
func Parse(raw []byte, unsigned bool) (*Set, error) {
	if len(raw) > MaxSize {
		return nil, fail("larger than %d bytes", MaxSize)
	}
	s := &Set{Raw: raw}
	if err := decodeStrict(raw, &s.Doc); err != nil {
		return nil, fail("%v", err)
	}
	if n := len(s.Doc.Signatures); n > MaxSignatures || (n == 0 && !unsigned) {
		return nil, fail("it has %d signatures; 1 to %d are allowed", n, MaxSignatures)
	}
	for _, sg := range s.Doc.Signatures {
		if _, err := keys.ParseAlgorithm(sg.Alg); err != nil || sg.KID == "" || sg.Sig == "" {
			return nil, fail("a signature needs a known alg, a kid and a sig")
		}
	}
	pb, err := b64.DecodeString(s.Doc.Payload)
	if err != nil {
		return nil, fail("payload is not base64url")
	}
	if err := decodeStrict(pb, &s.Payload); err != nil {
		return nil, fail("payload: %v", err)
	}
	p := &s.Payload
	switch {
	case p.V != Version:
		return nil, fail("version %d is not supported (this build reads version %d)", p.V, Version)
	case p.IDP == "":
		return nil, fail("idp is empty")
	case p.Exp <= p.IAT:
		return nil, fail("exp must be after iat")
	case len(p.Keys) == 0 || len(p.Keys) > MaxKeys:
		return nil, fail("it has %d keys; 1 to %d are allowed", len(p.Keys), MaxKeys)
	}
	seen := map[string]bool{}
	for _, k := range p.Keys {
		pk, err := k.publicKey()
		if err != nil {
			return nil, err
		}
		if seen[pk.KID] {
			return nil, fail("key %s is listed twice", pk.KID)
		}
		seen[pk.KID] = true
		s.keys = append(s.keys, pk)
	}
	return s, nil
}

func (k Key) publicKey() (keys.PublicKey, error) {
	if k.Kty != "AKP" {
		return keys.PublicKey{}, fail("key %q has kty %q; only AKP is allowed", k.KID, k.Kty)
	}
	alg, err := keys.ParseAlgorithm(k.Alg)
	if err != nil {
		return keys.PublicKey{}, fail("key %q: %v", k.KID, err)
	}
	raw, err := jose.DecodeB64URL(k.Pub)
	if err != nil {
		return keys.PublicKey{}, fail("key %q: pub is not base64url", k.KID)
	}
	if want := keys.NewKID(alg, raw); k.KID != want {
		return keys.PublicKey{}, fail("key id %q does not match its public key (it should be %q)", k.KID, want)
	}
	if !slices.Contains([]string{StatusActive, StatusNext, StatusRetired}, k.Status) {
		return keys.PublicKey{}, fail("key %q has status %q; use active, next or retired", k.KID, k.Status)
	}
	pk := keys.PublicKey{KID: k.KID, Alg: alg, Raw: raw, Status: k.Status}
	if err := pk.Check(); err != nil {
		return keys.PublicKey{}, fail("key %q: %v", k.KID, err)
	}
	return pk, nil
}

// SigningInput is what a root signs.
func SigningInput(payloadB64 string) []byte { return []byte(SigningPrefix + payloadB64) }

// Expect says what Verify accepts beyond the root signature.
type Expect struct {
	IDP    string // must equal the payload idp
	MinSeq uint64 // the payload seq must be at least this
}

// Verify parses raw and checks it: at least one signature by a root, then
// the IdP name, then rollback. An expired set is still returned; callers
// decide (guards keep using it and alert).
func Verify(raw []byte, roots []keys.PublicKey, e Expect) (*Set, error) {
	s, err := Parse(raw, false)
	if err != nil {
		return nil, err
	}
	msg := SigningInput(s.Doc.Payload)
	ok := false
	for _, sg := range s.Doc.Signatures {
		for _, r := range roots {
			if r.KID != sg.KID || string(r.Alg) != sg.Alg {
				continue
			}
			sig, err := b64.DecodeString(sg.Sig)
			if err == nil && keys.Verify(r, msg, sig) == nil {
				ok = true
			}
		}
	}
	if !ok {
		return nil, ErrBadSignature
	}
	if s.Payload.IDP != e.IDP {
		return nil, fmt.Errorf("%w: it names %q, the IdP entry is %q", ErrIDPMismatch, s.Payload.IDP, e.IDP)
	}
	if s.Payload.Seq < e.MinSeq {
		return nil, fmt.Errorf("%w: got seq %d, already have %d", ErrRollback, s.Payload.Seq, e.MinSeq)
	}
	return s, nil
}

// Expired reports whether the set's exp has passed.
func (s *Set) Expired(now time.Time) bool { return now.Unix() >= s.Payload.Exp }

// IssuedAt is the set's iat.
func (s *Set) IssuedAt() time.Time { return time.Unix(s.Payload.IAT, 0) }

// ExpiresAt is the set's exp.
func (s *Set) ExpiresAt() time.Time { return time.Unix(s.Payload.Exp, 0) }

// PublicKeys returns the keys usable at now: of an allowed algorithm (all if
// algs is empty) and past their nbf (allowing skew).
func (s *Set) PublicKeys(now time.Time, skew time.Duration, algs []keys.Algorithm) []keys.PublicKey {
	var out []keys.PublicKey
	for i, pk := range s.keys {
		if len(algs) > 0 && !slices.Contains(algs, pk.Alg) {
			continue
		}
		if nbf := s.Payload.Keys[i].NBF; nbf != 0 && now.Add(skew).Unix() < nbf {
			continue
		}
		out = append(out, pk)
	}
	return out
}

// Build makes an unsigned document for p.
func Build(p Payload) ([]byte, error) {
	p.V = Version
	pb, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(Document{Payload: b64.EncodeToString(pb), Signatures: []Signature{}})
	if err != nil {
		return nil, err
	}
	if _, err := Parse(raw, true); err != nil {
		return nil, err
	}
	return raw, nil
}

// AddSignature signs a document (signed or not) with root and returns the
// new document. A signature by the same root is replaced.
func AddSignature(ctx context.Context, raw []byte, root keys.Signer) ([]byte, error) {
	if !slices.Contains(RootAlgorithms, root.Algorithm()) {
		return nil, fmt.Errorf("root key %s is %s; roots must be SLH-DSA (create one with: pquantproxy root init)", root.KID(), root.Algorithm())
	}
	s, err := Parse(raw, true)
	if err != nil {
		return nil, err
	}
	sig, err := root.Sign(ctx, SigningInput(s.Doc.Payload))
	if err != nil {
		return nil, fmt.Errorf("signing the key set: %w", err)
	}
	sigs := slices.DeleteFunc(s.Doc.Signatures, func(x Signature) bool { return x.KID == root.KID() })
	if len(sigs) >= MaxSignatures {
		return nil, fail("it already has %d signatures", len(sigs))
	}
	sigs = append(sigs, Signature{Alg: string(root.Algorithm()), KID: root.KID(), Sig: b64.EncodeToString(sig)})
	return json.Marshal(Document{Payload: s.Doc.Payload, Signatures: sigs})
}

// RootAlgorithms are the algorithms a root key may use.
var RootAlgorithms = []keys.Algorithm{keys.SLHDSASHAKE128s, keys.SLHDSASHAKE256s}

// WriteRootPublic writes a root public key file: one AKP JWK.
func WriteRootPublic(path string, pk keys.PublicKey) error {
	b, err := json.Marshal(jose.FromPublicKey(pk))
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644) //nolint:gosec // a public key, meant to be copied to guards
}

// ReadRoot reads a root public key file written by pquantproxy root init.
func ReadRoot(path string) (keys.PublicKey, error) {
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return keys.PublicKey{}, err
	}
	j, err := jose.ParseJWK(bytes.TrimSpace(b))
	if err != nil {
		return keys.PublicKey{}, fmt.Errorf("%s is not a root public key (expected the root.pub file from pquantproxy root init): %w", path, err)
	}
	pk, err := j.PublicKey(RootAlgorithms)
	if err != nil {
		return keys.PublicKey{}, fmt.Errorf("%s: %w (roots must be SLH-DSA keys)", path, err)
	}
	if want := keys.NewKID(pk.Alg, pk.Raw); pk.KID != want {
		return keys.PublicKey{}, fmt.Errorf("%s: key id %q does not match the key (it should be %q)", path, pk.KID, want)
	}
	return pk, nil
}

// ReadRoots reads several root files.
func ReadRoots(paths []string) ([]keys.PublicKey, error) {
	out := make([]keys.PublicKey, 0, len(paths))
	for _, p := range paths {
		pk, err := ReadRoot(p)
		if err != nil {
			return nil, err
		}
		out = append(out, pk)
	}
	return out, nil
}

// Describe returns a short human summary.
func (s *Set) Describe(now time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "IdP:     %s\nIssuer:  %s\nSeq:     %d\nIssued:  %s\nExpires: %s", s.Payload.IDP, s.Payload.Issuer, s.Payload.Seq,
		s.IssuedAt().UTC().Format(time.RFC3339), s.ExpiresAt().UTC().Format(time.RFC3339))
	if s.Expired(now) {
		b.WriteString(" (expired)")
	}
	b.WriteString("\nKeys:\n")
	for _, k := range s.Payload.Keys {
		fmt.Fprintf(&b, "  %-8s %s\n", k.Status, k.KID)
	}
	b.WriteString("Signed by:\n")
	for _, sg := range s.Doc.Signatures {
		fmt.Fprintf(&b, "  %s\n", sg.KID)
	}
	return b.String()
}
