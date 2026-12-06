package keyset

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/jose"
	"github.com/sullom101/pquantproxy/internal/keys"
)

// Real roots must be SLH-DSA, whose signing takes seconds under the race
// detector. Most tests use ML-DSA-44 roots for speed; TestSLHDSARoot
// checks the production rules with a real SLH-DSA root.
var productionRootAlgorithms = slices.Clone(RootAlgorithms)

func TestMain(m *testing.M) {
	RootAlgorithms = append(RootAlgorithms, keys.MLDSA44)
	os.Exit(m.Run())
}

var (
	rootsOnce sync.Once
	rootA     keys.Signer
	rootB     keys.Signer
)

func roots(t testing.TB) (keys.Signer, keys.Signer) {
	t.Helper()
	rootsOnce.Do(func() {
		mk := func() keys.Signer {
			priv, err := keys.GeneratePrivate(keys.MLDSA44)
			if err != nil {
				panic(err)
			}
			s, err := keys.NewSoftSigner(keys.MLDSA44, priv, keys.BackendLocal)
			if err != nil {
				panic(err)
			}
			return s
		}
		rootA, rootB = mk(), mk()
	})
	return rootA, rootB
}

func edgeKey(t testing.TB, status string) keys.PublicKey {
	t.Helper()
	priv, _ := keys.GeneratePrivate(keys.MLDSA65)
	s, err := keys.NewSoftSigner(keys.MLDSA65, priv, keys.BackendLocal)
	if err != nil {
		t.Fatal(err)
	}
	pk := s.Public()
	pk.Status = status
	return pk
}

func keyOf(pk keys.PublicKey) Key {
	return Key{Kty: "AKP", Alg: string(pk.Alg), KID: pk.KID, Pub: jose.FromPublicKey(pk).Pub, Status: pk.Status}
}

func payload(seq uint64, ks ...keys.PublicKey) Payload {
	now := time.Now()
	p := Payload{Issuer: "https://edge.test", IDP: "okta", Seq: seq, IAT: now.Unix(), Exp: now.Add(time.Hour).Unix()}
	for _, k := range ks {
		p.Keys = append(p.Keys, keyOf(k))
	}
	return p
}

func signed(t testing.TB, p Payload, by ...keys.Signer) []byte {
	t.Helper()
	raw, err := Build(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range by {
		if raw, err = AddSignature(context.Background(), raw, s); err != nil {
			t.Fatal(err)
		}
	}
	return raw
}

func TestRules(t *testing.T) {
	a, b := roots(t)
	k := edgeKey(t, StatusActive)
	pinA := []keys.PublicKey{a.Public()}
	raw := signed(t, payload(5, k), a)

	s, err := Verify(raw, pinA, Expect{IDP: "okta"})
	if err != nil {
		t.Fatal(err)
	}
	if got := s.PublicKeys(time.Now(), 0, nil); len(got) != 1 || got[0].KID != k.KID || got[0].Status != StatusActive {
		t.Fatalf("%+v", got)
	}
	// Bad root signature: signed by a root that is not pinned, or tampered.
	if _, err := Verify(raw, []keys.PublicKey{b.Public()}, Expect{IDP: "okta"}); !errors.Is(err, ErrBadSignature) || Result(err) != "rejected_signature" {
		t.Fatalf("unpinned root: %v", err)
	}
	var doc Document
	_ = json.Unmarshal(raw, &doc)
	op := payload(6, edgeKey(t, StatusActive))
	op.V = Version
	other, _ := json.Marshal(op)
	doc.Payload = b64.EncodeToString(other)
	tampered, _ := json.Marshal(doc)
	if _, err := Verify(tampered, pinA, Expect{IDP: "okta"}); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("tampered payload: %v", err)
	}
	// Rollback.
	if _, err := Verify(raw, pinA, Expect{IDP: "okta", MinSeq: 6}); !errors.Is(err, ErrRollback) || Result(err) != "rollback" {
		t.Fatalf("rollback: %v", err)
	}
	if _, err := Verify(raw, pinA, Expect{IDP: "okta", MinSeq: 5}); err != nil {
		t.Fatalf("same seq must be accepted: %v", err)
	}
	// IdP name must match the registry entry.
	if _, err := Verify(raw, pinA, Expect{IDP: "entra"}); !errors.Is(err, ErrIDPMismatch) || Result(err) != "error" {
		t.Fatalf("idp: %v", err)
	}
	// Mismatched KID.
	p := payload(7, k)
	p.Keys[0].KID = "ml-dsa-65-0000000000000000"
	if _, err := Build(p); !errors.Is(err, ErrMalformed) || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("kid mismatch: %v", err)
	}
	// Expired: still returned, so the guard keeps using it.
	p = payload(8, k)
	p.IAT, p.Exp = time.Now().Add(-48*time.Hour).Unix(), time.Now().Add(-time.Hour).Unix()
	s, err = Verify(signed(t, p, a), pinA, Expect{IDP: "okta"})
	if err != nil || !s.Expired(time.Now()) || len(s.PublicKeys(time.Now(), 0, nil)) != 1 {
		t.Fatalf("expired: %v", err)
	}
}

func TestTwoRoots(t *testing.T) {
	a, b := roots(t)
	raw := signed(t, payload(1, edgeKey(t, StatusActive)), a, b)
	for _, pin := range [][]keys.PublicKey{{a.Public()}, {b.Public()}, {a.Public(), b.Public()}} {
		if _, err := Verify(raw, pin, Expect{IDP: "okta"}); err != nil {
			t.Fatalf("pinned %d roots: %v", len(pin), err)
		}
	}
	// Signing again with the same root replaces its signature.
	raw2, err := AddSignature(context.Background(), raw, a)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := Parse(raw2, false)
	if len(s.Doc.Signatures) != 2 {
		t.Fatalf("%d signatures", len(s.Doc.Signatures))
	}
}

func TestSLHDSARoot(t *testing.T) {
	saved := RootAlgorithms
	RootAlgorithms = productionRootAlgorithms
	defer func() { RootAlgorithms = saved }()
	priv, _ := keys.GeneratePrivate(keys.SLHDSASHAKE128s)
	slh, err := keys.NewSoftSigner(keys.SLHDSASHAKE128s, priv, keys.BackendLocal)
	if err != nil {
		t.Fatal(err)
	}
	raw := signed(t, payload(1, edgeKey(t, StatusActive)), slh)
	if _, err := Verify(raw, []keys.PublicKey{slh.Public()}, Expect{IDP: "okta"}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "root.pub")
	_ = WriteRootPublic(p, slh.Public())
	if pk, err := ReadRoot(p); err != nil || pk.KID != slh.KID() {
		t.Fatalf("%v %v", pk, err)
	}
	// Only SLH-DSA roots may sign or be pinned.
	priv, _ = keys.GeneratePrivate(keys.MLDSA65)
	ml, _ := keys.NewSoftSigner(keys.MLDSA65, priv, keys.BackendLocal)
	if _, err := AddSignature(context.Background(), raw, ml); err == nil {
		t.Fatal("ML-DSA root accepted for signing")
	}
	_ = WriteRootPublic(filepath.Join(dir, "ml.pub"), ml.Public())
	if _, err := ReadRoot(filepath.Join(dir, "ml.pub")); err == nil {
		t.Fatal("ML-DSA root accepted as a pinned root")
	}
}

func TestParseRejects(t *testing.T) {
	a, _ := roots(t)
	good := signed(t, payload(1, edgeKey(t, StatusActive)), a)
	var doc Document
	_ = json.Unmarshal(good, &doc)
	enc := func(v any) string { b, _ := json.Marshal(v); return b64.EncodeToString(b) }
	docWith := func(pl string) []byte { d := doc; d.Payload = pl; b, _ := json.Marshal(d); return b }
	k := edgeKey(t, StatusActive)
	cases := map[string][]byte{
		"not json":             []byte("{"),
		"unknown field":        []byte(`{"payload":"","signatures":[],"x":1}`),
		"no signatures":        docWith(doc.Payload)[:0],
		"too large":            make([]byte, MaxSize+1),
		"bad base64":           docWith("!!"),
		"version":              docWith(enc(map[string]any{"v": 2, "idp": "okta", "iat": 1, "exp": 2, "keys": []Key{keyOf(k)}})),
		"no idp":               docWith(enc(map[string]any{"v": 1, "iat": 1, "exp": 2, "keys": []Key{keyOf(k)}})),
		"exp before iat":       docWith(enc(map[string]any{"v": 1, "idp": "okta", "iat": 2, "exp": 2, "keys": []Key{keyOf(k)}})),
		"no keys":              docWith(enc(map[string]any{"v": 1, "idp": "okta", "iat": 1, "exp": 2, "keys": []Key{}})),
		"duplicate key":        docWith(enc(map[string]any{"v": 1, "idp": "okta", "iat": 1, "exp": 2, "keys": []Key{keyOf(k), keyOf(k)}})),
		"bad status":           docWith(enc(map[string]any{"v": 1, "idp": "okta", "iat": 1, "exp": 2, "keys": []Key{{Kty: "AKP", Alg: string(k.Alg), KID: k.KID, Pub: keyOf(k).Pub, Status: "old"}}})),
		"not AKP":              docWith(enc(map[string]any{"v": 1, "idp": "okta", "iat": 1, "exp": 2, "keys": []Key{{Kty: "RSA", Alg: string(k.Alg), KID: k.KID, Pub: keyOf(k).Pub, Status: "active"}}})),
		"unknown alg":          docWith(enc(map[string]any{"v": 1, "idp": "okta", "iat": 1, "exp": 2, "keys": []Key{{Kty: "AKP", Alg: "RS256", KID: k.KID, Pub: keyOf(k).Pub, Status: "active"}}})),
		"pub not base64":       docWith(enc(map[string]any{"v": 1, "idp": "okta", "iat": 1, "exp": 2, "keys": []Key{{Kty: "AKP", Alg: string(k.Alg), KID: k.KID, Pub: "!", Status: "active"}}})),
		"bad signature fields": []byte(`{"payload":"` + doc.Payload + `","signatures":[{"alg":"RS256","kid":"k","sig":"c2ln"}]}`),
	}
	cases["no signatures"] = []byte(`{"payload":"` + doc.Payload + `","signatures":[]}`)
	for name, raw := range cases {
		if _, err := Parse(raw, false); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Parse(cases["no signatures"], true); err != nil {
		t.Errorf("unsigned input for root sign: %v", err)
	}
}

func TestDescribe(t *testing.T) {
	a, _ := roots(t)
	p := payload(3, edgeKey(t, StatusActive), edgeKey(t, StatusNext))
	p.Exp = time.Now().Add(-time.Second).Unix()
	p.IAT = p.Exp - 10
	s, _ := Parse(signed(t, p, a), false)
	out := s.Describe(time.Now())
	for _, want := range []string{"IdP:     okta", "Seq:     3", "(expired)", "active", "next", a.KID()} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestNotBefore(t *testing.T) {
	a, _ := roots(t)
	now := time.Now()
	p := payload(1, edgeKey(t, StatusActive), edgeKey(t, StatusNext))
	p.Keys[1].NBF = now.Add(time.Hour).Unix()
	s, _ := Verify(signed(t, p, a), []keys.PublicKey{a.Public()}, Expect{IDP: "okta"})
	if n := len(s.PublicKeys(now, time.Minute, nil)); n != 1 {
		t.Fatalf("key before nbf used: %d", n)
	}
	if n := len(s.PublicKeys(now.Add(time.Hour), 0, nil)); n != 2 {
		t.Fatalf("key after nbf not used: %d", n)
	}
	if n := len(s.PublicKeys(now.Add(time.Hour), 0, []keys.Algorithm{keys.MLDSA87})); n != 0 {
		t.Fatalf("algorithm filter: %d", n)
	}
}

func FuzzKeysetParse(f *testing.F) {
	a, _ := roots(f)
	pk := edgeKey(f, StatusActive)
	f.Add(signed(f, payload(1, pk), a))
	f.Add([]byte(`{"payload":"e30","signatures":[]}`))
	f.Add([]byte(`{"payload":"","signatures":[{"alg":"SLH-DSA-SHAKE-128s","kid":"x","sig":"AA"}]}`))
	pin := []keys.PublicKey{a.Public()}
	f.Fuzz(func(t *testing.T, raw []byte) {
		s, err := Parse(raw, true)
		if err != nil {
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("parse error is not ErrMalformed: %v", err)
			}
			return
		}
		// Every key that parsed has a matching KID and a valid length.
		for _, k := range s.PublicKeys(time.Now(), 0, nil) {
			if k.KID != keys.NewKID(k.Alg, k.Raw) || k.Check() != nil {
				t.Fatalf("bad key accepted: %+v", k)
			}
		}
		_, _ = Verify(raw, pin, Expect{IDP: s.Payload.IDP})
	})
}
