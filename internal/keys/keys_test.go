package keys

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"
)

func TestRoundTripEveryAlgorithm(t *testing.T) {
	for _, alg := range Algorithms() {
		t.Run(string(alg), func(t *testing.T) {
			priv, err := GeneratePrivate(alg)
			if err != nil {
				t.Fatal(err)
			}
			if len(priv) != alg.PrivateKeySize() {
				t.Fatalf("private material is %d bytes", len(priv))
			}
			s, err := NewSoftSigner(alg, priv, BackendLocal)
			if err != nil {
				t.Fatal(err)
			}
			if s.Algorithm() != alg || s.Backend() != BackendLocal || s.KID() != s.Public().KID {
				t.Fatal("signer metadata wrong")
			}
			msg := []byte("header.payload")
			sig, err := s.Sign(context.Background(), msg)
			if err != nil {
				t.Fatal(err)
			}
			if len(sig) != alg.SignatureSize() {
				t.Fatalf("signature %d bytes, want %d", len(sig), alg.SignatureSize())
			}
			pk := s.Public()
			if err := pk.Check(); err != nil {
				t.Fatal(err)
			}
			if err := Verify(pk, msg, sig); err != nil {
				t.Fatal(err)
			}
			if err := Verify(pk, append(msg, 'x'), sig); !errors.Is(err, ErrBadSignature) {
				t.Fatalf("changed message: %v", err)
			}
			sig[0] ^= 1
			if err := Verify(pk, msg, sig); !errors.Is(err, ErrBadSignature) {
				t.Fatalf("changed signature: %v", err)
			}
			// Same private material gives the same KID.
			s2, _ := NewSoftSigner(alg, priv, BackendVaultKV)
			if s2.KID() != s.KID() {
				t.Fatal("KID depends on backend")
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if _, err := s.Sign(ctx, msg); err == nil {
				t.Fatal("signed with a cancelled context")
			}
		})
	}
}

func TestUnknownAlgorithmRejected(t *testing.T) {
	for _, a := range []string{"none", "RS256", "ml-dsa-65", "", "SLH-DSA-SHA2-128s"} {
		if _, err := ParseAlgorithm(a); !errors.Is(err, ErrUnknownAlgorithm) {
			t.Errorf("%q accepted", a)
		}
		if err := Verify(PublicKey{Alg: Algorithm(a), Raw: make([]byte, 32)}, nil, nil); !errors.Is(err, ErrUnknownAlgorithm) {
			t.Errorf("Verify with %q: %v", a, err)
		}
		if _, err := GeneratePrivate(Algorithm(a)); !errors.Is(err, ErrUnknownAlgorithm) {
			t.Errorf("GeneratePrivate %q: %v", a, err)
		}
		if _, err := NewSoftSigner(Algorithm(a), make([]byte, 32), BackendLocal); !errors.Is(err, ErrUnknownAlgorithm) {
			t.Errorf("NewSoftSigner %q: %v", a, err)
		}
		if err := (PublicKey{Alg: Algorithm(a)}).Check(); err == nil {
			t.Errorf("Check %q passed", a)
		}
	}
	if Algorithm("x").PublicKeySize() != 0 || Algorithm("x").SignatureSize() != 0 {
		t.Fatal("sizes for unknown algorithm")
	}
}

func TestKIDStable(t *testing.T) {
	pub := []byte("a fixed public key used only to check derivation")
	got := NewKID(MLDSA65, pub)
	if got != NewKID(MLDSA65, pub) {
		t.Fatal("not stable")
	}
	if !regexp.MustCompile(`^ml-dsa-65-[a-z2-7]{12}$`).MatchString(got) {
		t.Fatalf("bad form %q", got)
	}
	// Pinned value: changing the derivation breaks every deployed key set.
	if got != "ml-dsa-65-k7ahplxxmg5t" {
		t.Fatalf("derivation changed: %q", got)
	}
	if !strings.HasPrefix(NewKID(SLHDSASHAKE128s, pub), "slh-dsa-shake-128s-") {
		t.Fatal(NewKID(SLHDSASHAKE128s, pub))
	}
	if NewKID(MLDSA44, pub) == NewKID(MLDSA44, append(pub, 0)) {
		t.Fatal("collision")
	}
}

func TestWrongLengthKeysRejected(t *testing.T) {
	for _, alg := range Algorithms() {
		raw := make([]byte, alg.PublicKeySize()+1)
		pk := PublicKey{KID: NewKID(alg, raw), Alg: alg, Raw: raw}
		if err := pk.Check(); !errors.Is(err, ErrKeySize) {
			t.Errorf("%s long public key: %v", alg, err)
		}
		if err := Verify(PublicKey{Alg: alg, Raw: raw[2:]}, nil, nil); !errors.Is(err, ErrKeySize) {
			t.Errorf("%s short public key in Verify: %v", alg, err)
		}
		if _, err := NewSoftSigner(alg, make([]byte, alg.PrivateKeySize()-1), BackendLocal); !errors.Is(err, ErrKeySize) {
			t.Errorf("%s short private key: %v", alg, err)
		}
	}
}

func TestCheckRejectsMismatchedKID(t *testing.T) {
	priv, _ := GeneratePrivate(MLDSA44)
	s, _ := NewSoftSigner(MLDSA44, priv, BackendLocal)
	pk := s.Public()
	pk.KID = "ml-dsa-44-aaaaaaaaaaaa"
	if err := pk.Check(); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatal(err)
	}
	if _, err := NewSet(pk); err == nil {
		t.Fatal("set accepted a mismatched KID")
	}
}

func TestSetAndMerge(t *testing.T) {
	var pks []PublicKey
	for range 2 {
		priv, _ := GeneratePrivate(MLDSA44)
		s, _ := NewSoftSigner(MLDSA44, priv, BackendLocal)
		pks = append(pks, s.Public())
	}
	a, err := NewSet(pks[0], pks[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Keys()) != 1 {
		t.Fatal("duplicate kept")
	}
	b, _ := NewSet(pks[1])
	m := Merge(a, nil, b, a)
	if len(m.Keys()) != 2 {
		t.Fatalf("%d keys", len(m.Keys()))
	}
	if _, ok := m.Lookup(pks[1].KID); !ok {
		t.Fatal("lookup failed")
	}
	if _, ok := m.Lookup("nope"); ok {
		t.Fatal("found unknown")
	}
	if _, ok := a.Lookup("nope"); ok {
		t.Fatal("found unknown")
	}
	if !MLDSA87.IsMLDSA() || MLDSA87.IsSLHDSA() || !SLHDSASHAKE256s.IsSLHDSA() {
		t.Fatal("family checks")
	}
}

func TestJoin(t *testing.T) {
	a, b := testKey(t), testKey(t)
	sa, _ := NewSet(a)
	sb, _ := NewSet(b, a)
	j := Join(sa, nil, sb)
	if _, ok := j.Lookup(b.KID); !ok {
		t.Fatal("second verifier not asked")
	}
	if _, ok := j.Lookup("nope"); ok {
		t.Fatal("unknown kid found")
	}
	if n := len(j.Keys()); n != 2 {
		t.Fatalf("%d keys, want 2 (duplicates removed)", n)
	}
}

func testKey(t *testing.T) PublicKey {
	t.Helper()
	priv, err := GeneratePrivate(MLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewSoftSigner(MLDSA44, priv, BackendLocal)
	if err != nil {
		t.Fatal(err)
	}
	return s.Public()
}

func TestSPKI(t *testing.T) {
	for _, alg := range []Algorithm{MLDSA44, MLDSA65, MLDSA87, SLHDSASHAKE128s, SLHDSASHAKE256s} {
		raw := make([]byte, alg.PublicKeySize())
		raw[0] = 1
		der, err := MarshalSPKI(alg, raw)
		if err != nil {
			t.Fatal(err)
		}
		got, a, err := ParseSPKI(der)
		if err != nil || a != alg || len(got) != len(raw) {
			t.Fatalf("%s: %v", alg, err)
		}
	}
	if _, err := MarshalSPKI("RS256", nil); err == nil {
		t.Fatal("unknown algorithm marshalled")
	}
	der, _ := MarshalSPKI(MLDSA44, make([]byte, 10))
	if _, _, err := ParseSPKI(der); err == nil {
		t.Fatal("short key accepted")
	}
	for _, bad := range [][]byte{{1, 2}, append(der, 0)} {
		if _, _, err := ParseSPKI(bad); err == nil {
			t.Fatal("garbage accepted")
		}
	}
}
