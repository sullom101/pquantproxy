package countersign

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/keys"
)

const tok = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln"

func newSigner(t testing.TB, alg keys.Algorithm) *keys.SoftSigner {
	t.Helper()
	priv, err := keys.GeneratePrivate(alg)
	if err != nil {
		t.Fatal(err)
	}
	s, err := keys.NewSoftSigner(alg, priv, keys.BackendLocal)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func setOf(t testing.TB, ss ...keys.Signer) *keys.Set {
	t.Helper()
	var pks []keys.PublicKey
	for _, s := range ss {
		pks = append(pks, s.Public())
	}
	set, err := keys.NewSet(pks...)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

var t0 = time.Unix(1_800_000_000, 0)

func expect() Expect {
	return Expect{Uses: BearerUses, Now: t0.Add(time.Minute), Skew: time.Minute, MaxLifetime: time.Hour, Algs: keys.Algorithms()}
}

func claims() Claims {
	return Claims{Use: UseAccessToken, IDP: "okta", Iss: "https://edge", IAT: t0.Unix(), Exp: t0.Add(time.Hour).Unix()}
}

func TestSignVerifyRoundTrip(t *testing.T) {
	s := newSigner(t, keys.MLDSA65)
	jws, err := Sign(context.Background(), s, []byte(tok), claims())
	if err != nil {
		t.Fatal(err)
	}
	res, err := Verify(setOf(t, s), []byte(tok), jws, expect())
	if err != nil {
		t.Fatal(err)
	}
	if res.KID != s.KID() || res.Alg != keys.MLDSA65 || res.IDP != "okta" || res.Iss != "https://edge" || res.Use != UseAccessToken || !res.Exp.Equal(t0.Add(time.Hour)) {
		t.Fatalf("%+v", res)
	}
	w := Wrap([]byte(tok), jws)
	if !IsWrapped(w) || IsWrapped(tok) || IsWrapped(jws) {
		t.Fatal("IsWrapped")
	}
	gotTok, gotJWS, err := Unwrap(w)
	if err != nil || string(gotTok) != tok || gotJWS != jws {
		t.Fatalf("unwrap: %v", err)
	}
}

func TestEachError(t *testing.T) {
	s := newSigner(t, keys.MLDSA44)
	other := newSigner(t, keys.MLDSA44)
	set := setOf(t, s)
	ctx := context.Background()
	good, _ := Sign(ctx, s, []byte(tok), claims())
	saml := claims()
	saml.Use = UseSAML
	samlJWS, _ := Sign(ctx, s, []byte(tok), saml)
	long := claims()
	long.Exp = t0.Add(2 * time.Hour).Unix()
	longJWS, _ := Sign(ctx, s, []byte(tok), long)
	byOther, _ := Sign(ctx, other, []byte(tok), claims())
	parts := strings.Split(good, ".")
	sig := []byte(parts[2])
	// Change one character to another valid base64url character (flipping
	// a bit could leave the alphabet, which would be "malformed").
	if sig[3] == 'A' {
		sig[3] = 'B'
	} else {
		sig[3] = 'A'
	}
	bad := parts[0] + "." + parts[1] + "." + string(sig)
	late := expect()
	late.Now = t0.Add(time.Hour + time.Minute)
	early := expect()
	early.Now = t0.Add(-2 * time.Minute)
	only65 := expect()
	only65.Algs = []keys.Algorithm{keys.MLDSA65}

	cases := []struct {
		name  string
		token string
		jws   string
		e     Expect
		want  error
	}{
		{"malformed", tok, "x.y", expect(), ErrMalformed},
		{"alg_not_allowed", tok, good, only65, ErrAlgNotAllowed},
		{"unknown_kid", tok, byOther, expect(), ErrUnknownKID},
		{"bad_signature", tok, bad, expect(), ErrBadSignature},
		{"token_mismatch", tok + "x", good, expect(), ErrTokenMismatch},
		{"wrong_use", tok, samlJWS, expect(), ErrWrongUse},
		{"expired", tok, good, late, ErrExpired},
		{"not_yet_valid", tok, good, early, ErrNotYetValid},
		{"lifetime_too_long", tok, longJWS, expect(), ErrLifetimeTooLong},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Verify(set, []byte(c.token), c.jws, c.e)
			if !errors.Is(err, c.want) || Reason(err) != c.name {
				t.Fatalf("got %v (reason %q)", err, Reason(err))
			}
		})
	}
	if Reason(nil) != "" || Reason(errors.New("x")) != "" {
		t.Fatal("Reason of a foreign error")
	}
	// Any use is accepted when Uses is empty.
	anyUse := expect()
	anyUse.Uses = nil
	if _, err := Verify(set, []byte(tok), samlJWS, anyUse); err != nil {
		t.Fatal(err)
	}
	// No lifetime limit when MaxLifetime is 0.
	noMax := expect()
	noMax.MaxLifetime = 0
	if _, err := Verify(set, []byte(tok), longJWS, noMax); err != nil {
		t.Fatal(err)
	}
}

func TestSignRejects(t *testing.T) {
	s := newSigner(t, keys.MLDSA44)
	ctx := context.Background()
	c := claims()
	c.Use = "cookie"
	if _, err := Sign(ctx, s, []byte(tok), c); err == nil {
		t.Fatal("unknown use")
	}
	c = claims()
	c.Exp = c.IAT
	if _, err := Sign(ctx, s, []byte(tok), c); err == nil {
		t.Fatal("exp == iat")
	}
	if _, err := Sign(ctx, s, make([]byte, MaxTokenSize+1), claims()); err == nil {
		t.Fatal("oversized token")
	}
}

func TestUnwrapRejects(t *testing.T) {
	for _, v := range []string{"pqw2.a.b.c", "pqv1.a.b.c.d", "pqw2.!!.a.b.c", "pqw2..a.b.c", "pqw2." + strings.Repeat("a", 300<<10) + ".a.b.c"} {
		if _, _, err := Unwrap(v); !errors.Is(err, ErrMalformed) {
			t.Errorf("%.40q: %v", v, err)
		}
	}
}

// The detached header must fit common proxy header limits.
func TestHeaderSize(t *testing.T) {
	c := Claims{Use: UseAccessToken, IDP: "okta-staff", Iss: "https://edge.example.com", IAT: 1796364000, Exp: 1796367600}
	for alg, limit := range map[keys.Algorithm]int{keys.MLDSA65: 5000, keys.MLDSA87: 6600} {
		jws, err := Sign(context.Background(), newSigner(t, alg), []byte(tok), c)
		if err != nil {
			t.Fatal(err)
		}
		line := Header + ": " + jws
		if len(line) >= limit {
			t.Errorf("%s: header is %d bytes, limit %d", alg, len(line), limit)
		}
		t.Logf("%s: %d bytes", alg, len(line))
	}
}

func TestExpiry(t *testing.T) {
	now := time.Unix(1_000, 0)
	jwt := func(p string) string { return "e30." + b64.EncodeToString([]byte(p)) + ".c2ln" }
	cases := map[string]int64{
		jwt(`{"exp":1500}`):  1500,
		jwt(`{"exp":99999}`): 1_000 + 3600,
		jwt(`{"exp":500}`):   1_000 + 3600,
		jwt(`{}`):            1_000 + 3600,
		"opaque":             1_000 + 3600,
		"a.!!.c":             1_000 + 3600,
	}
	for in, want := range cases {
		if got := Expiry(in, now, time.Hour); got != want {
			t.Errorf("%s: %d want %d", in, got, want)
		}
	}
}

func FuzzVerify(f *testing.F) {
	s := newSigner(f, keys.MLDSA44)
	set := setOf(f, s)
	good, _ := Sign(context.Background(), s, []byte(tok), claims())
	f.Add([]byte(tok), good)
	f.Add([]byte(tok), "e30.e30.AA")
	f.Fuzz(func(t *testing.T, token []byte, jws string) {
		_, err := Verify(set, token, jws, expect())
		if err == nil && (jws != good || !bytes.Equal(token, []byte(tok))) {
			t.Fatalf("mutated input verified: %q %q", token, jws)
		}
		if err != nil && Reason(err) == "" {
			t.Fatalf("error without a reason: %v", err)
		}
	})
}

func FuzzUnwrap(f *testing.F) {
	s := newSigner(f, keys.MLDSA44)
	good, _ := Sign(context.Background(), s, []byte(tok), claims())
	w := Wrap([]byte(tok), good)
	f.Add(w)
	f.Add("pqw2.a.b.c.d")
	f.Fuzz(func(t *testing.T, v string) {
		token, jws, err := Unwrap(v)
		if err != nil {
			return
		}
		if Wrap(token, jws) != v && IsWrapped(v) {
			// Unwrap accepts only canonical base64url, so re-wrapping is exact.
			t.Fatalf("not canonical: %q", v)
		}
		if _, err := Verify(setOf(t, s), token, jws, expect()); err == nil && v != w {
			t.Fatalf("mutated wrapped value verified: %q", v)
		}
	})
}

func BenchmarkSignMLDSA65(b *testing.B) {
	s := newSigner(b, keys.MLDSA65)
	for b.Loop() {
		if _, err := Sign(context.Background(), s, []byte(tok), claims()); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyMLDSA65(b *testing.B) {
	s := newSigner(b, keys.MLDSA65)
	set := setOf(b, s)
	jws, _ := Sign(context.Background(), s, []byte(tok), claims())
	for b.Loop() {
		if _, err := Verify(set, []byte(tok), jws, expect()); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyMLDSA87(b *testing.B) {
	s := newSigner(b, keys.MLDSA87)
	set := setOf(b, s)
	jws, _ := Sign(context.Background(), s, []byte(tok), claims())
	for b.Loop() {
		if _, err := Verify(set, []byte(tok), jws, expect()); err != nil {
			b.Fatal(err)
		}
	}
}

func TestV1Hint(t *testing.T) {
	if _, _, err := Unwrap("pqv1.a.b.c.d"); !errors.Is(err, ErrV1) || Reason(err) != "malformed" {
		t.Fatalf("wrapped v1: %v", err)
	}
	if _, err := Verify(nil, []byte("t"), "pqv1.k.1.c2ln", Expect{}); !errors.Is(err, ErrV1) || Reason(err) != "malformed" {
		t.Fatalf("detached v1: %v", err)
	}
	if !strings.Contains(ErrV1.Error(), "upgrade the edge") {
		t.Fatal(ErrV1)
	}
}
