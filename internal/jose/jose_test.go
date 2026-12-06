package jose

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/sullom101/pquantproxy/internal/keys"
)

var allow = []string{"ML-DSA-65", "ML-DSA-44"}

func enc(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func signer(t testing.TB) keys.Signer {
	t.Helper()
	priv, err := keys.GeneratePrivate(keys.MLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	s, err := keys.NewSoftSigner(keys.MLDSA44, priv, keys.BackendLocal)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSignParseVerify(t *testing.T) {
	s := signer(t)
	tok, err := Sign(Header{Alg: "ML-DSA-44", KID: s.KID(), Typ: "pqcs+jwt"}, []byte(`{"a":1}`), func(in []byte) ([]byte, error) {
		return s.Sign(context.Background(), in)
	})
	if err != nil {
		t.Fatal(err)
	}
	j, err := ParseCompact(tok, allow)
	if err != nil {
		t.Fatal(err)
	}
	if j.Header.KID != s.KID() || j.Header.Typ != "pqcs+jwt" || string(j.Payload) != `{"a":1}` {
		t.Fatalf("%+v", j)
	}
	if err := keys.Verify(s.Public(), j.SigningInput(), j.Signature); err != nil {
		t.Fatal(err)
	}
	if _, err := Sign(Header{Alg: "x"}, nil, func([]byte) ([]byte, error) { return nil, errors.New("boom") }); err == nil {
		t.Fatal("sign error lost")
	}
}

func TestParseCompactRejects(t *testing.T) {
	sig := enc("sig")
	cases := map[string]struct {
		in   string
		want error
	}{
		"none":            {enc(`{"alg":"none"}`) + ".e30." + sig, ErrAlgNotAllowed},
		"None":            {enc(`{"alg":"None"}`) + ".e30." + sig, ErrAlgNotAllowed},
		"RS256":           {enc(`{"alg":"RS256"}`) + ".e30." + sig, ErrAlgNotAllowed},
		"not allowlisted": {enc(`{"alg":"ML-DSA-87"}`) + ".e30." + sig, ErrAlgNotAllowed},
		"no alg":          {enc(`{"kid":"x"}`) + ".e30." + sig, ErrMalformed},
		"alg not string":  {enc(`{"alg":5}`) + ".e30." + sig, ErrMalformed},
		"crit":            {enc(`{"alg":"ML-DSA-65","crit":["exp"]}`) + ".e30." + sig, ErrMalformed},
		"b64":             {enc(`{"alg":"ML-DSA-65","b64":false}`) + ".e30." + sig, ErrMalformed},
		"duplicate alg":   {enc(`{"alg":"ML-DSA-65","alg":"none"}`) + ".e30." + sig, ErrMalformed},
		"trailing":        {enc(`{"alg":"ML-DSA-65"}x`) + ".e30." + sig, ErrMalformed},
		"two parts":       {"a.b", ErrMalformed},
		"four parts":      {"a.b.c.d", ErrMalformed},
		"bad header b64":  {"!!.e30." + sig, ErrMalformed},
		"bad payload b64": {enc(`{"alg":"ML-DSA-65"}`) + ".!!." + sig, ErrMalformed},
		"bad sig b64":     {enc(`{"alg":"ML-DSA-65"}`) + ".e30.!!", ErrMalformed},
		"empty sig":       {enc(`{"alg":"ML-DSA-65"}`) + ".e30.", ErrMalformed},
		"padded b64":      {enc(`{"alg":"ML-DSA-65"}`) + "=.e30." + sig, ErrMalformed},
		"header array":    {enc(`["alg"]`) + ".e30." + sig, ErrMalformed},
		"too large":       {strings.Repeat("a", MaxCompactSize+1), ErrTooLarge},
		"header too big":  {strings.Repeat("a", 6000) + ".e30." + sig, ErrTooLarge},
	}
	for name, c := range cases {
		if _, err := ParseCompact(c.in, allow); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
}

func TestCheckJSON(t *testing.T) {
	bad := []string{
		`{"a":1,"a":2}`,
		`{"x":{"a":1,"a":2}}`,
		`[{"a":1,"a":1}]`,
		`{"a":1}{}`,
		`{"a":`,
		strings.Repeat("[", MaxJSONDepth+2) + strings.Repeat("]", MaxJSONDepth+2),
		``,
	}
	for _, b := range bad {
		if err := CheckJSON([]byte(b)); !errors.Is(err, ErrMalformed) {
			t.Errorf("%q accepted", b)
		}
	}
	for _, g := range []string{`{"a":{"a":1},"b":[1,{"a":2}]}`, `1`, `"x"`, `[]`} {
		if err := CheckJSON([]byte(g)); err != nil {
			t.Errorf("%q: %v", g, err)
		}
	}
	var v struct{ A int }
	if err := DecodeStrict([]byte(`{"A":"x"}`), &v); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
}

func TestJWK(t *testing.T) {
	s := signer(t)
	j := FromPublicKey(s.Public())
	b, _ := json.Marshal(j)
	k, err := ParseJWK(b)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := k.PublicKey([]keys.Algorithm{keys.MLDSA44})
	if err != nil || pk.KID != s.KID() || string(pk.Raw) != string(s.Public().Raw) {
		t.Fatalf("%v %+v", err, pk)
	}
	if _, err := k.PublicKey([]keys.Algorithm{keys.MLDSA65}); !errors.Is(err, ErrAlgNotAllowed) {
		t.Fatal(err)
	}
	// An IdP may use its own kid; without one the derived KID is used.
	k.KID = "idp-key-1"
	if pk, _ := k.PublicKey([]keys.Algorithm{keys.MLDSA44}); pk.KID != "idp-key-1" {
		t.Fatal(pk.KID)
	}
	k.KID = ""
	if pk, _ := k.PublicKey([]keys.Algorithm{keys.MLDSA44}); pk.KID != s.KID() {
		t.Fatal(pk.KID)
	}
	short := k
	short.Pub = enc("short")
	if _, err := short.PublicKey([]keys.Algorithm{keys.MLDSA44}); !errors.Is(err, keys.ErrKeySize) {
		t.Fatal(err)
	}
	short.Pub = "!!"
	if _, err := short.PublicKey([]keys.Algorithm{keys.MLDSA44}); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
	rsa := JWK{Kty: "RSA", N: "AQAB", E: "AQAB"}
	if _, err := rsa.PublicKey([]keys.Algorithm{keys.MLDSA44}); !errors.Is(err, ErrAlgNotAllowed) {
		t.Fatal("RSA key used for verification")
	}
	bad := map[string]string{
		"private material": `{"kty":"AKP","alg":"ML-DSA-44","pub":"AA","priv":"AA"}`,
		"RSA d":            `{"kty":"RSA","n":"AQAB","e":"AQAB","d":"AA"}`,
		"needs alg":        `{"kty":"AKP","pub":"AA"}`,
		"needs n":          `{"kty":"RSA","e":"AQAB"}`,
		"needs crv":        `{"kty":"EC","x":"AA"}`,
		"unsupported":      `{"kty":"oct"}`,
		"duplicate":        `{"kty":"AKP","kty":"RSA"}`,
		"wrong type":       `{"kty":5}`,
	}
	for name, in := range bad {
		if _, err := ParseJWK([]byte(in)); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := ParseJWK(make([]byte, MaxJWKSSize+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatal(err)
	}
}

func TestJWKS(t *testing.T) {
	s := signer(t)
	akp, _ := json.Marshal(FromPublicKey(s.Public()))
	doc := `{"keys":[` + string(akp) + `,{"kty":"RSA","kid":"r","n":"AQAB","e":"AQAB","alg":"RS256"},{"kty":"EC","crv":"P-256","x":"AA","y":"AA"},{"kty":"oct","k":"c2VjcmV0"},{"kty":"OKP","crv":"Ed25519","x":"AA"}]}`
	ks, err := ParseJWKS([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if len(ks) != 4 || ks[0].Kty != "AKP" || ks[1].Kty != "RSA" || ks[3].Kty != "OKP" {
		t.Fatalf("%+v", ks)
	}
	for _, b := range []string{`{}`, `{"keys":[{"kty":"AKP","alg":"x","pub":"AA","priv":"AA"}]}`, `{"keys":[],"keys":[]}`, `{"keys":5}`} {
		if _, err := ParseJWKS([]byte(b)); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", b, err)
		}
	}
	if _, err := ParseJWKS(make([]byte, MaxJWKSSize+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatal(err)
	}
}

func FuzzParseCompact(f *testing.F) {
	s := signer(f)
	good, _ := Sign(Header{Alg: "ML-DSA-44", KID: s.KID()}, []byte(`{"v":2}`), func(in []byte) ([]byte, error) {
		return s.Sign(context.Background(), in)
	})
	f.Add(good)
	f.Add(enc(`{"alg":"none"}`) + ".e30.")
	f.Add("a.b.c")
	f.Fuzz(func(t *testing.T, in string) {
		j, err := ParseCompact(in, allow)
		if err != nil {
			return
		}
		if j.Header.Alg != "ML-DSA-65" && j.Header.Alg != "ML-DSA-44" {
			t.Fatalf("alg %q passed the allowlist", j.Header.Alg)
		}
		// A mutated value must never verify unless it is the original.
		if in != good && keys.Verify(s.Public(), j.SigningInput(), j.Signature) == nil {
			t.Fatalf("mutated JWS verified: %q", in)
		}
	})
}

func FuzzParseJWKS(f *testing.F) {
	s := signer(f)
	akp, _ := json.Marshal(FromPublicKey(s.Public()))
	f.Add([]byte(`{"keys":[` + string(akp) + `]}`))
	f.Add([]byte(`{"keys":[{"kty":"RSA","n":"AQAB","e":"AQAB"}]}`))
	f.Add([]byte(`{"keys":[{"kty":"AKP","alg":"ML-DSA-44","pub":"AA","priv":"AA"}]}`))
	f.Fuzz(func(t *testing.T, in []byte) {
		ks, err := ParseJWKS(in)
		if err != nil {
			return
		}
		for _, k := range ks {
			pk, err := k.PublicKey(keys.Algorithms())
			if err != nil {
				continue
			}
			if k.Kty != "AKP" || pk.Alg.PublicKeySize() != len(pk.Raw) {
				t.Fatalf("bad key accepted: %+v", k)
			}
		}
	})
}

func TestDecodeB64URLStrict(t *testing.T) {
	for _, s := range []string{"AA\r", "A\nA", "AA==", "A+", "A/", "00"} {
		if _, err := DecodeB64URL(s); err == nil {
			t.Errorf("%q decoded", s)
		}
	}
	if b, err := DecodeB64URL("AAE"); err != nil || len(b) != 2 {
		t.Fatal(err)
	}
}
