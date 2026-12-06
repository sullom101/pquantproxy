package countersign

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/jose"
	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/slhdsa"
)

// The wire-format vectors live with the other known-answer vectors so that
// pkg/verify (and other implementations) can test against the same file.
var vectorsPath = filepath.Join("..", "..", "test", "vectors", "pquantproxy", "countersig-v2.json")

// VectorFile is the layout of countersig-v2.json.
type VectorFile struct {
	Description string       `json:"description"`
	Keys        []VectorKey  `json:"keys"`
	Cases       []VectorCase `json:"cases"`
}

// VectorKey is a trusted public key.
type VectorKey struct {
	KID string `json:"kid"`
	Alg string `json:"alg"`
	Pub string `json:"pub"` // base64url
}

// VectorCase is one input and its expected outcome.
type VectorCase struct {
	Name       string       `json:"name"`
	Value      string       `json:"value,omitempty"`      // detached: the countersigned token or form value
	Countersig string       `json:"countersig,omitempty"` // detached: the JWS
	Wrapped    string       `json:"wrapped,omitempty"`    // wrapped form instead of value+countersig
	Expect     VectorExpect `json:"expect"`
	Result     string       `json:"result"` // "ok" or a reason
	KID        string       `json:"kid,omitempty"`
	IDP        string       `json:"idp,omitempty"`
}

// VectorExpect is the verifier configuration for a case.
type VectorExpect struct {
	Uses               []string `json:"uses"`
	Now                int64    `json:"now"`
	SkewSeconds        int64    `json:"skew_seconds"`
	MaxLifetimeSeconds int64    `json:"max_lifetime_seconds"`
	Algs               []string `json:"algs"`
}

const vecToken = "eyJhbGciOiJSUzI1NiIsImtpZCI6InJzYS0xIn0.eyJpc3MiOiJodHRwczovL2lkcC5leGFtcGxlLmNvbSIsInN1YiI6ImFsaWNlIiwiZXhwIjoxNzk2MzY3NjAwfQ.c2lnbmF0dXJlLWJ5dGVz" //nolint:gosec // a fake RS256 token made up for the vectors

func vecSigners(t *testing.T) (ml65, ml87, slh *keys.SoftSigner) {
	t.Helper()
	var err error
	if ml65, err = keys.NewSoftSigner(keys.MLDSA65, bytes.Repeat([]byte{0x65}, 32), keys.BackendLocal); err != nil {
		t.Fatal(err)
	}
	if ml87, err = keys.NewSoftSigner(keys.MLDSA87, bytes.Repeat([]byte{0x87}, 32), keys.BackendLocal); err != nil {
		t.Fatal(err)
	}
	s := bytes.Repeat([]byte{0x12}, 16)
	sk, err := slhdsa.GenerateKeyFromSeeds(slhdsa.SHAKE128s, s, s, s)
	if err != nil {
		t.Fatal(err)
	}
	if slh, err = keys.NewSoftSigner(keys.SLHDSASHAKE128s, sk.Bytes(), keys.BackendLocal); err != nil {
		t.Fatal(err)
	}
	return ml65, ml87, slh
}

// generateVectors builds the vector file. Signing is randomized, so the
// file is generated once and committed; run with UPDATE_VECTORS=1 to
// rebuild it.
func generateVectors(t *testing.T) VectorFile {
	ml65, ml87, slh := vecSigners(t)
	ctx := context.Background()
	const iat, now = 1796364000, 1796364600
	all := []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-256s"}
	bearer := VectorExpect{Uses: BearerUses, Now: now, SkewSeconds: 60, MaxLifetimeSeconds: 3600, Algs: all}
	form := bearer
	form.Uses = FormUses
	claims := Claims{Use: UseAccessToken, IDP: "okta-staff", Iss: "https://edge.example.com", IAT: iat, Exp: iat + 3600}
	sign := func(s keys.Signer, token string, c Claims) string {
		j, err := Sign(ctx, s, []byte(token), c)
		if err != nil {
			t.Fatal(err)
		}
		return j
	}
	raw := func(s keys.Signer, h jose.Header, p string) string {
		j, err := jose.Sign(h, []byte(p), func(in []byte) ([]byte, error) { return s.Sign(ctx, in) })
		if err != nil {
			t.Fatal(err)
		}
		return j
	}
	good := sign(ml65, vecToken, claims)
	th := base64.RawURLEncoding.EncodeToString(TokenHash([]byte(vecToken)))
	samlValue := "PHNhbWxwOlJlc3BvbnNlIC8+"
	samlClaims := claims
	samlClaims.Use = UseSAML
	flipped := []byte(good)
	flipped[len(flipped)-5] ^= 0x01
	if flipped[len(flipped)-5] == '.' {
		t.Fatal("flip hit a separator")
	}
	short := claims
	short.Exp = iat + 7200
	future := claims
	future.IAT, future.Exp = now+600, now+1200
	onlyML65 := bearer
	onlyML65.Algs = []string{"ML-DSA-65"}
	pl := func(v int, use string) string {
		return `{"v":` + itoa(int64(v)) + `,"use":"` + use + `","th":"` + th + `","idp":"okta-staff","iss":"https://edge.example.com","iat":1796364000,"exp":1796367600}`
	}
	h65 := jose.Header{Alg: "ML-DSA-65", KID: ml65.KID(), Typ: Typ}

	cases := []VectorCase{
		{Name: "valid ML-DSA-65 access token", Value: vecToken, Countersig: good, Expect: bearer, Result: "ok", KID: ml65.KID(), IDP: "okta-staff"},
		{Name: "valid ML-DSA-87 access token", Value: vecToken, Countersig: sign(ml87, vecToken, claims), Expect: bearer, Result: "ok", KID: ml87.KID(), IDP: "okta-staff"},
		{Name: "valid SLH-DSA-SHAKE-128s SAML response", Value: samlValue, Countersig: sign(slh, samlValue, samlClaims), Expect: form, Result: "ok", KID: slh.KID(), IDP: "okta-staff"},
		{Name: "valid wrapped access token", Wrapped: Wrap([]byte(vecToken), good), Expect: bearer, Result: "ok", KID: ml65.KID(), IDP: "okta-staff"},
		{Name: "not a JWS", Value: vecToken, Countersig: "pqv1.k.1.c2ln", Expect: bearer, Result: "malformed"},
		{Name: "wrong typ", Value: vecToken, Countersig: raw(ml65, jose.Header{Alg: "ML-DSA-65", KID: ml65.KID(), Typ: "JWT"}, pl(2, "access_token")), Expect: bearer, Result: "malformed"},
		{Name: "version 1 payload", Value: vecToken, Countersig: raw(ml65, h65, pl(1, "access_token")), Expect: bearer, Result: "malformed"},
		{Name: "duplicate payload key", Value: vecToken, Countersig: raw(ml65, h65, `{"v":2,"v":2,"use":"access_token","th":"`+th+`","iat":1796364000,"exp":1796367600}`), Expect: bearer, Result: "malformed"},
		{Name: "bad wrapped token encoding", Wrapped: "pqw2.!!!." + good, Expect: bearer, Result: "malformed"},
		{Name: "alg none", Value: vecToken, Countersig: base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","kid":"`+ml65.KID()+`","typ":"pqcs+jwt"}`)) + "." + base64.RawURLEncoding.EncodeToString([]byte(pl(2, "access_token"))) + ".AA", Expect: bearer, Result: "alg_not_allowed"},
		{Name: "alg not in allowlist", Value: vecToken, Countersig: sign(ml87, vecToken, claims), Expect: onlyML65, Result: "alg_not_allowed"},
		{Name: "header alg differs from key alg", Value: vecToken, Countersig: raw(ml65, jose.Header{Alg: "ML-DSA-87", KID: ml65.KID(), Typ: Typ}, pl(2, "access_token")), Expect: bearer, Result: "alg_not_allowed"},
		{Name: "unknown kid", Value: vecToken, Countersig: raw(ml65, jose.Header{Alg: "ML-DSA-65", KID: "ml-dsa-65-aaaaaaaaaaaa", Typ: Typ}, pl(2, "access_token")), Expect: bearer, Result: "unknown_kid"},
		{Name: "signature changed", Value: vecToken, Countersig: string(flipped), Expect: bearer, Result: "bad_signature"},
		{Name: "signature from another message", Value: vecToken, Countersig: spliceSig(good, sign(ml65, "other", claims)), Expect: bearer, Result: "bad_signature"},
		{Name: "different token", Value: vecToken + "x", Countersig: good, Expect: bearer, Result: "token_mismatch"},
		{Name: "SAML countersignature sent as a bearer token", Value: samlValue, Countersig: sign(slh, samlValue, samlClaims), Expect: bearer, Result: "wrong_use"},
		{Name: "access token countersignature in a form", Value: vecToken, Countersig: good, Expect: form, Result: "wrong_use"},
		{Name: "expired", Value: vecToken, Countersig: good, Expect: withNow(bearer, iat+3600+60), Result: "expired"},
		{Name: "within skew after exp", Value: vecToken, Countersig: good, Expect: withNow(bearer, iat+3600+59), Result: "ok", KID: ml65.KID(), IDP: "okta-staff"},
		{Name: "not yet valid", Value: vecToken, Countersig: sign(ml65, vecToken, future), Expect: bearer, Result: "not_yet_valid"},
		{Name: "lifetime too long", Value: vecToken, Countersig: sign(ml65, vecToken, short), Expect: bearer, Result: "lifetime_too_long"},
	}
	return VectorFile{
		Description: "pquantproxy countersignature v2 wire-format vectors. Each case gives a value and its countersignature (or the wrapped form), the verifier settings, and the expected result: \"ok\" or the decision reason.",
		Keys: []VectorKey{
			{KID: ml65.KID(), Alg: string(ml65.Algorithm()), Pub: base64.RawURLEncoding.EncodeToString(ml65.Public().Raw)},
			{KID: ml87.KID(), Alg: string(ml87.Algorithm()), Pub: base64.RawURLEncoding.EncodeToString(ml87.Public().Raw)},
			{KID: slh.KID(), Alg: string(slh.Algorithm()), Pub: base64.RawURLEncoding.EncodeToString(slh.Public().Raw)},
		},
		Cases: cases,
	}
}

// spliceSig keeps a's header and payload with b's signature.
func spliceSig(a, b string) string {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	return pa[0] + "." + pa[1] + "." + pb[2]
}

func withNow(e VectorExpect, now int64) VectorExpect { e.Now = now; return e }

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }

func TestVectorsCountersigV2(t *testing.T) {
	if os.Getenv("UPDATE_VECTORS") == "1" {
		vf := generateVectors(t)
		b, err := json.MarshalIndent(vf, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(vectorsPath), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(vectorsPath, append(b, '\n'), 0o644); err != nil { //nolint:gosec // test vectors are public
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(filepath.Clean(vectorsPath))
	if err != nil {
		t.Fatal(err)
	}
	var vf VectorFile
	if err := json.Unmarshal(b, &vf); err != nil {
		t.Fatal(err)
	}
	var pks []keys.PublicKey
	for _, k := range vf.Keys {
		raw, _ := base64.RawURLEncoding.DecodeString(k.Pub)
		pks = append(pks, keys.PublicKey{KID: k.KID, Alg: keys.Algorithm(k.Alg), Raw: raw})
	}
	set, err := keys.NewSet(pks...)
	if err != nil {
		t.Fatal(err)
	}
	reasonsSeen := map[string]bool{}
	for _, c := range vf.Cases {
		t.Run(c.Name, func(t *testing.T) {
			token, jws := []byte(c.Value), c.Countersig
			var res Result
			var err error
			if c.Wrapped != "" {
				token, jws, err = Unwrap(c.Wrapped)
			}
			if err == nil {
				var algs []keys.Algorithm
				for _, a := range c.Expect.Algs {
					algs = append(algs, keys.Algorithm(a))
				}
				res, err = Verify(set, token, jws, Expect{
					Uses: c.Expect.Uses, Now: time.Unix(c.Expect.Now, 0),
					Skew:        time.Duration(c.Expect.SkewSeconds) * time.Second,
					MaxLifetime: time.Duration(c.Expect.MaxLifetimeSeconds) * time.Second,
					Algs:        algs,
				})
			}
			got := Reason(err)
			if err == nil {
				got = "ok"
				if res.KID != c.KID || res.IDP != c.IDP {
					t.Fatalf("result %+v", res)
				}
			}
			if got != c.Result {
				t.Fatalf("got %s (%v), want %s", got, err, c.Result)
			}
			reasonsSeen[got] = true
		})
	}
	for _, r := range reasons {
		if !reasonsSeen[r.Error()] {
			t.Errorf("no vector for reason %s", r)
		}
	}
}
