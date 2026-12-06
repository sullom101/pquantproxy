package vectors

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	_ "crypto/sha256" // registers SHA-224/256 for SLH-DSA pre-hash
	_ "crypto/sha3"   // registers SHA3 for SLH-DSA pre-hash
	_ "crypto/sha512" // registers SHA-384/512 for SLH-DSA pre-hash
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	circl "github.com/cloudflare/circl/sign/slhdsa"
	"github.com/cloudflare/circl/xof"

	"github.com/sullom101/pquantproxy/internal/slhdsa"
	"github.com/sullom101/pquantproxy/pkg/verify"
)

type acvpFile struct {
	Algorithm  string           `json:"algorithm"`
	Mode       string           `json:"mode"`
	TestGroups []map[string]any `json:"testGroups"`
}

type acvpTest map[string]any

func (t acvpTest) hex(tb testing.TB, k string) []byte {
	tb.Helper()
	s, _ := t[k].(string)
	b, err := hex.DecodeString(s)
	if err != nil {
		tb.Fatalf("tcId %v: field %s is not hex: %v", t["tcId"], k, err)
	}
	return b
}

func (t acvpTest) str(k string) string { s, _ := t[k].(string); return s }

func load(t *testing.T, path string, v any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

func mldsaParams(t testing.TB, name string) mldsa.Parameters {
	switch name {
	case "ML-DSA-44":
		return mldsa.MLDSA44()
	case "ML-DSA-65":
		return mldsa.MLDSA65()
	case "ML-DSA-87":
		return mldsa.MLDSA87()
	}
	t.Fatalf("unknown parameter set %q", name)
	return mldsa.Parameters{}
}

// muOpts asks crypto/mldsa to sign a pre-computed mu (external mu).
type muOpts struct{}

func (muOpts) HashFunc() crypto.Hash { return crypto.MLDSAMu }

type tally struct {
	groups, run, skipped, tests int
	reasons                     map[string]int
	ranRequired                 map[string]bool // "<mode> <parameterSet>"
}

func TestVectorsACVP(t *testing.T) {
	files, _ := filepath.Glob("acvp/*.json")
	if len(files) != 6 {
		t.Fatalf("found %d ACVP files, want 6", len(files))
	}
	tl := tally{reasons: map[string]int{}, ranRequired: map[string]bool{}}
	for _, f := range files {
		var doc acvpFile
		load(t, f, &doc)
		for _, gm := range doc.TestGroups {
			g := Group(gm)
			tl.groups++
			name := fmt.Sprintf("%s/%s/tg%v-%s", doc.Algorithm, doc.Mode, g["tgId"], g.str("parameterSet"))
			ok, reason := Support(doc.Algorithm, doc.Mode, g)
			if !ok {
				if Required(doc.Algorithm, doc.Mode, g) {
					t.Errorf("%s: a group pquantproxy relies on was skipped: %s", name, reason)
				}
				tl.skipped++
				tl.reasons[reason]++
				t.Logf("skipped %s (%s %s %s): %s", name, g.str("signatureInterface"), g.str("preHash"), g.str("keyFormat"), reason)
				continue
			}
			tests, _ := g["tests"].([]any)
			if len(tests) == 0 {
				t.Errorf("%s: runnable group has no tests (trimming error)", name)
				continue
			}
			tl.run++
			if Required(doc.Algorithm, doc.Mode, g) {
				tl.ranRequired[doc.Mode+" "+g.str("parameterSet")] = true
			}
			t.Run(name, func(t *testing.T) {
				for _, ti := range tests {
					tc := acvpTest(ti.(map[string]any))
					runACVP(t, doc.Algorithm, doc.Mode, g, tc)
					tl.tests++
				}
			})
		}
	}
	for alg, sets := range ParameterSets {
		for _, mode := range []string{"keyGen", "sigGen", "sigVer"} {
			for _, p := range sets {
				if !tl.ranRequired[mode+" "+p] {
					t.Errorf("%s %s: no required %s group ran", alg, p, mode)
				}
			}
		}
	}
	var rs []string
	for r, n := range tl.reasons {
		rs = append(rs, fmt.Sprintf("  %2d groups: %s", n, r))
	}
	sort.Strings(rs)
	t.Logf("ACVP: %d groups, %d ran (%d tests), %d skipped (%.0f%%) because the library does not expose that interface:\n%s",
		tl.groups, tl.run, tl.tests, tl.skipped, 100*float64(tl.skipped)/float64(tl.groups), strings.Join(rs, "\n"))
}

func runACVP(t *testing.T, alg, mode string, g Group, tc acvpTest) {
	t.Helper()
	ps := g.str("parameterSet")
	id := tc["tcId"]
	switch alg + "/" + mode {
	case "ML-DSA/keyGen":
		sk, err := mldsa.NewPrivateKey(mldsaParams(t, ps), tc.hex(t, "seed"))
		if err != nil {
			t.Fatalf("tcId %v: %v", id, err)
		}
		if !bytes.Equal(sk.PublicKey().Bytes(), tc.hex(t, "pk")) {
			t.Errorf("tcId %v: public key differs", id)
		}
	case "ML-DSA/sigGen":
		sk, err := mldsa.NewPrivateKey(mldsaParams(t, ps), tc.hex(t, "seed"))
		if err != nil {
			t.Fatalf("tcId %v: %v", id, err)
		}
		if !bytes.Equal(sk.PublicKey().Bytes(), tc.hex(t, "pk")) {
			t.Fatalf("tcId %v: public key from seed differs", id)
		}
		var sig []byte
		if g.str("externalMu") == "true" {
			sig, err = sk.SignDeterministic(tc.hex(t, "mu"), muOpts{})
		} else {
			sig, err = sk.SignDeterministic(tc.hex(t, "message"), &mldsa.Options{Context: string(tc.hex(t, "context"))})
		}
		if err != nil {
			t.Fatalf("tcId %v: %v", id, err)
		}
		if !bytes.Equal(sig, tc.hex(t, "signature")) {
			t.Errorf("tcId %v: signature differs", id)
		}
	case "ML-DSA/sigVer":
		want, _ := tc["testPassed"].(bool)
		pk, err := mldsa.NewPublicKey(mldsaParams(t, ps), tc.hex(t, "pk"))
		got := err == nil && mldsa.Verify(pk, tc.hex(t, "message"), tc.hex(t, "signature"), &mldsa.Options{Context: string(tc.hex(t, "context"))}) == nil
		if got != want {
			t.Errorf("tcId %v (%s): verify = %v, want %v", id, tc.str("reason"), got, want)
		}
	case "SLH-DSA/keyGen":
		sk, err := slhdsa.GenerateKeyFromSeeds(slhdsa.Param(ps), tc.hex(t, "skSeed"), tc.hex(t, "skPrf"), tc.hex(t, "pkSeed"))
		if err != nil {
			t.Fatalf("tcId %v: %v", id, err)
		}
		if !bytes.Equal(sk.Bytes(), tc.hex(t, "sk")) || !bytes.Equal(sk.PublicKey().Bytes(), tc.hex(t, "pk")) {
			t.Errorf("tcId %v: key differs", id)
		}
	case "SLH-DSA/sigGen":
		msg, ctx := tc.hex(t, "message"), tc.hex(t, "context")
		var sig []byte
		var err error
		if g.str("preHash") == "pure" && g.str("deterministic") == "true" {
			// The path pquantproxy uses, through internal/slhdsa.
			sk, kerr := slhdsa.NewPrivateKey(slhdsa.Param(ps), tc.hex(t, "sk"))
			if kerr != nil {
				t.Fatalf("tcId %v: %v", id, kerr)
			}
			sig, err = slhdsa.SignWithContext(sk, msg, ctx, true)
		} else {
			k := circlKey(t, ps, tc.hex(t, "sk"))
			m := circlMessage(t, g, tc, msg)
			if g.str("deterministic") == "true" {
				sig, err = circl.SignDeterministic(&k, m, ctx)
			} else {
				sig, err = circl.SignRandomized(&k, bytes.NewReader(tc.hex(t, "additionalRandomness")), m, ctx)
			}
		}
		if err != nil {
			t.Fatalf("tcId %v: %v", id, err)
		}
		if !bytes.Equal(sig, tc.hex(t, "signature")) {
			t.Errorf("tcId %v: signature differs", id)
		}
	case "SLH-DSA/sigVer":
		want, _ := tc["testPassed"].(bool)
		msg, ctx, sig := tc.hex(t, "message"), tc.hex(t, "context"), tc.hex(t, "signature")
		var got bool
		if g.str("preHash") == "pure" {
			pk, err := slhdsa.NewPublicKey(slhdsa.Param(ps), tc.hex(t, "pk"))
			got = err == nil && slhdsa.VerifyWithContext(pk, msg, sig, ctx) == nil
		} else {
			id, _ := circl.IDByName(ps)
			pk := circl.PublicKey{ID: id}
			got = pk.UnmarshalBinary(tc.hex(t, "pk")) == nil && circl.Verify(&pk, circlMessage(t, g, tc, msg), sig, ctx)
		}
		if got != want {
			t.Errorf("tcId %v (%s): verify = %v, want %v", id, tc.str("reason"), got, want)
		}
	default:
		t.Fatalf("no runner for %s/%s", alg, mode)
	}
}

func circlKey(t *testing.T, ps string, b []byte) circl.PrivateKey {
	t.Helper()
	id, err := circl.IDByName(ps)
	if err != nil {
		t.Fatal(err)
	}
	k := circl.PrivateKey{ID: id}
	if err := k.UnmarshalBinary(b); err != nil {
		t.Fatal(err)
	}
	return k
}

var preHashes = map[string]crypto.Hash{
	"SHA2-224": crypto.SHA224, "SHA2-256": crypto.SHA256, "SHA2-384": crypto.SHA384, "SHA2-512": crypto.SHA512,
	"SHA2-512/224": crypto.SHA512_224, "SHA2-512/256": crypto.SHA512_256,
	"SHA3-224": crypto.SHA3_224, "SHA3-256": crypto.SHA3_256, "SHA3-384": crypto.SHA3_384, "SHA3-512": crypto.SHA3_512,
}

// circlMessage builds a pure or HashSLH-DSA message.
func circlMessage(t *testing.T, g Group, tc acvpTest, msg []byte) *circl.Message {
	t.Helper()
	if g.str("preHash") != "preHash" {
		return circl.NewMessage(msg)
	}
	var ph *circl.PreHash
	var err error
	switch h := tc.str("hashAlg"); h {
	case "SHAKE-128":
		ph, err = circl.NewPreHashWithXof(xof.SHAKE128)
	case "SHAKE-256":
		ph, err = circl.NewPreHashWithXof(xof.SHAKE256)
	default:
		hh, ok := preHashes[h]
		if !ok {
			t.Fatalf("tcId %v: unknown hashAlg %q", tc["tcId"], h)
		}
		ph, err = circl.NewPreHashWithHash(hh)
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ph.Write(msg); err != nil {
		t.Fatal(err)
	}
	m, err := ph.BuildMessage()
	if err != nil {
		t.Fatal(err)
	}
	return m
}

type wycheproofFile struct {
	Algorithm  string `json:"algorithm"`
	TestGroups []struct {
		PublicKey string `json:"publicKey"`
		Tests     []struct {
			TcID    int      `json:"tcId"`
			Comment string   `json:"comment"`
			Msg     string   `json:"msg"`
			Ctx     string   `json:"ctx"`
			Sig     string   `json:"sig"`
			Result  string   `json:"result"`
			Flags   []string `json:"flags"`
		} `json:"tests"`
	} `json:"testGroups"`
}

func TestVectorsWycheproof(t *testing.T) {
	files, _ := filepath.Glob("wycheproof/mldsa_*_verify_test.json")
	if len(files) != 3 {
		t.Fatalf("found %d Wycheproof files, want 3", len(files))
	}
	for _, f := range files {
		var doc wycheproofFile
		load(t, f, &doc)
		t.Run(doc.Algorithm, func(t *testing.T) {
			params := mldsaParams(t, doc.Algorithm)
			n := 0
			for _, g := range doc.TestGroups {
				raw, _ := hex.DecodeString(g.PublicKey)
				pk, pkErr := mldsa.NewPublicKey(params, raw)
				for _, tc := range g.Tests {
					msg, _ := hex.DecodeString(tc.Msg)
					ctx, _ := hex.DecodeString(tc.Ctx)
					sig, _ := hex.DecodeString(tc.Sig)
					got := pkErr == nil && mldsa.Verify(pk, msg, sig, &mldsa.Options{Context: string(ctx)}) == nil
					if want := tc.Result == "valid"; got != want {
						t.Errorf("tcId %d (%s %v): verify = %v, result %s", tc.TcID, tc.Comment, tc.Flags, got, tc.Result)
					}
					n++
				}
			}
			if n == 0 {
				t.Fatal("no tests")
			}
			t.Logf("%s: %d tests", doc.Algorithm, n)
		})
	}
}

// TestVectorsCountersig checks the pquantproxy wire-format vectors through the
// public verification package.
func TestVectorsCountersig(t *testing.T) {
	var vf struct {
		Keys  []struct{ KID, Alg, Pub string } `json:"keys"`
		Cases []struct {
			Name       string `json:"name"`
			Value      string `json:"value"`
			Countersig string `json:"countersig"`
			Wrapped    string `json:"wrapped"`
			Expect     struct {
				Uses               []string `json:"uses"`
				Now                int64    `json:"now"`
				SkewSeconds        int64    `json:"skew_seconds"`
				MaxLifetimeSeconds int64    `json:"max_lifetime_seconds"`
				Algs               []string `json:"algs"`
			} `json:"expect"`
			Result string `json:"result"`
		} `json:"cases"`
	}
	load(t, filepath.Join("pquantproxy", "countersig-v2.json"), &vf)
	var pks []verify.PublicKey
	for _, k := range vf.Keys {
		raw, _ := verify.DecodeKey(k.Pub)
		pks = append(pks, verify.PublicKey{KID: k.KID, Alg: k.Alg, Raw: raw})
	}
	ks, err := verify.NewKeySet(pks...)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range vf.Cases {
		skew := c.Expect.SkewSeconds
		o := verify.Options{Uses: c.Expect.Uses, Now: unix(c.Expect.Now), Skew: seconds(skew), MaxLifetime: seconds(c.Expect.MaxLifetimeSeconds), Algs: c.Expect.Algs}
		if skew == 0 {
			o.Skew = -1
		}
		var err error
		if c.Wrapped != "" {
			_, _, err = verify.Unwrap(ks, c.Wrapped, o)
		} else {
			_, err = verify.Verify(ks, []byte(c.Value), c.Countersig, o)
		}
		got := verify.Reason(err)
		if err == nil {
			got = "ok"
		}
		if got != c.Result {
			t.Errorf("%s: got %s, want %s", c.Name, got, c.Result)
		}
	}
}
