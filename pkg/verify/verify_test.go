package verify_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/keys/local"
	"github.com/sullom101/pquantproxy/pkg/verify"
)

type vectorFile struct {
	Keys []struct {
		KID, Alg, Pub string
	} `json:"keys"`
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
		KID    string `json:"kid"`
		IDP    string `json:"idp"`
	} `json:"cases"`
}

func TestVectorsCountersigV2(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "test", "vectors", "pquantproxy", "countersig-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vf vectorFile
	if err := json.Unmarshal(b, &vf); err != nil {
		t.Fatal(err)
	}
	var pks []verify.PublicKey
	for _, k := range vf.Keys {
		raw, err := verify.DecodeKey(k.Pub)
		if err != nil {
			t.Fatal(err)
		}
		pks = append(pks, verify.PublicKey{KID: k.KID, Alg: k.Alg, Raw: raw})
	}
	ks, err := verify.NewKeySet(pks...)
	if err != nil {
		t.Fatal(err)
	}
	if len(ks.KIDs()) != len(vf.Keys) || len(vf.Cases) < 15 {
		t.Fatal("vector file too small")
	}
	for _, c := range vf.Cases {
		t.Run(c.Name, func(t *testing.T) {
			skew := time.Duration(c.Expect.SkewSeconds) * time.Second
			if skew == 0 {
				skew = -1
			}
			o := verify.Options{
				Uses: c.Expect.Uses, Now: time.Unix(c.Expect.Now, 0), Skew: skew,
				MaxLifetime: time.Duration(c.Expect.MaxLifetimeSeconds) * time.Second, Algs: c.Expect.Algs,
			}
			var res verify.Result
			var err error
			if c.Wrapped != "" {
				var tok []byte
				tok, res, err = verify.Unwrap(ks, c.Wrapped, o)
				if err == nil && !verify.IsWrapped(c.Wrapped) || err == nil && len(tok) == 0 {
					t.Fatal("wrapped token lost")
				}
			} else {
				res, err = verify.Verify(ks, []byte(c.Value), c.Countersig, o)
			}
			got := verify.Reason(err)
			if err == nil {
				got = "ok"
				if res.KID != c.KID || res.IDP != c.IDP {
					t.Fatalf("%+v", res)
				}
			}
			if got != c.Result {
				t.Fatalf("got %s (%v), want %s", got, err, c.Result)
			}
		})
	}
}

func TestLoadDirAndDefaults(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "keys")
	if _, err := local.Generate(src, keys.MLDSA65); err != nil {
		t.Fatal(err)
	}
	pub := filepath.Join(dir, "pub")
	if _, err := local.ExportPublic(src, pub); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pub, "README"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	ks, err := verify.LoadDir(pub)
	if err != nil || len(ks.KIDs()) != 1 {
		t.Fatalf("%v", err)
	}
	if _, err := verify.LoadDir(filepath.Join(dir, "none")); err == nil {
		t.Fatal("missing dir")
	}
	empty := t.TempDir()
	if _, err := verify.LoadDir(empty); err == nil || !strings.Contains(err.Error(), "no public keys") {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(empty, "rsa-1.pub"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := verify.LoadDir(empty); err == nil {
		t.Fatal("bad name accepted")
	}
	// Zero options: any use, now, default skew. A garbage value is malformed.
	_, err = verify.Verify(ks, []byte("t"), "a.b.c", verify.Options{})
	if !errors.Is(err, verify.ErrMalformed) || verify.Reason(err) != "malformed" {
		t.Fatal(err)
	}
	if _, _, err := verify.Unwrap(ks, "pqw2.a.b.c", verify.Options{}); !errors.Is(err, verify.ErrMalformed) {
		t.Fatal(err)
	}
	if _, err := verify.NewKeySet(verify.PublicKey{KID: "x", Alg: "RS256"}); err == nil {
		t.Fatal("RS256 key accepted")
	}
}
