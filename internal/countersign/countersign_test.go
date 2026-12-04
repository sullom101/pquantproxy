package countersign

import (
	"crypto/mldsa"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sullom101/pq-auth-proxy/internal/keyring"
)

func newRing(t *testing.T, kid string) *keyring.Ring {
	t.Helper()
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	return keyring.New(kid, sk)
}

const tok = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln"

func TestWrapRoundTrip(t *testing.T) {
	r := newRing(t, "k1")
	now := time.Unix(1_800_000_000, 0)
	w, err := Wrap(r, tok, now.Add(time.Minute).Unix())
	if err != nil {
		t.Fatal(err)
	}
	if !IsWrapped(w) {
		t.Fatal("IsWrapped = false")
	}
	res, err := Unwrap(r, w, now)
	if err != nil {
		t.Fatal(err)
	}
	if res.Token != tok || res.KID != "k1" {
		t.Fatalf("got %+v", res)
	}
}

func TestDetachedRoundTrip(t *testing.T) {
	r := newRing(t, "k1")
	now := time.Unix(1_800_000_000, 0)
	d, err := Detached(r, tok, now.Add(time.Minute).Unix())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyDetached(r, tok, d, now); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyDetached(r, tok+"x", d, now); !errors.Is(err, ErrBadSig) {
		t.Fatalf("other token: got %v, want ErrBadSig", err)
	}
}

func TestRejections(t *testing.T) {
	r := newRing(t, "k1")
	other := newRing(t, "k1") // same kid, different key: an impostor signer
	now := time.Unix(1_800_000_000, 0)
	exp := now.Add(time.Minute).Unix()
	good, _ := Wrap(r, tok, exp)
	p := strings.Split(good, ".")
	forged, _ := Wrap(other, tok, exp)

	cases := map[string]struct {
		in   string
		now  time.Time
		want error
	}{
		"expired":           {good, now.Add(2 * time.Minute), ErrExpired},
		"wrong key":         {forged, now, ErrBadSig},
		"swapped token":     {strings.Join([]string{p[0], p[1], p[2], b64.EncodeToString([]byte("evil")), p[4]}, "."), now, ErrBadSig},
		"extended expiry":   {strings.Join([]string{p[0], p[1], "9999999999", p[3], p[4]}, "."), now, ErrBadSig},
		"unknown kid":       {strings.Join([]string{p[0], "nope", p[2], p[3], p[4]}, "."), now, ErrUnknownKID},
		"truncated":         {strings.Join(p[:4], "."), now, ErrMalformed},
		"garbage signature": {strings.Join([]string{p[0], p[1], p[2], p[3], "!!"}, "."), now, ErrMalformed},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Unwrap(r, c.in, c.now); !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
}

func TestContextSeparation(t *testing.T) {
	// A raw ML-DSA signature over the same bytes without our context string
	// must not verify as a countersignature.
	sk, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	r := keyring.New("k1", sk)
	exp := time.Now().Add(time.Minute).Unix()
	msg := message("k1", exp, tok)
	raw, _ := sk.Sign(nil, msg, &mldsa.Options{})
	d := strings.Join([]string{Prefix, "k1", strconv.FormatInt(exp, 10), b64.EncodeToString(raw)}, ".")
	if _, err := VerifyDetached(r, tok, d, time.Now()); !errors.Is(err, ErrBadSig) {
		t.Fatalf("got %v, want ErrBadSig", err)
	}
}

func TestExpiry(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	jwt := func(claims string) string { return "e30." + b64.EncodeToString([]byte(claims)) + ".c2ln" }
	if got := Expiry(jwt(`{"exp":1800000600}`), now, time.Hour); got != 1_800_000_600 {
		t.Errorf("follows token exp: got %d", got)
	}
	if got := Expiry(jwt(`{"exp":1900000000}`), now, time.Hour); got != now.Add(time.Hour).Unix() {
		t.Errorf("capped at max TTL: got %d", got)
	}
	if got := Expiry("opaque-token", now, time.Hour); got != now.Add(time.Hour).Unix() {
		t.Errorf("opaque token: got %d", got)
	}
}
