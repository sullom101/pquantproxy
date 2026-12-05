package keys

import (
	"context"
	"errors"
	"testing"
	"time"
)

type failSigner struct {
	Signer
	fail bool
}

func (f *failSigner) Sign(ctx context.Context, msg []byte) ([]byte, error) {
	if f.fail {
		return nil, errors.New("kms unavailable")
	}
	return f.Signer.Sign(ctx, msg)
}

func softFor(t *testing.T) Signer {
	t.Helper()
	priv, _ := GeneratePrivate(MLDSA44)
	s, err := NewSoftSigner(MLDSA44, priv, BackendLocal)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestBreaker(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { return now }
	p := &failSigner{Signer: softFor(t)}
	f := softFor(t)
	b := NewBreaker(p, f, clock)
	sign := func() (Signer, error) {
		var used Signer
		err := b.Do(context.Background(), func(ctx context.Context, s Signer) error {
			used = s
			_, err := s.Sign(ctx, []byte("m"))
			return err
		})
		return used, err
	}
	if s, err := sign(); err != nil || s != Signer(p) {
		t.Fatal("primary not used", err)
	}
	p.fail = true
	if s, err := sign(); err == nil || s != Signer(p) {
		t.Fatal("first failure should stay on primary")
	}
	// A success in between resets the count.
	p.fail = false
	_, _ = sign()
	p.fail = true
	_, _ = sign()
	if b.Pick() != Signer(p) {
		t.Fatal("switched after one failure")
	}
	_, _ = sign()
	if b.Pick() != f {
		t.Fatal("did not switch after two failures in a row")
	}
	if s, err := sign(); err != nil || s != f {
		t.Fatal("fallback not used", err)
	}
	now = now.Add(BreakerOpenFor)
	if b.Pick() != Signer(p) {
		t.Fatal("primary not retried after the open period")
	}
	if b.Primary() != Signer(p) {
		t.Fatal("Primary")
	}
	// No fallback: always the primary, failures ignored.
	b = NewBreaker(p, nil, nil)
	_, _ = sign()
	_, _ = sign()
	if b.Pick() != Signer(p) {
		t.Fatal("no fallback")
	}
}

type slowSigner struct{ Signer }

func (slowSigner) Sign(ctx context.Context, _ []byte) ([]byte, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestBreakerTimeout(t *testing.T) {
	b := NewBreaker(slowSigner{softFor(t)}, nil, nil)
	start := time.Now()
	err := b.Do(context.Background(), func(ctx context.Context, s Signer) error { _, err := s.Sign(ctx, nil); return err })
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > SignTimeout+time.Second {
		t.Fatalf("err %v after %v", err, time.Since(start))
	}
}
