package keys

import (
	"context"
	"sync"
	"time"
)

// Circuit breaker settings for signing (PLAN Task 5.1).
const (
	SignTimeout     = 2 * time.Second  // longest one signing call may take
	BreakerFailures = 2                // failures in a row before switching
	BreakerOpenFor  = 60 * time.Second // how long the fallback key is used
)

// Breaker picks the key to sign with. It uses the primary signer until it
// fails BreakerFailures times in a row, then the fallback for
// BreakerOpenFor, then tries the primary again. With no fallback it always
// returns the primary.
type Breaker struct {
	primary, fallback Signer
	now               func() time.Time

	mu       sync.Mutex
	failures int
	until    time.Time
}

// NewBreaker returns a Breaker. fallback may be nil; now may be nil.
func NewBreaker(primary, fallback Signer, now func() time.Time) *Breaker {
	if now == nil {
		now = time.Now
	}
	return &Breaker{primary: primary, fallback: fallback, now: now}
}

// Primary returns the primary signer.
func (b *Breaker) Primary() Signer { return b.primary }

// Pick returns the signer to use now (a snapshot, for signers whose key can
// change).
func (b *Breaker) Pick() Signer {
	return snapshot(b.pick())
}

func (b *Breaker) pick() Signer {
	if b.fallback == nil {
		return b.primary
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.now().Before(b.until) {
		return b.fallback
	}
	return b.primary
}

func snapshot(s Signer) Signer {
	if sn, ok := s.(Snapshotter); ok {
		return sn.Snapshot()
	}
	return s
}

// Report records the result of signing with s.
func (b *Breaker) Report(s Signer, err error) {
	if b.fallback == nil || s != b.primary {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if err == nil {
		b.failures = 0
		return
	}
	b.failures++
	if b.failures >= BreakerFailures {
		b.failures = 0
		b.until = b.now().Add(BreakerOpenFor)
	}
}

// Do picks a signer, calls f with it under a SignTimeout deadline, and
// records the result.
func (b *Breaker) Do(ctx context.Context, f func(context.Context, Signer) error) error {
	s := b.pick()
	ctx, cancel := context.WithTimeout(ctx, SignTimeout)
	defer cancel()
	err := f(ctx, snapshot(s))
	if err == nil {
		err = ctx.Err()
	}
	b.Report(s, err)
	return err
}
