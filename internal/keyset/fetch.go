package keyset

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/sullom101/pquantproxy/internal/keys"
)

// Fetch settings.
const (
	PollInterval = 60 * time.Second
	FetchTimeout = 5 * time.Second
	// StaleAfter is how long a guard may go without confirming its key set
	// is current before it is reported stale (and alerts fire). The cached
	// set stays in use.
	StaleAfter  = time.Hour
	cacheSuffix = ".keyset.json"
)

// FetcherOptions configures a Fetcher.
type FetcherOptions struct {
	IDP      string           // registry name; the key set's idp must match
	URL      string           // https (http only to loopback)
	Roots    []keys.PublicKey // pinned roots
	Algs     []keys.Algorithm // accepted key algorithms; empty: all
	CacheDir string           // last good set; empty: no cache
	CA       string           // CA bundle file; empty: system roots
	Client   *http.Client     // overrides CA (tests)
	Interval time.Duration    // default PollInterval
	Skew     time.Duration
	Log      *slog.Logger
	OnFetch  func(idp, result string)
	// OnLoad is called with each key set the fetcher starts using: the
	// cached one at start, then every newly fetched sequence number.
	OnLoad func(*Set)
	Now    func() time.Time
}

// Fetcher keeps one IdP's key set up to date. It is a keys.Verifier for the
// keys of the set in use.
type Fetcher struct {
	o FetcherOptions

	mu        sync.RWMutex
	set       *Set
	etag      string
	lastErr   string
	checkedAt time.Time
	okAt      time.Time // last time the set in use was confirmed current
}

// NewFetcher makes a fetcher and loads the disk cache, so a guard that
// starts without network still verifies.
func NewFetcher(o FetcherOptions) (*Fetcher, error) {
	if o.Interval <= 0 {
		o.Interval = PollInterval
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	if o.OnFetch == nil {
		o.OnFetch = func(string, string) {}
	}
	if o.OnLoad == nil {
		o.OnLoad = func(*Set) {}
	}
	if len(o.Roots) == 0 {
		return nil, errors.New("a key set needs at least one pinned root")
	}
	if err := CheckURL(o.URL); err != nil {
		return nil, err
	}
	if o.Client == nil {
		c, err := newClient(o.CA)
		if err != nil {
			return nil, fmt.Errorf("ca: %w", err)
		}
		o.Client = c
	}
	f := &Fetcher{o: o}
	if o.CacheDir != "" {
		if raw, err := os.ReadFile(filepath.Clean(f.cachePath())); err == nil {
			s, err := Verify(raw, o.Roots, Expect{IDP: o.IDP})
			if err != nil {
				o.Log.Warn("ignoring the cached key set", "idp", o.IDP, "file", f.cachePath(), "err", err)
			} else {
				f.set = s
				o.OnLoad(s)
				if fi, err := os.Stat(f.cachePath()); err == nil {
					f.okAt = fi.ModTime()
				}
				f.warnExpired()
			}
		}
	}
	return f, nil
}

func (f *Fetcher) cachePath() string { return filepath.Join(f.o.CacheDir, f.o.IDP+cacheSuffix) }

// Start fetches now and then every interval (with jitter) until ctx ends.
// Until the first set is loaded it retries sooner: after 1 s, doubling up
// to the interval, so a guard that starts before its edge is ready quickly.
func (f *Fetcher) Start(ctx context.Context) {
	go func() {
		retry := time.Second
		for {
			f.Refresh(ctx)
			// Up to 10% jitter so a fleet does not poll in step.
			d := f.o.Interval + rand.N(f.o.Interval/10+1) //nolint:gosec // jitter, not a secret
			if !f.Loaded() {
				d, retry = min(retry, d), min(retry*2, f.o.Interval)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(d):
			}
		}
	}()
}

// Refresh fetches once. A failure keeps the set in use.
func (f *Fetcher) Refresh(ctx context.Context) {
	err := f.fetch(ctx)
	f.o.OnFetch(f.o.IDP, Result(err))
	f.mu.Lock()
	f.checkedAt = f.o.Now()
	f.lastErr = ""
	if err != nil {
		f.lastErr = err.Error()
	} else {
		f.okAt = f.checkedAt
	}
	f.mu.Unlock()
	if err != nil {
		f.o.Log.Warn("key set fetch failed; still using the last good one", "idp", f.o.IDP, "url", f.o.URL, "err", err, "have_set", f.Loaded())
	}
	f.warnExpired()
}

// warnExpired logs when the set in use has expired. It is still used, so
// logins keep working, but nobody has signed a new one: with an offline
// root, the edge keeps serving the old file and fetches keep succeeding.
func (f *Fetcher) warnExpired() {
	f.mu.RLock()
	s := f.set
	f.mu.RUnlock()
	if s != nil && s.Expired(f.o.Now()) {
		f.o.Log.Warn("the key set in use has expired; still using it. Sign a new one (pquantproxy root sign) and publish it on the edge",
			"idp", f.o.IDP, "seq", s.Payload.Seq, "expired_at", s.ExpiresAt().UTC())
	}
}

func (f *Fetcher) fetch(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, FetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.o.URL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	f.mu.RLock()
	etag, minSeq, first := f.etag, uint64(0), f.set == nil
	if !first {
		minSeq = f.set.Payload.Seq
	}
	f.mu.RUnlock()
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := f.o.Client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotModified && etag != "" {
		// The cache file's time records when the set was last confirmed
		// current, so the age survives a restart.
		if f.o.CacheDir != "" {
			now := f.o.Now()
			_ = os.Chtimes(f.cachePath(), now, now)
		}
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %s", f.o.URL, resp.Status)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxSize+1))
	if err != nil {
		return err
	}
	if len(raw) > MaxSize {
		return fmt.Errorf("%w: larger than %d bytes", ErrMalformed, MaxSize)
	}
	s, err := Verify(raw, f.o.Roots, Expect{IDP: f.o.IDP, MinSeq: minSeq})
	if err != nil {
		return err
	}
	if first && s.Expired(f.o.Now()) {
		// A guard that already holds a set keeps using it after it
		// expires, and takes a newer one even if that has expired too. The
		// first set has nothing to be newer than, so it must be current.
		return fmt.Errorf("%w (seq %d, expired %s)", ErrExpiredFirst, s.Payload.Seq, s.ExpiresAt().UTC().Format(time.RFC3339))
	}
	// Save the cache before the set is in use, so a guard that reports
	// ready has already written the copy a restart will need.
	if f.o.CacheDir != "" {
		if err := writeAtomic(f.o.CacheDir, f.cachePath(), raw); err != nil {
			f.o.Log.Warn("cannot save the key set cache; a restart without network will not verify until a fetch succeeds", "idp", f.o.IDP, "err", err)
		}
	}
	f.mu.Lock()
	changed := f.set == nil || f.set.Payload.Seq != s.Payload.Seq
	f.set, f.etag = s, resp.Header.Get("ETag")
	f.mu.Unlock()
	if changed {
		f.o.OnLoad(s)
	}
	return nil
}

// Set returns the set in use, or nil.
func (f *Fetcher) Set() *Set {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.set
}

// Loaded reports whether a set is in use (fetched or from the cache).
func (f *Fetcher) Loaded() bool { return f.Set() != nil }

// IDP returns the registry name.
func (f *Fetcher) IDP() string { return f.o.IDP }

// Keys lists the usable keys of the set in use.
func (f *Fetcher) Keys() []keys.PublicKey {
	s := f.Set()
	if s == nil {
		return nil
	}
	return s.PublicKeys(f.o.Now(), f.o.Skew, f.o.Algs)
}

// Lookup finds a usable key.
func (f *Fetcher) Lookup(kid string) (keys.PublicKey, bool) {
	for _, pk := range f.Keys() {
		if pk.KID == kid {
			return pk, true
		}
	}
	return keys.PublicKey{}, false
}

// Status describes the fetcher for /status and metrics.
type Status struct {
	IDP       string    `json:"idp"`
	URL       string    `json:"url"`
	Seq       uint64    `json:"seq,omitempty"`
	IssuedAt  time.Time `json:"issued_at,omitzero"`
	ExpiresAt time.Time `json:"expires_at,omitzero"`
	Expired   bool      `json:"expired"`
	Keys      []string  `json:"keys"`
	CheckedAt time.Time `json:"checked_at,omitzero"`
	CurrentAt time.Time `json:"current_at,omitzero"` // last confirmed current; the age gauge counts from here
	// Stale is true when the set in use was last confirmed current more
	// than StaleAfter ago. The set is still used.
	Stale     bool   `json:"stale"`
	LastError string `json:"last_error,omitempty"`
}

// Status returns the current state.
func (f *Fetcher) Status() Status {
	f.mu.RLock()
	defer f.mu.RUnlock()
	st := Status{IDP: f.o.IDP, URL: f.o.URL, CheckedAt: f.checkedAt, CurrentAt: f.okAt, LastError: f.lastErr, Keys: []string{}}
	if s := f.set; s != nil {
		now := f.o.Now()
		st.Seq, st.IssuedAt, st.ExpiresAt, st.Expired = s.Payload.Seq, s.IssuedAt(), s.ExpiresAt(), s.Expired(now)
		st.Stale = f.okAt.IsZero() || now.Sub(f.okAt) > StaleAfter
		for _, k := range s.Payload.Keys {
			st.Keys = append(st.Keys, k.KID)
		}
	}
	return st
}

// CheckURL allows https, and http only to a loopback address.
func CheckURL(u string) error {
	pu, err := url.Parse(u)
	if err != nil {
		return err
	}
	if pu.Scheme != "https" && (pu.Scheme != "http" || !isLoopback(pu.Hostname())) {
		return fmt.Errorf("keyset_url %s must use https", u)
	}
	return nil
}

func isLoopback(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func newClient(caFile string) (*http.Client, error) {
	// The edge that serves the key set is pquantproxy, which only speaks
	// TLS 1.3, so nothing older is accepted here.
	tc := &tls.Config{MinVersion: tls.VersionTLS13}
	if caFile != "" {
		pem, err := os.ReadFile(filepath.Clean(caFile))
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("no PEM certificates found in the file")
		}
		tc.RootCAs = pool
	}
	return &http.Client{
		Timeout:   FetchTimeout,
		Transport: &http.Transport{TLSClientConfig: tc, Proxy: http.ProxyFromEnvironment},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("redirects are not followed when fetching key sets")
		},
	}, nil
}

func writeAtomic(dir, path string, raw []byte) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".keyset-*")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	return os.Rename(tmp.Name(), path)
}
