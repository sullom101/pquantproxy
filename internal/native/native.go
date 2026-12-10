// Package native verifies access tokens that an identity provider signs
// with ML-DSA itself (JOSE algorithms from RFC 9964), so no pquantproxy edge
// is needed in front of that IdP.
//
// What it trusts: the IdP's JWKS, fetched over TLS from the jwks_uri in
// the issuer's OIDC discovery document (or the configured jwks_url). Only
// AKP keys with an accepted ML-DSA algorithm are kept.
package native

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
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
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sullom101/pquantproxy/internal/decision"
	"github.com/sullom101/pquantproxy/internal/jose"
	"github.com/sullom101/pquantproxy/internal/keys"
)

// Limits and timings.
const (
	MaxJWKSSize     = 256 << 10
	FetchTimeout    = 5 * time.Second
	RefreshEvery    = 10 * time.Minute
	MinRefetch      = 30 * time.Second       // unknown kid: at most one refresh per IdP this often
	RequestWait     = 500 * time.Millisecond // longest a request waits for that refresh
	DefaultSkew     = time.Minute
	maxDiscovery    = 64 << 10
	cacheFileSuffix = ".jwks.json"
)

// Error is a native verification failure with a fixed reason.
type Error struct {
	reason decision.Reason
	msg    string
}

func (e *Error) Error() string { return "native: " + e.msg }

// Reason returns the decision reason.
func (e *Error) Reason() decision.Reason { return e.reason }

// Is matches errors with the same reason.
func (e *Error) Is(target error) bool {
	var t *Error
	return errors.As(target, &t) && t.reason == e.reason
}

func fail(r decision.Reason, format string, a ...any) error {
	return &Error{reason: r, msg: fmt.Sprintf(format, a...)}
}

// Sentinel errors, for errors.Is.
var (
	ErrMalformed         = &Error{reason: decision.Malformed, msg: "malformed"}
	ErrAlgNotAllowed     = &Error{reason: decision.AlgNotAllowed, msg: "algorithm not allowed"}
	ErrUnknownKID        = &Error{reason: decision.UnknownKID, msg: "unknown key"}
	ErrBadSignature      = &Error{reason: decision.BadSignature, msg: "bad signature"}
	ErrIssuerMismatch    = &Error{reason: decision.IssuerMismatch, msg: "issuer not trusted"}
	ErrAudienceMismatch  = &Error{reason: decision.AudienceMismatch, msg: "audience not accepted"}
	ErrExpired           = &Error{reason: decision.Expired, msg: "expired"}
	ErrNotYetValid       = &Error{reason: decision.NotYetValid, msg: "not yet valid"}
	ErrKeysetUnavailable = &Error{reason: decision.KeysetUnavailable, msg: "no keys loaded"}
)

// IDP is one identity provider that signs natively.
type IDP struct {
	Name       string
	Issuers    []string
	JWKSURL    string // empty: OIDC discovery from the first issuer
	Audiences  []string
	Algorithms []keys.Algorithm
	CA         string // PEM bundle; empty: system roots
	CacheDir   string // last good JWKS kept here; empty: none
	AllowTLS12 bool   // accept TLS 1.2 from the IdP; default TLS 1.3 only
}

// Options configures a Verifier.
type Options struct {
	Client  *http.Client // tests; default one per IdP with its CA
	Skew    time.Duration
	Now     func() time.Time
	Log     *slog.Logger
	OnFetch func(idp, result string) // result: ok | error
	// Refresh, MinRefetch and RequestWait default to the package constants.
	Refresh, MinRefetch, RequestWait time.Duration
}

// Result is a successful (or attempted) native check.
type Result struct {
	Applies  bool
	IDP      string
	Alg, KID string
}

// Status describes one IdP's key set.
type Status struct {
	IDP       string    `json:"idp"`
	Keys      int       `json:"keys"`
	FetchedAt time.Time `json:"fetched_at"`
	LastError string    `json:"last_error,omitempty"`
}

type idp struct {
	cfg    IDP
	client *http.Client
	algs   []string

	mu          sync.Mutex
	set         map[string]keys.PublicKey
	fetchedAt   time.Time
	lastAttempt time.Time
	lastErr     string
	inflight    chan struct{} // closed when the running fetch ends
}

// Verifier checks native tokens for every configured IdP.
type Verifier struct {
	o     Options
	idps  []*idp
	byIss map[string]*idp
}

// New builds a Verifier and loads each IdP's cached JWKS, if any. Call
// Start to fetch and keep the key sets fresh.
func New(idps []IDP, o Options) (*Verifier, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Skew == 0 {
		o.Skew = DefaultSkew
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	if o.OnFetch == nil {
		o.OnFetch = func(string, string) {}
	}
	if o.Refresh == 0 {
		o.Refresh = RefreshEvery
	}
	if o.MinRefetch == 0 {
		o.MinRefetch = MinRefetch
	}
	if o.RequestWait == 0 {
		o.RequestWait = RequestWait
	}
	v := &Verifier{o: o, byIss: map[string]*idp{}}
	for _, c := range idps {
		d := &idp{cfg: c, client: o.Client, set: map[string]keys.PublicKey{}}
		for _, a := range c.Algorithms {
			d.algs = append(d.algs, string(a))
		}
		if d.client == nil {
			cl, err := newClient(c.CA, c.AllowTLS12)
			if err != nil {
				return nil, fmt.Errorf("IdP %q native.ca: %w", c.Name, err)
			}
			d.client = cl
		}
		for _, iss := range c.Issuers {
			if _, dup := v.byIss[iss]; !dup {
				v.byIss[iss] = d
			}
		}
		v.idps = append(v.idps, d)
		if c.CacheDir != "" {
			if err := d.loadCache(); err != nil && !errors.Is(err, os.ErrNotExist) {
				o.Log.Warn("ignoring the cached JWKS", "idp", c.Name, "err", err)
			}
		}
	}
	return v, nil
}

// newClient fetches over TLS 1.3 only, unless the IdP entry allows 1.2.
// The JWKS is trusted because of this connection (nothing else signs it),
// so the floor matters more here than for the signed key set.
func newClient(caFile string, allowTLS12 bool) (*http.Client, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS13}
	if allowTLS12 {
		tc.MinVersion = tls.VersionTLS12
	}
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
			return errors.New("redirects are not followed when fetching keys")
		},
	}, nil
}

// Start fetches every IdP's key set now and then every Refresh (with
// jitter) until ctx ends.
func (v *Verifier) Start(ctx context.Context) {
	for _, d := range v.idps {
		go func() {
			v.refresh(ctx, d)
			for {
				jitter := time.Duration(rand.Int64N(int64(v.o.Refresh)/5)) - v.o.Refresh/10 //nolint:gosec // timing jitter, not a secret
				t := time.NewTimer(v.o.Refresh + jitter)
				select {
				case <-ctx.Done():
					t.Stop()
					return
				case <-t.C:
					v.refresh(ctx, d)
				}
			}
		}()
	}
}

// Status lists every IdP's key set.
func (v *Verifier) Status() []Status {
	out := make([]Status, 0, len(v.idps))
	for _, d := range v.idps {
		d.mu.Lock()
		out = append(out, Status{IDP: d.cfg.Name, Keys: len(d.set), FetchedAt: d.fetchedAt, LastError: d.lastErr})
		d.mu.Unlock()
	}
	return out
}

// refresh fetches one IdP's key set, unless a fetch is already running, in
// which case it waits for that one. It returns when the fetch ends.
func (v *Verifier) refresh(ctx context.Context, d *idp) {
	d.mu.Lock()
	if ch := d.inflight; ch != nil {
		d.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
		}
		return
	}
	ch := make(chan struct{})
	d.inflight, d.lastAttempt = ch, v.o.Now()
	d.mu.Unlock()

	set, raw, err := v.fetch(ctx, d)
	// Save the cache before the keys are in use, so a verifier that shows
	// its keys as loaded has already written the copy a restart will need.
	if err == nil && d.cfg.CacheDir != "" {
		if err := d.saveCache(raw); err != nil {
			v.o.Log.Warn("could not save the JWKS cache", "idp", d.cfg.Name, "err", err)
		}
	}
	d.mu.Lock()
	if err != nil {
		d.lastErr = err.Error()
		v.o.Log.Warn("could not refresh the IdP's signing keys; still using the last good set", "idp", d.cfg.Name, "err", err, "keys", len(d.set))
		v.o.OnFetch(d.cfg.Name, "error")
	} else {
		d.set, d.fetchedAt, d.lastErr = set, v.o.Now(), ""
		v.o.OnFetch(d.cfg.Name, "ok")
	}
	d.inflight = nil
	close(ch)
	d.mu.Unlock()
}

func (v *Verifier) fetch(ctx context.Context, d *idp) (map[string]keys.PublicKey, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, FetchTimeout)
	defer cancel()
	jwksURL := d.cfg.JWKSURL
	if jwksURL == "" {
		if len(d.cfg.Issuers) == 0 {
			return nil, nil, errors.New("no issuer to discover the JWKS from")
		}
		b, err := get(ctx, d.client, strings.TrimSuffix(d.cfg.Issuers[0], "/")+"/.well-known/openid-configuration", maxDiscovery)
		if err != nil {
			return nil, nil, fmt.Errorf("OIDC discovery: %w", err)
		}
		var doc struct {
			JWKSURI string `json:"jwks_uri"`
		}
		if err := json.Unmarshal(b, &doc); err != nil || doc.JWKSURI == "" {
			return nil, nil, errors.New("OIDC discovery: the document has no jwks_uri")
		}
		jwksURL = doc.JWKSURI
	}
	raw, err := get(ctx, d.client, jwksURL, MaxJWKSSize)
	if err != nil {
		return nil, nil, fmt.Errorf("JWKS: %w", err)
	}
	set, err := parseSet(raw, d.cfg.Algorithms)
	if err != nil {
		return nil, nil, err
	}
	return set, raw, nil
}

func parseSet(raw []byte, algs []keys.Algorithm) (map[string]keys.PublicKey, error) {
	jwks, err := jose.ParseJWKS(raw)
	if err != nil {
		return nil, fmt.Errorf("JWKS: %w", err)
	}
	set := map[string]keys.PublicKey{}
	for _, k := range jwks {
		if k.Kty != "AKP" || k.KID == "" {
			continue
		}
		pk, err := k.PublicKey(algs)
		if err != nil {
			continue
		}
		set[pk.KID] = pk
	}
	if len(set) == 0 {
		return nil, errors.New("JWKS: no ML-DSA keys of an accepted algorithm (kty AKP with a kid)")
	}
	return set, nil
}

// get fetches u. Only https is allowed, except http to a loopback address
// (a local test or demo IdP).
func get(ctx context.Context, c *http.Client, u string, limit int64) ([]byte, error) {
	pu, err := url.Parse(u)
	if err != nil {
		return nil, err
	}
	if pu.Scheme != "https" && (pu.Scheme != "http" || !isLoopback(pu.Hostname())) {
		return nil, fmt.Errorf("%s must use https", u)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s", u, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", u, limit)
	}
	return b, nil
}

func isLoopback(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func (d *idp) cachePath() string {
	return filepath.Join(d.cfg.CacheDir, d.cfg.Name+cacheFileSuffix)
}

func (d *idp) loadCache() error {
	p := d.cachePath()
	raw, err := os.ReadFile(filepath.Clean(p))
	if err != nil {
		return err
	}
	set, err := parseSet(raw, d.cfg.Algorithms)
	if err != nil {
		return err
	}
	fi, err := os.Stat(p)
	if err != nil {
		return err
	}
	d.set, d.fetchedAt = set, fi.ModTime()
	return nil
}

func (d *idp) saveCache(raw []byte) error {
	if err := os.MkdirAll(d.cfg.CacheDir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(d.cfg.CacheDir, ".jwks-*")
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
	return os.Rename(tmp.Name(), d.cachePath())
}

// lookup finds kid, refreshing once (bounded) if it is unknown.
func (v *Verifier) lookup(ctx context.Context, d *idp, kid string) (keys.PublicKey, error) {
	d.mu.Lock()
	pk, ok := d.set[kid]
	empty := len(d.set) == 0
	recent := !d.lastAttempt.IsZero() && v.o.Now().Sub(d.lastAttempt) < v.o.MinRefetch
	running := d.inflight != nil
	d.mu.Unlock()
	if ok {
		return pk, nil
	}
	if !recent || running {
		// One refresh for everyone (refresh joins a running one); this
		// request waits at most RequestWait for it.
		done := make(chan struct{})
		go func() {
			v.refresh(context.WithoutCancel(ctx), d)
			close(done)
		}()
		t := time.NewTimer(v.o.RequestWait)
		select {
		case <-done:
		case <-t.C:
		case <-ctx.Done():
		}
		t.Stop()
		d.mu.Lock()
		pk, ok = d.set[kid]
		empty = len(d.set) == 0
		d.mu.Unlock()
		if ok {
			return pk, nil
		}
	}
	if empty {
		return keys.PublicKey{}, ErrKeysetUnavailable
	}
	return keys.PublicKey{}, ErrUnknownKID
}

type header struct {
	Alg string `json:"alg"`
	KID string `json:"kid"`
}

type claims struct {
	Iss string          `json:"iss"`
	Aud json.RawMessage `json:"aud"`
	Exp *float64        `json:"exp"`
	Nbf *float64        `json:"nbf"`
	Iat *float64        `json:"iat"`
}

func (c claims) audiences() []string {
	var one string
	if json.Unmarshal(c.Aud, &one) == nil {
		return []string{one}
	}
	var many []string
	_ = json.Unmarshal(c.Aud, &many)
	return many
}

// Verify checks a bearer token. Applies is false when the token is not a
// native post-quantum JWT (opaque, classical or composite algorithm).
func (v *Verifier) Verify(ctx context.Context, token []byte, now time.Time) (Result, error) {
	if len(token) > jose.MaxCompactSize {
		return Result{}, nil
	}
	parts := bytes.Split(token, []byte("."))
	if len(parts) != 3 {
		return Result{}, nil
	}
	hb, err := jose.DecodeB64URL(string(parts[0]))
	if err != nil || len(hb) > jose.MaxHeaderSize {
		return Result{}, nil
	}
	var h header
	if json.Unmarshal(hb, &h) != nil {
		return Result{}, nil
	}
	alg, err := keys.ParseAlgorithm(h.Alg)
	if err != nil || !alg.IsMLDSA() {
		return Result{}, nil // classical, composite or unknown: not native
	}
	res := Result{Applies: true, Alg: h.Alg, KID: h.KID}
	pb, err := jose.DecodeB64URL(string(parts[1]))
	if err != nil {
		return res, fail(decision.Malformed, "payload is not base64url")
	}
	var c claims
	if err := jose.DecodeStrict(pb, &c); err != nil {
		return res, fail(decision.Malformed, "payload is not a JSON object")
	}
	d := v.byIss[c.Iss]
	if d == nil {
		return res, fail(decision.IssuerMismatch, "no native IdP uses the issuer %q", c.Iss)
	}
	res.IDP = d.cfg.Name
	if !slices.Contains(d.algs, h.Alg) {
		return res, fail(decision.AlgNotAllowed, "IdP %s does not accept %s", d.cfg.Name, h.Alg)
	}
	j, err := jose.ParseCompact(string(token), d.algs)
	if err != nil {
		if errors.Is(err, jose.ErrAlgNotAllowed) {
			return res, fail(decision.AlgNotAllowed, "%v", err)
		}
		return res, fail(decision.Malformed, "%v", err)
	}
	if j.Header.KID == "" {
		return res, fail(decision.Malformed, "the token has no kid")
	}
	pk, err := v.lookup(ctx, d, j.Header.KID)
	if err != nil {
		return res, err
	}
	if string(pk.Alg) != j.Header.Alg {
		return res, fail(decision.AlgNotAllowed, "key %s is %s, the token says %s", pk.KID, pk.Alg, j.Header.Alg)
	}
	if err := keys.Verify(pk, j.SigningInput(), j.Signature); err != nil {
		return res, fail(decision.BadSignature, "signature does not verify")
	}
	if !slices.ContainsFunc(c.audiences(), func(a string) bool { return slices.Contains(d.cfg.Audiences, a) }) {
		return res, fail(decision.AudienceMismatch, "aud is not one of the accepted audiences")
	}
	skew := v.o.Skew.Seconds()
	t := float64(now.Unix())
	switch {
	case c.Exp == nil:
		return res, fail(decision.Malformed, "the token has no exp")
	case t > *c.Exp+skew:
		return res, fail(decision.Expired, "expired")
	case c.Nbf != nil && *c.Nbf > t+skew:
		return res, fail(decision.NotYetValid, "nbf is in the future")
	case c.Iat != nil && *c.Iat > t+skew:
		return res, fail(decision.NotYetValid, "iat is in the future")
	}
	return res, nil
}
