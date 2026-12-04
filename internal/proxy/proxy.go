// Package proxy implements the HTTP roles of the post-quantum auth proxy.
//
//   - Edge sits in front of an identity provider. Clients reach it over
//     hybrid ML-KEM TLS. It adds an ML-DSA countersignature to what the IdP
//     issues: OAuth/OIDC tokens in token-endpoint responses, and SAML or
//     WS-Federation assertions in browser-posted forms.
//   - Guard sits in front of an app or API. It requires a valid
//     countersignature on every bearer token and every posted assertion,
//     strips it, and forwards the original so the app keeps working
//     unchanged.
//   - Egress sits beside a legacy client (a SCIM provisioner, a backend
//     job). The client talks to it on loopback; it calls out over
//     post-quantum TLS and countersigns the bearer token on the way.
package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"expvar"
	"html"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sullom101/pqproxy/internal/countersign"
	"github.com/sullom101/pqproxy/internal/keyring"
	"github.com/sullom101/pqproxy/internal/pqtls"
)

// Headers set or consumed by the proxy. Inbound copies are always stripped so
// a client can't spoof them.
const (
	HeaderCountersig  = "PQ-Countersig"
	HeaderVerifiedKID = "PQ-Verified-KID"
	HeaderTLSGroup    = "PQ-TLS-Group"
	// FormCountersig is the hidden form field the edge adds beside a
	// SAMLResponse (or wresult) field.
	FormCountersig = "PQCountersig"
)

const maxInspectBody = 1 << 20 // largest body the proxy will parse

var (
	mHandshakes   = expvar.NewMap("pq_tls_handshakes_by_group")
	mCountersign  = expvar.NewInt("pq_tokens_countersigned")
	mFormsSigned  = expvar.NewInt("pq_assertions_countersigned")
	mVerified     = expvar.NewInt("pq_tokens_verified")
	mFormsOK      = expvar.NewInt("pq_assertions_verified")
	mRejected     = expvar.NewMap("pq_rejected_by_reason")
	mMonitorPass  = expvar.NewInt("pq_passed_in_monitor_mode")
	mSignErrors   = expvar.NewInt("pq_sign_errors")
	mUpstreamErrs = expvar.NewInt("pq_upstream_errors")
)

func stripSpoofable(h http.Header) {
	h.Del(HeaderVerifiedKID)
	h.Del(HeaderTLSGroup)
}

func noteTLS(r *http.Request, log *slog.Logger) string {
	if r.TLS == nil {
		return "plaintext"
	}
	g := pqtls.GroupName(r.TLS.CurveID)
	mHandshakes.Add(g, 1)
	if !pqtls.IsPostQuantum(r.TLS.CurveID) {
		log.Warn("classical key exchange accepted (pq-preferred policy)", "group", g, "remote", r.RemoteAddr)
	}
	return g
}

// newReverseProxy forwards to backend, which chooses the real target (see
// package upstream). The placeholder host is replaced there.
func newReverseProxy(backend http.RoundTripper, preserveHost, forwardedHeaders bool, log *slog.Logger) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme, pr.Out.URL.Host = "http", "upstream.invalid"
			pr.Out.Host = ""
			if preserveHost {
				pr.Out.Host = pr.In.Host
			}
			if forwardedHeaders {
				pr.SetXForwarded()
			}
		},
		Transport: backend,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			mUpstreamErrs.Add(1)
			log.Error("upstream request failed", "path", r.URL.Path, "err", err)
			http.Error(w, "the protected service did not respond", http.StatusBadGateway)
		},
	}
}

// readLimited reads up to limit bytes. If the body is longer it returns
// over=true and a reader that replays everything, so the caller can pass the
// body through untouched.
func readLimited(body io.ReadCloser, limit int64) (data []byte, rest io.ReadCloser, over bool, err error) {
	data, err = io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		_ = body.Close()
		return nil, nil, false, err
	}
	if int64(len(data)) > limit {
		return nil, struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(data), body), body}, true, nil
	}
	_ = body.Close()
	return data, nil, false, nil
}

func setBody(h http.Header, b []byte) (io.ReadCloser, int64) {
	h.Set("Content-Length", strconv.Itoa(len(b)))
	return io.NopCloser(bytes.NewReader(b)), int64(len(b))
}

// ---------------------------------------------------------------- edge

// EdgeConfig configures the edge role.
type EdgeConfig struct {
	Backend      http.RoundTripper
	PreserveHost bool
	Signer       keyring.SignVerifier
	KIDs         []string
	TokenPaths   []string      // paths whose JSON responses carry tokens
	Wrap         bool          // wrap access tokens (true) or add a detached field (false)
	MaxTTL       time.Duration // cap on token countersignature lifetime
	FormFields   []string      // HTML form fields to countersign, e.g. SAMLResponse
	FormTTL      time.Duration // lifetime of a form countersignature
	Log          *slog.Logger
	Now          func() time.Time
}

// NewEdge returns the edge handler.
func NewEdge(c EdgeConfig) http.Handler {
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.MaxTTL == 0 {
		c.MaxTTL = time.Hour
	}
	if c.FormTTL == 0 {
		c.FormTTL = 5 * time.Minute
	}
	isTokenPath := map[string]bool{}
	for _, p := range c.TokenPaths {
		isTokenPath[p] = true
	}
	rp := newReverseProxy(c.Backend, c.PreserveHost, true, c.Log)
	rp.ModifyResponse = func(resp *http.Response) error {
		if resp.StatusCode != http.StatusOK {
			return nil
		}
		ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		var rewrite func([]byte) ([]byte, error)
		switch {
		case isTokenPath[resp.Request.URL.Path] && ct == "application/json":
			rewrite = c.countersignTokenResponse
		case len(c.FormFields) > 0 && ct == "text/html":
			rewrite = c.countersignForms
		default:
			return nil
		}
		body, rest, over, err := readLimited(resp.Body, maxInspectBody)
		if err != nil {
			return err
		}
		if over {
			resp.Body = rest
			return nil
		}
		out, err := rewrite(body)
		if err != nil {
			// Never take logins down because signing failed: pass the
			// IdP's response through. Guards in enforce mode will
			// reject it, and the metric and log make the cause visible.
			mSignErrors.Add(1)
			c.Log.Error("countersign failed; passing response through unchanged", "err", err)
			out = body
		}
		resp.Body, resp.ContentLength = setBody(resp.Header, out)
		return nil
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/pq-keys", c.serveKeys)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		stripSpoofable(r.Header)
		r.Header.Set(HeaderTLSGroup, noteTLS(r, c.Log))
		// Ask the IdP for uncompressed bodies so responses can be read.
		// The transport still negotiates gzip itself and decodes it.
		r.Header.Del("Accept-Encoding")
		// Wrapped tokens sent back to the IdP (userinfo, introspection,
		// revocation) are unwrapped so the IdP sees what it issued.
		if tok, ok := bearer(r); ok && countersign.IsWrapped(tok) {
			res, err := countersign.Unwrap(c.Signer, tok, c.Now())
			if err != nil {
				reject(w, c.Log, "edge-unwrap", err)
				return
			}
			r.Header.Set("Authorization", "Bearer "+res.Token)
		}
		rp.ServeHTTP(w, r)
	})
	return mux
}

func (c EdgeConfig) countersignTokenResponse(body []byte) ([]byte, error) {
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, err
	}
	now := c.Now()
	if at, ok := m["access_token"].(string); ok && at != "" {
		exp := countersign.Expiry(at, now, c.MaxTTL)
		if c.Wrap {
			w, err := countersign.Wrap(c.Signer, at, exp)
			if err != nil {
				return nil, err
			}
			m["access_token"] = w
		} else {
			d, err := countersign.Detached(c.Signer, at, exp)
			if err != nil {
				return nil, err
			}
			m["pq_access_token_countersig"] = d
		}
		mCountersign.Add(1)
	}
	// ID tokens are parsed by clients, so they always get a detached
	// countersignature and stay byte-for-byte unchanged.
	if it, ok := m["id_token"].(string); ok && it != "" {
		d, err := countersign.Detached(c.Signer, it, countersign.Expiry(it, now, c.MaxTTL))
		if err != nil {
			return nil, err
		}
		m["pq_id_token_countersig"] = d
		mCountersign.Add(1)
	}
	m["pq_alg"] = c.Signer.Algorithm()
	return json.Marshal(m)
}

var (
	inputTagRE = regexp.MustCompile(`(?is)<input\b[^>]*>`)
	attrRE     = regexp.MustCompile(`(?is)\b(name|value)\s*=\s*(?:"([^"]*)"|'([^']*)')`)
)

// countersignForms finds hidden inputs such as
//
//	<input type="hidden" name="SAMLResponse" value="PHNhbWxwOl...">
//
// in an IdP's auto-submitting login page and adds a PQCountersig input after
// each one. The browser posts both to the service provider, where the guard
// checks them. The assertion itself is not modified.
func (c EdgeConfig) countersignForms(page []byte) ([]byte, error) {
	want := map[string]bool{}
	for _, f := range c.FormFields {
		want[f] = true
	}
	exp := c.Now().Add(c.FormTTL).Unix()
	var firstErr error
	out := inputTagRE.ReplaceAllFunc(page, func(tag []byte) []byte {
		var name, value string
		for _, m := range attrRE.FindAllSubmatch(tag, -1) {
			v := html.UnescapeString(string(m[2]) + string(m[3]))
			if strings.EqualFold(string(m[1]), "name") {
				name = v
			} else {
				value = v
			}
		}
		if !want[name] || value == "" {
			return tag
		}
		cs, err := countersign.Detached(c.Signer, value, exp)
		if err != nil {
			firstErr = err
			return tag
		}
		mFormsSigned.Add(1)
		return append(tag, []byte(`<input type="hidden" name="`+FormCountersig+`" value="`+cs+`"/>`)...)
	})
	return out, firstErr
}

func (c EdgeConfig) serveKeys(w http.ResponseWriter, _ *http.Request) {
	type key struct {
		KID string `json:"kid"`
		Alg string `json:"alg"`
		Pub string `json:"pub"`
	}
	var keys []key
	for _, kid := range c.KIDs {
		if pk, ok := c.Signer.PublicKey(kid); ok {
			keys = append(keys, key{kid, c.Signer.Algorithm(), base64.RawURLEncoding.EncodeToString(pk.Bytes())})
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_ = json.NewEncoder(w).Encode(map[string]any{"active": c.Signer.ActiveKID(), "keys": keys})
}

// ---------------------------------------------------------------- guard

// GuardMode decides what happens to a request without a valid countersignature.
type GuardMode string

// Guard modes.
const (
	Enforce GuardMode = "enforce" // reject with 401
	Monitor GuardMode = "monitor" // log, count and forward (rollout only)
)

// GuardConfig configures the guard role.
type GuardConfig struct {
	Backend      http.RoundTripper
	PreserveHost bool
	Verifier     keyring.Verifier
	Mode         GuardMode
	FormFields   []string // posted form fields that must be countersigned
	Log          *slog.Logger
	Now          func() time.Time
}

// NewGuard returns the guard handler.
func NewGuard(c GuardConfig) http.Handler {
	if c.Now == nil {
		c.Now = time.Now
	}
	rp := newReverseProxy(c.Backend, c.PreserveHost, true, c.Log)
	// fail handles a missing or invalid countersignature. It returns true
	// when the request has been answered and must not be forwarded.
	fail := func(w http.ResponseWriter, what string, err error) bool {
		if c.Mode == Monitor {
			mMonitorPass.Add(1)
			c.Log.Warn("request without a valid PQ countersignature forwarded (monitor mode)", "what", what, "reason", reasonOf(err))
			return false
		}
		reject(w, c.Log, "guard-"+what, err)
		return true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stripSpoofable(r.Header)
		r.Header.Set(HeaderTLSGroup, noteTLS(r, c.Log))
		now := c.Now()
		verifiedKID := ""

		// 1. Browser-posted assertions (SAML, WS-Federation).
		if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); len(c.FormFields) > 0 &&
			r.Method == http.MethodPost && ct == "application/x-www-form-urlencoded" {
			body, rest, over, err := readLimited(r.Body, maxInspectBody)
			switch {
			case err != nil:
				http.Error(w, "could not read request body", http.StatusBadRequest)
				return
			case over:
				// Too large to check. A real assertion is far smaller.
				r.Body = rest
				if fail(w, "form", errTooLarge) {
					return
				}
			default:
				kid, newBody, err := c.checkForm(body, now)
				if err != nil && fail(w, "form", err) {
					return
				}
				if err == nil && kid != "" {
					mFormsOK.Add(1)
					verifiedKID = kid
				}
				r.Body, r.ContentLength = setBody(r.Header, newBody)
				r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(newBody)), nil }
			}
		}

		// 2. Bearer tokens (OAuth, OIDC, SCIM).
		cs := r.Header.Get(HeaderCountersig)
		r.Header.Del(HeaderCountersig)
		if tok, ok := bearer(r); ok {
			var res countersign.Result
			var err error
			switch {
			case countersign.IsWrapped(tok):
				res, err = countersign.Unwrap(c.Verifier, tok, now)
			case cs != "":
				res, err = countersign.VerifyDetached(c.Verifier, tok, cs, now)
			default:
				err = errMissing
			}
			if err != nil {
				if fail(w, "token", err) {
					return
				}
			} else {
				mVerified.Add(1)
				verifiedKID = res.KID
				r.Header.Set("Authorization", "Bearer "+res.Token)
			}
		}
		if verifiedKID != "" {
			r.Header.Set(HeaderVerifiedKID, verifiedKID)
		}
		rp.ServeHTTP(w, r)
	})
}

// checkForm verifies every protected field in a posted form. It returns the
// key id that signed them ("" if the form carries no protected field) and
// the body to forward, with the countersignature fields removed.
func (c GuardConfig) checkForm(body []byte, now time.Time) (kid string, forward []byte, err error) {
	vals, perr := url.ParseQuery(string(body))
	if perr != nil {
		return "", body, nil // not a form we understand; the app will reject it
	}
	sigs := vals[FormCountersig]
	protected := false
	for _, f := range c.FormFields {
		for _, v := range vals[f] {
			protected = true
			if len(sigs) == 0 {
				return "", body, errMissing
			}
			var last error
			ok := false
			for _, s := range sigs {
				res, verr := countersign.VerifyDetached(c.Verifier, v, s, now)
				if verr == nil {
					kid, ok = res.KID, true
					break
				}
				last = verr
			}
			if !ok {
				return "", body, last
			}
		}
	}
	if !protected && len(sigs) == 0 {
		return "", body, nil
	}
	vals.Del(FormCountersig)
	return kid, []byte(vals.Encode()), nil
}

// ---------------------------------------------------------------- egress

// EgressConfig configures the egress role.
type EgressConfig struct {
	Backend http.RoundTripper // dials the remote service, over post-quantum TLS
	Signer  keyring.Signer
	TTL     time.Duration // lifetime of each countersignature (default 5m)
	Log     *slog.Logger
	Now     func() time.Time
}

// NewEgress returns the egress handler. A legacy client sends its usual
// request to this handler on loopback; the handler attaches a detached
// countersignature for the bearer token and forwards the request.
func NewEgress(c EgressConfig) http.Handler {
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.TTL == 0 {
		c.TTL = 5 * time.Minute
	}
	type entry struct {
		cs      string
		renewAt time.Time
	}
	var (
		mu    sync.Mutex
		cache = map[[32]byte]entry{}
	)
	sign := func(tok string) (string, error) {
		k := sha256.Sum256([]byte(tok))
		now := c.Now()
		mu.Lock()
		defer mu.Unlock()
		if e, ok := cache[k]; ok && now.Before(e.renewAt) {
			return e.cs, nil
		}
		cs, err := countersign.Detached(c.Signer, tok, now.Add(c.TTL).Unix())
		if err != nil {
			return "", err
		}
		if len(cache) > 4096 {
			clear(cache)
		}
		cache[k] = entry{cs, now.Add(c.TTL / 2)}
		mCountersign.Add(1)
		return cs, nil
	}
	rp := newReverseProxy(c.Backend, false, false, c.Log)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stripSpoofable(r.Header)
		r.Header.Del(HeaderCountersig)
		if tok, ok := bearer(r); ok && !countersign.IsWrapped(tok) {
			cs, err := sign(tok)
			if err != nil {
				mSignErrors.Add(1)
				c.Log.Error("countersign failed; forwarding without it", "err", err)
			} else {
				r.Header.Set(HeaderCountersig, cs)
			}
		}
		rp.ServeHTTP(w, r)
	})
}

// ---------------------------------------------------------------- shared

type sentinel string

func (s sentinel) Error() string { return string(s) }

const (
	errMissing  = sentinel("countersign: no countersignature presented")
	errTooLarge = sentinel("countersign: body too large to verify")
)

func bearer(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:]), true
	}
	return "", false
}

// reasonOf maps an error to a fixed metric label so attacker-chosen input
// (such as an unknown kid) can't create unbounded metric keys.
func reasonOf(err error) string {
	switch {
	case errors.Is(err, errMissing):
		return "missing"
	case errors.Is(err, errTooLarge):
		return "too_large"
	case errors.Is(err, countersign.ErrMalformed):
		return "malformed"
	case errors.Is(err, countersign.ErrUnknownKID):
		return "unknown_kid"
	case errors.Is(err, countersign.ErrExpired):
		return "expired"
	case errors.Is(err, countersign.ErrBadSig):
		return "bad_signature"
	}
	return "other"
}

func reject(w http.ResponseWriter, log *slog.Logger, where string, err error) {
	reason := reasonOf(err)
	mRejected.Add(reason, 1)
	log.Warn("rejected request", "where", where, "reason", reason, "err", err)
	w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token", error_description="post-quantum countersignature missing or invalid"`)
	http.Error(w, "post-quantum countersignature missing or invalid", http.StatusUnauthorized)
}
