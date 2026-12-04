// Package proxy implements the HTTP roles of the post-quantum auth proxy.
//
//   - Edge sits in front of an identity provider. Clients reach it over
//     hybrid ML-KEM TLS. It adds a post-quantum countersignature to what the IDP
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
	"context"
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
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sullom101/pqproxy/internal/config"
	"github.com/sullom101/pqproxy/internal/countersign"
	"github.com/sullom101/pqproxy/internal/decision"
	"github.com/sullom101/pqproxy/internal/keys"
	"github.com/sullom101/pqproxy/internal/policy"
	"github.com/sullom101/pqproxy/internal/pqtls"
)

// Headers set or consumed by the proxy. Inbound copies are always stripped so
// a client can't spoof them.
const (
	HeaderCountersig  = countersign.Header
	HeaderVerifiedKID = "PQ-Verified-KID"
	HeaderTLSGroup    = "PQ-TLS-Group"
	// FormCountersig is the hidden form field the edge adds beside a
	// SAMLResponse (or wresult) field.
	FormCountersig = countersign.FormField
)

const maxInspectBody = 1 << 20 // largest body the proxy will parse

var (
	mHandshakes   = expvar.NewMap("pq_tls_handshakes_by_group")
	mCountersign  = expvar.NewInt("pq_tokens_countersigned")
	mFormsSigned  = expvar.NewInt("pq_assertions_countersigned")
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
	Signer       keys.Signer
	Keys         keys.Verifier // keys served at /.well-known/pq-keys and trusted for unwrapping
	Iss          string        // "iss" in countersignatures: this edge's public URL
	IDP          string        // "idp" in countersignatures: the IdP's name in the config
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
		// Ask the IDP for uncompressed bodies so responses can be read.
		// The transport still negotiates gzip itself and decodes it.
		r.Header.Del("Accept-Encoding")
		// Wrapped tokens sent back to the IDP (userinfo, introspection,
		// revocation) are unwrapped so the IDP sees what it issued.
		if tok, ok := bearer(r); ok && countersign.IsWrapped(tok) {
			orig, err := c.unwrap(tok)
			if err != nil {
				c.Log.Warn("rejected a wrapped token sent back to the IdP", "reason", reasonOf(err), "err", err)
				decision.WriteDeny(w, decision.Decision{Outcome: decision.Deny, Reason: decision.Reason(reasonOf(err)),
					RequestID: decision.RequestID(r.Header.Get("X-Request-Id"))})
				return
			}
			r.Header.Set("Authorization", "Bearer "+string(orig))
		}
		rp.ServeHTTP(w, r)
	})
	return mux
}

// unwrap verifies a wrapped token this edge issued and returns the original.
func (c EdgeConfig) unwrap(v string) ([]byte, error) {
	tok, jws, err := countersign.Unwrap(v)
	if err != nil {
		return nil, err
	}
	_, err = countersign.Verify(c.Keys, tok, jws, countersign.Expect{
		Uses: countersign.BearerUses, Now: c.Now(), Skew: time.Minute, Algs: keys.Algorithms(),
	})
	return tok, err
}

// sign countersigns value for use, expiring at exp.
func (c EdgeConfig) sign(value, use string, now time.Time, exp int64) (string, error) {
	return countersign.Sign(context.Background(), c.Signer, []byte(value), countersign.Claims{
		Use: use, IDP: c.IDP, Iss: c.Iss, IAT: now.Unix(), Exp: exp,
	})
}

func (c EdgeConfig) countersignTokenResponse(body []byte) ([]byte, error) {
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, err
	}
	now := c.Now()
	if at, ok := m["access_token"].(string); ok && at != "" {
		exp := countersign.Expiry(at, now, c.MaxTTL)
		d, err := c.sign(at, countersign.UseAccessToken, now, exp)
		if err != nil {
			return nil, err
		}
		if c.Wrap {
			m["access_token"] = countersign.Wrap([]byte(at), d)
		} else {
			m[countersign.AccessTokenField] = d
		}
		mCountersign.Add(1)
	}
	// ID tokens are parsed by clients, so they always get a detached
	// countersignature and stay byte-for-byte unchanged.
	if it, ok := m["id_token"].(string); ok && it != "" {
		d, err := c.sign(it, countersign.UseIDToken, now, countersign.Expiry(it, now, c.MaxTTL))
		if err != nil {
			return nil, err
		}
		m[countersign.IDTokenField] = d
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
	now := c.Now()
	exp := now.Add(c.FormTTL).Unix()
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
		cs, err := c.sign(value, formUse(name), now, exp)
		if err != nil {
			firstErr = err
			return tag
		}
		mFormsSigned.Add(1)
		return append(tag, []byte(`<input type="hidden" name="`+FormCountersig+`" value="`+cs+`"/>`)...)
	})
	return out, firstErr
}

// formUse maps a form field to the countersignature use.
func formUse(field string) string {
	if strings.EqualFold(field, "wresult") {
		return countersign.UseWSFed
	}
	return countersign.UseSAML
}

func (c EdgeConfig) serveKeys(w http.ResponseWriter, _ *http.Request) {
	type key struct {
		KID    string `json:"kid"`
		Alg    string `json:"alg"`
		Pub    string `json:"pub"`
		Status string `json:"status,omitempty"`
	}
	out := []key{}
	for _, pk := range c.Keys.Keys() {
		out = append(out, key{pk.KID, string(pk.Alg), base64.RawURLEncoding.EncodeToString(pk.Raw), pk.Status})
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_ = json.NewEncoder(w).Encode(map[string]any{"active": c.Signer.KID(), "keys": out})
}

// ---------------------------------------------------------------- guard

// GuardMode is the mode of the single rule used when no policy engine is
// given (tests and simple setups).
type GuardMode string

// Guard modes.
const (
	Enforce GuardMode = "enforce" // reject
	Monitor GuardMode = "monitor" // log, count and forward (rollout only)
	Off     GuardMode = "off"     // do not check
)

// GuardConfig configures the guard role.
type GuardConfig struct {
	Backend      http.RoundTripper
	PreserveHost bool
	Verifier     keys.Verifier
	Route        string              // route name, for policy and logs
	Policy       *policy.Engine      // decides per request; nil: one rule with Mode
	Mode         GuardMode           // used only when Policy is nil (default enforce)
	Registry     *policy.Registry    // maps issuers to IdP names
	KeyOwners    map[string][]string // KID → IdPs that trust it; nil: no check
	OnDecision   func(decision.Decision)
	FormFields   []string         // posted form fields that must be countersigned
	Algs         []keys.Algorithm // accepted algorithms (default: all supported)
	Skew         time.Duration    // allowed clock difference (default 60s)
	MaxLifetime  time.Duration    // longest accepted countersignature lifetime (0: no limit)
	Log          *slog.Logger
	Now          func() time.Time
}

// credential is one signed thing a request carries and what checking it
// found.
type credential struct {
	ev  policy.Evidence
	res countersign.Result
	err error
}

// NewGuard returns the guard handler.
func NewGuard(c GuardConfig) http.Handler {
	if c.Now == nil {
		c.Now = time.Now
	}
	if len(c.Algs) == 0 {
		c.Algs = keys.Algorithms()
	}
	if c.Skew == 0 {
		c.Skew = time.Minute
	}
	if c.Policy == nil {
		m := string(c.Mode)
		if m == "" {
			m = string(Enforce)
		}
		c.Policy = policy.NewFromRules(policy.Rule{Name: policy.DefaultRule, Mode: m, Accept: []string{config.AcceptCountersig}})
	}
	if c.OnDecision == nil {
		c.OnDecision = func(decision.Decision) {}
	}
	rp := newReverseProxy(c.Backend, c.PreserveHost, true, c.Log)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := c.Now()
		reqID := decision.RequestID(r.Header.Get("X-Request-Id"))
		stripSpoofable(r.Header)
		tlsGroup := noteTLS(r, c.Log)
		r.Header.Set(HeaderTLSGroup, tlsGroup)
		var creds []credential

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
				creds = append(creds, credential{ev: policy.Evidence{Kind: policy.KindSAML}, err: errTooLarge})
			default:
				cr, newBody, found := c.checkForm(body, start)
				if found {
					creds = append(creds, cr)
				}
				r.Body, r.ContentLength = setBody(r.Header, newBody)
				r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(newBody)), nil }
			}
		}

		// 2. Bearer tokens (OAuth, OIDC, SCIM).
		cs := r.Header.Get(HeaderCountersig)
		r.Header.Del(HeaderCountersig)
		if tok, ok := bearer(r); ok {
			cr := credential{ev: policy.Evidence{Kind: policy.KindBearer, Token: []byte(tok)}}
			switch {
			case countersign.IsWrapped(tok):
				orig, jws, err := countersign.Unwrap(tok)
				cr.err = err
				if err == nil {
					cr.ev.Token = orig
					cr.res, cr.err = c.verify(orig, jws, countersign.BearerUses, start)
				}
			case cs != "":
				cr.res, cr.err = c.verify(cr.ev.Token, cs, countersign.BearerUses, start)
			default:
				cr.err = errMissing
			}
			creds = append(creds, cr)
		}

		// A request with no bearer token and no signed form (a static file,
		// a page behind the app's own session cookie) carries nothing to
		// check. It goes to the app, which applies its own rules.
		if len(creds) == 0 {
			rp.ServeHTTP(w, r)
			return
		}

		// 3. Decide. Every credential must verify; the first failure decides.
		v := policy.Verification{Reason: decision.Missing}
		ev := policy.Evidence{}
		for i := range creds {
			cr := &creds[i]
			if cr.err == nil && c.KeyOwners != nil && !slices.Contains(c.KeyOwners[cr.res.KID], cr.res.IDP) {
				// The key is trusted, but not for the IdP the payload names.
				cr.err = countersign.ErrUnknownKID
			}
			ev = cr.ev
			if cr.err != nil {
				v = policy.Verification{Reason: decision.Reason(reasonOf(cr.err))}
				break
			}
			ev.CountersigIDP, ev.CountersigUse = cr.res.IDP, cr.res.Use
			v = policy.Verification{Valid: true, Kind: decision.ByCountersig, Alg: string(cr.res.Alg), KID: cr.res.KID}
		}
		id := policy.Resolve(c.Registry, r.URL.Path, ev)
		d := c.Policy.Decide(policy.Input{
			Route: c.Route, Host: hostOnly(r.Host), Path: r.URL.Path, Method: r.Method,
			Protocol: id.Protocol, IDP: id.IDP, ClientID: id.ClientID,
		}, v)
		d.Time, d.RequestID, d.Subject, d.TLSGroup, d.Front = start, reqID, id.Subject, tlsGroup, decision.FrontInline
		c.OnDecision(d)
		switch d.Outcome {
		case decision.Deny:
			c.Log.Warn("request denied", "request_id", reqID, "reason", d.Reason, "rule", d.Rule, "idp", d.IDP)
			decision.WriteDeny(w, d)
			return
		case decision.MonitorPass:
			c.Log.Warn("request without a valid post-quantum signature forwarded (monitor mode)", "request_id", reqID, "reason", d.Reason, "rule", d.Rule)
		}

		// 4. Forward, with valid countersignatures removed.
		if v.Valid {
			for _, cr := range creds {
				if cr.ev.Kind == policy.KindBearer {
					r.Header.Set("Authorization", "Bearer "+string(cr.ev.Token))
				}
			}
			r.Header.Set(HeaderVerifiedKID, v.KID)
		}
		rp.ServeHTTP(w, r)
	})
}

func (c GuardConfig) verify(token []byte, jws string, uses []string, now time.Time) (countersign.Result, error) {
	return countersign.Verify(c.Verifier, token, jws, countersign.Expect{
		Uses: uses, Now: now, Skew: c.Skew, MaxLifetime: c.MaxLifetime, Algs: c.Algs,
	})
}

// checkForm verifies every protected field in a posted form. found is
// false when the form carries no protected field and no countersignature.
// forward is the body to send on, with the countersignature fields removed
// once everything verified.
func (c GuardConfig) checkForm(body []byte, now time.Time) (cr credential, forward []byte, found bool) {
	vals, perr := url.ParseQuery(string(body))
	if perr != nil {
		return cr, body, false // not a form we understand; the app will reject it
	}
	sigs := vals[FormCountersig]
	for _, f := range c.FormFields {
		for _, v := range vals[f] {
			found = true
			cr.ev = assertionEvidence(f, v)
			if len(sigs) == 0 {
				cr.err = errMissing
				return cr, body, true
			}
			ok := false
			for _, s := range sigs {
				res, verr := c.verify([]byte(v), s, countersign.FormUses, now)
				if verr == nil {
					cr.res, cr.err, ok = res, nil, true
					break
				}
				cr.err = verr
			}
			if !ok {
				return cr, body, true
			}
		}
	}
	if !found && len(sigs) == 0 {
		return cr, body, false
	}
	if !found { // a countersignature with nothing to sign
		cr.ev.Kind, cr.err = policy.KindSAML, errMissing
		return cr, body, true
	}
	vals.Del(FormCountersig)
	return cr, []byte(vals.Encode()), true
}

// assertionEvidence decodes a posted assertion for IdP resolution.
// SAMLResponse is base64; wresult is XML.
func assertionEvidence(field, value string) policy.Evidence {
	if formUse(field) == countersign.UseWSFed {
		return policy.Evidence{Kind: policy.KindWSFed, Token: []byte(value)}
	}
	xml, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		xml = nil
	}
	return policy.Evidence{Kind: policy.KindSAML, Token: xml}
}

// ---------------------------------------------------------------- egress

// EgressConfig configures the egress role.
type EgressConfig struct {
	Backend http.RoundTripper // dials the remote service, over post-quantum TLS
	Signer  keys.Signer
	Iss     string        // "iss" in countersignatures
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
		cs, err := countersign.Sign(context.Background(), c.Signer, []byte(tok), countersign.Claims{
			Use: countersign.UseAccessToken, Iss: c.Iss, IAT: now.Unix(), Exp: now.Add(c.TTL).Unix(),
		})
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
	}
	if r := countersign.Reason(err); r != "" {
		return r
	}
	return "other"
}
