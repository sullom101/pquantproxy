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
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/http/httputil"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sullom101/pquantproxy/internal/countersign"
	"github.com/sullom101/pquantproxy/internal/decision"
	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/policy"
	"github.com/sullom101/pquantproxy/internal/pqtls"
	"github.com/sullom101/pquantproxy/internal/saml"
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

func stripSpoofable(h http.Header) {
	h.Del(HeaderVerifiedKID)
	h.Del(HeaderTLSGroup)
}

func noteTLS(r *http.Request, log *slog.Logger) string {
	if r.TLS == nil {
		return "plaintext"
	}
	g := pqtls.GroupName(r.TLS.CurveID)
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
	Fallback     keys.Signer   // optional: used for 60s after two signing failures in a row
	Keys         keys.Verifier // keys served at /.well-known/pq-keys and trusted for unwrapping
	Iss          string        // "iss" in countersignatures: this edge's public URL
	IDP          string        // "idp" in countersignatures: the IdP's name in the config
	TokenPaths   []string      // paths whose JSON responses carry tokens
	Wrap         bool          // wrap access tokens (true) or add a detached field (false)
	MaxTTL       time.Duration // cap on token countersignature lifetime
	FormFields   []string      // HTML form fields to countersign, e.g. SAMLResponse
	FormTTL      time.Duration // lifetime of a form countersignature
	// FormPaths limits form countersigning to these IdP paths (matched
	// like TokenPaths). Empty: any path. Without it, any page of the IdP
	// that shows a form field named like a protected one, for example one
	// that echoes a request parameter, gets that value countersigned.
	FormPaths []string
	// Issuers and SAMLIssuers are the IdP's issuers and saml_entity_ids.
	// The edge warns, once per value, when it countersigns a login whose
	// issuer is not listed: guards then cannot match a forged copy of that
	// login to the IdP, so rules that enforce the IdP do not block it.
	Issuers     []string
	SAMLIssuers []string
	Route       string // route name, for metrics
	// OnCountersign (optional) counts each signature: kind is the use
	// (access_token, id_token, saml, wsfed, scim), result ok or error.
	OnCountersign func(route, kind, result string)
	Log           *slog.Logger
	Now           func() time.Time

	brk    *keys.Breaker
	warned *warnOnce
}

// warnOnce remembers which unlisted issuers were already logged. It keeps
// at most maxWarned, so an IdP that sends many issuers cannot grow it.
type warnOnce struct {
	mu   sync.Mutex
	seen map[string]bool
}

const maxWarned = 64

func (w *warnOnce) first(key string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.seen[key] || len(w.seen) >= maxWarned {
		return false
	}
	w.seen[key] = true
	return true
}

// checkListed warns when a countersigned login's issuer is not one the
// IdP lists (see EdgeConfig.Issuers).
func (c EdgeConfig) checkListed(ev policy.Evidence) {
	iss := policy.IssuerOf(ev)
	field, flag, listed := "issuers", "-issuer", c.Issuers
	if ev.Kind != policy.KindBearer {
		field, flag, listed = "saml_entity_ids", "-saml-entity-id", c.SAMLIssuers
	}
	if iss == "" || slices.Contains(listed, iss) || !c.warned.first(field+"\x00"+iss) {
		return
	}
	c.Log.Warn(fmt.Sprintf("Countersigned a login from issuer %q, which is not in IdP %s's %s. Guards cannot match a forged copy of such a login to %s, so a rule that enforces %s will not block it. Add %q under %s for IdP %s in this config and in every guard's config, or make the trust bundle again with pquantproxy init edge %s.", iss, c.IDP, field, c.IDP, c.IDP, iss, field, c.IDP, flag),
		"route", c.Route, "idp", c.IDP, "issuer", iss)
}

// countFunc returns a non-nil counter.
func countFunc(f func(route, kind, result string)) func(route, kind, result string) {
	if f == nil {
		return func(string, string, string) {}
	}
	return f
}

// NewEdge returns the edge handler.
func NewEdge(c EdgeConfig) http.Handler {
	if c.Now == nil {
		c.Now = time.Now
	}
	c.OnCountersign = countFunc(c.OnCountersign)
	c.brk = keys.NewBreaker(c.Signer, c.Fallback, c.Now)
	c.warned = &warnOnce{seen: map[string]bool{}}
	if c.MaxTTL == 0 {
		c.MaxTTL = time.Hour
	}
	if c.FormTTL == 0 {
		c.FormTTL = 5 * time.Minute
	}
	isTokenPath := tokenPathMatcher(c.TokenPaths)
	isFormPath := func(string) bool { return true }
	if len(c.FormPaths) > 0 {
		isFormPath = tokenPathMatcher(c.FormPaths)
	}
	rp := newReverseProxy(c.Backend, c.PreserveHost, true, c.Log)
	rp.ModifyResponse = func(resp *http.Response) error {
		if resp.StatusCode != http.StatusOK {
			return nil
		}
		ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		var rewrite func([]byte) ([]byte, error)
		switch {
		case isTokenPath(resp.Request.URL.Path) && ct == "application/json":
			rewrite = c.countersignTokenResponse
		case len(c.FormFields) > 0 && ct == "text/html" && isFormPath(resp.Request.URL.Path):
			rewrite = c.countersignForms
		case len(c.FormFields) > 0 && ct == "application/json" && isFormPath(resp.Request.URL.Path):
			rewrite = c.countersignAutoSubmit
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
			c.Log.Error("countersign failed; passing the IdP's response through unsigned. Guards in enforce mode will refuse these logins until signing works again", "err", err)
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
			r.Header.Set("Authorization", authScheme(r.Header.Get("Authorization"))+" "+string(orig))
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
// It uses the fallback key while the breaker is open, and counts the result.
func (c EdgeConfig) sign(value, use string, now time.Time, exp int64) (string, error) {
	cs, err := signWith(c.brk, []byte(value), countersign.Claims{Use: use, IDP: c.IDP, Iss: c.Iss, IAT: now.Unix(), Exp: exp})
	c.OnCountersign(c.Route, use, resultOf(err))
	return cs, err
}

// signWith countersigns through a breaker with the signing timeout.
func signWith(b *keys.Breaker, value []byte, cl countersign.Claims) (string, error) {
	var cs string
	err := b.Do(context.Background(), func(ctx context.Context, s keys.Signer) error {
		var err error
		cs, err = countersign.Sign(ctx, s, value, cl)
		return err
	})
	return cs, err
}

func resultOf(err error) string {
	if err != nil {
		return "error"
	}
	return "ok"
}

func (c EdgeConfig) countersignTokenResponse(body []byte) ([]byte, error) {
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, err
	}
	now := c.Now()
	if at, ok := m["access_token"].(string); ok && at != "" {
		c.checkListed(policy.Evidence{Kind: policy.KindBearer, Token: []byte(at)})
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
	}
	// ID tokens are parsed by clients, so they always get a detached
	// countersignature and stay byte-for-byte unchanged.
	if it, ok := m["id_token"].(string); ok && it != "" {
		c.checkListed(policy.Evidence{Kind: policy.KindBearer, Token: []byte(it)})
		d, err := c.sign(it, countersign.UseIDToken, now, countersign.Expiry(it, now, c.MaxTTL))
		if err != nil {
			return nil, err
		}
		m[countersign.IDTokenField] = d
	}
	m["pq_alg"] = c.Signer.Algorithm()
	return json.Marshal(m)
}

// countersignForms finds hidden inputs such as
//
//	<input type="hidden" name="SAMLResponse" value="PHNhbWxwOl...">
//
// in an IdP's auto-submitting login page and adds a PQCountersig input after
// each one. The browser posts both to the service provider, where the guard
// checks them. The assertion itself is not modified.
func (c EdgeConfig) countersignForms(page []byte) ([]byte, error) {
	now := c.Now()
	exp := now.Add(c.FormTTL).Unix()
	fields := saml.FindFields(page, c.FormFields)
	var firstErr error
	// Last first, so earlier offsets stay valid.
	for i := len(fields) - 1; i >= 0; i-- {
		f := fields[i]
		c.checkListed(assertionEvidence(f.Name, f.Value))
		cs, err := c.sign(f.Value, formUse(f.Name), now, exp)
		if err != nil {
			firstErr = err
			continue
		}
		page = saml.InjectAfter(page, f, FormCountersig, cs)
	}
	return page, firstErr
}

// autoSubmitComponent marks the step of authentik's flow API that carries a
// SAML response (or WS-Federation wresult) for the browser to post. When
// the login flow has an interactive step, such as consent, authentik's
// login page gets the fields as JSON and builds the auto-submit form
// itself, posting every entry of "attrs" as a hidden field:
//
//	{"component": "ak-stage-autosubmit", "url": "https://sp/acs",
//	 "attrs": {"SAMLResponse": "PHNhbWxwOl...", "RelayState": "..."}}
const autoSubmitComponent = "ak-stage-autosubmit"

// countersignAutoSubmit adds a PQCountersig entry to the attrs of such a
// step, so the browser posts it beside the SAML response, as it does for
// an HTML login page. Any other JSON passes through unchanged.
func (c EdgeConfig) countersignAutoSubmit(body []byte) ([]byte, error) {
	if !bytes.Contains(body, []byte(autoSubmitComponent)) {
		return body, nil
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(body, &m) != nil {
		return body, nil
	}
	var component string
	if json.Unmarshal(m["component"], &component) != nil || component != autoSubmitComponent {
		return body, nil
	}
	var attrs map[string]json.RawMessage
	if json.Unmarshal(m["attrs"], &attrs) != nil {
		return body, nil
	}
	for _, name := range c.FormFields {
		var value string
		if json.Unmarshal(attrs[name], &value) != nil || value == "" {
			continue
		}
		now := c.Now()
		c.checkListed(assertionEvidence(name, value))
		cs, err := c.sign(value, formUse(name), now, now.Add(c.FormTTL).Unix())
		if err != nil {
			return nil, err
		}
		if attrs[FormCountersig], err = json.Marshal(cs); err != nil {
			return nil, err
		}
		if m["attrs"], err = json.Marshal(attrs); err != nil {
			return nil, err
		}
		return json.Marshal(m)
	}
	return body, nil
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

// GuardConfig configures the inline guard: pquantproxy proxies the traffic to
// the app itself.
type GuardConfig struct {
	Backend      http.RoundTripper
	PreserveHost bool
	Route        string // route name, for policy and logs
	Verifier     keys.Verifier
	KeyOwners    func(kid string) []string
	Native       NativeVerifier
	Policy       *policy.Engine
	Mode         GuardMode
	Registry     *policy.Registry
	OnDecision   func(decision.Decision)
	FormFields   []string
	Algs         []keys.Algorithm
	Skew         time.Duration
	MaxLifetime  time.Duration
	Log          *slog.Logger
	Now          func() time.Time
}

// Options returns the shared guard options.
func (c GuardConfig) Options() GuardOptions {
	return GuardOptions{
		Verifier: c.Verifier, KeyOwners: c.KeyOwners, Native: c.Native, Policy: c.Policy, Mode: c.Mode,
		Registry: c.Registry, FormFields: c.FormFields, Algs: c.Algs, Skew: c.Skew, MaxLifetime: c.MaxLifetime,
		OnDecision: c.OnDecision, Log: c.Log, Now: c.Now,
	}
}

// NewGuard returns the inline guard handler.
func NewGuard(c GuardConfig) http.Handler {
	return NewInlineGuard(NewGuardCore(c.Options()), c.Route, c.Backend, c.PreserveHost, c.Log)
}

// NewInlineGuard proxies requests that pass g's checks to backend.
func NewInlineGuard(g *Guard, route string, backend http.RoundTripper, preserveHost bool, log *slog.Logger) http.Handler {
	rp := newReverseProxy(backend, preserveHost, true, log)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req := GuardRequest{
			Route: route, Method: r.Method, Host: hostOnly(r.Host), Path: r.URL.Path, Query: r.URL.RawQuery,
			Header: r.Header, TLSGroup: noteTLS(r, log), Front: decision.FrontInline,
		}
		if readsBody(bodyForm(r.Header), r.Method) && r.Body != nil && r.Body != http.NoBody {
			body, rest, over, err := readLimited(r.Body, maxInspectBody)
			switch {
			case err != nil:
				http.Error(w, "could not read request body", http.StatusBadRequest)
				return
			case over:
				// Too large to check. A real assertion is far smaller.
				r.Body, req.BodyTooLarge = rest, true
			default:
				req.Body = body
				r.Body, r.ContentLength = setBody(r.Header, body)
			}
		}
		res := g.Check(r.Context(), req)
		for _, h := range res.RemoveHeaders {
			r.Header.Del(h)
		}
		r.Header.Set(HeaderTLSGroup, req.TLSGroup)
		if res.Checked && res.Decision.Outcome == decision.Deny {
			decision.WriteDeny(w, res.Decision)
			return
		}
		for k, v := range res.SetHeaders {
			r.Header.Set(k, v)
		}
		if res.NewBody != nil {
			nb := res.NewBody
			r.Body, r.ContentLength = setBody(r.Header, nb)
			r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(nb)), nil }
		}
		rp.ServeHTTP(w, r)
	})
}

// ---------------------------------------------------------------- egress

// EgressConfig configures the egress role.
type EgressConfig struct {
	Backend  http.RoundTripper // dials the remote service, over post-quantum TLS
	Signer   keys.Signer
	Fallback keys.Signer   // optional: used for 60s after two signing failures in a row
	Iss      string        // "iss" in countersignatures
	IDP      string        // "idp" in countersignatures (optional)
	TTL      time.Duration // lifetime of each countersignature (default 5m)
	Route    string        // route name, for metrics
	// OnCountersign (optional) counts each signature (kind scim).
	OnCountersign func(route, kind, result string)
	Log           *slog.Logger
	Now           func() time.Time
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
	count := countFunc(c.OnCountersign)
	brk := keys.NewBreaker(c.Signer, c.Fallback, c.Now)
	type entry struct {
		cs      string
		renewAt time.Time
	}
	// call is one signature being made; requests with the same token wait
	// for it instead of signing again.
	type call struct {
		done chan struct{}
		cs   string
		err  error
	}
	var (
		mu       sync.Mutex // guards cache and inflight; never held while signing
		cache    = map[[32]byte]entry{}
		inflight = map[[32]byte]*call{}
	)
	sign := func(tok string) (string, error) {
		k := sha256.Sum256([]byte(tok))
		now := c.Now()
		mu.Lock()
		if e, ok := cache[k]; ok && now.Before(e.renewAt) {
			mu.Unlock()
			return e.cs, nil
		}
		if cl, ok := inflight[k]; ok {
			mu.Unlock()
			<-cl.done
			return cl.cs, cl.err
		}
		cl := &call{done: make(chan struct{}), err: errors.New("signing did not finish")}
		inflight[k] = cl
		mu.Unlock()
		// Signing runs outside the lock: a slow key (a KMS call can take
		// up to keys.SignTimeout) delays only requests with this token.
		defer func() {
			mu.Lock()
			delete(inflight, k)
			if cl.err == nil {
				if len(cache) > 4096 {
					clear(cache)
				}
				// Reuse until 80% of the lifetime, so a guard never sees
				// one that is about to expire.
				cache[k] = entry{cl.cs, now.Add(c.TTL * 4 / 5)}
			}
			mu.Unlock()
			close(cl.done)
		}()
		cs, err := signWith(brk, []byte(tok), countersign.Claims{
			Use: countersign.UseSCIM, IDP: c.IDP, Iss: c.Iss, IAT: now.Unix(), Exp: now.Add(c.TTL).Unix(),
		})
		count(c.Route, countersign.UseSCIM, resultOf(err))
		cl.cs, cl.err = cs, err
		return cs, err
	}
	rp := newReverseProxy(c.Backend, false, false, c.Log)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stripSpoofable(r.Header)
		r.Header.Del(HeaderCountersig)
		if tok, ok := bearer(r); ok && !countersign.IsWrapped(tok) {
			cs, err := sign(tok)
			if err != nil {
				c.Log.Error("countersign failed; forwarding the request without it, so the far side will refuse it in enforce mode", "err", err)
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

func bearer(r *http.Request) (string, bool) { return bearerValue(r.Header.Get("Authorization")) }

// bearerValue returns the token of an "Authorization: Bearer" value. A
// DPoP-bound access token ("Authorization: DPoP", RFC 9449) is a bearer
// token to the guard too: the IdP signed it the same way.
func bearerValue(h string) (string, bool) {
	for _, scheme := range []string{"bearer ", "dpop "} {
		if n := len(scheme); len(h) > n && strings.EqualFold(h[:n], scheme) {
			return strings.TrimSpace(h[n:]), true
		}
	}
	return "", false
}

// authScheme returns the scheme of an Authorization value as it was sent
// ("Bearer", "DPoP"), so an unwrapped token goes on under the same scheme.
func authScheme(h string) string {
	scheme, _, _ := strings.Cut(h, " ")
	return scheme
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

// tokenPathMatcher reports whether a request path is a token endpoint: the
// path equals one of paths or ends with it at a "/" boundary, so
// "/protocol/openid-connect/token" matches Keycloak's
// "/realms/<realm>/protocol/openid-connect/token" and "/oauth2/v2.0/token"
// matches Entra's "/<tenant>/oauth2/v2.0/token".
func tokenPathMatcher(paths []string) func(string) bool {
	return func(path string) bool {
		for _, p := range paths {
			if p == "" {
				continue
			}
			if path == p || (strings.HasSuffix(path, p) && (p[0] == '/' || path[len(path)-len(p)-1] == '/')) {
				return true
			}
		}
		return false
	}
}
