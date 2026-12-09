package proxy

import (
	"context"
	"errors"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/sullom101/pquantproxy/internal/config"
	"github.com/sullom101/pquantproxy/internal/countersign"
	"github.com/sullom101/pquantproxy/internal/decision"
	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/policy"
	"github.com/sullom101/pquantproxy/internal/saml"
)

// Headers a guard sets for the app. Inbound copies are always removed so a
// client cannot spoof them.
const (
	HeaderVerifiedBy    = "PQ-Verified-By"
	HeaderIDP           = "PQ-IdP"
	HeaderMonitorReason = "PQ-Monitor-Reason"
)

// spoofable lists the headers a guard removes from every request before
// the app sees it.
var spoofable = []string{HeaderCountersig, HeaderVerifiedKID, HeaderVerifiedBy, HeaderIDP, HeaderMonitorReason, HeaderTLSGroup}

// NativeVerifier checks tokens that an IdP signed with ML-DSA itself
// (RFC 9964). See internal/native.
type NativeVerifier interface {
	// Verify checks token. Applies is false when the token is not a native
	// post-quantum token at all (opaque, classical or composite alg); the
	// guard then treats it as having no post-quantum signature. When
	// Applies is true, a nil error means it verified. Errors may implement
	// Reason() decision.Reason; others count as bad_signature.
	Verify(ctx context.Context, token []byte, now time.Time) (NativeResult, error)
}

// NativeResult is a native token check.
type NativeResult struct {
	Applies  bool
	IDP      string // the IdP whose keys verified it
	Alg, KID string
}

// GuardOptions configures the checks every guard front door shares.
type GuardOptions struct {
	Verifier  keys.Verifier             // countersignature keys of every trusted edge
	KeyOwners func(kid string) []string // IdPs that trust a key; nil: no check
	// Unavailable (optional) reports whether an IdP's fetched key set has
	// not loaded yet; an unknown key for that IdP is then
	// keyset_unavailable (503) instead of unknown_kid.
	Unavailable func(idp string) bool
	Native      NativeVerifier   // nil: no IdP signs natively
	Policy      *policy.Engine   // decides per request; nil: one rule with Mode
	Mode        GuardMode        // used only when Policy is nil (default enforce)
	Registry    *policy.Registry // maps issuers to IdP names
	FormFields  []string         // posted form fields that must be countersigned
	Algs        []keys.Algorithm // accepted algorithms (default: all supported)
	Skew        time.Duration    // allowed clock difference (default 60s)
	MaxLifetime time.Duration    // longest accepted countersignature lifetime (0: no limit)
	OnDecision  func(decision.Decision)
	Log         *slog.Logger
	Now         func() time.Time
}

// Guard holds the checks shared by the inline guard and the gateway front
// doors.
type Guard struct{ o GuardOptions }

// GuardRequest is one request as a front door sees it.
type GuardRequest struct {
	Route, Method, Host, Path string
	Query                     string      // raw query string, without "?"
	Header                    http.Header // read only
	Body                      []byte      // form posts within the size limit; nil otherwise
	BodyTooLarge              bool        // a form post was too large to check
	TLSGroup                  string
	Front                     string
	RequestID                 string // "" to take X-Request-Id or make one
}

// GuardResult says what to do with a request.
type GuardResult struct {
	// Checked is false when the request carried nothing to check (no
	// bearer token, no protected form field, no countersignature). It then
	// goes to the app without a decision.
	Checked  bool
	Decision decision.Decision
	// SetHeaders are set on the request the app receives (only when it
	// passes).
	SetHeaders map[string]string
	// RemoveHeaders are removed from every request the app receives.
	RemoveHeaders []string
	// NewBody is the form with the countersignature field removed (inline
	// only; nil when the body is unchanged).
	NewBody []byte
}

// NewGuardCore builds the shared checks.
func NewGuardCore(o GuardOptions) *Guard {
	if o.Now == nil {
		o.Now = time.Now
	}
	if len(o.Algs) == 0 {
		o.Algs = keys.Algorithms()
	}
	if o.Skew == 0 {
		o.Skew = time.Minute
	}
	if o.Policy == nil {
		m := string(o.Mode)
		if m == "" {
			m = string(Enforce)
		}
		o.Policy = policy.NewFromRules(policy.Rule{Name: policy.DefaultRule, Mode: m, Accept: []string{config.AcceptCountersig, config.AcceptNative}})
	}
	if o.OnDecision == nil {
		o.OnDecision = func(decision.Decision) {}
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	if o.Verifier == nil {
		o.Verifier = keys.Merge()
	}
	return &Guard{o: o}
}

// credential is one signed thing a request carries and what checking it
// found.
type credential struct {
	ev     policy.Evidence
	kind   string // countersig | native
	res    countersign.Result
	native NativeResult
	err    error
	// header is the Authorization value to send on when it changed
	// (a wrapped token unwrapped).
	header string
}

// Check decides one request: find credentials, verify them, resolve the
// IdP, apply the policy, and record the decision.
func (g *Guard) Check(ctx context.Context, r GuardRequest) GuardResult {
	start := g.o.Now()
	out := GuardResult{RemoveHeaders: slices.Clone(spoofable), SetHeaders: map[string]string{}}
	var creds []credential

	// 1. Browser-posted assertions (SAML, WS-Federation).
	if len(g.o.FormFields) > 0 {
		if cr, nb, found := g.checkPosted(r, start); found {
			creds = append(creds, cr)
			out.NewBody = nb
		}
	}

	// 2. Bearer tokens (OAuth, OIDC, SCIM), wherever an app might read one
	// (see bearerTokens).
	cs := r.Header.Get(HeaderCountersig)
	if tok, scheme, n := bearerTokens(r); n > 0 {
		cr := credential{ev: policy.Evidence{Kind: policy.KindBearer, Token: []byte(tok)}, kind: decision.ByCountersig}
		switch {
		case n > 1:
			// More than one token, or more than one Authorization header:
			// the guard cannot know which one the app will use, so none
			// counts as signed.
			cr.err = errMissing
		case scheme != "" && countersign.IsWrapped(tok):
			orig, jws, err := countersign.Unwrap(tok)
			cr.err = err
			if err == nil {
				cr.ev.Token, cr.header = orig, scheme+" "+string(orig)
				cr.res, cr.err = g.verify(orig, jws, countersign.BearerUses, start)
			}
		case cs != "":
			cr.res, cr.err = g.verify(cr.ev.Token, cs, countersign.BearerUses, start)
		case g.o.Native != nil:
			nr, err := g.o.Native.Verify(ctx, cr.ev.Token, start)
			if nr.Applies {
				cr.kind, cr.native, cr.err = decision.ByNative, nr, err
			} else {
				cr.err = errMissing
			}
		default:
			cr.err = errMissing
		}
		creds = append(creds, cr)
	} else if cs != "" {
		// A countersignature with no token to sign.
		creds = append(creds, credential{ev: policy.Evidence{Kind: policy.KindBearer}, kind: decision.ByCountersig, err: errMissing})
	}
	if len(creds) == 0 {
		return out
	}
	out.Checked = true

	// 3. Every credential must verify; the first failure decides.
	v := policy.Verification{Reason: decision.Missing}
	ev := policy.Evidence{}
	var hint []any
	for i := range creds {
		cr := &creds[i]
		if cr.err == nil && cr.kind == decision.ByCountersig && g.o.KeyOwners != nil {
			owners := g.o.KeyOwners(cr.res.KID)
			if cr.res.IDP == "" && len(owners) == 1 {
				// No idp claim (an egress with no idp set): the key is
				// trusted for exactly one IdP, so it speaks for that one.
				cr.res.IDP = owners[0]
			}
			if !slices.Contains(owners, cr.res.IDP) {
				// The key is trusted, but not for the IdP the payload names.
				cr.err = countersign.ErrUnknownKID
			}
		}
		if cr.err == nil && cr.kind == decision.ByCountersig {
			// The countersignature speaks for one IdP. A login that names
			// another IdP's issuer was not issued by the IdP behind that
			// edge, whatever the edge signed.
			if iss, other := g.o.Registry.IssuedByOther(cr.ev, cr.res.IDP); other {
				cr.err = reasonError{decision.IssuerMismatch, "countersigned for IdP " + cr.res.IDP + ", but the issuer belongs to another IdP"}
				hint = []any{"issuer", clip(iss, maxLoggedIssuer), "countersigned_for", cr.res.IDP}
			}
		}
		ev = cr.ev
		if cr.err != nil {
			v = policy.Verification{Reason: reasonFor(cr.err)}
			break
		}
		if cr.kind == decision.ByNative {
			ev.NativeIDP = cr.native.IDP
			v = policy.Verification{Valid: true, Kind: decision.ByNative, Alg: cr.native.Alg, KID: cr.native.KID}
		} else {
			ev.CountersigIDP, ev.CountersigUse = cr.res.IDP, cr.res.Use
			v = policy.Verification{Valid: true, Kind: decision.ByCountersig, Alg: string(cr.res.Alg), KID: cr.res.KID}
		}
	}
	id := policy.Resolve(g.o.Registry, r.Path, ev)
	d := g.o.Policy.Decide(policy.Input{
		Route: r.Route, Host: r.Host, Path: r.Path, Method: r.Method,
		Protocol: id.Protocol, IDP: id.IDP, ClientID: id.ClientID,
	}, v)
	reqID := r.RequestID
	if reqID == "" {
		reqID = decision.RequestID(r.Header.Get("X-Request-Id"))
	}
	d.Time, d.RequestID, d.Subject, d.TLSGroup, d.Front = start, reqID, id.Subject, r.TLSGroup, r.Front
	if id.IDP == policy.UnknownIDP {
		d.Issuer = clip(policy.IssuerOf(ev), maxLoggedIssuer)
	}

	// 4. What the app receives.
	if v.Valid {
		for _, cr := range creds {
			if cr.header != "" {
				out.SetHeaders["Authorization"] = cr.header
			}
		}
	} else {
		out.NewBody = nil // the form is passed on as it came
	}
	switch d.Outcome {
	case decision.Allow:
		out.SetHeaders[HeaderVerifiedKID] = v.KID
		out.SetHeaders[HeaderVerifiedBy] = v.Kind
		out.SetHeaders[HeaderIDP] = d.IDP
	case decision.MonitorPass:
		out.SetHeaders[HeaderMonitorReason] = string(d.Reason)
		g.o.Log.Warn("request without a valid post-quantum signature passed (monitor mode)", append(logAttrs(reqID, d), hint...)...)
	case decision.Deny:
		out.SetHeaders = nil
		g.o.Log.Warn("request denied", append(logAttrs(reqID, d), hint...)...)
	}
	d.Headers = out.SetHeaders
	out.Decision = d
	g.o.OnDecision(d)
	return out
}

func logAttrs(reqID string, d decision.Decision) []any {
	return []any{"request_id", reqID, "reason", d.Reason, "rule", d.Rule, "idp", d.IDP}
}

// reasonFor maps an error to a fixed reason so attacker-chosen input (such
// as an unknown kid) cannot create unbounded metric keys.
func reasonFor(err error) decision.Reason {
	var re interface{ Reason() decision.Reason }
	if errors.As(err, &re) {
		return re.Reason()
	}
	if r := reasonOf(err); r != "other" {
		return decision.Reason(r)
	}
	return decision.BadSignature
}

func (g *Guard) verify(token []byte, jws string, uses []string, now time.Time) (countersign.Result, error) {
	res, err := countersign.Verify(g.o.Verifier, token, jws, countersign.Expect{
		Uses: uses, Now: now, Skew: g.o.Skew, MaxLifetime: g.o.MaxLifetime, Algs: g.o.Algs,
	})
	if errors.Is(err, countersign.ErrUnknownKID) && g.o.Unavailable != nil && g.o.Unavailable(countersign.PeekIDP(jws)) {
		return res, errKeysetUnavailable
	}
	return res, err
}

// errKeysetUnavailable: the key set for the IdP has not loaded yet.
var errKeysetUnavailable = reasonError{decision.KeysetUnavailable, "the key set for this IdP has not loaded yet"}

type reasonError struct {
	r   decision.Reason
	msg string
}

func (e reasonError) Error() string           { return e.msg }
func (e reasonError) Reason() decision.Reason { return e.r }

// accessTokenParam is the request parameter that carries a bearer token in
// RFC 6750 sections 2.2 (form body) and 2.3 (query string).
const accessTokenParam = "access_token"

// bearerTokens finds the bearer tokens of a request wherever an app might
// read one: every Authorization header with the Bearer or DPoP scheme, and
// the access_token parameter of the query string and of a urlencoded body.
// n counts them; an Authorization header with another scheme (Basic, say)
// next to a token counts too, because some apps read the last header and
// others join them. Only n == 1 can be verified: tok is then the token and
// scheme is its Authorization scheme as sent ("" for a parameter).
func bearerTokens(r GuardRequest) (tok, scheme string, n int) {
	auth := r.Header.Values("Authorization")
	for _, h := range auth {
		if v, ok := bearerValue(h); ok {
			if n == 0 {
				tok, scheme = v, authScheme(h)
			}
			n++
		}
	}
	if n > 0 && len(auth) > n {
		n = len(auth)
	}
	params := func(s string) {
		for _, pair := range strings.FieldsFunc(s, func(c rune) bool { return c == '&' || c == ';' }) {
			k, v, _ := strings.Cut(pair, "=")
			if strings.TrimSpace(looseUnescape(k)) != accessTokenParam {
				continue
			}
			if n == 0 {
				tok = looseUnescape(v)
			}
			n++
		}
	}
	params(r.Query)
	if len(r.Body) > 0 && bodyForm(r.Header) == urlencoded {
		params(string(r.Body))
	}
	return tok, scheme, n
}

// OwnerMap turns a fixed KID → IdPs map into a KeyOwners function. A nil
// map gives nil (no check).
func OwnerMap(m map[string][]string) func(string) []string {
	if m == nil {
		return nil
	}
	return func(kid string) []string { return m[kid] }
}

// checkPosted finds protected form fields wherever a framework might read
// them (see formscan.go). Only the edge's form, a urlencoded POST body with
// the fields spelled exactly as configured, can be verified; a protected
// field anywhere else is a login without a post-quantum signature.
func (g *Guard) checkPosted(r GuardRequest, now time.Time) (cr credential, forward []byte, found bool) {
	fields := g.o.FormFields
	unsigned := credential{ev: policy.Evidence{Kind: policy.KindSAML}, kind: decision.ByCountersig, err: errMissing}
	inQuery := queryHasField(r.Query, fields)
	kind := bodyForm(r.Header)
	if readsBody(kind, r.Method) {
		switch {
		case r.BodyTooLarge:
			return credential{ev: policy.Evidence{Kind: policy.KindSAML}, kind: decision.ByCountersig, err: errTooLarge}, nil, true
		case len(r.Body) > 0 && encoded(r.Header):
			return unsigned, nil, true // a compressed form could hide a field
		case kind == multipartForm:
			if multipartHasField(r.Header, r.Body, fields) {
				return unsigned, nil, true
			}
		case len(r.Body) > 0:
			has, exact := urlencodedFields(r.Body, fields)
			ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
			strict := r.Method == http.MethodPost && ct == "application/x-www-form-urlencoded"
			switch {
			case has && (!exact || !strict || inQuery):
				return unsigned, nil, true
			case strict:
				if cr, nb, ok := g.checkForm(r.Body, now); ok {
					return cr, nb, true
				}
				if has { // Go could not parse the form, but a framework may
					return unsigned, nil, true
				}
			}
		}
	}
	if inQuery {
		return unsigned, nil, true
	}
	return credential{}, nil, false
}

// checkForm verifies every protected field in a posted form. found is
// false when the form carries no protected field and no countersignature.
// forward is the body to send on, with the countersignature fields removed
// once everything verified.
func (g *Guard) checkForm(body []byte, now time.Time) (cr credential, forward []byte, found bool) {
	cr.kind = decision.ByCountersig
	vals, perr := url.ParseQuery(string(body))
	if perr != nil {
		return cr, nil, false // not a form we understand; the app will reject it
	}
	sigs := vals[FormCountersig]
	for _, f := range g.o.FormFields {
		for _, v := range vals[f] {
			found = true
			cr.ev = assertionEvidence(f, v)
			if len(sigs) == 0 {
				cr.err = errMissing
				return cr, nil, true
			}
			ok := false
			for _, s := range sigs {
				res, verr := g.verify([]byte(v), s, countersign.FormUses, now)
				if verr == nil {
					cr.res, cr.err, ok = res, nil, true
					break
				}
				cr.err = verr
			}
			if !ok {
				return cr, nil, true
			}
		}
	}
	if !found && len(sigs) == 0 {
		return cr, nil, false
	}
	if !found { // a countersignature with nothing to sign
		cr.ev.Kind, cr.err = policy.KindSAML, errMissing
		return cr, nil, true
	}
	return cr, saml.Strip(body, FormCountersig), true
}

// assertionEvidence decodes a posted assertion for IdP resolution.
// SAMLResponse is base64; wresult is XML.
func assertionEvidence(field, value string) policy.Evidence {
	if formUse(field) == countersign.UseWSFed {
		return policy.Evidence{Kind: policy.KindWSFed, Token: []byte(value)}
	}
	doc, err := saml.Decode(value)
	if err != nil {
		doc = nil
	}
	return policy.Evidence{Kind: policy.KindSAML, Token: doc}
}

// maxLoggedIssuer caps the unverified issuer written to the decision log,
// since anyone can send a token with a long one.
const maxLoggedIssuer = 256

// clip cuts s to at most n bytes.
func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
