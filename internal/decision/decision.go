package decision

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"time"
)

// Outcome is what happened to a request.
type Outcome string

// Outcomes.
const (
	Allow       Outcome = "allow"        // a valid post-quantum signature of an accepted kind
	Deny        Outcome = "deny"         // rejected (enforce mode)
	MonitorPass Outcome = "monitor_pass" // would have been rejected; passed because the rule is in monitor mode
	Off         Outcome = "off"          // the rule is off; not checked
)

// Reason says why.
type Reason string

// Reasons. The countersignature reasons match internal/countersign.Reason.
const (
	OKCountersig      Reason = "ok_countersig"
	OKNative          Reason = "ok_native"
	Missing           Reason = "missing"
	Malformed         Reason = "malformed"
	AlgNotAllowed     Reason = "alg_not_allowed"
	UnknownKID        Reason = "unknown_kid"
	BadSignature      Reason = "bad_signature"
	TokenMismatch     Reason = "token_mismatch"
	WrongUse          Reason = "wrong_use"
	Expired           Reason = "expired"
	NotYetValid       Reason = "not_yet_valid"
	LifetimeTooLong   Reason = "lifetime_too_long"
	IssuerMismatch    Reason = "issuer_mismatch"
	AudienceMismatch  Reason = "audience_mismatch"
	TooLarge          Reason = "too_large"
	KeysetUnavailable Reason = "keyset_unavailable"
	PolicyOff         Reason = "policy_off"
	IDPForbidden      Reason = "idp_forbidden"
)

// Reasons lists every reason, for metrics documentation and tests.
func Reasons() []Reason {
	return []Reason{OKCountersig, OKNative, Missing, Malformed, AlgNotAllowed, UnknownKID, BadSignature,
		TokenMismatch, WrongUse, Expired, NotYetValid, LifetimeTooLong, IssuerMismatch, AudienceMismatch,
		TooLarge, KeysetUnavailable, PolicyOff, IDPForbidden}
}

// Ways a request was verified.
const (
	ByCountersig = "countersig"
	ByNative     = "native"
	ByNone       = "none"
)

// Front doors.
const (
	FrontGRPC   = "authz_grpc"
	FrontHTTP   = "authz_http"
	FrontInline = "inline"
)

// Decision is what a guard decided about one request.
type Decision struct {
	Time      time.Time
	RequestID string
	Route     string
	IDP       string
	Protocol  string
	ClientID  string
	Subject   string
	// Issuer is the unverified iss (or SAML Issuer) of a credential that
	// matched no IdP, so operators can see which IdP to add it to. It is
	// set only when IDP is unknown.
	Issuer     string
	Outcome    Outcome
	Reason     Reason
	VerifiedBy string // countersig | native | none
	Alg, KID   string
	TLSGroup   string
	Rule       string
	Mode       string // monitor | enforce | off
	Front      string // authz_grpc | authz_http | inline
	// Headers are header changes to make on allow. Never logged.
	Headers map[string]string
	// UserMessage is the plain reason for deny bodies.
	UserMessage string
}

// Passes reports whether the request goes on to the app.
func (d Decision) Passes() bool { return d.Outcome != Deny }

var messages = map[Reason]string{
	Missing:           "The request had no post-quantum signature.",
	Malformed:         "The post-quantum signature could not be read.",
	AlgNotAllowed:     "The post-quantum signature uses an algorithm or kind this API does not accept.",
	UnknownKID:        "The post-quantum signature was made with a key this API does not trust.",
	BadSignature:      "The post-quantum signature is not valid.",
	TokenMismatch:     "The post-quantum signature belongs to a different token.",
	WrongUse:          "The post-quantum signature was made for a different kind of login.",
	Expired:           "The post-quantum signature has expired.",
	NotYetValid:       "The post-quantum signature is not valid yet. Check the clocks.",
	LifetimeTooLong:   "The post-quantum signature is valid for longer than this API allows.",
	IssuerMismatch:    "The token comes from an identity provider this API does not trust.",
	AudienceMismatch:  "The token was issued for a different application.",
	TooLarge:          "The request is too large to check.",
	KeysetUnavailable: "The proxy cannot load the keys it needs to check signatures right now.",
	IDPForbidden:      "Logins from this identity provider are not allowed here.",
}

// Message returns the plain sentence for a deny reason.
func Message(r Reason) string {
	m := messages[r]
	if m == "" {
		m = "The request was not allowed."
	}
	return m
}

// Status returns the HTTP status for a deny reason.
func Status(r Reason) int {
	switch r {
	case IDPForbidden:
		return http.StatusForbidden
	case TooLarge:
		return http.StatusRequestEntityTooLarge
	case KeysetUnavailable:
		return http.StatusServiceUnavailable
	}
	return http.StatusUnauthorized
}

// DenyBody is the JSON body of every deny response.
type DenyBody struct {
	Error     string `json:"error"`
	Reason    Reason `json:"reason"`
	Message   string `json:"message"`
	RequestID string `json:"request_id,omitempty"`
}

// Body returns the deny body for d.
func (d Decision) Body() DenyBody {
	msg := d.UserMessage
	if msg == "" {
		msg = Message(d.Reason)
	}
	return DenyBody{
		Error:  "pq_signature_required",
		Reason: d.Reason,
		Message: "This API requires a post-quantum signed login. " + msg +
			" Send the request through the pquantproxy edge or egress.",
		RequestID: d.RequestID,
	}
}

// DenyHeaders returns the headers of a deny response.
func (d Decision) DenyHeaders() http.Header {
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	h.Set("WWW-Authenticate", `Bearer error="invalid_token", error_description="pq signature `+string(d.Reason)+`"`)
	if d.RequestID != "" {
		h.Set("X-Request-Id", d.RequestID)
	}
	return h
}

// WriteDeny writes the deny response for d.
func WriteDeny(w http.ResponseWriter, d Decision) {
	for k, v := range d.DenyHeaders() {
		w.Header()[k] = v
	}
	w.WriteHeader(Status(d.Reason))
	b, _ := json.Marshal(d.Body())
	_, _ = w.Write(append(b, '\n'))
}

// RequestID returns the caller's X-Request-Id if it is short and plain,
// otherwise a new random one.
func RequestID(given string) string {
	if n := len(given); n > 0 && n <= 128 {
		ok := true
		for _, c := range given {
			if c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
				ok = false
				break
			}
		}
		if ok {
			return given
		}
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
