package decision

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sullom101/pquantproxy/internal/countersign"
)

func TestStatus(t *testing.T) {
	cases := map[Reason]int{
		Missing:           401,
		BadSignature:      401,
		Expired:           401,
		IDPForbidden:      403,
		TooLarge:          413,
		KeysetUnavailable: 503,
	}
	for r, want := range cases {
		if got := Status(r); got != want {
			t.Errorf("%s: %d, want %d", r, got, want)
		}
	}
}

func TestWriteDeny(t *testing.T) {
	w := httptest.NewRecorder()
	WriteDeny(w, Decision{Outcome: Deny, Reason: Missing, RequestID: "9f3c"})
	if w.Code != http.StatusUnauthorized {
		t.Fatal(w.Code)
	}
	if got := w.Header().Get("WWW-Authenticate"); got != `Bearer error="invalid_token", error_description="pq signature missing"` {
		t.Fatal(got)
	}
	if w.Header().Get("Content-Type") != "application/json" || w.Header().Get("X-Request-Id") != "9f3c" {
		t.Fatal(w.Header())
	}
	want := `{"error":"pq_signature_required","reason":"missing","message":"This API requires a post-quantum signed login. The request had no post-quantum signature. Send the request through the pquantproxy edge or egress.","request_id":"9f3c"}` + "\n"
	if w.Body.String() != want {
		t.Fatalf("got %s", w.Body.String())
	}
}

func TestEveryDenyReasonHasAMessage(t *testing.T) {
	for _, r := range Reasons() {
		if r == OKCountersig || r == OKNative || r == PolicyOff {
			continue
		}
		if _, ok := messages[r]; !ok {
			t.Errorf("%s has no message", r)
		}
		var b DenyBody
		w := httptest.NewRecorder()
		WriteDeny(w, Decision{Reason: r})
		if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil || b.Reason != r || !strings.HasSuffix(b.Message, "edge or egress.") {
			t.Errorf("%s: %v %+v", r, err, b)
		}
	}
	if Message("nope") == "" {
		t.Fatal("empty fallback")
	}
}

// The countersignature reason names must be decision reasons so they can be
// passed through unchanged.
func TestCountersignReasonsMatch(t *testing.T) {
	known := map[Reason]bool{}
	for _, r := range Reasons() {
		known[r] = true
	}
	for _, err := range []error{countersign.ErrMalformed, countersign.ErrAlgNotAllowed, countersign.ErrUnknownKID,
		countersign.ErrBadSignature, countersign.ErrTokenMismatch, countersign.ErrWrongUse, countersign.ErrExpired,
		countersign.ErrNotYetValid, countersign.ErrLifetimeTooLong} {
		if r := Reason(countersign.Reason(err)); !known[r] {
			t.Errorf("countersign reason %q is not a decision reason", r)
		}
	}
}

func TestPasses(t *testing.T) {
	for o, want := range map[Outcome]bool{Allow: true, MonitorPass: true, Off: true, Deny: false} {
		if (Decision{Outcome: o}).Passes() != want {
			t.Errorf("%s", o)
		}
	}
}

func TestRequestID(t *testing.T) {
	if RequestID("9f3c") != "9f3c" {
		t.Fatal("kept id lost")
	}
	for _, bad := range []string{"", "a b", "a\"b", strings.Repeat("x", 129), "é"} {
		if got := RequestID(bad); got == bad || len(got) != 16 {
			t.Errorf("%q → %q", bad, got)
		}
	}
}
