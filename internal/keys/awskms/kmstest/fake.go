// Package kmstest is a fake AWS KMS endpoint for tests. It speaks the KMS
// JSON protocol (awsJson1_1) for GetPublicKey and Sign, backed by a local
// ML-DSA key.
package kmstest

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/sullom101/pquantproxy/internal/keys"
)

// Fake credentials that only work against this fake.
const (
	AccessKey = "AKIDFAKEFORTESTS"
	SecretKey = "fake-secret-for-tests" //nolint:gosec // an obviously fake test value
)

// Server is the fake.
type Server struct {
	*httptest.Server
	Signer keys.Signer
	Spec   string
	Usage  string
	PubDER []byte
	BadSig bool

	mu    sync.Mutex
	fail  bool
	signs int
}

// New starts a fake holding a new key of alg.
func New(t testing.TB, alg keys.Algorithm) *Server {
	t.Helper()
	priv, _ := keys.GeneratePrivate(alg)
	s, err := keys.NewSoftSigner(alg, priv, keys.BackendLocal)
	if err != nil {
		t.Fatal(err)
	}
	der, err := keys.MarshalSPKI(alg, s.Public().Raw)
	if err != nil {
		t.Fatal(err)
	}
	f := &Server{Signer: s, Spec: "ML_DSA_" + strings.TrimPrefix(string(alg), "ML-DSA-"), Usage: "SIGN_VERIFY", PubDER: der}
	f.Server = httptest.NewServer(f)
	t.Cleanup(f.Close)
	return f
}

// SetFailing makes Sign answer errors (a KMS outage).
func (f *Server) SetFailing(v bool) { f.mu.Lock(); f.fail = v; f.mu.Unlock() }

// Signs counts Sign calls.
func (f *Server) Signs() int { f.mu.Lock(); defer f.mu.Unlock(); return f.signs }

// ServeHTTP implements the two operations.
func (f *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var in map[string]any
	b, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(b, &in)
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	switch r.Header.Get("X-Amz-Target") {
	case "TrentService.GetPublicKey":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"KeyId": in["KeyId"], "KeySpec": f.Spec, "KeyUsage": f.Usage,
			"PublicKey": base64.StdEncoding.EncodeToString(f.PubDER), "SigningAlgorithms": []string{"ML_DSA_SHAKE_256"},
		})
	case "TrentService.Sign":
		f.mu.Lock()
		f.signs++
		fail := f.fail
		f.mu.Unlock()
		if fail {
			w.WriteHeader(500)
			_, _ = io.WriteString(w, `{"__type":"KMSInternalException","message":"fake outage"}`)
			return
		}
		if in["SigningAlgorithm"] != "ML_DSA_SHAKE_256" || in["MessageType"] != "RAW" {
			w.WriteHeader(400)
			_, _ = io.WriteString(w, `{"__type":"ValidationException","message":"wrong algorithm or message type"}`)
			return
		}
		msg, _ := base64.StdEncoding.DecodeString(in["Message"].(string))
		sig, _ := f.Signer.Sign(context.Background(), msg)
		if f.BadSig {
			sig[10] ^= 1
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"KeyId": in["KeyId"], "Signature": base64.StdEncoding.EncodeToString(sig), "SigningAlgorithm": "ML_DSA_SHAKE_256"})
	default:
		w.WriteHeader(400)
		_, _ = io.WriteString(w, `{"__type":"UnknownOperationException"}`)
	}
}
