package proxy

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/keys"
)

// slowSigner behaves like a remote key (KMS, Vault Transit): each signature
// takes a network round trip.
type slowSigner struct {
	keys.Signer
	delay time.Duration
}

func (s slowSigner) Sign(ctx context.Context, m []byte) ([]byte, error) {
	time.Sleep(s.delay)
	return s.Signer.Sign(ctx, m)
}

// benchEgress sends requests from 16 callers at once, each with a token the
// egress has not seen, so every request needs a new signature.
func benchEgress(b *testing.B, s keys.Signer) {
	backend := rtFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 204, Request: r, Body: http.NoBody, Header: http.Header{}}, nil
	})
	h := NewEgress(EgressConfig{Backend: backend, Signer: s, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	var n atomic.Int64
	b.SetParallelism(16) // 16 × GOMAXPROCS callers
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			req := httptest.NewRequestWithContext(context.Background(), "POST", "http://127.0.0.1/scim/v2/Users", nil)
			req.Header.Set("Authorization", "Bearer token-"+strconv.FormatInt(n.Add(1), 10))
			h.ServeHTTP(httptest.NewRecorder(), req)
		}
	})
}

func BenchmarkEgressNewTokensLocalKey(b *testing.B) { benchEgress(b, soft(b, keys.MLDSA65)) }

func BenchmarkEgressNewTokensRemoteKey(b *testing.B) {
	benchEgress(b, slowSigner{soft(b, keys.MLDSA65), 5 * time.Millisecond})
}
