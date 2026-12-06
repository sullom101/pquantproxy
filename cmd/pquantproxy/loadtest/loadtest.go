// Package loadtest sends ext_authz checks to a guard at a fixed rate and
// reports latency percentiles. It backs the hidden "pquantproxy bench-authz"
// command and the latency budget test (PLAN Task 8.2).
package loadtest

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// Options says what to send.
type Options struct {
	Target   string        // host:port of the guard's ext_authz listener
	RPS      int           // checks started per second
	Duration time.Duration // how long to send
	Host     string        // request host the guard routes on
	Path     string
	Headers  map[string]string // request headers, lower-case names
	Timeout  time.Duration     // per check; default 1s
	Workers  int               // checks in flight at most; default 512
}

// Result is what came back.
type Result struct {
	Sent      int64         `json:"sent"`
	Allowed   int64         `json:"allowed"`
	Denied    int64         `json:"denied"`
	Errors    int64         `json:"errors"`
	Skipped   int64         `json:"skipped"` // not sent because every worker was busy
	Elapsed   time.Duration `json:"elapsed_ns"`
	P50       time.Duration `json:"p50_ns"`
	P95       time.Duration `json:"p95_ns"`
	P99       time.Duration `json:"p99_ns"`
	Max       time.Duration `json:"max_ns"`
	FirstErr  string        `json:"first_error,omitempty"`
	Achieved  float64       `json:"achieved_rps"`
	Requested int           `json:"requested_rps"`
}

// Run sends checks at o.RPS for o.Duration. Latency is measured from the
// moment each check was due, so a guard that falls behind shows it in the
// percentiles instead of slowing the sender down.
func Run(ctx context.Context, o Options) (Result, error) {
	if o.RPS <= 0 || o.Duration <= 0 {
		return Result{}, errors.New("rps and duration must be more than 0")
	}
	if o.Timeout <= 0 {
		o.Timeout = time.Second
	}
	if o.Workers <= 0 {
		o.Workers = 512
	}
	if o.Path == "" {
		o.Path = "/"
	}
	conn, err := grpc.NewClient(o.Target, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return Result{}, err
	}
	defer func() { _ = conn.Close() }()
	client := authv3.NewAuthorizationClient(conn)
	req := &authv3.CheckRequest{Attributes: &authv3.AttributeContext{Request: &authv3.AttributeContext_Request{
		Http: &authv3.AttributeContext_HttpRequest{Method: "GET", Host: o.Host, Path: o.Path, Headers: o.Headers},
	}}}
	// One check before the clock starts, so connection setup is not
	// counted.
	wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	_, err = client.Check(wctx, req)
	cancel()
	if err != nil {
		return Result{}, fmt.Errorf("the first check to %s failed: %w", o.Target, err)
	}

	total := int(int64(o.RPS) * int64(o.Duration) / int64(time.Second))
	lat := make([]time.Duration, total)
	var res Result
	var errOnce sync.Once
	var sent, allowed, denied, failed, skipped atomic.Int64
	slots := make(chan struct{}, o.Workers)
	var wg sync.WaitGroup
	interval := time.Second / time.Duration(o.RPS)
	start := time.Now()
	for i := range total {
		due := start.Add(time.Duration(i) * interval)
		if d := time.Until(due); d > 0 {
			select {
			case <-ctx.Done():
				total = i
			case <-time.After(d):
			}
		}
		if ctx.Err() != nil {
			total = i
			break
		}
		select {
		case slots <- struct{}{}:
		default:
			skipped.Add(1)
			lat[i] = -1
			continue
		}
		sent.Add(1)
		wg.Add(1)
		go func() {
			defer func() { <-slots; wg.Done() }()
			cctx, cancel := context.WithTimeout(ctx, o.Timeout)
			defer cancel()
			resp, err := client.Check(cctx, req)
			lat[i] = time.Since(due)
			switch {
			case err != nil:
				failed.Add(1)
				errOnce.Do(func() { res.FirstErr = err.Error() })
			case resp.GetOkResponse() != nil:
				allowed.Add(1)
			default:
				denied.Add(1)
			}
		}()
	}
	wg.Wait()
	res.Elapsed = time.Since(start)
	res.Sent, res.Allowed, res.Denied, res.Errors, res.Skipped = sent.Load(), allowed.Load(), denied.Load(), failed.Load(), skipped.Load()
	res.Requested = o.RPS
	if res.Elapsed > 0 {
		res.Achieved = float64(res.Sent) / res.Elapsed.Seconds()
	}
	done := slices.DeleteFunc(lat[:total], func(d time.Duration) bool { return d < 0 })
	slices.Sort(done)
	res.P50, res.P95, res.P99 = percentile(done, 50), percentile(done, 95), percentile(done, 99)
	if len(done) > 0 {
		res.Max = done[len(done)-1]
	}
	return res, nil
}

// percentile returns the p-th percentile of sorted durations (nearest
// rank).
func percentile(sorted []time.Duration, p int) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	i := (len(sorted)*p + 99) / 100
	return sorted[max(i-1, 0)]
}
