// Package upstream load-balances requests across several copies of a
// protected service, skips copies that are down, and retries on another copy
// when that is safe.
package upstream

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"
)

// Options tune a pool. Zero values are replaced with safe defaults.
type Options struct {
	TLS             *tls.Config   // for https upstreams
	HealthPath      string        // GET this path to check health; empty means a TCP connect
	HealthInterval  time.Duration // default 5s
	ResponseTimeout time.Duration // default 30s
	Log             *slog.Logger
}

type target struct {
	scheme, host string
	down         atomic.Bool
}

// Pool is an http.RoundTripper over one or more upstream targets.
type Pool struct {
	targets []*target
	next    atomic.Uint32
	tr      *http.Transport
	opts    Options
}

const maxReplayBody = 1 << 20

// New builds a pool from base URLs such as "http://10.0.0.5:9000".
func New(urls []string, o Options) (*Pool, error) {
	if len(urls) == 0 {
		return nil, errors.New("upstream: no targets")
	}
	if o.HealthInterval == 0 {
		o.HealthInterval = 5 * time.Second
	}
	if o.ResponseTimeout == 0 {
		o.ResponseTimeout = 30 * time.Second
	}
	if o.Log == nil {
		o.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	p := &Pool{opts: o}
	for _, s := range urls {
		u, err := url.Parse(s)
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("upstream: bad URL %q", s)
		}
		p.targets = append(p.targets, &target{scheme: u.Scheme, host: u.Host})
	}
	p.tr = &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:       o.TLS,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: o.ResponseTimeout,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       90 * time.Second,
		ForceAttemptHTTP2:     true,
	}
	return p, nil
}

// Start runs health checks until ctx is cancelled.
func (p *Pool) Start(ctx context.Context) {
	go func() {
		t := time.NewTicker(p.opts.HealthInterval)
		defer t.Stop()
		for {
			p.checkAll(ctx)
			select {
			case <-ctx.Done():
				p.tr.CloseIdleConnections()
				return
			case <-t.C:
			}
		}
	}()
}

func (p *Pool) checkAll(ctx context.Context) {
	for _, t := range p.targets {
		ok := p.check(ctx, t)
		if was := t.down.Swap(!ok); was == ok {
			if ok {
				p.opts.Log.Info("upstream is back", "target", t.host)
			} else {
				p.opts.Log.Warn("upstream is down", "target", t.host)
			}
		}
	}
}

func (p *Pool) check(ctx context.Context, t *target) bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if p.opts.HealthPath == "" {
		c, err := (&net.Dialer{}).DialContext(ctx, "tcp", t.host)
		if err != nil {
			return false
		}
		_ = c.Close()
		return true
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", t.scheme+"://"+t.host+p.opts.HealthPath, nil)
	resp, err := p.tr.RoundTrip(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode < 500
}

// Health returns how many targets are up, and how many there are.
func (p *Pool) Health() (up, total int) {
	for _, t := range p.targets {
		if !t.down.Load() {
			up++
		}
	}
	return up, len(p.targets)
}

// TargetHealth is one upstream target and whether it is up.
type TargetHealth struct {
	URL string `json:"url"`
	Up  bool   `json:"up"`
}

// Targets reports every target and whether it passed its last check.
func (p *Pool) Targets() []TargetHealth {
	out := make([]TargetHealth, len(p.targets))
	for i, t := range p.targets {
		out[i] = TargetHealth{URL: t.scheme + "://" + t.host, Up: !t.down.Load()}
	}
	return out
}

// order returns targets to try: healthy ones round-robin first, then the
// ones marked down as a last resort (the health data may be stale).
func (p *Pool) order() []*target {
	n := len(p.targets)
	start := int(p.next.Add(1)) % n
	out := make([]*target, 0, n)
	var down []*target
	for i := 0; i < n; i++ {
		t := p.targets[(start+i)%n]
		if t.down.Load() {
			down = append(down, t)
		} else {
			out = append(out, t)
		}
	}
	return append(out, down...)
}

// RoundTrip sends the request to one target and moves to the next when the
// failure is safe to retry: always when the connection was never made, and
// for any network error on methods that are safe to repeat.
func (p *Pool) RoundTrip(req *http.Request) (*http.Response, error) {
	if len(p.targets) > 1 && req.Body != nil && req.Body != http.NoBody && req.GetBody == nil &&
		req.ContentLength > 0 && req.ContentLength <= maxReplayBody {
		b, err := io.ReadAll(req.Body)
		_ = req.Body.Close()
		if err != nil {
			return nil, err
		}
		req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil }
		req.Body, _ = req.GetBody()
	}
	replayable := req.Body == nil || req.Body == http.NoBody || req.GetBody != nil
	var lastErr error
	for i, t := range p.order() {
		out := req.Clone(req.Context())
		out.URL.Scheme, out.URL.Host = t.scheme, t.host
		if i > 0 && req.GetBody != nil {
			out.Body, _ = req.GetBody()
		}
		resp, err := p.tr.RoundTrip(out)
		if err == nil {
			t.down.Store(false)
			return resp, nil
		}
		lastErr = err
		if req.Context().Err() != nil {
			return nil, err
		}
		dialFailed := isDialError(err)
		if dialFailed {
			t.down.Store(true)
		}
		if !replayable || (!dialFailed && !idempotent(req.Method)) {
			return nil, err
		}
		p.opts.Log.Warn("upstream attempt failed; trying the next target", "target", t.host, "err", err)
	}
	return nil, lastErr
}

func isDialError(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "dial"
}

func idempotent(m string) bool {
	switch m {
	case "GET", "HEAD", "OPTIONS", "PUT", "DELETE":
		return true
	}
	return false
}
