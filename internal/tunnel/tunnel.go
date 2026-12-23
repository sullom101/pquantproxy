// Package tunnel carries any TCP protocol through post-quantum TLS, for
// identity protocols that are not HTTP: LDAP, RADIUS over TCP (RadSec),
// Kerberos over TCP, database logins.
//
// Run an "out" tunnel beside the client and an "in" tunnel beside the server:
//
//	client --plain--> [out] ==== hybrid ML-KEM TLS ==== [in] --plain--> server
//
// The tunnel protects the bytes in transit. It does not understand the
// protocol inside, so it adds no countersignatures.
package tunnel

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sullom101/pquantproxy/internal/config"
	"github.com/sullom101/pquantproxy/internal/pqtls"
)

// Results reported to the onConn function of Listen.
const (
	ResultOK              = "ok"               // connected through to the upstream
	ResultHandshakeFailed = "handshake_failed" // the client's TLS handshake failed
	ResultUpstreamFailed  = "upstream_failed"  // the upstream could not be reached
	ResultOverLimit       = "over_limit"       // refused: the tunnel is at max_connections
	ResultIdleClosed      = "idle_closed"      // closed after idle_timeout (it was also counted as ok)
)

// Listen opens the tunnel's listener and returns a function that serves it
// until ctx is cancelled. Opening first means a port clash is reported at
// startup, not later. onConn (optional) is called with the tunnel name and
// a Result constant for each connection, for metrics.
func Listen(t config.Tunnel, log *slog.Logger, onConn func(tunnel, result string)) (net.Listener, func(context.Context), error) {
	count := func(result string) {
		if onConn != nil {
			onConn(t.Name, result)
		}
	}
	pol, err := pqtls.ParsePolicy(t.TLSPolicy)
	if err != nil {
		return nil, nil, fmt.Errorf("tunnel %q: %w", t.Name, err)
	}
	log = log.With("tunnel", t.Name)
	var ln net.Listener
	var dial func(ctx context.Context) (net.Conn, error)
	d := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	switch t.Mode {
	case "in":
		cert, err := tls.LoadX509KeyPair(t.Cert, t.Key)
		if err != nil {
			return nil, nil, fmt.Errorf("tunnel %q: loading TLS certificate: %w", t.Name, err)
		}
		cfg, err := pqtls.ServerConfig(cert, pol)
		if err != nil {
			return nil, nil, err
		}
		if ln, err = tls.Listen("tcp", t.Listen, cfg); err != nil {
			return nil, nil, fmt.Errorf("tunnel %q: %w", t.Name, err)
		}
		dial = func(ctx context.Context) (net.Conn, error) { return d.DialContext(ctx, "tcp", t.Upstream) }
	case "out":
		cfg, err := pqtls.ClientConfig(t.CA, pol)
		if err != nil {
			return nil, nil, fmt.Errorf("tunnel %q: %w", t.Name, err)
		}
		cfg.ServerName = t.ServerName
		if cfg.ServerName == "" {
			cfg.ServerName, _, _ = net.SplitHostPort(t.Upstream)
		}
		if ln, err = (&net.ListenConfig{}).Listen(context.Background(), "tcp", t.Listen); err != nil {
			return nil, nil, fmt.Errorf("tunnel %q: %w", t.Name, err)
		}
		td := &tls.Dialer{NetDialer: d, Config: cfg}
		dial = func(ctx context.Context) (net.Conn, error) { return td.DialContext(ctx, "tcp", t.Upstream) }
	default:
		return nil, nil, fmt.Errorf("tunnel %q: unknown mode %q", t.Name, t.Mode)
	}
	maxConns := t.MaxConnections
	if maxConns <= 0 {
		maxConns = config.DefaultTunnelMaxConnections
	}
	idle := time.Duration(t.IdleTimeout)
	if idle <= 0 {
		idle = time.Hour
	}
	slots := make(chan struct{}, maxConns)
	var lastFullLog atomic.Int64
	serve := func(ctx context.Context) {
		go func() { <-ctx.Done(); _ = ln.Close() }()
		for {
			c, err := ln.Accept()
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				log.Warn("accept failed", "err", err)
				time.Sleep(50 * time.Millisecond)
				continue
			}
			select {
			case slots <- struct{}{}:
			default:
				// Full: refuse before the TLS handshake, so a flood of
				// connections costs almost nothing. Count it first, so the
				// counter never lags behind what the client saw.
				count(ResultOverLimit)
				_ = c.Close()
				if now, last := time.Now().Unix(), lastFullLog.Load(); now-last >= 10 && lastFullLog.CompareAndSwap(last, now) {
					log.Warn("connection refused: the tunnel is at max_connections", "max_connections", maxConns, "remote", c.RemoteAddr().String())
				}
				continue
			}
			go func() {
				defer func() { <-slots }()
				defer func() { _ = c.Close() }()
				if tc, ok := c.(*tls.Conn); ok {
					hctx, cancel := context.WithTimeout(ctx, 10*time.Second)
					err := tc.HandshakeContext(hctx)
					cancel()
					if err != nil {
						count(ResultHandshakeFailed)
						log.Warn("handshake refused", "remote", c.RemoteAddr().String(), "err", err)
						return
					}
				}
				up, err := dial(ctx)
				if err != nil {
					count(ResultUpstreamFailed)
					log.Error("could not reach upstream", "upstream", t.Upstream, "err", err)
					return
				}
				defer func() { _ = up.Close() }()
				count(ResultOK)
				if pipe(c, up, idle) {
					count(ResultIdleClosed)
				}
			}()
		}
	}
	log.Info("tunnel listening", "mode", t.Mode, "addr", ln.Addr().String(), "upstream", t.Upstream, "tls_policy", string(pol))
	return ln, serve, nil
}

// pipe copies both ways and returns when both directions are finished. A
// connection with no bytes in either direction for idle is closed; pipe
// then reports true.
func pipe(a, b net.Conn, idle time.Duration) (timedOut bool) {
	var last atomic.Int64 // UnixNano of the newest byte in either direction
	last.Store(time.Now().UnixNano())
	var hit atomic.Bool
	done := make(chan struct{})
	go func() {
		t := time.NewTimer(idle)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				quiet := time.Since(time.Unix(0, last.Load()))
				if quiet >= idle {
					hit.Store(true)
					_ = a.Close()
					_ = b.Close()
					return
				}
				t.Reset(idle - quiet)
			}
		}
	}()
	var wg sync.WaitGroup
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, activeReader{src, &last})
		// Tell the other side there is no more data, but keep reading
		// its reply.
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}
	wg.Add(2)
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
	close(done)
	return hit.Load()
}

// activeReader notes when bytes last arrived.
type activeReader struct {
	io.Reader
	last *atomic.Int64
}

func (r activeReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if n > 0 {
		r.last.Store(time.Now().UnixNano())
	}
	return n, err
}
