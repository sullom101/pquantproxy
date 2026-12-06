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
	"expvar"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/sullom101/pquantproxy/internal/config"
	"github.com/sullom101/pquantproxy/internal/pqtls"
)

var mConns = expvar.NewMap("pq_tunnel_connections")

// Listen opens the tunnel's listener and returns a function that serves it
// until ctx is cancelled. Opening first means a port clash is reported at
// startup, not later.
func Listen(t config.Tunnel, log *slog.Logger) (net.Listener, func(context.Context), error) {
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
			go func() {
				defer func() { _ = c.Close() }()
				if tc, ok := c.(*tls.Conn); ok {
					hctx, cancel := context.WithTimeout(ctx, 10*time.Second)
					err := tc.HandshakeContext(hctx)
					cancel()
					if err != nil {
						mConns.Add(t.Name+"/handshake_failed", 1)
						log.Warn("handshake refused", "remote", c.RemoteAddr().String(), "err", err)
						return
					}
				}
				up, err := dial(ctx)
				if err != nil {
					mConns.Add(t.Name+"/upstream_failed", 1)
					log.Error("could not reach upstream", "upstream", t.Upstream, "err", err)
					return
				}
				defer func() { _ = up.Close() }()
				mConns.Add(t.Name+"/ok", 1)
				pipe(c, up)
			}()
		}
	}
	log.Info("tunnel listening", "mode", t.Mode, "addr", ln.Addr().String(), "upstream", t.Upstream, "tls_policy", string(pol))
	return ln, serve, nil
}

// pipe copies both ways and returns when both directions are finished.
func pipe(a, b net.Conn) {
	var wg sync.WaitGroup
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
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
}
