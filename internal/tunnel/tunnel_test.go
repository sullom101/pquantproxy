package tunnel

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/config"
	"github.com/sullom101/pquantproxy/internal/selfsigned"
)

// A stand-in for an LDAP server: answers each line it receives.
func lineServer(t *testing.T) string {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				sc := bufio.NewScanner(c)
				for sc.Scan() {
					_, _ = fmt.Fprintf(c, "bound:%s\n", sc.Text())
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func TestTunnelPair(t *testing.T) {
	dir := t.TempDir()
	if err := selfsigned.Write(dir, []string{"ldap.test", "127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	in, serveIn, err := Listen(config.Tunnel{Name: "in", Mode: "in", Listen: "127.0.0.1:0", Upstream: lineServer(t),
		Cert: filepath.Join(dir, "cert.pem"), Key: filepath.Join(dir, "key.pem"), TLSPolicy: "pq-only"}, log, nil)
	if err != nil {
		t.Fatal(err)
	}
	go serveIn(ctx)
	out, serveOut, err := Listen(config.Tunnel{Name: "out", Mode: "out", Listen: "127.0.0.1:0", Upstream: in.Addr().String(),
		CA: filepath.Join(dir, "cert.pem"), ServerName: "ldap.test", TLSPolicy: "pq-only"}, log, nil)
	if err != nil {
		t.Fatal(err)
	}
	go serveOut(ctx)

	// A legacy client speaking plain TCP to the local end of the tunnel.
	c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", out.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_, _ = fmt.Fprintln(c, "cn=alice")
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil || line != "bound:cn=alice\n" {
		t.Fatalf("got %q, %v", line, err)
	}

	// A classical-only client is refused by the tunnel's TLS end.
	pem, _ := os.ReadFile(filepath.Clean(filepath.Join(dir, "cert.pem")))
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pem)
	_, err = (&tls.Dialer{Config: &tls.Config{RootCAs: roots, ServerName: "ldap.test", CurvePreferences: []tls.CurveID{tls.X25519}}}).DialContext(t.Context(), "tcp", in.Addr().String())
	if err == nil {
		t.Fatal("classical-only TLS client connected to a pq-only tunnel")
	}
}

// openTunnel starts a plain ("out") tunnel in front of upstream.
func openTunnel(t *testing.T, tun config.Tunnel) (string, *results) {
	t.Helper()
	counts := &results{n: map[string]int{}}
	tun.Mode, tun.Listen = "out", "127.0.0.1:0"
	dir := t.TempDir()
	if err := selfsigned.Write(dir, []string{"127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	// The far end is a TLS tunnel, so the pair behaves like a real one.
	in, serveIn, err := Listen(config.Tunnel{Name: tun.Name + "-in", Mode: "in", Listen: "127.0.0.1:0", Upstream: tun.Upstream,
		Cert: filepath.Join(dir, "cert.pem"), Key: filepath.Join(dir, "key.pem"), TLSPolicy: "pq-only"}, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	if err != nil {
		t.Fatal(err)
	}
	tun.Upstream, tun.CA, tun.ServerName, tun.TLSPolicy = in.Addr().String(), filepath.Join(dir, "cert.pem"), "127.0.0.1", "pq-only"
	out, serveOut, err := Listen(tun, slog.New(slog.NewTextHandler(io.Discard, nil)), counts.add)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go serveIn(ctx)
	go serveOut(ctx)
	return out.Addr().String(), counts
}

func echoLine(t *testing.T, c net.Conn, s string) error {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintln(c, s); err != nil {
		return err
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return err
	}
	if line != "bound:"+s+"\n" {
		t.Fatalf("got %q", line)
	}
	return nil
}

// A tunnel holds at most max_connections; the next one is closed at once,
// and a slot frees when a connection ends.
func TestTunnelMaxConnections(t *testing.T) {
	addr, counts := openTunnel(t, config.Tunnel{Name: "cap", Upstream: lineServer(t), MaxConnections: 2})
	dial := func() net.Conn {
		c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	a, b := dial(), dial()
	for _, c := range []net.Conn{a, b} {
		if err := echoLine(t, c, "cn=alice"); err != nil {
			t.Fatalf("a connection under the limit failed: %v", err)
		}
	}
	if err := echoLine(t, dial(), "cn=mallory"); err == nil {
		t.Fatal("a third connection was served with max_connections: 2")
	}
	if got := counts.get(ResultOverLimit); got != 1 {
		t.Fatalf("over_limit was reported %d times, want 1", got)
	}
	// The two that were open still work, and closing one frees a slot.
	if err := echoLine(t, a, "cn=bob"); err != nil {
		t.Fatalf("an open connection broke when the limit was hit: %v", err)
	}
	_ = b.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if err := echoLine(t, dial(), "cn=carol"); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("no slot freed after a connection closed")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A connection with no bytes in either direction for idle_timeout is
// closed; one that keeps talking stays open past it.
func TestTunnelIdleTimeout(t *testing.T) {
	addr, counts := openTunnel(t, config.Tunnel{Name: "idle", Upstream: lineServer(t), IdleTimeout: config.Duration(400 * time.Millisecond)})
	busy, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = busy.Close() }()
	quiet, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = quiet.Close() }()
	if err := echoLine(t, quiet, "cn=quiet"); err != nil {
		t.Fatal(err)
	}
	// busy talks every 100 ms for a second: well past the idle timeout.
	for range 10 {
		if err := echoLine(t, busy, "cn=busy"); err != nil {
			t.Fatalf("an active connection was closed: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	// quiet said nothing in that second, so the tunnel has closed it.
	_ = quiet.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := quiet.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("the idle connection is still open: %v", err)
	}
	counts.wait(t, ResultIdleClosed, 1)
}

// results records what one tunnel reported through onConn.
type results struct {
	mu sync.Mutex
	n  map[string]int
}

func (r *results) add(_, result string) {
	r.mu.Lock()
	r.n[result]++
	r.mu.Unlock()
}

func (r *results) get(result string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.n[result]
}

func (r *results) wait(t *testing.T, result string, atLeast int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for r.get(result) < atLeast {
		if time.Now().After(deadline) {
			t.Fatalf("%s reported %d times, want at least %d", result, r.get(result), atLeast)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
