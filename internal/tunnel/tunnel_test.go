package tunnel

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"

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
		Cert: filepath.Join(dir, "cert.pem"), Key: filepath.Join(dir, "key.pem"), TLSPolicy: "pq-only"}, log)
	if err != nil {
		t.Fatal(err)
	}
	go serveIn(ctx)
	out, serveOut, err := Listen(config.Tunnel{Name: "out", Mode: "out", Listen: "127.0.0.1:0", Upstream: in.Addr().String(),
		CA: filepath.Join(dir, "cert.pem"), ServerName: "ldap.test", TLSPolicy: "pq-only"}, log)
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
