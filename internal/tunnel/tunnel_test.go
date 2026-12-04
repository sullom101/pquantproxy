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

	"github.com/sullom101/pq-auth-proxy/internal/config"
	"github.com/sullom101/pq-auth-proxy/internal/selfsigned"
)

// A stand-in for an LDAP server: answers each line it receives.
func lineServer(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				sc := bufio.NewScanner(c)
				for sc.Scan() {
					fmt.Fprintf(c, "bound:%s\n", sc.Text())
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
	c, err := net.Dial("tcp", out.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintln(c, "cn=alice")
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil || line != "bound:cn=alice\n" {
		t.Fatalf("got %q, %v", line, err)
	}

	// A classical-only client is refused by the tunnel's TLS end.
	pem, _ := os.ReadFile(filepath.Join(dir, "cert.pem"))
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pem)
	_, err = tls.Dial("tcp", in.Addr().String(), &tls.Config{RootCAs: roots, ServerName: "ldap.test", CurvePreferences: []tls.CurveID{tls.X25519}})
	if err == nil {
		t.Fatal("classical-only TLS client connected to a pq-only tunnel")
	}
}
