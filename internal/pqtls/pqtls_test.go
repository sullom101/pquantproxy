package pqtls

import (
	"crypto/fips140"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/sullom101/pquantproxy/internal/selfsigned"
)

func TestParsePolicy(t *testing.T) {
	cases := []struct {
		in   string
		want Policy
		err  bool
	}{
		{"", PQOnly, false},
		{"PQ-Only", PQOnly, false},
		{" cnsa2 ", CNSA2, false},
		{"pq-preferred", PQPreferred, false},
		{"classical", "", true},
	}
	for _, c := range cases {
		got, err := ParsePolicy(c.in)
		if (err != nil) != c.err || got != c.want {
			t.Errorf("ParsePolicy(%q) = %q, %v; want %q, err=%v", c.in, got, err, c.want, c.err)
		}
	}
}

func TestGroups(t *testing.T) {
	for _, p := range []Policy{PQOnly, CNSA2} {
		g, err := p.Groups()
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range g {
			if !IsPostQuantum(id) {
				t.Errorf("policy %s allows classical group %v", p, id)
			}
		}
	}
	g, _ := PQPreferred.Groups()
	want := tls.X25519
	if fips140.Enabled() {
		want = tls.CurveP256 // FIPS mode does not allow X25519 on its own
	}
	if ClassicalFallback() != want || g[len(g)-1] != want {
		t.Errorf("pq-preferred should fall back to %v, got %v", want, g)
	}
	if IsPostQuantum(tls.X25519) || IsPostQuantum(tls.CurveP256) {
		t.Error("classical groups reported as post-quantum")
	}
	if GroupName(0) != "none" || GroupName(tls.X25519MLKEM768) != "X25519MLKEM768" {
		t.Errorf("GroupName: %q %q", GroupName(0), GroupName(tls.X25519MLKEM768))
	}
}

func certFiles(t *testing.T) (dir string, cert tls.Certificate) {
	t.Helper()
	dir = t.TempDir()
	if err := selfsigned.Write(dir, []string{"localhost", "127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	return dir, cert
}

// handshake runs one TLS handshake over an in-memory pipe and returns the
// negotiated group or the client error.
func handshake(t *testing.T, srv, cli *tls.Config) (tls.CurveID, error) {
	t.Helper()
	a, b := net.Pipe()
	defer func() { _ = a.Close() }()
	defer func() { _ = b.Close() }()
	ctx := t.Context()
	done := make(chan error, 1)
	go func() {
		s := tls.Server(a, srv)
		done <- s.HandshakeContext(ctx)
		_ = s.Close()
	}()
	c := tls.Client(b, cli)
	err := c.HandshakeContext(ctx)
	if err != nil {
		_ = b.Close()
		<-done //nolint:errcheck // the server side fails too once the client gives up; only the client error matters
		return 0, err
	}
	if err := <-done; err != nil {
		return 0, err
	}
	return c.ConnectionState().CurveID, nil
}

func TestHandshakePolicies(t *testing.T) {
	dir, cert := certFiles(t)
	roots := filepath.Join(dir, "cert.pem")
	srv, err := ServerConfig(cert, PQOnly)
	if err != nil {
		t.Fatal(err)
	}
	cli, err := ClientConfig(roots, PQOnly)
	if err != nil {
		t.Fatal(err)
	}
	cli.ServerName = "localhost"
	id, err := handshake(t, srv, cli)
	if err != nil || !IsPostQuantum(id) {
		t.Fatalf("pq-only handshake: group %v err %v", id, err)
	}

	// A classical-only client must fail against a pq-only server.
	classic := cli.Clone()
	classic.CurvePreferences = []tls.CurveID{ClassicalFallback()}
	if _, err := handshake(t, srv, classic); err == nil {
		t.Fatal("classical-only client completed a handshake with a pq-only server")
	}

	// pq-preferred servers accept the classical client.
	pref, err := ServerConfigFunc(func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil }, PQPreferred)
	if err != nil {
		t.Fatal(err)
	}
	id, err = handshake(t, pref, classic)
	if err != nil || id != ClassicalFallback() {
		t.Fatalf("pq-preferred fallback: group %v err %v", id, err)
	}
}

func TestConfigErrors(t *testing.T) {
	if _, err := ServerConfig(tls.Certificate{}, "bogus"); err == nil {
		t.Error("ServerConfig accepted an unknown policy")
	}
	if _, err := ServerConfigFunc(nil, "bogus"); err == nil {
		t.Error("ServerConfigFunc accepted an unknown policy")
	}
	if _, err := ClientConfig("", "bogus"); err == nil {
		t.Error("ClientConfig accepted an unknown policy")
	}
	if _, err := ClientConfig(filepath.Join(t.TempDir(), "missing.pem"), PQOnly); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing roots file: %v", err)
	}
	empty := filepath.Join(t.TempDir(), "empty.pem")
	if err := os.WriteFile(empty, []byte("not a cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ClientConfig(empty, PQOnly); err == nil {
		t.Error("ClientConfig accepted a file with no certificates")
	}
	cfg, err := ClientConfig("", CNSA2)
	if err != nil || cfg.RootCAs != nil {
		t.Errorf("system roots: %v %v", cfg, err)
	}
}
