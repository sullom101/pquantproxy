// Package pqtls builds TLS 1.3 configurations whose key exchange is
// post-quantum (ML-KEM, FIPS 203), either hybrid with a classical group or
// pure, and refuses classical-only handshakes unless explicitly allowed.
package pqtls

import (
	"crypto/fips140"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Policy selects which key exchange groups a listener or dialer accepts.
type Policy string

const (
	// PQOnly accepts only hybrid or pure ML-KEM groups. Classical-only
	// clients fail the handshake. This is the default.
	PQOnly Policy = "pq-only"
	// CNSA2 accepts only ML-KEM-1024 based groups, matching the CNSA 2.0
	// requirement for the highest ML-KEM parameter set.
	CNSA2 Policy = "cnsa2"
	// PQPreferred negotiates ML-KEM when the peer supports it and falls back
	// to X25519 otherwise. Use only during rollout, with monitoring on the
	// classical-fallback metric.
	PQPreferred Policy = "pq-preferred"
)

// Groups returns the key exchange groups allowed under the policy.
func (p Policy) Groups() ([]tls.CurveID, error) {
	switch p {
	case PQOnly, "":
		return []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024}, nil
	case CNSA2:
		return []tls.CurveID{tls.SecP384r1MLKEM1024, tls.MLKEM1024}, nil
	case PQPreferred:
		return []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, ClassicalFallback()}, nil
	}
	return nil, fmt.Errorf("pqtls: unknown policy %q (want pq-only, cnsa2 or pq-preferred)", p)
}

// ClassicalFallback is the classical group pq-preferred falls back to:
// X25519, or P-256 when FIPS 140-3 mode is on (FIPS mode does not allow
// X25519 on its own).
func ClassicalFallback() tls.CurveID {
	if fips140.Enabled() {
		return tls.CurveP256
	}
	return tls.X25519
}

// IsPostQuantum reports whether a negotiated group includes ML-KEM.
func IsPostQuantum(id tls.CurveID) bool {
	switch id {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024:
		return true
	}
	return false
}

// GroupName returns a stable name for logs and headers.
func GroupName(id tls.CurveID) string {
	if id == 0 {
		return "none"
	}
	return id.String()
}

// ServerConfig returns a TLS 1.3 server config restricted to the policy.
func ServerConfig(cert tls.Certificate, p Policy) (*tls.Config, error) {
	groups, err := p.Groups()
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: groups,
		Certificates:     []tls.Certificate{cert},
	}, nil
}

// ClientConfig returns a TLS 1.3 client config restricted to the policy.
// rootsPEM may be empty to use the system roots.
func ClientConfig(rootsPEM string, p Policy) (*tls.Config, error) {
	groups, err := p.Groups()
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: groups}
	if rootsPEM != "" {
		pem, err := os.ReadFile(filepath.Clean(rootsPEM))
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("pqtls: no certificates in %s", rootsPEM)
		}
		cfg.RootCAs = pool
	}
	return cfg, nil
}

// ParsePolicy normalises a user-supplied policy string.
func ParsePolicy(s string) (Policy, error) {
	p := Policy(strings.ToLower(strings.TrimSpace(s)))
	if _, err := p.Groups(); err != nil {
		return "", err
	}
	if p == "" {
		p = PQOnly
	}
	return p, nil
}

// ServerConfigFunc is ServerConfig with certificates chosen per connection,
// for processes that serve several tenants or reload certificates.
func ServerConfigFunc(get func(*tls.ClientHelloInfo) (*tls.Certificate, error), p Policy) (*tls.Config, error) {
	groups, err := p.Groups()
	if err != nil {
		return nil, err
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: groups, GetCertificate: get}, nil
}
