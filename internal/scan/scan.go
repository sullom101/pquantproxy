// Package scan checks an identity provider and the apps behind it for
// post-quantum readiness: how tokens and SAML assertions are signed, which
// TLS key exchange groups each host accepts, and (opt-in) how large a
// request header each app accepts. It records every algorithm it finds in a
// CycloneDX CBOM.
//
// What it trusts: nothing it fetches. It is read-only and never sends
// credentials: no cookies, no Authorization header, no client certificate.
package scan

import (
	"context"
	"crypto/ecdsa"
	"crypto/fips140"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/sullom101/pquantproxy/internal/cbom"
	"github.com/sullom101/pquantproxy/internal/countersign"
	"github.com/sullom101/pquantproxy/internal/jose"
	"github.com/sullom101/pquantproxy/internal/keys"
)

// Status of a finding.
type Status string

// Statuses.
const (
	OK   Status = "OK"   // ready for a post-quantum world, or nothing to do
	Warn Status = "WARN" // a quantum computer could break it, or it blocks a rollout
	Info Status = "INFO" // worth knowing
)

// Row is one finding about one target.
type Row struct {
	Target string `json:"target"`
	Check  string `json:"check"` // oidc, jwks, saml, tls, tls-cert, headers
	Status Status `json:"status"`
	Text   string `json:"text"`
}

// Result is what a scan found.
type Result struct {
	Rows []Row `json:"rows"`
	// Needs lists what a pquantproxy rollout here needs, in plain words.
	Needs []string `json:"needs"`
	// Failed is true when a target could not be read at all.
	Failed bool          `json:"failed"`
	BOM    *cbom.Builder `json:"-"`
}

// Options says what to scan.
type Options struct {
	Issuer       string   // OIDC issuer URL
	SAMLMetadata string   // SAML metadata URL
	Endpoints    []string // app URLs
	ProbeHeaders bool     // send test requests with large headers
	// Client fetches documents and probes headers. Its transport must not
	// add credentials. Nil means a plain client with Timeout.
	Client *http.Client
	// RootCAs verifies TLS servers when dialling for groups; nil means the
	// system roots.
	RootCAs *x509.CertPool
	Timeout time.Duration // per request or dial; default 10 s
}

// Groups are the TLS key exchange groups probed, in report order.
var Groups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.X25519, tls.CurveP256}

// fipsMode reports whether Go runs in FIPS 140-3 mode, which refuses X25519
// on its own. A variable so tests can pretend.
var fipsMode = fips140.Enabled

// ProbeSizes are the dummy PQ-Countersig header sizes sent by
// -probe-headers, in bytes.
var ProbeSizes = []int{5 << 10, 7 << 10, 11 << 10}

const maxDoc = 1 << 20

// ErrCredentials is returned for a URL that carries a user name or password.
var ErrCredentials = errors.New("the URL contains a user name or password; scan never sends credentials, so remove them")

// CheckURL accepts an https (or, for local testing, http) URL without
// credentials.
func CheckURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, fmt.Errorf("%q is not an http or https URL", raw)
	}
	if u.User != nil {
		return nil, ErrCredentials
	}
	return u, nil
}

type scanner struct {
	o   Options
	r   *Result
	ctx context.Context
	// classicalIDP is set when the IdP signs with a classical algorithm.
	classicalIDP, classicalSAML bool
}

// Run scans. It always returns a Result; unreachable targets become rows.
func Run(ctx context.Context, o Options) *Result {
	if o.Timeout == 0 {
		o.Timeout = 10 * time.Second
	}
	if o.Client == nil {
		o.Client = &http.Client{Timeout: o.Timeout}
	}
	s := &scanner{o: o, r: &Result{BOM: cbom.New()}, ctx: ctx}
	var hosts []*url.URL
	if o.Issuer != "" {
		if u, err := CheckURL(o.Issuer); err == nil {
			s.oidc(u)
			hosts = append(hosts, u)
		} else {
			s.fail(o.Issuer, "oidc", err.Error())
		}
	}
	if o.SAMLMetadata != "" {
		if u, err := CheckURL(o.SAMLMetadata); err == nil {
			s.saml(u)
			if !slices.ContainsFunc(hosts, func(h *url.URL) bool { return h.Host == u.Host }) {
				hosts = append(hosts, u)
			}
		} else {
			s.fail(o.SAMLMetadata, "saml", err.Error())
		}
	}
	var apps []*url.URL
	for _, e := range o.Endpoints {
		u, err := CheckURL(e)
		if err != nil {
			s.fail(e, "tls", err.Error())
			continue
		}
		apps = append(apps, u)
		if !slices.ContainsFunc(hosts, func(h *url.URL) bool { return h.Host == u.Host }) {
			hosts = append(hosts, u)
		}
	}
	for _, u := range hosts {
		s.tls(u)
	}
	for _, u := range apps {
		if o.ProbeHeaders {
			s.headers(u)
		}
	}
	if !o.ProbeHeaders && len(apps) > 0 {
		s.need("Run the scan again with -probe-headers to check that each app accepts the larger headers post-quantum tokens make (it sends a few test requests).")
	}
	if s.classicalIDP || s.classicalSAML {
		what := "tokens"
		switch {
		case s.classicalIDP && s.classicalSAML:
			what = "tokens and SAML assertions"
		case s.classicalSAML:
			what = "SAML assertions"
		}
		// The most important step goes first.
		s.r.Needs = slices.Insert(s.r.Needs, 0, "Put a pquantproxy edge in front of the identity provider so its "+what+" get a post-quantum (ML-DSA) countersignature: pquantproxy init edge. The identity provider itself does not change.")
	}
	return s.r
}

func (s *scanner) add(target, check string, st Status, f string, a ...any) {
	s.r.Rows = append(s.r.Rows, Row{Target: target, Check: check, Status: st, Text: fmt.Sprintf(f, a...)})
}

func (s *scanner) fail(target, check, msg string) {
	s.r.Failed = true
	s.add(target, check, Warn, "Could not check: %s", msg)
}

func (s *scanner) need(n string) {
	if !slices.Contains(s.r.Needs, n) {
		s.r.Needs = append(s.r.Needs, n)
	}
}

// get fetches a document without credentials.
func (s *scanner) get(u string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(s.ctx, s.o.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json, application/xml;q=0.9, */*;q=0.1")
	resp, err := s.o.Client.Do(req)
	if err != nil {
		return nil, plainNetErr(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s", u, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxDoc+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxDoc {
		return nil, fmt.Errorf("%s is larger than %d bytes", u, maxDoc)
	}
	return b, nil
}

func plainNetErr(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s: %w", ue.URL, ue.Err)
	}
	return err
}

func (s *scanner) oidc(u *url.URL) {
	target := u.String()
	svc := s.r.BOM.Service(u.Host, target)
	disc := strings.TrimRight(target, "/") + "/.well-known/openid-configuration"
	b, err := s.get(disc)
	if err != nil {
		s.fail(target, "oidc", err.Error())
		return
	}
	var d struct {
		Issuer  string   `json:"issuer"`
		JWKSURI string   `json:"jwks_uri"`
		Algs    []string `json:"id_token_signing_alg_values_supported"`
	}
	if err := json.Unmarshal(b, &d); err != nil {
		s.fail(target, "oidc", "the discovery document is not valid JSON")
		return
	}
	if d.Issuer != "" && strings.TrimRight(d.Issuer, "/") != strings.TrimRight(target, "/") {
		s.add(target, "oidc", Warn, "The discovery document names a different issuer (%s). Use exactly that value as -issuer and in the pquantproxy config.", d.Issuer)
	}
	var pq, classical []string
	for _, a := range d.Algs {
		alg := cbom.JOSE(a, 0)
		if a == "none" {
			s.add(target, "oidc", Warn, "The identity provider offers unsigned ID tokens (alg none). Turn that off; pquantproxy never accepts them.")
			continue
		}
		if alg.PostQuantum() {
			pq = append(pq, a)
		} else {
			classical = append(classical, a)
		}
	}
	switch {
	case len(d.Algs) == 0:
		s.add(target, "oidc", Info, "The discovery document does not list ID token signing algorithms; the key set below shows what is in use.")
	case len(pq) > 0 && len(classical) == 0:
		s.add(target, "oidc", OK, "ID tokens are signed with %s (post-quantum).", strings.Join(pq, ", "))
	case len(pq) > 0:
		s.add(target, "oidc", OK, "ID tokens can be signed with %s (post-quantum), and also with %s (classical).", strings.Join(pq, ", "), strings.Join(classical, ", "))
	default:
		s.classicalIDP = true
		s.add(target, "oidc", Warn, "ID tokens are signed with %s only. A quantum computer could forge these signatures.", strings.Join(classical, ", "))
	}
	if d.JWKSURI == "" {
		s.fail(target, "jwks", "the discovery document has no jwks_uri")
		return
	}
	ju, err := CheckURL(d.JWKSURI)
	if err != nil {
		s.fail(target, "jwks", err.Error())
		return
	}
	kb, err := s.get(ju.String())
	if err != nil {
		s.fail(target, "jwks", err.Error())
		return
	}
	jwks, err := jose.ParseJWKS(kb)
	if err != nil {
		s.fail(target, "jwks", "the key set could not be read: "+err.Error())
		return
	}
	if len(jwks) == 0 {
		s.add(target, "jwks", Warn, "The key set at %s has no keys pquantproxy recognises.", ju)
	}
	pqKeys := 0
	for _, k := range jwks {
		a, text := jwkAlgorithm(k)
		s.r.BOM.Algorithm(svc, a)
		label := "Signing key"
		if k.KID != "" {
			label += " " + k.KID
		}
		switch {
		case a.PostQuantum():
			pqKeys++
			s.add(target, "jwks", OK, "%s: %s (post-quantum).", label, text)
		case k.Kty == "RSA" && rsaBits(k) > 0 && rsaBits(k) < 2048:
			s.classicalIDP = true
			s.add(target, "jwks", Warn, "%s: %s. This is too small even against today's computers; use at least 2048 bits.", label, text)
		default:
			s.classicalIDP = true
			s.add(target, "jwks", Warn, "%s: %s (classical; a quantum computer could forge its signatures).", label, text)
		}
	}
	if pqKeys > 0 && s.classicalIDP {
		s.add(target, "jwks", Info, "The key set mixes post-quantum and classical keys. Clients that accept the classical keys stay exposed until those keys are removed.")
	}
}

func rsaBits(k jose.JWK) int {
	n, err := jose.DecodeB64URL(k.N)
	if err != nil {
		return 0
	}
	return new(big.Int).SetBytes(n).BitLen()
}

// jwkAlgorithm describes a JWK for the report and the BOM.
func jwkAlgorithm(k jose.JWK) (cbom.Algorithm, string) {
	switch k.Kty {
	case "AKP":
		return cbom.Named(k.Alg), k.Alg
	case "RSA":
		bits := rsaBits(k)
		a := cbom.RSA(bits)
		if k.Alg != "" {
			a = cbom.JOSE(k.Alg, bits)
		}
		return a, fmt.Sprintf("RSA, %d bits", bits)
	case "EC":
		curve := map[string]string{"P-256": "ECDSA-P256", "P-384": "ECDSA-P384", "P-521": "ECDSA-P521"}[k.Crv]
		if curve == "" {
			curve = "ECDSA-" + k.Crv
		}
		return cbom.Named(curve), "ECDSA on " + k.Crv
	case "OKP":
		return cbom.Named(k.Crv), k.Crv
	}
	return cbom.Named(k.Kty), k.Kty
}

// tls dials the host once per group and reports the accepted groups and
// the certificate.
func (s *scanner) tls(u *url.URL) {
	host := u.Hostname()
	port := u.Port()
	if u.Scheme == "http" {
		s.add(u.Host, "tls", Warn, "%s uses plain http: nothing protects this traffic. Use https.", u)
		return
	}
	if port == "" {
		port = "443"
	}
	addr := net.JoinHostPort(host, port)
	svc := s.r.BOM.Service(u.Host, u.Scheme+"://"+u.Host)
	var accepted []tls.CurveID
	var leaf *x509.Certificate
	var version uint16
	var lastErr error
	if fipsMode() {
		s.add(u.Host, "tls", Info, "This pquantproxy build runs in FIPS 140-3 mode, which can't test X25519 on its own, so a server that accepts only X25519 shows as \"Could not check\". Scan with the standard build to see every group.")
	}
	for _, g := range Groups {
		if g == tls.X25519 && fipsMode() {
			continue
		}
		st, err := s.dial(addr, host, g)
		if err != nil {
			lastErr = err
			continue
		}
		accepted = append(accepted, g)
		if leaf == nil && len(st.PeerCertificates) > 0 {
			leaf = st.PeerCertificates[0]
		}
		version = max(version, st.Version)
	}
	if len(accepted) == 0 {
		s.fail(u.Host, "tls", "no TLS handshake succeeded with any probed group ("+plainNetErr(lastErr).Error()+")")
		return
	}
	var pq, classical []string
	var algs []cbom.Algorithm
	for _, g := range accepted {
		name := groupName(g)
		algs = append(algs, cbom.Named(name))
		if cbom.Named(name).PostQuantum() {
			pq = append(pq, name)
		} else {
			classical = append(classical, name)
		}
	}
	s.r.BOM.Protocol(svc, u.Host, cbom.Protocol{Version: tlsVersion(version), Groups: algs})
	if len(pq) > 0 {
		s.add(u.Host, "tls", OK, "Accepts post-quantum key exchange: %s.", strings.Join(pq, ", "))
	} else {
		s.add(u.Host, "tls", Warn, "No post-quantum key exchange. Traffic recorded today could be decrypted later by a quantum computer.")
		s.need(fmt.Sprintf("Turn on X25519MLKEM768 key exchange on the TLS server for %s (Go 1.24+, OpenSSL 3.5+ and current browsers support it), or put pquantproxy's TLS listener in front.", u.Host))
	}
	if len(classical) > 0 {
		s.add(u.Host, "tls", Info, "Also accepts classical key exchange: %s (needed for older clients).", strings.Join(classical, ", "))
	}
	if version < tls.VersionTLS13 {
		s.add(u.Host, "tls", Warn, "Negotiates %s at most. Post-quantum key exchange needs TLS 1.3.", tlsVersion(version))
	}
	if leaf != nil {
		c := certificate(leaf)
		s.r.BOM.Certificate(svc, c)
		st := Info
		note := "classical; fine for now, because a recorded handshake does not help a future attacker forge it"
		if c.PublicKey.PostQuantum() {
			st, note = OK, "post-quantum"
		}
		s.add(u.Host, "tls-cert", st, "Certificate for %s: %s key, signed with %s (%s). Expires %s.", certName(leaf), c.PublicKey.Name, c.Signature.Name, note, leaf.NotAfter.UTC().Format("2006-01-02"))
	}
}

func (s *scanner) dial(addr, host string, g tls.CurveID) (tls.ConnectionState, error) {
	ctx, cancel := context.WithTimeout(s.ctx, s.o.Timeout)
	defer cancel()
	d := tls.Dialer{Config: &tls.Config{
		ServerName:       host,
		RootCAs:          s.o.RootCAs,
		CurvePreferences: []tls.CurveID{g},
		MinVersion:       tls.VersionTLS12,
	}}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer func() { _ = c.Close() }()
	return c.(*tls.Conn).ConnectionState(), nil
}

func groupName(g tls.CurveID) string {
	switch g {
	case tls.CurveP256:
		return "P-256"
	case tls.CurveP384:
		return "P-384"
	}
	return g.String()
}

func tlsVersion(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "1.3"
	case tls.VersionTLS12:
		return "1.2"
	}
	return fmt.Sprintf("0x%04x", v)
}

// certificate describes an X.509 certificate for the report and the BOM.
func certificate(c *x509.Certificate) cbom.Certificate {
	out := cbom.Certificate{
		Subject: c.Subject.String(), Issuer: c.Issuer.String(),
		NotBefore: c.NotBefore, NotAfter: c.NotAfter, Fingerprint: cbom.Fingerprint(c.Raw),
	}
	switch c.SignatureAlgorithm {
	case x509.MLDSA44:
		out.Signature = cbom.Named("ML-DSA-44")
	case x509.MLDSA65:
		out.Signature = cbom.Named("ML-DSA-65")
	case x509.MLDSA87:
		out.Signature = cbom.Named("ML-DSA-87")
	case x509.PureEd25519:
		out.Signature = cbom.Named("Ed25519")
	case x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512, x509.ECDSAWithSHA1:
		a := cbom.Named("ECDSA-P256")
		a.Name, a.Curve, a.Classical = c.SignatureAlgorithm.String(), "", 0
		out.Signature = a
	default:
		a := cbom.RSA(0)
		a.Name = c.SignatureAlgorithm.String()
		out.Signature = a
	}
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		out.PublicKey = cbom.RSA(k.N.BitLen())
	case *ecdsa.PublicKey:
		out.PublicKey = cbom.Named("ECDSA-" + strings.ReplaceAll(k.Curve.Params().Name, "-", ""))
	default:
		switch c.PublicKeyAlgorithm {
		case x509.Ed25519:
			out.PublicKey = cbom.Named("Ed25519")
		case x509.MLDSA:
			out.PublicKey = cbom.Named(mldsaBySize(len(c.RawSubjectPublicKeyInfo)))
		default:
			out.PublicKey = cbom.Named(c.PublicKeyAlgorithm.String())
		}
	}
	return out
}

// certName is the name a certificate is known by: its common name, or its
// first DNS or IP subject alternative name.
func certName(c *x509.Certificate) string {
	switch {
	case c.Subject.CommonName != "":
		return c.Subject.CommonName
	case len(c.DNSNames) > 0:
		return c.DNSNames[0]
	case len(c.IPAddresses) > 0:
		return c.IPAddresses[0].String()
	}
	return c.Subject.String()
}

// mldsaBySize names an ML-DSA key from its SubjectPublicKeyInfo length
// (public keys are 1312, 1952 and 2592 bytes).
func mldsaBySize(n int) string {
	switch {
	case n < 1600:
		return "ML-DSA-44"
	case n < 2300:
		return "ML-DSA-65"
	}
	return "ML-DSA-87"
}

// headers sends requests with growing dummy PQ-Countersig headers and
// reports the largest one the app accepted.
func (s *scanner) headers(u *url.URL) {
	target := u.Host
	base, err := s.probe(u, 0)
	if err != nil {
		s.fail(target, "headers", err.Error())
		return
	}
	largest := 0
	for _, n := range ProbeSizes {
		code, err := s.probe(u, n)
		if err != nil || (code != base && rejectsHeaders(code)) {
			break
		}
		largest = n
	}
	var short []string
	for _, a := range []keys.Algorithm{keys.MLDSA65, keys.MLDSA87} {
		if b := countersign.HeaderBudget(a); b > largest {
			short = append(short, fmt.Sprintf("%s (about %s)", a, kb(b)))
		}
	}
	slh := countersign.HeaderBudget(keys.SLHDSASHAKE128s)
	if len(short) == 0 {
		s.add(target, "headers", OK, "Accepted a %d KB test header: large enough for ML-DSA-65 and ML-DSA-87 countersignatures.", largest>>10)
	} else {
		accepted := "none of the test headers"
		if largest > 0 {
			accepted = fmt.Sprintf("%d KB", largest>>10)
		}
		s.add(target, "headers", Warn, "The largest test header accepted was %s. Too small for %s.", accepted, strings.Join(short, ", "))
		s.need(fmt.Sprintf("Raise the request header limit to %dk on %s (%dk if you use SLH-DSA). NGINX: large_client_header_buffers 4 %dk; Envoy's default of 60 KB is enough.", bufferFor(keys.MLDSA87), target, bufferFor(keys.SLHDSASHAKE128s), bufferFor(keys.MLDSA87)))
	}
	s.add(target, "headers", Info, "SLH-DSA-SHAKE-128s needs about %s, more than the largest test header (%d KB). If you use it, make sure the limit is at least %dk.", kb(slh), ProbeSizes[len(ProbeSizes)-1]>>10, bufferFor(keys.SLHDSASHAKE128s))
}

func kb(n int) string { return fmt.Sprintf("%.1f KB", float64(n)/1024) }

// bufferFor returns a header limit in KiB (a power of two) with a quarter
// of headroom for a countersignature with a.
func bufferFor(a keys.Algorithm) int {
	need := countersign.HeaderBudget(a)
	kb := 8
	for kb*1024 < need*5/4 {
		kb *= 2
	}
	return kb
}

func rejectsHeaders(code int) bool {
	return code == http.StatusBadRequest || code == http.StatusRequestEntityTooLarge || code == http.StatusRequestHeaderFieldsTooLarge || code == 494
}

// probe sends one GET with a dummy header of n bytes (none if n is 0) and
// returns the status code.
func (s *scanner) probe(u *url.URL, n int) (int, error) {
	ctx, cancel := context.WithTimeout(s.ctx, s.o.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return 0, err
	}
	if n > 0 {
		req.Header.Set("PQ-Countersig", "pquantproxy-scan-test."+strings.Repeat("A", n-len("pquantproxy-scan-test.")))
	}
	resp, err := s.o.Client.Do(req)
	if err != nil {
		return 0, plainNetErr(err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}
