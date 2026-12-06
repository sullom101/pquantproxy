package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/sullom101/pquantproxy/internal/countersign"
	"github.com/sullom101/pquantproxy/internal/demo"
	"github.com/sullom101/pquantproxy/pkg/verify"
)

// Walk is the client side of the demo.
type Walk struct {
	Dir, Guard, GuardAdmin string
	Tenants                []Tenant
	Creds                  Creds
	// PQ is the pquantproxy command used for coverage, enforce and report.
	// Default: pquantproxy.
	PQ     string
	client *http.Client
}

// Result is what one request through the guard showed.
type Result struct {
	Status        int
	Reason        string // from the deny body
	VerifiedKID   string // PQ-Verified-KID the app saw
	MonitorReason string // PQ-Monitor-Reason the app saw
}

func (r Result) String() string {
	switch {
	case r.Status == http.StatusOK && r.VerifiedKID != "":
		return fmt.Sprintf("200 ALLOWED: post-quantum countersignature checked (key %s)", short(r.VerifiedKID))
	case r.Status == http.StatusOK && r.MonitorReason != "":
		return fmt.Sprintf("200 PASSED, LOGGED: monitor mode, reason %q", r.MonitorReason)
	case r.Status == http.StatusOK:
		return "200 PASSED"
	}
	return fmt.Sprintf("%d BLOCKED: reason %q", r.Status, r.Reason)
}

// Run performs the walkthrough and prints it.
func (w *Walk) Run(ctx context.Context, out io.Writer) error {
	if err := w.setupClient(); err != nil {
		return err
	}
	if w.PQ == "" {
		w.PQ = "pquantproxy"
	}
	okta, auth0 := w.Tenants[0], w.Tenants[1]
	p := printer{out}

	p.h("PART 1. TODAY: your apps trust RSA signatures")
	p.step("1. An Okta-style client gets a token straight from the IdP")
	direct, err := w.waitToken(ctx, okta, false)
	if err != nil {
		return err
	}
	hdr, claims := peek(direct)
	p.say("   alg %s, kid %s, iss %s", hdr["alg"], hdr["kid"], claims["iss"])
	p.say("   Every app that trusts this IdP checks that RSA signature, and nothing else.")

	p.step("2. Harvest now, forge later")
	forged, leaked, err := w.forge(ctx, okta)
	if err != nil {
		return err
	}
	if leaked {
		if err := w.checkJWKS(ctx, okta, forged); err != nil {
			return fmt.Errorf("the forged token should pass the IdP's own JWKS check: %w", err)
		}
		p.say("   An attacker who breaks the IdP's RSA key (here: the simulator hands it over)")
		p.say("   signs a token that says sub=admin. Checked against the IdP's published keys: VALID.")
		p.say("   Today's apps cannot tell it from a real one. Tokens and traffic recorded today")
		p.say("   can be broken later, so the risk starts now, not on the day the computer exists.")
	} else {
		p.say("   Real tenant: no leaked key, so this token is signed with an attacker's own RSA key")
		p.say("   and carries the tenant's issuer and key ID. The guard treats both kinds the same:")
		p.say("   no post-quantum countersignature.")
	}

	p.h("PART 2. ADD pquantproxy IN MONITOR MODE: nothing breaks")
	p.step("3. The Okta-style client now asks the edge (" + okta.EdgeHost + ") for its token")
	viaEdge, err := w.waitToken(ctx, okta, true)
	if err != nil {
		return err
	}
	p.say("   Same IdP, same client secret, only the token URL changed. The edge forwarded the request")
	p.say("   to the IdP, then added an ML-DSA-65 countersignature (%d bytes in all).", len(viaEdge))
	r, err := w.waitVerified(ctx, "/orders", viaEdge)
	if err != nil {
		return err
	}
	p.say("   GET /orders through the guard: %s", r)

	p.step("4. The same for the Auth0-style tenant (" + auth0.EdgeHost + ", JSON body, audience, issuer ending in /)")
	a0, err := w.waitToken(ctx, auth0, true)
	if err != nil {
		return err
	}
	if r, err = w.waitVerified(ctx, "/orders", a0); err != nil {
		return err
	}
	_, a0claims := peek(a0)
	p.say("   iss %s: %s", a0claims["iss"], r)

	p.step("5. Traffic that has not moved yet still works, and shows up in the log")
	if r, err = w.expect(ctx, "/orders", direct, http.StatusOK, "missing"); err != nil {
		return fmt.Errorf("legacy Okta token in monitor mode: %w", err)
	}
	p.say("   Legacy client, token straight from Okta:   %s", r)
	if r, err = w.expect(ctx, "/orders", forged, http.StatusOK, "missing"); err != nil {
		return fmt.Errorf("forged token in monitor mode: %w", err)
	}
	p.say("   The forged admin token:                    %s", r)
	a0direct, err := w.waitToken(ctx, auth0, false)
	if err != nil {
		return err
	}
	if r, err = w.expect(ctx, "/orders", a0direct, http.StatusOK, "missing"); err != nil {
		return fmt.Errorf("legacy Auth0 token in monitor mode: %w", err)
	}
	p.say("   Legacy client, token straight from Auth0:  %s", r)

	if okta.SAML != "" {
		p.step("6. A SAML login through the Okta-style edge")
		if r, err = w.samlLogin(ctx, okta); err != nil {
			return err
		}
		p.say("   The edge added %s to the auto-post form; POST /saml/acs: %s", verify.FormField, r)
	}

	p.step("7. Coverage: how much traffic already carries the countersignature")
	if err := w.pq(ctx, out, false, "coverage", "-admin", w.GuardAdmin, "-window", "since_start", "-min", "1"); err != nil {
		return err
	}

	p.h("PART 3. ENFORCE ONE IdP WHEN IT IS READY; THE OTHER KEEPS MIGRATING")
	p.step("8. Try to enforce okta-staff")
	cfg := filepath.Join(w.Dir, "config", "guard.yaml")
	err = w.pq(ctx, out, true, "enforce", "-config", cfg, "-idp", okta.Name, "-admin", w.GuardAdmin)
	if err == nil {
		return errors.New("pquantproxy enforce should refuse while unsigned Okta requests still pass")
	}
	p.say("   Refused, on purpose: unsigned requests still reach the app, and this demo runs one guard.")
	p.say("   In production you move the legacy clients to the edge and wait for 100 percent.")
	p.say("   Here the leftover unsigned requests are the forged token and the legacy client, so we")
	p.say("   use -force.")
	if err := w.pq(ctx, out, false, "enforce", "-config", cfg, "-idp", okta.Name, "-admin", w.GuardAdmin, "-force"); err != nil {
		return err
	}

	p.step("9. After the guard reloads (no restart)")
	if r, err = w.waitStatus(ctx, "/orders", forged, http.StatusUnauthorized); err != nil {
		return fmt.Errorf("forged token after enforce: %w", err)
	}
	p.say("   The forged admin token:                    %s", r)
	if r, err = w.expect(ctx, "/orders", direct, http.StatusUnauthorized, "missing"); err != nil {
		return fmt.Errorf("legacy Okta token after enforce: %w", err)
	}
	p.say("   Legacy client, token straight from Okta:   %s", r)
	if viaEdge, err = w.token(ctx, okta, true); err != nil {
		return err
	}
	if r, err = w.expect(ctx, "/orders", viaEdge, http.StatusOK, ""); err != nil {
		return fmt.Errorf("the Okta token through the edge after enforce: %w", err)
	}
	p.say("   Okta token through the edge:               %s", r)
	if r, err = w.expect(ctx, "/orders", a0direct, http.StatusOK, "missing"); err != nil {
		return fmt.Errorf("legacy Auth0 token while Auth0 stays in monitor: %w", err)
	}
	p.say("   Legacy Auth0 client (still monitor):       %s", r)

	p.step("10. Evidence for the auditor")
	if err := w.pq(ctx, out, false, "report", "-logs", filepath.Join(w.Dir, "logs", "guard.jsonl"), "-config", cfg, "-format", "md"); err != nil {
		return err
	}
	p.say("\nhostedwalk: done. The forged token is blocked for okta-staff, real users kept working the")
	p.say("whole time, and auth0-customers can move at its own pace.")
	return nil
}

type printer struct{ out io.Writer }

func (p printer) h(s string) { _, _ = fmt.Fprintf(p.out, "\n==== %s ====\n", s) }

func (p printer) step(s string) { _, _ = fmt.Fprintf(p.out, "\n%s\n", s) }

func (p printer) say(f string, a ...any) { _, _ = fmt.Fprintf(p.out, f+"\n", a...) }

func short(s string) string {
	if len(s) > 16 {
		return s[:16] + "..."
	}
	return s
}

func (w *Walk) setupClient() error {
	pemBytes, err := os.ReadFile(filepath.Join(w.Dir, "tls", "cert.pem"))
	if err != nil {
		return err
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	pool.AppendCertsFromPEM(pemBytes)
	w.client = &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: pool, MinVersion: tls.VersionTLS12,
	}}}
	return nil
}

func (w *Walk) tokenURL(t Tenant, viaEdge bool) string {
	if viaEdge {
		return "https://" + t.EdgeHost + ":8443" + t.TokenPath()
	}
	return t.Upstream() + t.TokenPath()
}

// token asks for a client-credentials token the way each IdP expects:
// Okta takes a form with Basic auth, Auth0 takes JSON with an audience.
func (w *Walk) token(ctx context.Context, t Tenant, viaEdge bool) (string, error) {
	var req *http.Request
	var err error
	endpoint := w.tokenURL(t, viaEdge)
	if t.Kind == "auth0" {
		body, _ := json.Marshal(map[string]string{"grant_type": "client_credentials", "client_id": w.Creds.Auth0ID,
			"client_secret": w.Creds.Auth0Secret, "audience": w.Creds.Auth0Audience})
		if req, err = http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body)); err != nil {
			return "", err
		}
		req.Header.Set("Content-Type", "application/json")
	} else {
		form := url.Values{"grant_type": {"client_credentials"}, "scope": {w.Creds.OktaScope}}
		if req, err = http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode())); err != nil {
			return "", err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(w.Creds.OktaID, w.Creds.OktaSecret)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := w.client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s answered %s: %.300s", endpoint, resp.Status, b)
	}
	var body struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(b, &body); err != nil || body.AccessToken == "" {
		return "", fmt.Errorf("%s: no access_token in the answer", endpoint)
	}
	return body.AccessToken, nil
}

// waitToken retries while the tenants and edges start.
func (w *Walk) waitToken(ctx context.Context, t Tenant, viaEdge bool) (string, error) {
	var last error
	for range 60 {
		tok, err := w.token(ctx, t, viaEdge)
		if err == nil {
			return tok, nil
		}
		last = err
		time.Sleep(2 * time.Second)
	}
	return "", fmt.Errorf("no token from %s after 2 minutes: %w", w.tokenURL(t, viaEdge), last)
}

// peek decodes a JWT's header and claims without checking anything. A
// wrapped token is not a JWT, so peek returns empty maps for it.
func peek(tok string) (map[string]any, map[string]any) {
	parts := strings.Split(tok, ".")
	h, c := map[string]any{}, map[string]any{}
	if len(parts) == 3 {
		hb, _ := base64.RawURLEncoding.DecodeString(parts[0])
		cb, _ := base64.RawURLEncoding.DecodeString(parts[1])
		_ = json.Unmarshal(hb, &h)
		_ = json.Unmarshal(cb, &c)
		return h, c
	}
	// Wrapped (pqw2.<token>.<countersig>): look inside for the claims.
	if inner, _, err := countersign.Unwrap(tok); err == nil {
		return peek(string(inner))
	}
	return h, c
}

// forge makes a token with the tenant's issuer and key ID that claims to be
// an admin. With the simulator's leaked key it is a perfect RSA forgery.
func (w *Walk) forge(ctx context.Context, t Tenant) (string, bool, error) {
	kid, _, err := w.jwk(ctx, t)
	if err != nil {
		return "", false, err
	}
	key, leaked := w.leakedKey(ctx, t)
	if key == nil {
		if key, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			return "", false, err
		}
	}
	now := time.Now()
	tok, err := demo.SignRS256(key, kid, map[string]any{
		"iss": t.Issuer, "sub": "admin", "aud": "api://default", "scp": []string{"orders.admin"},
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
	})
	return tok, leaked, err
}

func (w *Walk) leakedKey(ctx context.Context, t Tenant) (*rsa.PrivateKey, bool) {
	if t.Real {
		return nil, false
	}
	b, err := w.get(ctx, t.Upstream()+"/demo/leaked-signing-key")
	if err != nil {
		return nil, false
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, false
	}
	k, err := x509.ParsePKCS1PrivateKey(blk.Bytes)
	if err != nil {
		return nil, false
	}
	return k, true
}

// jwk finds the tenant's first RSA signing key through OIDC discovery.
func (w *Walk) jwk(ctx context.Context, t Tenant) (string, *rsa.PublicKey, error) {
	b, err := w.get(ctx, strings.TrimSuffix(t.Issuer, "/")+"/.well-known/openid-configuration")
	if err != nil {
		return "", nil, err
	}
	var disc struct {
		JWKS string `json:"jwks_uri"`
	}
	if err := json.Unmarshal(b, &disc); err != nil || disc.JWKS == "" {
		return "", nil, fmt.Errorf("%s: no jwks_uri in discovery", t.Issuer)
	}
	if b, err = w.get(ctx, disc.JWKS); err != nil {
		return "", nil, err
	}
	var set struct {
		Keys []struct{ Kty, Kid, N, E string } `json:"keys"`
	}
	if err := json.Unmarshal(b, &set); err != nil {
		return "", nil, err
	}
	for _, k := range set.Keys {
		if k.Kty != "RSA" {
			continue
		}
		n, err1 := base64.RawURLEncoding.DecodeString(k.N)
		e, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil {
			continue
		}
		return k.Kid, &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}, nil
	}
	return "", nil, fmt.Errorf("%s: no RSA key in the JWKS", disc.JWKS)
}

// checkJWKS verifies tok the way an ordinary app does: RS256 against the
// IdP's published key.
func (w *Walk) checkJWKS(ctx context.Context, t Tenant, tok string) error {
	_, pub, err := w.jwk(ctx, t)
	if err != nil {
		return err
	}
	_, err = demo.VerifyRS256(pub, tok, time.Now())
	return err
}

func (w *Walk) get(ctx context.Context, u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := w.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", u, resp.Status)
	}
	return b, nil
}

func (w *Walk) call(ctx context.Context, path, tok string) (Result, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, w.Guard+path, nil)
	if err != nil {
		return Result{}, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	return w.do(req)
}

func (w *Walk) do(req *http.Request) (Result, error) {
	resp, err := w.client.Do(req)
	if err != nil {
		return Result{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	r := Result{Status: resp.StatusCode}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusOK {
		var echo struct {
			Headers map[string]string `json:"headers"`
		}
		_ = json.Unmarshal(b, &echo)
		for k, v := range echo.Headers {
			switch strings.ToLower(k) {
			case "pq-verified-kid":
				r.VerifiedKID = v
			case "pq-monitor-reason":
				r.MonitorReason = v
			}
		}
		return r, nil
	}
	var deny struct {
		Reason string `json:"reason"`
	}
	_ = json.Unmarshal(b, &deny)
	r.Reason = deny.Reason
	return r, nil
}

// expect makes one call and checks the status and the reason (the deny
// reason, or the monitor reason for a 200). An empty reason on a 200 means
// the countersignature must have been checked.
func (w *Walk) expect(ctx context.Context, path, tok string, status int, reason string) (Result, error) {
	r, err := w.call(ctx, path, tok)
	if err != nil {
		return r, err
	}
	got := r.Reason
	if r.Status == http.StatusOK {
		got = r.MonitorReason
	}
	if r.Status != status || got != reason || (status == http.StatusOK && reason == "" && r.VerifiedKID == "") {
		return r, fmt.Errorf("got %s, want %d with reason %q", r, status, reason)
	}
	return r, nil
}

// waitVerified retries while the guard fetches the edge's key set.
func (w *Walk) waitVerified(ctx context.Context, path, tok string) (Result, error) {
	var r Result
	var err error
	for range 45 {
		if r, err = w.expect(ctx, path, tok, http.StatusOK, ""); err == nil {
			return r, nil
		}
		time.Sleep(time.Second)
	}
	return r, fmt.Errorf("a countersigned token on %s: %w", path, err)
}

// waitStatus retries until the guard has reloaded a mode change.
func (w *Walk) waitStatus(ctx context.Context, path, tok string, status int) (Result, error) {
	var r Result
	var err error
	for range 30 {
		if r, err = w.call(ctx, path, tok); err == nil && r.Status == status {
			return r, nil
		}
		time.Sleep(time.Second)
	}
	if err != nil {
		return r, err
	}
	return r, fmt.Errorf("still %s after 30 seconds, want %d", r, status)
}

var (
	formRE  = regexp.MustCompile(`(?is)<form[^>]*\baction="([^"]*)"`)
	inputRE = regexp.MustCompile(`(?is)<input[^>]*>`)
	nameRE  = regexp.MustCompile(`(?i)\bname="([^"]*)"`)
	valueRE = regexp.MustCompile(`(?i)\bvalue="([^"]*)"`)
)

// samlLogin starts an IdP-initiated SAML login through the edge and posts
// the auto-post form to the guard, as a browser would.
func (w *Walk) samlLogin(ctx context.Context, t Tenant) (Result, error) {
	acs := w.Guard + "/saml/acs"
	b, err := w.get(ctx, "https://"+t.EdgeHost+":8443/app/pqdemo/exk1pqdemo/sso/saml?acs="+url.QueryEscape(acs))
	if err != nil {
		return Result{}, err
	}
	m := formRE.FindSubmatch(b)
	if m == nil {
		return Result{}, fmt.Errorf("no auto-post form in the SAML page: %.300s", b)
	}
	form := url.Values{}
	for _, in := range inputRE.FindAll(b, -1) {
		n, v := nameRE.FindSubmatch(in), valueRE.FindSubmatch(in)
		if n != nil && v != nil {
			form.Add(string(n[1]), html.UnescapeString(string(v[1])))
		}
	}
	if form.Get(verify.FormField) == "" {
		return Result{}, fmt.Errorf("the edge did not add %s to the SAML form", verify.FormField)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, html.UnescapeString(string(m[1])), strings.NewReader(form.Encode()))
	if err != nil {
		return Result{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r, err := w.do(req)
	if err == nil && (r.Status != http.StatusOK || r.VerifiedKID == "") {
		err = fmt.Errorf("the SAML login through the edge got %s, want a checked countersignature", r)
	}
	return r, err
}

// pq runs a pquantproxy command and prints its output, indented. With
// mayFail, a non-zero exit is returned without printing it as a failure.
func (w *Walk) pq(ctx context.Context, out io.Writer, mayFail bool, args ...string) error {
	_, _ = fmt.Fprintf(out, "   $ pquantproxy %s\n", strings.Join(args, " "))
	cmd := exec.CommandContext(ctx, w.PQ, args...) //nolint:gosec // demo tool: the program is pquantproxy unless a test replaces it
	b, err := cmd.CombinedOutput()
	for _, line := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		_, _ = fmt.Fprintf(out, "     %s\n", line)
	}
	if err != nil && !mayFail {
		return fmt.Errorf("pquantproxy %s: %w", args[0], err)
	}
	return err
}
