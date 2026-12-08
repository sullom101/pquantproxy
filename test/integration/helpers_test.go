//go:build integration

// Package integration holds the integration tests. They run on the
// host against the compose stack in deploy/compose/integration, which
// scripts/integration.sh (make integration) starts and always removes.
//
// Services are reached by their names (https://edge:8443, ...) so TLS
// checks the real host names; the HTTP client dials the matching port
// published on 127.0.0.1.
package integration

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/decision"
)

// published maps service addresses to the ports compose publishes.
var published = map[string]string{
	"edge:8443":              "127.0.0.1:8443",
	"edge-detached:8443":     "127.0.0.1:8443",
	"edge-short:8443":        "127.0.0.1:8443",
	"edge-vault:8444":        "127.0.0.1:8444",
	"authelia.pq.test:8443":  "127.0.0.1:8445",
	"authentik.pq.test:8443": "127.0.0.1:8446",
	"guard-inline:9443":      "127.0.0.1:9443",
	"envoy:10000":            "127.0.0.1:10000",
	"nginx:8080":             "127.0.0.1:10080",
	"traefik:8081":           "127.0.0.1:10081",
	"keycloak:8080":          "127.0.0.1:18080",
	"guard-authz-1:8080":     "127.0.0.1:18081",
	"echo-api:8080":          "127.0.0.1:18082",
	"demo-idp-native:9000":   "127.0.0.1:19000",
	"egress:8480":            "127.0.0.1:18480",
}

// admins are the pquantproxy admin servers.
var admins = map[string]string{
	"edge":          "http://127.0.0.1:19090",
	"guard-authz-1": "http://127.0.0.1:19091",
	"guard-authz-2": "http://127.0.0.1:19092",
	"guard-inline":  "http://127.0.0.1:19093",
	"edge-vault":    "http://127.0.0.1:19094",
	"egress":        "http://127.0.0.1:19095",
}

const (
	realm       = "/realms/pquantproxy"
	tokenPath   = realm + "/protocol/openid-connect/token"
	stackDir    = "deploy/compose/integration"
	credentials = "test-credentials.env"
)

var (
	repoRoot string
	runDir   string // keys, roots and certificates made by itsetup gen
	caPool   *x509.CertPool

	tokensMu sync.Mutex
	tokens   []string // every token the tests saw, to check logs never hold one
)

func TestMain(m *testing.M) {
	repoRoot = os.Getenv("IT_ROOT")
	if repoRoot == "" {
		fmt.Fprintln(os.Stderr, "integration: run these tests with make integration (IT_ROOT is not set)")
		os.Exit(2)
	}
	runDir = filepath.Join(repoRoot, stackDir, ".run", "files")
	pem, err := os.ReadFile(filepath.Clean(filepath.Join(runDir, "tls", "cert.pem")))
	if err != nil {
		fmt.Fprintln(os.Stderr, "integration:", err)
		os.Exit(2)
	}
	caPool = x509.NewCertPool()
	caPool.AppendCertsFromPEM(pem)
	if err := waitReady(4 * time.Minute); err != nil {
		fmt.Fprintln(os.Stderr, "integration: the stack did not become ready:", err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

// waitReady waits until every pquantproxy reports ready and Keycloak answers
// through the edge.
func waitReady(limit time.Duration) error {
	deadline := time.Now().Add(limit)
	c := newClient()
	var last error
	for time.Now().Before(deadline) {
		last = nil
		for name, a := range admins {
			resp, err := http.Get(a + "/readyz") //nolint:noctx // test helper
			if err != nil {
				last = fmt.Errorf("%s: %w", name, err)
				break
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				last = fmt.Errorf("%s: /readyz answered %d", name, resp.StatusCode)
				break
			}
		}
		if last == nil {
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://edge:8443"+realm+"/.well-known/openid-configuration", nil)
			resp, err := c.Do(req)
			if err == nil {
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					return nil
				}
				err = fmt.Errorf("keycloak through the edge answered %d", resp.StatusCode)
			}
			last = err
		}
		time.Sleep(2 * time.Second)
	}
	return last
}

// newClient returns a client that trusts the stack's certificate, dials
// published ports, does not follow redirects and offers only the given
// key exchanges (default: hybrid ML-KEM).
func newClient(curves ...tls.CurveID) *http.Client {
	if len(curves) == 0 {
		curves = []tls.CurveID{tls.X25519MLKEM768}
	}
	d := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if p, ok := published[addr]; ok {
				addr = p
			}
			return d.DialContext(ctx, network, addr)
		},
		TLSClientConfig:   &tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS13, CurvePreferences: curves},
		ForceAttemptHTTP2: true,
		DisableKeepAlives: true,
	}
	return &http.Client{
		Transport:     tr,
		Timeout:       20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// withJar adds a cookie jar, for browser flows.
func withJar(c *http.Client) *http.Client {
	jar, _ := cookiejar.New(nil)
	c.Jar = jar
	return c
}

// Echo is what echo-api answers (test/integration/echoapi).
type Echo struct {
	Method     string            `json:"method"`
	Path       string            `json:"path"`
	Headers    map[string]string `json:"headers"`
	FormFields []string          `json:"form_fields"`
	NameID     string            `json:"name_id"`
}

type response struct {
	Status int
	Header http.Header
	Body   []byte
}

func (r response) echo(t *testing.T) Echo {
	t.Helper()
	var e Echo
	if err := json.Unmarshal(r.Body, &e); err != nil {
		t.Fatalf("not an echo-api answer (%d): %s", r.Status, r.Body)
	}
	return e
}

func (r response) deny(t *testing.T) decision.DenyBody {
	t.Helper()
	var b decision.DenyBody
	if err := json.Unmarshal(r.Body, &b); err != nil {
		t.Fatalf("not a pquantproxy deny body (%d): %s", r.Status, r.Body)
	}
	return b
}

// send makes one request and reads the whole answer.
func send(t *testing.T, c *http.Client, method, u string, hdr map[string]string, body io.Reader) response {
	t.Helper()
	// Not t.Context(): Go cancels it before Cleanup functions run, and
	// several tests restore the stack with requests in t.Cleanup.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, u, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		t.Fatal(err)
	}
	return response{resp.StatusCode, resp.Header, b}
}

func get(t *testing.T, c *http.Client, u string, hdr map[string]string) response {
	t.Helper()
	return send(t, c, http.MethodGet, u, hdr, nil)
}

func postForm(t *testing.T, c *http.Client, u string, form url.Values, hdr map[string]string) response {
	t.Helper()
	h := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	for k, v := range hdr {
		h[k] = v
	}
	return send(t, c, http.MethodPost, u, h, strings.NewReader(form.Encode()))
}

func bearer(tok string) map[string]string { return map[string]string{"Authorization": "Bearer " + tok} }

// want fails unless the status is as expected.
func want(t *testing.T, r response, status int) {
	t.Helper()
	if r.Status != status {
		t.Fatalf("status %d, want %d: %s", r.Status, status, r.Body)
	}
}

// wantDeny fails unless the answer is a pquantproxy deny with this reason.
func wantDeny(t *testing.T, r response, status int, reason decision.Reason) {
	t.Helper()
	want(t, r, status)
	if got := r.deny(t).Reason; got != reason {
		t.Fatalf("reason %q, want %q", got, reason)
	}
}

// cred reads a value from test-credentials.env.
func cred(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Clean(filepath.Join(repoRoot, stackDir, credentials)))
	if err != nil {
		t.Fatal(err)
	}
	for l := range strings.Lines(string(b)) {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok && k == name {
			return v
		}
	}
	t.Fatalf("%s has no %s", credentials, name)
	return ""
}

// remember records a token so the log test can check no log holds it.
func remember(toks ...string) {
	tokensMu.Lock()
	defer tokensMu.Unlock()
	for _, t := range toks {
		if t != "" {
			tokens = append(tokens, t)
		}
	}
}

// tokenResponse is a token endpoint answer.
type tokenResponse map[string]any

func (r tokenResponse) str(k string) string { s, _ := r[k].(string); return s }

// clientCredentials gets a token for svc-billing from Keycloak through the
// given base URL (an edge, or Keycloak itself).
func clientCredentials(t *testing.T, base string) tokenResponse {
	t.Helper()
	r := postForm(t, newClient(), base+tokenPath, url.Values{
		"grant_type": {"client_credentials"}, "client_id": {"svc-billing"}, "client_secret": {cred(t, "KC_TEST_CLIENT_SECRET")},
	}, nil)
	want(t, r, http.StatusOK)
	var tr tokenResponse
	if err := json.Unmarshal(r.Body, &tr); err != nil {
		t.Fatal(err)
	}
	remember(tr.str("access_token"), tr.str("id_token"))
	return tr
}

// demoToken gets tokens from the demo IdP with native ML-DSA access tokens.
func demoToken(t *testing.T) tokenResponse {
	t.Helper()
	r := postForm(t, newClient(), "https://demo-idp-native:9000/oauth/token", url.Values{
		"grant_type": {"client_credentials"}, "client_id": {"orders-client"},
	}, nil)
	want(t, r, http.StatusOK)
	var tr tokenResponse
	if err := json.Unmarshal(r.Body, &tr); err != nil {
		t.Fatal(err)
	}
	remember(tr.str("access_token"), tr.str("id_token"))
	return tr
}

// compose runs docker compose against the stack.
func compose(t *testing.T, args ...string) string {
	t.Helper()
	base := []string{"compose", "-p", "pquantproxy-it", "-f", filepath.Join(repoRoot, stackDir, "compose.yaml"),
		"--env-file", filepath.Join(repoRoot, stackDir, credentials)}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", append(base, args...)...).CombinedOutput() //nolint:gosec // fixed test command
	if err != nil {
		t.Fatalf("docker compose %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

// pquantproxyCLI runs the host build of pquantproxy (IT_PQUANTPROXY).
func pquantproxyCLI(t *testing.T, env []string, args ...string) (string, error) {
	t.Helper()
	bin := os.Getenv("IT_PQUANTPROXY")
	if bin == "" {
		t.Fatal("IT_PQUANTPROXY is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // the binary the script built
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// waitFor polls cond until it is true or the time is up.
func waitFor(t *testing.T, what string, limit time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for %s", limit, what)
		}
		time.Sleep(time.Second)
	}
}

var labelRE = regexp.MustCompile(`(\w+)="([^"]*)"`)

// metric sums the samples of a Prometheus counter or gauge whose labels
// include all of the given ones.
func metric(t *testing.T, service, name string, labels map[string]string) float64 {
	t.Helper()
	resp, err := http.Get(admins[service] + "/metrics") //nolint:noctx // test helper
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var sum float64
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		l := sc.Text()
		if !strings.HasPrefix(l, name+"{") && !strings.HasPrefix(l, name+" ") {
			continue
		}
		got := map[string]string{}
		if i := strings.IndexByte(l, '{'); i >= 0 {
			for _, m := range labelRE.FindAllStringSubmatch(l[i:strings.IndexByte(l, '}')], -1) {
				got[m[1]] = m[2]
			}
		}
		ok := true
		for k, v := range labels {
			ok = ok && got[k] == v
		}
		if !ok {
			continue
		}
		f := strings.Fields(l)
		v, err := strconv.ParseFloat(f[len(f)-1], 64)
		if err == nil {
			sum += v
		}
	}
	return sum
}

// status reads a pquantproxy /status.
func status(t *testing.T, service string) map[string]any {
	t.Helper()
	resp, err := http.Get(admins[service] + "/status") //nolint:noctx // test helper
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var s map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

// keysetKIDs lists the key IDs a guard holds for an IdP.
func keysetKIDs(t *testing.T, guard, idp string) []string {
	t.Helper()
	ks, _ := status(t, guard)["keysets"].(map[string]any)
	st, _ := ks[idp].(map[string]any)
	raw, _ := st["keys"].([]any)
	out := make([]string, 0, len(raw))
	for _, k := range raw {
		if s, ok := k.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// signerKID is the key an edge signs with now.
func signerKID(t *testing.T, edge string) string {
	t.Helper()
	s, _ := status(t, edge)["signer"].(map[string]any)
	kid, _ := s["kid"].(string)
	return kid
}

func randomString(t *testing.T) string {
	t.Helper()
	return rand.Text()
}

// countersigKID returns the kid in a countersignature's protected header.
func countersigKID(t *testing.T, jws string) string {
	t.Helper()
	h, _, ok := strings.Cut(jws, ".")
	if !ok {
		t.Fatalf("not a countersignature: %.40s", jws)
	}
	var hdr struct {
		KID string `json:"kid"`
	}
	b, err := decodeSeg(h)
	if err != nil || json.Unmarshal(b, &hdr) != nil {
		t.Fatalf("bad countersignature header: %v", err)
	}
	return hdr.KID
}

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }
