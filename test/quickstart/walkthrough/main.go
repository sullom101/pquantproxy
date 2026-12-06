// Command walkthrough drives the quickstart stack in
// deploy/compose/quickstart.
//
//	walkthrough setup -dir /qs -uid 65532
//	    (setup container, as root) makes the TLS certificate, the edge's
//	    signing key and key set root, and the log and cache folders, then
//	    hands them to the user pquantproxy runs as.
//	walkthrough run -dir /qs -edge URL -gateway URL -keycloak URL -guard-config FILE
//	    (client container) shows an allowed, a blocked and a monitor-mode
//	    request, then prints `pquantproxy report`.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/keys/local"
	"github.com/sullom101/pquantproxy/internal/keyset"
	"github.com/sullom101/pquantproxy/internal/selfsigned"
)

// Hosts are the TLS names used inside the stack (and localhost for the
// published ports).
var Hosts = []string{"edge", "envoy", "localhost", "127.0.0.1"}

func main() {
	if len(os.Args) < 2 {
		fail(errors.New("usage: walkthrough setup|run [flags]"))
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	dir := fs.String("dir", "/qs", "shared folder")
	var err error
	switch os.Args[1] {
	case "setup":
		uid := fs.Int("uid", 65532, "owner of the files")
		_ = fs.Parse(os.Args[2:])
		err = Setup(*dir, *uid)
	case "run":
		w := &Walk{Dir: *dir}
		fs.StringVar(&w.Edge, "edge", "https://edge:8443", "edge URL")
		fs.StringVar(&w.Gateway, "gateway", "https://envoy:10000", "gateway URL")
		fs.StringVar(&w.Keycloak, "keycloak", "http://keycloak:8080", "Keycloak, reached directly (skipping the edge)")
		fs.StringVar(&w.GuardConfig, "guard-config", "/etc/pquantproxy/guard.yaml", "the guard's config, for the report")
		_ = fs.Parse(os.Args[2:])
		w.ClientID, w.Secret = os.Getenv("QS_CLIENT_ID"), os.Getenv("QS_CLIENT_SECRET")
		err = w.Run(context.Background(), os.Stdout)
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "walkthrough:", err)
	os.Exit(1)
}

// Setup writes fresh keys and certificates into dir.
func Setup(dir string, uid int) error {
	steps := []func() error{
		func() error { return selfsigned.Write(filepath.Join(dir, "tls"), Hosts) },
		func() error {
			_, err := local.Generate(filepath.Join(dir, "edge", "keys"), keys.MLDSA65)
			return err
		},
		func() error { return root(filepath.Join(dir, "edge", "root")) },
		func() error { return os.MkdirAll(filepath.Join(dir, "logs"), 0o750) },  //nolint:gosec // demo tool: dir is the stack's own volume, from the compose file
		func() error { return os.MkdirAll(filepath.Join(dir, "cache"), 0o750) }, //nolint:gosec // demo tool: dir is the stack's own volume, from the compose file
	}
	if _, err := os.Stat(filepath.Join(dir, "edge", "root", "root.jwk")); err == nil { //nolint:gosec // demo tool: dir is the stack's own volume, from the compose file
		fmt.Println("walkthrough: keys already made; keeping them")
		steps = nil
	}
	for _, s := range steps {
		if err := s(); err != nil {
			return err
		}
	}
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error { //nolint:gosec // demo tool: dir is the stack's own volume, from the compose file
		if err != nil {
			return err
		}
		mode := os.FileMode(0o600)
		if d.IsDir() {
			mode = 0o750
		}
		if strings.HasSuffix(p, ".pem") && !strings.HasSuffix(p, "key.pem") {
			mode = 0o644 // certificates: Envoy reads them too
		}
		if err := os.Chmod(p, mode); err != nil { //nolint:gosec // demo tool: dir is the stack's own volume
			return err
		}
		if uid > 0 {
			return os.Lchown(p, uid, uid) //nolint:gosec // demo tool: dir is the stack's own volume
		}
		return nil
	})
}

// root makes the SLH-DSA key set root, as `pquantproxy root init` does, using
// the faster SLH-DSA-SHAKE-128s so the demo starts quickly.
func root(dir string) error {
	kid, err := local.Generate(dir, keys.SLHDSASHAKE128s)
	if err != nil {
		return err
	}
	st, err := local.Load(dir)
	if err != nil {
		return err
	}
	pk, _ := st.Lookup(kid)
	return keyset.WriteRootPublic(filepath.Join(dir, "root.jwk"), pk)
}

// Walk is the client side of the quickstart.
type Walk struct {
	Dir, Edge, Gateway, Keycloak, GuardConfig string
	ClientID, Secret                          string
	// Report is the command that prints the report; the log and config
	// flags are appended. Default: pquantproxy report.
	Report []string
	client *http.Client
}

// Result is what one request to the gateway showed.
type Result struct {
	Status        int
	Reason        string // from the deny body
	VerifiedKID   string // PQ-Verified-KID the app saw
	MonitorReason string // PQ-Monitor-Reason the app saw
}

// Run performs the walkthrough and prints it.
func (w *Walk) Run(ctx context.Context, out io.Writer) error {
	pem, err := os.ReadFile(filepath.Join(w.Dir, "tls", "cert.pem"))
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	w.client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: pool, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}}}

	say(out, "== 1. Get a token through the edge")
	signed, err := w.waitToken(ctx, w.Edge+"/realms/demo/protocol/openid-connect/token")
	if err != nil {
		return err
	}
	sayf(out, "   Keycloak issued the token; the edge added a post-quantum countersignature (%d bytes in all).\n\n", len(signed))

	say(out, "== 2. Call the enforced /orders route with it")
	r, err := w.waitAllowed(ctx, "/orders", signed)
	if err != nil {
		return err
	}
	sayf(out, "   ALLOWED  %d  the guard checked the countersignature (key %s) and passed the original token to the app.\n\n", r.Status, r.VerifiedKID)

	say(out, "== 3. Get a token straight from Keycloak, skipping the edge, and call /orders")
	unsigned, err := w.token(ctx, w.Keycloak+"/realms/demo/protocol/openid-connect/token")
	if err != nil {
		return err
	}
	if r, err = w.call(ctx, "/orders", unsigned); err != nil {
		return err
	}
	if r.Status != http.StatusUnauthorized || r.Reason != "missing" {
		return fmt.Errorf("an unsigned token on /orders got %d %q, want 401 missing", r.Status, r.Reason)
	}
	sayf(out, "   BLOCKED  %d  reason %q: no post-quantum signature. A token forged with a broken IdP key gets the same answer.\n\n", r.Status, r.Reason)

	say(out, "== 4. Call the /reports route (monitor mode) with the same unsigned token")
	if r, err = w.call(ctx, "/reports/q3", unsigned); err != nil {
		return err
	}
	if r.Status != http.StatusOK || r.MonitorReason == "" {
		return fmt.Errorf("an unsigned token on /reports got %d (monitor reason %q), want 200 with a monitor reason", r.Status, r.MonitorReason)
	}
	sayf(out, "   PASSED (monitor)  %d  the app got the request; the guard logged reason %q so you can see it before you enforce.\n\n", r.Status, r.MonitorReason)

	say(out, "== 5. Evidence: pquantproxy report")
	logs := filepath.Join(w.Dir, "logs", "guard.jsonl")
	if err := waitLines(ctx, logs, 3); err != nil {
		return err
	}
	report := w.Report
	if len(report) == 0 {
		report = []string{"pquantproxy", "report"}
	}
	args := append(append([]string{}, report[1:]...), "-logs", logs, "-config", w.GuardConfig, "-format", "md")
	cmd := exec.CommandContext(ctx, report[0], args...) //nolint:gosec // demo tool: the program is pquantproxy unless a test replaces it
	cmd.Stdout, cmd.Stderr = out, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("pquantproxy report: %w", err)
	}
	say(out, "\nquickstart: done. Allowed, blocked and monitor-mode requests all behaved as expected.")
	return nil
}

func say(out io.Writer, line string) { _, _ = fmt.Fprintln(out, line) }

func sayf(out io.Writer, format string, a ...any) { _, _ = fmt.Fprintf(out, format, a...) }

func (w *Walk) token(ctx context.Context, endpoint string) (string, error) {
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {w.ClientID}, "client_secret": {w.Secret}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := w.client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	var body struct {
		AccessToken string `json:"access_token"`
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return "", fmt.Errorf("%s answered %s: %s", endpoint, resp.Status, b)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body); err != nil || body.AccessToken == "" {
		return "", fmt.Errorf("%s: no access_token in the answer: %w", endpoint, errors.Join(err, errors.New("empty or unreadable")))
	}
	return body.AccessToken, nil
}

// waitToken retries while Keycloak and the edge start.
func (w *Walk) waitToken(ctx context.Context, endpoint string) (string, error) {
	var last error
	for range 90 {
		tok, err := w.token(ctx, endpoint)
		if err == nil {
			return tok, nil
		}
		last = err
		time.Sleep(2 * time.Second)
	}
	return "", fmt.Errorf("no token from the edge after 3 minutes: %w", last)
}

// waitAllowed retries while the guard fetches the edge's key set.
func (w *Walk) waitAllowed(ctx context.Context, path, tok string) (Result, error) {
	var r Result
	var err error
	for range 30 {
		r, err = w.call(ctx, path, tok)
		if err == nil && r.Status == http.StatusOK && r.VerifiedKID != "" {
			return r, nil
		}
		time.Sleep(time.Second)
	}
	switch {
	case err != nil:
		return r, fmt.Errorf("a countersigned token on %s: %w", path, err)
	case r.Status == http.StatusOK:
		return r, fmt.Errorf("a countersigned token on %s got 200, but the app did not receive PQ-Verified-KID from the guard", path)
	}
	return r, fmt.Errorf("a countersigned token on %s got %d (reason %q), want 200", path, r.Status, r.Reason)
}

func (w *Walk) call(ctx context.Context, path, tok string) (Result, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, w.Gateway+path, nil)
	if err != nil {
		return Result{}, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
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
		r.VerifiedKID, r.MonitorReason = echo.Headers["pq-verified-kid"], echo.Headers["pq-monitor-reason"]
		return r, nil
	}
	var deny struct {
		Reason string `json:"reason"`
	}
	_ = json.Unmarshal(b, &deny)
	r.Reason = deny.Reason
	return r, nil
}

// waitLines waits until the decision log has at least n lines.
func waitLines(ctx context.Context, path string, n int) error {
	for range 30 {
		b, err := os.ReadFile(filepath.Clean(path))
		if err == nil && strings.Count(string(b), "\n") >= n {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return fmt.Errorf("%s has fewer than %d decisions after 30 seconds", path, n)
}
