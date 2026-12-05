package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// tlsServer serves h with the certificate Setup made, with post-quantum
// key exchange only, like Envoy and the edge in the stack.
func tlsServer(t *testing.T, dir string, h http.Handler) *httptest.Server {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "tls", "cert.pem"), filepath.Join(dir, "tls", "key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func tokenServer(tok string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("client_id") != "svc-billing" || r.FormValue("client_secret") != "s" {
			http.Error(w, `{"error":"unauthorized_client"}`, http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": tok})
	})
}

// gateway acts like Envoy + guard + echo API.
func gateway(enforceReports bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		headers := map[string]string{}
		switch {
		case auth == "Bearer pqw2.signed":
			headers["pq-verified-kid"] = "ml-dsa-65-testtesttest"
		case strings.HasPrefix(r.URL.Path, "/reports") && !enforceReports:
			headers["pq-monitor-reason"] = "missing"
		default:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"pq_signature_required","reason":"missing"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"headers": headers})
	})
}

func TestSetupAndWalk(t *testing.T) {
	dir := t.TempDir()
	if err := Setup(dir, 0); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"tls/cert.pem", "tls/key.pem", "edge/root/root.jwk", "logs", "cache"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Fatalf("setup did not make %s: %v", f, err)
		}
	}
	if fi, _ := os.Stat(filepath.Join(dir, "tls", "key.pem")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("key.pem mode %v", fi.Mode().Perm())
	}
	if err := Setup(dir, 0); err != nil { // a second run keeps the keys
		t.Fatal(err)
	}
	logs := filepath.Join(dir, "logs", "guard.jsonl")
	if err := os.WriteFile(logs, []byte("{}\n{}\n{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(enforceReports bool) (string, error) {
		w := &Walk{
			Dir: dir, ClientID: "svc-billing", Secret: "s", GuardConfig: "guard.yaml",
			Edge:     tlsServer(t, dir, tokenServer("pqw2.signed")).URL,
			Keycloak: tlsServer(t, dir, tokenServer("unsigned")).URL,
			Gateway:  tlsServer(t, dir, gateway(enforceReports)).URL,
			Report:   []string{"echo", "REPORT"},
		}
		var out bytes.Buffer
		err := w.Run(context.Background(), &out)
		return out.String(), err
	}
	out, err := run(false)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{"ALLOWED  200", "ml-dsa-65-testtesttest", "BLOCKED  401", `reason "missing"`, "PASSED (monitor)  200", "REPORT -logs " + logs + " -config guard.yaml -format md", "quickstart: done"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	// If /reports enforced, step 4 must fail rather than claim success.
	if out, err := run(true); err == nil || !strings.Contains(err.Error(), "/reports") {
		t.Fatalf("enforced /reports: err %v\n%s", err, out)
	}
}
