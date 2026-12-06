//go:build e2e

// Package e2e is the Kubernetes end-to-end test (PLAN Task 9.3). It needs
// the kind cluster scripts/e2e.sh creates (make e2e): Istio with pquantproxy as
// an ext_authz provider, the Helm chart installed from charts/pquantproxy with
// test/e2e/values.yaml, and the workloads in test/e2e/apps.yaml.
package e2e

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sullom101/pquantproxy/internal/coverage"
)

const (
	edgeToken = "https://pquantproxy-edge.pquantproxy.svc.cluster.local:8443/oauth/token" //nolint:gosec // a URL, not a credential
	idpToken  = "http://demo-idp.e2e.svc.cluster.local:9000/oauth/token"                  //nolint:gosec // a URL, not a credential
	app       = "http://echo-api.e2e.svc.cluster.local:8080/orders"
)

func env(t *testing.T, name string) string {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		t.Fatalf("%s is not set; run this test with make e2e", name)
	}
	return v
}

func run(t *testing.T, name string, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput() //nolint:gosec // fixed test commands
	return string(out), err
}

func kubectl(t *testing.T, args ...string) string {
	t.Helper()
	out, err := run(t, "kubectl", append([]string{"--context", env(t, "E2E_KUBE_CONTEXT")}, args...)...)
	if err != nil {
		t.Fatalf("kubectl %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

// client runs e2eclient in the client pod, inside the mesh.
func client(t *testing.T, args ...string) string {
	t.Helper()
	return strings.TrimSpace(kubectl(t, append([]string{"-n", "e2e", "exec", "deploy/e2e-client", "--", "e2eclient"}, args...)...))
}

type counts struct {
	Sent     int            `json:"sent"`
	Status   map[string]int `json:"status"`
	FirstErr string         `json:"first_error"`
}

func call(t *testing.T, token string, extra ...string) counts {
	t.Helper()
	args := append([]string{"get", "-url", app}, extra...)
	if token != "" {
		args = append(args, "-token", token)
	}
	var c counts
	out := client(t, args...)
	if err := json.Unmarshal([]byte(out), &c); err != nil {
		t.Fatalf("e2eclient: %v: %s", err, out)
	}
	return c
}

func status(t *testing.T, token string) string {
	t.Helper()
	for code := range call(t, token).Status {
		return code
	}
	return ""
}

func waitFor(t *testing.T, what string, limit time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for %s", limit, what)
		}
		time.Sleep(2 * time.Second)
	}
}

// guardCoverage reads /coverage from one guard through kubectl port-forward.
func guardCoverage(t *testing.T) *coverage.Report {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cmd := exec.CommandContext(ctx, "kubectl", "--context", env(t, "E2E_KUBE_CONTEXT"), "-n", "pquantproxy", //nolint:gosec // fixed test command
		"port-forward", "svc/pquantproxy-guard", "19190:9090")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); _ = cmd.Wait() }()
	sc := bufio.NewScanner(stdout)
	if !sc.Scan() { // "Forwarding from 127.0.0.1:19190 -> 9090"
		t.Fatal("port-forward did not start")
	}
	r, err := coverage.Fetch(t.Context(), "http://127.0.0.1:19190", nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestEndToEnd(t *testing.T) {
	root := env(t, "E2E_ROOT")
	wrapped := client(t, "token", "-url", edgeToken, "-ca", "/trust/ca.pem")
	if !strings.HasPrefix(wrapped, "pqw2.") {
		t.Fatalf("the edge did not wrap the token: %.20s", wrapped)
	}
	unsigned := client(t, "token", "-url", idpToken)

	// Monitor mode: both pass, the unsigned one is only logged.
	if s := status(t, wrapped); s != "200" {
		t.Fatalf("wrapped token: %s", s)
	}
	if s := status(t, unsigned); s != "200" {
		t.Fatalf("unsigned token in monitor mode: %s", s)
	}

	// Delete one guard while requests flow: none may fail.
	done := make(chan counts, 1)
	go func() { done <- call(t, wrapped, "-for", "30s") }()
	time.Sleep(5 * time.Second)
	pod := strings.Fields(kubectl(t, "-n", "pquantproxy", "get", "pods", "-l", "app.kubernetes.io/component=guard", "-o", "name"))
	if len(pod) < 3 {
		t.Fatalf("want 3 guard pods, got %v", pod)
	}
	kubectl(t, "-n", "pquantproxy", "delete", pod[0], "--wait=false")
	res := <-done
	if res.Status["200"] != res.Sent {
		t.Fatalf("requests failed while a guard pod was deleted: %+v", res)
	}
	t.Logf("%d requests during the guard restart, all 200", res.Sent)

	// Switch to enforce with helm upgrade; the guards reload the ConfigMap.
	out, err := run(t, env(t, "E2E_HELM"), "--kube-context", env(t, "E2E_KUBE_CONTEXT"), "-n", "pquantproxy", "upgrade", "pquantproxy",
		filepath.Join(root, "charts", "pquantproxy"), "--reuse-values", "--set", "policy.default.mode=enforce", "--wait")
	if err != nil {
		t.Fatalf("helm upgrade: %v\n%s", err, out)
	}
	// Kubernetes updates the mounted ConfigMap in each pod on its own
	// schedule (often a minute or more), so the guards switch one by one.
	// Wait until a burst spread across all of them is refused every time.
	switched := time.Now()
	waitFor(t, "every guard to enforce", 4*time.Minute, func() bool {
		res := call(t, unsigned, "-for", "3s")
		return res.Sent > 0 && res.Status["401"] == res.Sent
	})
	t.Logf("all guards enforced %s after helm upgrade returned", time.Since(switched).Round(time.Second))
	if s := status(t, wrapped); s != "200" {
		t.Fatalf("wrapped token after enforce: %s", s)
	}
	// Every guard enforces: a burst of unsigned requests, spread across the
	// three pods by the mesh, is refused every time. This also gives each
	// pod denials to count, since port-forward below reads one pod only.
	if res := call(t, unsigned, "-for", "5s"); res.Status["401"] != res.Sent || res.Sent == 0 {
		t.Fatalf("unsigned requests after enforce: %+v", res)
	}

	// pquantproxy coverage shows the change: denials for demo now.
	var denied, pq int64
	for _, row := range guardCoverage(t).Windows[coverage.WindowStart] {
		if row.IDP != "demo" {
			continue
		}
		pq += row.AllowedPQ
		for _, n := range row.Denied {
			denied += n
		}
	}
	if denied == 0 || pq == 0 {
		t.Fatalf("coverage for demo: %d allowed with a post-quantum signature, %d denied", pq, denied)
	}
	fmt.Printf("coverage: %d post-quantum, %d denied after enforce\n", pq, denied)
}

// TestEnvoyGateway is the optional step 5 of PLAN Task 9.3. With
// E2E_ENVOY_GATEWAY=1, scripts/e2e.sh also installs Envoy Gateway, a
// Gateway and an HTTPRoute to echo-eg (outside the mesh), and gives the
// chart a policy with targetRefs. It runs after TestEndToEnd switched to
// enforce, so requests through the gateway must be checked by the guards.
func TestEnvoyGateway(t *testing.T) {
	if os.Getenv("E2E_ENVOY_GATEWAY") != "1" {
		t.Skip("set E2E_ENVOY_GATEWAY=1 to run the Envoy Gateway variant")
	}
	out := kubectl(t, "get", "securitypolicies.gateway.envoyproxy.io", "-A", "-o", "name")
	if !strings.Contains(out, "pquantproxy-echo-eg") {
		t.Fatalf("no pquantproxy SecurityPolicy rendered by the chart: %s", out)
	}
	// The chart must not also give the Envoy Gateway-only entry an Istio policy.
	if out := kubectl(t, "get", "authorizationpolicies.security.istio.io", "-A", "-o", "name"); strings.Contains(out, "echo-eg") {
		t.Fatalf("Envoy Gateway-only policy echo-eg also got an Istio AuthorizationPolicy: %s", out)
	}

	var svc string
	waitFor(t, "the Envoy Gateway proxy Service", 3*time.Minute, func() bool {
		svc = strings.TrimSpace(kubectl(t, "-n", "envoy-gateway-system", "get", "svc", "-o", "name",
			"-l", "gateway.envoyproxy.io/owning-gateway-name=eg,gateway.envoyproxy.io/owning-gateway-namespace=e2e-eg"))
		return svc != ""
	})
	url := "http://" + strings.TrimPrefix(svc, "service/") + ".envoy-gateway-system.svc.cluster.local:8080/orders"
	via := func(token string, extra ...string) counts {
		t.Helper()
		args := append([]string{"get", "-url", url}, extra...)
		if token != "" {
			args = append(args, "-token", token)
		}
		var c counts
		out := client(t, args...)
		if err := json.Unmarshal([]byte(out), &c); err != nil {
			t.Fatalf("e2eclient: %v: %s", err, out)
		}
		return c
	}

	wrapped := client(t, "token", "-url", edgeToken, "-ca", "/trust/ca.pem")
	unsigned := client(t, "token", "-url", idpToken)
	// The gateway, route and SecurityPolicy take a little while to be
	// programmed; until then the gateway answers 404 or 503.
	waitFor(t, "Envoy Gateway to refuse an unsigned token", 3*time.Minute, func() bool {
		return via(unsigned).Status["401"] == 1
	})
	if res := via(wrapped, "-for", "5s"); res.Sent == 0 || res.Status["200"] != res.Sent {
		t.Fatalf("countersigned token through Envoy Gateway: %+v", res)
	}
	if res := via(unsigned, "-for", "3s"); res.Sent == 0 || res.Status["401"] != res.Sent {
		t.Fatalf("unsigned token through Envoy Gateway: %+v", res)
	}
	// A request with no token is not a login: the guard lets it through
	// untouched and the app applies its own rules (DECISIONS.md, "Requests
	// that carry nothing to check").
	if res := via(""); res.Status["200"] != 1 {
		t.Fatalf("no token through Envoy Gateway: %+v", res)
	}
	t.Logf("Envoy Gateway: countersigned tokens get 200, unsigned tokens 401, requests with no token reach the app")
}

// TestGuardSidecar runs the guard as a sidecar (chart value sidecar.enabled):
// scripts/e2e.sh applies test/e2e/sidecar.yaml, an app in e2e-sc whose pod
// has the guard in front of an app listening on 127.0.0.1 only. It runs
// after TestEndToEnd switched to enforce with helm upgrade, so it also
// checks that the mode change reached the sidecar's ConfigMap.
func TestGuardSidecar(t *testing.T) {
	const url = "https://echo-sc.e2e-sc.svc.cluster.local:8443/orders"
	via := func(token string, extra ...string) counts {
		t.Helper()
		args := append([]string{"get", "-url", url, "-ca", "/trust/ca.pem"}, extra...)
		if token != "" {
			args = append(args, "-token", token)
		}
		var c counts
		out := client(t, args...)
		if err := json.Unmarshal([]byte(out), &c); err != nil {
			t.Fatalf("e2eclient: %v: %s", err, out)
		}
		return c
	}
	wrapped := client(t, "token", "-url", edgeToken, "-ca", "/trust/ca.pem")
	unsigned := client(t, "token", "-url", idpToken)
	// The sidecar reloads its ConfigMap like the shared guards do.
	waitFor(t, "the guard sidecar to enforce", 4*time.Minute, func() bool {
		return via(unsigned).Status["401"] == 1
	})
	if res := via(wrapped, "-for", "5s"); res.Sent == 0 || res.Status["200"] != res.Sent {
		t.Fatalf("countersigned token through the guard sidecar: %+v", res)
	}
	if res := via(unsigned, "-for", "3s"); res.Sent == 0 || res.Status["401"] != res.Sent {
		t.Fatalf("unsigned token through the guard sidecar: %+v", res)
	}
	t.Logf("guard sidecar: countersigned tokens get 200, unsigned tokens 401")
}

func TestEdgeSidecar(t *testing.T) {
	const base = "https://idp-es.e2e-es.svc.cluster.local:8443"
	// The key set the edge sidecar publishes, signed by the root.
	var ks counts
	if out := client(t, "get", "-url", base+"/.well-known/pquantproxy/keyset", "-ca", "/trust/ca.pem"); json.Unmarshal([]byte(out), &ks) != nil || ks.Status["200"] != 1 {
		t.Fatalf("key set from the edge sidecar: %s", out)
	}
	// A token from the IdP in the same pod, through the edge sidecar.
	wrapped := client(t, "token", "-url", base+"/oauth/token", "-ca", "/trust/ca.pem")
	unsigned := client(t, "token", "-url", idpToken)
	// The shared guards enforce by now (TestEndToEnd); check, so a 200 below means something.
	waitFor(t, "the shared guards to enforce", 4*time.Minute, func() bool { return status(t, unsigned) == "401" })
	if res := call(t, wrapped, "-for", "5s"); res.Sent == 0 || res.Status["200"] != res.Sent {
		t.Fatalf("token countersigned by the edge sidecar, through the guards: %+v", res)
	}
	t.Logf("edge sidecar: it publishes a signed key set, and the guards accept the tokens it countersigns (unsigned tokens get 401)")
}
