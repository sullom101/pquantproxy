package extauthz

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	"github.com/sullom101/pquantproxy/internal/config"
	"github.com/sullom101/pquantproxy/internal/countersign"
	"github.com/sullom101/pquantproxy/internal/decision"
	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/policy"
	"github.com/sullom101/pquantproxy/internal/proxy"
	"github.com/sullom101/pquantproxy/internal/selfsigned"
)

type routes map[string]proxy.AuthzRoute // by path prefix, any host

func (r routes) MatchAuthz(_, path string) (proxy.AuthzRoute, bool) {
	for p, rt := range r {
		if strings.HasPrefix(path, p) {
			return rt, true
		}
	}
	return proxy.AuthzRoute{}, false
}

type fixture struct {
	client authv3.AuthorizationClient
	health healthpb.HealthClient
	srv    *Server
	signer *keys.SoftSigner
	got    chan decision.Decision
}

func newFixture(t *testing.T, o Options) *fixture {
	t.Helper()
	priv, _ := keys.GeneratePrivate(keys.MLDSA44)
	signer, err := keys.NewSoftSigner(keys.MLDSA44, priv, keys.BackendLocal)
	if err != nil {
		t.Fatal(err)
	}
	set, _ := keys.NewSet(signer.Public())
	f := &fixture{signer: signer, got: make(chan decision.Decision, 16)}
	both := []string{config.AcceptCountersig, config.AcceptNative}
	mk := func(mode string) *proxy.Guard {
		return proxy.NewGuardCore(proxy.GuardOptions{
			Verifier: set, FormFields: []string{"SAMLResponse"},
			Policy:     policy.NewFromRules(policy.Rule{Name: mode, Mode: mode, Accept: both}),
			OnDecision: func(d decision.Decision) { f.got <- d },
		})
	}
	r := routes{
		"/enforce": {Name: "enforce", Guard: mk(config.ModeEnforce)},
		"/monitor": {Name: "monitor", Guard: mk(config.ModeMonitor)},
		"/off":     {Name: "off", Guard: mk(config.ModeOff)},
	}
	o.Router = func() Router { return r }
	f.srv = New(o)
	f.srv.SetReady(true)
	g, err := f.srv.NewGRPC(nil)
	if err != nil {
		t.Fatal(err)
	}
	ln := bufconn.Listen(1 << 20)
	go func() { _ = g.Serve(ln) }()
	t.Cleanup(g.Stop)
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return ln.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	f.client, f.health = authv3.NewAuthorizationClient(conn), healthpb.NewHealthClient(conn)
	return f
}

func (f *fixture) wrapped(t *testing.T, tok string) string {
	t.Helper()
	now := time.Now()
	cs, err := countersign.Sign(context.Background(), f.signer, []byte(tok), countersign.Claims{Use: countersign.UseAccessToken, IDP: "idp", IAT: now.Unix(), Exp: now.Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	return countersign.Wrap([]byte(tok), cs)
}

func check(t *testing.T, f *fixture, method, path string, headers map[string]string, body []byte) *authv3.CheckResponse {
	t.Helper()
	resp, err := f.client.Check(context.Background(), &authv3.CheckRequest{Attributes: &authv3.AttributeContext{Request: &authv3.AttributeContext_Request{
		Http: &authv3.AttributeContext_HttpRequest{Id: "envoy-1", Method: method, Host: "api.example:443", Path: path, Headers: headers, RawBody: body},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func okHeaders(r *authv3.CheckResponse) map[string]string {
	m := map[string]string{}
	for _, h := range r.GetOkResponse().GetHeaders() {
		if h.GetAppendAction() != corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD {
			m["bad-append"] = "1"
		}
		m[h.GetHeader().GetKey()] = h.GetHeader().GetValue()
	}
	return m
}

func TestAllowSwapsToken(t *testing.T) {
	f := newFixture(t, Options{TLSGroupHeader: true})
	r := check(t, f, "GET", "/enforce/orders?x=1", map[string]string{"authorization": "Bearer " + f.wrapped(t, "orig-token"), "x-pq-tls-group": "X25519MLKEM768", "pq-verified-kid": "spoofed"}, nil)
	if r.GetStatus().GetCode() != int32(codes.OK) {
		t.Fatalf("%v", r)
	}
	h := okHeaders(r)
	if h["authorization"] != "Bearer orig-token" || h["pq-verified-kid"] != f.signer.KID() || h["pq-verified-by"] != "countersig" || h["pq-idp"] != "idp" || h["bad-append"] != "" {
		t.Fatalf("%v", h)
	}
	if !strings.Contains(strings.Join(r.GetOkResponse().GetHeadersToRemove(), ","), "pq-countersig") {
		t.Fatal(r.GetOkResponse().GetHeadersToRemove())
	}
	// Envoy removes after it sets: a header in both lists would arrive empty.
	for _, rm := range r.GetOkResponse().GetHeadersToRemove() {
		if _, set := h[rm]; set {
			t.Fatalf("%s is both set and removed; Envoy would drop it", rm)
		}
	}
	if md := r.GetDynamicMetadata().AsMap(); md["pquantproxy.idp"] != "idp" || md["pquantproxy.reason"] != "ok_countersig" {
		t.Fatal(md)
	}
	d := <-f.got
	if d.Front != decision.FrontGRPC || d.TLSGroup != "X25519MLKEM768" || d.RequestID != "envoy-1" || d.Route != "enforce" {
		t.Fatalf("%+v", d)
	}
}

func TestDeny(t *testing.T) {
	f := newFixture(t, Options{})
	r := check(t, f, "GET", "/enforce", map[string]string{"authorization": "Bearer classical"}, nil)
	den := r.GetDeniedResponse()
	if r.GetStatus().GetCode() != int32(codes.Unauthenticated) || den.GetStatus().GetCode() != 401 {
		t.Fatalf("%v", r)
	}
	var b decision.DenyBody
	if err := json.Unmarshal([]byte(den.GetBody()), &b); err != nil || b.Reason != decision.Missing || b.RequestID != "envoy-1" {
		t.Fatalf("%v %s", err, den.GetBody())
	}
	hs := map[string]string{}
	for _, h := range den.GetHeaders() {
		hs[h.GetHeader().GetKey()] = h.GetHeader().GetValue()
	}
	if hs["www-authenticate"] != `Bearer error="invalid_token", error_description="pq signature missing"` || hs["content-type"] != "application/json" {
		t.Fatal(hs)
	}
	if d := <-f.got; d.TLSGroup != "" { // header not trusted unless configured
		t.Fatalf("%+v", d)
	}
	// No route: fail closed with 403.
	r = check(t, f, "GET", "/elsewhere", map[string]string{"authorization": "Bearer x"}, nil)
	if r.GetDeniedResponse().GetStatus().GetCode() != 403 || r.GetStatus().GetCode() != int32(codes.PermissionDenied) {
		t.Fatalf("%v", r)
	}
}

func TestMonitorOffAndNothingToCheck(t *testing.T) {
	f := newFixture(t, Options{})
	r := check(t, f, "GET", "/monitor", map[string]string{"authorization": "Bearer classical"}, nil)
	if h := okHeaders(r); r.GetStatus().GetCode() != 0 || h["pq-monitor-reason"] != "missing" || h["authorization"] != "" {
		t.Fatalf("%v", r)
	}
	r = check(t, f, "GET", "/off", map[string]string{"authorization": "Bearer classical"}, nil)
	if len(okHeaders(r)) != 0 || r.GetStatus().GetCode() != 0 || r.GetDynamicMetadata().AsMap()["pquantproxy.decision"] != "off" {
		t.Fatalf("%v", r)
	}
	r = check(t, f, "GET", "/enforce/static.css", nil, nil)
	if r.GetOkResponse() == nil || len(okHeaders(r)) != 0 || len(r.GetOkResponse().GetHeadersToRemove()) == 0 {
		t.Fatalf("%v", r)
	}
}

func TestForms(t *testing.T) {
	f := newFixture(t, Options{MaxRequestBody: 1024})
	saml := base64.StdEncoding.EncodeToString([]byte("<Response/>"))
	body := []byte("SAMLResponse=" + saml)
	form := map[string]string{"content-type": "application/x-www-form-urlencoded"}
	if r := check(t, f, "POST", "/enforce/acs", form, body); r.GetDeniedResponse().GetStatus().GetCode() != 401 {
		t.Fatalf("unsigned form: %v", r)
	}
	big := map[string]string{"content-type": "application/x-www-form-urlencoded", "content-length": "5000"}
	r := check(t, f, "POST", "/enforce/acs", big, body)
	if !strings.Contains(r.GetDeniedResponse().GetBody(), "too_large") || r.GetDeniedResponse().GetStatus().GetCode() != 413 {
		t.Fatalf("oversize: %v", r)
	}
	if r := check(t, f, "POST", "/enforce/acs", form, make([]byte, 2000)); !strings.Contains(r.GetDeniedResponse().GetBody(), "too_large") {
		t.Fatalf("oversize body: %v", r)
	}
}

func TestHealthAndOverload(t *testing.T) {
	f := newFixture(t, Options{MaxInFlight: 1})
	st, err := f.health.Check(context.Background(), &healthpb.HealthCheckRequest{})
	if err != nil || st.GetStatus() != healthpb.HealthCheckResponse_SERVING {
		t.Fatal(err, st)
	}
	f.srv.SetReady(false)
	if st, _ := f.health.Check(context.Background(), &healthpb.HealthCheckRequest{Service: authv3.Authorization_ServiceDesc.ServiceName}); st.GetStatus() != healthpb.HealthCheckResponse_NOT_SERVING {
		t.Fatal(st)
	}
	f.srv.sem <- struct{}{} // the only slot is taken
	_, err = f.client.Check(context.Background(), &authv3.CheckRequest{})
	if status.Code(err) != codes.Unavailable {
		t.Fatal(err)
	}
	<-f.srv.sem
}

func FuzzExtAuthzCheck(f *testing.F) {
	f.Add("GET", "/enforce", "Bearer pqw2.AAAA.BBBB", "", []byte(nil), "")
	f.Add("POST", "/enforce/acs", "", "application/x-www-form-urlencoded", []byte("SAMLResponse=PHg%2B&PQCountersig=x"), "12")
	f.Add("GET", "/monitor?x#y", "Bearer a.b.c", "", []byte(nil), "")
	s := New(Options{MaxRequestBody: 4096})
	priv, _ := keys.GeneratePrivate(keys.MLDSA44)
	signer, _ := keys.NewSoftSigner(keys.MLDSA44, priv, keys.BackendLocal)
	set, _ := keys.NewSet(signer.Public())
	g := proxy.NewGuardCore(proxy.GuardOptions{Verifier: set, FormFields: []string{"SAMLResponse", "wresult"}})
	r := routes{"/": {Name: "all", Guard: g}}
	s.o.Router = func() Router { return r }
	f.Fuzz(func(t *testing.T, method, path, authz, ct string, body []byte, cl string) {
		h := map[string]string{"authorization": authz, "content-type": ct, "content-length": cl}
		resp, err := s.Check(context.Background(), &authv3.CheckRequest{Attributes: &authv3.AttributeContext{Request: &authv3.AttributeContext_Request{
			Http: &authv3.AttributeContext_HttpRequest{Method: method, Path: path, Headers: h, RawBody: body},
		}}})
		if err != nil {
			t.Fatal(err)
		}
		// Nothing an attacker sends without a valid signature is allowed
		// with verified headers.
		for _, hv := range resp.GetOkResponse().GetHeaders() {
			if hv.GetHeader().GetKey() == "pq-verified-kid" {
				t.Fatalf("verified without a signature: %v", resp)
			}
		}
	})
}

func TestServerTLS(t *testing.T) {
	dir := t.TempDir()
	if err := selfsigned.Write(dir, []string{"pquantproxy.test"}); err != nil {
		t.Fatal(err)
	}
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	tc, err := ServerTLS(&config.GRPCTLS{Cert: cert, Key: key, ClientCA: cert})
	if err != nil || tc.ClientAuth != tls.RequireAndVerifyClientCert || tc.MinVersion != tls.VersionTLS13 {
		t.Fatal(err, tc)
	}
	if tc, err := ServerTLS(&config.GRPCTLS{Cert: cert, Key: key}); err != nil || tc.ClientCAs != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(dir, "bad.pem")
	_ = os.WriteFile(bad, []byte("not pem"), 0o600)
	for name, c := range map[string]config.GRPCTLS{
		"no cert":      {Cert: filepath.Join(dir, "none"), Key: key},
		"no client CA": {Cert: cert, Key: key, ClientCA: filepath.Join(dir, "none")},
		"bad CA":       {Cert: cert, Key: key, ClientCA: bad},
	} {
		if _, err := ServerTLS(&c); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	s := New(Options{})
	if g, err := s.NewGRPC(&config.GRPCTLS{Cert: cert, Key: key}); err != nil || g == nil {
		t.Fatal(err)
	}
	if _, err := s.NewGRPC(&config.GRPCTLS{Cert: bad, Key: key}); err == nil {
		t.Fatal("bad certificate accepted")
	}
}

func TestRequestMapping(t *testing.T) {
	s := New(Options{MaxRequestBody: 100})
	h := &authv3.AttributeContext_HttpRequest{
		Method: "POST", Host: "API.Example:8443", Path: "/acs?x=1#f", Body: "SAMLResponse=x",
		HeaderMap: &corev3.HeaderMap{Headers: []*corev3.HeaderValue{
			{Key: "content-type", Value: "application/x-www-form-urlencoded"},
			{Key: "x-raw", RawValue: []byte("raw-value")},
		}},
	}
	gr, host, path := s.toRequest(h)
	if host != "api.example" || path != "/acs" || string(gr.Body) != "SAMLResponse=x" || gr.Header.Get("x-raw") != "raw-value" ||
		gr.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || gr.RequestID != "" {
		t.Fatalf("%+v %s %s", gr, host, path)
	}
	// Envoy sent part of the body.
	h.Headers = map[string]string{"content-length": "50"}
	if gr, _, _ := s.toRequest(h); !gr.BodyTooLarge || gr.Body != nil {
		t.Fatalf("%+v", gr)
	}
	// No router yet (startup): fail closed.
	r, err := s.Check(context.Background(), &authv3.CheckRequest{})
	if err != nil || r.GetDeniedResponse().GetStatus().GetCode() != 403 {
		t.Fatal(err, r)
	}
}
