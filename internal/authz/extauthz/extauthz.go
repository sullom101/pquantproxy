// Package extauthz answers Envoy ext_authz v3 checks (also used by Istio
// and other Envoy-based gateways) with the shared guard checks.
//
// What it trusts: Envoy, for the request it describes. The gRPC listener
// should be reachable only from the gateway (bind it to localhost or a
// private network, or require mutual TLS with grpc_tls).
package extauthz

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/sullom101/pquantproxy/internal/config"
	"github.com/sullom101/pquantproxy/internal/decision"
	"github.com/sullom101/pquantproxy/internal/proxy"
)

// TLSGroupHeader is the header a gateway may set to the key exchange group
// the client used. It is trusted only when authz.tls_group_header is set.
const TLSGroupHeader = "x-pq-tls-group"

// MaxMessageSize is the largest check request accepted.
const MaxMessageSize = 4 << 20

// Router finds the guard route for a request. *proxy.Runtime implements it.
type Router interface {
	MatchAuthz(host, path string) (proxy.AuthzRoute, bool)
}

// Options configures the server.
type Options struct {
	Router         func() Router // the current routes (they change on reload)
	MaxRequestBody int64         // larger bodies count as too large to check
	MaxInFlight    int           // default 4096
	TLSGroupHeader bool
	OnNoRoute      func(decision.Decision)
}

// Server is the ext_authz gRPC service.
type Server struct {
	authv3.UnimplementedAuthorizationServer
	o      Options
	sem    chan struct{}
	health *health.Server
}

// New returns a server. Register it with Register or use NewGRPC.
func New(o Options) *Server {
	if o.MaxInFlight <= 0 {
		o.MaxInFlight = 4096
	}
	if o.MaxRequestBody <= 0 {
		o.MaxRequestBody = 64 << 10
	}
	if o.OnNoRoute == nil {
		o.OnNoRoute = func(decision.Decision) {}
	}
	s := &Server{o: o, sem: make(chan struct{}, o.MaxInFlight), health: health.NewServer()}
	s.health.SetServingStatus("", healthpb.HealthCheckResponse_NOT_SERVING)
	s.health.SetServingStatus(authv3.Authorization_ServiceDesc.ServiceName, healthpb.HealthCheckResponse_NOT_SERVING)
	return s
}

// SetReady sets what the gRPC health service reports.
func (s *Server) SetReady(ready bool) {
	st := healthpb.HealthCheckResponse_NOT_SERVING
	if ready {
		st = healthpb.HealthCheckResponse_SERVING
	}
	s.health.SetServingStatus("", st)
	s.health.SetServingStatus(authv3.Authorization_ServiceDesc.ServiceName, st)
}

// NewGRPC returns a gRPC server with the ext_authz and health services,
// message size limit and keepalive settings, and mutual TLS if tlsc is set.
func (s *Server) NewGRPC(tlsc *config.GRPCTLS) (*grpc.Server, error) {
	opts := []grpc.ServerOption{
		grpc.MaxRecvMsgSize(MaxMessageSize),
		grpc.KeepaliveParams(keepalive.ServerParameters{Time: 30 * time.Second, Timeout: 10 * time.Second}),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 10 * time.Second, PermitWithoutStream: true}),
	}
	if tlsc != nil {
		tc, err := ServerTLS(tlsc)
		if err != nil {
			return nil, err
		}
		opts = append(opts, grpc.Creds(credentials.NewTLS(tc)))
	}
	g := grpc.NewServer(opts...)
	authv3.RegisterAuthorizationServer(g, s)
	healthpb.RegisterHealthServer(g, s.health)
	return g, nil
}

// ServerTLS builds the listener's TLS config: TLS 1.3, and client
// certificates required when client_ca is set.
func ServerTLS(c *config.GRPCTLS) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(c.Cert, c.Key)
	if err != nil {
		return nil, fmt.Errorf("authz.grpc_tls: cannot load the certificate: %w", err)
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
	if c.ClientCA != "" {
		pem, err := os.ReadFile(filepath.Clean(c.ClientCA))
		if err != nil {
			return nil, fmt.Errorf("authz.grpc_tls.client_ca: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("authz.grpc_tls.client_ca: no PEM certificates found in the file")
		}
		tc.ClientCAs, tc.ClientAuth = pool, tls.RequireAndVerifyClientCert
	}
	return tc, nil
}

// Check answers one ext_authz request.
func (s *Server) Check(ctx context.Context, req *authv3.CheckRequest) (*authv3.CheckResponse, error) {
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		// Refuse quickly; Envoy applies failure_mode_allow as configured.
		return nil, status.Error(codes.Unavailable, "pquantproxy is handling too many checks at once")
	}
	h := req.GetAttributes().GetRequest().GetHttp()
	gr, host, path := s.toRequest(h)
	var router Router
	if s.o.Router != nil {
		router = s.o.Router()
	}
	var route proxy.AuthzRoute
	ok := false
	if router != nil {
		route, ok = router.MatchAuthz(host, path)
	}
	if !ok {
		// Fail closed: the gateway asked about a request no route covers.
		d := decision.Decision{Time: time.Now(), RequestID: gr.RequestID, Outcome: decision.Deny, Reason: decision.IDPForbidden,
			Front: decision.FrontGRPC, UserMessage: "No pquantproxy route covers this host and path."}
		if d.RequestID == "" {
			d.RequestID = decision.RequestID("")
		}
		s.o.OnNoRoute(d)
		return denied(d), nil
	}
	gr.Route = route.Name
	res := route.Guard.Check(ctx, gr)
	return toResponse(res), nil
}

// toRequest maps Envoy's view of the request to a guard request.
func (s *Server) toRequest(h *authv3.AttributeContext_HttpRequest) (proxy.GuardRequest, string, string) {
	hdr := http.Header{}
	for k, v := range h.GetHeaders() {
		hdr.Set(k, v)
	}
	for _, hv := range h.GetHeaderMap().GetHeaders() {
		v := hv.GetValue()
		if v == "" {
			v = string(hv.GetRawValue())
		}
		hdr.Add(hv.GetKey(), v)
	}
	path, _, _ := strings.Cut(h.GetPath(), "#")
	path, query, _ := strings.Cut(path, "?")
	host := strings.ToLower(h.GetHost())
	if hp, _, err := net.SplitHostPort(host); err == nil {
		host = hp
	}
	gr := proxy.GuardRequest{
		Method: h.GetMethod(), Host: host, Path: path, Query: query, Header: hdr,
		Front: decision.FrontGRPC, RequestID: h.GetId(),
	}
	if gr.RequestID != "" {
		gr.RequestID = decision.RequestID(gr.RequestID)
	}
	if s.o.TLSGroupHeader {
		gr.TLSGroup = hdr.Get(TLSGroupHeader)
	}
	body := h.GetRawBody()
	if len(body) == 0 && h.GetBody() != "" {
		body = []byte(h.GetBody())
	}
	declared, _ := strconv.ParseInt(hdr.Get("Content-Length"), 10, 64)
	switch {
	case int64(len(body)) > s.o.MaxRequestBody, declared > s.o.MaxRequestBody:
		gr.BodyTooLarge = true
	case declared > int64(len(body)):
		gr.BodyTooLarge = true // Envoy sent part of the body (allow_partial_message)
	case len(body) > 0:
		gr.Body = body
	}
	return gr, host, path
}

func header(k, v string) *corev3.HeaderValueOption {
	return &corev3.HeaderValueOption{
		Header:       &corev3.HeaderValue{Key: k, Value: v},
		AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
	}
}

func toResponse(res proxy.GuardResult) *authv3.CheckResponse {
	remove := make([]string, 0, len(res.RemoveHeaders))
	for _, h := range res.RemoveHeaders {
		remove = append(remove, strings.ToLower(h))
	}
	if !res.Checked {
		return &authv3.CheckResponse{
			Status:       &rpcstatus.Status{Code: int32(codes.OK)},
			HttpResponse: &authv3.CheckResponse_OkResponse{OkResponse: &authv3.OkHttpResponse{HeadersToRemove: remove}},
		}
	}
	d := res.Decision
	if d.Outcome == decision.Deny {
		return denied(d)
	}
	var hs []*corev3.HeaderValueOption
	for _, k := range sortedKeys(res.SetHeaders) {
		hs = append(hs, header(strings.ToLower(k), res.SetHeaders[k]))
	}
	// Envoy applies headers_to_remove after the headers it sets, so a
	// header in both lists would reach the app empty. A header we set
	// already overwrites the client's copy (OVERWRITE_IF_EXISTS_OR_ADD).
	remove = slices.DeleteFunc(remove, func(h string) bool {
		return slices.ContainsFunc(hs, func(o *corev3.HeaderValueOption) bool { return o.GetHeader().GetKey() == h })
	})
	md, _ := structpb.NewStruct(map[string]any{
		"pquantproxy.idp": d.IDP, "pquantproxy.reason": string(d.Reason), "pquantproxy.decision": string(d.Outcome), "pquantproxy.rule": d.Rule,
	})
	return &authv3.CheckResponse{
		Status:          &rpcstatus.Status{Code: int32(codes.OK)},
		HttpResponse:    &authv3.CheckResponse_OkResponse{OkResponse: &authv3.OkHttpResponse{Headers: hs, HeadersToRemove: remove}},
		DynamicMetadata: md,
	}
}

func denied(d decision.Decision) *authv3.CheckResponse {
	b, _ := json.Marshal(d.Body())
	var hs []*corev3.HeaderValueOption
	dh := d.DenyHeaders()
	for _, k := range sortedKeys(flatten(dh)) {
		hs = append(hs, header(strings.ToLower(k), dh.Get(k)))
	}
	code := codes.Unauthenticated
	if decision.Status(d.Reason) == http.StatusForbidden {
		code = codes.PermissionDenied
	}
	md, _ := structpb.NewStruct(map[string]any{
		"pquantproxy.idp": d.IDP, "pquantproxy.reason": string(d.Reason), "pquantproxy.decision": string(d.Outcome), "pquantproxy.rule": d.Rule,
	})
	return &authv3.CheckResponse{
		Status: &rpcstatus.Status{Code: int32(code), Message: "pq signature " + string(d.Reason)}, //nolint:gosec // gRPC codes are 0 to 16
		HttpResponse: &authv3.CheckResponse_DeniedResponse{DeniedResponse: &authv3.DeniedHttpResponse{
			Status:  &typev3.HttpStatus{Code: typev3.StatusCode(decision.Status(d.Reason))}, //nolint:gosec // HTTP status codes fit in int32
			Headers: hs,
			Body:    string(b) + "\n",
		}},
		DynamicMetadata: md,
	}
}

func flatten(h http.Header) map[string]string {
	m := map[string]string{}
	for k := range h {
		m[k] = h.Get(k)
	}
	return m
}

func sortedKeys(m map[string]string) []string { return slices.Sorted(maps.Keys(m)) }
