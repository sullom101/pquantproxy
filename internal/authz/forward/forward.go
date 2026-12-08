// Package forward answers HTTP forward-auth checks from NGINX
// (auth_request), Traefik (forwardAuth) and Caddy (forward_auth).
//
// What it trusts: the X-Forwarded-* and X-Original-* headers, and only
// from peers in authz.trusted_proxies. Anyone else gets 400.
package forward

import (
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/sullom101/pquantproxy/internal/decision"
	"github.com/sullom101/pquantproxy/internal/proxy"
)

// HeaderPQAuthorization carries the original Authorization value for NGINX
// (auth_request_set $auth $upstream_http_x_pq_authorization).
const HeaderPQAuthorization = "X-PQ-Authorization"

// Router finds the guard route for a request. *proxy.Runtime implements it.
type Router interface {
	MatchAuthz(host, path string) (proxy.AuthzRoute, bool)
}

// Options configures the handler.
type Options struct {
	Router         func() Router
	TrustedProxies []netip.Prefix
	MaxRequestBody int64
	TLSGroupHeader bool
	OnNoRoute      func(decision.Decision)
}

// ParsePrefixes parses CIDR strings; single addresses become /32 or /128.
func ParsePrefixes(cidrs []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, c := range cidrs {
		if !strings.Contains(c, "/") {
			a, err := netip.ParseAddr(c)
			if err != nil {
				return nil, err
			}
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, err
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// original is the request the gateway is asking about.
type original struct {
	method, uri, host string
}

// originalRequest reads the gateway's description of the request, in the
// Traefik and Caddy dialect (X-Forwarded-*) or the NGINX one
// (X-Original-*).
func originalRequest(h http.Header) (original, bool) {
	o := original{h.Get("X-Forwarded-Method"), h.Get("X-Forwarded-Uri"), h.Get("X-Forwarded-Host")}
	if o.uri == "" {
		o = original{h.Get("X-Original-Method"), h.Get("X-Original-Uri"), h.Get("X-Original-Host")}
	}
	if o.uri == "" || !strings.HasPrefix(o.uri, "/") {
		return o, false
	}
	if o.method == "" {
		o.method = http.MethodGet
	}
	return o, true
}

func (o Options) trusted(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, p := range o.TrustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Handler returns the /authz handler.
func Handler(o Options) http.Handler {
	if o.MaxRequestBody <= 0 {
		o.MaxRequestBody = 64 << 10
	}
	if o.OnNoRoute == nil {
		o.OnNoRoute = func(decision.Decision) {}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/authz", func(w http.ResponseWriter, r *http.Request) {
		if !o.trusted(r.RemoteAddr) {
			http.Error(w, "this address is not in authz.trusted_proxies, so its forwarded headers are not trusted", http.StatusBadRequest)
			return
		}
		orig, ok := originalRequest(r.Header)
		if !ok {
			http.Error(w, "the gateway did not say which request to check: send X-Forwarded-Uri (Traefik, Caddy) or X-Original-URI (NGINX)", http.StatusBadRequest)
			return
		}
		u, err := url.ParseRequestURI(orig.uri)
		if err != nil {
			http.Error(w, "X-Forwarded-Uri or X-Original-URI is not a valid path", http.StatusBadRequest)
			return
		}
		host := orig.host
		if host == "" {
			host = r.Host
		}
		if hp, _, err := net.SplitHostPort(host); err == nil {
			host = hp
		}
		host = strings.ToLower(host)
		gr := proxy.GuardRequest{
			Method: orig.method, Host: host, Path: u.Path, Query: u.RawQuery, Header: r.Header, Front: decision.FrontHTTP,
		}
		if o.TLSGroupHeader {
			gr.TLSGroup = r.Header.Get("X-PQ-TLS-Group")
		}
		// Gateways usually send no body; when one does, it can be checked.
		if r.Body != nil && r.ContentLength != 0 {
			b, err := io.ReadAll(io.LimitReader(r.Body, o.MaxRequestBody+1))
			switch {
			case err != nil:
				http.Error(w, "could not read the request body", http.StatusBadRequest)
				return
			case int64(len(b)) > o.MaxRequestBody:
				gr.BodyTooLarge = true
			case len(b) > 0:
				gr.Body = b
			}
		}
		var router Router
		if o.Router != nil {
			router = o.Router()
		}
		var route proxy.AuthzRoute
		found := false
		if router != nil {
			route, found = router.MatchAuthz(host, u.Path)
		}
		if !found {
			d := decision.Decision{Time: time.Now(), RequestID: decision.RequestID(r.Header.Get("X-Request-Id")), Outcome: decision.Deny,
				Reason: decision.IDPForbidden, Front: decision.FrontHTTP, UserMessage: "No pquantproxy route covers this host and path."}
			o.OnNoRoute(d)
			decision.WriteDeny(w, d)
			return
		}
		gr.Route = route.Name
		res := route.Guard.Check(r.Context(), gr)
		if res.Checked && res.Decision.Outcome == decision.Deny {
			decision.WriteDeny(w, res.Decision)
			return
		}
		for k, v := range res.SetHeaders {
			w.Header().Set(k, v)
		}
		if a := res.SetHeaders["Authorization"]; a != "" {
			w.Header().Set(HeaderPQAuthorization, a)
		}
		w.WriteHeader(http.StatusOK)
	})
	return mux
}
