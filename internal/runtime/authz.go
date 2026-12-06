package runtime

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"reflect"
	"time"

	"google.golang.org/grpc"

	"github.com/sullom101/pquantproxy/internal/authz/extauthz"
	"github.com/sullom101/pquantproxy/internal/authz/forward"
	"github.com/sullom101/pquantproxy/internal/config"
)

// authzServers are the gateway front doors.
type authzServers struct {
	ext    *extauthz.Server
	grpc   *grpc.Server
	grpcLn net.Listener
	http   *http.Server
	httpLn net.Listener
}

// router returns the current routes; reloads swap them.
func (s *Server) router() extauthz.Router { return s.cur.Load().rt }

// openAuthz opens the gateway front-door listeners named in the config.
func (s *Server) openAuthz(cfg *config.Config) (*authzServers, error) {
	a := cfg.Authz
	out := &authzServers{}
	if a == nil {
		return out, nil
	}
	if a.GRPCListen != "" {
		out.ext = extauthz.New(extauthz.Options{
			Router: s.router, MaxRequestBody: int64(a.MaxRequestBody), MaxInFlight: a.MaxInFlight,
			TLSGroupHeader: a.TLSGroupHeader, OnNoRoute: s.record,
		})
		g, err := out.ext.NewGRPC(a.GRPCTLS)
		if err != nil {
			return nil, err
		}
		ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", a.GRPCListen)
		if err != nil {
			return nil, fmt.Errorf("authz.grpc_listen: cannot listen on %s: %w", a.GRPCListen, err)
		}
		out.grpc, out.grpcLn = g, ln
		s.log.Info("ext_authz gRPC listening", "addr", ln.Addr().String(), "mtls", a.GRPCTLS != nil && a.GRPCTLS.ClientCA != "")
	}
	if a.HTTPListen != "" {
		trusted, err := forward.ParsePrefixes(a.TrustedProxies)
		if err != nil {
			out.close()
			return nil, fmt.Errorf("authz.trusted_proxies: %w", err)
		}
		h := forward.Handler(forward.Options{
			Router: func() forward.Router { return s.cur.Load().rt }, TrustedProxies: trusted,
			MaxRequestBody: int64(a.MaxRequestBody), TLSGroupHeader: a.TLSGroupHeader, OnNoRoute: s.record,
		})
		ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", a.HTTPListen)
		if err != nil {
			out.close()
			return nil, fmt.Errorf("authz.http_listen: cannot listen on %s: %w", a.HTTPListen, err)
		}
		out.httpLn = ln
		out.http = &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10}
		s.log.Info("forward-auth listening", "addr", ln.Addr().String(), "path", "/authz")
	}
	return out, nil
}

func (a *authzServers) serve(errs chan<- error) {
	if a.grpc != nil {
		a.ext.SetReady(true)
		go func() {
			if err := a.grpc.Serve(a.grpcLn); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
				errs <- err
			}
		}()
	}
	if a.http != nil {
		go func() {
			if err := a.http.Serve(a.httpLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errs <- err
			}
		}()
	}
}

// drain makes the gRPC health service report NOT_SERVING.
func (a *authzServers) drain() {
	if a.ext != nil {
		a.ext.SetReady(false)
	}
}

func (a *authzServers) shutdown(ctx context.Context) {
	if a.grpc != nil {
		done := make(chan struct{})
		go func() { a.grpc.GracefulStop(); close(done) }()
		select {
		case <-done:
		case <-ctx.Done():
			a.grpc.Stop()
		}
	}
	if a.http != nil {
		_ = a.http.Shutdown(ctx)
	}
}

func (a *authzServers) close() {
	for _, ln := range []net.Listener{a.grpcLn, a.httpLn} {
		if ln != nil {
			_ = ln.Close()
		}
	}
}

func (a *authzServers) addrs(out map[string]string) {
	if a == nil {
		return
	}
	if a.grpcLn != nil {
		out["authz_grpc"] = a.grpcLn.Addr().String()
	}
	if a.httpLn != nil {
		out["authz_http"] = a.httpLn.Addr().String()
	}
}

func sameAuthz(a, b *config.Authz) bool { return reflect.DeepEqual(a, b) }
