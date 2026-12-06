// Command echo-api is the app behind the guards in the integration stack.
// It answers every request with JSON describing what it received, so tests
// can see exactly what got through a guard or gateway:
//
//   - method, path and every header (names in lower case);
//   - for form posts, the field names, and for SAMLResponse the NameID;
//   - POST /scim/v2/Users answers 201, like a SCIM server.
//
// It also serves /keyset for the root-pinning test: normally a copy of the
// edge's key set, and after POST /keyset/rogue the same keys re-signed by a
// root the guards do not trust (POST /keyset/good switches back).
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/keys/local"
	"github.com/sullom101/pquantproxy/internal/keyset"
)

// Echo is what the app answers.
type Echo struct {
	Method     string            `json:"method"`
	Path       string            `json:"path"`
	Headers    map[string]string `json:"headers"`
	FormFields []string          `json:"form_fields,omitempty"`
	NameID     string            `json:"name_id,omitempty"`
}

type app struct {
	keysetURL string
	client    *http.Client
	rogue     keys.Signer // nil: /keyset/rogue is refused
	bad       atomic.Bool
}

func main() {
	listen := flag.String("listen", ":8080", "listen address")
	keysetURL := flag.String("keyset-url", "", "the edge's key set URL, copied at /keyset")
	ca := flag.String("ca", "", "CA bundle for the edge")
	rogue := flag.String("rogue-root", "", "key folder of a root the guards do not trust")
	tlsListen := flag.String("tls-listen", "", "also serve HTTPS here (guards fetch /keyset only over HTTPS)")
	cert := flag.String("cert", "", "certificate (PEM) for -tls-listen")
	keyFile := flag.String("key", "", "private key (PEM) for -tls-listen")
	flag.Parse()
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	a := &app{keysetURL: *keysetURL, client: &http.Client{Timeout: 5 * time.Second}}
	if *ca != "" {
		pem, err := os.ReadFile(*ca)
		if err != nil {
			log.Error("ca", "err", err)
			os.Exit(1)
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(pem)
		a.client.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}}
	}
	if *rogue != "" {
		st, err := local.Load(*rogue)
		if err == nil {
			a.rogue, err = st.Signer()
		}
		if err != nil {
			log.Error("rogue root", "err", err)
			os.Exit(1)
		}
	}
	srv := &http.Server{Addr: *listen, Handler: a.handler(), ReadHeaderTimeout: 10 * time.Second}
	if *tlsListen != "" {
		tsrv := &http.Server{Addr: *tlsListen, Handler: a.handler(), ReadHeaderTimeout: 10 * time.Second}
		go func() {
			log.Info("echo-api listening (TLS)", "addr", *tlsListen)
			if err := tsrv.ListenAndServeTLS(*cert, *keyFile); err != nil {
				log.Error("TLS listener stopped", "err", err)
				os.Exit(1)
			}
		}()
	}
	log.Info("echo-api listening", "addr", *listen)
	if err := srv.ListenAndServe(); err != nil {
		log.Error("stopped", "err", err)
		os.Exit(1)
	}
}

func (a *app) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /keyset", a.serveKeyset)
	mux.HandleFunc("POST /keyset/rogue", func(w http.ResponseWriter, _ *http.Request) {
		if a.rogue == nil {
			http.Error(w, "no rogue root configured", http.StatusNotFound)
			return
		}
		a.bad.Store(true)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /keyset/good", func(w http.ResponseWriter, _ *http.Request) {
		a.bad.Store(false)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/", echo)
	return mux
}

func echo(w http.ResponseWriter, r *http.Request) {
	e := Echo{Method: r.Method, Path: r.URL.Path, Headers: map[string]string{}}
	for k, v := range r.Header {
		e.Headers[strings.ToLower(k)] = strings.Join(v, ", ")
	}
	if r.Method == http.MethodPost && strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		for k := range r.PostForm {
			e.FormFields = append(e.FormFields, k)
		}
		slices.Sort(e.FormFields)
		if s := r.PostForm.Get("SAMLResponse"); s != "" {
			e.NameID = nameID(s)
		}
	}
	status := http.StatusOK
	if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/scim/v2/Users") {
		status = http.StatusCreated
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(e)
}

// nameID returns the NameID of a base64-encoded SAML response, or "".
func nameID(b64 string) string {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return ""
	}
	d := xml.NewDecoder(bytes.NewReader(raw)) //nolint:gosec // test app: a size-limited SAML response from the test IdP, read for its NameID only
	for {
		tok, err := d.Token()
		if err != nil {
			return ""
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "NameID" {
			var v string
			if err := d.DecodeElement(&v, &se); err != nil {
				return ""
			}
			return strings.TrimSpace(v)
		}
	}
}

func (a *app) serveKeyset(w http.ResponseWriter, r *http.Request) {
	raw, err := a.fetch(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	if a.bad.Load() {
		if raw, err = a.resign(r.Context(), raw); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(raw)
}

func (a *app) fetch(ctx context.Context) ([]byte, error) {
	if a.keysetURL == "" {
		return nil, errors.New("no -keyset-url")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.keysetURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s", a.keysetURL, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, keyset.MaxSize))
}

// resign keeps the edge's keys, raises seq so a guard would take it, and
// replaces every signature with one by the rogue root.
func (a *app) resign(ctx context.Context, raw []byte) ([]byte, error) {
	s, err := keyset.Parse(raw, true)
	if err != nil {
		return nil, err
	}
	p := s.Payload
	p.Seq += 1000
	out, err := keyset.Build(p)
	if err != nil {
		return nil, err
	}
	return keyset.AddSignature(ctx, out, a.rogue)
}
