// Package vaulttest is a fake Vault HTTP server for tests: token, Kubernetes
// and AppRole login, token renewal, Transit keys (ml-dsa and slh-dsa) and
// KV v2, backed by local keys. Vault Enterprise is not available to CI.
package vaulttest

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/sullom101/pquantproxy/internal/keys"
)

// Fake test credentials. They only work against this fake.
const (
	RootToken = "fake-root-token-for-tests" //nolint:gosec // fake value, works only against this fake
	JWT       = "fake.kubernetes.jwt"
	RoleID    = "fake-role-id"
	SecretID  = "fake-secret-id"
)

// Server is the fake.
type Server struct {
	*httptest.Server
	mu        sync.Mutex
	transit   map[string]*transitKey
	kv        map[string][]map[string]any
	tokens    map[string]bool
	Logins    int
	Renewals  int
	LeaseSecs int  // lease_duration of login tokens
	PEM       bool // serve Transit public keys as PEM (else base64 raw)
	BadSig    bool // corrupt Transit signatures
	FailSign  bool // Transit sign answers 500
}

type transitKey struct {
	typ, paramSet string
	versions      []*keys.SoftSigner
}

// New starts a fake.
func New(t testing.TB) *Server {
	t.Helper()
	s := &Server{transit: map[string]*transitKey{}, kv: map[string][]map[string]any{}, tokens: map[string]bool{RootToken: true}, LeaseSecs: 3600}
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.Close)
	return s
}

// AddTransitKey creates (or rotates) a Transit key of alg.
func (s *Server) AddTransitKey(t testing.TB, name string, alg keys.Algorithm) *keys.SoftSigner {
	t.Helper()
	priv, err := keys.GeneratePrivate(alg)
	if err != nil {
		t.Fatal(err)
	}
	sg, err := keys.NewSoftSigner(alg, priv, keys.BackendLocal)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.transit[name]
	if k == nil {
		k = &transitKey{typ: "ml-dsa"}
		if alg.IsSLHDSA() {
			k.typ = strings.ToLower(string(alg))
		} else {
			k.paramSet = strings.TrimPrefix(string(alg), "ML-DSA-")
		}
		s.transit[name] = k
	}
	k.versions = append(k.versions, sg)
	return sg
}

// SetTransitType overrides a key's type and parameter set.
func (s *Server) SetTransitType(name, typ, paramSet string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.transit[name].typ, s.transit[name].paramSet = typ, paramSet
}

// KVVersions returns how many versions a KV path has.
func (s *Server) KVVersions(path string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.kv[path])
}

// PutKV writes a raw KV version.
func (s *Server) PutKV(path string, data map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.kv[path] = append(s.kv[path], data)
}

func write(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	write(w, code, map[string]any{"errors": []string{msg}})
}

func (s *Server) login(w http.ResponseWriter) {
	s.Logins++
	tok := fmt.Sprintf("fake-token-%d", s.Logins)
	s.tokens[tok] = true
	write(w, 200, map[string]any{"auth": map[string]any{"client_token": tok, "lease_duration": s.LeaseSecs, "renewable": true}})
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var in map[string]any
	_ = json.NewDecoder(r.Body).Decode(&in)
	p := r.URL.Path
	switch p {
	case "/v1/auth/kubernetes/login":
		if in["jwt"] != JWT || in["role"] == "" {
			fail(w, 400, "invalid jwt")
			return
		}
		s.login(w)
		return
	case "/v1/auth/approle/login":
		if in["role_id"] != RoleID || in["secret_id"] != SecretID {
			fail(w, 400, "invalid role or secret id")
			return
		}
		s.login(w)
		return
	}
	tok := r.Header.Get("X-Vault-Token")
	if !s.tokens[tok] {
		fail(w, 403, "permission denied")
		return
	}
	switch {
	case p == "/v1/auth/token/renew-self":
		s.Renewals++
		write(w, 200, map[string]any{"auth": map[string]any{"client_token": tok, "lease_duration": s.LeaseSecs, "renewable": true}})
	case strings.HasPrefix(p, "/v1/transit/keys/"):
		k := s.transit[strings.TrimPrefix(p, "/v1/transit/keys/")]
		if k == nil {
			fail(w, 404, "no such key")
			return
		}
		ks := map[string]any{}
		for i, v := range k.versions {
			pub := base64.StdEncoding.EncodeToString(v.Public().Raw)
			if s.PEM {
				der, _ := keys.MarshalSPKI(v.Algorithm(), v.Public().Raw)
				pub = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
			}
			ks[strconv.Itoa(i+1)] = map[string]any{"public_key": pub}
		}
		write(w, 200, map[string]any{"data": map[string]any{"type": k.typ, "parameter_set": k.paramSet, "latest_version": len(k.versions), "keys": ks}})
	case strings.HasPrefix(p, "/v1/transit/sign/"):
		k := s.transit[strings.TrimPrefix(p, "/v1/transit/sign/")]
		if k == nil || s.FailSign {
			fail(w, 500, "sign failed")
			return
		}
		ver := len(k.versions)
		if f, ok := in["key_version"].(float64); ok {
			ver = int(f)
		}
		if ver < 1 || ver > len(k.versions) {
			fail(w, 400, "bad key_version")
			return
		}
		msg, err := base64.StdEncoding.DecodeString(fmt.Sprint(in["input"]))
		if err != nil {
			fail(w, 400, "input is not base64")
			return
		}
		sig, _ := k.versions[ver-1].Sign(r.Context(), msg)
		if s.BadSig {
			sig[5] ^= 1
		}
		write(w, 200, map[string]any{"data": map[string]any{"signature": fmt.Sprintf("vault:v%d:%s", ver, base64.StdEncoding.EncodeToString(sig))}})
	case strings.HasPrefix(p, "/v1/secret/data/"):
		path := strings.TrimPrefix(p, "/v1/secret/data/")
		if r.Method == http.MethodPost {
			d, _ := in["data"].(map[string]any)
			s.kv[path] = append(s.kv[path], d)
			write(w, 200, map[string]any{"data": map[string]any{"version": len(s.kv[path])}})
			return
		}
		vs := s.kv[path]
		if len(vs) == 0 {
			fail(w, 404, "no secret")
			return
		}
		write(w, 200, map[string]any{"data": map[string]any{"data": vs[len(vs)-1], "metadata": map[string]any{"version": len(vs)}}})
	default:
		fail(w, 404, "unknown path "+p)
	}
}
