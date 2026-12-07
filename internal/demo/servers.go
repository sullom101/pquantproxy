package demo

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"html"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/sullom101/pquantproxy/internal/jose"
	"github.com/sullom101/pquantproxy/internal/keys"
)

// IDP is a minimal OAuth 2.0 client-credentials token endpoint that signs
// RS256 access and ID tokens, like a legacy identity provider.
type IDP struct {
	Key    *rsa.PrivateKey
	Issuer string
	Now    func() time.Time
	// Native, if set, signs access tokens with ML-DSA (RFC 9964) instead
	// of RS256 and publishes an AKP JWKS through OIDC discovery, like an
	// IdP with native post-quantum support.
	Native keys.Signer
}

// Handler serves the token endpoint, the SAML login page and the public key.
func (p *IDP) Handler() http.Handler {
	if p.Now == nil {
		p.Now = time.Now
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /oauth/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil || r.PostForm.Get("grant_type") != "client_credentials" {
			http.Error(w, `{"error":"unsupported_grant_type"}`, http.StatusBadRequest)
			return
		}
		client := r.PostForm.Get("client_id")
		if client == "" {
			client = "demo-client"
		}
		now := p.Now()
		base := map[string]any{"iss": p.Issuer, "sub": client, "iat": now.Unix(), "exp": now.Add(15 * time.Minute).Unix()}
		at := clone(base)
		at["aud"], at["scope"] = "orders-api", "orders:read"
		it := clone(base)
		it["aud"], it["name"] = client, "Demo Client"
		access, _ := SignRS256(p.Key, "legacy-rsa-1", at)
		if p.Native != nil {
			access, _ = SignNative(r.Context(), p.Native, at)
		}
		id, _ := SignRS256(p.Key, "legacy-rsa-1", it)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": access, "id_token": id, "token_type": "Bearer", "expires_in": 900,
		})
	})
	// SAML single sign-on: answers with the usual auto-submitting form
	// that makes the browser POST the response to the service provider.
	mux.HandleFunc("GET /saml/sso", func(w http.ResponseWriter, r *http.Request) {
		acs := r.URL.Query().Get("acs")
		if acs == "" {
			http.Error(w, "missing acs", http.StatusBadRequest)
			return
		}
		resp := NewSAMLResponse(p.Key, p.Issuer, "alice@example.com", p.Now())
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, `<!doctype html><html><body onload="document.forms[0].submit()">
<form method="post" action="%s">
<input type="hidden" name="SAMLResponse" value="%s"/>
<input type="hidden" name="RelayState" value="%s"/>
<noscript><button>Continue</button></noscript>
</form></body></html>`, html.EscapeString(acs), resp, html.EscapeString(r.URL.Query().Get("RelayState")))
	})
	// OIDC discovery, so pquantproxy scan works against the demo.
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		scheme := "http://"
		if r.TLS != nil {
			scheme = "https://"
		}
		alg := "RS256"
		if p.Native != nil {
			alg = string(p.Native.Algorithm())
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": p.Issuer, "jwks_uri": scheme + r.Host + "/jwks.json",
			"token_endpoint":                        scheme + r.Host + "/oauth/token",
			"id_token_signing_alg_values_supported": []string{alg},
		})
	})
	mux.HandleFunc("GET /jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if p.Native != nil {
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []jose.JWK{jose.FromPublicKey(p.Native.Public())}})
			return
		}
		pub := p.Key.PublicKey
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "legacy-rsa-1",
			"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("GET /pubkey.pem", func(w http.ResponseWriter, _ *http.Request) {
		der, _ := x509.MarshalPKIXPublicKey(&p.Key.PublicKey)
		_ = pem.Encode(w, &pem.Block{Type: "PUBLIC KEY", Bytes: der})
	})
	return mux
}

// API is a legacy app: it checks RS256 bearer tokens, accepts SAML logins
// at /saml/acs, and exposes a SCIM user endpoint protected by a static
// bearer token. It knows nothing about post-quantum cryptography.
type API struct {
	IDPKey *rsa.PublicKey
	// NativeKey, if set, is the ML-DSA key of an IdP that signs tokens
	// itself; tokens it signed are accepted too.
	NativeKey *keys.PublicKey
	SCIMToken string
	Now       func() time.Time

	mu    sync.Mutex
	users []map[string]any
}

// Handler serves the protected API, the SAML ACS and the SCIM endpoint.
func (a *API) Handler() http.Handler {
	if a.Now == nil {
		a.Now = time.Now
	}
	mux := http.NewServeMux()
	pq := func(r *http.Request) map[string]any {
		return map[string]any{
			"pq_verified":    r.Header.Get("PQ-Verified-KID") != "",
			"pq_kid":         r.Header.Get("PQ-Verified-KID"),
			"client_tls_kex": r.Header.Get("PQ-TLS-Group"),
		}
	}
	reply := func(w http.ResponseWriter, code int, m map[string]any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(m)
	}
	// SAML assertion consumer service.
	mux.HandleFunc("POST /saml/acs", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		sub, err := VerifySAMLResponse(a.IDPKey, r.PostForm.Get("SAMLResponse"), a.Now())
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		out := pq(r)
		out["saml_subject"], out["relay_state"] = sub, r.PostForm.Get("RelayState")
		out["extra_fields_seen_by_app"] = len(r.PostForm) - 2
		reply(w, 200, out)
	})
	// SCIM 2.0 users, with the static bearer token provisioning tools use.
	mux.HandleFunc("/scim/v2/Users", func(w http.ResponseWriter, r *http.Request) {
		if tok, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); a.SCIMToken == "" || tok != a.SCIMToken {
			http.Error(w, "bad SCIM token", http.StatusUnauthorized)
			return
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		switch r.Method {
		case http.MethodPost:
			var u map[string]any
			if json.NewDecoder(r.Body).Decode(&u) != nil {
				http.Error(w, "bad JSON", http.StatusBadRequest)
				return
			}
			u["id"] = fmt.Sprintf("usr_%03d", len(a.users)+1)
			a.users = append(a.users, u)
			out := pq(r)
			out["id"], out["userName"] = u["id"], u["userName"]
			reply(w, http.StatusCreated, out)
		case http.MethodGet:
			reply(w, 200, map[string]any{"totalResults": len(a.users), "Resources": a.users})
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		tok, ok := strings.CutPrefix(auth, "Bearer ")
		if !ok {
			http.Error(w, "missing bearer token", http.StatusUnauthorized)
			return
		}
		var claims map[string]any
		var err error
		if a.NativeKey != nil && IsNative(tok) {
			claims, err = VerifyNative(*a.NativeKey, tok, a.Now())
		} else {
			claims, err = VerifyRS256(a.IDPKey, tok, a.Now())
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"orders":         []map[string]any{{"id": "ord_1042", "total": "129.00", "currency": "USD"}},
			"subject":        claims["sub"],
			"pq_verified":    r.Header.Get("PQ-Verified-KID") != "",
			"pq_kid":         r.Header.Get("PQ-Verified-KID"),
			"verified_by":    r.Header.Get("PQ-Verified-By"),
			"idp":            r.Header.Get("PQ-IdP"),
			"client_tls_kex": r.Header.Get("PQ-TLS-Group"),
		})
	})
	return mux
}

func clone(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
