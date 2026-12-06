// Package sim answers like a hosted identity provider, Okta or Auth0,
// closely enough to test pquantproxy's edge and guard against their wire
// shapes: the token paths, the issuer forms (Auth0's ends with a slash), the
// claims, OIDC discovery, the JWKS and, for Okta, an IdP-initiated SAML
// login. It signs with RSA, as both do today. It is a test double: the
// client secret is a fixed demo value and nothing here is for production.
package sim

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
	"time"

	"github.com/sullom101/pquantproxy/internal/demo"
)

// Profile picks which hosted IdP to answer like.
type Profile string

// The profiles.
const (
	Okta  Profile = "okta"
	Auth0 Profile = "auth0"
)

// IDP is one simulated tenant.
type IDP struct {
	Profile Profile
	// Host is the tenant's own host name, for example corp.okta.test. The
	// issuer is built from it, as Okta and Auth0 do.
	Host             string
	Key              *rsa.PrivateKey
	KID              string
	ClientID, Secret string
	// LeakKey serves the RSA private key at /demo/leaked-signing-key. It
	// stands in for an attacker who has broken RSA with a quantum computer.
	// Only the demo turns it on.
	LeakKey bool
	Now     func() time.Time
}

// Issuer is the iss claim the tenant puts in its tokens.
func (p *IDP) Issuer() string {
	if p.Profile == Auth0 {
		return "https://" + p.Host + "/"
	}
	return "https://" + p.Host + "/oauth2/default"
}

// TokenPath is the tenant's token endpoint path.
func (p *IDP) TokenPath() string {
	if p.Profile == Auth0 {
		return "/oauth/token"
	}
	return "/oauth2/default/v1/token"
}

// SAMLEntityID is the Issuer of the tenant's SAML responses (Okta only).
func (p *IDP) SAMLEntityID() string { return "http://www.okta.com/exk1pqdemo" }

func (p *IDP) discoveryPath() string {
	if p.Profile == Auth0 {
		return "/.well-known/openid-configuration"
	}
	return "/oauth2/default/.well-known/openid-configuration"
}

func (p *IDP) jwksPath() string {
	if p.Profile == Auth0 {
		return "/.well-known/jwks.json"
	}
	return "/oauth2/default/v1/keys"
}

// Handler serves the tenant.
func (p *IDP) Handler() http.Handler {
	if p.Now == nil {
		p.Now = time.Now
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+p.discoveryPath(), func(w http.ResponseWriter, _ *http.Request) {
		base := "https://" + p.Host
		writeJSON(w, http.StatusOK, map[string]any{
			"issuer": p.Issuer(), "token_endpoint": base + p.TokenPath(), "jwks_uri": base + p.jwksPath(),
			"grant_types_supported":                 []string{"client_credentials", "authorization_code", "refresh_token"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("GET "+p.jwksPath(), func(w http.ResponseWriter, _ *http.Request) {
		pub := p.Key.PublicKey
		writeJSON(w, http.StatusOK, map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "alg": "RS256", "use": "sig", "kid": p.KID,
			"n": b64(pub.N.Bytes()), "e": b64(big.NewInt(int64(pub.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("POST "+p.TokenPath(), p.token)
	if p.Profile == Okta {
		mux.HandleFunc("GET /app/pqdemo/exk1pqdemo/sso/saml", p.saml)
	}
	if p.LeakKey {
		mux.HandleFunc("GET /demo/leaked-signing-key", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/x-pem-file")
			_ = pem.Encode(w, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(p.Key)})
		})
	}
	return mux
}

// token answers a client-credentials request the way the profile does.
// Okta takes a form, with the client in Basic auth or the form. Auth0
// takes a form or JSON and needs an audience.
func (p *IDP) token(w http.ResponseWriter, r *http.Request) {
	in := map[string]string{}
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		if p.Profile != Auth0 {
			writeJSON(w, http.StatusBadRequest, oktaErr("invalid_request", "The request must be form-encoded."))
			return
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&in); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request", "error_description": "Unreadable JSON body"})
			return
		}
	} else {
		if err := r.ParseForm(); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
			return
		}
		for k := range r.PostForm {
			in[k] = r.PostForm.Get(k)
		}
	}
	if id, secret, ok := r.BasicAuth(); ok {
		in["client_id"], in["client_secret"] = id, secret
	}
	if in["grant_type"] != "client_credentials" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported_grant_type"})
		return
	}
	if in["client_id"] != p.ClientID || in["client_secret"] != p.Secret {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client", "error_description": "Client authentication failed."})
		return
	}
	now := p.Now()
	claims := map[string]any{"iss": p.Issuer(), "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()}
	switch p.Profile {
	case Okta:
		scope := in["scope"]
		if scope == "" {
			scope = "orders.read"
		}
		claims["ver"], claims["jti"], claims["aud"] = 1, fmt.Sprintf("AT.%d", now.UnixNano()), "api://default"
		claims["cid"], claims["sub"], claims["scp"] = p.ClientID, p.ClientID, strings.Fields(scope)
	case Auth0:
		if in["audience"] == "" {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "access_denied", "error_description": "No audience parameter was provided, and no default audience has been configured"})
			return
		}
		claims["sub"], claims["aud"], claims["azp"] = p.ClientID+"@clients", in["audience"], p.ClientID
		claims["gty"], claims["scope"], claims["permissions"] = "client-credentials", "read:orders", []string{"read:orders"}
	}
	tok, err := demo.SignRS256(p.Key, p.KID, claims)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	out := map[string]any{"token_type": "Bearer", "expires_in": 3600, "access_token": tok}
	if p.Profile == Okta {
		out["scope"] = strings.Join(claims["scp"].([]string), " ")
	} else {
		out["scope"] = "read:orders"
	}
	writeJSON(w, http.StatusOK, out)
}

// saml answers an IdP-initiated Okta SAML login with the auto-submitting
// form that posts the response to the app's ACS URL.
func (p *IDP) saml(w http.ResponseWriter, r *http.Request) {
	acs := r.URL.Query().Get("acs")
	if acs == "" {
		http.Error(w, "missing acs", http.StatusBadRequest)
		return
	}
	resp := demo.NewSAMLResponse(p.Key, p.SAMLEntityID(), "alice@corp.example", p.Now())
	w.Header().Set("Content-Type", "text/html;charset=utf-8")
	_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html><body onload="document.forms[0].submit()">
<form id="appForm" method="POST" action="%s">
<input name="SAMLResponse" type="hidden" value="%s"/>
<input name="RelayState" type="hidden" value=""/>
</form></body></html>`, html.EscapeString(acs), resp)
}

func oktaErr(code, desc string) map[string]string {
	return map[string]string{"errorCode": code, "errorSummary": desc, "error": code, "error_description": desc}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
