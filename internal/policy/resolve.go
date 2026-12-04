// Package policy works out who a login comes from and decides what happens
// to it.
package policy

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"strings"

	"github.com/sullom101/pqproxy/internal/config"
	"github.com/sullom101/pqproxy/internal/jose"
)

// Protocols.
const (
	ProtoOIDC  = "oidc"
	ProtoSCIM  = "scim"
	ProtoSAML  = "saml"
	ProtoWSFed = "wsfed"
)

// UnknownIDP is the IdP name used when nothing maps the request to the
// registry.
const UnknownIDP = "unknown"

// Kinds of credential a request carries.
const (
	KindBearer = "bearer"
	KindSAML   = "saml"
	KindWSFed  = "wsfed"
	KindNone   = ""
)

// maxXML is the largest assertion read for its issuer and audience.
const maxXML = 256 << 10

// Registry maps issuers and SAML entity IDs to IdP names.
type Registry struct {
	byIss  map[string]string
	bySAML map[string]string
	names  map[string]bool
}

// NewRegistry builds a registry from the configured IdPs.
func NewRegistry(idps []config.IDP) *Registry {
	r := &Registry{byIss: map[string]string{}, bySAML: map[string]string{}, names: map[string]bool{}}
	for _, d := range idps {
		r.names[d.Name] = true
		for _, i := range d.Issuers {
			if _, dup := r.byIss[i]; !dup {
				r.byIss[i] = d.Name
			}
		}
		for _, e := range d.SAMLEntityIDs {
			if _, dup := r.bySAML[e]; !dup {
				r.bySAML[e] = d.Name
			}
		}
	}
	return r
}

// Has reports whether name is a registered IdP.
func (r *Registry) Has(name string) bool { return r != nil && r.names[name] }

// ByIssuer maps a JWT iss to an IdP name, or "".
func (r *Registry) ByIssuer(iss string) string {
	if r == nil {
		return ""
	}
	return r.byIss[iss]
}

// BySAMLIssuer maps a SAML <Issuer> to an IdP name, or "".
func (r *Registry) BySAMLIssuer(e string) string {
	if r == nil {
		return ""
	}
	return r.bySAML[e]
}

// Evidence is what the guard learned about a request's credential.
type Evidence struct {
	Kind  string // bearer | saml | wsfed | "" (none)
	Token []byte // the bearer token, or the decoded assertion XML

	// Set only when a countersignature verified.
	CountersigIDP string
	CountersigUse string
	// Set only when a native token verified: the IdP whose keys verified it.
	NativeIDP string
}

// Identity is who a request comes from, as far as policy is concerned.
type Identity struct {
	IDP, Protocol, ClientID, Subject string
}

// Resolve works out the IdP, protocol, client ID and subject of a request.
//
// Security note: when no post-quantum signature verified, the IdP is taken
// from the token's own, unverified, iss (or SAML Issuer) and used only to
// pick a policy rule. That is safe because the protected app still checks
// the classical signature against the issuer named in the token. An
// attacker who forges Okta's RSA signature but labels the token as coming
// from a monitored partner IdP fails the app's own check, since the app
// looks up the partner's keys. `pqproxy check` warns when a monitor rule
// targets an IdP whose issuers overlap an enforced IdP, because then the
// label alone could move a request to the weaker rule.
func Resolve(reg *Registry, path string, ev Evidence) Identity {
	var id Identity
	var iss, samlIss string
	switch ev.Kind {
	case KindBearer:
		id.Protocol = ProtoOIDC
		c := jwtClaims(ev.Token)
		iss, id.Subject = c.Iss, c.Sub
		id.ClientID = c.clientID()
	case KindSAML, KindWSFed:
		id.Protocol = ProtoSAML
		if ev.Kind == KindWSFed {
			id.Protocol = ProtoWSFed
		}
		a := assertionInfo(ev.Token)
		samlIss, id.ClientID, id.Subject = a.issuer, a.audience, a.subject
	}
	if ev.CountersigUse == "scim" || (ev.Kind == KindBearer && isSCIMPath(path)) {
		id.Protocol = ProtoSCIM
	}
	switch {
	case ev.CountersigIDP != "":
		id.IDP = ev.CountersigIDP
	case ev.NativeIDP != "":
		id.IDP = ev.NativeIDP
	case iss != "":
		id.IDP = reg.ByIssuer(iss)
	case samlIss != "":
		id.IDP = reg.BySAMLIssuer(samlIss)
	}
	if id.IDP == "" {
		id.IDP = UnknownIDP
	}
	return id
}

func isSCIMPath(p string) bool {
	return strings.Contains("/"+strings.Trim(p, "/")+"/", "/scim/")
}

type claims struct {
	Iss      string          `json:"iss"`
	Sub      string          `json:"sub"`
	Azp      string          `json:"azp"`
	ClientID string          `json:"client_id"`
	Aud      json.RawMessage `json:"aud"`
}

func (c claims) clientID() string {
	if c.Azp != "" {
		return c.Azp
	}
	if c.ClientID != "" {
		return c.ClientID
	}
	var one string
	if json.Unmarshal(c.Aud, &one) == nil {
		return one
	}
	var many []string
	if json.Unmarshal(c.Aud, &many) == nil && len(many) > 0 {
		return many[0]
	}
	return ""
}

// jwtClaims reads the claims of a JWT without checking its signature.
// Opaque tokens and anything malformed give empty claims.
func jwtClaims(tok []byte) claims {
	var c claims
	if len(tok) > jose.MaxCompactSize {
		return c
	}
	parts := bytes.Split(tok, []byte("."))
	if len(parts) != 3 {
		return c
	}
	p, err := jose.DecodeB64URL(string(parts[1]))
	if err != nil || jose.CheckJSON(p) != nil {
		return c
	}
	if json.Unmarshal(p, &c) != nil {
		return claims{}
	}
	return c
}

type assertion struct{ issuer, audience, subject string }

// assertionInfo reads the first Issuer, Audience and NameID of a SAML 1.1
// or 2.0 assertion (or a WS-Federation response wrapping one). It does not
// check signatures. Go's XML decoder never fetches external entities.
func assertionInfo(doc []byte) assertion {
	var a assertion
	if len(doc) > maxXML {
		return a
	}
	d := xml.NewDecoder(bytes.NewReader(doc))
	d.Strict = true
	var field *string
	for n := 0; n < 10000; n++ {
		t, err := d.Token()
		if err != nil { // io.EOF included
			break
		}
		switch t := t.(type) {
		case xml.StartElement:
			field = nil
			switch t.Name.Local {
			case "Issuer":
				if a.issuer == "" {
					field = &a.issuer
				}
			case "Audience":
				if a.audience == "" {
					field = &a.audience
				}
			case "NameID", "NameIdentifier":
				if a.subject == "" {
					field = &a.subject
				}
			case "Assertion":
				for _, at := range t.Attr { // SAML 1.1 puts the issuer in an attribute
					if at.Name.Local == "Issuer" && a.issuer == "" {
						a.issuer = strings.TrimSpace(at.Value)
					}
				}
			}
		case xml.CharData:
			if field != nil {
				*field += string(t)
			}
		case xml.EndElement:
			if field != nil {
				*field = strings.TrimSpace(*field)
			}
			field = nil
		}
	}
	return a
}
