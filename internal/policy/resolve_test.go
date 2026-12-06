package policy

import (
	"encoding/base64"
	"testing"

	"github.com/sullom101/pquantproxy/internal/config"
)

func jwt(payload string) []byte {
	e := base64.RawURLEncoding.EncodeToString
	return []byte(e([]byte(`{"alg":"RS256"}`)) + "." + e([]byte(payload)) + ".c2ln")
}

var reg = NewRegistry([]config.IDP{
	{Name: "okta-staff", Issuers: []string{"https://okta.example"}, SAMLEntityIDs: []string{"http://www.okta.com/x"}},
	{Name: "partner", Issuers: []string{"https://partner.example"}},
	{Name: "dup", Issuers: []string{"https://okta.example"}},
})

func TestResolve(t *testing.T) {
	saml := []byte(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">
<saml:Issuer> http://www.okta.com/x </saml:Issuer><saml:Assertion><saml:Subject><saml:NameID>alice@example.com</saml:NameID></saml:Subject>
<saml:Conditions><saml:AudienceRestriction><saml:Audience>https://sp.example/</saml:Audience></saml:AudienceRestriction></saml:Conditions></saml:Assertion></samlp:Response>`)
	saml11 := []byte(`<t:RequestSecurityTokenResponse xmlns:t="http://schemas.xmlsoap.org/ws/2005/02/trust"><t:RequestedSecurityToken>
<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:1.0:assertion" Issuer="http://www.okta.com/x"><saml:Conditions><saml:AudienceRestrictionCondition>
<saml:Audience>urn:app</saml:Audience></saml:AudienceRestrictionCondition></saml:Conditions><saml:AuthenticationStatement><saml:Subject>
<saml:NameIdentifier>bob</saml:NameIdentifier></saml:Subject></saml:AuthenticationStatement></saml:Assertion></t:RequestedSecurityToken></t:RequestSecurityTokenResponse>`)
	cases := []struct {
		name string
		path string
		ev   Evidence
		want Identity
	}{
		{"countersig wins over iss", "/api", Evidence{Kind: KindBearer, Token: jwt(`{"iss":"https://partner.example","azp":"app","sub":"u1"}`), CountersigIDP: "okta-staff", CountersigUse: "access_token"},
			Identity{"okta-staff", ProtoOIDC, "app", "u1"}},
		{"native", "/api", Evidence{Kind: KindBearer, Token: jwt(`{"iss":"https://partner.example","client_id":"c"}`), NativeIDP: "partner"},
			Identity{"partner", ProtoOIDC, "c", ""}},
		{"unverified iss, first IdP wins", "/api", Evidence{Kind: KindBearer, Token: jwt(`{"iss":"https://okta.example","aud":["a1","a2"]}`)},
			Identity{"okta-staff", ProtoOIDC, "a1", ""}},
		{"okta cid before aud", "/api", Evidence{Kind: KindBearer, Token: jwt(`{"iss":"https://okta.example","cid":"0oa1","aud":"api://default"}`)},
			Identity{"okta-staff", ProtoOIDC, "0oa1", ""}},
		{"aud string", "/api", Evidence{Kind: KindBearer, Token: jwt(`{"iss":"https://nobody","aud":"a1"}`)},
			Identity{UnknownIDP, ProtoOIDC, "a1", ""}},
		{"opaque token", "/api", Evidence{Kind: KindBearer, Token: []byte("opaque-abc")}, Identity{UnknownIDP, ProtoOIDC, "", ""}},
		{"duplicate keys ignored", "/api", Evidence{Kind: KindBearer, Token: jwt(`{"iss":"https://okta.example","iss":"https://partner.example"}`)},
			Identity{UnknownIDP, ProtoOIDC, "", ""}},
		{"scim by path", "/v2/scim/Users", Evidence{Kind: KindBearer, Token: []byte("x")}, Identity{UnknownIDP, ProtoSCIM, "", ""}},
		{"scim by use", "/Users", Evidence{Kind: KindBearer, Token: []byte("x"), CountersigIDP: "partner", CountersigUse: "scim"}, Identity{"partner", ProtoSCIM, "", ""}},
		{"scimx is not scim", "/scimx/Users", Evidence{Kind: KindBearer, Token: []byte("x")}, Identity{UnknownIDP, ProtoOIDC, "", ""}},
		{"saml", "/acs", Evidence{Kind: KindSAML, Token: saml}, Identity{"okta-staff", ProtoSAML, "https://sp.example/", "alice@example.com"}},
		{"wsfed saml 1.1", "/", Evidence{Kind: KindWSFed, Token: saml11}, Identity{"okta-staff", ProtoWSFed, "urn:app", "bob"}},
		{"bad xml", "/acs", Evidence{Kind: KindSAML, Token: []byte("<a><b></a>")}, Identity{UnknownIDP, ProtoSAML, "", ""}},
		{"nothing", "/", Evidence{}, Identity{UnknownIDP, "", "", ""}},
	}
	for _, c := range cases {
		if got := Resolve(reg, c.path, c.ev); got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
	if !reg.Has("partner") || reg.Has("unknown") || (*Registry)(nil).Has("x") || (*Registry)(nil).ByIssuer("x") != "" || (*Registry)(nil).BySAMLIssuer("x") != "" {
		t.Fatal("registry lookups")
	}
}

func FuzzResolve(f *testing.F) {
	f.Add([]byte(`<Issuer>x</Issuer>`), "/scim/")
	f.Add(jwt(`{"iss":"https://okta.example"}`), "/")
	f.Fuzz(func(t *testing.T, in []byte, path string) {
		for _, k := range []string{KindBearer, KindSAML, KindWSFed} {
			id := Resolve(reg, path, Evidence{Kind: k, Token: in})
			if id.IDP == "" || id.Protocol == "" {
				t.Fatalf("%+v", id)
			}
		}
	})
}
