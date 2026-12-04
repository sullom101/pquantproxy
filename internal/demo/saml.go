package demo

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"strings"
	"time"
)

// The demo uses a toy SAML response: real element names, but the signature
// is a plain RSA-SHA256 over the assertion bytes instead of XML-DSig with
// canonicalisation. It stands in for the classical signature a real IdP
// puts on an assertion. The proxy never parses it; it only countersigns the
// SAMLResponse form field as a whole.

// NewSAMLResponse returns the base64 value of a SAMLResponse form field.
func NewSAMLResponse(key *rsa.PrivateKey, issuer, subject string, now time.Time) string {
	assertion := fmt.Sprintf(`<saml:Assertion ID="_%d"><saml:Issuer>%s</saml:Issuer><saml:Subject><saml:NameID>%s</saml:NameID></saml:Subject><saml:Conditions NotOnOrAfter="%s"/></saml:Assertion>`,
		now.UnixNano(), html.EscapeString(issuer), html.EscapeString(subject), now.Add(5*time.Minute).UTC().Format(time.RFC3339))
	d := sha256.Sum256([]byte(assertion))
	sig, _ := rsa.SignPKCS1v15(nil, key, crypto.SHA256, d[:])
	xml := `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">` +
		assertion + `<ds:SignatureValue>` + base64.StdEncoding.EncodeToString(sig) + `</ds:SignatureValue></samlp:Response>`
	return base64.StdEncoding.EncodeToString([]byte(xml))
}

// VerifySAMLResponse checks the RSA signature and expiry and returns the
// subject, as a legacy service provider would.
func VerifySAMLResponse(pub *rsa.PublicKey, b64value string, now time.Time) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(b64value)
	if err != nil {
		return "", errors.New("saml: not base64")
	}
	xml := string(raw)
	a, b := strings.Index(xml, "<saml:Assertion"), strings.Index(xml, "</saml:Assertion>")
	if a < 0 || b < 0 {
		return "", errors.New("saml: no assertion")
	}
	assertion := xml[a : b+len("</saml:Assertion>")]
	sigB64 := between(xml, "<ds:SignatureValue>", "</ds:SignatureValue>")
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return "", errors.New("saml: bad signature encoding")
	}
	d := sha256.Sum256([]byte(assertion))
	if rsa.VerifyPKCS1v15(pub, crypto.SHA256, d[:], sig) != nil {
		return "", errors.New("saml: bad signature")
	}
	exp, err := time.Parse(time.RFC3339, between(assertion, `NotOnOrAfter="`, `"`))
	if err != nil || !now.Before(exp) {
		return "", errors.New("saml: expired")
	}
	return html.UnescapeString(between(assertion, "<saml:NameID>", "</saml:NameID>")), nil
}

func between(s, a, b string) string {
	i := strings.Index(s, a)
	if i < 0 {
		return ""
	}
	s = s[i+len(a):]
	j := strings.Index(s, b)
	if j < 0 {
		return ""
	}
	return s[:j]
}
