package scan

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"io"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/sullom101/pquantproxy/internal/cbom"
)

// samlMeta is what the scan reads from SAML metadata.
type samlMeta struct {
	certs           [][]byte // signing certificates, DER
	sigMethods      []string // SignatureMethod and SigningMethod URIs
	digestMethods   []string
	encryptionCerts int
}

const maxXMLTokens = 200_000

var errXML = errors.New("the metadata is not well-formed XML, or uses a DTD")

// readSAMLMetadata parses metadata strictly: no DTDs or custom entities,
// bounded size and token count.
func readSAMLMetadata(doc []byte) (samlMeta, error) {
	var m samlMeta
	d := xml.NewDecoder(bytes.NewReader(doc))
	d.Strict = true
	d.Entity = map[string]string{}
	use := ""       // use attribute of the enclosing KeyDescriptor
	inKD := false   // inside a KeyDescriptor
	inCert := false // collecting X509Certificate text
	var text bytes.Buffer
	for n := 0; ; n++ {
		if n > maxXMLTokens {
			return m, errXML
		}
		t, err := d.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return m, errXML
		}
		switch t := t.(type) {
		case xml.Directive:
			return m, errXML
		case xml.StartElement:
			switch t.Name.Local {
			case "KeyDescriptor":
				inKD, use = true, attr(t, "use")
			case "X509Certificate":
				if inKD {
					text.Reset()
					inCert = true
				}
			case "SignatureMethod", "SigningMethod":
				if a := attr(t, "Algorithm"); a != "" && !slices.Contains(m.sigMethods, a) {
					m.sigMethods = append(m.sigMethods, a)
				}
			case "DigestMethod":
				if a := attr(t, "Algorithm"); a != "" && !slices.Contains(m.digestMethods, a) {
					m.digestMethods = append(m.digestMethods, a)
				}
			}
		case xml.CharData:
			if inCert {
				text.Write(t)
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "KeyDescriptor":
				inKD, use = false, ""
			case "X509Certificate":
				if !inCert {
					continue
				}
				inCert = false
				if use == "encryption" {
					m.encryptionCerts++
					continue
				}
				der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(text.String()), ""))
				if err != nil {
					return m, errors.New("a signing certificate in the metadata is not valid base64")
				}
				if !slices.ContainsFunc(m.certs, func(c []byte) bool { return bytes.Equal(c, der) }) {
					m.certs = append(m.certs, der)
				}
			}
		}
	}
	return m, nil
}

func attr(t xml.StartElement, name string) string {
	for _, a := range t.Attr {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

func (s *scanner) saml(u *url.URL) {
	target := u.String()
	svc := s.r.BOM.Service(u.Host+" (SAML)", target)
	b, err := s.get(target)
	if err != nil {
		s.fail(target, "saml", err.Error())
		return
	}
	m, err := readSAMLMetadata(b)
	if err != nil {
		s.fail(target, "saml", err.Error())
		return
	}
	if len(m.certs) == 0 {
		s.add(target, "saml", Warn, "The metadata has no signing certificate, so the assertion signing algorithm is unknown.")
	}
	soon := time.Now().Add(30 * 24 * time.Hour)
	for _, der := range m.certs {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			s.add(target, "saml", Warn, "A signing certificate could not be read: %v", err)
			continue
		}
		info := certificate(c)
		s.r.BOM.Certificate(svc, info)
		s.r.BOM.Algorithm(svc, info.PublicKey)
		if info.PublicKey.PostQuantum() {
			s.add(target, "saml", OK, "Assertions are signed with a %s key (post-quantum).", info.PublicKey.Name)
		} else {
			s.classicalSAML = true
			s.add(target, "saml", Warn, "Assertions are signed with a %s key (classical; a quantum computer could forge them).", info.PublicKey.Name)
		}
		if c.NotAfter.Before(soon) {
			s.add(target, "saml", Warn, "The signing certificate %q expires on %s.", c.Subject.CommonName, c.NotAfter.UTC().Format("2006-01-02"))
		}
	}
	for _, uri := range m.sigMethods {
		a := cbom.XMLDSig(uri)
		s.r.BOM.Algorithm(svc, a)
		if a.PostQuantum() {
			s.add(target, "saml", OK, "Signature method %s (post-quantum).", uri)
		} else {
			s.add(target, "saml", Info, "Signature method %s (%s, classical).", uri, a.Name)
		}
	}
	for _, uri := range m.digestMethods {
		a := cbom.XMLDSig(uri)
		s.r.BOM.Algorithm(svc, a)
		if a.Name == "SHA-1" {
			s.add(target, "saml", Warn, "Digest method %s: SHA-1 is broken today. Switch the identity provider to SHA-256.", uri)
		} else {
			s.add(target, "saml", OK, "Digest method %s (%s).", uri, a.Name)
		}
	}
}
