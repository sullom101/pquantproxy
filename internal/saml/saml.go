// Package saml finds, countersigns and strips the browser-posted login
// forms of SAML 2.0 and WS-Federation, and reads who issued an assertion.
//
// Rule: the assertion is never modified. pquantproxy adds a separate form
// field next to it and removes only that field again.
//
// What it trusts: nothing. Pages and bodies come from the network. XML is
// read with encoding/xml, which never fetches external entities; DTDs are
// refused and size and depth are limited.
package saml

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"html"
	"io"
	"net/url"
	"regexp"
	"strings"
)

// Limits for assertion XML.
const (
	MaxDecoded = 1 << 20
	MaxDepth   = 64
	maxTokens  = 200000
)

// Errors.
var (
	ErrTooLarge = errors.New("saml: assertion larger than 1 MiB")
	ErrXML      = errors.New("saml: not a well-formed assertion")
	ErrNoIssuer = errors.New("saml: the assertion names no issuer")
)

var (
	inputTagRE = regexp.MustCompile(`(?is)<input\b[^>]*>`)
	attrRE     = regexp.MustCompile(`(?is)\s(name|value)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>` + "`" + `]+))`)
)

// Field is one form input found in an HTML page.
type Field struct {
	Name, Value string // HTML entities decoded
	Start, End  int    // byte offsets of the <input ...> tag in the page
}

// FindFields returns the <input> elements whose name is in names (case
// insensitive) and whose value is not empty, in page order.
func FindFields(page []byte, names []string) []Field {
	var out []Field
	for _, loc := range inputTagRE.FindAllIndex(page, -1) {
		tag := page[loc[0]:loc[1]]
		var name, value string
		var haveName, haveValue bool
		for _, m := range attrRE.FindAllSubmatch(tag, -1) {
			v := html.UnescapeString(string(m[2]) + string(m[3]) + string(m[4]))
			switch {
			case strings.EqualFold(string(m[1]), "name") && !haveName:
				name, haveName = v, true
			case strings.EqualFold(string(m[1]), "value") && !haveValue:
				value, haveValue = v, true
			}
		}
		if value == "" {
			continue
		}
		for _, n := range names {
			if strings.EqualFold(n, name) {
				out = append(out, Field{Name: name, Value: value, Start: loc[0], End: loc[1]})
				break
			}
		}
	}
	return out
}

// InjectAfter returns page with a hidden input named name, holding value,
// inserted right after field's tag. Everything else is copied unchanged.
func InjectAfter(page []byte, f Field, name, value string) []byte {
	tag := `<input type="hidden" name="` + html.EscapeString(name) + `" value="` + html.EscapeString(value) + `"/>`
	out := make([]byte, 0, len(page)+len(tag))
	out = append(out, page[:f.End]...)
	out = append(out, tag...)
	return append(out, page[f.End:]...)
}

// Strip removes every field called name from an
// application/x-www-form-urlencoded body. The other fields are kept byte
// for byte, in order, so the assertion reaches the app exactly as the IdP
// encoded it.
func Strip(body []byte, name string) []byte {
	parts := bytes.Split(body, []byte("&"))
	kept := parts[:0]
	for _, p := range parts {
		k := p
		if i := bytes.IndexByte(p, '='); i >= 0 {
			k = p[:i]
		}
		if dk, err := url.QueryUnescape(string(k)); err == nil && dk == name {
			continue
		}
		kept = append(kept, p)
	}
	return bytes.Join(kept, []byte("&"))
}

// Info is what policy needs from an assertion. Nothing in it is verified.
type Info struct {
	Issuer, Audience, Subject string
}

// Decode decodes a SAMLResponse form value (base64, line breaks allowed).
func Decode(b64 string) ([]byte, error) {
	if base64.StdEncoding.DecodedLen(len(b64)) > MaxDecoded+4 {
		return nil, ErrTooLarge
	}
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, ErrXML
	}
	if len(b) > MaxDecoded {
		return nil, ErrTooLarge
	}
	return b, nil
}

// Issuer returns the issuer of a base64 SAMLResponse.
func Issuer(samlResponseB64 string) (string, error) {
	doc, err := Decode(samlResponseB64)
	if err != nil {
		return "", err
	}
	i, err := Read(doc)
	if err != nil {
		return "", err
	}
	if i.Issuer == "" {
		return "", ErrNoIssuer
	}
	return i.Issuer, nil
}

// Read returns the first Issuer, Audience and NameID of a SAML 1.1 or 2.0
// response or assertion, or a WS-Federation response that wraps one. It
// does not check signatures.
func Read(doc []byte) (Info, error) {
	var in Info
	if len(doc) > MaxDecoded {
		return in, ErrTooLarge
	}
	d := xml.NewDecoder(bytes.NewReader(doc))
	d.Strict = true
	d.Entity = map[string]string{} // only the five predefined entities
	var field *string
	depth, elements := 0, 0
	for n := 0; ; n++ {
		if n > maxTokens {
			return in, ErrXML
		}
		t, err := d.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return in, ErrXML
		}
		switch t := t.(type) {
		case xml.Directive:
			return in, ErrXML // <!DOCTYPE ...>: no DTDs
		case xml.StartElement:
			depth++
			elements++
			if depth > MaxDepth {
				return in, ErrXML
			}
			field = nil
			switch t.Name.Local {
			case "Issuer":
				if in.Issuer == "" {
					field = &in.Issuer
				}
			case "Audience":
				if in.Audience == "" {
					field = &in.Audience
				}
			case "NameID", "NameIdentifier":
				if in.Subject == "" {
					field = &in.Subject
				}
			case "Assertion":
				for _, a := range t.Attr { // SAML 1.1 puts the issuer in an attribute
					if a.Name.Local == "Issuer" && in.Issuer == "" {
						in.Issuer = strings.TrimSpace(a.Value)
					}
				}
			}
		case xml.CharData:
			if field != nil {
				*field += string(t)
			}
		case xml.EndElement:
			depth--
			if field != nil {
				*field = strings.TrimSpace(*field)
			}
			field = nil
		}
	}
	if depth != 0 || elements == 0 {
		return in, ErrXML
	}
	return in, nil
}
