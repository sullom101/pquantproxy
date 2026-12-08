package proxy

import (
	"bytes"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"strings"
)

// Web frameworks read a posted field such as SAMLResponse from more places
// than the one form the edge produces: the query string, multipart bodies,
// other methods than POST, names in another letter case or percent-encoded,
// and bodies that Go's strict parser refuses. The guard checks a field only
// in the edge's form (a urlencoded body), so a field anywhere else is a
// login it cannot verify. These helpers find such fields; the guard then
// treats the request as a login with no post-quantum signature.

// formKind says how a framework may read a request body as a form.
type formKind int

const (
	notForm    formKind = iota
	urlencoded          // application/x-www-form-urlencoded, however written
	multipartForm
	untyped // no Content-Type: some frameworks (Rack) read a POST as a form
)

// bodyForm classifies a request body by its Content-Type header, as loosely
// as frameworks do: they match the type by its name, ignoring letter case
// and broken parameters.
func bodyForm(h http.Header) formKind {
	raw := strings.TrimSpace(h.Get("Content-Type"))
	if raw == "" {
		return untyped
	}
	t := strings.ToLower(raw)
	if i := strings.IndexAny(t, ";, "); i >= 0 {
		t = t[:i]
	}
	switch {
	case strings.Contains(t, "urlencoded"):
		return urlencoded
	case strings.HasPrefix(t, "multipart/"):
		return multipartForm
	}
	return notForm
}

// readsBody reports whether a request body of this kind is read for form
// fields. An untyped body counts only on POST, like Rack.
func readsBody(kind formKind, method string) bool {
	return kind == urlencoded || kind == multipartForm || (kind == untyped && method == http.MethodPost)
}

// encoded reports whether the body has a Content-Encoding the guard cannot
// read (anything but identity).
func encoded(h http.Header) bool {
	e := strings.ToLower(strings.TrimSpace(h.Get("Content-Encoding")))
	return e != "" && e != "identity"
}

// looseUnescape decodes %XX and '+' the way lenient parsers do, keeping
// invalid escapes as they are.
func looseUnescape(s string) string {
	if !strings.ContainsAny(s, "%+") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '+':
			b.WriteByte(' ')
		case c == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]):
			b.WriteByte(unhex(s[i+1])<<4 | unhex(s[i+2]))
			i += 2
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c <= '9':
		return c - '0'
	case c <= 'F':
		return c - 'A' + 10
	}
	return c - 'a' + 10
}

// protectedName returns the protected field that name means once decoded,
// ignoring letter case, and whether it is spelled exactly as configured.
func protectedName(name string, fields []string) (field string, exact, ok bool) {
	dec := strings.TrimSpace(looseUnescape(name))
	for _, f := range fields {
		if strings.EqualFold(dec, f) {
			return f, name == f, true
		}
	}
	return "", false, false
}

// looseKeys lists the names in a urlencoded string, split on '&' and ';'
// as the most lenient frameworks do.
func looseKeys(s string) []string {
	var keys []string
	for _, pair := range strings.FieldsFunc(s, func(r rune) bool { return r == '&' || r == ';' }) {
		k, _, _ := strings.Cut(pair, "=")
		keys = append(keys, k)
	}
	return keys
}

// queryHasField reports whether a query string carries a protected field.
func queryHasField(query string, fields []string) bool {
	for _, k := range looseKeys(query) {
		if _, _, ok := protectedName(k, fields); ok {
			return true
		}
	}
	return false
}

// urlencodedFields reports whether a urlencoded body carries a protected
// field, and whether every such field is spelled exactly as configured
// (so the guard's own form check sees them all).
func urlencodedFields(body []byte, fields []string) (found, allExact bool) {
	allExact = true
	for _, k := range looseKeys(string(body)) {
		if _, exact, ok := protectedName(k, fields); ok {
			found = true
			allExact = allExact && exact
		}
	}
	return found, allExact
}

// multipartHasField reports whether a multipart body carries a protected
// field. A body that cannot be parsed counts when a protected name appears
// anywhere in it: a lenient parser may still read the field.
func multipartHasField(h http.Header, body []byte, fields []string) bool {
	_, params, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err == nil && params["boundary"] != "" {
		mr := multipart.NewReader(bytes.NewReader(body), params["boundary"])
		for {
			p, perr := mr.NextPart()
			if errors.Is(perr, io.EOF) {
				return false
			}
			if perr != nil {
				break
			}
			if _, _, ok := protectedName(p.FormName(), fields); ok {
				return true
			}
		}
	}
	return mentions(body, fields)
}

// mentions reports whether a protected name appears anywhere in b, raw or
// percent-decoded, in any letter case.
func mentions(b []byte, fields []string) bool {
	raw := strings.ToLower(string(b))
	dec := strings.ToLower(looseUnescape(string(b)))
	for _, f := range fields {
		f = strings.ToLower(f)
		if strings.Contains(raw, f) || strings.Contains(dec, f) {
			return true
		}
	}
	return false
}
