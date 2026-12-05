package cbom

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"time"
)

// validator checks a document against the committed CycloneDX JSON schema.
// It implements the draft-07 keywords the CycloneDX 1.6 schema uses (no
// JSON-schema library is on the dependency allowlist). Unknown keywords
// fail loudly so a schema update cannot be silently half-checked.
type validator struct {
	docs map[string]any // file name -> parsed schema
	res  map[string]*regexp.Regexp
}

var known = map[string]bool{
	"$schema": true, "$id": true, "$comment": true, "title": true, "description": true, "examples": true,
	"default": true, "deprecated": true, "meta:enum": true, "definitions": true,
	"type": true, "$ref": true, "properties": true, "additionalProperties": true, "required": true,
	"items": true, "additionalItems": true, "enum": true, "const": true, "format": true, "pattern": true,
	"minimum": true, "maximum": true, "minLength": true, "maxLength": true, "minItems": true, "maxItems": true,
	"uniqueItems": true, "oneOf": true, "anyOf": true, "allOf": true, "if": true, "then": true, "else": true,
}

func newValidator(dir string, files ...string) (*validator, error) {
	v := &validator{docs: map[string]any{}, res: map[string]*regexp.Regexp{}}
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join(dir, f)) //nolint:gosec // fixed test file names
		if err != nil {
			return nil, err
		}
		var d any
		if err := json.Unmarshal(b, &d); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		v.docs[f] = d
	}
	return v, nil
}

// resolve follows a $ref relative to the file the schema came from.
func (v *validator) resolve(file, ref string) (string, any, error) {
	target, frag, _ := strings.Cut(ref, "#")
	if target == "" {
		target = file
	}
	doc, ok := v.docs[target]
	if !ok {
		return "", nil, fmt.Errorf("unknown schema file %q", target)
	}
	node := doc
	for _, p := range strings.Split(strings.Trim(frag, "/"), "/") {
		if p == "" {
			continue
		}
		m, ok := node.(map[string]any)
		if !ok {
			return "", nil, fmt.Errorf("bad $ref %q", ref)
		}
		if node, ok = m[p]; !ok {
			return "", nil, fmt.Errorf("bad $ref %q", ref)
		}
	}
	return target, node, nil
}

func (v *validator) validate(file string, schema, val any, path string) []string {
	if b, ok := schema.(bool); ok {
		if b {
			return nil
		}
		return []string{path + ": not allowed"}
	}
	s, ok := schema.(map[string]any)
	if !ok {
		return []string{path + ": schema is not an object"}
	}
	var errs []string
	fail := func(f string, a ...any) { errs = append(errs, path+": "+fmt.Sprintf(f, a...)) }
	for k := range s {
		if !known[k] {
			fail("schema keyword %q is not implemented by the test validator", k)
		}
	}
	if ref, ok := s["$ref"].(string); ok {
		f, sub, err := v.resolve(file, ref)
		if err != nil {
			fail("%v", err)
			return errs
		}
		errs = append(errs, v.validate(f, sub, val, path)...)
	}
	if t, ok := s["type"]; ok && !typeMatches(t, val) {
		fail("want type %v, got %T", t, val)
		return errs
	}
	if e, ok := s["enum"].([]any); ok && !containsJSON(e, val) {
		fail("%v is not one of the allowed values", val)
	}
	if c, ok := s["const"]; ok && !reflect.DeepEqual(c, val) {
		fail("want %v", c)
	}
	switch x := val.(type) {
	case map[string]any:
		props, _ := s["properties"].(map[string]any)
		for _, r := range asList(s["required"]) {
			if _, ok := x[r.(string)]; !ok {
				fail("missing required %q", r)
			}
		}
		for k, kv := range x {
			if ps, ok := props[k]; ok {
				errs = append(errs, v.validate(file, ps, kv, path+"."+k)...)
			} else if ap, ok := s["additionalProperties"]; ok {
				errs = append(errs, v.validate(file, ap, kv, path+"."+k)...)
			}
		}
	case []any:
		if it, ok := s["items"]; ok {
			if tuple, ok := it.([]any); ok {
				for i, e := range x {
					if i < len(tuple) {
						errs = append(errs, v.validate(file, tuple[i], e, fmt.Sprintf("%s[%d]", path, i))...)
					} else if ai, ok := s["additionalItems"]; ok {
						errs = append(errs, v.validate(file, ai, e, fmt.Sprintf("%s[%d]", path, i))...)
					}
				}
			} else {
				for i, e := range x {
					errs = append(errs, v.validate(file, it, e, fmt.Sprintf("%s[%d]", path, i))...)
				}
			}
		}
		if n, ok := s["minItems"].(float64); ok && float64(len(x)) < n {
			fail("fewer than %v items", n)
		}
		if n, ok := s["maxItems"].(float64); ok && float64(len(x)) > n {
			fail("more than %v items", n)
		}
		if u, _ := s["uniqueItems"].(bool); u {
			for i := range x {
				for j := i + 1; j < len(x); j++ {
					if reflect.DeepEqual(x[i], x[j]) {
						fail("items %d and %d are equal", i, j)
					}
				}
			}
		}
	case string:
		if n, ok := s["minLength"].(float64); ok && float64(len([]rune(x))) < n {
			fail("shorter than %v", n)
		}
		if n, ok := s["maxLength"].(float64); ok && float64(len([]rune(x))) > n {
			fail("longer than %v", n)
		}
		if p, ok := s["pattern"].(string); ok {
			re, err := v.re(p)
			if err != nil {
				fail("pattern %q: %v", p, err)
			} else if !re.MatchString(x) {
				fail("%q does not match %s", x, p)
			}
		}
		if f, _ := s["format"].(string); f == "date-time" {
			if _, err := time.Parse(time.RFC3339, x); err != nil {
				fail("%q is not a date-time", x)
			}
		}
	case float64:
		if n, ok := s["minimum"].(float64); ok && x < n {
			fail("below %v", n)
		}
		if n, ok := s["maximum"].(float64); ok && x > n {
			fail("above %v", n)
		}
	}
	for _, sub := range asList(s["allOf"]) {
		errs = append(errs, v.validate(file, sub, val, path)...)
	}
	if subs := asList(s["anyOf"]); subs != nil {
		ok := false
		for _, sub := range subs {
			if len(v.validate(file, sub, val, path)) == 0 {
				ok = true
				break
			}
		}
		if !ok {
			fail("matches none of anyOf")
		}
	}
	if subs := asList(s["oneOf"]); subs != nil {
		n := 0
		for _, sub := range subs {
			if len(v.validate(file, sub, val, path)) == 0 {
				n++
			}
		}
		if n != 1 {
			fail("matches %d of oneOf, want exactly 1", n)
		}
	}
	if cond, ok := s["if"]; ok {
		if len(v.validate(file, cond, val, path)) == 0 {
			if th, ok := s["then"]; ok {
				errs = append(errs, v.validate(file, th, val, path)...)
			}
		} else if el, ok := s["else"]; ok {
			errs = append(errs, v.validate(file, el, val, path)...)
		}
	}
	return errs
}

func (v *validator) re(p string) (*regexp.Regexp, error) {
	if r, ok := v.res[p]; ok {
		return r, nil
	}
	r, err := regexp.Compile(p)
	if err != nil {
		return nil, err
	}
	v.res[p] = r
	return r, nil
}

func asList(x any) []any { l, _ := x.([]any); return l }

func typeMatches(t, val any) bool {
	if l, ok := t.([]any); ok {
		for _, e := range l {
			if typeMatches(e, val) {
				return true
			}
		}
		return false
	}
	switch t {
	case "object":
		_, ok := val.(map[string]any)
		return ok
	case "array":
		_, ok := val.([]any)
		return ok
	case "string":
		_, ok := val.(string)
		return ok
	case "boolean":
		_, ok := val.(bool)
		return ok
	case "null":
		return val == nil
	case "number":
		_, ok := val.(float64)
		return ok
	case "integer":
		f, ok := val.(float64)
		return ok && f == math.Trunc(f)
	}
	return false
}

func containsJSON(l []any, val any) bool {
	for _, e := range l {
		if reflect.DeepEqual(e, val) {
			return true
		}
	}
	return false
}
