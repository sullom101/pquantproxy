package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// MaxFileSize is the largest config file Load reads.
const MaxFileSize = 1 << 20

// Problem is one thing wrong with a config file: the field, what is wrong,
// and how to fix it.
type Problem struct {
	Field   string `json:"field"`
	Problem string `json:"problem"`
	Fix     string `json:"fix"`
}

func (p Problem) String() string {
	s := p.Problem
	if p.Field != "" {
		s = p.Field + ": " + s
	}
	if p.Fix != "" {
		s += "\n    Fix: " + p.Fix
	}
	return s
}

// Error lists every problem found in a config file.
type Error struct {
	File     string
	Problems []Problem
}

func (e *Error) Error() string {
	var b strings.Builder
	name := e.File
	if name == "" {
		name = "config"
	}
	if len(e.Problems) == 1 {
		fmt.Fprintf(&b, "%s has 1 problem:\n", name)
	} else {
		fmt.Fprintf(&b, "%s has %d problems:\n", name, len(e.Problems))
	}
	for _, p := range e.Problems {
		fmt.Fprintf(&b, "  - %s\n", p)
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// Load reads, checks, defaults and validates a config file. YAML (.yaml,
// .yml) or JSON (.json) is chosen by extension. Relative paths in the file
// are resolved against the file's folder. Every problem found is returned in
// one *Error.
func Load(path string) (*Config, error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("cannot read the config file: %w", err)
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, MaxFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("cannot read the config file: %w", err)
	}
	if len(data) > MaxFileSize {
		return nil, &Error{File: path, Problems: []Problem{{Problem: "the file is larger than 1 MiB", Fix: "a pquantproxy config is a few kilobytes; check that this is the right file"}}}
	}
	format, err := FormatOf(path)
	if err != nil {
		return nil, &Error{File: path, Problems: []Problem{{Problem: err.Error(), Fix: "name the file pquantproxy.yaml or pquantproxy.json"}}}
	}
	dir, _ := filepath.Abs(filepath.Dir(path))
	c, err := Parse(data, format, dir, os.LookupEnv)
	if err != nil {
		var ce *Error
		if errors.As(err, &ce) {
			ce.File = path
		}
		return nil, err
	}
	c.File = path
	return c, nil
}

// FormatOf returns "yaml" or "json" from a file name's extension.
func FormatOf(path string) (string, error) {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".yaml", ".yml":
		return "yaml", nil
	case ".json":
		return "json", nil
	}
	return "", fmt.Errorf("cannot tell the format of %q from its extension (use .yaml, .yml or .json)", filepath.Base(path))
}

// Parse decodes config data ("yaml" or "json"), resolves relative paths
// against dir, expands environment variables in secret-capable fields with
// lookup, applies defaults and validates.
func Parse(data []byte, format, dir string, lookup func(string) (string, bool)) (*Config, error) {
	raw, err := decodeGeneric(data, format)
	if err != nil {
		return nil, &Error{Problems: []Problem{{Problem: err.Error(), Fix: "fix the " + strings.ToUpper(format) + " syntax at the place shown"}}}
	}
	if raw == nil {
		return nil, &Error{Problems: []Problem{{Problem: "the file is empty", Fix: "start from: pquantproxy config print-defaults"}}}
	}
	var probs []Problem
	checkShape(raw, reflect.TypeFor[Config](), "", &probs)
	if len(probs) > 0 {
		return nil, &Error{Problems: probs}
	}
	js, err := json.Marshal(raw)
	if err != nil {
		return nil, &Error{Problems: []Problem{{Problem: "values in the file cannot be read: " + err.Error()}}}
	}
	var c Config
	dec := json.NewDecoder(bytes.NewReader(js))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, &Error{Problems: []Problem{{Problem: plainJSONError(err), Fix: "correct the value"}}}
	}
	walkStrings(reflect.ValueOf(&c).Elem(), "", func(field string, tags tagSet, s *string) {
		if tags.secret {
			v, missing := expand(*s, lookup)
			for _, m := range missing {
				probs = append(probs, Problem{field, fmt.Sprintf("environment variable %s is not set", m), fmt.Sprintf("export %s=<value> before starting pquantproxy, or write the value here directly", m)})
			}
			*s = v
		} else if strings.Contains(*s, "${") {
			probs = append(probs, Problem{field, "${...} environment variables are not expanded here", "write the value directly; variables are expanded only in signer.vault.token_file and signer.aws_kms.role_arn"})
		}
		if tags.path && *s != "" && !filepath.IsAbs(*s) && (field != "decision_log.path" || (*s != "stdout" && *s != "stderr")) {
			*s = filepath.Join(dir, *s)
		}
	})
	if len(probs) > 0 {
		return nil, &Error{Problems: probs}
	}
	c.applyDefaults()
	if probs = c.validate(); len(probs) > 0 {
		return nil, &Error{Problems: probs}
	}
	return &c, nil
}

// Finish applies defaults and validates a config built in code (for example
// from command-line flags). Paths must already be absolute.
func (c *Config) Finish() error {
	c.applyDefaults()
	if probs := c.validate(); len(probs) > 0 {
		return &Error{Problems: probs}
	}
	return nil
}

func decodeGeneric(data []byte, format string) (any, error) {
	var v any
	switch format {
	case "json":
		dec := json.NewDecoder(bytes.NewReader(data))
		if err := dec.Decode(&v); err != nil {
			if errors.Is(err, io.EOF) {
				return nil, nil
			}
			return nil, fmt.Errorf("not valid JSON: %w", err)
		}
		if dec.More() {
			return nil, errors.New("not valid JSON: extra data after the closing brace")
		}
	case "yaml":
		dec := yaml.NewDecoder(bytes.NewReader(data))
		if err := dec.Decode(&v); err != nil {
			if errors.Is(err, io.EOF) {
				return nil, nil
			}
			return nil, fmt.Errorf("not valid YAML: %s", strings.TrimPrefix(err.Error(), "yaml: "))
		}
		var extra any
		if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
			return nil, errors.New("not valid YAML: the file holds more than one document (---); keep one")
		}
	default:
		return nil, fmt.Errorf("unknown format %q", format)
	}
	return v, nil
}

var (
	durationType = reflect.TypeFor[Duration]()
	sizeType     = reflect.TypeFor[Size]()
)

// checkShape walks decoded data against the Go type and reports unknown
// keys (with a "did you mean") and values of the wrong kind, in plain words.
func checkShape(v any, t reflect.Type, path string, probs *[]Problem) {
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if v == nil {
		return // null is the same as leaving the field out
	}
	where, in := path, "in "+path
	if where == "" {
		where, in = "top level", "at the top level"
	}
	switch t {
	case durationType:
		if _, ok := v.(string); !ok {
			*probs = append(*probs, Problem{path, "expected a duration", `write it in quotes like "30s", "5m" or "1h"`})
		}
		return
	case sizeType:
		switch v.(type) {
		case string, float64, int:
		default:
			*probs = append(*probs, Problem{path, "expected a size", `write it like "64KiB" or "100MiB"`})
		}
		return
	}
	switch t.Kind() {
	case reflect.Struct:
		m, ok := v.(map[string]any)
		if !ok {
			*probs = append(*probs, Problem{where, "expected a section of named settings (key: value)", "check the indentation and what this setting holds"})
			return
		}
		fields := map[string]reflect.StructField{}
		var names []string
		for i := range t.NumField() {
			f := t.Field(i)
			name := jsonName(f)
			if name == "" {
				continue
			}
			fields[name] = f
			names = append(names, name)
		}
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			f, ok := fields[k]
			if !ok {
				p := Problem{Field: join(path, k), Problem: fmt.Sprintf("unknown setting %q %s", k, in)}
				if s := suggest(k, names); s != "" {
					p.Problem += fmt.Sprintf(" (did you mean %q?)", s)
					p.Fix = fmt.Sprintf("rename it to %q", s)
				} else {
					p.Fix = "remove it; known settings here are: " + strings.Join(names, ", ")
				}
				*probs = append(*probs, p)
				continue
			}
			checkShape(m[k], f.Type, join(path, k), probs)
		}
	case reflect.Slice:
		l, ok := v.([]any)
		if !ok {
			*probs = append(*probs, Problem{where, "expected a list", "write it as [a, b] or as lines starting with \"- \""})
			return
		}
		for i, e := range l {
			checkShape(e, t.Elem(), fmt.Sprintf("%s[%d]", path, i), probs)
		}
	case reflect.String:
		if _, ok := v.(string); !ok {
			*probs = append(*probs, Problem{where, "expected text", "put the value in quotes"})
		}
	case reflect.Bool:
		if _, ok := v.(bool); !ok {
			*probs = append(*probs, Problem{where, "expected true or false", "write true or false without quotes"})
		}
	case reflect.Int, reflect.Int64:
		switch n := v.(type) {
		case int:
		case float64:
			if n != math.Trunc(n) {
				*probs = append(*probs, Problem{where, "expected a whole number", "remove the decimal part"})
			}
		default:
			*probs = append(*probs, Problem{where, "expected a number", "write the number without quotes"})
		}
	case reflect.Float64:
		switch v.(type) {
		case int, float64:
		default:
			*probs = append(*probs, Problem{where, "expected a number", "write the number without quotes"})
		}
	}
}

func join(path, k string) string {
	if path == "" {
		return k
	}
	return path + "." + k
}

func jsonName(f reflect.StructField) string {
	tag := f.Tag.Get("json")
	if tag == "-" || !f.IsExported() {
		return ""
	}
	name, _, _ := strings.Cut(tag, ",")
	if name == "" {
		return f.Name
	}
	return name
}

type tagSet struct{ path, secret bool }

func tagsOf(f reflect.StructField) tagSet {
	var t tagSet
	for _, p := range strings.Split(f.Tag.Get("cfg"), ",") {
		switch p {
		case "path":
			t.path = true
		case "secret":
			t.secret = true
		}
	}
	return t
}

// walkStrings calls fn for every string (and every element of a []string)
// in v, with the field's path and its cfg tags.
func walkStrings(v reflect.Value, path string, fn func(field string, tags tagSet, s *string)) {
	walkStringsTagged(v, path, tagSet{}, fn)
}

func walkStringsTagged(v reflect.Value, path string, tags tagSet, fn func(string, tagSet, *string)) {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			walkStringsTagged(v.Elem(), path, tags, fn)
		}
	case reflect.Struct:
		t := v.Type()
		for i := range t.NumField() {
			f := t.Field(i)
			name := jsonName(f)
			if name == "" {
				continue
			}
			walkStringsTagged(v.Field(i), join(path, name), tagsOf(f), fn)
		}
	case reflect.Slice:
		for i := range v.Len() {
			walkStringsTagged(v.Index(i), fmt.Sprintf("%s[%d]", path, i), tags, fn)
		}
	case reflect.String:
		fn(path, tags, v.Addr().Interface().(*string))
	}
}

// expand replaces ${NAME} with the variable's value and reports unset names.
// Only the ${NAME} form is recognised; a lone $ is kept as it is.
func expand(s string, lookup func(string) (string, bool)) (string, []string) {
	var missing []string
	var b strings.Builder
	for {
		i := strings.Index(s, "${")
		if i < 0 {
			b.WriteString(s)
			break
		}
		j := strings.IndexByte(s[i:], '}')
		if j < 0 {
			b.WriteString(s)
			break
		}
		name := s[i+2 : i+j]
		b.WriteString(s[:i])
		if v, ok := lookup(name); ok {
			b.WriteString(v)
		} else {
			missing = append(missing, name)
		}
		s = s[i+j+1:]
	}
	return b.String(), missing
}

func plainJSONError(err error) string {
	var ute *json.UnmarshalTypeError
	if errors.As(err, &ute) {
		return fmt.Sprintf("%s: expected %s", ute.Field, ute.Type.String())
	}
	return err.Error()
}

// Fingerprint changes when the config file or any file or folder it names
// changes (size or modification time), so the runtime can reload after a key
// rotation or certificate renewal.
func Fingerprint(c *Config) string {
	h := sha256.New()
	if c.File != "" {
		if b, err := os.ReadFile(filepath.Clean(c.File)); err == nil {
			h.Write(b)
		}
	}
	stat := func(p string) {
		fi, err := os.Stat(p)
		if err != nil {
			_, _ = fmt.Fprintf(h, "%s|missing\n", p)
			return
		}
		_, _ = fmt.Fprintf(h, "%s|%d|%d\n", p, fi.Size(), fi.ModTime().UnixNano())
		if fi.IsDir() {
			entries, _ := os.ReadDir(p)
			for _, e := range entries {
				if info, err := e.Info(); err == nil {
					_, _ = fmt.Fprintf(h, "%s/%s|%d|%d\n", p, e.Name(), info.Size(), info.ModTime().UnixNano())
				}
			}
		}
	}
	walkStrings(reflect.ValueOf(c).Elem(), "", func(field string, tags tagSet, s *string) {
		if tags.path && *s != "" && *s != "stdout" && *s != "stderr" && field != "decision_log.path" {
			stat(*s)
		}
	})
	return hex.EncodeToString(h.Sum(nil))
}
