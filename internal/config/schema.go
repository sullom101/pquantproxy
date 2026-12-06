package config

import (
	"encoding/json"
	"reflect"
)

// FieldDoc describes one setting for the generated reference.
type FieldDoc struct {
	Path string // for example routes[].match.host
	Type string // plain type name: text, number, true/false, duration, size, list of text, section, list of sections
	Doc  string
}

// Fields lists every setting in schema order.
func Fields() []FieldDoc {
	var out []FieldDoc
	describe(reflect.TypeFor[Config](), "", &out)
	return out
}

func typeName(t reflect.Type) string {
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t {
	case durationType:
		return "duration"
	case sizeType:
		return "size"
	}
	switch t.Kind() {
	case reflect.String:
		return "text"
	case reflect.Int, reflect.Int64:
		return "number"
	case reflect.Float64:
		return "number"
	case reflect.Bool:
		return "true/false"
	case reflect.Struct:
		return "section"
	case reflect.Slice:
		if e := t.Elem(); e.Kind() == reflect.Struct {
			return "list of sections"
		}
		return "list of " + typeName(t.Elem())
	}
	return t.Kind().String()
}

func describe(t reflect.Type, prefix string, out *[]FieldDoc) {
	for i := range t.NumField() {
		f := t.Field(i)
		name := jsonName(f)
		if name == "" {
			continue
		}
		path := join(prefix, name)
		*out = append(*out, FieldDoc{Path: path, Type: typeName(f.Type), Doc: f.Tag.Get("doc")})
		ft := f.Type
		if ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		switch {
		case ft.Kind() == reflect.Struct && ft != durationType:
			describe(ft, path, out)
		case ft.Kind() == reflect.Slice && ft.Elem().Kind() == reflect.Struct:
			describe(ft.Elem(), path+"[]", out)
		}
	}
}

// JSONSchema returns a JSON Schema (draft 2020-12) for the config file, for
// editors that check YAML and JSON as you type.
func JSONSchema() ([]byte, error) {
	s := schemaOf(reflect.TypeFor[Config]())
	s["$schema"] = "https://json-schema.org/draft/2020-12/schema"
	s["title"] = "pquantproxy configuration, version 2"
	s["required"] = []string{"version"}
	return json.MarshalIndent(s, "", "  ")
}

func schemaOf(t reflect.Type) map[string]any {
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t {
	case durationType:
		return map[string]any{"type": "string", "pattern": `^([0-9]+(\.[0-9]+)?(ns|us|µs|ms|s|m|h))+$`}
	case sizeType:
		return map[string]any{"type": []string{"string", "integer"}, "pattern": `^[0-9]+\s*(B|KB|MB|GB|KiB|MiB|GiB)?$`}
	}
	switch t.Kind() {
	case reflect.String:
		return map[string]any{"type": "string"}
	case reflect.Int, reflect.Int64:
		return map[string]any{"type": "integer"}
	case reflect.Float64:
		return map[string]any{"type": "number"}
	case reflect.Bool:
		return map[string]any{"type": "boolean"}
	case reflect.Slice:
		return map[string]any{"type": "array", "items": schemaOf(t.Elem())}
	case reflect.Struct:
		props := map[string]any{}
		for i := range t.NumField() {
			f := t.Field(i)
			name := jsonName(f)
			if name == "" {
				continue
			}
			p := schemaOf(f.Type)
			if d := f.Tag.Get("doc"); d != "" {
				p["description"] = d
			}
			props[name] = p
		}
		return map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	}
	return map[string]any{}
}
