package config

import (
	"bytes"
	"encoding/json"
	"fmt"

	"go.yaml.in/yaml/v3"
)

// Marshal writes c as "yaml" or "json". Fields keep the order of the schema
// and empty fields are left out.
func Marshal(c *Config, format string) ([]byte, error) {
	js, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil, err
	}
	switch format {
	case "json":
		return append(js, '\n'), nil
	case "yaml":
		return JSONToYAML(js)
	}
	return nil, fmt.Errorf("unknown format %q", format)
}

// JSONToYAML re-encodes JSON as block-style YAML, keeping key order.
func JSONToYAML(js []byte) ([]byte, error) {
	// JSON is YAML, so the YAML parser reads it into a node tree that keeps
	// the order of keys; clearing the flow and quote styles gives ordinary
	// block YAML.
	var n yaml.Node
	if err := yaml.Unmarshal(js, &n); err != nil {
		return nil, err
	}
	plain(&n)
	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(&n); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func plain(n *yaml.Node) {
	n.Style = 0
	if n.Kind == yaml.ScalarNode && n.Tag == "!!str" {
		// Keep quotes where a plain scalar would read as another type
		// (true, 1.0, null, off-looking words are fine in YAML 1.2).
		var probe any
		if err := yaml.Unmarshal([]byte(n.Value), &probe); err != nil {
			n.Style = yaml.DoubleQuotedStyle
		} else if _, ok := probe.(string); !ok {
			n.Style = yaml.DoubleQuotedStyle
		}
	}
	for _, c := range n.Content {
		plain(c)
	}
}
