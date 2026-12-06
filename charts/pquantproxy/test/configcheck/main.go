// Command configcheck reads `helm template` output and checks that every
// pquantproxy config in the chart's ConfigMap loads (scripts/helm-lint.sh).
//
//	go run ./charts/pquantproxy/test/configcheck RENDERED.yaml
package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/sullom101/pquantproxy/internal/config"
)

type object struct {
	Kind     string `yaml:"kind"`
	Metadata struct {
		Name string `yaml:"name"`
	} `yaml:"metadata"`
	Data map[string]string `yaml:"data"`
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: configcheck RENDERED.yaml")
		os.Exit(2)
	}
	n, err := check(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "configcheck:", err)
		os.Exit(1)
	}
	fmt.Printf("configcheck: %d pquantproxy configs load\n", n)
}

// check loads every *.yaml entry of the ConfigMaps whose name ends in
// -config or -sidecar and returns how many there were.
func check(path string) (int, error) {
	raw, err := os.ReadFile(filepath.Clean(path)) //nolint:gosec // test helper: the file scripts/helm-lint.sh rendered
	if err != nil {
		return 0, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var errs []error
	count := 0
	for {
		var o object
		if err := dec.Decode(&o); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return count, err
		}
		if o.Kind != "ConfigMap" || (!strings.HasSuffix(o.Metadata.Name, "-config") && !strings.HasSuffix(o.Metadata.Name, "-sidecar")) {
			continue
		}
		keys := make([]string, 0, len(o.Data))
		for k := range o.Data {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if !strings.HasSuffix(k, ".yaml") {
				continue
			}
			count++
			if _, err := config.Parse([]byte(o.Data[k]), "yaml", "/etc/pquantproxy/config", func(string) (string, bool) { return "", false }); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", k, err))
			}
		}
	}
	if count == 0 {
		errs = append(errs, errors.New("no pquantproxy config found in the rendered chart"))
	}
	return count, errors.Join(errs...)
}
