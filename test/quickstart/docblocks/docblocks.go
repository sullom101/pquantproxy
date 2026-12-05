// Package docblocks extracts the shell commands a docs page marks for
// testing: fenced code blocks whose info string carries
// {data-test="NAME"}, such as
//
//	```bash {data-test="quickstart"}
//	docker compose -f deploy/compose/quickstart/compose.yaml run --build --rm client
//	```
//
// test/integration/quickstart_test.go runs the quickstart's blocks
// verbatim, so the page can't drift from what works.
package docblocks

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Extract returns the bodies of the blocks in file tagged with name, in
// page order.
func Extract(file, name string) ([]string, error) {
	f, err := os.Open(filepath.Clean(file))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	tag := fmt.Sprintf("{data-test=%q}", name)
	var blocks []string
	var cur *strings.Builder
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		trim := strings.TrimSpace(line)
		switch {
		case cur == nil && strings.HasPrefix(trim, "```") && strings.Contains(trim, tag):
			cur = &strings.Builder{}
		case cur != nil && trim == "```":
			blocks = append(blocks, cur.String())
			cur = nil
		case cur != nil:
			cur.WriteString(line + "\n")
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if cur != nil {
		return nil, fmt.Errorf("%s: a %s block is not closed", file, tag)
	}
	return blocks, nil
}
