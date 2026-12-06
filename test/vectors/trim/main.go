// Command trim copies the parts of the upstream ACVP and Wycheproof vector
// files that pquantproxy tests into test/vectors, keeping the total small.
//
// Usage: go run ./test/vectors/trim -acvp <ACVP-Server>/gen-val/json-files -wycheproof <wycheproof>/testvectors_v1 -out test/vectors
//
// Rules:
//   - only parameter sets pquantproxy supports;
//   - groups that can run keep a few positive tests (shortest first) and,
//     for sigVer, every negative test;
//   - groups that cannot run (interfaces the library does not expose) are
//     kept with an empty test list, so the test log shows them as skipped;
//   - Wycheproof: every group keeps at least one test and every flag keeps
//     at least one test.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/sullom101/pquantproxy/test/vectors"
)

// ACVP directories read, and the file name each is written to.
var acvpFiles = []struct{ dir, out, alg, mode string }{
	{"ML-DSA-keyGen-FIPS204", "ML-DSA-keyGen.json", "ML-DSA", "keyGen"},
	{"ML-DSA-sigGen-FIPS204-tr1", "ML-DSA-sigGen.json", "ML-DSA", "sigGen"},
	{"ML-DSA-sigVer-FIPS204", "ML-DSA-sigVer.json", "ML-DSA", "sigVer"},
	{"SLH-DSA-keyGen-FIPS205", "SLH-DSA-keyGen.json", "SLH-DSA", "keyGen"},
	{"SLH-DSA-sigGen-FIPS205", "SLH-DSA-sigGen.json", "SLH-DSA", "sigGen"},
	{"SLH-DSA-sigVer-FIPS205", "SLH-DSA-sigVer.json", "SLH-DSA", "sigVer"},
}

// WycheproofFiles are the Wycheproof files kept.
var WycheproofFiles = []string{"mldsa_44_verify_test.json", "mldsa_65_verify_test.json", "mldsa_87_verify_test.json"}

const positives = 1 // positive tests kept per runnable group (negatives are all kept)

func main() {
	acvp := flag.String("acvp", "", "ACVP-Server gen-val/json-files folder")
	wp := flag.String("wycheproof", "", "wycheproof testvectors_v1 folder")
	out := flag.String("out", "test/vectors", "output folder")
	flag.Parse()
	if *acvp == "" || *wp == "" {
		flag.Usage()
		os.Exit(2)
	}
	for _, f := range acvpFiles {
		if err := trimACVP(filepath.Join(*acvp, f.dir, "internalProjection.json"), filepath.Join(*out, "acvp", f.out), f.alg, f.mode); err != nil {
			fail(err)
		}
	}
	for _, f := range WycheproofFiles {
		if err := trimWycheproof(filepath.Join(*wp, f), filepath.Join(*out, "wycheproof", f)); err != nil {
			fail(err)
		}
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "trim:", err)
	os.Exit(1)
}

func load(path string) (map[string]any, error) {
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	var m map[string]any
	return m, json.Unmarshal(b, &m)
}

func save(path string, v any) error {
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	return os.WriteFile(filepath.Clean(path), append(b, '\n'), 0o644) //nolint:gosec // public test vectors
}

func size(v any) int { b, _ := json.Marshal(v); return len(b) }

func trimACVP(in, out, alg, mode string) error {
	doc, err := load(in)
	if err != nil {
		return err
	}
	groups, _ := doc["testGroups"].([]any)
	var kept []any
	for _, gi := range groups {
		g := vectors.Group(gi.(map[string]any))
		if !vectors.Wanted(alg, g) {
			continue
		}
		tests, _ := g["tests"].([]any)
		ok, _ := vectors.Support(alg, mode, g)
		var keep []any
		if ok {
			var pos, neg []map[string]any
			for _, ti := range tests {
				t := ti.(map[string]any)
				delete(t, "deferred")
				if alg == "ML-DSA" && mode != "keyGen" {
					delete(t, "sk") // the expanded key; seeds are used instead
				}
				if passed, isVer := t["testPassed"].(bool); isVer && !passed {
					neg = append(neg, t)
				} else {
					pos = append(pos, t)
				}
			}
			sort.SliceStable(pos, func(i, j int) bool { return size(pos[i]) < size(pos[j]) })
			n := positives
			if mode == "keyGen" {
				n = 3
			}
			for i := 0; i < len(pos) && i < n; i++ {
				keep = append(keep, pos[i])
			}
			for _, t := range neg {
				keep = append(keep, t)
			}
		}
		if keep == nil {
			keep = []any{}
		}
		g["tests"] = keep
		kept = append(kept, map[string]any(g))
	}
	doc["testGroups"] = kept
	doc["trimmedBy"] = "scripts/fetch-vectors.sh (test/vectors/trim)"
	return save(out, doc)
}

func trimWycheproof(in, out string) error {
	doc, err := load(in)
	if err != nil {
		return err
	}
	groups, _ := doc["testGroups"].([]any)
	type ref struct {
		g, t  int
		size  int
		flags []string
	}
	var all []ref
	for gi, g := range groups {
		for ti, t := range g.(map[string]any)["tests"].([]any) {
			tm := t.(map[string]any)
			var flags []string
			for _, f := range tm["flags"].([]any) {
				flags = append(flags, f.(string))
			}
			all = append(all, ref{gi, ti, size(tm), flags})
		}
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].size < all[j].size })
	keep := map[[2]int]bool{}
	flagCount := map[string]int{}
	groupHas := map[int]bool{}
	pick := func(r ref) {
		if keep[[2]int{r.g, r.t}] {
			return
		}
		keep[[2]int{r.g, r.t}] = true
		groupHas[r.g] = true
		for _, f := range r.flags {
			flagCount[f]++
		}
	}
	for _, r := range all { // smallest test of each group
		if !groupHas[r.g] {
			pick(r)
		}
	}
	for _, r := range all { // then until every flag has a test
		for _, f := range r.flags {
			if flagCount[f] < 1 {
				pick(r)
				break
			}
		}
	}
	total := 0
	for gi, g := range groups {
		gm := g.(map[string]any)
		var tests []any
		for ti, t := range gm["tests"].([]any) {
			if keep[[2]int{gi, ti}] {
				tests = append(tests, t)
			}
		}
		gm["tests"] = tests
		total += len(tests)
	}
	doc["numberOfTests"] = total
	doc["trimmedBy"] = "scripts/fetch-vectors.sh (test/vectors/trim)"
	return save(out, doc)
}
