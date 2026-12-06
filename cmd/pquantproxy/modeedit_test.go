package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sullom101/pquantproxy/internal/config"
	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/keys/local"
)

// setupModeDir writes a guard config with comments, and the public keys it
// names, into a temp dir.
func setupModeDir(t *testing.T, cfg string) string {
	t.Helper()
	td := t.TempDir()
	if _, err := local.Generate(filepath.Join(td, "keys"), keys.MLDSA65); err != nil {
		t.Fatal(err)
	}
	if _, err := local.ExportPublic(filepath.Join(td, "keys"), filepath.Join(td, "pub")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(td, "pquantproxy.yaml")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func readGuardFixture(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("testdata/mode/guard.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestEditModeYAML(t *testing.T) {
	src := readGuardFixture(t)
	noPolicy, _, _ := strings.Cut(src, "policy:")
	noRules := noPolicy + "policy:\n  default:\n    mode: monitor\n"
	dir := filepath.Dir(setupModeDir(t, ""))
	for _, c := range []struct {
		name, src string
		t         modeTarget
		mode      string
		from      string
		added     bool
		warnings  int
	}{
		{"route-quoted", src, modeTarget{route: "billing"}, "enforce", "monitor", false, 0},
		{"route-unset", src, modeTarget{route: "reports"}, "enforce", "", false, 0},
		{"rule", src, modeTarget{rule: "okta-users"}, "enforce", "monitor", false, 0},
		{"idp-existing", src, modeTarget{idp: "okta"}, "enforce", "monitor", false, 1},
		{"idp-new", src, modeTarget{idp: "corp"}, "enforce", "", true, 2},
		{"idp-no-policy", noPolicy, modeTarget{idp: "corp"}, "enforce", "", true, 1},
		{"idp-no-rules", noRules, modeTarget{idp: "corp"}, "enforce", "", true, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			ed, err := editMode([]byte(c.src), "yaml", c.t, c.mode)
			if err != nil {
				t.Fatal(err)
			}
			if ed.from != c.from || ed.added != c.added || len(ed.warnings) != c.warnings {
				t.Errorf("from %q added %v warnings %q", ed.from, ed.added, ed.warnings)
			}
			golden(t, "testdata/mode/"+c.name+".yaml.golden", string(ed.out))
			// Every comment survives, and the result loads.
			for _, line := range strings.Split(c.src, "\n") {
				if i := strings.Index(line, "#"); i >= 0 && !strings.Contains(string(ed.out), line[i:]) {
					t.Errorf("lost comment %q", line[i:])
				}
			}
			if _, err := config.Parse(ed.out, "yaml", dir, nil); err != nil {
				t.Errorf("edited config does not load: %v", err)
			}
		})
	}
}

func TestEditModeErrors(t *testing.T) {
	src := readGuardFixture(t)
	for _, c := range []struct {
		src  string
		t    modeTarget
		want string
	}{
		{src, modeTarget{route: "nope"}, `no route named "nope" (routes: billing, reports)`},
		{src, modeTarget{rule: "nope"}, `no policy rule named "nope"`},
		{"version: 2\nroutes: [{name: a, role: guard, mode: monitor}]\n", modeTarget{route: "a"}, "flow style"},
		{"version: 2\npolicy: {rules: []}\n", modeTarget{idp: "corp"}, "flow style"},
		{"- not a mapping\n", modeTarget{route: "a"}, "not a YAML mapping"},
	} {
		_, err := editMode([]byte(c.src), "yaml", c.t, "enforce")
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v, want %q", c.t, err, c.want)
		}
	}
	if _, err := editMode([]byte("{"), "json", modeTarget{route: "a"}, "enforce"); err == nil {
		t.Error("bad JSON accepted")
	}
	if !errors.Is(errFlowStyle, errFlowStyle) {
		t.Fatal("unreachable")
	}
}

func TestEditModeJSON(t *testing.T) {
	src := `{"version": 2, "routes": [{"name": "billing", "role": "guard", "mode": "monitor"}, {"role": "guard", "match": {"path_prefix": "/x"}}],
	"policy": {"rules": [{"name": "all", "match": {}, "mode": "monitor"}]}}`
	for _, c := range []struct {
		name  string
		t     modeTarget
		from  string
		added bool
	}{
		{"json-route", modeTarget{route: "billing"}, "monitor", false},
		{"json-default-name", modeTarget{route: "route-2"}, "", false},
		{"json-rule", modeTarget{rule: "all"}, "monitor", false},
		{"json-idp-new", modeTarget{idp: "corp"}, "", true},
	} {
		ed, err := editMode([]byte(src), "json", c.t, "enforce")
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if ed.from != c.from || ed.added != c.added {
			t.Errorf("%s: from %q added %v", c.name, ed.from, ed.added)
		}
		golden(t, "testdata/mode/"+c.name+".json.golden", string(ed.out))
	}
	ed, _ := editMode([]byte(src), "json", modeTarget{idp: "corp"}, "enforce")
	if len(ed.warnings) != 2 {
		t.Errorf("warnings %q", ed.warnings)
	}
	for _, tg := range []modeTarget{{route: "nope"}, {rule: "nope"}} {
		if _, err := editMode([]byte(src), "json", tg, "enforce"); err == nil {
			t.Errorf("%v accepted", tg)
		}
	}
}
