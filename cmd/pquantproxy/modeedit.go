package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// modeTarget names what enforce or monitor changes: a route, the rule for
// an IdP, or a policy rule by name.
type modeTarget struct{ route, idp, rule string }

func (t modeTarget) String() string {
	switch {
	case t.route != "":
		return "route " + t.route
	case t.idp != "":
		return "IdP " + t.idp
	}
	return "rule " + t.rule
}

// modeEdit is the result of an edit.
type modeEdit struct {
	out      []byte
	from     string   // previous mode ("" if none was set)
	added    bool     // a new rule was added for the IdP
	warnings []string // things that may stop the change from taking effect
}

var errFlowStyle = errors.New("this part of the config is written in flow style ({...} or [...]); change the mode by hand")

// editMode changes the mode of t to mode. YAML is edited in place so
// comments and layout stay as they are; JSON is rewritten with sorted keys
// and two-space indentation.
func editMode(data []byte, format string, t modeTarget, mode string) (modeEdit, error) {
	if format == "json" {
		return editModeJSON(data, t, mode)
	}
	return editModeYAML(data, t, mode)
}

// --- YAML -----------------------------------------------------------------

func mapGet(m *yaml.Node, k string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == k {
			return m.Content[i+1]
		}
	}
	return nil
}

func scalar(m *yaml.Node, path ...string) string {
	n := m
	for _, p := range path {
		n = mapGet(n, p)
	}
	if n == nil || n.Kind != yaml.ScalarNode {
		return ""
	}
	return n.Value
}

// lastLine is the last source line a node (or any child) starts on.
func lastLine(n *yaml.Node) int {
	l := n.Line
	for _, c := range n.Content {
		l = max(l, lastLine(c))
	}
	return l
}

// textEdit replaces or inserts text at line/column positions (1-based).
type textEdit struct {
	lines []string
}

func newTextEdit(data []byte) *textEdit {
	s := string(data)
	if !strings.HasSuffix(s, "\n") {
		s += "\n"
	}
	return &textEdit{lines: strings.SplitAfter(s, "\n")}
}

// replace swaps n characters at line, column for repl.
func (e *textEdit) replace(line, col, n int, repl string) error {
	if line < 1 || line > len(e.lines) {
		return errors.New("position outside the file")
	}
	r := []rune(e.lines[line-1])
	if col < 1 || col-1+n > len(r) {
		return errors.New("position outside the line")
	}
	e.lines[line-1] = string(r[:col-1]) + repl + string(r[col-1+n:])
	return nil
}

// insertAfter adds text (ending in a newline) after line (0 = at the start,
// len(lines) = at the end).
func (e *textEdit) insertAfter(line int, text string) {
	// Drop the empty element SplitAfter leaves after a final newline.
	if n := len(e.lines); n > 0 && e.lines[n-1] == "" {
		e.lines = e.lines[:n-1]
	}
	line = min(line, len(e.lines))
	e.lines = slices.Insert(e.lines, line, text)
}

func (e *textEdit) bytes() []byte { return []byte(strings.Join(e.lines, "")) }

// tokenLen is how many characters a scalar takes in the source.
func tokenLen(n *yaml.Node) int {
	l := len([]rune(n.Value))
	if n.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle) != 0 {
		l += 2
	}
	return l
}

// setYAMLMode sets "mode" in the block mapping m.
func setYAMLMode(e *textEdit, m *yaml.Node, mode string) (string, error) {
	if m.Style&yaml.FlowStyle != 0 {
		return "", errFlowStyle
	}
	if v := mapGet(m, "mode"); v != nil {
		if v.Kind != yaml.ScalarNode || strings.Contains(v.Value, "\n") {
			return "", errors.New("mode is not a plain value; change it by hand")
		}
		return v.Value, e.replace(v.Line, v.Column, tokenLen(v), mode)
	}
	// No mode yet: add one after a single-line key: value pair.
	for i := 0; i+1 < len(m.Content); i += 2 {
		k, v := m.Content[i], m.Content[i+1]
		if v.Kind == yaml.ScalarNode && v.Line == k.Line && !strings.Contains(v.Value, "\n") && v.Style&(yaml.LiteralStyle|yaml.FoldedStyle) == 0 {
			e.insertAfter(k.Line, strings.Repeat(" ", k.Column-1)+"mode: "+mode+"\n")
			return "", nil
		}
	}
	return "", errors.New("found no place to add mode; add it by hand")
}

func editModeYAML(data []byte, t modeTarget, mode string) (modeEdit, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return modeEdit{}, err
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return modeEdit{}, errors.New("the config is not a YAML mapping")
	}
	root := doc.Content[0]
	e := newTextEdit(data)
	var res modeEdit
	routes := mapGet(root, "routes")
	rules := mapGet(mapGet(root, "policy"), "rules")
	var err error
	switch {
	case t.route != "":
		item := findRoute(routes, t.route)
		if item == nil {
			return res, fmt.Errorf("there is no route named %q (routes: %s)", t.route, strings.Join(routeNames(routes), ", "))
		}
		res.from, err = setYAMLMode(e, item, mode)
	case t.rule != "":
		item := findRule(rules, func(r *yaml.Node) bool { return scalar(r, "name") == t.rule })
		if item == nil {
			return res, fmt.Errorf("there is no policy rule named %q", t.rule)
		}
		res.from, err = setYAMLMode(e, item, mode)
	default:
		item := findRule(rules, func(r *yaml.Node) bool { return idpOnly(r, t.idp) })
		if item != nil {
			res.from, err = setYAMLMode(e, item, mode)
		} else {
			res.added = true
			err = addYAMLRule(e, root, t.idp, mode)
		}
		res.warnings = idpWarningsYAML(routes, rules, t.idp, item)
	}
	if err != nil {
		return res, err
	}
	res.out = e.bytes()
	return res, nil
}

func items(seq *yaml.Node) []*yaml.Node {
	if seq == nil || seq.Kind != yaml.SequenceNode {
		return nil
	}
	return seq.Content
}

func routeName(item *yaml.Node, i int) string {
	if n := scalar(item, "name"); n != "" {
		return n
	}
	return fmt.Sprintf("route-%d", i+1) // the default name the loader gives
}

func findRoute(routes *yaml.Node, name string) *yaml.Node {
	for i, it := range items(routes) {
		if routeName(it, i) == name {
			return it
		}
	}
	return nil
}

func routeNames(routes *yaml.Node) []string {
	var out []string
	for i, it := range items(routes) {
		out = append(out, routeName(it, i))
	}
	if out == nil {
		out = []string{"none"}
	}
	return out
}

func findRule(rules *yaml.Node, ok func(*yaml.Node) bool) *yaml.Node {
	for _, it := range items(rules) {
		if ok(it) {
			return it
		}
	}
	return nil
}

// idpOnly reports whether a rule matches exactly one IdP and nothing else.
func idpOnly(r *yaml.Node, idp string) bool {
	m := mapGet(r, "match")
	if scalar(m, "idp") != idp {
		return false
	}
	for _, k := range []string{"route", "protocol", "client_id", "path_prefix", "host"} {
		if scalar(m, k) != "" {
			return false
		}
	}
	return true
}

func ruleYAML(indent, idp, mode string) string {
	return indent + "- name: idp-" + idp + "\n" +
		indent + "  match:\n" +
		indent + "    idp: " + idp + "\n" +
		indent + "  mode: " + mode + "\n"
}

// addYAMLRule appends a rule for idp to policy.rules, creating the policy
// section or the rules list when missing.
func addYAMLRule(e *textEdit, root *yaml.Node, idp, mode string) error {
	policy := mapGet(root, "policy")
	if policy == nil {
		e.insertAfter(len(e.lines), "policy:\n  rules:\n"+ruleYAML("    ", idp, mode))
		return nil
	}
	if policy.Style&yaml.FlowStyle != 0 || policy.Kind != yaml.MappingNode {
		return errFlowStyle
	}
	rules := mapGet(policy, "rules")
	if rules == nil {
		if len(policy.Content) == 0 {
			return errFlowStyle
		}
		indent := strings.Repeat(" ", policy.Content[0].Column-1)
		e.insertAfter(lastLine(policy), indent+"rules:\n"+ruleYAML(indent+"  ", idp, mode))
		return nil
	}
	if rules.Style&yaml.FlowStyle != 0 || len(rules.Content) == 0 {
		return errFlowStyle
	}
	first := rules.Content[0]
	dash := max(first.Column-3, 0)
	e.insertAfter(lastLine(rules), ruleYAML(strings.Repeat(" ", dash), idp, mode))
	return nil
}

// idpWarningsYAML lists rules and routes that can stop a change of the IdP
// rule from taking effect: route modes and earlier rules come first.
func idpWarningsYAML(routes, rules *yaml.Node, idp string, target *yaml.Node) []string {
	var w []string
	for i, it := range items(routes) {
		if m := scalar(it, "mode"); m != "" {
			w = append(w, fmt.Sprintf("Route %s sets mode: %s. A route's mode is checked before policy rules, so requests on that route keep mode %s.", routeName(it, i), m, m))
		}
	}
	for _, it := range items(rules) {
		if it == target {
			break
		}
		mi := scalar(it, "match", "idp")
		if mi == "" || mi == idp {
			w = append(w, fmt.Sprintf("Rule %s comes earlier and can match requests from %s; where it matches, its mode (%s) wins.", nonEmpty(scalar(it, "name"), "(unnamed)"), idp, scalar(it, "mode")))
		}
	}
	return w
}

func nonEmpty(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// --- JSON -----------------------------------------------------------------

func editModeJSON(data []byte, t modeTarget, mode string) (modeEdit, error) {
	var res modeEdit
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var root map[string]any
	if err := d.Decode(&root); err != nil {
		return res, err
	}
	routes, _ := root["routes"].([]any)
	policy, _ := root["policy"].(map[string]any)
	rules, _ := policy["rules"].([]any)
	str := func(m map[string]any, k string) string { s, _ := m[k].(string); return s }
	set := func(m map[string]any) { res.from = str(m, "mode"); m["mode"] = mode }
	switch {
	case t.route != "":
		var names []string
		found := false
		for i, r := range routes {
			m, _ := r.(map[string]any)
			n := nonEmpty(str(m, "name"), fmt.Sprintf("route-%d", i+1))
			names = append(names, n)
			if n == t.route && m != nil {
				set(m)
				found = true
				break
			}
		}
		if !found {
			return res, fmt.Errorf("there is no route named %q (routes: %s)", t.route, strings.Join(nonEmptyList(names), ", "))
		}
	case t.rule != "":
		found := false
		for _, r := range rules {
			if m, _ := r.(map[string]any); m != nil && str(m, "name") == t.rule {
				set(m)
				found = true
				break
			}
		}
		if !found {
			return res, fmt.Errorf("there is no policy rule named %q", t.rule)
		}
	default:
		var target map[string]any
		for _, r := range rules {
			m, _ := r.(map[string]any)
			match, _ := m["match"].(map[string]any)
			if str(match, "idp") == t.idp && len(match) == 1 {
				target = m
				break
			}
		}
		for i, r := range routes {
			m, _ := r.(map[string]any)
			if rm := str(m, "mode"); rm != "" {
				res.warnings = append(res.warnings, fmt.Sprintf("Route %s sets mode: %s. A route's mode is checked before policy rules, so requests on that route keep mode %s.", nonEmpty(str(m, "name"), fmt.Sprintf("route-%d", i+1)), rm, rm))
			}
		}
		for _, r := range rules {
			m, _ := r.(map[string]any)
			if target != nil && fmt.Sprint(m) == fmt.Sprint(target) {
				break
			}
			match, _ := m["match"].(map[string]any)
			if mi := str(match, "idp"); mi == "" || mi == t.idp {
				res.warnings = append(res.warnings, fmt.Sprintf("Rule %s comes earlier and can match requests from %s; where it matches, its mode (%s) wins.", nonEmpty(str(m, "name"), "(unnamed)"), t.idp, str(m, "mode")))
			}
		}
		if target != nil {
			set(target)
		} else {
			res.added = true
			rules = append(rules, map[string]any{"name": "idp-" + t.idp, "match": map[string]any{"idp": t.idp}, "mode": mode})
			if policy == nil {
				policy = map[string]any{}
				root["policy"] = policy
			}
			policy["rules"] = rules
		}
	}
	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return res, err
	}
	res.out = slices.Concat(out, []byte{'\n'})
	return res, nil
}

func nonEmptyList(l []string) []string {
	if len(l) == 0 {
		return []string{"none"}
	}
	return l
}
