// Package report builds the evidence report from decision logs, the config
// and (optionally) the live /status of edges: coverage, enforcement
// history, what still relies on classical signatures, the cryptography in
// use, key management, and a mapping to the post-quantum vendor questions
// of ASD's ACSC, CISA and NSA (November 2026) and CNSA 2.0.
//
// What it writes: counts, names of IdPs, routes, rules and clients, key IDs
// and algorithms. Never tokens, request IDs, IP addresses or subjects;
// subjects appear only with a subject key, and then only as an HMAC.
package report

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	_ "embed" // mapping.yaml
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/sullom101/pquantproxy/internal/config"
	"github.com/sullom101/pquantproxy/internal/coverage"
	"github.com/sullom101/pquantproxy/internal/decision"
	"github.com/sullom101/pquantproxy/internal/keyset"
	"github.com/sullom101/pquantproxy/internal/policy"
)

//go:embed mapping.yaml
var mappingYAML []byte

// Options says what to report on.
type Options struct {
	Logs       []string       // decision log files; .gz files are decompressed
	Config     *config.Config // the config in force now
	Edges      []EdgeStatus   // live /status of edges, optional
	From, To   time.Time      // the period
	Generated  time.Time
	SubjectKey []byte // when set, subjects are listed as HMAC-SHA256 values
}

// EdgeStatus is what the report reads from an edge's /status.
type EdgeStatus struct {
	Edge       string `json:"edge"`
	ConfigHash string `json:"config_hash"`
	Signer     *struct {
		Backend   string `json:"backend"`
		KID       string `json:"kid"`
		Algorithm string `json:"algorithm"`
		Fallback  string `json:"fallback_kid,omitempty"`
	} `json:"signer,omitempty"`
}

// FetchStatus reads /status from an edge's admin address.
func FetchStatus(ctx context.Context, admin string, client *http.Client) (EdgeStatus, error) {
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	u := strings.TrimRight(admin, "/")
	if !strings.Contains(u, "://") {
		u = "http://" + u
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u+"/status", nil)
	if err != nil {
		return EdgeStatus{}, err
	}
	if tok := os.Getenv(coverage.AdminTokenEnv); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := client.Do(req)
	if err != nil {
		return EdgeStatus{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusUnauthorized {
		return EdgeStatus{}, fmt.Errorf("%s/status needs the admin token: put the contents of the proxy's admin_token_file in the environment variable %s", u, coverage.AdminTokenEnv)
	}
	if resp.StatusCode != http.StatusOK {
		return EdgeStatus{}, fmt.Errorf("%s/status answered %s", u, resp.Status)
	}
	var s EdgeStatus
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&s); err != nil {
		return EdgeStatus{}, fmt.Errorf("%s/status: %w", u, err)
	}
	s.Edge = admin
	return s, nil
}

// Report is the evidence report. Its JSON form is the -format json output.
type Report struct {
	Generated  time.Time `json:"generated"`
	From       time.Time `json:"from"`
	To         time.Time `json:"to"`
	ConfigFile string    `json:"config_file"`
	ConfigHash string    `json:"config_hash"`
	Profile    string    `json:"profile"`
	LogFiles   int       `json:"log_files"`
	Lines      int64     `json:"lines"`         // decision log lines in the period
	BadLines   int64     `json:"skipped_lines"` // lines that were not valid JSON
	Routes     []string  `json:"routes"`        // guard routes in the config
	SeenRoutes []string  `json:"seen_routes"`   // routes with decisions in the period

	Coverage    []CoverageRow `json:"coverage"`
	Daily       []DayRow      `json:"daily"`
	Denied      []Count       `json:"denied_by_reason"`
	Enforcement []RuleRow     `json:"enforcement"`
	Changes     []Change      `json:"policy_changes"`
	Remaining   []Remaining   `json:"remaining_classical"`
	// Gaps are config mistakes that make rules do less than they say.
	Gaps       []config.PolicyGap `json:"policy_gaps,omitzero"`
	Inventory  Inventory          `json:"inventory"`
	Keysets    []KeysetRow        `json:"keysets"`
	NextExpiry []Expiry           `json:"next_expiry"`
	Mapping    Mapping            `json:"questionnaire_mapping"`
	CNSA2      []string           `json:"cnsa2_findings"`
	Subjects   []Count            `json:"subjects_with_unsigned_logins,omitempty"`
	Limits     []string           `json:"method_and_limits"`
}

// CoverageRow counts one IdP and protocol over the period.
type CoverageRow struct {
	IDP         string  `json:"idp"`
	Protocol    string  `json:"protocol"`
	Checked     int64   `json:"checked"` // decisions other than off
	PQ          int64   `json:"pq_verified"`
	Countersig  int64   `json:"by_countersig"`
	Native      int64   `json:"by_native"`
	MonitorPass int64   `json:"monitor_passes"`
	Denied      int64   `json:"denied"`
	Off         int64   `json:"off"`
	Share       float64 `json:"share"` // PQ / Checked
}

// DayRow is one day of one IdP and protocol.
type DayRow struct {
	Day      string  `json:"day"` // YYYY-MM-DD, UTC
	IDP      string  `json:"idp"`
	Protocol string  `json:"protocol"`
	Checked  int64   `json:"checked"`
	PQ       int64   `json:"pq_verified"`
	Share    float64 `json:"share"`
}

// Count is a name and a number.
type Count struct {
	Name  string `json:"name"`
	Count int64  `json:"count"`
}

// RuleRow is the enforcement state of one rule.
type RuleRow struct {
	Rule  string `json:"rule"`
	Mode  string `json:"mode"`
	Since string `json:"enforced_since"` // RFC 3339, or a plain-words note
	// Gap says why the rule does less than its mode suggests, if it does.
	Gap string `json:"gap,omitempty"`
}

// Change is one policy_change event.
type Change struct {
	Time    time.Time `json:"time"`
	Rule    string    `json:"rule"`
	OldMode string    `json:"old_mode"`
	NewMode string    `json:"new_mode"`
}

// Remaining is a path that still passes without a post-quantum signature.
type Remaining struct {
	IDP      string `json:"idp"`
	Route    string `json:"route"`
	Client   string `json:"client"`
	Unsigned int64  `json:"unsigned"`
	Fix      string `json:"fix"`
}

// Inventory lists the cryptography in use.
type Inventory struct {
	Algorithms []Count     `json:"algorithms"` // in verified or rejected signatures
	KIDs       []KIDRow    `json:"kids"`
	Accepted   []Accepted  `json:"accepted_by_idp"`
	Signers    []SignerRow `json:"signers"`
	Roots      []RootRow   `json:"keyset_roots"`
	TLSGroups  []Count     `json:"tls_groups"`
	TLSPQShare float64     `json:"tls_pq_share"`
	TLSNote    string      `json:"tls_note,omitempty"`
}

// KIDRow is one key ID seen in the logs.
type KIDRow struct {
	KID   string    `json:"kid"`
	Alg   string    `json:"alg"`
	First time.Time `json:"first_seen"`
	Last  time.Time `json:"last_seen"`
	Count int64     `json:"count"`
}

// Accepted is what one IdP's countersignatures or native tokens may use.
type Accepted struct {
	IDP        string   `json:"idp"`
	How        string   `json:"how"` // countersig (key set or key folder) or native
	Algorithms []string `json:"algorithms"`
}

// SignerRow is one signer.
type SignerRow struct {
	Where     string `json:"where"` // "this config" or an edge admin address
	Backend   string `json:"backend"`
	Algorithm string `json:"algorithm"`
	KID       string `json:"kid,omitempty"`
}

// RootRow is one pinned key-set root.
type RootRow struct {
	IDP string `json:"idp"`
	Alg string `json:"alg"`
	KID string `json:"kid"`
}

// KeysetRow is one key set a guard started using.
type KeysetRow struct {
	IDP       string    `json:"idp"`
	Seq       uint64    `json:"seq"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
	FirstSeen time.Time `json:"first_seen"`
	KIDs      []string  `json:"kids"`
	RootAlg   string    `json:"root_alg"`
}

// Expiry is the expiry of the newest key set of an IdP.
type Expiry struct {
	IDP       string    `json:"idp"`
	Seq       uint64    `json:"seq"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Mapping is internal/report/mapping.yaml.
type Mapping struct {
	Source string  `json:"source" yaml:"source"`
	Themes []Theme `json:"themes" yaml:"themes"`
}

// Theme maps one questionnaire theme to report sections.
type Theme struct {
	Theme    string `json:"theme" yaml:"theme"`
	Sections []int  `json:"sections" yaml:"sections"`
	Evidence string `json:"evidence" yaml:"evidence"`
}

// LoadMapping parses the embedded mapping.
func LoadMapping() (Mapping, error) {
	var m Mapping
	err := yaml.Unmarshal(mappingYAML, &m)
	return m, err
}

type covKey struct{ idp, protocol string }

type agg struct {
	cov       map[covKey]*CoverageRow
	daily     map[string]map[covKey]*DayRow
	denied    map[string]int64
	changes   []Change
	remaining map[[3]string]int64
	algs      map[string]int64
	kids      map[string]*KIDRow
	groups    map[string]int64
	fronts    map[string]int64
	keysets   map[string]*KeysetRow
	routes    map[string]bool
	subjects  map[string]int64
	lines     int64
	bad       int64
}

// Build reads the logs and writes the report.
func Build(o Options) (*Report, error) {
	if o.Config == nil {
		return nil, errors.New("report: no config")
	}
	a := &agg{
		cov: map[covKey]*CoverageRow{}, daily: map[string]map[covKey]*DayRow{}, denied: map[string]int64{},
		remaining: map[[3]string]int64{}, algs: map[string]int64{}, kids: map[string]*KIDRow{},
		groups: map[string]int64{}, fronts: map[string]int64{}, keysets: map[string]*KeysetRow{},
		routes: map[string]bool{}, subjects: map[string]int64{},
	}
	for _, f := range o.Logs {
		if err := a.readFile(f, o); err != nil {
			return nil, err
		}
	}
	m, err := LoadMapping()
	if err != nil {
		return nil, fmt.Errorf("report: mapping.yaml: %w", err)
	}
	r := &Report{
		Generated: o.Generated.UTC(), From: o.From.UTC(), To: o.To.UTC(),
		ConfigFile: o.Config.File, ConfigHash: config.Fingerprint(o.Config), Profile: nonEmpty(o.Config.Profile, "default"),
		LogFiles: len(o.Logs), Lines: a.lines, BadLines: a.bad, Mapping: m,
	}
	for _, rt := range o.Config.Routes {
		if rt.Role == config.RoleGuard {
			r.Routes = append(r.Routes, rt.Name)
		}
	}
	r.SeenRoutes = slices.Sorted(maps.Keys(a.routes))
	a.fill(r, o)
	return r, nil
}

func (a *agg) readFile(path string, o Options) error {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	var rd io.Reader = bufio.NewReader(f)
	br := rd.(*bufio.Reader)
	if magic, _ := br.Peek(2); bytes.Equal(magic, []byte{0x1f, 0x8b}) {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		defer func() { _ = gz.Close() }()
		rd = gz
	}
	sc := bufio.NewScanner(rd)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		b := bytes.TrimSpace(sc.Bytes())
		if len(b) == 0 {
			continue
		}
		var l decision.Line
		if err := json.Unmarshal(b, &l); err != nil {
			a.bad++
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, l.Time)
		if err != nil {
			a.bad++
			continue
		}
		if t.Before(o.From) || !t.Before(o.To) {
			continue
		}
		a.lines++
		a.add(l, t, o)
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

func (a *agg) add(l decision.Line, t time.Time, o Options) {
	switch l.Type {
	case "policy_change":
		a.changes = append(a.changes, Change{Time: t, Rule: l.Rule, OldMode: l.OldMode, NewMode: l.NewMode})
		return
	case "keyset_loaded":
		k := fmt.Sprintf("%s\x00%020d", l.IDP, l.Seq)
		if _, ok := a.keysets[k]; !ok {
			iat, _ := time.Parse(time.RFC3339Nano, l.IssuedAt)
			exp, _ := time.Parse(time.RFC3339Nano, l.ExpiresAt)
			a.keysets[k] = &KeysetRow{IDP: l.IDP, Seq: l.Seq, IssuedAt: iat, ExpiresAt: exp, FirstSeen: t, KIDs: l.KIDs, RootAlg: l.RootAlg}
		}
		return
	case "decision":
	default:
		return
	}
	a.routes[l.Route] = true
	k := covKey{l.IDP, l.Protocol}
	c := a.cov[k]
	if c == nil {
		c = &CoverageRow{IDP: l.IDP, Protocol: l.Protocol}
		a.cov[k] = c
	}
	day := t.UTC().Format(time.DateOnly)
	if a.daily[day] == nil {
		a.daily[day] = map[covKey]*DayRow{}
	}
	d := a.daily[day][k]
	if d == nil {
		d = &DayRow{Day: day, IDP: l.IDP, Protocol: l.Protocol}
		a.daily[day][k] = d
	}
	if l.Outcome != decision.Off {
		c.Checked++
		d.Checked++
	}
	switch l.Outcome {
	case decision.Allow:
		c.PQ++
		d.PQ++
		switch l.VerifiedBy {
		case decision.ByCountersig:
			c.Countersig++
		case decision.ByNative:
			c.Native++
		}
	case decision.MonitorPass:
		c.MonitorPass++
		a.remaining[[3]string{l.IDP, l.Route, l.ClientID}]++
		if o.SubjectKey != nil && l.Subject != "" {
			a.subjects[hmacHex(o.SubjectKey, l.Subject)]++
		}
	case decision.Deny:
		c.Denied++
		a.denied[string(l.Reason)]++
	case decision.Off:
		c.Off++
	}
	if l.Alg != "" {
		a.algs[l.Alg]++
	}
	if l.KID != "" {
		kr := a.kids[l.KID]
		if kr == nil {
			kr = &KIDRow{KID: l.KID, Alg: l.Alg, First: t}
			a.kids[l.KID] = kr
		}
		kr.Count++
		kr.First = minTime(kr.First, t)
		kr.Last = maxTime(kr.Last, t)
	}
	if l.TLSGroup != "" {
		a.groups[l.TLSGroup]++
	}
	a.fronts[l.Front]++
}

func hmacHex(key []byte, s string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(s))
	return "hmac:" + hex.EncodeToString(m.Sum(nil))[:24]
}

func (a *agg) fill(r *Report, o Options) {
	for _, c := range a.cov {
		c.Share = share(c.PQ, c.Checked)
		r.Coverage = append(r.Coverage, *c)
	}
	slices.SortFunc(r.Coverage, func(x, y CoverageRow) int {
		return cmp.Or(cmp.Compare(x.IDP, y.IDP), cmp.Compare(x.Protocol, y.Protocol))
	})
	for _, day := range slices.Sorted(maps.Keys(a.daily)) {
		var rows []DayRow
		for _, d := range a.daily[day] {
			d.Share = share(d.PQ, d.Checked)
			rows = append(rows, *d)
		}
		slices.SortFunc(rows, func(x, y DayRow) int {
			return cmp.Or(cmp.Compare(x.IDP, y.IDP), cmp.Compare(x.Protocol, y.Protocol))
		})
		r.Daily = append(r.Daily, rows...)
	}
	r.Denied = counts(a.denied)
	r.Changes = a.changes
	slices.SortStableFunc(r.Changes, func(x, y Change) int { return x.Time.Compare(y.Time) })
	r.Enforcement = enforcement(o.Config, r.Changes)
	r.Gaps = o.Config.PolicyGaps()

	for k, n := range a.remaining {
		client := nonEmpty(k[2], "(no client ID)")
		route := nonEmpty(k[1], "-")
		fix := fmt.Sprintf("Send %s's logins through a pquantproxy edge for %s, or have %s sign them with ML-DSA; when no monitor passes are left: pquantproxy enforce -route %s", client, nonEmpty(k[0], "this IdP"), nonEmpty(k[0], "the IdP"), route)
		if k[0] == "" || k[0] == policy.UnknownIDP {
			fix = fmt.Sprintf("These tokens matched no IdP in the config, so no IdP rule blocks them, even one in enforce mode. Add their issuer under the right IdP's issuers (or saml_entity_ids), or enforce the whole route: pquantproxy enforce -route %s", route)
		}
		r.Remaining = append(r.Remaining, Remaining{IDP: nonEmpty(k[0], "unknown"), Route: route, Client: client, Unsigned: n, Fix: fix})
	}
	slices.SortFunc(r.Remaining, func(x, y Remaining) int {
		return cmp.Or(cmp.Compare(y.Unsigned, x.Unsigned), cmp.Compare(x.IDP, y.IDP), cmp.Compare(x.Route, y.Route), cmp.Compare(x.Client, y.Client))
	})

	inv := &r.Inventory
	inv.Algorithms = counts(a.algs)
	for _, k := range a.kids {
		inv.KIDs = append(inv.KIDs, *k)
	}
	slices.SortFunc(inv.KIDs, func(x, y KIDRow) int { return cmp.Or(x.First.Compare(y.First), cmp.Compare(x.KID, y.KID)) })
	inv.Accepted, inv.Roots = accepted(o.Config)
	inv.Signers = signers(o)
	inv.TLSGroups = counts(a.groups)
	var pq, all int64
	for g, n := range a.groups {
		all += n
		if strings.Contains(strings.ToUpper(g), "MLKEM") {
			pq += n
		}
	}
	inv.TLSPQShare = share(pq, all)
	if all == 0 && (a.fronts[decision.FrontGRPC]+a.fronts[decision.FrontHTTP]) > 0 {
		inv.TLSNote = "TLS is measured at the gateway, not by pquantproxy, for routes checked through ext_authz or forward auth. Attach the gateway's key exchange statistics (for Envoy, the ssl.curves counters) as evidence."
	}

	for _, k := range slices.Sorted(maps.Keys(a.keysets)) {
		r.Keysets = append(r.Keysets, *a.keysets[k])
	}
	newest := map[string]KeysetRow{}
	for _, ks := range r.Keysets {
		if cur, ok := newest[ks.IDP]; !ok || ks.Seq > cur.Seq {
			newest[ks.IDP] = ks
		}
	}
	for _, idp := range slices.Sorted(maps.Keys(newest)) {
		ks := newest[idp]
		r.NextExpiry = append(r.NextExpiry, Expiry{IDP: idp, Seq: ks.Seq, ExpiresAt: ks.ExpiresAt})
	}
	r.CNSA2 = cnsa2(r)
	if o.SubjectKey != nil {
		r.Subjects = counts(a.subjects)
		if len(r.Subjects) > 50 {
			r.Subjects = r.Subjects[:50]
		}
	}
	r.Limits = limits(r)
}

// enforcement lists every rule in the config with its mode, and when it
// last moved to enforce according to the logs.
func enforcement(c *config.Config, changes []Change) []RuleRow {
	var rows []RuleRow
	gaps := map[string]string{}
	for _, g := range c.PolicyGaps() {
		if g.Kind == config.GapShadowed {
			gaps[g.Rule] = g.Problem
		}
	}
	add := func(rule, mode string) {
		row := RuleRow{Rule: rule, Mode: nonEmpty(mode, "monitor"), Gap: gaps[rule]}
		if row.Mode == "enforce" {
			row.Since = "before this period (no change recorded in the logs)"
			for _, ch := range changes {
				if ch.Rule == rule && ch.NewMode == "enforce" {
					row.Since = ch.Time.UTC().Format(time.RFC3339)
				}
			}
		}
		rows = append(rows, row)
	}
	for _, rt := range c.Routes {
		if rt.Role == config.RoleGuard && rt.Mode != "" {
			add(policy.RouteRulePrefix+rt.Name, rt.Mode)
		}
	}
	for _, ru := range c.Policy.Rules {
		add(ru.Name, ru.Mode)
	}
	add(policy.DefaultRule, c.Policy.Default.Mode)
	return rows
}

func accepted(c *config.Config) ([]Accepted, []RootRow) {
	var acc []Accepted
	var roots []RootRow
	for _, d := range c.IDPs {
		if cb := d.CountersignedBy; cb != nil {
			algs := cb.Algorithms
			if len(algs) == 0 {
				algs = []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}
			}
			how := "countersignature (key folder)"
			if cb.KeysetURL != "" {
				how = "countersignature (signed key set)"
			}
			acc = append(acc, Accepted{IDP: d.Name, How: how, Algorithms: algs})
			if rs, err := keyset.ReadRoots(cb.Roots); err == nil {
				for _, pk := range rs {
					roots = append(roots, RootRow{IDP: d.Name, Alg: string(pk.Alg), KID: pk.KID})
				}
			}
		}
		if n := d.Native; n != nil {
			algs := n.Algorithms
			if len(algs) == 0 {
				algs = []string{"ML-DSA-65", "ML-DSA-87"}
			}
			acc = append(acc, Accepted{IDP: d.Name, How: "native ML-DSA tokens", Algorithms: algs})
		}
	}
	return acc, roots
}

func signers(o Options) []SignerRow {
	var out []SignerRow
	if s := o.Config.Signer; s != nil {
		out = append(out, SignerRow{Where: "this config", Backend: nonEmpty(s.Type, "local"), Algorithm: nonEmpty(s.Algorithm, "ML-DSA-65")})
	}
	for _, e := range o.Edges {
		if e.Signer != nil {
			out = append(out, SignerRow{Where: e.Edge, Backend: e.Signer.Backend, Algorithm: e.Signer.Algorithm, KID: e.Signer.KID})
		}
	}
	return out
}

// cnsa2 lists what does not meet CNSA 2.0 when the profile asks for it.
func cnsa2(r *Report) []string {
	if r.Profile != "cnsa2" {
		return []string{"The cnsa2 profile is off. CNSA 2.0 requires ML-DSA-87 signatures and ML-KEM-1024 key exchange; turn it on with profile: cnsa2."}
	}
	var out []string
	for _, a := range r.Inventory.Algorithms {
		if a.Name != "ML-DSA-87" {
			out = append(out, fmt.Sprintf("%s was used %d times; CNSA 2.0 allows ML-DSA-87.", a.Name, a.Count))
		}
	}
	for _, g := range r.Inventory.TLSGroups {
		if !strings.Contains(g.Name, "MLKEM1024") {
			out = append(out, fmt.Sprintf("TLS group %s was used %d times; CNSA 2.0 allows ML-KEM-1024 groups.", g.Name, g.Count))
		}
	}
	if len(out) == 0 {
		out = append(out, "The cnsa2 profile is on, and every algorithm and TLS group seen in the period is in the CNSA 2.0 suite.")
	}
	return out
}

func limits(r *Report) []string {
	l := []string{
		"Counts come from the decision logs of the guards. Allowed decisions may be sampled (decision_log.sample_allowed); denials, monitor passes and policy changes are always written. Lines dropped when a disk was full are not counted.",
		"\"PQ-verified\" means the request carried a valid post-quantum signature (an ML-DSA countersignature from a pquantproxy edge, or a native ML-DSA token) of an accepted kind. Share = PQ-verified ÷ checked; requests on rules that are off are not checked.",
		"pquantproxy adds post-quantum signatures to logins. It does not make the identity provider's own classical signature quantum-safe, does not protect traffic that bypasses the guards, and does not cover systems with no guard in front.",
		"A quantum computer that could forge the classical signature would still need a valid countersignature, which only the edge's ML-DSA key can make. The edge, its keys and the key-set roots must be protected accordingly.",
		"TLS groups are counted only where pquantproxy terminates TLS itself (inline routes).",
	}
	if r.BadLines > 0 {
		what := fmt.Sprintf("%d log lines could not be read and were", r.BadLines)
		if r.BadLines == 1 {
			what = "1 log line could not be read and was"
		}
		l = append(l, what+" skipped.")
	}
	return l
}

func counts(m map[string]int64) []Count {
	out := make([]Count, 0, len(m))
	for k, n := range m {
		out = append(out, Count{Name: k, Count: n})
	}
	slices.SortFunc(out, func(x, y Count) int { return cmp.Or(cmp.Compare(y.Count, x.Count), cmp.Compare(x.Name, y.Name)) })
	return out
}

func share(n, d int64) float64 {
	if d == 0 {
		return 0
	}
	return float64(n) / float64(d)
}

func nonEmpty(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func minTime(a, b time.Time) time.Time {
	if a.IsZero() || b.Before(a) {
		return b
	}
	return a
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}
