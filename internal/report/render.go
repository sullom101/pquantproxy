package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"strings"
	"time"
)

// table is one table of a section, in a form both renderers use.
type table struct {
	Head []string
	Rows [][]string
}

// section is one numbered part of the report.
type section struct {
	N      int
	Title  string
	Intro  []string
	Tables []table
	Notes  []string
}

func pct(f float64) string { return fmt.Sprintf("%.1f%%", f*100) }

// sharePct is a share, or "not checked" when nothing was checked.
func sharePct(f float64, checked int64) string {
	if checked == 0 {
		return "not checked"
	}
	return pct(f)
}

func num(n int64) string {
	s := fmt.Sprint(n)
	if n < 0 {
		return s
	}
	var b strings.Builder
	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(c)
	}
	return b.String()
}

func day(t time.Time) string { return t.UTC().Format(time.DateOnly) }

func stamp(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

func orNone(l []string) string {
	if len(l) == 0 {
		return "none"
	}
	return strings.Join(l, ", ")
}

// sections lays the report out once for every format.
func (r *Report) sections() []section {
	var s []section

	s1 := section{N: 1, Title: "Scope and period", Tables: []table{{Head: []string{"Item", "Value"}, Rows: [][]string{
		{"Period", day(r.From) + " to " + day(r.To.Add(-time.Nanosecond)) + " (UTC)"},
		{"Generated", stamp(r.Generated)},
		{"Config", r.ConfigFile},
		{"Config hash", r.ConfigHash},
		{"Profile", r.Profile},
		{"Decision log files", fmt.Sprint(r.LogFiles)},
		{"Log lines in the period", num(r.Lines)},
		{"Guard routes in the config", orNone(r.Routes)},
		{"Routes with decisions in the period", orNone(r.SeenRoutes)},
	}}}}
	s = append(s, s1)

	s2 := section{N: 2, Title: "Coverage summary"}
	if len(r.Coverage) == 0 {
		s2.Intro = append(s2.Intro, "No decisions were logged in this period.")
	} else {
		t := table{Head: []string{"IdP", "Protocol", "Checked", "PQ-verified", "Share", "By countersignature", "By native ML-DSA", "Monitor passes", "Denied"}}
		for _, c := range r.Coverage {
			t.Rows = append(t.Rows, []string{c.IDP, c.Protocol, num(c.Checked), num(c.PQ), sharePct(c.Share, c.Checked), num(c.Countersig), num(c.Native), num(c.MonitorPass), num(c.Denied)})
		}
		d := table{Head: []string{"Day", "IdP", "Protocol", "Checked", "PQ-verified", "Share"}}
		for _, x := range r.Daily {
			d.Rows = append(d.Rows, []string{x.Day, x.IDP, x.Protocol, num(x.Checked), num(x.PQ), sharePct(x.Share, x.Checked)})
		}
		s2.Tables = append(s2.Tables, t, d)
		if len(r.Denied) > 0 {
			dn := table{Head: []string{"Denied, by reason", "Count"}}
			for _, c := range r.Denied {
				dn.Rows = append(dn.Rows, []string{c.Name, num(c.Count)})
			}
			s2.Tables = append(s2.Tables, dn)
		}
	}
	s = append(s, s2)

	s3 := section{N: 3, Title: "Enforcement history"}
	t3 := table{Head: []string{"Rule", "Mode now", "Enforced since"}}
	for _, e := range r.Enforcement {
		mode := e.Mode
		if e.Gap != "" {
			mode += " (does not apply everywhere: see the warning below)"
		}
		t3.Rows = append(t3.Rows, []string{e.Rule, mode, nonEmpty(e.Since, "-")})
	}
	s3.Tables = append(s3.Tables, t3)
	for _, g := range r.Gaps {
		s3.Notes = append(s3.Notes, "Warning: "+g.Problem+" Fix: "+g.Fix)
	}
	if len(r.Changes) > 0 {
		c := table{Head: []string{"Time", "Rule", "From", "To"}}
		for _, ch := range r.Changes {
			c.Rows = append(c.Rows, []string{stamp(ch.Time), ch.Rule, nonEmpty(ch.OldMode, "(new)"), nonEmpty(ch.NewMode, "(removed)")})
		}
		s3.Tables = append(s3.Tables, c)
	} else {
		s3.Notes = append(s3.Notes, "No policy changes were logged in this period.")
	}
	s = append(s, s3)

	s4 := section{N: 4, Title: "Remaining classical paths"}
	if len(r.Remaining) == 0 {
		s4.Intro = append(s4.Intro, "Every checked request in the period carried a valid post-quantum signature, or was denied.")
	} else {
		s4.Intro = append(s4.Intro, "These passed without a valid post-quantum signature, only because their rule is in monitor mode.")
		t := table{Head: []string{"IdP", "Route", "Client", "Unsigned requests", "Fix"}}
		for _, x := range r.Remaining {
			t.Rows = append(t.Rows, []string{x.IDP, x.Route, x.Client, num(x.Unsigned), x.Fix})
		}
		s4.Tables = append(s4.Tables, t)
	}
	if len(r.Subjects) > 0 {
		t := table{Head: []string{"Subject (HMAC-SHA256)", "Unsigned logins"}}
		for _, c := range r.Subjects {
			t.Rows = append(t.Rows, []string{c.Name, num(c.Count)})
		}
		s4.Tables = append(s4.Tables, t)
		s4.Notes = append(s4.Notes, "Subjects are shown as keyed hashes (-include-subjects). Whoever holds the key can check whether a given user is listed; nobody else can.")
	}
	s = append(s, s4)

	inv := r.Inventory
	s5 := section{N: 5, Title: "Cryptography inventory"}
	if len(inv.Algorithms) > 0 {
		t := table{Head: []string{"Signature algorithm", "Uses"}}
		for _, c := range inv.Algorithms {
			t.Rows = append(t.Rows, []string{c.Name, num(c.Count)})
		}
		s5.Tables = append(s5.Tables, t)
	}
	if len(inv.KIDs) > 0 {
		t := table{Head: []string{"Key ID", "Algorithm", "First seen", "Last seen", "Uses"}}
		for _, k := range inv.KIDs {
			t.Rows = append(t.Rows, []string{k.KID, k.Alg, stamp(k.First), stamp(k.Last), num(k.Count)})
		}
		s5.Tables = append(s5.Tables, t)
	}
	if len(inv.Accepted) > 0 {
		t := table{Head: []string{"IdP", "Verified by", "Accepted algorithms"}}
		for _, a := range inv.Accepted {
			t.Rows = append(t.Rows, []string{a.IDP, a.How, strings.Join(a.Algorithms, ", ")})
		}
		s5.Tables = append(s5.Tables, t)
	}
	if len(inv.Signers) > 0 {
		t := table{Head: []string{"Signer", "Backend", "Algorithm", "Key ID"}}
		for _, x := range inv.Signers {
			t.Rows = append(t.Rows, []string{x.Where, x.Backend, x.Algorithm, nonEmpty(x.KID, "-")})
		}
		s5.Tables = append(s5.Tables, t)
	} else {
		s5.Notes = append(s5.Notes, "No signer is configured here and no edge /status was given (-status), so signer backends are not listed.")
	}
	if len(inv.Roots) > 0 {
		t := table{Head: []string{"IdP", "Key-set root algorithm", "Root key ID"}}
		for _, x := range inv.Roots {
			t.Rows = append(t.Rows, []string{x.IDP, x.Alg, x.KID})
		}
		s5.Tables = append(s5.Tables, t)
	}
	if len(inv.TLSGroups) > 0 {
		t := table{Head: []string{"TLS key exchange group", "Requests"}}
		for _, c := range inv.TLSGroups {
			t.Rows = append(t.Rows, []string{c.Name, num(c.Count)})
		}
		s5.Tables = append(s5.Tables, t)
		s5.Notes = append(s5.Notes, "Post-quantum (ML-KEM) share of TLS key exchanges on inline routes: "+pct(inv.TLSPQShare)+".")
	}
	if inv.TLSNote != "" {
		s5.Notes = append(s5.Notes, inv.TLSNote)
	}
	s = append(s, s5)

	s6 := section{N: 6, Title: "Key management"}
	if len(r.Keysets) > 0 {
		t := table{Head: []string{"IdP", "Key set", "Issued", "Expires", "First used", "Key IDs", "Root algorithm"}}
		for _, k := range r.Keysets {
			t.Rows = append(t.Rows, []string{k.IDP, fmt.Sprintf("seq %d", k.Seq), stamp(k.IssuedAt), stamp(k.ExpiresAt), stamp(k.FirstSeen), strings.Join(k.KIDs, ", "), k.RootAlg})
		}
		e := table{Head: []string{"IdP", "Newest key set", "Expires"}}
		for _, x := range r.NextExpiry {
			e.Rows = append(e.Rows, []string{x.IDP, fmt.Sprintf("seq %d", x.Seq), stamp(x.ExpiresAt)})
		}
		s6.Tables = append(s6.Tables, t, e)
	} else {
		s6.Intro = append(s6.Intro, "No key set was loaded by a guard in this period (guards that use a key folder instead of a key set log none). Key IDs in section 5 show when each key was first and last used.")
	}
	s = append(s, s6)

	s7 := section{N: 7, Title: "Questionnaire mapping", Intro: []string{"Source: " + strings.TrimSpace(r.Mapping.Source) + "."}}
	t7 := table{Head: []string{"Theme", "Report sections", "Evidence here"}}
	for _, th := range r.Mapping.Themes {
		var secs []string
		for _, n := range th.Sections {
			secs = append(secs, fmt.Sprint(n))
		}
		t7.Rows = append(t7.Rows, []string{th.Theme, strings.Join(secs, ", "), strings.TrimSpace(th.Evidence)})
	}
	s7.Tables = append(s7.Tables, t7)
	s7.Notes = append(s7.Notes, r.CNSA2...)
	s = append(s, s7)

	s = append(s, section{N: 8, Title: "Method and limits", Notes: r.Limits})
	return s
}

// mdCell escapes a table cell for Markdown.
func mdCell(s string) string {
	return strings.NewReplacer("|", `\|`, "\n", " ").Replace(s)
}

// Markdown renders the report as Markdown.
func (r *Report) Markdown() []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "# Post-quantum login evidence report\n\n%s to %s (UTC). Generated by pquantproxy.\n", day(r.From), day(r.To.Add(-time.Nanosecond)))
	for _, s := range r.sections() {
		fmt.Fprintf(&b, "\n## %d. %s\n", s.N, s.Title)
		for _, p := range s.Intro {
			fmt.Fprintf(&b, "\n%s\n", p)
		}
		for _, t := range s.Tables {
			b.WriteString("\n|")
			for _, h := range t.Head {
				fmt.Fprintf(&b, " %s |", mdCell(h))
			}
			b.WriteString("\n|")
			for range t.Head {
				b.WriteString(" --- |")
			}
			for _, row := range t.Rows {
				b.WriteString("\n|")
				for _, c := range row {
					fmt.Fprintf(&b, " %s |", mdCell(c))
				}
			}
			b.WriteString("\n")
		}
		if len(s.Notes) > 0 {
			b.WriteString("\n")
			for _, n := range s.Notes {
				fmt.Fprintf(&b, "- %s\n", n)
			}
		}
	}
	return b.Bytes()
}

var htmlTmpl = template.Must(template.New("report").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Post-quantum login evidence report, {{.From}} to {{.To}}</title>
<style>
body { font: 15px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; color: #1b1b1b; max-width: 1100px; margin: 2rem auto; padding: 0 1rem; }
h1 { font-size: 1.6rem; } h2 { font-size: 1.2rem; margin-top: 2rem; border-bottom: 1px solid #ddd; padding-bottom: .2rem; }
table { border-collapse: collapse; margin: .8rem 0; width: 100%; font-size: .9rem; }
th, td { border: 1px solid #ddd; padding: .3rem .5rem; text-align: left; vertical-align: top; }
th { background: #f4f4f4; }
td { overflow-wrap: anywhere; }
@media print { body { margin: 0; } h2 { break-after: avoid; } }
</style>
</head>
<body>
<h1>Post-quantum login evidence report</h1>
<p>{{.From}} to {{.To}} (UTC). Generated by pquantproxy.</p>
{{range .Sections}}<section>
<h2>{{.N}}. {{.Title}}</h2>
{{range .Intro}}<p>{{.}}</p>
{{end}}{{range .Tables}}<table>
<thead><tr>{{range .Head}}<th>{{.}}</th>{{end}}</tr></thead>
<tbody>
{{range .Rows}}<tr>{{range .}}<td>{{.}}</td>{{end}}</tr>
{{end}}</tbody>
</table>
{{end}}{{if .Notes}}<ul>
{{range .Notes}}<li>{{.}}</li>
{{end}}</ul>
{{end}}</section>
{{end}}</body>
</html>
`))

// HTML renders the report as one self-contained HTML page (no scripts, no
// external files).
func (r *Report) HTML() ([]byte, error) {
	var b bytes.Buffer
	err := htmlTmpl.Execute(&b, map[string]any{"From": day(r.From), "To": day(r.To.Add(-time.Nanosecond)), "Sections": r.sections()})
	return b.Bytes(), err
}

// JSON renders the report as indented JSON.
func (r *Report) JSON() ([]byte, error) {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
