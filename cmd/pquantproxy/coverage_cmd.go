package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/sullom101/pquantproxy/internal/cli"
	"github.com/sullom101/pquantproxy/internal/coverage"
)

var windowNames = map[string]string{
	coverage.Window1h:    "over the last hour",
	coverage.Window24h:   "over the last 24 hours",
	coverage.WindowStart: "since the guards started",
}

func coverageCommand() *cli.Command {
	return &cli.Command{
		Name:    "coverage",
		Summary: "show how much traffic carries post-quantum signatures right now",
		Usage:   "-admin URL[,URL...] [-window 1h|24h|since_start] [-min N] [-json]",
		Example: "pquantproxy coverage -admin http://guard-1:9090,http://guard-2:9090",
		Flags: func(fs *flag.FlagSet) func(*cli.Env, []string) int {
			var admins listFlag
			fs.Var(&admins, "admin", "admin address of each guard (http://host:9090); repeat or give a comma list")
			window := fs.String("window", coverage.Window24h, "time window: 1h, 24h or since_start")
			minReq := fs.Int64("min", coverage.DefaultMinRequests, "checked requests a route needs before it can be called ready to enforce")
			asJSON := fs.Bool("json", false, "print the merged report as JSON")
			return func(env *cli.Env, _ []string) int {
				if len(admins) == 0 {
					env.Errorf("pquantproxy coverage needs the admin address of at least one guard, for example:\n  pquantproxy coverage -admin http://127.0.0.1:9090\n")
					return cli.Usage
				}
				if _, ok := windowNames[*window]; !ok {
					env.Errorf("pquantproxy coverage: -window must be 1h, 24h or since_start\n")
					return cli.Usage
				}
				var reps []*coverage.Report
				var failed []string
				for _, a := range admins {
					r, err := coverage.Fetch(context.Background(), a, nil)
					if err != nil {
						failed = append(failed, fmt.Sprintf("%s: %v", a, rootCause(err)))
						continue
					}
					reps = append(reps, r)
				}
				for _, f := range failed {
					env.Errorf("Could not read coverage from %s\n", f)
				}
				if len(reps) == 0 {
					return cli.Problem
				}
				merged := coverage.Merge(reps)
				if *asJSON {
					enc := json.NewEncoder(env.Stdout)
					enc.SetIndent("", "  ")
					_ = enc.Encode(merged)
				} else {
					printCoverage(env.Stdout, merged, reps, *window, *minReq)
				}
				if len(failed) > 0 {
					return cli.Problem
				}
				return cli.OK
			}
		},
	}
}

func printCoverage(w io.Writer, m *coverage.Report, reps []*coverage.Report, window string, minReq int64) {
	guards := make([]string, len(reps))
	for i, r := range reps {
		guards[i] = r.Guard
	}
	_, _ = fmt.Fprintf(w, "Coverage %s, from %s (%s).\n\n", windowNames[window], plural(len(reps), "guard"), strings.Join(guards, ", "))
	rows := m.Windows[window]
	if len(rows) == 0 {
		_, _ = fmt.Fprintln(w, "No requests were checked in this window yet.")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "IDP\tROUTE\tPROTOCOL\tCHECKED\tPQ-SIGNED\tMONITOR PASSES\tDENIED\tCOVERAGE\tREADY TO ENFORCE?")
	var unsigned []coverage.Row
	ready := 0
	for _, r := range rows {
		denied := int64(0)
		for _, n := range r.Denied {
			denied += n
		}
		answer := "yes"
		if ok, why := r.Ready(minReq); !ok {
			answer = "no: " + why
		} else {
			ready++
		}
		if r.MonitorPass > 0 {
			unsigned = append(unsigned, r)
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%d\t%d\t%d\t%.1f%%\t%s\n", dash(r.IDP), dash(r.Route), dash(r.Protocol), r.Total-r.Off, r.AllowedPQ, r.MonitorPass, denied, r.Coverage*100, answer)
	}
	_ = tw.Flush()
	if len(unsigned) > 0 {
		_, _ = fmt.Fprintln(w, "\nClients still sending requests without a valid post-quantum signature:")
		for _, r := range unsigned {
			var cs []string
			for _, c := range r.TopClients {
				if c.MonitorPass > 0 {
					cs = append(cs, fmt.Sprintf("%s (%d)", c.ID, c.MonitorPass))
				}
			}
			_, _ = fmt.Fprintf(w, "  %s / %s: %s\n", dash(r.IDP), dash(r.Route), strings.Join(cs, ", "))
		}
		_, _ = fmt.Fprintln(w, "Route these clients through a pquantproxy edge, or give them post-quantum tokens, before you enforce.")
	}
	if denials := deniedReasons(rows); len(denials) > 0 {
		_, _ = fmt.Fprintf(w, "\nDenied, by reason: %s.\n", strings.Join(denials, ", "))
	}
	switch {
	case ready == len(rows):
		_, _ = fmt.Fprintln(w, "\nEvery route is ready to enforce: pquantproxy enforce -config FILE -route NAME")
	case ready > 0:
		_, _ = fmt.Fprintf(w, "\n%s ready to enforce: pquantproxy enforce -config FILE -route NAME\n", plural(ready, "route is", "routes are"))
	}
}

func deniedReasons(rows []coverage.Row) []string {
	sum := map[string]int64{}
	for _, r := range rows {
		for reason, n := range r.Denied {
			sum[reason] += n
		}
	}
	var out []string
	for _, reason := range slices.Sorted(maps.Keys(sum)) {
		out = append(out, fmt.Sprintf("%s %d", reason, sum[reason]))
	}
	return out
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// plural formats a count: plural(1, "guard") is "1 guard", plural(2,
// "guard") is "2 guards"; with two forms the second is the plural.
func plural(n int, forms ...string) string {
	one, many := forms[0], forms[0]+"s"
	if len(forms) > 1 {
		many = forms[1]
	}
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
