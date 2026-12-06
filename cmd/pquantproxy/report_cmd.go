package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sullom101/pquantproxy/internal/cli"
	"github.com/sullom101/pquantproxy/internal/config"
	"github.com/sullom101/pquantproxy/internal/decision"
	evidence "github.com/sullom101/pquantproxy/internal/report"
)

// reportNow is the clock of pquantproxy report; tests replace it.
var reportNow = time.Now

func reportCommand() *cli.Command {
	return &cli.Command{
		Name:    "report",
		Summary: "write an evidence report from decision logs",
		Usage:   "-logs GLOB[,GLOB...] -config FILE [-since 30d] [-format md|html|json] [-out FILE] [-status URL[,URL...]] [-include-subjects -subject-key FILE]",
		Example: "pquantproxy report -logs '/var/log/pquantproxy/*.jsonl*' -config pquantproxy.yaml -out report.html",
		Flags: func(fs *flag.FlagSet) func(*cli.Env, []string) int {
			var globs, edges listFlag
			fs.Var(&globs, "logs", "decision log files (a glob; rotated .gz files are read too); repeat or give a comma list")
			cfgPath := fs.String("config", "pquantproxy.yaml", "the config in force now")
			since := fs.String("since", "30d", "how far back to report, for example 7d, 30d or 72h")
			format := fs.String("format", "", "md, html or json (default: from the -out file name, else md)")
			out := fs.String("out", "", "file to write (default: print to the terminal)")
			fs.Var(&edges, "status", "admin address of each edge (http://host:9090), to list its signer backend")
			withSubjects := fs.Bool("include-subjects", false, "list users with unsigned logins, as keyed hashes (needs -subject-key)")
			subjectKey := fs.String("subject-key", "", "file with the HMAC key for -include-subjects (at least 32 random bytes)")
			return func(env *cli.Env, _ []string) int {
				usage := func(f string, a ...any) int {
					env.Errorf("pquantproxy report: "+f+"\n", a...)
					return cli.Usage
				}
				if len(globs) == 0 {
					return usage("-logs is required, for example: -logs '/var/log/pquantproxy/decisions.jsonl*'")
				}
				window, err := parseSince(*since)
				if err != nil {
					return usage("%v", err)
				}
				f := *format
				if f == "" {
					f = strings.TrimPrefix(filepath.Ext(*out), ".")
					if f == "markdown" || !slices.Contains([]string{"md", "html", "json"}, f) {
						f = "md"
					}
				}
				if !slices.Contains([]string{"md", "html", "json"}, f) {
					return usage("-format must be md, html or json")
				}
				if *withSubjects != (*subjectKey != "") {
					return usage("-include-subjects and -subject-key go together: subjects are only ever shown as keyed hashes")
				}
				var files []string
				for _, g := range globs {
					m, err := filepath.Glob(g)
					if err != nil {
						return usage("bad -logs pattern %q: %v", g, err)
					}
					files = append(files, m...)
				}
				slices.Sort(files)
				files = slices.Compact(files)
				if len(files) == 0 {
					env.Errorf("pquantproxy report: no files match -logs %s\n", strings.Join(globs, ","))
					return cli.Problem
				}
				cfg, err := config.Load(*cfgPath)
				if err != nil {
					env.Errorf("pquantproxy report: %v\n", err)
					return cli.Problem
				}
				now := reportNow()
				o := evidence.Options{Logs: files, Config: cfg, From: now.Add(-window), To: now, Generated: now}
				if *withSubjects {
					if o.SubjectKey, err = decision.ReadSubjectKey(*subjectKey); err != nil {
						env.Errorf("pquantproxy report: %v\n", err)
						return cli.Problem
					}
				}
				for _, e := range edges {
					st, err := evidence.FetchStatus(context.Background(), e, nil)
					if err != nil {
						env.Errorf("pquantproxy report: could not read %s (%s); its signer is left out.\n", e, rootCause(err))
						continue
					}
					o.Edges = append(o.Edges, st)
				}
				r, err := evidence.Build(o)
				if err != nil {
					env.Errorf("pquantproxy report: %v\n", err)
					return cli.Problem
				}
				var body []byte
				switch f {
				case "html":
					body, err = r.HTML()
				case "json":
					body, err = r.JSON()
				default:
					body = r.Markdown()
				}
				if err != nil {
					env.Errorf("pquantproxy report: %v\n", err)
					return cli.Problem
				}
				if *out == "" {
					_, _ = env.Stdout.Write(body)
					return cli.OK
				}
				if err := os.WriteFile(*out, body, 0o600); err != nil {
					env.Errorf("pquantproxy report: %v\n", err)
					return cli.Problem
				}
				env.Printf("Wrote the evidence report (%s, %d log lines from %s) to %s.\n", f, r.Lines, plural(len(files), "file"), *out)
				return cli.OK
			}
		},
	}
}

// parseSince accepts a number of days ("30d") or a Go duration ("72h").
func parseSince(s string) (time.Duration, error) {
	if d, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.Atoi(d)
		if err != nil || n <= 0 {
			return 0, fmt.Errorf("-since %q: use a number of days such as 30d, or hours such as 72h", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("-since %q: use a number of days such as 30d, or hours such as 72h", s)
	}
	return d, nil
}
