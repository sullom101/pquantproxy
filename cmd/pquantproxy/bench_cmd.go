package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/sullom101/pquantproxy/cmd/pquantproxy/loadtest"
	"github.com/sullom101/pquantproxy/internal/cli"
)

// headerFlag collects repeated "Name: value" flags. Values may contain
// commas, so they are not split.
type headerFlag map[string]string

func (h headerFlag) String() string { return fmt.Sprint(map[string]string(h)) }

func (h headerFlag) Set(s string) error {
	k, v, ok := strings.Cut(s, ":")
	if !ok || strings.TrimSpace(k) == "" {
		return fmt.Errorf("want \"Name: value\", got %q", s)
	}
	h[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
	return nil
}

func benchAuthzCommand() *cli.Command {
	return &cli.Command{
		Name: "bench-authz", Hidden: true,
		Summary: "send ext_authz checks to a guard at a fixed rate and report latency (load testing)",
		Usage:   "-target HOST:PORT [-rps N] [-duration D] [-host H] [-path P] [-header 'Name: value']... [-json]",
		Example: "pquantproxy bench-authz -target :9191 -rps 2000 -duration 30s -host api.example.com -header 'Authorization: Bearer ...'",
		Flags: func(fs *flag.FlagSet) func(*cli.Env, []string) int {
			o := loadtest.Options{Headers: map[string]string{}}
			fs.StringVar(&o.Target, "target", "", "the guard's ext_authz gRPC address (authz.grpc_listen); :9191 means this machine")
			fs.IntVar(&o.RPS, "rps", 1000, "checks to start per second")
			fs.DurationVar(&o.Duration, "duration", 30*time.Second, "how long to send checks")
			fs.StringVar(&o.Host, "host", "", "request host, so the guard picks the right route")
			fs.StringVar(&o.Path, "path", "/", "request path")
			fs.Var(headerFlag(o.Headers), "header", "request header \"Name: value\" (repeat for more)")
			fs.DurationVar(&o.Timeout, "timeout", time.Second, "time limit for each check")
			asJSON := fs.Bool("json", false, "print the result as JSON")
			return func(env *cli.Env, _ []string) int {
				if o.Target == "" {
					env.Errorf("pquantproxy bench-authz needs -target, the guard's ext_authz address, for example:\n  pquantproxy bench-authz -target :9191 -rps 1000 -duration 10s\n")
					return cli.Usage
				}
				if o.RPS <= 0 || o.Duration <= 0 {
					env.Errorf("pquantproxy bench-authz: -rps and -duration must be more than 0\n")
					return cli.Usage
				}
				if strings.HasPrefix(o.Target, ":") {
					o.Target = "127.0.0.1" + o.Target
				}
				ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
				defer stop()
				res, err := loadtest.Run(ctx, o)
				if err != nil {
					env.Errorf("pquantproxy bench-authz: %v\n", err)
					return cli.Problem
				}
				if *asJSON {
					enc := json.NewEncoder(env.Stdout)
					enc.SetIndent("", "  ")
					_ = enc.Encode(res)
				} else {
					printBench(env, res)
				}
				if res.Errors > 0 || res.Skipped > 0 {
					return cli.Problem
				}
				return cli.OK
			}
		},
	}
}

func printBench(env *cli.Env, r loadtest.Result) {
	ms := func(d time.Duration) string { return fmt.Sprintf("%.2f ms", float64(d)/float64(time.Millisecond)) }
	env.Printf("Sent %d checks in %.1fs (%d per second asked, %.0f per second sent).\n", r.Sent, r.Elapsed.Seconds(), r.Requested, r.Achieved)
	env.Printf("Allowed %d, denied %d, failed %d.\n", r.Allowed, r.Denied, r.Errors)
	env.Printf("Latency: p50 %s, p95 %s, p99 %s, max %s.\n", ms(r.P50), ms(r.P95), ms(r.P99), ms(r.Max))
	if r.Skipped > 0 {
		env.Printf("%d checks were not sent because every worker was waiting for an answer: the guard could not keep up with this rate.\n", r.Skipped)
	}
	if r.Errors > 0 {
		env.Printf("First error: %s\n", r.FirstErr)
	}
}
