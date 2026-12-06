package main

import (
	"context"
	"flag"
	"io"
	"net/http"
	"time"

	"github.com/sullom101/pquantproxy/internal/cli"
)

// probeCommand checks an HTTP endpoint such as /readyz. The release image
// has no shell or curl, so container health checks and the Helm test pod
// use this instead.
func probeCommand() *cli.Command {
	return &cli.Command{
		Name: "probe", Hidden: true,
		Summary: "check that a URL answers 200 (for container health checks)",
		Usage:   "-url URL [-timeout 5s]",
		Example: "pquantproxy probe -url http://127.0.0.1:9090/readyz",
		Flags: func(fs *flag.FlagSet) func(*cli.Env, []string) int {
			u := fs.String("url", "http://127.0.0.1:9090/readyz", "URL to check")
			timeout := fs.Duration("timeout", 5*time.Second, "time limit")
			return func(env *cli.Env, _ []string) int {
				ctx, cancel := context.WithTimeout(context.Background(), *timeout)
				defer cancel()
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, *u, nil)
				if err != nil {
					env.Errorf("pquantproxy probe: %q is not a URL: %v\n", *u, err)
					return cli.Usage
				}
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					env.Errorf("pquantproxy probe: no answer from %s: %v\n", *u, rootCause(err))
					return cli.Problem
				}
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					env.Errorf("pquantproxy probe: %s answered %s\n", *u, resp.Status)
					return cli.Problem
				}
				env.Printf("%s answered 200 OK\n", *u)
				return cli.OK
			}
		},
	}
}
