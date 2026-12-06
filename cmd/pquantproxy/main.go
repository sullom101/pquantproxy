// Command pquantproxy adds post-quantum signatures to logins and checks them.
//
//	pquantproxy scan -issuer URL                  check an IdP and apps for post-quantum readiness
//	pquantproxy init edge|guard|egress|quickstart create keys, a certificate and a config
//	pquantproxy check -config pquantproxy.yaml        explain the config and list problems
//	pquantproxy run   -config pquantproxy.yaml        run (also: pquantproxy -config pquantproxy.yaml)
//	pquantproxy coverage -admin URL               how much traffic is post-quantum signed
//	pquantproxy enforce -route NAME               switch a route to enforce (monitor undoes it)
//	pquantproxy report -logs GLOB                 write an evidence report
//
// Run "pquantproxy -h" for every command. Exit codes: 0 ok, 1 a problem was
// found or it would not start, 2 the command line was wrong.
package main

import (
	"os"

	"github.com/sullom101/pquantproxy/internal/cli"
)

// Set at build time with -ldflags "-X main.version=... -X main.commit=...".
var (
	version = "dev"
	commit  = "none"
)

func app() *cli.App {
	return &cli.App{
		Name:    "pquantproxy",
		Summary: "post-quantum signatures for logins, without changing your identity provider or apps",
		Default: "run",
		Commands: []*cli.Command{
			runCommand(),
			initCommand(),
			checkCommand(),
			scanCommand(),
			coverageCommand(),
			reportCommand(),
			enforceCommand(),
			monitorCommand(),
			keysCommand(),
			rootCommand(),
			keysetCommand(),
			configCommand(),
			versionCommand(),
			benchAuthzCommand(),
			probeCommand(),
			genDocsCommand(),
		},
	}
}

func main() {
	os.Exit(app().Main(cli.OSEnv(), os.Args[1:]))
}
