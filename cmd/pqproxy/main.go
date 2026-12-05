// Command pqproxy adds post-quantum signatures to logins and checks them.
//
//	pqproxy scan -issuer URL                  check an IdP and apps for post-quantum readiness
//	pqproxy init edge|guard|egress|quickstart create keys, a certificate and a config
//	pqproxy check -config pqproxy.yaml        explain the config and list problems
//	pqproxy run   -config pqproxy.yaml        run (also: pqproxy -config pqproxy.yaml)
//	pqproxy coverage -admin URL               how much traffic is post-quantum signed
//	pqproxy enforce -route NAME               switch a route to enforce (monitor undoes it)
//	pqproxy report -logs GLOB                 write an evidence report
//
// Run "pqproxy -h" for every command. Exit codes: 0 ok, 1 a problem was
// found or it would not start, 2 the command line was wrong.
package main

import (
	"os"

	"github.com/sullom101/pqproxy/internal/cli"
)

// Set at build time with -ldflags "-X main.version=... -X main.commit=...".
var (
	version = "dev"
	commit  = "none"
)

func app() *cli.App {
	return &cli.App{
		Name:    "pqproxy",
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
