package main

import (
	"flag"

	"github.com/sullom101/pqproxy/internal/cli"
)

// notYet is the body of commands whose feature is not in this build yet.
func notYet(name string) func(*flag.FlagSet) func(*cli.Env, []string) int {
	return func(*flag.FlagSet) func(*cli.Env, []string) int {
		return func(env *cli.Env, _ []string) int {
			env.Errorf("pqproxy %s is not available in this build yet.\n", name)
			return cli.Problem
		}
	}
}

func scanCommand() *cli.Command {
	return &cli.Command{Name: "scan", Summary: "check identity providers and apps for post-quantum readiness",
		Usage: "-idp URL [-out FILE]", Example: "pqproxy scan -idp https://login.example.com", Flags: notYet("scan")}
}

func coverageCommand() *cli.Command {
	return &cli.Command{Name: "coverage", Summary: "show how much traffic carries post-quantum signatures right now",
		Usage: "-admin URL[,URL...] [-since 1h] [-json]", Example: "pqproxy coverage -admin http://127.0.0.1:9090", Flags: notYet("coverage")}
}

func reportCommand() *cli.Command {
	return &cli.Command{Name: "report", Summary: "write an evidence report from decision logs",
		Usage: "-logs GLOB -config FILE [-since 30d] [-format md|html|json] -out FILE", Example: "pqproxy report -logs '/var/log/pqproxy/*.jsonl' -config pqproxy.yaml -out report.md", Flags: notYet("report")}
}

func enforceCommand() *cli.Command {
	return &cli.Command{Name: "enforce", Summary: "switch a route or IdP from monitor to enforce",
		Usage: "-config FILE (-route NAME | -idp NAME) [-force]", Example: "pqproxy enforce -config pqproxy.yaml -route billing", Flags: notYet("enforce")}
}

func monitorCommand() *cli.Command {
	return &cli.Command{Name: "monitor", Summary: "switch a route or IdP back to monitor (log, do not block)",
		Usage: "-config FILE (-route NAME | -idp NAME)", Example: "pqproxy monitor -config pqproxy.yaml -route billing", Flags: notYet("monitor")}
}
