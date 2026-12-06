package main

import (
	"crypto/fips140"
	"encoding/json"
	"flag"
	"runtime"
	"runtime/debug"

	"github.com/sullom101/pquantproxy/internal/cli"
)

type versionInfo struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	Go        string `json:"go"`
	FIPSMode  bool   `json:"fips_mode"`
	Trimpath  bool   `json:"trimpath"`
	CGO       bool   `json:"cgo"`
	Modified  bool   `json:"vcs_modified"`
	Platform  string `json:"platform"`
	BuildTime string `json:"vcs_time,omitempty"`
}

func buildVersion() versionInfo {
	v := versionInfo{Version: version, Commit: commit, Go: runtime.Version(), FIPSMode: fips140.Enabled(), Platform: runtime.GOOS + "/" + runtime.GOARCH}
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			switch s.Key {
			case "-trimpath":
				v.Trimpath = s.Value == "true"
			case "CGO_ENABLED":
				v.CGO = s.Value == "1"
			case "vcs.modified":
				v.Modified = s.Value == "true"
			case "vcs.time":
				v.BuildTime = s.Value
			case "vcs.revision":
				if v.Commit == "none" {
					v.Commit = s.Value
				}
			}
		}
	}
	return v
}

func versionCommand() *cli.Command {
	return &cli.Command{
		Name: "version", Summary: "print the version and how this binary was built",
		Usage: "[-json]", Example: "pquantproxy version -json",
		Flags: func(fs *flag.FlagSet) func(*cli.Env, []string) int {
			asJSON := fs.Bool("json", false, "print as JSON")
			return func(env *cli.Env, _ []string) int {
				v := buildVersion()
				if *asJSON {
					enc := json.NewEncoder(env.Stdout)
					enc.SetIndent("", "  ")
					_ = enc.Encode(v)
					return cli.OK
				}
				env.Printf("pquantproxy %s (commit %s)\n", v.Version, v.Commit)
				env.Printf("  built with %s for %s, trimpath=%t, cgo=%t\n", v.Go, v.Platform, v.Trimpath, v.CGO)
				if v.FIPSMode {
					env.Printf("  FIPS 140-3 mode: on (Go Cryptographic Module)\n")
				} else {
					env.Printf("  FIPS 140-3 mode: off\n")
				}
				if v.Modified {
					env.Printf("  built from a source tree with uncommitted changes, so it cannot be reproduced exactly\n")
				}
				return cli.OK
			}
		},
	}
}
