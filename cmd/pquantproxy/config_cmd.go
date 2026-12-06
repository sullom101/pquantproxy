package main

import (
	"errors"
	"flag"
	"os"
	"path/filepath"

	"github.com/sullom101/pquantproxy/internal/cli"
	"github.com/sullom101/pquantproxy/internal/config"
)

func configCommand() *cli.Command {
	return &cli.Command{
		Name:    "config",
		Summary: "convert, print and describe config files",
		Example: "pquantproxy config migrate -in old.json -out pquantproxy.yaml",
		Subs: []*cli.Command{
			{
				Name:    "migrate",
				Summary: "convert a pq-auth-proxy 0.2 config file to version 2",
				Usage:   "-in FILE -out FILE [-tenant NAME]",
				Example: "pquantproxy config migrate -in pquantproxy.json -out pquantproxy.yaml",
				Flags:   migrateFlags,
			},
			{
				Name:    "print-defaults",
				Summary: "print an example config with every default filled in",
				Usage:   "[-format yaml|json]",
				Example: "pquantproxy config print-defaults > pquantproxy.yaml",
				Flags: func(fs *flag.FlagSet) func(*cli.Env, []string) int {
					format := fs.String("format", "yaml", "yaml or json")
					return func(env *cli.Env, _ []string) int {
						if *format != "yaml" && *format != "json" {
							env.Errorf("pquantproxy config print-defaults: -format must be yaml or json\n")
							return cli.Usage
						}
						b, err := config.Marshal(exampleConfig(), *format)
						if err != nil {
							env.Errorf("pquantproxy config print-defaults: %v\n", err)
							return cli.Problem
						}
						_, _ = env.Stdout.Write(b)
						return cli.OK
					}
				},
			},
			{
				Name:    "schema",
				Summary: "print the JSON Schema of the config file, for editors",
				Usage:   "",
				Example: "pquantproxy config schema > pquantproxy.schema.json",
				Flags: func(*flag.FlagSet) func(*cli.Env, []string) int {
					return func(env *cli.Env, _ []string) int {
						b, err := config.JSONSchema()
						if err != nil {
							env.Errorf("pquantproxy config schema: %v\n", err)
							return cli.Problem
						}
						_, _ = env.Stdout.Write(append(b, '\n'))
						return cli.OK
					}
				},
			},
		},
	}
}

func migrateFlags(fs *flag.FlagSet) func(*cli.Env, []string) int {
	in := fs.String("in", "", "pq-auth-proxy 0.2 config file (JSON)")
	out := fs.String("out", "", "version 2 file to write (.yaml or .json); - for standard output")
	tenant := fs.String("tenant", "", "tenant to convert, for files with several tenants")
	return func(env *cli.Env, _ []string) int {
		if *in == "" || *out == "" {
			env.Errorf("pquantproxy config migrate needs -in and -out, for example:\n  pquantproxy config migrate -in pquantproxy.json -out pquantproxy.yaml\n")
			return cli.Usage
		}
		data, err := os.ReadFile(filepath.Clean(*in))
		if err != nil {
			env.Errorf("pquantproxy config migrate: %s\n", readProblem("the old config", *in, err))
			return cli.Problem
		}
		format := "yaml"
		outDir := "."
		if *out != "-" {
			if format, err = config.FormatOf(*out); err != nil {
				env.Errorf("pquantproxy config migrate: %v\n", err)
				return cli.Usage
			}
			outDir = filepath.Dir(*out)
		}
		c, notes, err := config.Migrate(data, *tenant, relocate(filepath.Dir(*in), outDir))
		if err != nil {
			env.Errorf("pquantproxy config migrate: %v\n", err)
			if errors.Is(err, config.ErrMultiTenant) {
				return cli.Usage
			}
			return cli.Problem
		}
		b, err := config.Marshal(c, format)
		if err != nil {
			env.Errorf("pquantproxy config migrate: %v\n", err)
			return cli.Problem
		}
		if *out == "-" {
			_, _ = env.Stdout.Write(b)
		} else {
			if _, err := os.Stat(*out); err == nil {
				env.Errorf("pquantproxy config migrate: %s already exists. Choose another -out file or move it away first.\n", *out)
				return cli.Problem
			}
			if err := os.WriteFile(filepath.Clean(*out), b, 0o600); err != nil { //nolint:gosec // the operator names the output file on the command line
				env.Errorf("pquantproxy config migrate: %v\n", err)
				return cli.Problem
			}
			env.Printf("Wrote %s.\n", *out)
		}
		for _, n := range notes {
			env.Errorf("Note: %s\n", n)
		}
		if *out != "-" {
			env.Printf("Check it with: pquantproxy check -config %s\n", *out)
		}
		return cli.OK
	}
}

// relocate rewrites a path written relative to the old file's folder so it
// is right relative to the new file's folder. Absolute paths stay as they are.
func relocate(fromDir, toDir string) func(string) string {
	return func(p string) string {
		if filepath.IsAbs(p) {
			return p
		}
		absFrom, err1 := filepath.Abs(filepath.Join(fromDir, p))
		absTo, err2 := filepath.Abs(toDir)
		if err1 != nil || err2 != nil {
			return p
		}
		if rel, err := filepath.Rel(absTo, absFrom); err == nil {
			return rel
		}
		return absFrom
	}
}

// exampleConfig is a small edge + guard + egress setup with every default
// filled in.
func exampleConfig() *config.Config {
	c := &config.Config{
		Version: 2,
		Listen:  ":8443",
		TLS:     &config.TLS{Certificates: []config.Certificate{{Hosts: []string{"login.example.com", "api.example.com"}, Cert: "tls/cert.pem", Key: "tls/key.pem"}}},
		Signer:  &config.Signer{Local: &config.LocalSigner{Dir: "keys"}},
		IDPs: []config.IDP{{
			Name: "corp", Issuers: []string{"https://login.example.com"},
			CountersignedBy: &config.CountersignedBy{KeysDir: "pub"},
		}},
		Routes: []config.Route{
			{Name: "login", Role: config.RoleEdge, IDP: "corp", Match: config.RouteMatch{Host: "login.example.com"}, Upstreams: []string{"http://127.0.0.1:8080"}},
			{Name: "api", Role: config.RoleGuard, Match: config.RouteMatch{Host: "api.example.com"}, Upstreams: []string{"http://127.0.0.1:3000"}},
		},
	}
	_ = c.Finish()
	return c
}
