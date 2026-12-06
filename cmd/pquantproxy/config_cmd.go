package main

import (
	"flag"

	"github.com/sullom101/pquantproxy/internal/cli"
	"github.com/sullom101/pquantproxy/internal/config"
)

func configCommand() *cli.Command {
	return &cli.Command{
		Name:    "config",
		Summary: "print and describe config files",
		Example: "pquantproxy config print-defaults > pquantproxy.yaml",
		Subs: []*cli.Command{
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
