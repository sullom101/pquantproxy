package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/sullom101/pquantproxy/internal/cbom"
	"github.com/sullom101/pquantproxy/internal/cli"
	"github.com/sullom101/pquantproxy/internal/scan"
)

// listFlag is a flag that may be repeated or given a comma list.
type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }

func (l *listFlag) Set(s string) error {
	*l = append(*l, cli.SplitList(s)...)
	return nil
}

func scanCommand() *cli.Command {
	return &cli.Command{
		Name:    "scan",
		Summary: "check an identity provider and apps for post-quantum readiness",
		Usage:   "-issuer URL [-saml-metadata URL] [-endpoint URL]... [-probe-headers] [-cbom FILE] [-json]",
		Example: "pquantproxy scan -issuer https://login.example.com/realms/corp -endpoint https://api.example.com -cbom crypto.cdx.json",
		Flags: func(fs *flag.FlagSet) func(*cli.Env, []string) int {
			var o scan.Options
			var endpoints listFlag
			fs.StringVar(&o.Issuer, "issuer", "", "OpenID Connect issuer URL of the identity provider")
			fs.StringVar(&o.SAMLMetadata, "saml-metadata", "", "URL of the identity provider's SAML metadata")
			fs.Var(&endpoints, "endpoint", "URL of an app or API to check (repeat, or give a comma list)")
			fs.BoolVar(&o.ProbeHeaders, "probe-headers", false, "send a few test requests with large dummy headers to each -endpoint, to find its header size limit (this sends test traffic)")
			bomFile := fs.String("cbom", "", "also write a CycloneDX 1.6 cryptography bill of materials to this file")
			asJSON := fs.Bool("json", false, "print the result as JSON (for CI)")
			caFile := fs.String("ca", "", "PEM file with extra CA certificates to trust (for private identity providers)")
			fs.DurationVar(&o.Timeout, "timeout", 10*time.Second, "time limit for each request or TLS handshake")
			return func(env *cli.Env, _ []string) int {
				o.Endpoints = endpoints
				if o.Issuer == "" && o.SAMLMetadata == "" && len(o.Endpoints) == 0 {
					env.Errorf("pquantproxy scan needs something to scan: -issuer, -saml-metadata or -endpoint. For example:\n  pquantproxy scan -issuer https://login.example.com/realms/corp\n")
					return cli.Usage
				}
				for _, u := range slices.Concat([]string{o.Issuer, o.SAMLMetadata}, o.Endpoints) {
					if u == "" {
						continue
					}
					if _, err := scan.CheckURL(u); err != nil {
						env.Errorf("pquantproxy scan: %v\n", err)
						return cli.Usage
					}
				}
				pool, err := scanRoots(*caFile)
				if err != nil {
					env.Errorf("pquantproxy scan: %v\n", err)
					return cli.Usage
				}
				o.RootCAs = pool
				o.Client = &http.Client{Timeout: o.Timeout, Transport: &http.Transport{
					Proxy:           http.ProxyFromEnvironment,
					TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
				}}
				res := scan.Run(context.Background(), o)
				var bomNote string
				if *bomFile != "" {
					n, err := writeBOM(res.BOM, *bomFile)
					if err != nil {
						env.Errorf("pquantproxy scan: could not write the CBOM: %v\n", err)
						return cli.Problem
					}
					bomNote = fmt.Sprintf("Wrote the cryptography bill of materials (CycloneDX 1.6, %d cryptographic assets) to %s.", n, *bomFile)
				}
				if *asJSON {
					enc := json.NewEncoder(env.Stdout)
					enc.SetIndent("", "  ")
					_ = enc.Encode(res)
				} else {
					printScan(env.Stdout, res, bomNote)
				}
				if res.Failed {
					return cli.Problem
				}
				return cli.OK
			}
		},
	}
}

func scanRoots(caFile string) (*x509.CertPool, error) {
	if caFile == "" {
		return nil, nil // system roots
	}
	pem, err := os.ReadFile(caFile) //nolint:gosec // the operator names the file
	if err != nil {
		return nil, errors.New(readProblem("the -ca file", caFile, err))
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s has no PEM certificates", caFile)
	}
	return pool, nil
}

func writeBOM(b *cbom.Builder, path string) (int, error) {
	out, err := b.JSON(cbom.Meta{Tool: "pquantproxy", Version: version, Time: time.Now()})
	if err != nil {
		return 0, err
	}
	var doc struct {
		Components []json.RawMessage `json:"components"`
	}
	_ = json.Unmarshal(out, &doc)
	return len(doc.Components), os.WriteFile(path, append(out, '\n'), 0o644) //nolint:gosec // a BOM is meant to be shared
}

// printScan prints rows grouped by target, then what a rollout needs.
func printScan(w io.Writer, r *scan.Result, bomNote string) {
	var targets []string
	by := map[string][]scan.Row{}
	counts := map[scan.Status]int{}
	for _, row := range r.Rows {
		if _, ok := by[row.Target]; !ok {
			targets = append(targets, row.Target)
		}
		by[row.Target] = append(by[row.Target], row)
		counts[row.Status]++
	}
	for _, t := range targets {
		_, _ = fmt.Fprintf(w, "%s\n", t)
		for _, row := range by[t] {
			_, _ = fmt.Fprintf(w, "  %-5s %s\n", row.Status, row.Text)
		}
		_, _ = fmt.Fprintln(w)
	}
	if len(r.Needs) > 0 {
		_, _ = fmt.Fprintln(w, "What a pquantproxy rollout here needs")
		for i, n := range r.Needs {
			_, _ = fmt.Fprintf(w, "  %d. %s\n", i+1, n)
		}
		_, _ = fmt.Fprintln(w)
	}
	if bomNote != "" {
		_, _ = fmt.Fprintln(w, bomNote)
	}
	_, _ = fmt.Fprintf(w, "%d OK, %d to look at (WARN), %d for information (INFO).\n", counts[scan.OK], counts[scan.Warn], counts[scan.Info])
}
