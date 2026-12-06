package main

import (
	"context"
	"crypto/rand"
	"flag"
	"strings"
	"time"

	"github.com/sullom101/pquantproxy/internal/cli"
	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/keys/local"
	"github.com/sullom101/pquantproxy/internal/keys/vault"
	"github.com/sullom101/pquantproxy/internal/keys/vaultkv"
	"github.com/sullom101/pquantproxy/internal/selfsigned"
)

// generateVaultKV writes a new key version to Vault KV v2.
func generateVaultKV(env *cli.Env, mountPath string, a keys.Algorithm) int {
	mount, path, ok := strings.Cut(strings.Trim(mountPath, "/"), "/")
	if !ok || mount == "" || path == "" {
		env.Errorf("pquantproxy keys generate: -vault-kv %q must be MOUNT/PATH, for example secret/pquantproxy/edge\n", mountPath)
		return cli.Usage
	}
	getenv := func(k string) string { v, _ := env.LookupEnv(k); return v }
	addr, token := getenv("VAULT_ADDR"), getenv("VAULT_TOKEN")
	if addr == "" || token == "" {
		env.Errorf("pquantproxy keys generate: set VAULT_ADDR and VAULT_TOKEN to the Vault server and a token that may write %s\n", mountPath)
		return cli.Usage
	}
	c, err := vault.New(vault.Options{Address: addr, Token: token, CA: getenv("VAULT_CACERT")})
	if err != nil {
		env.Errorf("pquantproxy keys generate: %v\n", err)
		return cli.Problem
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	kid, ver, err := vaultkv.Write(ctx, c, mount, path, a)
	if err != nil {
		env.Errorf("pquantproxy keys generate: %v\n", err)
		return cli.Problem
	}
	env.Printf("Wrote key %s (%s) to Vault as version %d of %s. Running proxies switch to it within a minute.\n", kid, a, ver, mountPath)
	env.Printf("Guards get the new public key from the published key set (/.well-known/pq-keys); nothing needs a restart.\n")
	return cli.OK
}

const algHelp = "ML-DSA-44, ML-DSA-65, ML-DSA-87, SLH-DSA-SHAKE-128s or SLH-DSA-SHAKE-256s; leave the default unless you have a written reason"

func keysCommand() *cli.Command {
	dirFlag := func(fs *flag.FlagSet) *string {
		return fs.String("dir", "keys", "key folder")
	}
	return &cli.Command{
		Name:    "keys",
		Summary: "create, list, rotate and share signing keys",
		Example: "pquantproxy keys generate -dir keys",
		Subs: []*cli.Command{
			{
				Name: "generate", Summary: "create a signing key (the first key in a folder becomes the active one)",
				Usage: "-dir DIR [-alg ML-DSA-65] | -vault-kv MOUNT/PATH [-alg ML-DSA-65]", Example: "pquantproxy keys generate -dir keys",
				Flags: func(fs *flag.FlagSet) func(*cli.Env, []string) int {
					dir := dirFlag(fs)
					alg := fs.String("alg", "ML-DSA-65", algHelp)
					tlsDir := fs.String("tls", "", "also write a self-signed test TLS certificate to this folder")
					hosts := fs.String("hosts", "localhost,127.0.0.1", "with -tls: host names for the certificate")
					kvPath := fs.String("vault-kv", "", "write the key as a new version of this Vault KV v2 secret (MOUNT/PATH, for example secret/pquantproxy/edge) instead of a folder. Uses VAULT_ADDR, VAULT_TOKEN and VAULT_CACERT")
					return func(env *cli.Env, _ []string) int {
						a, err := keys.ParseAlgorithm(*alg)
						if err != nil {
							env.Errorf("pquantproxy keys generate: %v\n", err)
							return cli.Problem
						}
						if *kvPath != "" {
							return generateVaultKV(env, *kvPath, a)
						}
						kid, err := local.Generate(*dir, a)
						if err != nil {
							env.Errorf("pquantproxy keys generate: %v\n", err)
							return cli.Problem
						}
						st, err := local.Load(*dir)
						if err != nil {
							env.Errorf("pquantproxy keys generate: %v\n", err)
							return cli.Problem
						}
						if st.ActiveID == kid {
							env.Printf("Created key %s (%s) in %s. It signs from now on.\n", kid, a, *dir)
						} else {
							env.Printf("Created key %s (%s) in %s. It does not sign yet; the active key is still %s. To switch keys safely use: pquantproxy keys rotate --stage -dir %s\n", kid, a, *dir, st.ActiveID, *dir)
						}
						env.Printf("Share the public half with: pquantproxy keys export-public -dir %s -out pub\n", *dir)
						if *tlsDir != "" {
							if err := selfsigned.Write(*tlsDir, cli.SplitList(*hosts)); err != nil {
								env.Errorf("pquantproxy keys generate: %v\n", err)
								return cli.Problem
							}
							env.Printf("Wrote a self-signed test certificate to %s.\n", *tlsDir)
						}
						return cli.OK
					}
				},
			},
			{
				Name:    "rotate",
				Summary: "replace the signing key in two steps: --stage a new key, then --promote it once guards have it",
				Usage:   "-dir DIR (--stage [-alg ALG] | --promote [-max-ttl 1h] [--force])",
				Example: "pquantproxy keys rotate --stage -dir keys",
				Flags: func(fs *flag.FlagSet) func(*cli.Env, []string) int {
					dir := dirFlag(fs)
					stage := fs.Bool("stage", false, "create the next key and publish it without signing with it yet")
					promote := fs.Bool("promote", false, "make the staged key the one that signs")
					alg := fs.String("alg", "", "with --stage: algorithm of the new key. Default: same as the active key")
					maxTTL := fs.Duration("max-ttl", time.Hour, "with --promote: how long guards may cache the old key set (the edge's max_ttl)")
					force := fs.Bool("force", false, "with --promote: promote even if max-ttl has not passed since staging")
					return func(env *cli.Env, _ []string) int {
						if *stage == *promote {
							env.Errorf("pquantproxy keys rotate: give exactly one of --stage or --promote\n")
							return cli.Usage
						}
						if *stage {
							var a keys.Algorithm
							if *alg != "" {
								var err error
								if a, err = keys.ParseAlgorithm(*alg); err != nil {
									env.Errorf("pquantproxy keys rotate: %v\n", err)
									return cli.Problem
								}
							}
							kid, err := local.Stage(*dir, a, time.Now())
							if err != nil {
								env.Errorf("pquantproxy keys rotate: %v\n", err)
								return cli.Problem
							}
							env.Printf("Staged key %s. It is published to guards but does not sign yet.\n", kid)
							env.Printf("Copy the public keys to every guard that does not fetch a key set: pquantproxy keys export-public -dir %s -out <guard trust folder>\n", *dir)
							env.Printf("After %s, make it the signing key with: pquantproxy keys rotate --promote -dir %s\n", *maxTTL, *dir)
							return cli.OK
						}
						old, kid, err := local.Promote(*dir, *maxTTL, time.Now(), *force)
						if err != nil {
							env.Errorf("pquantproxy keys rotate: %v\n", err)
							return cli.Problem
						}
						env.Printf("Key %s signs from now on. The previous key %s stays so values it signed still verify until they expire.\n", kid, old)
						env.Printf("Running proxies pick up the change at their next reload (SIGHUP or reload_interval).\n")
						return cli.OK
					}
				},
			},
			{
				Name: "list", Summary: "list the keys in a folder",
				Usage: "-dir DIR", Example: "pquantproxy keys list -dir keys",
				Flags: func(fs *flag.FlagSet) func(*cli.Env, []string) int {
					dir := dirFlag(fs)
					return func(env *cli.Env, _ []string) int {
						st, err := local.Load(*dir)
						if err != nil {
							env.Errorf("pquantproxy keys list: %v\n", err)
							return cli.Problem
						}
						env.Printf("Keys in %s:\n", *dir)
						for _, pk := range st.Keys() {
							tags := []string{string(pk.Alg), pk.Status}
							if st.HasPrivateKey(pk.KID) {
								tags = append(tags, "private")
							} else {
								tags = append(tags, "public only")
							}
							if pk.KID == st.NextID && !st.StagedAt.IsZero() {
								tags = append(tags, "staged "+st.StagedAt.Format(time.RFC3339))
							}
							env.Printf("  %s  (%s)\n", pk.KID, strings.Join(tags, ", "))
						}
						return cli.OK
					}
				},
			},
			{
				Name: "export-public", Summary: "copy the public keys to a folder you can give to guards",
				Usage: "-dir DIR -out DIR", Example: "pquantproxy keys export-public -dir keys -out pub",
				Flags: func(fs *flag.FlagSet) func(*cli.Env, []string) int {
					dir := dirFlag(fs)
					out := fs.String("out", "pub", "folder to write the public keys to")
					return func(env *cli.Env, _ []string) int {
						n, err := local.ExportPublic(*dir, *out)
						if err != nil {
							env.Errorf("pquantproxy keys export-public: %v\n", err)
							return cli.Problem
						}
						env.Printf("Copied %d public key(s) from %s to %s. Private keys were not copied.\n", n, *dir, *out)
						return cli.OK
					}
				},
			},
			{
				Name: "copy", Summary: "copy a key folder (for example a mounted Kubernetes Secret) and make its files private",
				Usage: "-from DIR -dir DIR", Example: "pquantproxy keys copy -from /etc/pquantproxy/secret-keys -dir /var/run/pquantproxy/keys",
				Flags: func(fs *flag.FlagSet) func(*cli.Env, []string) int {
					from := fs.String("from", "", "key folder to copy")
					dir := dirFlag(fs)
					return func(env *cli.Env, _ []string) int {
						if *from == "" {
							env.Errorf("pquantproxy keys copy: -from is required: the folder to copy, for example a mounted Secret\n")
							return cli.Usage
						}
						n, err := local.Copy(*from, *dir)
						if err != nil {
							env.Errorf("pquantproxy keys copy: %v\n", err)
							return cli.Problem
						}
						env.Printf("Copied %d file(s) from %s to %s, readable only by this user.\n", n, *from, *dir)
						return cli.OK
					}
				},
			},
			{
				Name: "verify", Summary: "load every key and check that the active key can sign",
				Usage: "-dir DIR", Example: "pquantproxy keys verify -dir keys",
				Flags: func(fs *flag.FlagSet) func(*cli.Env, []string) int {
					dir := dirFlag(fs)
					return func(env *cli.Env, _ []string) int {
						st, err := local.Load(*dir)
						if err != nil {
							env.Errorf("pquantproxy keys verify: %v\n", err)
							return cli.Problem
						}
						s, err := st.Signer()
						if err != nil {
							env.Printf("OK  %d public key(s) load. This folder cannot sign, which is right for a guard.\n", len(st.Keys()))
							return cli.OK
						}
						msg := make([]byte, 32)
						_, _ = rand.Read(msg)
						sig, err := s.Sign(context.Background(), msg)
						if err != nil {
							env.Errorf("pquantproxy keys verify: the active key cannot sign: %v\n", err)
							return cli.Problem
						}
						if err := keys.Verify(s.Public(), msg, sig); err != nil {
							env.Errorf("pquantproxy keys verify: a test signature did not verify: %v\n", err)
							return cli.Problem
						}
						env.Printf("OK  %d key(s) load and the active key %s signs and verifies.\n", len(st.Keys()), s.KID())
						return cli.OK
					}
				},
			},
		},
	}
}
