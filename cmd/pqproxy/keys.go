package main

import (
	"crypto/rand"
	"flag"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/sullom101/pqproxy/internal/cli"
	"github.com/sullom101/pqproxy/internal/keyring"
	"github.com/sullom101/pqproxy/internal/selfsigned"
)

func keysCommand() *cli.Command {
	dirFlag := func(fs *flag.FlagSet) *string {
		return fs.String("dir", "keys", "key folder")
	}
	return &cli.Command{
		Name:    "keys",
		Summary: "create, list, rotate and share signing keys",
		Example: "pqproxy keys generate -dir keys",
		Subs: []*cli.Command{
			{
				Name: "generate", Summary: "create a signing key and make it the active one",
				Usage: "-dir DIR [-alg ML-DSA-65]", Example: "pqproxy keys generate -dir keys",
				Flags: func(fs *flag.FlagSet) func(*cli.Env, []string) int {
					dir := dirFlag(fs)
					alg := fs.String("alg", "ML-DSA-65", "ML-DSA-44, ML-DSA-65 or ML-DSA-87; leave the default unless you have a written reason")
					tlsDir := fs.String("tls", "", "also write a self-signed test TLS certificate to this folder")
					hosts := fs.String("hosts", "localhost,127.0.0.1", "with -tls: host names for the certificate")
					return func(env *cli.Env, _ []string) int {
						kid, err := keyring.Generate(*dir, *alg)
						if err != nil {
							env.Errorf("pqproxy keys generate: %v\n", err)
							return cli.Problem
						}
						env.Printf("Created key %s (%s) in %s. It signs from now on.\n", kid, *alg, *dir)
						env.Printf("Share the public half with: pqproxy keys export-public -dir %s -out pub\n", *dir)
						if *tlsDir != "" {
							if err := selfsigned.Write(*tlsDir, cli.SplitList(*hosts)); err != nil {
								env.Errorf("pqproxy keys generate: %v\n", err)
								return cli.Problem
							}
							env.Printf("Wrote a self-signed test certificate to %s.\n", *tlsDir)
						}
						return cli.OK
					}
				},
			},
			{
				Name: "rotate", Summary: "create a new active key; old keys keep verifying until removed",
				Usage: "-dir DIR", Example: "pqproxy keys rotate -dir keys",
				Flags: func(fs *flag.FlagSet) func(*cli.Env, []string) int {
					dir := dirFlag(fs)
					return func(env *cli.Env, _ []string) int {
						ring, err := keyring.Load(*dir)
						if err != nil {
							env.Errorf("pqproxy keys rotate: %v\n", err)
							return cli.Problem
						}
						old := ring.ActiveKID()
						kid, err := keyring.Generate(*dir, ring.Algorithm())
						if err != nil {
							env.Errorf("pqproxy keys rotate: %v\n", err)
							return cli.Problem
						}
						env.Printf("New active key %s. The previous key %s stays so tokens it signed still verify.\n", kid, old)
						env.Printf("Copy the new public key to every guard before traffic depends on it: pqproxy keys export-public -dir %s -out <guard trust folder>\n", *dir)
						return cli.OK
					}
				},
			},
			{
				Name: "list", Summary: "list the keys in a folder",
				Usage: "-dir DIR", Example: "pqproxy keys list -dir keys",
				Flags: func(fs *flag.FlagSet) func(*cli.Env, []string) int {
					dir := dirFlag(fs)
					return func(env *cli.Env, _ []string) int {
						ring, err := keyring.Load(*dir)
						if err != nil {
							env.Errorf("pqproxy keys list: %v\n", err)
							return cli.Problem
						}
						kids := ring.KIDs()
						sort.Strings(kids)
						env.Printf("%s keys in %s:\n", ring.Algorithm(), *dir)
						for _, k := range kids {
							var tags []string
							if k == ring.ActiveKID() {
								tags = append(tags, "active")
							}
							if _, err := os.Stat(filepath.Join(*dir, k+".seed")); err == nil {
								tags = append(tags, "private")
							} else {
								tags = append(tags, "public only")
							}
							env.Printf("  %s  (%s)\n", k, strings.Join(tags, ", "))
						}
						return cli.OK
					}
				},
			},
			{
				Name: "export-public", Summary: "copy the public keys to a folder you can give to guards",
				Usage: "-dir DIR -out DIR", Example: "pqproxy keys export-public -dir keys -out pub",
				Flags: func(fs *flag.FlagSet) func(*cli.Env, []string) int {
					dir := dirFlag(fs)
					out := fs.String("out", "pub", "folder to write the public keys to")
					return func(env *cli.Env, _ []string) int {
						if err := keyring.ExportPublic(*dir, *out); err != nil {
							env.Errorf("pqproxy keys export-public: %v\n", err)
							return cli.Problem
						}
						env.Printf("Copied the public keys from %s to %s. Private keys were not copied.\n", *dir, *out)
						return cli.OK
					}
				},
			},
			{
				Name: "verify", Summary: "load every key and check that the active key can sign",
				Usage: "-dir DIR", Example: "pqproxy keys verify -dir keys",
				Flags: func(fs *flag.FlagSet) func(*cli.Env, []string) int {
					dir := dirFlag(fs)
					return func(env *cli.Env, _ []string) int {
						ring, err := keyring.Load(*dir)
						if err != nil {
							env.Errorf("pqproxy keys verify: %v\n", err)
							return cli.Problem
						}
						if !ring.CanSign() {
							env.Printf("OK  %d public key(s) load. This folder cannot sign (no private key for the active key), which is right for a guard.\n", len(ring.KIDs()))
							return cli.OK
						}
						msg := make([]byte, 32)
						_, _ = rand.Read(msg)
						sig, err := ring.Sign(msg, "pqproxy/keys-verify")
						if err != nil {
							env.Errorf("pqproxy keys verify: the active key cannot sign: %v\n", err)
							return cli.Problem
						}
						pk, _ := ring.PublicKey(ring.ActiveKID())
						if err := verifyMLDSA(pk, msg, sig, "pqproxy/keys-verify"); err != nil {
							env.Errorf("pqproxy keys verify: a test signature did not verify: %v\n", err)
							return cli.Problem
						}
						env.Printf("OK  %d key(s) load and the active key %s signs and verifies.\n", len(ring.KIDs()), ring.ActiveKID())
						return cli.OK
					}
				},
			},
		},
	}
}
