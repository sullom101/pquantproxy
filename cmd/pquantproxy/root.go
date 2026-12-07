package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/sullom101/pquantproxy/internal/cli"
	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/keys/local"
	"github.com/sullom101/pquantproxy/internal/keyset"
)

// RootPublicFile is the root's public key, for guards.
const RootPublicFile = "root.jwk" // not .pub: key folders read *.pub as keys named by KID

// keysetWarnBefore is how long before a key set expires check and verify
// warn: 14 days, or the last quarter of its validity if that is shorter.
// A 90-day offline-signed set warns 14 days ahead; a 7-day set that an edge
// re-signs on schedule warns only in its last 42 hours, when it is late.
func keysetWarnBefore(s *keyset.Set) time.Duration {
	return min(14*24*time.Hour, s.ExpiresAt().Sub(s.IssuedAt())/4)
}

func rootCommand() *cli.Command {
	return &cli.Command{Name: "root", Summary: "manage the SLH-DSA root key that signs key sets",
		Example: "pquantproxy root init -dir root",
		Subs: []*cli.Command{
			{Name: "init", Summary: "create a root key (keep the folder offline or in a safe)", Usage: "-dir DIR [-alg SLH-DSA-SHAKE-256s]",
				Example: "pquantproxy root init -dir root", Flags: rootInit},
			{Name: "sign", Summary: "sign a key set with the root key",
				Usage:   "-dir DIR (-keyset-in FILE | -keys DIR -idp NAME [-issuer URL] [-validity 168h] [-max-ttl 1h]) -out FILE",
				Example: "pquantproxy root sign -dir root -keys keys -idp okta-staff -out keyset.json", Flags: rootSign},
			{Name: "verify", Summary: "check a signed key set against root public keys", Usage: "-roots FILES -in FILE [-idp NAME]",
				Example: "pquantproxy root verify -roots root/root.jwk -in keyset.json", Flags: rootVerify},
		}}
}

func keysetCommand() *cli.Command {
	return &cli.Command{Name: "keyset", Summary: "inspect signed key sets",
		Example: "pquantproxy keyset show -url https://edge.internal/.well-known/pquantproxy/keyset",
		Subs: []*cli.Command{
			{Name: "show", Summary: "print a key set and check its signature", Usage: "-url URL [-ca FILE] | -file FILE [-roots FILES]",
				Example: "pquantproxy keyset show -file keyset.json -roots trust/edge-root.jwk", Flags: keysetShow},
		}}
}

func rootInit(fs *flag.FlagSet) func(*cli.Env, []string) int {
	dir := fs.String("dir", "root", "folder for the root key")
	alg := fs.String("alg", string(keys.SLHDSASHAKE256s), "SLH-DSA-SHAKE-256s or SLH-DSA-SHAKE-128s")
	return func(env *cli.Env, _ []string) int {
		a, err := keys.ParseAlgorithm(*alg)
		if err != nil || !slices.Contains(keyset.RootAlgorithms, a) {
			env.Errorf("pquantproxy root init: a root must be SLH-DSA-SHAKE-256s or SLH-DSA-SHAKE-128s, not %q\n", *alg)
			return cli.Usage
		}
		if _, err := local.Load(*dir); err == nil {
			env.Errorf("pquantproxy root init: %s already holds a key. A second root would not be trusted by guards; pick another folder\n", *dir)
			return cli.Problem
		}
		kid, err := local.Generate(*dir, a)
		if err != nil {
			env.Errorf("pquantproxy root init: %v\n", err)
			return cli.Problem
		}
		st, err := local.Load(*dir)
		if err != nil {
			env.Errorf("pquantproxy root init: %v\n", err)
			return cli.Problem
		}
		pk, _ := st.Lookup(kid)
		pub := filepath.Join(*dir, RootPublicFile)
		if err := keyset.WriteRootPublic(pub, pk); err != nil {
			env.Errorf("pquantproxy root init: %v\n", err)
			return cli.Problem
		}
		env.Printf("Created root key %s (%s) in %s.\n", kid, a, *dir)
		env.Printf("Give guards %s and list it under countersigned_by.roots.\n", pub)
		env.Printf("Keep %s offline if you can: sign key sets with pquantproxy root sign and serve the file (keyset.publish.root.file).\n", *dir)
		return cli.OK
	}
}

func rootSigner(dir string) (keys.Signer, error) {
	st, err := local.Load(dir)
	if err != nil {
		return nil, err
	}
	s, err := st.Signer()
	if err != nil {
		return nil, err
	}
	if !slices.Contains(keyset.RootAlgorithms, s.Algorithm()) {
		return nil, fmt.Errorf("%s holds a %s key, not an SLH-DSA root (create one with: pquantproxy root init -dir <folder>)", dir, s.Algorithm())
	}
	return s, nil
}

func rootSign(fs *flag.FlagSet) func(*cli.Env, []string) int {
	dir := fs.String("dir", "root", "root key folder")
	in := fs.String("keyset-in", "", "key set to sign (unsigned or already signed by another root)")
	keysDir := fs.String("keys", "", "instead of -keyset-in: build the key set from this signing key folder")
	idp := fs.String("idp", "", "with -keys: the IdP name guards use for this edge")
	issuer := fs.String("issuer", "", "with -keys: the edge's public URL")
	validity := fs.Duration("validity", 168*time.Hour, "with -keys: how long the key set stays valid")
	maxTTL := fs.Duration("max-ttl", time.Hour, "with -keys: how long retired keys stay listed (the edge's max_ttl)")
	out := fs.String("out", "", "file to write")
	return func(env *cli.Env, _ []string) int {
		if *out == "" || (*in == "") == (*keysDir == "") || (*keysDir != "" && *idp == "") {
			env.Errorf("pquantproxy root sign: give -out and either -keyset-in FILE or -keys DIR with -idp NAME\n")
			return cli.Usage
		}
		root, err := rootSigner(*dir)
		if err != nil {
			env.Errorf("pquantproxy root sign: %v\n", err)
			return cli.Problem
		}
		var raw []byte
		if *in != "" {
			b, err := os.ReadFile(filepath.Clean(*in))
			if err == nil {
				raw, err = keyset.AddSignature(context.Background(), b, root)
			}
			if err != nil {
				env.Errorf("pquantproxy root sign: %v\n", err)
				return cli.Problem
			}
		} else {
			st, err := local.Load(*keysDir)
			if err != nil {
				env.Errorf("pquantproxy root sign: %v\n", err)
				return cli.Problem
			}
			p := &keyset.Publisher{Source: st, Root: root, Issuer: *issuer, IDP: *idp, Validity: *validity, MaxTTL: *maxTTL, SeqDir: *keysDir}
			s, err := p.Publish(context.Background())
			if err != nil {
				env.Errorf("pquantproxy root sign: %v\n", err)
				return cli.Problem
			}
			raw = s.Raw
		}
		if err := os.WriteFile(*out, raw, 0o644); err != nil { //nolint:gosec // a signed key set holds public keys only
			env.Errorf("pquantproxy root sign: %v\n", err)
			return cli.Problem
		}
		s, _ := keyset.Parse(raw, false)
		env.Printf("Wrote %s, signed by %s. It expires %s; sign a new one before then.\n", *out, root.KID(), s.ExpiresAt().UTC().Format(time.RFC3339))
		return cli.OK
	}
}

func rootVerify(fs *flag.FlagSet) func(*cli.Env, []string) int {
	roots := fs.String("roots", "", "root public key files, comma separated")
	in := fs.String("in", "", "signed key set file")
	idp := fs.String("idp", "", "IdP name it must be for. Default: the name inside the file")
	return func(env *cli.Env, _ []string) int {
		if *roots == "" || *in == "" {
			env.Errorf("pquantproxy root verify: give -roots and -in\n")
			return cli.Usage
		}
		raw, err := os.ReadFile(filepath.Clean(*in))
		if err != nil {
			env.Errorf("pquantproxy root verify: %v\n", err)
			return cli.Problem
		}
		return showKeyset(env, "root verify", raw, cli.SplitList(*roots), *idp)
	}
}

func keysetShow(fs *flag.FlagSet) func(*cli.Env, []string) int {
	u := fs.String("url", "", "key set URL (https, or http to localhost)")
	file := fs.String("file", "", "key set file")
	roots := fs.String("roots", "", "root public key files, comma separated; checks the signature")
	ca := fs.String("ca", "", "with -url: CA certificate (PEM) for the edge, such as edge-ca.pem from a trust bundle made with a self-signed certificate")
	return func(env *cli.Env, _ []string) int {
		if (*u == "") == (*file == "") {
			env.Errorf("pquantproxy keyset show: give -url or -file\n")
			return cli.Usage
		}
		var raw []byte
		var err error
		if *file != "" {
			if raw, err = os.ReadFile(filepath.Clean(*file)); err != nil {
				env.Errorf("pquantproxy keyset show: %s\n", readProblem("the key set file", *file, err))
				return cli.Problem
			}
		} else if raw, err = fetchKeyset(*u, *ca); err != nil {
			env.Errorf("pquantproxy keyset show: could not fetch the key set from %s: %s\n", *u, rootCause(err))
			return cli.Problem
		}
		return showKeyset(env, "keyset show", raw, cli.SplitList(*roots), "")
	}
}

func fetchKeyset(u, caFile string) ([]byte, error) {
	if err := keyset.CheckURL(u); err != nil {
		return nil, err
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pem, err := os.ReadFile(filepath.Clean(caFile))
		if err != nil {
			return nil, err
		}
		tc.RootCAs = x509.NewCertPool()
		if !tc.RootCAs.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s has no PEM certificates", caFile)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), keyset.FetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: tc, Proxy: http.ProxyFromEnvironment},
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirects are not followed") }}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s", u, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, keyset.MaxSize+1))
}

func showKeyset(env *cli.Env, cmd string, raw []byte, rootFiles []string, idp string) int {
	s, err := keyset.Parse(raw, false)
	if err != nil {
		env.Errorf("pquantproxy %s: %v\n", cmd, err)
		return cli.Problem
	}
	if idp == "" {
		idp = s.Payload.IDP
	}
	verified := false
	if len(rootFiles) > 0 {
		roots, err := keyset.ReadRoots(rootFiles)
		if err != nil {
			env.Errorf("pquantproxy %s: %v\n", cmd, err)
			return cli.Problem
		}
		if s, err = keyset.Verify(raw, roots, keyset.Expect{IDP: idp}); err != nil {
			env.Errorf("pquantproxy %s: %v\n", cmd, err)
			return cli.Problem
		}
		verified = true
	}
	env.Printf("%s", s.Describe(time.Now()))
	switch {
	case verified:
		env.Printf("Signature: OK (signed by a root you gave)\n")
	default:
		env.Printf("Signature: not checked (add -roots to check it)\n")
	}
	if left := time.Until(s.ExpiresAt()); left < keysetWarnBefore(s) {
		if left <= 0 {
			env.Printf("Warning: this key set has expired. Guards keep using it, but sign a new one now.\n")
		} else {
			env.Printf("Warning: this key set expires in %s. Sign a new one soon.\n", left.Round(time.Hour))
		}
	}
	return cli.OK
}
