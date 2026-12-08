// Command itsetup prepares the integration stack's files. Nothing secret
// is committed: every key, root and certificate is made fresh for each
// run.
//
//	itsetup gen -src deploy/compose/integration -out DIR
//	    (on the host) makes keys, roots and the TLS certificate in DIR and
//	    copies the pquantproxy configs there, plus the variants tests switch to.
//	itsetup copy -from /src -to /it -uid 65532
//	    (in the setup container, as root) copies DIR into the shared volume
//	    and gives it to the user the pquantproxy containers run as.
//	itsetup install SRC DST
//	    (in a running container) replaces DST with SRC atomically, so a
//	    test can switch a guard's config and watch it reload.
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/keys/local"
	"github.com/sullom101/pquantproxy/internal/keyset"
	"github.com/sullom101/pquantproxy/internal/selfsigned"
)

// Hosts is every name a client may use for a TLS service in the stack.
var Hosts = []string{
	"edge", "edge-detached", "edge-short", "edge-vault", "guard-inline", "envoy",
	"echo-api", "demo-idp-native", "authelia.pq.test", "authentik.pq.test",
	"localhost", "127.0.0.1",
}

// GuardAuthz names the copies of the authz guard; each gets its own
// config (log file and cache) from guard-authz.yaml.tmpl.
var GuardAuthz = []string{"guard-authz-1", "guard-authz-2"}

// CredentialsFile holds the stack's test-only credentials (compose reads it
// with --env-file).
const CredentialsFile = "test-credentials.env"

// BreakGlassLine is the line in guard-inline.yaml that allows SLH-DSA for
// the egress; the strict variant drops SLH-DSA from it.
const (
	BreakGlassLine = "algorithms: [ML-DSA-65, SLH-DSA-SHAKE-128s] # break-glass"
	StrictLine     = "algorithms: [ML-DSA-65] # break-glass removed"
)

func main() {
	if len(os.Args) < 2 {
		fail(errors.New("usage: itsetup gen|copy|install"))
	}
	var err error
	switch os.Args[1] {
	case "gen":
		src, out := flagValue("-src"), flagValue("-out")
		err = Gen(src, out)
	case "copy":
		uid, _ := strconv.Atoi(flagValue("-uid"))
		err = Copy(flagValue("-from"), flagValue("-to"), uid)
	case "install":
		if len(os.Args) != 4 {
			fail(errors.New("usage: itsetup install SRC DST"))
		}
		err = Install(os.Args[2], os.Args[3])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fail(err)
	}
}

func flagValue(name string) string {
	for i, a := range os.Args {
		if a == name && i+1 < len(os.Args) {
			return os.Args[i+1]
		}
	}
	fail(fmt.Errorf("missing %s", name))
	return ""
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "itsetup:", err)
	os.Exit(1)
}

// Gen writes a fresh run directory.
func Gen(src, out string) error {
	if err := os.RemoveAll(out); err != nil {
		return err
	}
	steps := []func() error{
		func() error { return selfsigned.Write(filepath.Join(out, "tls"), Hosts) },
		func() error { return keyDir(filepath.Join(out, "edge", "keys"), keys.MLDSA65) },
		func() error {
			return exportPublic(filepath.Join(out, "edge", "keys"), filepath.Join(out, "edge", "pub"))
		},
		func() error { return root(filepath.Join(out, "edge", "root")) },
		func() error { return root(filepath.Join(out, "edge-vault", "root")) },
		func() error { return root(filepath.Join(out, "rogue-root")) },
		// The egress signs with ML-DSA-65 and keeps an SLH-DSA key for the
		// break-glass route.
		func() error { return keyDir(filepath.Join(out, "egress", "keys"), keys.MLDSA65, keys.SLHDSASHAKE128s) },
		func() error {
			return exportPublic(filepath.Join(out, "egress", "keys"), filepath.Join(out, "egress", "pub"))
		},
		func() error { return os.MkdirAll(filepath.Join(out, "logs"), 0o750) },
		func() error { return os.MkdirAll(filepath.Join(out, "cache"), 0o750) },
		func() error { return copyTree(filepath.Join(src, "pquantproxy"), filepath.Join(out, "config")) },
		// Authelia: its config, plus a fresh RS256 key for the tokens it signs.
		func() error { return copyTree(filepath.Join(src, "authelia"), filepath.Join(out, "authelia")) },
		func() error { return rsaKey(filepath.Join(out, "authelia", "oidc.key")) },
		func() error { return keyDir(filepath.Join(out, "edge-authelia", "keys"), keys.MLDSA65) },
		func() error { return root(filepath.Join(out, "edge-authelia", "root")) },
		func() error { return keyDir(filepath.Join(out, "edge-authentik", "keys"), keys.MLDSA65) },
		func() error { return root(filepath.Join(out, "edge-authentik", "root")) },
		func() error { return strictVariant(filepath.Join(out, "config")) },
		func() error { return guardCopies(filepath.Join(out, "config"), GuardAuthz...) },
		func() error {
			return vaultToken(filepath.Join(src, CredentialsFile), filepath.Join(out, "vault-token"))
		},
	}
	for _, s := range steps {
		if err := s(); err != nil {
			return err
		}
	}
	return nil
}

func keyDir(dir string, algs ...keys.Algorithm) error {
	for _, a := range algs {
		if _, err := local.Generate(dir, a); err != nil {
			return err
		}
	}
	return nil
}

func exportPublic(from, to string) error {
	_, err := local.ExportPublic(from, to)
	return err
}

// root makes an SLH-DSA-SHAKE-128s root (the faster of the two; the stack
// re-signs key sets on start and on rotation) and writes root.jwk next to
// it, as pquantproxy root init does.
func root(dir string) error {
	kid, err := local.Generate(dir, keys.SLHDSASHAKE128s)
	if err != nil {
		return err
	}
	st, err := local.Load(dir)
	if err != nil {
		return err
	}
	pk, _ := st.Lookup(kid)
	return keyset.WriteRootPublic(filepath.Join(dir, "root.jwk"), pk)
}

func strictVariant(dir string) error {
	p := filepath.Join(dir, "guard-inline.yaml")
	b, err := os.ReadFile(filepath.Clean(p))
	if err != nil {
		return err
	}
	if !strings.Contains(string(b), BreakGlassLine) {
		return fmt.Errorf("%s has no %q line", p, BreakGlassLine)
	}
	strict := strings.Replace(string(b), BreakGlassLine, StrictLine, 1)
	return os.WriteFile(filepath.Join(dir, "guard-inline-strict.yaml"), []byte(strict), 0o600) //nolint:gosec // test tool: paths come from scripts/integration.sh
}

// guardCopies renders guard-authz.yaml.tmpl once per name and removes the
// template, so every *.yaml left in dir is a config pquantproxy can load.
func guardCopies(dir string, names ...string) error {
	tmpl := filepath.Join(dir, "guard-authz.yaml.tmpl")
	b, err := os.ReadFile(filepath.Clean(tmpl))
	if err != nil {
		return err
	}
	for _, n := range names {
		out := strings.ReplaceAll(string(b), "__NAME__", n)
		if err := os.WriteFile(filepath.Join(dir, n+".yaml"), []byte(out), 0o600); err != nil { //nolint:gosec // test tool: paths come from scripts/integration.sh
			return err
		}
	}
	return os.Remove(tmpl)
}

// vaultToken writes the Vault dev root token from the credentials file to
// a file of its own, for signer.vault.token_file.
func vaultToken(credFile, out string) error {
	v, err := EnvValue(credFile, "VAULT_DEV_ROOT_TOKEN")
	if err != nil {
		return err
	}
	return os.WriteFile(out, []byte(v+"\n"), 0o600)
}

// EnvValue reads NAME=value from a compose env file.
func EnvValue(file, name string) (string, error) {
	b, err := os.ReadFile(filepath.Clean(file))
	if err != nil {
		return "", err
	}
	for l := range strings.Lines(string(b)) {
		k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
		if ok && k == name {
			return v, nil
		}
	}
	return "", fmt.Errorf("%s has no %s", file, name)
}

// Copy copies a tree and hands it to uid (directories 0750, files 0600).
func Copy(from, to string, uid int) error {
	if err := copyTree(from, to); err != nil {
		return err
	}
	return filepath.WalkDir(to, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		mode := os.FileMode(0o600)
		if d.IsDir() {
			mode = 0o750
		}
		if err := os.Chmod(p, mode); err != nil { //nolint:gosec // test tool: paths come from scripts/integration.sh; the tree is our own run folder
			return err
		}
		if uid > 0 {
			return os.Lchown(p, uid, uid) //nolint:gosec // test tool: paths come from scripts/integration.sh; the tree is our own run folder
		}
		return nil
	})
}

func copyTree(from, to string) error {
	return filepath.WalkDir(from, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(from, p)
		if err != nil {
			return err
		}
		dst := filepath.Join(to, rel)
		if d.IsDir() {
			return os.MkdirAll(dst, 0o750)
		}
		return copyFile(p, dst)
	})
}

func copyFile(src, dst string) error {
	in, err := os.Open(filepath.Clean(src)) //nolint:gosec // test tool: paths come from scripts/integration.sh
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(filepath.Clean(dst), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) //nolint:gosec // test tool: paths come from scripts/integration.sh
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// Install replaces dst with a copy of src in one rename.
func Install(src, dst string) error {
	tmp := dst + ".new"
	if err := copyFile(src, tmp); err != nil {
		return err
	}
	return os.Rename(tmp, dst) //nolint:gosec // test tool: paths come from scripts/integration.sh
}

// rsaKey writes a new RSA private key as PKCS#8 PEM, for an IdP in the
// stack that signs its tokens with RS256.
func rsaKey(path string) error {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)
}
