package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sullom101/pquantproxy/internal/cli"
	"github.com/sullom101/pquantproxy/internal/config"
	"github.com/sullom101/pquantproxy/internal/keys"
	"github.com/sullom101/pquantproxy/internal/keys/local"
	"github.com/sullom101/pquantproxy/internal/keyset"
	"github.com/sullom101/pquantproxy/internal/selfsigned"
)

// Files every init writes.
const (
	configFile    = "pquantproxy.yaml"
	nextStepsFile = "NEXT_STEPS.md"
	bundleDir     = "trust-bundle"
	bundleIDPFile = "idp.json"
	// defaultDecisionLog is where init guard sends decisions: next to the config.
	defaultDecisionLog = "decisions.jsonl"
	edgeCAFile         = "edge-ca.pem"
)

// rootAlgorithm is the algorithm of the key-set root init creates.
var rootAlgorithm = keys.SLHDSASHAKE256s

func initCommand() *cli.Command {
	return &cli.Command{
		Name:    "init",
		Summary: "create a ready-to-run folder: config, keys, test certificate and next steps",
		Example: "pquantproxy init edge -dir pq-edge -idp-url http://127.0.0.1:8080 -issuer https://login.example.com/realms/corp",
		Subs: []*cli.Command{
			{
				Name: "edge", Summary: "set up the proxy in front of your identity provider (it adds post-quantum countersignatures)",
				Usage:   "-dir DIR -idp-url URL (-issuer ISS | -saml-entity-id ID) [-idp-name NAME] [-idp-host HOST] [-signer local|aws-kms|vault-kv|vault-transit] [-cnsa2]",
				Example: "pquantproxy init edge -dir pq-edge -idp-url http://127.0.0.1:8080 -idp-name corp -issuer https://login.example.com/realms/corp",
				Flags:   initEdgeFlags,
			},
			{
				Name: "guard", Summary: "set up the check in front of an app or API, for your gateway or standalone",
				Usage:   "-dir DIR -gateway envoy|istio|envoy-gateway|nginx|traefik|caddy|none -trust BUNDLE [-app-url URL] [-app-host HOST] [-decision-log PATH] [-enforce]",
				Example: "pquantproxy init guard -dir pq-guard -gateway nginx -trust pq-edge/trust-bundle -app-host api.example.com",
				Flags:   initGuardFlags,
			},
			{
				Name: "egress", Summary: "set up the proxy beside a program that calls another service (SCIM, backend jobs)",
				Usage:   "-dir DIR -target URL [-name NAME] [-target-ca FILE]",
				Example: "pquantproxy init egress -dir pq-out -target https://api.partner.example",
				Flags:   initEgressFlags,
			},
			{
				Name: "quickstart", Summary: "set up an edge and a guard that run on one laptop with the demo identity provider and API",
				Usage: "-dir DIR", Example: "pquantproxy init quickstart -dir pq-demo",
				Flags: initQuickstartFlags,
			},
		},
	}
}

// isTerminal reports whether r is an interactive terminal. /dev/null is a
// character device too, so it is ruled out by name. Tests replace it.
var isTerminal = func(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	null, err := os.Stat(os.DevNull)
	return err != nil || !os.SameFile(fi, null)
}

// asker fills in missing required values: by asking when stdin is a
// terminal, else by listing the flags that are missing.
type asker struct {
	env     *cli.Env
	in      *bufio.Reader
	tty     bool
	missing []string
}

func newAsker(env *cli.Env) *asker {
	return &asker{env: env, in: bufio.NewReader(env.Stdin), tty: isTerminal(env.Stdin)}
}

// need makes sure *v is set.
func (a *asker) need(v *string, flagName, question string) {
	if *v != "" {
		return
	}
	if a.tty {
		a.env.Printf("%s: ", question)
		line, _ := a.in.ReadString('\n')
		if *v = strings.TrimSpace(line); *v != "" {
			return
		}
	}
	a.missing = append(a.missing, fmt.Sprintf("  -%s  %s", flagName, question))
}

func (a *asker) ok(cmd string) bool {
	if len(a.missing) == 0 {
		return true
	}
	a.env.Errorf("pquantproxy init %s: these are needed:\n%s\n", cmd, strings.Join(a.missing, "\n"))
	return false
}

// initCommon holds the flags every init shares.
type initCommon struct {
	dir, listen, admin, cert, key string
	keep                          bool
}

func (c *initCommon) flags(fs *flag.FlagSet, dir, listen string) {
	fs.StringVar(&c.dir, "dir", dir, "folder to create")
	fs.StringVar(&c.listen, "listen", listen, "listener address (to run several proxies on one machine, give each its own)")
	fs.StringVar(&c.admin, "admin", "127.0.0.1:9090", "address for health checks, metrics and /status; keep it private (to run several proxies on one machine, give each its own)")
	fs.BoolVar(&c.keep, "keep-existing", false, "do nothing if the folder is already set up")
}

func (c *initCommon) certFlags(fs *flag.FlagSet) {
	fs.StringVar(&c.cert, "cert", "", "your TLS certificate (default: a self-signed one for testing)")
	fs.StringVar(&c.key, "key", "", "your TLS private key")
}

// errSetUp means the folder was already set up and -keep-existing was given.
var errSetUp = errors.New("already set up")

// start checks the flags and creates the folder.
func (c *initCommon) start() error {
	if (c.cert == "") != (c.key == "") {
		return errors.New("pass both -cert and -key, or neither")
	}
	if _, err := os.Stat(filepath.Join(c.dir, configFile)); err == nil {
		if c.keep {
			return errSetUp
		}
		return fmt.Errorf("%s already has a %s. Pick another -dir, or delete it to start again", c.dir, configFile)
	}
	return os.MkdirAll(c.dir, 0o700)
}

// tls returns the listener's TLS: the given certificate, or a new
// self-signed one in <dir>/tls.
func (c *initCommon) tls(hosts []string) (*config.TLS, bool, error) {
	cert := config.Certificate{Hosts: hosts}
	if c.cert != "" {
		cert.Cert, cert.Key = abs(c.cert), abs(c.key)
		return &config.TLS{Certificates: []config.Certificate{cert}}, false, nil
	}
	all := append([]string{"localhost", "127.0.0.1"}, hosts...)
	if err := selfsigned.Write(filepath.Join(c.dir, "tls"), all); err != nil {
		return nil, false, err
	}
	cert.Cert, cert.Key = "tls/cert.pem", "tls/key.pem"
	return &config.TLS{Certificates: []config.Certificate{cert}}, true, nil
}

// finish writes and re-loads the config and writes NEXT_STEPS.md.
func (c *initCommon) finish(cfg *config.Config, steps []string) error {
	path := filepath.Join(c.dir, configFile)
	b, err := config.Marshal(cfg, "yaml")
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return err
	}
	if _, err := config.Load(path); err != nil {
		return fmt.Errorf("the generated config is not valid (this is a bug): %w", err)
	}
	return os.WriteFile(filepath.Join(c.dir, nextStepsFile), []byte(nextSteps(steps)), 0o600) //nolint:gosec // dir comes from the operator's own flag
}

func nextSteps(steps []string) string {
	var b strings.Builder
	b.WriteString("# Next steps\n\n")
	for i, s := range steps {
		fmt.Fprintf(&b, "%d. %s\n\n", i+1, strings.TrimSpace(s))
	}
	return b.String()
}

func report(env *cli.Env, dir string, written []string) {
	env.Printf("Created %s:\n", dir)
	for _, w := range written {
		name, what, _ := strings.Cut(w, "   ")
		env.Printf("  %-15s %s\n", name, strings.TrimSpace(what))
	}
	env.Printf("Read %s for what to do next.\n", filepath.Join(dir, nextStepsFile))
}

func profile(cnsa2 bool) (string, keys.Algorithm) {
	if cnsa2 {
		return config.ProfileCNSA2, keys.MLDSA87
	}
	return "", keys.MLDSA65
}

// listenPort returns the port of a listen address, or "".
func listenPort(addr string) string {
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		return ""
	}
	return p
}

// ---- edge ----

type edgeOptions struct {
	initCommon
	idpURL, idpName, idpHost, issuers, samlIDs, signer string
	kmsKeyID, vaultAddr, vaultKey, publicURL           string
	cnsa2                                              bool
}

func initEdgeFlags(fs *flag.FlagSet) func(*cli.Env, []string) int {
	var o edgeOptions
	o.flags(fs, "pq-edge", ":8443")
	o.certFlags(fs)
	fs.StringVar(&o.idpURL, "idp-url", "", "address of your identity provider; comma-separate several copies")
	fs.StringVar(&o.idpName, "idp-name", "idp", "short name for the identity provider, used in logs, policy rules and guards")
	fs.StringVar(&o.idpHost, "idp-host", "", "public host name of the identity provider, for example login.example.com")
	fs.StringVar(&o.issuers, "issuer", "", "the iss value in the identity provider's tokens, as clients see it through this edge; comma-separate several")
	fs.StringVar(&o.samlIDs, "saml-entity-id", "", "the <Issuer> value in the identity provider's SAML responses; comma-separate several (default: the -issuer value)")
	fs.StringVar(&o.signer, "signer", config.SignerLocal, "where the signing key lives: local (a file, for trials), aws-kms, vault-kv or vault-transit")
	fs.StringVar(&o.kmsKeyID, "kms-key-id", "", "with -signer aws-kms: ARN or alias of the ML-DSA KMS key")
	fs.StringVar(&o.vaultAddr, "vault-addr", "", "with -signer vault-*: Vault address, for example https://vault:8200")
	fs.StringVar(&o.vaultKey, "vault-key", "", "with -signer vault-transit: Transit key name; with vault-kv: MOUNT/PATH of the secret, for example secret/pquantproxy/edge")
	fs.StringVar(&o.publicURL, "public-url", "", "URL guards use to reach this edge (default: https://<idp-host or localhost>:<port>)")
	fs.BoolVar(&o.cnsa2, "cnsa2", false, "use the CNSA 2.0 suite (ML-KEM-1024 key exchange, ML-DSA-87 signatures)")
	return func(env *cli.Env, _ []string) int {
		a := newAsker(env)
		a.need(&o.idpURL, "idp-url", "Address of your identity provider (for example http://127.0.0.1:8080)")
		// Guards match a token without a countersignature to its IdP by
		// these values. Without them such tokens count as IdP "unknown",
		// and a rule that enforces this IdP never blocks them.
		if o.samlIDs == "" {
			a.need(&o.issuers, "issuer", "The iss value in your identity provider's tokens, as clients see it through this edge (for example https://login.example.com/realms/corp). For a SAML-only provider, pass -saml-entity-id instead")
		}
		switch o.signer {
		case config.SignerLocal:
		case config.SignerAWSKMS:
			a.need(&o.kmsKeyID, "kms-key-id", "ARN or alias of the ML-DSA key in AWS KMS")
		case config.SignerVaultTransit, config.SignerVaultKV:
			a.need(&o.vaultAddr, "vault-addr", "Vault address (for example https://vault:8200)")
			q := "Transit key name (for example pquantproxy-edge)"
			if o.signer == config.SignerVaultKV {
				q = "KV secret as MOUNT/PATH (for example secret/pquantproxy/edge)"
			}
			a.need(&o.vaultKey, "vault-key", q)
		default:
			env.Errorf("pquantproxy init edge: -signer %q is not one of local, aws-kms, vault-kv, vault-transit\n", o.signer)
			return cli.Usage
		}
		if !a.ok("edge") {
			return cli.Usage
		}
		written, err := o.run()
		return done(env, "edge", o.dir, written, err)
	}
}

func done(env *cli.Env, cmd, dir string, written []string, err error) int {
	switch {
	case errors.Is(err, errSetUp):
		env.Printf("%s is already set up; leaving it as it is.\n", dir)
		return cli.OK
	case err != nil:
		env.Errorf("pquantproxy init %s: %v\n", cmd, err)
		return cli.Problem
	}
	report(env, dir, written)
	return cli.OK
}

func (o *edgeOptions) run() ([]string, error) {
	if err := o.start(); err != nil {
		return nil, err
	}
	prof, alg := profile(o.cnsa2)
	c := &config.Config{Version: 2, Profile: prof, Admin: o.admin, Listen: o.listen}
	written := []string{configFile + "   the config", nextStepsFile + "   what to do next"}
	var steps []string
	var samlNote string
	if o.samlIDs == "" && o.issuers != "" {
		// Many IdPs (Keycloak, for example) use the same value as the
		// SAML <Issuer>. Without a saml_entity_ids entry a SAML login
		// whose countersignature was removed counts as IdP unknown, and
		// enforcing this IdP would not block it. A wrong guess is harmless:
		// the edge warns when it countersigns SAML from an unlisted issuer.
		o.samlIDs = o.issuers
		samlNote = fmt.Sprintf("saml_entity_ids was set to the -issuer value (%s). If this IdP issues SAML with a different <Issuer> (Entra ID and Okta do), run init again with -saml-entity-id, or edit saml_entity_ids in %s and in the trust bundle. The edge logs a warning when it countersigns a login from an issuer it does not list.", o.issuers, configFile)
	}

	// Signing key.
	switch o.signer {
	case config.SignerLocal:
		if _, err := local.Generate(filepath.Join(o.dir, "keys"), alg); err != nil {
			return nil, err
		}
		c.Signer = &config.Signer{Local: &config.LocalSigner{Dir: "keys"}}
		written = append(written, "keys/   the signing key (private: never copy it anywhere)")
		steps = append(steps, "The signing key is a file in keys/. That is fine for a trial. Before production, move it to AWS KMS or Vault (see https://github.com/sullom101/pquantproxy/blob/main/site/content/docs/keys/_index.md): anyone who copies the file can sign logins.")
	case config.SignerAWSKMS:
		c.Signer = &config.Signer{Type: config.SignerAWSKMS, AWSKMS: &config.AWSKMS{KeyID: o.kmsKeyID}}
		steps = append(steps, fmt.Sprintf("Make sure the key %s exists in AWS KMS with key spec %s and usage SIGN_VERIFY, and that this proxy's role may call kms:Sign and kms:GetPublicKey on it.", o.kmsKeyID, kmsSpec(alg)))
	case config.SignerVaultTransit:
		c.Signer = &config.Signer{Type: config.SignerVaultTransit, Vault: &config.Vault{Address: o.vaultAddr, TokenFile: "vault-token", Transit: &config.VaultTransit{Key: o.vaultKey}}}
		steps = append(steps,
			fmt.Sprintf("Create the key in Vault: vault write transit/keys/%s type=ml-dsa parameter_set=%s", o.vaultKey, strings.TrimPrefix(string(alg), "ML-DSA-")),
			"Put a Vault token that may sign with it in vault-token (Vault Agent can keep it fresh), or switch signer.vault.auth to kubernetes or approle (see https://github.com/sullom101/pquantproxy/blob/main/site/content/docs/keys/_index.md).")
	case config.SignerVaultKV:
		mount, path, ok := strings.Cut(strings.Trim(o.vaultKey, "/"), "/")
		if !ok {
			return nil, fmt.Errorf("-vault-key %q must be MOUNT/PATH, for example secret/pquantproxy/edge", o.vaultKey)
		}
		c.Signer = &config.Signer{Type: config.SignerVaultKV, Vault: &config.Vault{Address: o.vaultAddr, TokenFile: "vault-token", KV: &config.VaultKV{Mount: mount, Path: path}}}
		steps = append(steps,
			fmt.Sprintf("Write the signing key to Vault: VAULT_ADDR=%s VAULT_TOKEN=... pquantproxy keys generate -vault-kv %s -alg %s", o.vaultAddr, o.vaultKey, alg),
			"Put a Vault token that may read the secret in vault-token (Vault Agent can keep it fresh), or switch signer.vault.auth to kubernetes or approle (see https://github.com/sullom101/pquantproxy/blob/main/site/content/docs/keys/_index.md).")
	}

	// Key-set root.
	pub, err := makeRoot(filepath.Join(o.dir, "root"))
	if err != nil {
		return nil, err
	}
	c.Keyset = &config.Keyset{Publish: &config.KeysetPublish{Root: config.Root{Dir: "root"}}}
	written = append(written, "root/   the key-set root (SLH-DSA, private: keep it on this machine or offline)")

	// IdP and route.
	c.IDPs = []config.IDP{{Name: o.idpName, Issuers: cli.SplitList(o.issuers), SAMLEntityIDs: cli.SplitList(o.samlIDs)}}
	c.Routes = []config.Route{{Name: "login", Role: config.RoleEdge, IDP: o.idpName, Match: config.RouteMatch{Host: o.idpHost}, Upstreams: cli.SplitList(o.idpURL)}}
	var hosts []string
	if o.idpHost != "" {
		hosts = append(hosts, o.idpHost)
	}
	tlsCfg, self, err := o.tls(hosts)
	if err != nil {
		return nil, err
	}
	c.TLS = tlsCfg
	if self {
		written = append(written, "tls/    a self-signed test certificate")
	}

	// Trust bundle for guards.
	publicURL := o.publicURL
	if publicURL == "" {
		host := o.idpHost
		if host == "" {
			host = "localhost"
			// A specific listen IP (127.0.0.1:8443) is where guards can
			// reach it; localhost may resolve to ::1 instead.
			if h, _, err := net.SplitHostPort(o.listen); err == nil {
				if ip := net.ParseIP(h); ip != nil && !ip.IsUnspecified() {
					host = h
				}
			}
		}
		if p := listenPort(o.listen); p != "" && p != "443" {
			host = net.JoinHostPort(host, p)
		}
		publicURL = "https://" + host
	}
	bundle := config.IDP{Name: o.idpName, Issuers: cli.SplitList(o.issuers), SAMLEntityIDs: cli.SplitList(o.samlIDs), CountersignedBy: &config.CountersignedBy{
		KeysetURL: strings.TrimRight(publicURL, "/") + "/.well-known/pquantproxy/keyset",
		Roots:     []string{RootPublicFile},
	}}
	bdir := filepath.Join(o.dir, bundleDir)
	if err := os.MkdirAll(bdir, 0o750); err != nil {
		return nil, err
	}
	if err := keyset.WriteRootPublic(filepath.Join(bdir, RootPublicFile), pub); err != nil {
		return nil, err
	}
	if self {
		if err := copyFile(filepath.Join(o.dir, "tls", "cert.pem"), filepath.Join(bdir, edgeCAFile)); err != nil {
			return nil, err
		}
		bundle.CountersignedBy.CA = edgeCAFile
	}
	if err := writeBundle(bdir, bundle, "the edge for "+o.idpName); err != nil {
		return nil, err
	}
	written = append(written, bundleDir+"/   copy this folder to every guard")

	upstream := cli.SplitList(o.idpURL)[0]
	// A remote key must exist before the proxy can start; a local key is
	// a note for later.
	var before, later []string
	if o.signer == config.SignerLocal {
		later = steps
	} else {
		before = steps
	}
	steps = slices.Concat(before, []string{
		"Check the config: pquantproxy check -config " + filepath.Join(o.dir, configFile),
		"Start it: pquantproxy run -config " + filepath.Join(o.dir, configFile),
		fmt.Sprintf("Send login traffic to this proxy (it listens on %s) instead of straight to %s: point DNS or your load balancer at it, and make sure the identity provider itself is not reachable from outside.", o.listen, upstream),
		fmt.Sprintf("Copy %s to each guard and run: pquantproxy init guard -trust <that folder> ... Guards fetch this edge's public keys from %s.", bundleDir, bundle.CountersignedBy.KeysetURL),
	}, later)
	if self {
		steps = append(steps, "Before real traffic, replace the self-signed certificate: set cert and key under tls.certificates to your real ones. Then remove ca from the guards' countersigned_by.")
	}
	steps = append(steps, "Keep root/ safe. For the strongest setup, move it to an offline machine, sign key sets there with pquantproxy root sign, and serve the file with keyset.publish.root.file (see https://github.com/sullom101/pquantproxy/blob/main/site/content/docs/keys/root-ceremony.md).")
	if samlNote != "" {
		steps = append(steps, samlNote)
	}
	return written, o.finish(c, steps)
}

func kmsSpec(a keys.Algorithm) string {
	return strings.ReplaceAll(string(a), "-", "_")
}

// makeRoot creates an SLH-DSA root key in dir, plus root.jwk.
func makeRoot(dir string) (keys.PublicKey, error) {
	kid, err := local.Generate(dir, rootAlgorithm)
	if err != nil {
		return keys.PublicKey{}, err
	}
	st, err := local.Load(dir)
	if err != nil {
		return keys.PublicKey{}, err
	}
	pk, _ := st.Lookup(kid)
	return pk, keyset.WriteRootPublic(filepath.Join(dir, RootPublicFile), pk)
}

func copyFile(src, dst string) error {
	b, err := os.ReadFile(filepath.Clean(src))
	if err != nil {
		return err
	}
	return os.WriteFile(dst, b, 0o644) //nolint:gosec // public material (certificates, public keys) meant to be copied
}

// writeBundle writes idp.json and a README into a trust bundle.
func writeBundle(dir string, d config.IDP, from string) error {
	b, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, bundleIDPFile), append(b, '\n'), 0o644); err != nil { //nolint:gosec // public, meant to be copied
		return err
	}
	readme := fmt.Sprintf(`# Trust bundle

Public material from %s. Nothing here is secret: copy the whole folder to
every guard that checks logins from it.

Set up a guard with it:

    pquantproxy init guard -dir pq-guard -gateway <your gateway> -trust <this folder>

Or add it to an existing guard by hand: copy the files into the guard's
folder and add the entry in %s to its idps: list.
`, from, bundleIDPFile)
	return os.WriteFile(filepath.Join(dir, "README.md"), []byte(readme), 0o644) //nolint:gosec // public, meant to be copied
}

// ---- guard ----

// Gateways init guard knows.
var gateways = []string{"envoy", "istio", "envoy-gateway", "nginx", "traefik", "caddy", "none"}

type guardOptions struct {
	initCommon
	gateway, trust, appURL, appHost, decisionLog string
	enforce                                      bool
}

func initGuardFlags(fs *flag.FlagSet) func(*cli.Env, []string) int {
	var o guardOptions
	o.flags(fs, "pq-guard", ":8443")
	o.certFlags(fs)
	fs.StringVar(&o.gateway, "gateway", "", "what sits in front of the app: "+strings.Join(gateways, ", ")+" (none: pquantproxy is the reverse proxy)")
	fs.StringVar(&o.trust, "trust", "", "trust bundle folder made by pquantproxy init edge or init egress; comma-separate several")
	fs.StringVar(&o.appURL, "app-url", "", "with -gateway none: address of the app or API; comma-separate several copies")
	fs.StringVar(&o.appHost, "app-host", "", "host name of the app or API, for example api.example.com")
	fs.BoolVar(&o.enforce, "enforce", false, "block unsigned logins from the start (for tests and demos; the default is monitor first)")
	fs.StringVar(&o.decisionLog, "decision-log", defaultDecisionLog, "where the guard writes every decision, for pquantproxy report: a file (relative to -dir, or absolute such as /var/log/pquantproxy/decisions.jsonl) or stdout")
	return func(env *cli.Env, _ []string) int {
		a := newAsker(env)
		a.need(&o.gateway, "gateway", "What sits in front of the app ("+strings.Join(gateways, ", ")+")")
		a.need(&o.trust, "trust", "Trust bundle folder from pquantproxy init edge (for example pq-edge/trust-bundle)")
		if o.gateway == "none" {
			a.need(&o.appURL, "app-url", "Address of the app or API (for example http://127.0.0.1:3000)")
		}
		if !a.ok("guard") {
			return cli.Usage
		}
		if !slices.Contains(gateways, o.gateway) {
			env.Errorf("pquantproxy init guard: -gateway %q is not one of %s\n", o.gateway, strings.Join(gateways, ", "))
			return cli.Usage
		}
		written, err := o.run()
		return done(env, "guard", o.dir, written, err)
	}
}

// readBundle copies a trust bundle into dir/trust/<name> and returns its
// IdP entry with paths pointing at the copies.
func readBundle(src, dir string) (config.IDP, error) {
	var d config.IDP
	b, err := os.ReadFile(filepath.Clean(filepath.Join(src, bundleIDPFile)))
	if err != nil {
		return d, fmt.Errorf("%s is not a trust bundle (no %s). Use the %s folder made by pquantproxy init edge or init egress", src, bundleIDPFile, bundleDir)
	}
	if err := json.Unmarshal(b, &d); err != nil || d.Name == "" || d.CountersignedBy == nil {
		return d, fmt.Errorf("%s: %s is damaged; copy the trust bundle again", src, bundleIDPFile)
	}
	rel := filepath.Join("trust", d.Name)
	dst := filepath.Join(dir, rel)
	if err := os.MkdirAll(dst, 0o750); err != nil {
		return d, err
	}
	cb := d.CountersignedBy
	move := func(name string) (string, error) {
		if err := copyFile(filepath.Join(src, filepath.Base(name)), filepath.Join(dst, filepath.Base(name))); err != nil {
			return "", fmt.Errorf("trust bundle %s: %w", src, err)
		}
		return filepath.ToSlash(filepath.Join(rel, filepath.Base(name))), nil
	}
	for i, r := range cb.Roots {
		if cb.Roots[i], err = move(r); err != nil {
			return d, err
		}
	}
	if cb.CA != "" {
		if cb.CA, err = move(cb.CA); err != nil {
			return d, err
		}
	}
	if cb.KeysDir != "" {
		if _, err := local.ExportPublic(filepath.Join(src, cb.KeysDir), filepath.Join(dst, "keys")); err != nil {
			return d, fmt.Errorf("trust bundle %s: %w", src, err)
		}
		cb.KeysDir = filepath.ToSlash(filepath.Join(rel, "keys"))
	}
	return d, nil
}

func (o *guardOptions) run() ([]string, error) {
	if err := o.start(); err != nil {
		return nil, err
	}
	c := &config.Config{Version: 2, Admin: o.admin}
	written := []string{configFile + "   the config", nextStepsFile + "   what to do next"}
	for _, src := range cli.SplitList(o.trust) {
		d, err := readBundle(src, o.dir)
		if err != nil {
			return nil, err
		}
		if slices.ContainsFunc(c.IDPs, func(x config.IDP) bool { return x.Name == d.Name }) {
			return nil, fmt.Errorf("two trust bundles are both named %q; rename one in its %s", d.Name, bundleIDPFile)
		}
		c.IDPs = append(c.IDPs, d)
	}
	written = append(written, "trust/   public keys of the edges this guard trusts")
	mode := config.ModeMonitor
	if o.enforce {
		mode = config.ModeEnforce
	}
	// The mode goes in policy.default, not on the route: a route's mode is
	// checked before policy rules, so it would shadow the per-IdP rules
	// that pquantproxy enforce -idp adds.
	c.Policy = config.Policy{Default: config.PolicyDefault{Mode: mode}}
	c.DecisionLog = config.DecisionLog{Path: o.decisionLog}
	route := config.Route{Name: "app", Role: config.RoleGuard, Match: config.RouteMatch{Host: o.appHost}}
	cfgPath := filepath.Join(o.dir, configFile)
	steps := []string{"Check the config: pquantproxy check -config " + cfgPath, "Start it: pquantproxy run -config " + cfgPath}

	g := gatewayData{Host: o.appHost, HeaderBuffer: nginxBuffer(guardAlgorithms(c)), GRPCPort: "9191", FailOpen: !o.enforce}
	if g.Host == "" {
		g.Host, g.Example = "api.example.com", true
	}
	switch o.gateway {
	case "none":
		c.Listen = o.listen
		route.Front = config.FrontInline
		route.Upstreams = cli.SplitList(o.appURL)
		var hosts []string
		if o.appHost != "" {
			hosts = append(hosts, o.appHost)
		}
		tlsCfg, self, err := o.tls(hosts)
		if err != nil {
			return nil, err
		}
		c.TLS = tlsCfg
		if self {
			written = append(written, "tls/    a self-signed test certificate")
		}
		steps = append(steps, fmt.Sprintf("Send traffic for the app to this proxy (it listens on %s) instead of straight to %s, and make sure the app itself is not reachable from outside.", o.listen, route.Upstreams[0]))
		if self {
			steps = append(steps, "Before real traffic, replace the self-signed certificate: set cert and key under tls.certificates to your real ones.")
		}
	case "envoy", "istio", "envoy-gateway":
		g.GRPC = "127.0.0.1:9191"
		if o.gateway != "envoy" {
			g.GRPC = ":9191" // reached from the mesh or gateway pods
		}
		c.Authz = &config.Authz{GRPCListen: g.GRPC}
		route.Front = config.FrontAuthz
	default: // nginx, traefik, caddy
		g.HTTP = "127.0.0.1:8080"
		c.Authz = &config.Authz{HTTPListen: g.HTTP}
		route.Front = config.FrontAuthz
	}
	c.Routes = []config.Route{route}
	files, gsteps := gatewayFiles(o.gateway, g)
	for _, f := range files {
		if err := os.WriteFile(filepath.Join(o.dir, f.name), []byte(f.body), 0o644); err != nil { //nolint:gosec // gateway snippets hold no secrets
			return nil, err
		}
		written = append(written, f.name+"   "+f.what)
	}
	steps = append(steps, gsteps...)
	for _, d := range c.IDPs {
		if len(d.Issuers) == 0 && len(d.SAMLEntityIDs) == 0 {
			steps = append(steps, fmt.Sprintf("IdP %s has no issuers or saml_entity_ids, so a token from it without a countersignature counts as IdP unknown and a rule for %s never blocks it. Add its iss value under issuers (and its SAML <Issuer> under saml_entity_ids) in %s, or make the trust bundle again with pquantproxy init edge -issuer.", d.Name, d.Name, cfgPath))
		}
	}
	if !o.enforce {
		var cmds []string
		for _, d := range c.IDPs {
			cmds = append(cmds, fmt.Sprintf("pquantproxy enforce -config %s -idp %s", cfgPath, d.Name))
		}
		steps = append(steps, fmt.Sprintf("The guard starts in monitor mode: it logs logins without a valid post-quantum signature but lets them through. Watch coverage with pquantproxy coverage -admin http://%s. When an IdP's monitor passes stay at 0, enforce it with:\n\n    %s\n\nOr enforce everything on this route at once: pquantproxy enforce -config %s -route app", o.admin, strings.Join(cmds, "\n    "), cfgPath))
	}
	if logPath := o.decisionLog; logPath == "stdout" {
		steps = append(steps, fmt.Sprintf("Decisions go to standard output. Collect them into files and turn them into an evidence report with: pquantproxy report -logs 'FILES' -config %s -out evidence.html", cfgPath))
	} else {
		if !filepath.IsAbs(logPath) {
			logPath = filepath.Join(o.dir, logPath)
		}
		steps = append(steps, fmt.Sprintf("Decisions go to %s (the guard creates it, and its folder). Turn them into an evidence report with: pquantproxy report -logs '%s*' -config %s -out evidence.html", logPath, logPath, cfgPath))
	}
	return written, o.finish(c, steps)
}

// guardAlgorithms lists the countersignature algorithms the guard accepts.
func guardAlgorithms(c *config.Config) []keys.Algorithm {
	var out []keys.Algorithm
	for _, d := range c.IDPs {
		if d.CountersignedBy == nil {
			continue
		}
		algs := d.CountersignedBy.Algorithms
		if len(algs) == 0 {
			algs = []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}
		}
		for _, a := range algs {
			if !slices.Contains(out, keys.Algorithm(a)) {
				out = append(out, keys.Algorithm(a))
			}
		}
	}
	return out
}

// ---- egress ----

type egressOptions struct {
	initCommon
	target, name, targetCA string
	cnsa2                  bool
}

func initEgressFlags(fs *flag.FlagSet) func(*cli.Env, []string) int {
	var o egressOptions
	o.flags(fs, "pq-out", "127.0.0.1:8480")
	fs.StringVar(&o.target, "target", "", "address of the remote service your program calls; comma-separate several copies")
	fs.StringVar(&o.name, "name", "egress", "name the guards on the far side use for this proxy in their IdP list")
	fs.StringVar(&o.targetCA, "target-ca", "", "CA file for the remote service, if it is not publicly trusted")
	fs.BoolVar(&o.cnsa2, "cnsa2", false, "use the CNSA 2.0 suite (ML-KEM-1024 key exchange, ML-DSA-87 signatures)")
	return func(env *cli.Env, _ []string) int {
		a := newAsker(env)
		a.need(&o.target, "target", "Address of the remote service your program calls (for example https://api.partner.example)")
		if !a.ok("egress") {
			return cli.Usage
		}
		written, err := o.run()
		return done(env, "egress", o.dir, written, err)
	}
}

func (o *egressOptions) run() ([]string, error) {
	if err := o.start(); err != nil {
		return nil, err
	}
	prof, alg := profile(o.cnsa2)
	c := &config.Config{Version: 2, Profile: prof, Admin: o.admin, Listen: o.listen}
	if _, err := local.Generate(filepath.Join(o.dir, "keys"), alg); err != nil {
		return nil, err
	}
	c.Signer = &config.Signer{Local: &config.LocalSigner{Dir: "keys"}}
	targets := cli.SplitList(o.target)
	c.Routes = []config.Route{{Name: "outbound", Role: config.RoleEgress, IDP: o.name, Upstreams: targets, UpstreamCA: abs(o.targetCA)}}

	bdir := filepath.Join(o.dir, bundleDir)
	if _, err := local.ExportPublic(filepath.Join(o.dir, "keys"), filepath.Join(bdir, "keys")); err != nil {
		return nil, err
	}
	if err := writeBundle(bdir, config.IDP{Name: o.name, CountersignedBy: &config.CountersignedBy{KeysDir: "keys"}}, "the egress proxy "+o.name); err != nil {
		return nil, err
	}
	cfgPath := filepath.Join(o.dir, configFile)
	steps := []string{
		"Check the config: pquantproxy check -config " + cfgPath,
		"Start it: pquantproxy run -config " + cfgPath,
		fmt.Sprintf("Point your program at http://%s instead of %s. It listens on this machine only: requests leave it signed and over post-quantum TLS.", o.listen, targets[0]),
		fmt.Sprintf("Give the receiving side's guard the %s folder: pquantproxy init guard -trust <that folder> ... (or add the entry in %s to its idps: list).", bundleDir, bundleIDPFile),
	}
	return []string{configFile + "   the config", nextStepsFile + "   what to do next", "keys/   the signing key (private: never copy it anywhere)", bundleDir + "/   copy this folder to the receiving side's guard"}, o.finish(c, steps)
}

// ---- quickstart ----

func initQuickstartFlags(fs *flag.FlagSet) func(*cli.Env, []string) int {
	dir := fs.String("dir", "pq-demo", "folder to create")
	return func(env *cli.Env, _ []string) int {
		if _, err := os.Stat(filepath.Join(*dir, nextStepsFile)); err == nil {
			env.Errorf("pquantproxy init quickstart: %s is already set up. Pick another -dir, or delete it to start again.\n", *dir)
			return cli.Problem
		}
		edge := &edgeOptions{
			initCommon: initCommon{dir: filepath.Join(*dir, "edge"), listen: "127.0.0.1:8443", admin: "127.0.0.1:9901"},
			idpURL:     "http://127.0.0.1:9000", idpName: "demo", issuers: "https://localhost:8443", samlIDs: "https://localhost:8443", signer: config.SignerLocal,
		}
		if _, err := edge.run(); err != nil {
			env.Errorf("pquantproxy init quickstart: %v\n", err)
			return cli.Problem
		}
		guard := &guardOptions{
			initCommon: initCommon{dir: filepath.Join(*dir, "guard"), listen: "127.0.0.1:9443", admin: "127.0.0.1:9902"},
			gateway:    "none", trust: filepath.Join(edge.dir, bundleDir), appURL: "http://127.0.0.1:9100",
		}
		if _, err := guard.run(); err != nil {
			env.Errorf("pquantproxy init quickstart: %v\n", err)
			return cli.Problem
		}
		steps := []string{
			"Start the demo identity provider and API (from a pquantproxy source checkout; they only know classical RSA):\n\n    go run ./cmd/demo-idp -listen 127.0.0.1:9000 -issuer https://localhost:8443 &\n    go run ./cmd/demo-api -listen 127.0.0.1:9100 -idp http://127.0.0.1:9000 &",
			"Start the two proxies:\n\n    pquantproxy run -config " + filepath.Join(edge.dir, configFile) + " &\n    pquantproxy run -config " + filepath.Join(guard.dir, configFile) + " &",
			"Log in through the edge and call the API through the guard:\n\n    go run ./cmd/pqclient -edge https://localhost:8443 -guard https://localhost:9443 -ca " + filepath.Join(edge.dir, "tls", "cert.pem") + "," + filepath.Join(guard.dir, "tls", "cert.pem"),
			"See what the guard decided: pquantproxy coverage -admin http://127.0.0.1:9902",
			"Switch the guard from monitor to enforce. This demo runs one guard copy, which enforce refuses without -force (in production, run at least two):\n\n    pquantproxy enforce -config " + filepath.Join(guard.dir, configFile) + " -idp demo -admin http://127.0.0.1:9902 -force\n    kill -HUP $(pgrep -f 'pquantproxy run -config " + filepath.Join(guard.dir, configFile) + "')",
		}
		if err := os.WriteFile(filepath.Join(*dir, nextStepsFile), []byte(nextSteps(steps)), 0o600); err != nil { //nolint:gosec // dir comes from the operator's own flag
			env.Errorf("pquantproxy init quickstart: %v\n", err)
			return cli.Problem
		}
		report(env, *dir, []string{"edge/    the proxy in front of the demo identity provider", "guard/   the proxy in front of the demo API (monitor mode)", nextStepsFile + "   how to run it all"})
		return cli.OK
	}
}
