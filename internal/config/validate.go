package config

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
)

var (
	tlsPolicies     = []string{"pq-only", "cnsa2", "pq-preferred"}
	modes           = []string{ModeMonitor, ModeEnforce, ModeOff}
	accepts         = []string{AcceptCountersig, AcceptNative}
	protocols       = []string{"oidc", "saml", "wsfed", "scim"}
	signAlgorithms  = []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}
	countersigAlgs  = []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHAKE-128s"}
	signerTypes     = []string{SignerLocal, SignerAWSKMS, SignerVaultTransit, SignerVaultKV}
	vaultAuth       = []string{"token", "kubernetes", "approle"}
	rootTypes       = []string{SignerLocal, SignerVaultTransit}
	maxClockSkew    = 5 * time.Minute
	minReload       = time.Second
	cnsa2Algorithms = []string{"ML-DSA-87"}
)

type validator struct{ probs []Problem }

func (v *validator) add(field, problem, fix string) {
	v.probs = append(v.probs, Problem{field, problem, fix})
}

func oneOf(list []string) string {
	if len(list) == 1 {
		return list[0]
	}
	return strings.Join(list[:len(list)-1], ", ") + " or " + list[len(list)-1]
}

// validate returns every problem in a defaulted config.
func (c *Config) validate() []Problem {
	v := &validator{}
	if c.Version != 2 {
		if c.Version == 0 {
			v.add("version", "the version is missing", "add \"version: 2\" at the top")
		} else {
			v.add("version", fmt.Sprintf("version %d is not supported", c.Version), "set version: 2")
		}
	}
	if !slices.Contains([]string{ProfileDefault, ProfileCNSA2}, c.Profile) {
		v.add("profile", fmt.Sprintf("%q is not a profile", c.Profile), "set profile to default or cnsa2")
	}
	if len(c.Routes) == 0 && len(c.Tunnels) == 0 {
		v.add("routes", "nothing to run: there are no routes and no tunnels", "add at least one entry under routes (or tunnels). Start from: pquantproxy init")
	}
	if c.ClockSkew.D() > maxClockSkew || c.ClockSkew < 0 {
		v.add("clock_skew", fmt.Sprintf("%s is more than the 5m maximum", c.ClockSkew), "set clock_skew to 5m or less, and fix the clocks with NTP")
	}
	if c.ReloadInterval.D() < minReload {
		v.add("reload_interval", fmt.Sprintf("%s is too short", c.ReloadInterval), "set reload_interval to 1s or more (30s is usual)")
	}
	if c.DrainDelay < 0 {
		v.add("drain_delay", "cannot be negative", "set drain_delay to 5s or another positive duration")
	}
	if c.Admin != "off" {
		v.addr("admin", c.Admin)
	}
	c.validateTLS(v)
	c.validateAuthz(v)
	c.validateSigner(v)
	c.validateKeyset(v)
	c.validateIDPs(v)
	c.validatePolicy(v)
	c.validateRoutes(v)
	c.validateDecisionLog(v)
	c.validateTunnels(v)
	return v.probs
}

func (v *validator) addr(field, a string) {
	if _, _, err := net.SplitHostPort(a); err != nil {
		v.add(field, fmt.Sprintf("%q is not an address", a), "write it as host:port or :port, for example 127.0.0.1:9090")
	}
}

func (c *Config) validateTLS(v *validator) {
	if c.Listen != "" {
		v.addr("listen", c.Listen)
	}
	if c.TLS == nil {
		return
	}
	if !slices.Contains(tlsPolicies, c.TLS.Policy) {
		v.add("tls.policy", fmt.Sprintf("%q is not a TLS policy", c.TLS.Policy), fmt.Sprintf("set tls.policy to %s", oneOf(tlsPolicies)))
	} else if c.Profile == ProfileCNSA2 && c.TLS.Policy != "cnsa2" {
		v.add("tls.policy", fmt.Sprintf("profile cnsa2 requires ML-KEM-1024 key exchange, but tls.policy is %q", c.TLS.Policy), "remove tls.policy (the profile sets cnsa2) or set it to cnsa2")
	}
	if len(c.TLS.Certificates) == 0 {
		v.add("tls.certificates", "the listener has no certificate", "add one: certificates: [{cert: tls/cert.pem, key: tls/key.pem}]. For a test certificate run: pquantproxy init")
	}
	for i, cert := range c.TLS.Certificates {
		f := fmt.Sprintf("tls.certificates[%d]", i)
		if cert.Cert == "" || cert.Key == "" {
			v.add(f, "needs both cert and key", "set cert to the certificate PEM file and key to its private key file")
		}
	}
	if c.Listen == "" {
		v.add("tls", "tls is set but listen is not", "add listen: \":8443\", or remove tls if only the authz front doors are used")
	}
}

func (c *Config) validateAuthz(v *validator) {
	a := c.Authz
	if a == nil {
		return
	}
	if a.GRPCListen == "" && a.HTTPListen == "" {
		v.add("authz", "no front door is set", "set authz.grpc_listen (Envoy, Istio) or authz.http_listen (NGINX, Traefik, Caddy), or remove authz")
	}
	if a.GRPCListen != "" {
		v.addr("authz.grpc_listen", a.GRPCListen)
	}
	if a.HTTPListen != "" {
		v.addr("authz.http_listen", a.HTTPListen)
	}
	for i, p := range a.TrustedProxies {
		if _, err := netip.ParsePrefix(p); err != nil {
			v.add(fmt.Sprintf("authz.trusted_proxies[%d]", i), fmt.Sprintf("%q is not a network", p), "write it in CIDR form, for example 10.0.0.0/8 or 127.0.0.1/32")
		}
	}
	if a.MaxRequestBody < 0 || a.MaxRequestBody > 1<<20 {
		v.add("authz.max_request_body", fmt.Sprintf("%s is more than the 1MiB limit", a.MaxRequestBody), "set authz.max_request_body to 1MiB or less (64KiB is usual)")
	}
	if a.MaxInFlight < 0 {
		v.add("authz.max_in_flight", "cannot be negative", "set it to 4096 or remove it")
	}
	if t := a.GRPCTLS; t != nil && (t.Cert == "" || t.Key == "") {
		v.add("authz.grpc_tls", "needs both cert and key", "set cert and key, or remove grpc_tls")
	}
}

func (c *Config) validateSigner(v *validator) {
	s := c.Signer
	if s == nil {
		return
	}
	if !slices.Contains(signerTypes, s.Type) {
		v.add("signer.type", fmt.Sprintf("%q is not a signer type", s.Type), fmt.Sprintf("set signer.type to %s", oneOf(signerTypes)))
		return
	}
	if !slices.Contains(signAlgorithms, s.Algorithm) {
		v.add("signer.algorithm", fmt.Sprintf("%q is not a signing algorithm", s.Algorithm), fmt.Sprintf("remove signer.algorithm to use the profile default, or set %s", oneOf(signAlgorithms)))
	} else if c.Profile == ProfileCNSA2 && !slices.Contains(cnsa2Algorithms, s.Algorithm) {
		v.add("signer.algorithm", fmt.Sprintf("profile cnsa2 requires ML-DSA-87, but signer.algorithm is %s", s.Algorithm), "remove signer.algorithm (the profile sets ML-DSA-87)")
	}
	switch s.Type {
	case SignerLocal:
		if s.Local == nil || s.Local.Dir == "" {
			v.add("signer.local.dir", "a local signer needs a key folder", "set signer.local.dir: keys, and create the key with: pquantproxy keys generate -dir keys")
		}
	case SignerAWSKMS:
		if s.AWSKMS == nil || s.AWSKMS.KeyID == "" {
			v.add("signer.aws_kms.key_id", "an aws-kms signer needs a key", "set signer.aws_kms.key_id to the ARN of a KMS key with key spec ML_DSA_65")
		}
	case SignerVaultTransit, SignerVaultKV:
		c.validateVault(v, s)
	}
}

func (c *Config) validateVault(v *validator, s *Signer) {
	vt := s.Vault
	if vt == nil || vt.Address == "" {
		v.add("signer.vault.address", fmt.Sprintf("a %s signer needs the Vault address", s.Type), "set signer.vault.address, for example https://vault:8200")
		return
	}
	if u, err := url.Parse(vt.Address); err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		v.add("signer.vault.address", fmt.Sprintf("%q is not a URL", vt.Address), "write it like https://vault:8200")
	}
	if !slices.Contains(vaultAuth, vt.Auth.Method) {
		v.add("signer.vault.auth.method", fmt.Sprintf("%q is not a login method", vt.Auth.Method), fmt.Sprintf("set it to %s", oneOf(vaultAuth)))
	}
	switch vt.Auth.Method {
	case "token":
		if vt.TokenFile == "" {
			v.add("signer.vault.token_file", "auth method token needs a token file", "set signer.vault.token_file to the file that holds the Vault token")
		}
	case "kubernetes":
		if vt.Auth.Role == "" {
			v.add("signer.vault.auth.role", "auth method kubernetes needs a role", "set signer.vault.auth.role to the Vault role bound to this service account")
		}
	case "approle":
		if vt.Auth.RoleID == "" || vt.Auth.SecretID == "" {
			v.add("signer.vault.auth", "auth method approle needs role_id and secret_id_file", "set both under signer.vault.auth")
		}
	}
	if s.Type == SignerVaultTransit && (vt.Transit == nil || vt.Transit.Key == "") {
		v.add("signer.vault.transit.key", "a vault-transit signer needs a key name", "set signer.vault.transit.key to the name of an ml-dsa Transit key")
	}
	if s.Type == SignerVaultKV && (vt.KV == nil || vt.KV.Path == "") {
		v.add("signer.vault.kv.path", "a vault-kv signer needs a secret path", "set signer.vault.kv.path to the KV v2 path that holds the seed")
	}
}

func (c *Config) validateKeyset(v *validator) {
	if c.Keyset == nil || c.Keyset.Publish == nil {
		return
	}
	p := c.Keyset.Publish
	if !strings.HasPrefix(p.Path, "/") {
		v.add("keyset.publish.path", fmt.Sprintf("%q must start with /", p.Path), "use the default /.well-known/pquantproxy/keyset")
	}
	if p.Validity.D() < time.Hour {
		v.add("keyset.publish.validity", fmt.Sprintf("%s is too short; guards would reject the key set between refreshes", p.Validity), "set validity to 24h or more (168h is usual)")
	}
	if !slices.Contains(rootTypes, p.Root.Type) {
		v.add("keyset.publish.root.type", fmt.Sprintf("%q is not a root type", p.Root.Type), "set it to local or vault-transit")
	}
	switch {
	case p.Root.Type == SignerLocal && p.Root.Dir == "" && p.Root.File == "":
		v.add("keyset.publish.root.dir", "a local root needs a folder (online signing) or a pre-signed file", "set keyset.publish.root.dir: root, and create the root with: pquantproxy root init -dir root")
	case p.Root.Dir != "" && p.Root.File != "":
		v.add("keyset.publish.root", "set dir or file, not both", "keep dir (the edge signs) or file (signed offline with pquantproxy root sign)")
	case p.Root.Type != SignerLocal && p.Root.File != "":
		v.add("keyset.publish.root.file", "a pre-signed file is only used with type local", "remove file, or set type: local")
	}
	idps := map[string]bool{}
	for _, r := range c.Routes {
		if r.Role == RoleEdge {
			idps[r.IDP] = true
		}
	}
	switch {
	case len(idps) == 0:
		v.add("keyset.publish", "only an edge publishes a key set, and this config has no edge route", "add an edge route, or remove keyset.publish")
	case len(idps) > 1:
		v.add("keyset.publish", fmt.Sprintf("a key set names one IdP, but the edge routes here front %d IdPs", len(idps)), "run one edge process per IdP, or remove keyset.publish")
	}
	if p.Root.Type == SignerVaultTransit && (p.Root.Transit == nil || p.Root.Transit.Key == "" || c.Signer == nil || c.Signer.Vault == nil) {
		v.add("keyset.publish.root.transit", "a vault-transit root needs a Transit key and signer.vault settings", "set keyset.publish.root.transit.key and signer.vault")
	}
	if c.Signer == nil {
		v.add("keyset.publish", "publishing a key set needs a signer", "add a signer section, or remove keyset.publish")
	}
}

func (c *Config) validateIDPs(v *validator) {
	seen := map[string]bool{}
	for i, d := range c.IDPs {
		f := fmt.Sprintf("idps[%d]", i)
		switch {
		case d.Name == "":
			v.add(f+".name", "an IdP needs a name", "add name: <short-name>, for example okta-staff")
		case d.Name == "unknown":
			v.add(f+".name", "the name unknown is reserved for logins from IdPs not in the registry", "choose another name")
		case seen[d.Name]:
			v.add(f+".name", fmt.Sprintf("the IdP name %q is used twice", d.Name), "give each IdP its own name")
		}
		seen[d.Name] = true
		// A process without guard routes (a pure edge) uses the registry
		// only to name the IdP it fronts; nothing is verified against it.
		if d.CountersignedBy == nil && d.Native == nil && c.hasGuard() {
			v.add(f, fmt.Sprintf("IdP %q has no way to be verified", d.Name), "add countersigned_by (a pquantproxy edge signs for it) or native (it signs ML-DSA itself), or both")
		}
		if cb := d.CountersignedBy; cb != nil {
			switch {
			case cb.KeysetURL == "" && cb.KeysDir == "":
				v.add(f+".countersigned_by", "needs keyset_url with roots, or keys_dir", "set keys_dir to the folder of public keys copied from the edge, or keyset_url and roots")
			case cb.KeysetURL != "" && cb.KeysDir != "":
				v.add(f+".countersigned_by", "set keyset_url or keys_dir, not both", "keep keyset_url (keys update by themselves) or keys_dir (no network), and remove the other")
			case cb.KeysetURL != "" && len(cb.Roots) == 0:
				v.add(f+".countersigned_by.roots", "a key set from keyset_url must be checked against a pinned root", "copy the edge's root public key here and list it: roots: [trust/root.jwk]")
			}
			if cb.KeysetURL != "" {
				if u, err := url.Parse(cb.KeysetURL); err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
					v.add(f+".countersigned_by.keyset_url", fmt.Sprintf("%q is not a URL", cb.KeysetURL), "write it like https://edge.internal/.well-known/pquantproxy/keyset")
				}
			}
			for j, a := range cb.Algorithms {
				if !slices.Contains(countersigAlgs, a) {
					v.add(fmt.Sprintf("%s.countersigned_by.algorithms[%d]", f, j), fmt.Sprintf("%q is not a countersignature algorithm", a), fmt.Sprintf("use %s", oneOf(countersigAlgs)))
				}
			}
		}
		if n := d.Native; n != nil {
			if len(d.Issuers) == 0 {
				v.add(f+".issuers", "native verification needs the IdP's issuer", "add issuers: [\"https://idp.example.com\"] (the iss value in its tokens)")
			}
			if len(n.Audiences) == 0 {
				v.add(f+".native.audiences", "native verification needs the accepted audiences", "add audiences: [\"api://your-api\"] (the aud value your API expects)")
			}
			if n.JWKSURL != "" {
				if u, err := url.Parse(n.JWKSURL); err != nil || u.Host == "" {
					v.add(f+".native.jwks_url", fmt.Sprintf("%q is not a URL", n.JWKSURL), "write it like https://idp.example.com/keys, or remove it to use OIDC discovery")
				}
			}
			for j, a := range n.Algorithms {
				if !slices.Contains(signAlgorithms, a) {
					v.add(fmt.Sprintf("%s.native.algorithms[%d]", f, j), fmt.Sprintf("%q is not a native token algorithm", a), fmt.Sprintf("use %s", oneOf(signAlgorithms)))
				}
			}
		}
	}
}

func (v *validator) mode(field, m string, allowEmpty bool) {
	if m == "" && allowEmpty {
		return
	}
	if !slices.Contains(modes, m) {
		v.add(field, fmt.Sprintf("%q is not a mode", m), "set it to monitor (log only), enforce (block) or off (do not check)")
	}
}

func (v *validator) accept(field string, list []string) {
	if len(list) == 0 {
		v.add(field, "accepts nothing, so every login would fail", "list countersig, native, or both")
	}
	for i, a := range list {
		if !slices.Contains(accepts, a) {
			v.add(fmt.Sprintf("%s[%d]", field, i), fmt.Sprintf("%q is not a kind of signature", a), "use countersig or native")
		}
	}
}

func (c *Config) validatePolicy(v *validator) {
	v.mode("policy.default.mode", c.Policy.Default.Mode, false)
	v.accept("policy.default.accept", c.Policy.Default.Accept)
	seen := map[string]bool{}
	for i, r := range c.Policy.Rules {
		f := fmt.Sprintf("policy.rules[%d]", i)
		if seen[r.Name] {
			v.add(f+".name", fmt.Sprintf("the rule name %q is used twice", r.Name), "give each rule its own name")
		}
		seen[r.Name] = true
		v.mode(f+".mode", r.Mode, false)
		if !slices.Equal(r.Accept, c.Policy.Default.Accept) { // inherited lists are checked once, above
			v.accept(f+".accept", r.Accept)
		}
		m := r.Match
		if m.IDP != "" && m.IDP != "unknown" {
			if _, ok := c.IDPByName(m.IDP); !ok {
				v.add(f+".match.idp", fmt.Sprintf("no IdP is named %q", m.IDP), fmt.Sprintf("use a name from idps (or unknown)%s", didYouMean(m.IDP, c.idpNames())))
			}
		}
		if m.Route != "" {
			if _, ok := c.RouteByName(m.Route); !ok {
				v.add(f+".match.route", fmt.Sprintf("no route is named %q", m.Route), fmt.Sprintf("use a name from routes%s", didYouMean(m.Route, c.routeNames())))
			}
		}
		if m.Protocol != "" && !slices.Contains(protocols, m.Protocol) {
			v.add(f+".match.protocol", fmt.Sprintf("%q is not a protocol", m.Protocol), fmt.Sprintf("use %s", oneOf(protocols)))
		}
		if m.PathPrefix != "" && !strings.HasPrefix(m.PathPrefix, "/") {
			v.add(f+".match.path_prefix", fmt.Sprintf("%q must start with /", m.PathPrefix), "write it like /healthz")
		}
	}
}

func didYouMean(s string, names []string) string {
	if m := suggest(s, names); m != "" {
		return fmt.Sprintf(" (did you mean %q?)", m)
	}
	return ""
}

func (c *Config) idpNames() []string {
	n := make([]string, len(c.IDPs))
	for i, d := range c.IDPs {
		n[i] = d.Name
	}
	return n
}

func (c *Config) routeNames() []string {
	n := make([]string, len(c.Routes))
	for i, r := range c.Routes {
		n[i] = r.Name
	}
	return n
}

func (c *Config) validateRoutes(v *validator) {
	seen := map[string]bool{}
	guardsNeedIDP := false
	for i := range c.Routes {
		r := &c.Routes[i]
		f := fmt.Sprintf("routes[%d]", i)
		if seen[r.Name] {
			v.add(f+".name", fmt.Sprintf("the route name %q is used twice", r.Name), "give each route its own name")
		}
		seen[r.Name] = true
		if !strings.HasPrefix(r.Match.PathPrefix, "/") {
			v.add(f+".match.path_prefix", fmt.Sprintf("%q must start with /", r.Match.PathPrefix), "write it like /api")
		}
		v.mode(f+".mode", r.Mode, true)
		switch r.Role {
		case RoleEdge:
			c.validateEdge(v, f, r)
		case RoleGuard:
			if r.Mode != ModeOff {
				guardsNeedIDP = true
			}
			switch r.Front {
			case FrontInline:
			case FrontAuthz:
				if c.Authz == nil {
					v.add(f+".front", fmt.Sprintf("route %q uses the authz front door, but there is no authz section", r.Name), "add authz: {grpc_listen: \":9191\"} (Envoy) or authz: {http_listen: \":8080\"} (NGINX, Traefik, Caddy)")
				}
				if len(r.Upstreams) > 0 {
					v.add(f+".upstreams", fmt.Sprintf("route %q uses the authz front door, so the gateway sends traffic to the app, not pquantproxy", r.Name), "remove upstreams, or set front: inline")
				}
			default:
				v.add(f+".front", fmt.Sprintf("%q is not a front door", r.Front), "set front to inline (pquantproxy proxies the traffic) or authz (a gateway asks pquantproxy)")
			}
		case RoleEgress:
			if c.Signer == nil {
				v.add(f, fmt.Sprintf("egress route %q signs requests, but there is no signer", r.Name), "add signer: {local: {dir: keys}} and create the key with: pquantproxy keys generate -dir keys")
			}
			if c.Listen == "" {
				v.add("listen", fmt.Sprintf("egress route %q needs a listener for the local client", r.Name), "add listen: 127.0.0.1:8480")
			}
			if r.CountersignAlgorithm != "" && r.CountersignAlgorithm != "SLH-DSA-SHAKE-128s" {
				v.add(f+".countersign_algorithm", fmt.Sprintf("%q is not allowed here", r.CountersignAlgorithm), "remove it for the profile default, or set SLH-DSA-SHAKE-128s for back-channel break-glass")
			}
		default:
			v.add(f+".role", fmt.Sprintf("%q is not a role", r.Role), "set role to edge (in front of an IdP), guard (in front of an app or API) or egress (beside a client that calls out)")
			continue
		}
		if r.Role != RoleEgress && r.CountersignAlgorithm != "" {
			v.add(f+".countersign_algorithm", "only egress routes choose a countersignature algorithm", fmt.Sprintf("remove countersign_algorithm from route %q", r.Name))
		}
		if r.Role != RoleGuard && r.Front != "" {
			v.add(f+".front", "only guard routes have a front door", fmt.Sprintf("remove front from route %q", r.Name))
		}
		if r.Inline() {
			c.validateInline(v, f, r)
		}
	}
	if guardsNeedIDP && len(c.IDPs) == 0 && c.Policy.Default.Mode != ModeOff {
		v.add("idps", "guard routes check signatures, but the IdP registry is empty", "add an entry under idps with countersigned_by (keys_dir or keyset_url) or native")
	}
}

func (c *Config) validateEdge(v *validator, f string, r *Route) {
	switch r.IDP {
	case "":
		v.add(f+".idp", fmt.Sprintf("edge route %q does not say which IdP it fronts", r.Name), "set idp to a name from idps; it goes into every countersignature")
	default:
		if _, ok := c.IDPByName(r.IDP); !ok {
			v.add(f+".idp", fmt.Sprintf("no IdP is named %q", r.IDP), fmt.Sprintf("add it under idps, or use an existing name%s", didYouMean(r.IDP, c.idpNames())))
		}
	}
	if c.Signer == nil {
		v.add(f, fmt.Sprintf("edge route %q signs tokens, but there is no signer", r.Name), "add signer: {local: {dir: keys}} and create the key with: pquantproxy keys generate -dir keys")
	}
	for j, p := range r.TokenPaths {
		if !strings.HasPrefix(p, "/") {
			v.add(fmt.Sprintf("%s.token_paths[%d]", f, j), fmt.Sprintf("%q must start with /", p), "write it like /oauth2/token")
		}
	}
	for j, p := range r.FormPaths {
		if !strings.HasPrefix(p, "/") {
			v.add(fmt.Sprintf("%s.form_paths[%d]", f, j), fmt.Sprintf("%q must start with /", p), "write it like /protocol/saml")
		}
	}
	if r.MaxTTL.D() <= 0 || r.MaxTTL.D() > 24*time.Hour {
		v.add(f+".max_ttl", fmt.Sprintf("%s is outside 1s to 24h", r.MaxTTL), "set max_ttl to the longest access token lifetime, for example 1h")
	}
}

func (c *Config) validateInline(v *validator, f string, r *Route) {
	if c.Listen == "" {
		if r.Role != RoleEgress { // reported once for egress above
			v.add("listen", fmt.Sprintf("route %q is served inline, but there is no listen address", r.Name), "add listen: \":8443\" and a tls section")
		}
	} else if c.TLS == nil && r.Role != RoleEgress {
		v.add("tls", fmt.Sprintf("route %q accepts client connections, so the listener needs TLS", r.Name), "add tls: {certificates: [{cert: tls/cert.pem, key: tls/key.pem}]}. For a test certificate run: pquantproxy init")
	}
	if len(r.Upstreams) == 0 {
		v.add(f+".upstreams", fmt.Sprintf("route %q has no upstream", r.Name), "add upstreams: [\"http://127.0.0.1:8080\"] (the service behind pquantproxy)")
	}
	for j, u := range r.Upstreams {
		pu, err := url.Parse(u)
		if err != nil || pu.Host == "" || (pu.Scheme != "http" && pu.Scheme != "https") {
			v.add(fmt.Sprintf("%s.upstreams[%d]", f, j), fmt.Sprintf("%q is not an upstream URL", u), "write it like http://127.0.0.1:8080 or https://service.internal")
		} else if pu.Path != "" && pu.Path != "/" {
			v.add(fmt.Sprintf("%s.upstreams[%d]", f, j), fmt.Sprintf("%q includes a path", u), "remove the path; requests keep their own path")
		}
	}
	if !slices.Contains(tlsPolicies, r.UpstreamTLSPolicy) {
		v.add(f+".upstream_tls_policy", fmt.Sprintf("%q is not a TLS policy", r.UpstreamTLSPolicy), fmt.Sprintf("set it to %s", oneOf(tlsPolicies)))
	}
	if r.HealthPath != "" && !strings.HasPrefix(r.HealthPath, "/") {
		v.add(f+".health_path", fmt.Sprintf("%q must start with /", r.HealthPath), "write it like /healthz")
	}
}

func (c *Config) validateDecisionLog(v *validator) {
	d := c.DecisionLog
	if s := *d.SampleAllowed; s < 0 || s > 1 {
		v.add("decision_log.sample_allowed", fmt.Sprintf("%g is outside 0 to 1", s), "set it between 0 (log no allowed decisions) and 1 (log all)")
	}
	if d.MaxFiles < 1 {
		v.add("decision_log.max_files", "must be at least 1", "set max_files: 10")
	}
	if d.MaxSize < 1<<20 {
		v.add("decision_log.max_size", fmt.Sprintf("%s is smaller than 1MiB", d.MaxSize), "set max_size: 100MiB")
	}
}

func (c *Config) validateTunnels(v *validator) {
	seen := map[string]bool{}
	for i, t := range c.Tunnels {
		f := fmt.Sprintf("tunnels[%d]", i)
		if seen[t.Name] {
			v.add(f+".name", fmt.Sprintf("the tunnel name %q is used twice", t.Name), "give each tunnel its own name")
		}
		seen[t.Name] = true
		if t.Listen == "" || t.Upstream == "" {
			v.add(f, fmt.Sprintf("tunnel %q needs listen and upstream", t.Name), "set listen (where clients connect) and upstream (host:port to forward to)")
		} else {
			v.addr(f+".listen", t.Listen)
			if _, _, err := net.SplitHostPort(t.Upstream); err != nil {
				v.add(f+".upstream", fmt.Sprintf("%q is not host:port", t.Upstream), "write it like 127.0.0.1:389")
			}
		}
		switch t.Mode {
		case "in":
			if t.Cert == "" || t.Key == "" {
				v.add(f, fmt.Sprintf("tunnel %q in mode in accepts TLS, so it needs cert and key", t.Name), "set cert and key")
			}
		case "out":
		default:
			v.add(f+".mode", fmt.Sprintf("%q is not a tunnel mode", t.Mode), "set mode to in (accept post-quantum TLS) or out (send over post-quantum TLS)")
		}
		if t.MaxConnections < 0 {
			v.add(f+".max_connections", fmt.Sprintf("%d is negative", t.MaxConnections), "set a positive number, or remove it for the default of 1024")
		}
		if d := time.Duration(t.IdleTimeout); d < time.Second {
			v.add(f+".idle_timeout", fmt.Sprintf("%s is shorter than 1s", d), "set idle_timeout: 1h")
		}
		if !slices.Contains(tlsPolicies, t.TLSPolicy) {
			v.add(f+".tls_policy", fmt.Sprintf("%q is not a TLS policy", t.TLSPolicy), fmt.Sprintf("set it to %s", oneOf(tlsPolicies)))
		} else if c.Profile == ProfileCNSA2 && t.TLSPolicy != "cnsa2" {
			v.add(f+".tls_policy", fmt.Sprintf("profile cnsa2 requires ML-KEM-1024 key exchange, but the tunnel uses %q", t.TLSPolicy), "remove tls_policy or set it to cnsa2")
		}
	}
}

func (c *Config) hasGuard() bool {
	for i := range c.Routes {
		if c.Routes[i].Role == RoleGuard {
			return true
		}
	}
	return false
}
