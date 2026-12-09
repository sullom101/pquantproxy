// Package config defines the pquantproxy version 2 configuration file.
//
// One file describes one pquantproxy process: where it listens, how it signs,
// which identity providers (IdPs) it trusts, the policy that decides what is
// blocked, and the routes it serves. Files are YAML or JSON, chosen by the
// file extension.
//
// What it trusts: the config file itself and the files it names. Loading
// never contacts the network. Environment variables are expanded only in the
// few fields marked secret-capable, never in paths of keys, so a changed
// environment cannot point the proxy at different keys.
//
// Struct tags drive everything: `json` gives the field name, `doc` the text
// in the generated reference (go run ./internal/config/gen-docs), `cfg:"path"`
// marks paths resolved against the config file's folder, and `cfg:"secret"`
// marks fields where ${ENV_VAR} is expanded.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Roles a route can play.
const (
	RoleEdge   = "edge"   // in front of an IdP: countersigns what it issues
	RoleGuard  = "guard"  // in front of an app or API: checks post-quantum signatures
	RoleEgress = "egress" // beside a client that calls out: countersigns its requests
)

// Front doors of a guard route.
const (
	FrontInline = "inline" // pquantproxy is the reverse proxy in front of the app
	FrontAuthz  = "authz"  // a gateway (Envoy, NGINX, Traefik, Caddy) asks pquantproxy
)

// Policy modes.
const (
	ModeMonitor = "monitor" // log what would be blocked, block nothing
	ModeEnforce = "enforce" // block logins without a valid post-quantum signature
	ModeOff     = "off"     // do not check
)

// Kinds of post-quantum signature a policy can accept.
const (
	AcceptCountersig = "countersig"
	AcceptNative     = "native"
)

// Profiles.
const (
	ProfileDefault = "default"
	ProfileCNSA2   = "cnsa2"
)

// Signer types.
const (
	SignerLocal        = "local"
	SignerAWSKMS       = "aws-kms"
	SignerVaultTransit = "vault-transit"
	SignerVaultKV      = "vault-kv"
)

// Config is a whole version 2 configuration file.
type Config struct {
	Version        int      `json:"version" doc:"Format version. Must be 2."`
	Profile        string   `json:"profile,omitempty" doc:"default, or cnsa2 for the CNSA 2.0 suite (ML-DSA-87 signatures, ML-KEM-1024 key exchange only). Default: default."`
	Admin          string   `json:"admin,omitempty" doc:"Address of the admin server: /healthz /readyz /status /metrics /coverage /keyset. Keep it on a private address. Default: 127.0.0.1:9090. Set to \"off\" to disable."`
	AdminTokenFile string   `json:"admin_token_file,omitempty" cfg:"path" doc:"File holding a token of at least 32 characters. If set, /status, /coverage and /metrics need the header Authorization: Bearer <token>; /healthz, /readyz and /keyset stay open. Set it whenever admin is not on a loopback address. Restart to apply a new token."`
	DrainDelay     Duration `json:"drain_delay,omitempty" doc:"On shutdown, how long /readyz reports not ready before listeners close, so load balancers stop sending traffic. Default: 5s."`
	ReloadInterval Duration `json:"reload_interval,omitempty" doc:"How often to look for changes to this file and the files it names. SIGHUP reloads at once. Default: 30s."`
	ClockSkew      Duration `json:"clock_skew,omitempty" doc:"How far clocks may disagree when checking expiry. Default: 60s. Maximum: 5m."`

	Listen string `json:"listen,omitempty" doc:"Address of the inline listener (edge, egress, inline guard). Omit when only the authz front doors are used."`
	TLS    *TLS   `json:"tls,omitempty" doc:"TLS for the inline listener."`

	Authz *Authz `json:"authz,omitempty" doc:"Front doors for gateways that ask pquantproxy whether to let a request through. Omit when only inline is used."`

	Signer *Signer `json:"signer,omitempty" doc:"How this process signs (edge, egress, key-set publisher)."`
	Keyset *Keyset `json:"keyset,omitempty" doc:"Key-set publishing (edge only)."`

	IDPs        []IDP       `json:"idps,omitzero" doc:"The IdP registry: one entry per identity provider you run."`
	Policy      Policy      `json:"policy,omitzero" doc:"What happens to logins without a valid post-quantum signature. The first matching rule wins."`
	Routes      []Route     `json:"routes,omitzero" doc:"The host names and paths this process serves, and the role it plays for each."`
	DecisionLog DecisionLog `json:"decision_log,omitzero" doc:"Where every allow, deny and monitor decision is written."`
	Tunnels     []Tunnel    `json:"tunnels,omitzero" doc:"TCP tunnels that carry non-HTTP identity traffic (LDAP, RADIUS, Kerberos) through post-quantum TLS."`

	// File is the path the config was loaded from (not part of the file).
	File string `json:"-"`
}

// TLS configures the inline listener's TLS.
type TLS struct {
	Policy       string        `json:"policy,omitzero" doc:"Key exchange clients must use: pq-only (hybrid ML-KEM only), cnsa2 (ML-KEM-1024 only) or pq-preferred (also classical, for migration). Default: pq-only, or cnsa2 with profile cnsa2."`
	Certificates []Certificate `json:"certificates,omitzero" doc:"Certificates, chosen by the TLS server name (SNI). The first entry is used when no host matches."`
}

// Certificate is one TLS certificate and the host names it serves.
type Certificate struct {
	Hosts []string `json:"hosts,omitzero" doc:"Server names this certificate is used for."`
	Cert  string   `json:"cert" cfg:"path" doc:"Certificate chain (PEM)."`
	Key   string   `json:"key" cfg:"path" doc:"Private key (PEM)."`
}

// Authz configures the guard front doors for gateways.
type Authz struct {
	GRPCListen     string   `json:"grpc_listen,omitempty" doc:"Address of the Envoy ext_authz v3 gRPC server."`
	HTTPListen     string   `json:"http_listen,omitempty" doc:"Address of the HTTP forward-auth server (GET or POST /authz) for NGINX, Traefik and Caddy."`
	TrustedProxies []string `json:"trusted_proxies,omitzero" doc:"Networks (CIDR) allowed to send X-Forwarded-* and X-Original-* headers to forward-auth. Default: 127.0.0.1/32 and ::1/128."`
	MaxRequestBody Size     `json:"max_request_body,omitempty" doc:"Largest request body a gateway may forward for SAML form checks. A larger form or multipart body is refused in enforce mode. Default: 64KiB."`
	GRPCTLS        *GRPCTLS `json:"grpc_tls,omitempty" doc:"Optional mutual TLS for the gRPC listener."`
	MaxInFlight    int      `json:"max_in_flight,omitempty" doc:"Checks handled at once before new ones are refused quickly with UNAVAILABLE. Default: 4096."`
	TLSGroupHeader bool     `json:"tls_group_header,omitempty" doc:"Trust the x-pq-tls-group header from the gateway as the key exchange the client used. Set only if the gateway always sets or removes it. Default: false."`
}

// GRPCTLS is mutual TLS for the ext_authz gRPC listener.
type GRPCTLS struct {
	Cert     string `json:"cert" cfg:"path" doc:"Server certificate (PEM)."`
	Key      string `json:"key" cfg:"path" doc:"Server private key (PEM)."`
	ClientCA string `json:"client_ca,omitempty" cfg:"path" doc:"CA that signs gateway client certificates. When set, gateways must present one."`
}

// Signer says where the signing key lives.
type Signer struct {
	Type      string       `json:"type,omitempty" doc:"local (seed files on disk), aws-kms, vault-transit (OpenBao or Vault Enterprise) or vault-kv (seed kept in Vault KV, signing in process). Default: local."`
	Local     *LocalSigner `json:"local,omitempty" doc:"Settings for type local."`
	AWSKMS    *AWSKMS      `json:"aws_kms,omitempty" doc:"Settings for type aws-kms."`
	Vault     *Vault       `json:"vault,omitempty" doc:"Settings for types vault-transit and vault-kv."`
	Algorithm string       `json:"algorithm,omitempty" doc:"Signature algorithm. Set by the profile (ML-DSA-65, or ML-DSA-87 with cnsa2). Change it only with a written reason."`
}

// LocalSigner keeps seeds in a folder.
type LocalSigner struct {
	Dir string `json:"dir" cfg:"path" doc:"Key folder created by: pquantproxy keys generate -dir <folder>."`
}

// AWSKMS signs with an AWS KMS ML-DSA key.
type AWSKMS struct {
	KeyID         string `json:"key_id" doc:"KMS key ARN or alias of an ML-DSA key (key spec ML_DSA_65 or ML_DSA_87)."`
	Region        string `json:"region,omitempty" doc:"AWS region. Default: from the standard AWS environment."`
	FallbackKeyID string `json:"fallback_key_id,omitempty" doc:"A second key, usually in another region, used for 60s after two signing failures in a row."`
	RoleARN       string `json:"role_arn,omitempty" cfg:"secret" doc:"Optional role to assume. ${ENV_VAR} is expanded."`
}

// Vault reaches HashiCorp Vault or OpenBao over its HTTP API.
type Vault struct {
	Address   string        `json:"address" doc:"Vault address, for example https://vault:8200."`
	CA        string        `json:"ca,omitempty" cfg:"path" doc:"CA bundle for Vault's certificate. Default: system roots."`
	Auth      VaultAuth     `json:"auth,omitzero" doc:"How pquantproxy logs in to Vault."`
	TokenFile string        `json:"token_file,omitempty" cfg:"secret,path" doc:"File holding a Vault token, for auth method token. ${ENV_VAR} is expanded."`
	Transit   *VaultTransit `json:"transit,omitempty" doc:"Transit key, for type vault-transit."`
	KV        *VaultKV      `json:"kv,omitempty" doc:"KV v2 secret holding the seed, for type vault-kv."`
}

// VaultAuth is the Vault login method.
type VaultAuth struct {
	Method   string `json:"method,omitempty" doc:"token, kubernetes or approle. Default: token."`
	Role     string `json:"role,omitempty" doc:"Vault role, for kubernetes and approle."`
	Mount    string `json:"mount,omitempty" doc:"Auth mount path. Default: the method name."`
	RoleID   string `json:"role_id,omitempty" doc:"AppRole role ID."`
	SecretID string `json:"secret_id_file,omitempty" cfg:"path" doc:"File holding the AppRole secret ID."`
}

// VaultTransit names a Transit key.
type VaultTransit struct {
	Mount string `json:"mount,omitempty" doc:"Transit mount. Default: transit."`
	Key   string `json:"key" doc:"Key name (type ml-dsa or slh-dsa)."`
}

// VaultKV names a KV v2 secret.
type VaultKV struct {
	Mount string `json:"mount,omitempty" doc:"KV v2 mount. Default: secret."`
	Path  string `json:"path" doc:"Secret path holding the seed."`
}

// Keyset configures key-set publishing on an edge.
type Keyset struct {
	Publish *KeysetPublish `json:"publish,omitempty" doc:"Publish a key set signed by an SLH-DSA root so guards can fetch the edge's public keys."`
}

// KeysetPublish says where and how the key set is published.
type KeysetPublish struct {
	Path     string   `json:"path,omitempty" doc:"URL path, served on the listener and the admin server. Default: /.well-known/pquantproxy/keyset."`
	Validity Duration `json:"validity,omitempty" doc:"How long a published key set stays valid. Default: 168h."`
	Root     Root     `json:"root,omitzero" doc:"Where the SLH-DSA root key that signs the key set lives."`
}

// Root is the SLH-DSA key-set root.
type Root struct {
	Type    string        `json:"type,omitempty" doc:"local or vault-transit (slh-dsa key). Default: local."`
	Dir     string        `json:"dir,omitempty" cfg:"path" doc:"Root key folder created by: pquantproxy root init -dir <folder>. The edge signs the key set itself (online root)."`
	File    string        `json:"file,omitempty" cfg:"path" doc:"Instead of dir: a key set signed offline with pquantproxy root sign. The edge serves it as is; re-sign it before it expires (pquantproxy check warns 14 days ahead, or in the last quarter of a shorter validity)."`
	Transit *VaultTransit `json:"transit,omitempty" doc:"Transit key, for type vault-transit (uses signer.vault for the address and login)."`
}

// IDP is one identity provider in the registry.
type IDP struct {
	Name            string           `json:"name" doc:"Short name used in policy rules, logs and metrics."`
	Issuers         []string         `json:"issuers,omitzero" doc:"JWT iss values this IdP uses."`
	SAMLEntityIDs   []string         `json:"saml_entity_ids,omitzero" doc:"SAML <Issuer> values this IdP uses."`
	CountersignedBy *CountersignedBy `json:"countersigned_by,omitempty" doc:"A pquantproxy edge signs for this IdP."`
	Native          *Native          `json:"native,omitempty" doc:"The IdP signs ML-DSA tokens itself (RFC 9964)."`
}

// CountersignedBy says how a guard gets an edge's public keys.
type CountersignedBy struct {
	KeysetURL  string   `json:"keyset_url,omitempty" doc:"URL of the edge's signed key set."`
	Roots      []string `json:"roots,omitzero" cfg:"path" doc:"Pinned SLH-DSA root public keys that must sign the key set."`
	KeysDir    string   `json:"keys_dir,omitempty" cfg:"path" doc:"Folder of public keys copied from the edge, instead of keyset_url (no network needed)."`
	Algorithms []string `json:"algorithms,omitzero" doc:"Countersignature algorithms accepted from this edge. Default: ML-DSA-44, ML-DSA-65, ML-DSA-87. Add SLH-DSA-SHAKE-128s for back-channel break-glass routes."`
	CA         string   `json:"ca,omitempty" cfg:"path" doc:"CA bundle for the edge's certificate, for keyset_url. Default: system roots."`
	CacheDir   string   `json:"cache_dir,omitempty" cfg:"path" doc:"Folder for the last good key set, so a restart without network still verifies. Default: /var/lib/pquantproxy if it exists and is writable, else cache/ next to the config file."`
}

// Native configures native ML-DSA token verification.
type Native struct {
	JWKSURL    string   `json:"jwks_url,omitempty" doc:"JWKS URL. Empty: found through OIDC discovery of the first issuer."`
	Audiences  []string `json:"audiences,omitzero" doc:"Accepted aud values."`
	Algorithms []string `json:"algorithms,omitzero" doc:"Accepted algorithms. Default: ML-DSA-65, ML-DSA-87."`
	CA         string   `json:"ca,omitempty" cfg:"path" doc:"CA bundle for the IdP's certificate. Default: system roots."`
	CacheDir   string   `json:"cache_dir,omitempty" cfg:"path" doc:"Folder for the last good JWKS. Default: none."`
	AllowTLS12 bool     `json:"allow_tls12,omitempty" doc:"Accept TLS 1.2 when fetching the JWKS, for an IdP that cannot do TLS 1.3. Default: false (TLS 1.3 only)."`
}

// Policy decides what happens to each login.
type Policy struct {
	Default PolicyDefault `json:"default,omitzero" doc:"Used when no rule matches."`
	Rules   []Rule        `json:"rules,omitzero" doc:"Checked in order. The first match wins. A route's mode is a rule placed before these."`
}

// PolicyDefault is the fallback rule.
type PolicyDefault struct {
	Mode   string   `json:"mode,omitempty" doc:"monitor, enforce or off. Default: monitor."`
	Accept []string `json:"accept,omitzero" doc:"Kinds of post-quantum signature accepted: countersig, native. Default: both."`
}

// Rule is one policy rule.
type Rule struct {
	Name   string   `json:"name" doc:"Shown in logs, metrics and the evidence report."`
	Match  Match    `json:"match,omitzero" doc:"Which requests the rule applies to. Empty fields match anything."`
	Mode   string   `json:"mode" doc:"monitor, enforce or off."`
	Accept []string `json:"accept,omitzero" doc:"Kinds of signature accepted. Default: policy.default.accept."`
}

// Match selects requests. Empty fields match anything.
type Match struct {
	Route      string `json:"route,omitempty" doc:"Route name."`
	IDP        string `json:"idp,omitempty" doc:"IdP name from the registry, or unknown."`
	Protocol   string `json:"protocol,omitempty" doc:"oidc, saml, wsfed or scim."`
	ClientID   string `json:"client_id,omitempty" doc:"OAuth client ID (azp, client_id, cid or first aud) or SAML SP entity ID."`
	PathPrefix string `json:"path_prefix,omitempty" doc:"Request path prefix."`
	Host       string `json:"host,omitempty" doc:"Request host name."`
}

// Route is one host and path prefix and the role pquantproxy plays for it.
type Route struct {
	Name  string     `json:"name,omitempty" doc:"Short name used in policy rules, logs and metrics. Default: route-<n>."`
	Role  string     `json:"role" doc:"edge (in front of an IdP), guard (in front of an app or API) or egress (beside a client that calls out)."`
	Front string     `json:"front,omitempty" doc:"Guard only: inline (pquantproxy proxies the traffic) or authz (a gateway asks pquantproxy). Default: authz when authz is set and listen is not, else inline."`
	Match RouteMatch `json:"match,omitzero" doc:"Which requests belong to this route."`
	Mode  string     `json:"mode,omitempty" doc:"Shorthand for a policy rule for this route: monitor, enforce or off."`

	Upstreams []string `json:"upstreams,omitzero" doc:"Inline roles: URLs of the protected service. List several copies for failover."`

	// Edge.
	IDP        string   `json:"idp,omitempty" doc:"Edge: the IdP from the registry this edge fronts. Egress (optional): the name the guards on the far side use for this egress in their IdP registry. It goes into every countersignature."`
	TokenPaths []string `json:"token_paths,omitzero" doc:"Edge: token endpoint paths whose responses are countersigned. A request path matches if it equals an entry or ends with it at a / boundary, so /protocol/openid-connect/token also covers Keycloak realms. Default: well-known IdP token endpoints."`
	Wrap       *bool    `json:"wrap,omitempty" doc:"Edge: wrap access tokens (true) or add a detached countersignature field (false). Default: true."`
	MaxTTL     Duration `json:"max_ttl,omitempty" doc:"Edge: longest countersignature lifetime. Default: 1h."`
	FormFields []string `json:"form_fields,omitzero" doc:"Edge and guard: browser-posted form fields carrying signed assertions. Default: SAMLResponse, wresult. On a guard, [] turns form checks off (for upload routes that never take SAML logins)."`
	FormTTL    Duration `json:"form_ttl,omitempty" doc:"Edge: lifetime of countersignatures on SAML and WS-Federation forms. Default: 5m."`
	FormPaths  []string `json:"form_paths,omitzero" doc:"Edge: IdP paths whose pages may carry a login form to countersign, matched like token_paths. Default: any path. Set it to the paths your IdP answers SAML and WS-Federation logins on, so that no other page of the IdP that shows a form field can get one countersigned."`

	// Egress.
	EgressTTL            Duration `json:"egress_ttl,omitempty" doc:"Egress: countersignature lifetime. Default: 5m."`
	CountersignAlgorithm string   `json:"countersign_algorithm,omitempty" doc:"Egress: empty for the profile default, or SLH-DSA-SHAKE-128s for back-channel break-glass."`

	// Upstream options (inline roles).
	UpstreamTLSPolicy string   `json:"upstream_tls_policy,omitempty" doc:"Key exchange policy for an https upstream. Default: pq-preferred, or pq-only for egress."`
	UpstreamCA        string   `json:"upstream_ca,omitempty" cfg:"path" doc:"CA bundle for an https upstream. Default: system roots."`
	HealthPath        string   `json:"health_path,omitempty" doc:"Upstream health check path. Default: TCP connect check."`
	HealthInterval    Duration `json:"health_interval,omitempty" doc:"Time between upstream health checks. Default: 5s."`
	ResponseTimeout   Duration `json:"response_timeout,omitempty" doc:"Longest wait for upstream response headers. Default: 30s."`
	PreserveHost      *bool    `json:"preserve_host,omitempty" doc:"Send the client's Host header upstream. Default: true, or false for egress."`
}

// RouteMatch selects the requests that belong to a route.
type RouteMatch struct {
	Host       string `json:"host,omitempty" doc:"Host name. Empty matches any host."`
	PathPrefix string `json:"path_prefix,omitempty" doc:"Path prefix. Default: /."`
}

// DecisionLog configures the decision log.
type DecisionLog struct {
	Path               string   `json:"path,omitempty" cfg:"path" doc:"stdout, or a file such as /var/log/pquantproxy/decisions.jsonl. Default: stdout."`
	MaxSize            Size     `json:"max_size,omitempty" doc:"Rotate the file at this size. Default: 100MiB."`
	MaxFiles           int      `json:"max_files,omitempty" doc:"Rotated files kept. Default: 10."`
	SampleAllowed      *float64 `json:"sample_allowed,omitempty" doc:"Share of allowed decisions logged, from 0 to 1. Denies and monitor passes are always logged. Default: 1."`
	SubjectHMACKeyFile string   `json:"subject_hmac_key_file,omitempty" cfg:"path" doc:"If set, subjects are logged as HMAC-SHA256 with this key. Otherwise subjects are left out."`
}

// Tunnel carries a non-HTTP protocol through post-quantum TLS.
type Tunnel struct {
	Name       string `json:"name,omitempty" doc:"Name used in logs and metrics. Default: tunnel-<n>."`
	Mode       string `json:"mode" doc:"in: accept post-quantum TLS and pass plain TCP to upstream. out: accept plain TCP and send it over post-quantum TLS."`
	Listen     string `json:"listen" doc:"Listen address."`
	Upstream   string `json:"upstream" doc:"host:port to connect to."`
	Cert       string `json:"cert,omitempty" cfg:"path" doc:"Mode in: certificate (PEM)."`
	Key        string `json:"key,omitempty" cfg:"path" doc:"Mode in: private key (PEM)."`
	CA         string `json:"ca,omitempty" cfg:"path" doc:"Mode out: CA bundle for the far end. Default: system roots."`
	ServerName string `json:"server_name,omitempty" doc:"Mode out: expected server name. Default: the upstream host."`
	TLSPolicy  string `json:"tls_policy,omitempty" doc:"pq-only, cnsa2 or pq-preferred. Default: tls.policy."`
	// MaxConnections and IdleTimeout bound what one tunnel can hold open.
	MaxConnections int      `json:"max_connections,omitempty" doc:"Most connections open at once. More are closed at once. Default: 1024."`
	IdleTimeout    Duration `json:"idle_timeout,omitempty" doc:"Close a connection after this long with no bytes in either direction. Default: 1h."`
}

// Duration is a time.Duration written as a string such as "30s" or "1h".
type Duration time.Duration

// UnmarshalJSON reads a duration string such as "30s".
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return errors.New(`durations are written like "30s", "5m" or "1h"`)
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf(`%q is not a duration; write it like "30s", "5m" or "1h"`, s)
	}
	*d = Duration(v)
	return nil
}

// MarshalJSON writes the duration as a string such as "30s".
func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(d.String()) }

// String formats the duration the way it is written in config files.
func (d Duration) String() string {
	s := time.Duration(d).String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

// D returns the value as a time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

// Size is a byte count written like "64KiB" or "100MiB" (or a plain number).
type Size int64

var sizeUnits = []struct {
	suffix string
	mult   int64
}{{"GiB", 1 << 30}, {"MiB", 1 << 20}, {"KiB", 1 << 10}, {"GB", 1e9}, {"MB", 1e6}, {"KB", 1e3}, {"B", 1}}

// ParseSize reads "64KiB", "100MiB", "1GB" or a plain number of bytes.
func ParseSize(s string) (Size, error) {
	s = strings.TrimSpace(s)
	for _, u := range sizeUnits {
		if num, ok := strings.CutSuffix(s, u.suffix); ok {
			n, err := strconv.ParseInt(strings.TrimSpace(num), 10, 64)
			if err != nil || n < 0 || n > (1<<62)/u.mult {
				break
			}
			return Size(n * u.mult), nil
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf(`%q is not a size; write it like "64KiB" or "100MiB"`, s)
	}
	return Size(n), nil
}

// UnmarshalJSON reads a size string or number.
func (z *Size) UnmarshalJSON(b []byte) error {
	var n int64
	if err := json.Unmarshal(b, &n); err == nil {
		if n < 0 {
			return errors.New("sizes cannot be negative")
		}
		*z = Size(n)
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return errors.New(`sizes are written like "64KiB" or "100MiB"`)
	}
	v, err := ParseSize(s)
	if err != nil {
		return err
	}
	*z = v
	return nil
}

// MarshalJSON writes the size with the largest exact binary unit.
func (z Size) MarshalJSON() ([]byte, error) { return json.Marshal(z.String()) }

// String formats the size with the largest exact binary unit.
func (z Size) String() string {
	for _, u := range sizeUnits[:3] {
		if z != 0 && int64(z)%u.mult == 0 {
			return fmt.Sprintf("%d%s", int64(z)/u.mult, u.suffix)
		}
	}
	return strconv.FormatInt(int64(z), 10)
}

// Bool returns a pointer to b, for optional boolean fields.
func Bool(b bool) *bool { return &b }

// Float returns a pointer to f, for optional number fields.
func Float(f float64) *float64 { return &f }

// RouteByName returns the route with that name.
func (c *Config) RouteByName(name string) (*Route, bool) {
	for i := range c.Routes {
		if c.Routes[i].Name == name {
			return &c.Routes[i], true
		}
	}
	return nil, false
}

// IDPByName returns the IdP with that name.
func (c *Config) IDPByName(name string) (*IDP, bool) {
	for i := range c.IDPs {
		if c.IDPs[i].Name == name {
			return &c.IDPs[i], true
		}
	}
	return nil, false
}

// Inline reports whether the route is served by the inline listener.
func (r *Route) Inline() bool { return r.Role != RoleGuard || r.Front == FrontInline }

// Signs reports whether any route needs the signer.
func (c *Config) Signs() bool {
	for _, r := range c.Routes {
		if r.Role == RoleEdge || r.Role == RoleEgress {
			return true
		}
	}
	return false
}

// Enforces reports whether any guard route, the policy default or any
// policy rule is in enforce mode.
func (c *Config) Enforces() bool {
	hasGuard := false
	for _, r := range c.Routes {
		if r.Role == RoleGuard {
			hasGuard = true
			if r.Mode == ModeEnforce {
				return true
			}
		}
	}
	if !hasGuard {
		return false
	}
	if c.Policy.Default.Mode == ModeEnforce {
		return true
	}
	for _, r := range c.Policy.Rules {
		if r.Mode == ModeEnforce {
			return true
		}
	}
	return false
}

// FailOpenSafe reports whether a gateway may let requests through when it
// cannot reach any guard (Envoy and Istio failure_mode_allow: true). That
// is safe only when nothing enforces: a monitor-only guard would have let
// the request through anyway. When anything enforces, a gateway that
// fails open would let unsigned requests through while the guards are
// down, so it must fail closed.
func (c *Config) FailOpenSafe() bool { return !c.Enforces() }

// HasInline reports whether any route uses the inline listener.
func (c *Config) HasInline() bool {
	for i := range c.Routes {
		if c.Routes[i].Inline() {
			return true
		}
	}
	return false
}

// AdminEnabled reports whether the admin server runs.
func (c *Config) AdminEnabled() bool { return c.Admin != "" && c.Admin != "off" }
