# Changelog

All notable changes to pquantproxy are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and pquantproxy uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Before 1.0, a
minor release may break things; this file says what.

## [Unreleased]

### Changed

- **Generated gateway configs fail open while the guard only monitors.**
  `pquantproxy init guard` for Envoy, Istio and Envoy Gateway used to write
  `failure_mode_allow: false` (`failOpen: false`) even though a new guard
  blocks nothing, so a guard outage stopped logins for no gain. It now
  writes `true`, as the Helm chart already did, and `false` only with
  `-enforce`. **Set it to `false` before you enforce**: `pquantproxy
  enforce` now says so when its change is the first that enforces (and
  `pquantproxy monitor` when nothing enforces any more), for configs with
  a gRPC listener. Configs you already generated are not changed.
- The docs now say plainly that, until the external audit, monitor mode is
  the safe default and enforcing is a risk to accept on purpose.

### Security

- **The guard checks a token wherever an app might read it.** It used to
  look only at the first `Authorization: Bearer` header. A forged token in
  a second `Authorization` header, under the `DPoP` scheme, or in an
  `access_token` parameter (query string or form body) reached the app
  unchecked. These are now checked, and a request that carries more than
  one token counts as a login with no post-quantum signature. In monitor
  mode such requests now show up as `missing`; check `pquantproxy coverage`
  before you enforce.
- **A countersignature must match the token's issuer.** A countersigned
  login whose issuer the registry lists for a different IdP is refused
  with `issuer_mismatch`. Before, the edge of one IdP could vouch for a
  token forged in the name of another.
- **A guard refuses an expired key set as its first one.** A guard with no
  key set yet (a new pod) could be handed an old signed key set that still
  listed a key removed since. Running guards still keep an expired key
  set. **This can stop new guards from becoming ready** if the published
  key set has expired: sign a new one before it does (the
  `PquantproxyKeysetExpiring` alert fires a day ahead).
- **New edge setting `form_paths`.** It limits SAML and WS-Federation form
  countersigning to the IdP paths you list. Without it the edge
  countersigns a form on any IdP page, including one that only echoes a
  request parameter. The default is unchanged (any path); set it.

- **The admin port can require a token.** With `admin_token_file` set,
  `/status`, `/coverage` and `/metrics` need `Authorization: Bearer
  <token>`; `/healthz`, `/readyz` and `/keyset` stay open. Without it the
  port is as open as before, and startup and `pquantproxy check` now warn
  when it is not on a loopback address. Helm: `admin.tokenSecret`. The
  commands that read a guard's admin port take the token from
  `PQUANTPROXY_ADMIN_TOKEN`.
- **Key sets and native JWKS are fetched over TLS 1.3 only.** TLS 1.2 used
  to be accepted. **This breaks a guard whose IdP serves its JWKS over
  TLS 1.2 only**: set `native.allow_tls12: true` for that IdP. A key set
  URL served by something other than a pquantproxy edge must offer TLS 1.3.
- **Tunnels limit connections and idle time.** `max_connections` (default
  1024) and `idle_timeout` (default 1h) are new. **A tunnel connection
  that is silent for an hour is now closed**; raise `idle_timeout` if your
  LDAP or RADIUS clients hold quiet connections longer than that.

### Fixed

- **A restart right after the first key fetch could find no cache.** The
  guard reported ready, and showed native keys as loaded, a moment before
  it wrote the disk cache. A guard that stopped in between then could not
  verify without the network. The cache is now written first.
- **`pquantproxy_upstream_errors_total` now counts.** The metric was
  listed in `/metrics` but never went up: upstream failures were counted in
  a Go `expvar` variable that no endpoint served. Each request that no
  upstream target of a route could answer is now counted. If you alert on
  this metric, expect it to start reporting.
- **Egress signs different tokens at the same time.** An egress route made
  one countersignature at a time, so a slow signing key held up every
  request on the route, each for up to the 2 s signing timeout. Now only
  requests with the same token wait for each other, and they share one
  signature. Measured with 5 ms per signature (a remote key) and many
  callers that each send a new token: about 135 requests per second
  before, about 26,000 after. With a local key: about 2,900 before, about
  27,500 after (14 cores).

### Added

- **Tunnel metric `pquantproxy_tunnel_connections_total`.** It counts
  tunnel connections by `tunnel` and `result`: `ok`, `handshake_failed`,
  `upstream_failed`, `over_limit` and `idle_closed`. Tunnels had no
  metrics in `/metrics` before.

### Changed

- **Envoy Gateway is tested in CI.** The nightly Kubernetes test now also
  installs Envoy Gateway 1.10.0 and sends tokens through it: countersigned
  tokens get 200, unsigned tokens 401. Form logins through Envoy Gateway
  are still documented, not tested with traffic.

## [0.3.0] - 2026-12-08

The first public release of pquantproxy: one post-quantum login policy
across every identity provider you run, and the evidence to prove it is
enforced.

### Added

- **IdP registry and policy rules.** One config lists every identity
  provider (`idps`) and how each is trusted: countersigned by a pquantproxy edge,
  or signing ML-DSA tokens itself (`native`). `policy` rules set `monitor`,
  `enforce` or `off` by IdP, protocol, route and path.
- **Decision log.** Every allow, deny and monitor pass is written as one
  JSON line with a reason code, with rotation and optional keyed hashes of
  subjects.
- **Evidence report.** `pquantproxy report` turns decision logs into a Markdown,
  HTML or JSON report: coverage per IdP and route, blocked and monitored
  logins, the policy in force and where the signing keys live.
- **Gateway front doors.** The guard answers Envoy `ext_authz` over gRPC
  and HTTP forward-auth (NGINX `auth_request`, Traefik `forwardAuth`, Caddy
  `forward_auth`), next to the inline reverse proxy.
- **Native post-quantum tokens.** A guard can verify ML-DSA access tokens
  from an identity provider that already signs them, using its JWKS.
- **Signed key sets.** An edge can publish its public keys as a key set
  signed by an SLH-DSA root, so guards pick up rotations without copying
  folders.
- **Key storage.** Signing keys can live in AWS KMS, Vault Transit
  (Enterprise), Vault KV or OpenBao, or local files for trials.
- **Operator commands.** `pquantproxy init edge|guard|egress|quickstart`,
  `check` (plain-words explanation of a config), `scan` (what an endpoint
  supports today), `coverage` (live, from the admin port), `enforce` and
  `monitor` (switch a route or rule without a restart), `keys`
  (`generate`, `rotate`, `list`, `export-public`, `verify`, `copy`) and
  `config` (`print-defaults`, `schema`).
- **High availability.** Last good key sets cached on disk, graceful drain
  on shutdown, health checks per upstream, and a tested failure table.
- **Prometheus metrics** at `/metrics` (`pquantproxy_*`), with alert rules and
  dashboards.
- **Helm chart** (`charts/pquantproxy`) for edges and guards, with Istio and
  Envoy Gateway policies, a PodDisruptionBudget, NetworkPolicy and a
  PrometheusRule.
- **Integration tests** against Keycloak, Envoy, NGINX and Traefik in
  Docker, and a nightly Kubernetes test with kind, Istio and the chart.
- **Documentation site** (`site/`) with a tested quickstart, per-IdP and
  per-gateway guides, and generated config, CLI and metrics references.
- **Ready-to-copy configs** in `deploy/` for each gateway and systemd,
  identical to what `pquantproxy init guard` writes.
- **FIPS 140-3 build** (`pquantproxy-fips`, Linux) using Go's FIPS module.
- **Sidecars in the Helm chart.** `sidecar.enabled` runs a guard in an
  app's own pod, for apps with no mesh or gateway; `edgeSidecar.enabled`
  runs an edge in the pod of an IdP you host (Keycloak, Authentik). See
  [Sidecars: guard and edge](site/content/docs/kubernetes/sidecar.md).
- **Okta and Auth0 demo.** `deploy/compose/hosted-idps` runs an Okta-style
  and an Auth0-style tenant, an edge in front of each and a guard, and walks
  through today's risk, monitor mode and enforcing one IdP. It can also run
  against real developer tenants (`make hosted-idps-real`). See
  [Demo: Okta and Auth0](site/content/docs/quickstart/hosted-idps.md).
- **Client names for every IdP.** The guard names a client by `azp`,
  `client_id`, Okta's `cid`, then the audience, in coverage, metrics, the
  decision log and `client_id` policy rules.
- **OpenBao Transit signing.** `signer.type: vault-transit` works with
  OpenBao's ML-DSA Transit keys (`mldsa-44`, `mldsa-65`, `mldsa-87`) as
  well as Vault Enterprise's `ml-dsa` keys, so the private key can stay in
  an open-source server.
- **authentik SAML logins in every form.** When an authentik login flow
  has an interactive step, such as consent, authentik's login page gets the
  SAML response as JSON from its flow API and builds the form itself. The
  edge countersigns that JSON as well as HTML login pages.
- **Tests against the real software.** The integration suite runs
  Keycloak (OIDC and SAML), authentik (OIDC and SAML, with and without a
  consent step), Authelia, Vault and OpenBao in containers, and checks that
  guards accept countersigned logins and refuse the originals. The README
  and docs say for each IdP and key store whether CI tests it against the
  real software, against a simulation of the vendor's API, or whether it
  is not yet verified.

### Security

- **SAML fields are checked wherever a framework may read them.** The
  guard used to check only urlencoded POST bodies that Go could parse. A
  forged `SAMLResponse` sent as multipart, in the query string, with
  another HTTP method or letter case, or with a malformed escape or a `;`
  in the form, reached the app unchecked in enforce mode. Now any protected
  field the guard cannot verify counts as a login with no post-quantum
  signature. Form and multipart bodies too large to check get 413 in
  enforce mode; give upload-only routes `form_fields: []`.
- Edge token paths match Keycloak's `/realms/<realm>/...` and Entra's
  `/<tenant>/...` token endpoints, so those responses are countersigned.
- **Rules that cannot block a forged login are caught.** `pquantproxy check`
  and the evidence report warn when an IdP has no `issuers` or
  `saml_entity_ids` (its unsigned tokens count as IdP `unknown`, so no rule
  for it blocks them) or when a route's own `mode` hides a policy rule.
  `pquantproxy enforce` refuses such a change, and refuses `-idp` while
  tokens that matched no IdP pass on the same routes.
- `pquantproxy init edge` needs `-issuer` or `-saml-entity-id` and writes them
  into the trust bundle. `init guard` puts the starting mode in
  `policy.default` instead of on the route, so `enforce -idp` takes effect,
  and writes decisions to a file (`-decision-log`). A test follows the
  README's rollout and checks that a forged token ends up blocked.
- **Forged SAML logins are blocked too.** `init edge` sets
  `saml_entity_ids` to the `-issuer` value unless `-saml-entity-id` is
  given, and the edge logs a warning when it countersigns a token or SAML
  login whose issuer the IdP does not list.
- `pquantproxy enforce` refuses while any guard started less than 24 hours
  ago, since a guard forgets what it saw when it restarts. Decisions for
  IdP `unknown` record the token's unverified `issuer`, so you can see
  which IdP to add it to.
- `pquantproxy check` lists the policy rules in force on each route, instead
  of saying nothing is blocked when a rule for one IdP enforces.
- `enforce -helm-values` reads the chart's `guard.replicas` (and still
  `replicaCount`).
- Docs: the steps to take when a signing key is compromised, and the
  threat that a guard cut off from the key set URL keeps trusting a removed
  key.
- A guard using an expired key set now logs a warning, exports
  `pquantproxy_keyset_expires_in_seconds`, and the Helm chart's
  `PquantproxyKeysetExpiring` alert fires a day before expiry.
- Threat model, security policy and private vulnerability reporting
  (`SECURITY.md`).
- Releases are built reproducibly, with SPDX and CycloneDX SBOMs, signed
  checksums and images (cosign), and SLSA provenance.
- Every GitHub Action is pinned by commit SHA, and CI runs CodeQL,
  OpenSSF Scorecard, govulncheck, licence checks and nightly fuzzing.
- Not audited yet. See the threat model for what pquantproxy does and does not
  protect.

[Unreleased]: https://github.com/sullom101/pquantproxy/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/sullom101/pquantproxy/releases/tag/v0.3.0
