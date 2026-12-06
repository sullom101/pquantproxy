# Changelog

All notable changes to pquantproxy are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and pquantproxy uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Before 1.0, a
minor release (0.2 to 0.3) may break things; this file says what.

## [Unreleased]

### Added

- **Guard as a sidecar in the Helm chart.** `sidecar.enabled` renders the
  guard config for a second container in an app's own pod, for apps with
  no mesh or gateway. See [Sidecars: guard and edge](site/content/docs/kubernetes/sidecar.md).
- **Okta and Auth0 demo.** `deploy/compose/hosted-idps` runs an Okta-style
  and an Auth0-style tenant, an edge in front of each and a guard, and walks
  through today's risk, monitor mode and enforcing one IdP. It can also run
  against real developer tenants (`make hosted-idps-real`). See
  [Demo: Okta and Auth0](site/content/docs/quickstart/hosted-idps.md).

### Fixed

- **Okta clients are named by `cid`.** Okta access tokens carry the client
  ID in `cid`, not `azp` or `client_id`, so the guard named every Okta client
  by the shared audience (`api://default`) in coverage, metrics, the
  decision log and `client_id` policy rules. It now reads `cid` before
  falling back to the audience.
- **Edge as a sidecar in the Helm chart.** `edgeSidecar.enabled` renders the
  edge config for a container in the pod of an IdP you host (Keycloak,
  Authentik). See [Sidecars: guard and edge](site/content/docs/kubernetes/sidecar.md).

## [0.3.0] - unreleased

pquantproxy 0.3 is a breaking release: one post-quantum login policy across
every identity provider you run, and the evidence to prove it is enforced.
Read [Upgrade from 0.2 to 0.3](site/content/docs/operations/upgrade-0.2-to-0.3.md)
before you upgrade.

The project is now called pquantproxy: the command, Go module, Helm chart,
container image, metrics (`pquantproxy_*`), config folder
(`/etc/pquantproxy`) and key-set URL (`/.well-known/pquantproxy/keyset`)
all use the new name.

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
  `config migrate`.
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

### Changed

- **Countersignature format version 2.** A compact JWS with
  `typ: pqcs+jwt` and `v: 2`; wrapped tokens start with `pqw2.` instead of
  `pqv1.`. Guards read only version 2: upgrade in the order in the upgrade
  guide.
- **Config format version 2.** YAML or JSON with `version: 2`. A 0.2 file
  does not start; `pquantproxy config migrate` converts it.
- **One tenant per process.** Run one process per tenant;
  `config migrate -tenant NAME` splits an old file.
- **Admin address** defaults to `127.0.0.1:9090` (was `127.0.0.1:9901`).
- **Guard `mode: off`** is a real mode (not checked) instead of monitor.
- **Setup** uses `pquantproxy init edge|guard|egress` instead of
  `pquantproxy init -idp/-app/-client`.

### Removed

- **Tenants** inside one config file.
- **`pqkeygen`.** Use `pquantproxy keys generate` (and `keys generate -tls`
  for test certificates).
- **JSON metrics** at `/debug/vars` (`pq_*` counters). Use `/metrics`.
- **Countersignature version 1** (`pqv1.` values).

### Security

- Edge token paths now match Keycloak's `/realms/<realm>/...` and Entra's
  `/<tenant>/...` token endpoints. Before this, those responses could go out
  without a countersignature, so guards in enforce mode blocked them.
- Threat model, security policy and private vulnerability reporting
  (`SECURITY.md`).
- Releases are built reproducibly, with SPDX and CycloneDX SBOMs, signed
  checksums and images (cosign), and SLSA provenance.
- Every GitHub Action is pinned by commit SHA, and CI runs CodeQL,
  OpenSSF Scorecard, govulncheck, licence checks and nightly fuzzing.
- Not audited yet. See the threat model for what pquantproxy does and does not
  protect.

### Upgrade steps

1. Convert each config: `pquantproxy config migrate -in pquantproxy.json -out pquantproxy.yaml`,
   then `pquantproxy check -config pquantproxy.yaml`.
2. Put every guard in monitor mode.
3. Upgrade guards, then edges.
4. Watch `pquantproxy coverage` until monitor passes stay at 0, then
   `pquantproxy enforce`.
5. Replace `pqkeygen` in scripts and point scrapers at `/metrics`.

The upgrade guide has the details and how to roll back.

## [0.2.0]

The imported starting point: edge, guard and egress roles, hybrid ML-KEM
TLS, ML-DSA countersignatures (format version 1) and `pqkeygen`.

[Unreleased]: https://github.com/sullom101/pquantproxy/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/sullom101/pquantproxy/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/sullom101/pquantproxy/releases/tag/v0.2.0
