# Changelog

All notable changes to pqproxy are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and pqproxy uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Before 1.0, a
minor release (0.2 to 0.3) may break things; this file says what.

## [Unreleased]

## [0.3.0] - unreleased

pqproxy 0.3 is a breaking release: one post-quantum login policy across
every identity provider you run, and the evidence to prove it is enforced.
Read [Upgrade from 0.2 to 0.3](site/content/docs/operations/upgrade-0.2-to-0.3.md)
before you upgrade.

### Added

- **IdP registry and policy rules.** One config lists every identity
  provider (`idps`) and how each is trusted: countersigned by a pqproxy edge,
  or signing ML-DSA tokens itself (`native`). `policy` rules set `monitor`,
  `enforce` or `off` by IdP, protocol, route and path.
- **Decision log.** Every allow, deny and monitor pass is written as one
  JSON line with a reason code, with rotation and optional keyed hashes of
  subjects.
- **Evidence report.** `pqproxy report` turns decision logs into a Markdown,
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
- **Operator commands.** `pqproxy init edge|guard|egress|quickstart`,
  `check` (plain-words explanation of a config), `scan` (what an endpoint
  supports today), `coverage` (live, from the admin port), `enforce` and
  `monitor` (switch a route or rule without a restart), `keys`
  (`generate`, `rotate`, `list`, `export-public`, `verify`, `copy`) and
  `config migrate`.
- **High availability.** Last good key sets cached on disk, graceful drain
  on shutdown, health checks per upstream, and a tested failure table.
- **Prometheus metrics** at `/metrics` (`pqproxy_*`), with alert rules and
  dashboards.
- **Helm chart** (`charts/pqproxy`) for edges and guards, with Istio and
  Envoy Gateway policies, a PodDisruptionBudget, NetworkPolicy and a
  PrometheusRule.
- **Integration tests** against Keycloak, Envoy, NGINX and Traefik in
  Docker, and a nightly Kubernetes test with kind, Istio and the chart.
- **Documentation site** (`site/`) with a tested quickstart, per-IdP and
  per-gateway guides, and generated config, CLI and metrics references.
- **Ready-to-copy configs** in `deploy/` for each gateway and systemd,
  identical to what `pqproxy init guard` writes.
- **FIPS 140-3 build** (`pqproxy-fips`, Linux) using Go's FIPS module.

### Changed

- **Countersignature format version 2.** A compact JWS with
  `typ: pqcs+jwt` and `v: 2`; wrapped tokens start with `pqw2.` instead of
  `pqv1.`. Guards read only version 2: upgrade in the order in the upgrade
  guide.
- **Config format version 2.** YAML or JSON with `version: 2`. A 0.2 file
  does not start; `pqproxy config migrate` converts it.
- **One tenant per process.** Run one process per tenant;
  `config migrate -tenant NAME` splits an old file.
- **Admin address** defaults to `127.0.0.1:9090` (was `127.0.0.1:9901`).
- **Guard `mode: off`** is a real mode (not checked) instead of monitor.
- **Setup** uses `pqproxy init edge|guard|egress` instead of
  `pqproxy init -idp/-app/-client`.

### Removed

- **Tenants** inside one config file.
- **`pqkeygen`.** Use `pqproxy keys generate` (and `keys generate -tls`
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
- Not audited yet. See the threat model for what pqproxy does and does not
  protect.

### Upgrade steps

1. Convert each config: `pqproxy config migrate -in pqproxy.json -out pqproxy.yaml`,
   then `pqproxy check -config pqproxy.yaml`.
2. Put every guard in monitor mode.
3. Upgrade guards, then edges.
4. Watch `pqproxy coverage` until monitor passes stay at 0, then
   `pqproxy enforce`.
5. Replace `pqkeygen` in scripts and point scrapers at `/metrics`.

The upgrade guide has the details and how to roll back.

## [0.2.0]

The imported starting point: edge, guard and egress roles, hybrid ML-KEM
TLS, ML-DSA countersignatures (format version 1) and `pqkeygen`.

[Unreleased]: https://github.com/sullom101/pqproxy/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/sullom101/pqproxy/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/sullom101/pqproxy/releases/tag/v0.2.0
