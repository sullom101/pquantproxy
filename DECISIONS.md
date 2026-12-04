# Decisions

Choices the plan left open, or places where the plan could not be followed as
written. Newest at the bottom. Each entry says what was decided and why.

## Phase 0

- **Source of PLAN.md.** The prompt pointed at a claude.ai project link that this
  session could not open. The same plan (with the same prompt text) was found in
  the owner's artifact "pqproxy implementation plan" and copied into PLAN.md.
- **Import path.** No `pq-auth-proxy.bundle` was available, so the zip import
  route from PLAN.md 0.2 was used: `git init`, commit "import v0.2".
- **v1 countersignature context string.** Renaming the module also renamed the
  v0.2 ML-DSA context string from `pq-auth-proxy/countersig/v1` to
  `pqproxy/countersig/v1`, so the acceptance grep finds no old name. The v1
  format is removed in Phase 2 anyway (guards reject `pqv1.` values), so no
  deployed v0.2 edge can rely on it.
- **Go toolchain.** `go 1.27` with `toolchain go1.27.4`, the newest 1.27.x patch
  installed and available when Phase 0 ran (PLAN 2.2 allows newer than 1.27.3).

### Task 0.2

- **Dev tools are pinned in `tools/versions.env`, not `tools/go.mod`.** PLAN 2.4
  allows either. One shared go.mod for golangci-lint, goreleaser, syft, cosign,
  helm, hugo and kind forces all of them onto one set of dependency versions,
  which breaks some of them. `scripts/install-tools.sh` runs
  `go install <module>@<exact version>` per tool, so each tool builds with its
  own go.mod and checksum-database-verified modules. Versions chosen were the
  newest stable release at least about a week old on 2026-12-04:
  golangci-lint v2.15.0, govulncheck v1.10.0, goreleaser v2.20.3 (v2.20.4 was
  released the same day), syft v1.57.2, cosign v3.1.6, helm v3.22.1,
  kubeconform v0.8.0, hugo v0.170.1 (v0.171.0 was 4 days old), htmltest v0.17.0,
  kind v0.33.0, actionlint v1.7.12, go-licenses v2.0.1, helm-docs v1.14.2
  (v1.15.x was 3-4 days old).
- **Make targets for later phases.** `vectors`, `helm-lint` and `docs-build` are
  part of `make check` from Phase 0 on. Until their phase adds the content
  (vectors: 2.6, chart: 10, site: 13) their scripts print that the content is
  not there yet and exit 0; once the folder exists, the script refuses to pass
  until it is updated. `integration`, `e2e` and `release-snapshot` (not part of
  `make check`) fail until their phase, so `make release-check` cannot pass early.
- **No lint exclusions.** `.golangci.yml` enables the linters from task 0.2 with
  no path or file exclusions. All 120 findings in the v0.2 code were fixed.
  Where a finding was a false positive, a single line carries
  `//nolint:<linter> // <reason>` (public certificate and public-key files
  written 0644; a CA path the operator passes to the demo client).
- **`IDP` in Go identifiers.** Go naming (revive `var-naming`) wants initialisms
  in one case, so Go code says `IDP` (for example `demo.IDP`, `Claims.IDP`)
  where PLAN shows `IdP`. User-facing text, config keys and docs still say
  "IdP" / `idp`.
- **Coverage scope.** `scripts/cover-check.sh` measures product code only:
  `cmd/demo-*`, `cmd/pqclient`, `internal/demo`, `test/` and `tools/` are
  excluded from the 70 % overall figure because they are demo programs and test
  helpers. The 85 % per-package rule applies to the packages PLAN 2.5 names, as
  soon as each exists.
- **Tests added in Phase 0** so `make check` passes on the imported code:
  `internal/pqtls` (policies and real handshakes), `internal/selfsigned`,
  `internal/keyring`, and `cmd/pqproxy` (the serve loop: admin endpoints,
  SIGHUP reload with a bad and a good file, SIGTERM drain order).

## Phase 1

- **YAML library.** `go.yaml.in/yaml/v3` v3.0.6 (the allowlisted module; v4.0.0
  exists but the allowlist names v3). JSON uses the standard library.
- **Strict decoding.** Files are decoded into generic values first and walked
  against the Go structs, so every unknown key and every value of the wrong
  kind is reported at once, in plain words, with a "did you mean" when a known
  key is at most two edits away. Only then is the data decoded into structs.
- **Secret-capable fields.** `${ENV_VAR}` is expanded only in
  `signer.vault.token_file` and `signer.aws_kms.role_arn` (a `role_arn` field
  was added to `aws_kms` for this). Anywhere else `${` is an error rather than
  being kept literally, so a typo can never silently point at a different key.
- **Fields added beyond the PLAN example**, all needed by later tasks and
  documented in the generated reference: `authz.grpc_tls`,
  `authz.max_in_flight` (Task 4.3), `countersigned_by.algorithms` (5.2),
  `countersigned_by.cache_dir`, `native.ca`, `native.cache_dir` (4.5, 5.3),
  `signer.vault.ca`, `signer.vault.auth.{mount,role_id,secret_id_file}` (6.x),
  `keyset.publish.root.transit` (5.3), `admin: off`.
- **Defaults not given in PLAN.** Routes are named `route-<n>` and rules
  `rule-<n>` when unnamed. A guard's `front` defaults to `authz` when `authz`
  is set and `listen` is not, otherwise `inline`. `trusted_proxies` defaults
  to loopback only. Egress upstream policy is `pq-only` (`cnsa2` with that
  profile).
- **Extra validation limits** (simplest safe values): `reload_interval` ≥ 1s,
  `keyset.publish.validity` ≥ 1h, edge `max_ttl` ≤ 24h,
  `authz.max_request_body` ≤ 1 MiB (the PLAN body limit), `decision_log.max_size`
  ≥ 1 MiB, IdP name `unknown` reserved (policy uses it for unregistered IdPs).
- **Migration.** The v0.2 reader lives on in `internal/config/v1` only for
  `pqproxy config migrate`; the v0.2 example files are kept as test data in
  `internal/config/testdata/v1`. A tenant's key folder becomes the IdP entry
  `migrated-1` for both its edges (the `idp` they name) and its guards (the
  public keys they trust). v0.2 guards enforced by default, so migrated guard
  routes get an explicit `mode`. Relative paths are rewritten relative to the
  output file's folder.
- **Temporary behaviour until later phases** (each removed in its phase):
  the guard mode is the route's mode, else a rule naming only that route,
  else the policy default, and `off` is treated as `monitor` (log, never
  block) until the policy engine (Phase 3); `front: authz` routes are
  validated but not served until Phase 4; IdPs with only `keyset_url` give the
  guard no keys until Phase 5; signer types other than `local` are refused
  with a plain message until Phase 6; `scan`, `coverage`, `report`,
  `enforce`, `monitor`, `root` and `keyset` print "not available in this
  build yet" and exit 1 until Phases 2, 5 and 7. The decision log is a simple
  synchronous JSON-lines writer of `policy_change` events until Task 3.4.
- **CLI conventions.** `-h` prints to standard output and exits 0. `pqkeygen`
  is gone: `pqproxy keys generate|rotate|list|export-public|verify` replace
  it, and `keys generate -tls DIR` replaces `pqkeygen -tls`. `pqproxy init`
  now writes `pqproxy.yaml` and copies trusted public keys into `trust/`.
  Single-route container mode keeps `PQPROXY_<FLAG>` variables; a flag given
  on the command line wins over the variable.
- **Admin.** Default address `127.0.0.1:9090` (PLAN) instead of v0.2's
  `127.0.0.1:9901`. `/debug/vars` (expvar) is no longer served; metrics are
  at `/metrics`. The v0.2 guard counters move to the metrics package with the
  guard refactor in Phase 4.
- **Reload limits.** A reload that adds, removes or moves `listen`, `admin`,
  `tls`, `tls.policy` or a tunnel is refused with "restart pqproxy to apply
  that change"; the running config stays.
- **Metric overflow.** When a metric reaches its series cap, the whole new
  label set is folded into one series whose labels are all `other`, so the
  output keeps a fixed label set.
