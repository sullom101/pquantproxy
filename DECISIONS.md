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
