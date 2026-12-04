# pqproxy open-source implementation plan

**One post-quantum login policy across every identity provider you run, and the evidence to prove it is enforced.**

Version 1.0 of the plan · 4 December 2026 · target release: `pqproxy v0.3.0` (first public open-source release)

Source: the owner's "pqproxy implementation plan" artifact (https://claude.ai/artifact/CJFqougBwdivXDNUsvkg1L), copied here as Phase 0 asks.

This plan is written to be handed to Claude Code (or any engineer) with no other context. It says what to build, in what order, in which files, and how to prove each step works. Follow it top to bottom.

---

## 0. How to use this plan

### 0.1 The prompt to paste into Claude Code

Put this file in the repository root as `PLAN.md`, then start Claude Code in that folder and paste:

```text
Read PLAN.md completely before you change anything. Implement it phase by phase,
task by task, in the order written. Rules:

1. Do every task. Do not skip, merge or reorder phases. If a task turns out to be
   impossible as written, implement the closest safe alternative, record why in
   DECISIONS.md, and continue.
2. After each task, run the task's acceptance commands. Do not start the next task
   until they pass. After each phase, run `make check` (and `make integration` from
   Phase 9 on) and commit locally with the message "phase N: <title>".
3. Never push, never add a git remote, never open pull requests, never publish
   images or releases. Everything stays on this machine.
4. Never weaken, skip or delete a test to make it pass. Never disable a linter rule
   for a whole file. Never commit secrets: test credentials must be obviously fake
   and live only under test/ or deploy/compose/.
5. Use only the Go dependencies on the allowlist in PLAN.md section 2.4. Pin every
   tool, image and GitHub Action to an exact version (actions by commit SHA).
6. Write all user-facing text (CLI output, errors, docs) in plain words for
   engineers who are not security specialists, following PLAN.md section 2.6.
7. Keep PROGRESS.md updated: one line per finished task with the date and the
   command that proved it.
8. When a decision is not specified in PLAN.md, choose the simplest secure option,
   write it in DECISIONS.md, and keep going. Do not stop to ask.
```

### 0.2 What you start from

The existing code is the `pq-auth-proxy` repository (Go 1.27, standard library only, about 4,300 lines). Get it from the project files as either:

- `pq-auth-proxy.bundle` (preferred, keeps history): `git clone pq-auth-proxy.bundle pqproxy`
- `pq-auth-proxy.zip`: unzip, then `git init && git add -A && git commit -m "import v0.2"`

What already exists and works:

| Area | Where | State |
| --- | --- | --- |
| Hybrid ML-KEM TLS 1.3 listener and dialer, policies `pq-only`, `cnsa2`, `pq-preferred` | `internal/pqtls` | Keep |
| ML-DSA countersignature, format `pqv1.<kid>.<exp>...`, wrapped and detached | `internal/countersign` | Replace with v2 format (Phase 2) |
| Key ring: seed files on disk, `active` file, public export | `internal/keyring` | Replace with `internal/keys` (Phase 2) |
| Edge (signs token responses and SAML/WS-Fed POST forms), guard (verifies, inline reverse proxy), egress (signs outbound bearer tokens, SCIM) | `internal/proxy` | Refactor (Phases 3 to 5) |
| Upstream pool with health checks, failover and safe retries | `internal/upstream` | Keep |
| TCP tunnels (LDAP, RADIUS/TCP, Kerberos/TCP) | `internal/tunnel` | Keep |
| JSON config, multi-tenant, hot reload, SIGHUP | `internal/config`, `cmd/pqproxy/main.go` | Replace with config v2 (Phase 1) |
| `pqproxy init`, `pqproxy check`, `pqkeygen` | `cmd/pqproxy`, `cmd/pqkeygen` | Rework (Phase 7) |
| Demo IdP, demo API, demo client, `scripts/demo.sh`, docker compose demo | `cmd/demo-*`, `cmd/pqclient`, `internal/demo` | Keep and extend |
| expvar metrics, `/healthz`, `/readyz`, `/status` | `internal/proxy`, `cmd/pqproxy` | Replace metrics with Prometheus (Phase 1) |
| CI: gofmt, vet, `go test -race`, demo | `.github/workflows/ci.yml` | Replace (Phase 12) |

### 0.3 What "done" means

The whole plan is done when every item in section 16, Definition of done, is true on a clean clone, with one command: `make release-check`.

---

## 1. Product summary

### 1.1 Positioning

pqproxy is the **enforcement point, policy and audit evidence for post-quantum logins across mixed identity providers**.

Most companies run several IdPs: Okta or Entra for staff, Auth0 or Cognito for customers, a partner's SAML IdP, an old Keycloak, and SCIM jobs between them. Each will adopt ML-DSA signing on its own schedule, and some never will. Customers, auditors and the CNSA 2.0 vendor questionnaire are asking now which logins are post-quantum protected and how you know. pqproxy answers with three things:

1. **Enforce.** APIs behind a pqproxy guard accept a login (OIDC/OAuth token, SAML or WS-Federation response, SCIM call) only if it carries a valid post-quantum signature, either a pqproxy countersignature or a native ML-DSA token from the IdP.
2. **Policy per IdP, per route, per protocol.** For example: enforce for Okta, monitor a partner's SAML, enforce SCIM everywhere. Change it without a restart.
3. **Evidence.** Every decision goes to a decision log and to metrics. `pqproxy report` turns them into a dated evidence report that maps coverage to the questions buyers and auditors ask.

### 1.2 Who it is for (drives priorities and docs)

1. Vendors selling to US federal, defense or allied government buyers who must answer CNSA 2.0 questions in 2027.
2. Fintech and health platforms with several IdPs that cannot all move at once.
3. Platform teams on Envoy or Istio, for whom an ext_authz service is a low-risk drop-in.

The main objection is "signatures can wait, they can't be harvested". The docs answer it (Phase 13) with: compliance deadlines, long-lived artifacts (SAML assertions kept for audit, SCIM tokens, refresh flows), crypto agility, and the fact that enforcement takes months to roll out safely, so it has to start before it is urgent.

### 1.3 Architecture (v0.3)

```
                         hybrid ML-KEM TLS (terminated by Envoy/Istio/NGINX/Traefik, or by pqproxy on VMs)
 Clients ──login──▶ pqproxy EDGE ──same host/pod──▶ any IdP (Keycloak, Entra, Okta, ADFS, ...)
    │                 │  countersigns token responses + SAML/WS-Fed POST forms
    │                 │  signs with KMS / Vault / local key
    │                 └─ publishes key set, signed by an offline SLH-DSA root
    │
    └──API call──▶ Envoy / Istio / NGINX / Traefik ──▶ your APIs (unchanged)
                      │  ext_authz gRPC  or  HTTP forward-auth
                      ▼
                   pqproxy GUARD ×3 (stateless)
                      ├─ verifies countersignature or native ML-DSA JWT (RFC 9964)
                      ├─ evaluates policy (per IdP / route / protocol / client)
                      ├─ allow + swap in original token, or deny with a plain reason
                      └─ writes decision log + metrics → pqproxy coverage / pqproxy report
 Legacy client ──loopback──▶ pqproxy EGRESS ──PQ TLS──▶ guard ──▶ SCIM server
```

Roles (unchanged names, new capabilities):

| Role | Runs | Does |
| --- | --- | --- |
| `edge` | Inline, in front of an IdP | Countersigns what the IdP issues. Publishes the signed key set. |
| `guard` | ext_authz gRPC, HTTP forward-auth, or inline reverse proxy | Verifies, applies policy, logs decisions. |
| `egress` | Inline, beside a client that calls out | Signs outbound bearer tokens (SCIM), dials over PQ TLS. |
| `tunnel` | Inline | PQ TLS for TCP protocols. No signatures. |

### 1.4 Goals and non-goals for this release

Goals (all must ship):

- Guard as Envoy ext_authz (gRPC v3) and HTTP forward-auth (NGINX `auth_request`, Traefik `ForwardAuth`, Caddy `forward_auth`), plus the existing inline mode for VMs.
- Policy engine with an IdP registry and per-IdP, per-route, per-protocol, per-client rules; `monitor`, `enforce`, `off`.
- Native ML-DSA JWT verification (RFC 9964) side by side with countersignatures.
- Countersignature v2 as a detached JWS over SHA-384 of the token.
- Signed key sets with an SLH-DSA root, last-known-good cache, rollback protection.
- SLH-DSA as an opt-in countersignature algorithm for back-channel routes (SCIM, service-to-service), as the lattice break-glass.
- Signer backends: local file, AWS KMS (ML-DSA), HashiCorp Vault Transit (ML-DSA, Enterprise) and Vault KV (seed stored in Vault, any edition).
- Decision log, Prometheus metrics, `pqproxy coverage` (live) and `pqproxy report` (evidence document).
- `pqproxy scan`: identity-focused PQ readiness scan with CycloneDX CBOM output.
- High availability: stateless guards, fail-open only in monitor, graceful shutdown, tested failure table.
- Real IdP integration tests: Keycloak (OIDC and SAML) in docker compose, plus Envoy, NGINX, Traefik and Vault.
- Security program: threat model, SECURITY.md, fuzzing, NIST ACVP and Wycheproof vectors, signed releases, SBOM, SLSA provenance, reproducible builds.
- Helm chart, docs site, CI workflows, launch-ready README.

Non-goals (do not build; list them in `docs/roadmap.md`):

- Managed multi-tenant SaaS mode. Remove `tenants` from the config (migration explains).
- Kubernetes operator and CRDs. The Helm chart renders the Istio and Envoy Gateway policies instead.
- PKCS#11 HSM signer (needs cgo). Leave the `Signer` interface ready for it.
- Composite (hybrid ML-DSA + ECDSA) JWTs, PQ JWT-SVIDs, Nginx/Traefik native plugins, Wasm filters, GCP/Azure KMS. Track only.
- Verification SDKs in other languages. Ship the Go package `pkg/verify` and the shared test vectors only.

---

## 2. Ground rules for the implementation

### 2.1 Naming

- Product and binary: `pqproxy`. Go module: `github.com/sullom101/pqproxy`. Rename the module in Phase 0.
- Container image name: `ghcr.io/sullom101/pqproxy` (used in configs and charts; never pushed in this plan).
- Helm chart: `pqproxy`. Metric prefix: `pqproxy_`. HTTP headers: `PQ-Countersig`, `PQ-Verified-KID`, `PQ-Verified-By`, `PQ-IdP`. Form field: `PQCountersig`.

### 2.2 Go version and build

- `go 1.27` in `go.mod`, `toolchain go1.27.3` (or the newest 1.27.x patch available; record it in DECISIONS.md).
- All binaries build with `CGO_ENABLED=0 -trimpath`. Static, distroless image.
- `crypto/mldsa`, `crypto/mlkem`, `crypto/tls`, `crypto/sha3` come from the standard library.
- A FIPS build target uses `GOFIPS140=v1.26.0` (Go Cryptographic Module that includes ML-DSA). Docs must not claim FIPS 140-3 validation unless the module's CMVP status is confirmed at implementation time; record what was checked in DECISIONS.md.

### 2.3 Repository layout (final)

```
pqproxy/
├── cmd/
│   ├── pqproxy/                 # the one product binary: run + all subcommands
│   ├── demo-idp/                # demo RSA-only IdP; new flag -native-alg ML-DSA-65
│   ├── demo-api/                # demo RSA-only app
│   └── pqclient/                # demo client used by scripts/demo.sh
├── internal/
│   ├── config/                  # v2 schema, YAML/JSON load, defaults, validation, migrate from v1
│   ├── cli/                     # subcommand dispatcher, shared output helpers (plain-words rules)
│   ├── pqtls/                   # kept as is, plus group-name helpers
│   ├── jose/                    # minimal JWS compact + JWK (AKP, RSA/EC public only for scan)
│   ├── slhdsa/                  # thin wrapper over the chosen SLH-DSA implementation
│   ├── keys/                    # Signer/Verifier interfaces, KeyID rules, algorithm registry
│   │   ├── local/               # seed files on disk
│   │   ├── awskms/              # AWS KMS ML-DSA
│   │   ├── vaulttransit/        # Vault Transit ml-dsa / slh-dsa keys (Enterprise)
│   │   └── vaultkv/             # seed in Vault KV v2, signing in process
│   ├── countersign/             # v2 format: detached JWS over SHA-384(token), wrapped form
│   ├── keyset/                  # signed key-set document, publisher, fetcher, disk cache
│   ├── native/                  # native ML-DSA JWT verification, OIDC discovery + JWKS cache
│   ├── policy/                  # IdP registry, rules, decision engine
│   ├── decision/                # Decision type, reasons, decision log writer
│   ├── authz/
│   │   ├── extauthz/            # Envoy ext_authz gRPC v3 server
│   │   └── forward/             # HTTP forward-auth handler
│   ├── proxy/                   # inline edge, guard, egress handlers (use policy + countersign)
│   ├── saml/                    # find/inject/strip form fields; read Issuer from SAMLResponse
│   ├── upstream/                # kept
│   ├── tunnel/                  # kept
│   ├── metrics/                 # Prometheus text exposition, no external deps
│   ├── coverage/                # live aggregation for /coverage and `pqproxy coverage`
│   ├── report/                  # evidence report from decision logs
│   ├── scan/                    # identity PQ readiness scan
│   ├── cbom/                    # CycloneDX 1.6 CBOM writer
│   ├── runtime/                 # process wiring: listeners, reload, drain, admin server
│   ├── selfsigned/              # kept (test certificates for init)
│   └── demo/                    # kept
├── pkg/
│   └── verify/                  # public Go package: verify a v2 countersignature in-process
├── charts/pqproxy/              # Helm chart
├── deploy/
│   ├── compose/                 # docker compose stacks for quickstart and integration tests
│   ├── envoy/ istio/ envoy-gateway/ nginx/ traefik/ caddy/ systemd/   # copy-paste examples
├── test/
│   ├── vectors/                 # NIST ACVP + Wycheproof subsets, pqproxy wire-format vectors
│   ├── integration/             # //go:build integration  (docker compose)
│   ├── e2e/                     # //go:build e2e          (kind + Helm + Istio)
│   └── apps/                    # echo-api, saml-sp test apps (built into the test image)
├── site/                        # Hugo docs site (content/docs is the single source of docs)
├── scripts/                     # demo.sh, fetch-vectors.sh, repro-check.sh, release-local.sh
├── tools/                       # separate go.mod pinning dev tools
├── .github/                     # workflows, dependabot, issue/PR templates, CODEOWNERS
├── Makefile  .goreleaser.yaml  .golangci.yml  Dockerfile  Dockerfile.test
├── README.md  SECURITY.md  CONTRIBUTING.md  CODE_OF_CONDUCT.md  GOVERNANCE.md
├── CHANGELOG.md  DECISIONS.md  PROGRESS.md  LICENSE (Apache-2.0)  NOTICE
```

### 2.4 Dependency allowlist

The core stays close to the standard library. Only these modules may appear in `go.mod` (any version current at implementation time, pinned, recorded in DECISIONS.md). Anything else needs a written justification in DECISIONS.md and must be replaceable.

| Module | Why |
| --- | --- |
| `google.golang.org/grpc`, `google.golang.org/protobuf` | ext_authz gRPC server |
| `github.com/envoyproxy/go-control-plane/envoy` | ext_authz v3 generated types only |
| `github.com/aws/aws-sdk-go-v2/config`, `.../service/kms` | AWS KMS signer, standard credential chain (IRSA, env, IMDSv2) |
| `go.yaml.in/yaml/v3` (or `sigs.k8s.io/yaml`) | YAML config |
| `github.com/cloudflare/circl` | SLH-DSA (`sign/slhdsa`), only if the standard library still has no SLH-DSA. Verify the package exists at the pinned version and passes the ACVP vectors in Phase 2. If it doesn't, implement `internal/slhdsa` for SLH-DSA-SHAKE-128s and SLH-DSA-SHAKE-256s from FIPS 205 using `crypto/sha3`, and validate it against ACVP vectors. |

Vault is called over its HTTP API with `net/http` (no Vault SDK). Prometheus exposition is written in-house (no client_golang). Dev tools (golangci-lint, govulncheck, goreleaser, syft, cosign, helm, kubeconform, hugo, htmltest, kind) are pinned in `tools/go.mod` or `tools/versions.env` and installed into `./bin` by `make tools`; they never enter the main `go.mod`.

### 2.5 Engineering rules

- Every package has a doc comment that says what it does and what it trusts.
- No network calls on the request path of the guard except one bounded, single-flight JWKS refresh on an unknown native `kid` (Phase 4).
- Parsers enforce size limits before parsing: header values ≤ 16 KiB, form bodies ≤ 1 MiB, key sets ≤ 1 MiB, JWKS ≤ 256 KiB.
- Constant-time comparison (`crypto/subtle`) for hashes and secrets.
- Signature checks happen before expiry checks (keeps the v0.2 rule: a forgery never reports "expired").
- Clock skew allowance: 60 s, configurable, max 5 min.
- Errors that reach users name the field, the problem, and the fix.
- Tests: table-driven; every reason code has at least one test; `go test -race` clean; coverage ≥ 85 % for `countersign`, `jose`, `keyset`, `policy`, `native`, `authz/...`, `decision`; ≥ 70 % overall.

### 2.6 Plain-words rules for all user-facing text

1. Say what happens to traffic, not which algorithm runs. "Logins from `mobile-app` would be blocked: no post-quantum signature" not "ML-DSA verification failed".
2. Every warning or error ends with a fix the user can paste.
3. No algorithm choices for normal users. Defaults: ML-DSA-65 for signing, hybrid ML-KEM TLS only, SLH-DSA-SHAKE-256s root. One switch: `profile: cnsa2` (ML-DSA-87, ML-KEM-1024 groups only).
4. Words used everywhere: edge, guard, egress, countersignature, native token, IdP, route, monitor, enforce, coverage, evidence. Keep the glossary in `site/content/docs/glossary.md`.

---

## Phase 0. Repository setup

### Task 0.1 Import, rename, baseline

- Clone or unzip as in 0.2. Rename module to `github.com/sullom101/pqproxy` across all imports.
- Delete nothing yet. Add `PLAN.md` (this file), empty `DECISIONS.md`, `PROGRESS.md`.
- Add `NOTICE` (Apache-2.0 attribution) and keep `LICENSE`.

Acceptance:

```sh
go build ./... && go test -race ./... && ./scripts/demo.sh
grep -r "pq-auth-proxy" --include=*.go . | wc -l    # 0
```

### Task 0.2 Makefile and tools

Create `Makefile` with these targets (each must work on Linux and macOS):

| Target | Does |
| --- | --- |
| `tools` | Installs pinned dev tools into `./bin` |
| `build` | Builds all binaries into `./dist/bin` |
| `test` | `go test -race -count=1 ./...` |
| `lint` | gofmt check, `go vet`, golangci-lint (config in `.golangci.yml`: govet, staticcheck, errcheck, gosec, revive, ineffassign, unused, bodyclose, noctx, errorlint, gocritic) |
| `vuln` | govulncheck |
| `fuzz-smoke` | Every fuzz target for 20 s |
| `fuzz` | Every fuzz target for `FUZZTIME` (default 10m) |
| `vectors` | Runs ACVP/Wycheproof vector tests |
| `cover` | Coverage report and per-package threshold check (`scripts/cover-check.sh`) |
| `check` | `lint vuln test vectors fuzz-smoke cover helm-lint docs-build` |
| `integration` | Builds `Dockerfile.test`, starts `deploy/compose/integration`, runs `go test -tags integration ./test/integration/...`, always tears down |
| `e2e` | kind + Istio + Helm end-to-end (`test/e2e`) |
| `image` | Builds the local image `pqproxy:dev` |
| `helm-lint` | `helm lint`, `helm template` × values matrix, `kubeconform -strict` |
| `docs-serve`, `docs-build` | Hugo serve / build + htmltest |
| `release-snapshot` | goreleaser snapshot + local signing + SBOM (Phase 11) |
| `repro-check` | Builds twice in clean dirs and compares hashes |
| `ci` | Everything CI runs on a pull request, locally |
| `release-check` | `ci integration e2e release-snapshot repro-check` (the definition-of-done gate) |

Acceptance: `make tools build test lint` passes.

---

## Phase 1. Foundation: config v2, CLI, metrics, runtime

### Task 1.1 Config v2 schema

Replace `internal/config` with v2. YAML or JSON (by extension; `.yaml`, `.yml`, `.json`). Strict decoding: unknown fields are errors with a "did you mean" suggestion (Levenshtein ≤ 2 against known keys). Relative paths resolve against the config file's folder. `${ENV_VAR}` expansion is allowed only in fields marked secret-capable (Vault token path, AWS role ARN) and never for paths of keys.

Full schema (document every field in `site/content/docs/reference/config.md`, generated from struct tags by `go run ./internal/config/gen-docs`):

```yaml
version: 2                       # required
profile: default                 # default | cnsa2
admin: 127.0.0.1:9090            # /healthz /readyz /status /metrics /coverage /keyset (edge)
drain_delay: 5s
reload_interval: 30s
clock_skew: 60s

# Inline listener (VMs, edge, egress, inline guard). Omit when only authz is used.
listen: ":8443"
tls:
  policy: pq-only                # pq-only | cnsa2 | pq-preferred
  certificates:                  # first match by SNI; first entry is default
    - { hosts: ["edge.example.com"], cert: tls/cert.pem, key: tls/key.pem }

# Guard front doors for gateways. Omit when only inline is used.
authz:
  grpc_listen: ":9191"           # Envoy ext_authz v3
  http_listen: ":8080"           # forward-auth: GET/POST /authz
  trusted_proxies: ["10.0.0.0/8", "127.0.0.1/32"]   # who may send X-Forwarded-*/X-Original-*
  max_request_body: 64KiB        # bodies forwarded by Envoy for SAML form checks

# How this process signs (edge, egress, keyset publisher).
signer:
  type: local                    # local | aws-kms | vault-transit | vault-kv
  local:   { dir: keys }
  aws_kms: { key_id: "arn:aws:kms:...", region: us-east-1, fallback_key_id: "" }
  vault:
    address: https://vault:8200
    auth: { method: kubernetes, role: pqproxy }   # token | kubernetes | approle
    token_file: /var/run/secrets/vault-token      # method token
    transit: { mount: transit, key: pqproxy-edge }   # vault-transit
    kv: { mount: secret, path: pqproxy/edge }        # vault-kv
  algorithm: ML-DSA-65           # set by profile; override only with a written reason

# Key set publishing (edge only).
keyset:
  publish:
    path: /.well-known/pqproxy/keyset      # served on listen and admin
    validity: 168h
    root: { type: local, dir: root }       # local | vault-transit (slh-dsa key)

# The IdP registry: one entry per identity provider you run.
idps:
  - name: okta-staff
    issuers: ["https://corp.okta.com/oauth2/default"]   # JWT iss values
    saml_entity_ids: []                                  # SAML <Issuer> values
    countersigned_by:                                    # a pqproxy edge signs for this IdP
      keyset_url: https://edge-okta.internal/.well-known/pqproxy/keyset
      roots: [trust/okta-root.pub]                       # pinned SLH-DSA root public keys
      # or, without network: keys_dir: trust/okta-keys
    native:                                              # the IdP signs ML-DSA itself (RFC 9964)
      jwks_url: ""                                       # empty: from OIDC discovery of issuers[0]
      audiences: ["api://billing"]
      algorithms: [ML-DSA-65, ML-DSA-87]
  - name: partner-saml
    saml_entity_ids: ["https://idp.partner.example/saml"]
    countersigned_by: { keys_dir: trust/partner-keys }

# Policy: first matching rule wins. Route-level `mode` is sugar for a rule.
policy:
  default: { mode: monitor, accept: [countersig, native] }
  rules:
    - name: enforce-staff
      match: { idp: okta-staff }
      mode: enforce
    - name: watch-partner-saml
      match: { idp: partner-saml, protocol: saml }
      mode: monitor
    - name: scim-everywhere
      match: { protocol: scim }
      mode: enforce
      accept: [countersig]
    - name: health
      match: { route: billing, path_prefix: /healthz }
      mode: off

routes:
  - name: billing
    role: guard                  # edge | guard | egress
    front: authz                 # guard only: authz | inline
    match: { host: billing.example.com, path_prefix: / }
    upstreams: ["http://127.0.0.1:3000"]   # inline roles only
    mode: ""                     # optional shorthand: monitor | enforce | off for this route
    # edge options
    idp: okta-staff              # which IdP this edge fronts (goes into every countersignature)
    token_paths: []              # default: known IdP token endpoints
    wrap: true                   # access tokens wrapped (true) or detached field (false)
    max_ttl: 1h
    form_fields: [SAMLResponse, wresult]
    form_ttl: 5m
    # egress options
    egress_ttl: 5m
    countersign_algorithm: ""    # "" (profile default) | SLH-DSA-SHAKE-128s (back-channel break-glass)
    # upstream options (inline)
    upstream_tls_policy: pq-preferred
    upstream_ca: ""
    health_path: ""
    health_interval: 5s
    response_timeout: 30s
    preserve_host: true

decision_log:
  path: stdout                   # stdout | /var/log/pqproxy/decisions.jsonl
  max_size: 100MiB
  max_files: 10
  sample_allowed: 1.0            # share of allowed decisions logged; denies and monitor passes always logged
  subject_hmac_key_file: ""      # if set, subjects are logged as HMAC-SHA256; else subjects are omitted

tunnels:
  - { name: ldap, mode: in, listen: ":1636", upstream: "127.0.0.1:389", cert: tls/cert.pem, key: tls/key.pem }
```

Validation rules (each with a plain error and fix): version must be 2; at least one route or tunnel; guard routes need at least one IdP in the registry or `policy.default.mode: off`; edge routes need `idp` that exists and a signer; egress needs a signer; `front: inline` needs `listen` and `tls`; `front: authz` needs `authz`; `profile: cnsa2` forbids ML-DSA-44/65, `pq-only`/`pq-preferred` TLS (forces `cnsa2`); rule `match` keys must be known; idp names unique; an IdP needs `countersigned_by` or `native` or both; `accept` values ⊆ {countersig, native}; `mode` ∈ {monitor, enforce, off}; `decision_log.sample_allowed` ∈ [0,1].

Files: `internal/config/{config.go,load.go,defaults.go,validate.go,suggest.go,migrate.go,gen-docs/main.go}`.

Acceptance:

- `go test ./internal/config/...` covers: every validation error message (golden files under `testdata/errors/*.yaml` → `*.golden`), YAML and JSON equivalence, unknown-field suggestion, path resolution, env expansion limits.
- `FuzzLoad` fuzz target exists.

### Task 1.2 Migration from v1

`pqproxy config migrate -in old.json -out new.yaml` converts v0.2 configs. Single tenant → top level. Multiple tenants → error: "pqproxy 0.3 runs one tenant per process. Split this file with: `pqproxy config migrate -in old.json -tenant <name> -out <name>.yaml`" and support `-tenant`. Each v0.2 guard becomes a route with `front: inline`; its `keys` folder becomes an IdP entry `name: migrated-<n>` with `countersigned_by.keys_dir`. Note in output that v1 `pqv1` tokens are no longer accepted and edges must be upgraded first (see Phase 5 rollout note).

Acceptance: every file in `examples/` from v0.2 migrates, and `pqproxy check` passes on the result (golden test).

### Task 1.3 CLI dispatcher

`internal/cli` with stdlib `flag`. Subcommands (each in `cmd/pqproxy/<name>.go`, each with `-h` help that shows one example):

```
pqproxy run -config FILE                 # default when only -config is given
pqproxy init ...                         # Phase 7
pqproxy check -config FILE [-offline] [-json]
pqproxy scan ...                         # Phase 7
pqproxy coverage -admin URL[,URL...] [-since 1h] [-json]
pqproxy report -logs GLOB -config FILE [-since 30d] [-format md|html|json] -out FILE
pqproxy enforce -config FILE (-route NAME | -idp NAME) [-force]
pqproxy monitor -config FILE (-route NAME | -idp NAME)
pqproxy keys generate|list|rotate|export-public|verify ...
pqproxy root init|sign|verify ...        # SLH-DSA key-set root
pqproxy keyset show -url URL|-file FILE [-roots FILES]
pqproxy config migrate|print-defaults|schema
pqproxy version [-json]                  # version, commit, Go version, FIPS mode, build reproducibility info
```

`pqkeygen` is removed; its functions move to `pqproxy keys`. Keep the single-route env/flag mode (`PQPROXY_ROLE` etc.) for containers, mapped onto config v2.

Exit codes: 0 ok, 1 problem found/would not start, 2 usage error.

Acceptance: `cmd/pqproxy/cli_test.go` runs each subcommand's `-h` and checks exit codes; golden help text.

### Task 1.4 Metrics package

`internal/metrics`: counters, gauges and histograms with label sets, Prometheus text format 0.0.4 on `/metrics`. Label cardinality guard: each metric declares max series (default 1,000); beyond it, new label values fold into `other` and `pqproxy_metrics_label_overflow_total` increments.

Metric set (document all in `site/content/docs/reference/metrics.md`):

| Metric | Type | Labels |
| --- | --- | --- |
| `pqproxy_decisions_total` | counter | `route, idp, protocol, decision(allow/deny/monitor_pass/off), reason, verified_by(countersig/native/none)` |
| `pqproxy_decision_seconds` | histogram | `front(authz_grpc/authz_http/inline)` |
| `pqproxy_client_decisions_total` | counter | `idp, client_id, decision` (client_id capped to 200 series) |
| `pqproxy_countersign_total` | counter | `route, kind(access_token/id_token/saml/wsfed/scim), result(ok/error)` |
| `pqproxy_sign_seconds` | histogram | `backend` |
| `pqproxy_tls_handshakes_total` | counter | `listener, group, pq(true/false)` |
| `pqproxy_keyset_age_seconds` | gauge | `idp` |
| `pqproxy_keyset_fetch_total` | counter | `idp, result(ok/error/rejected_signature/rollback)` |
| `pqproxy_native_jwks_fetch_total` | counter | `idp, result` |
| `pqproxy_upstream_up` | gauge | `route, upstream` |
| `pqproxy_upstream_errors_total` | counter | `route` |
| `pqproxy_config_reloads_total` | counter | `result` |
| `pqproxy_policy_mode` | gauge (1 = active) | `rule, mode` |
| `pqproxy_build_info` | gauge | `version, commit, go, fips` |

Acceptance: unit tests compare `/metrics` output to golden text; overflow test; `promtool check metrics` passes if available (optional, skip when not installed).

### Task 1.5 Runtime and reload

Move process wiring from `cmd/pqproxy/main.go` into `internal/runtime`: build components from config, atomic swap on reload (file mtime + hash poll every `reload_interval`, SIGHUP immediate), drain sequence on SIGTERM (fail `/readyz`, wait `drain_delay`, stop listeners, finish in-flight up to 30 s, flush decision log). Invalid config on reload keeps the old runtime, increments `pqproxy_config_reloads_total{result="error"}`, and shows the reason at `/status`. Every successful reload writes a `policy_change` event to the decision log (old and new mode per rule) so the report can show "enforced since".

Admin endpoints: `/healthz` (process alive), `/readyz` (config loaded, key material loaded or last-known-good available, not draining), `/status` (JSON: version, config hash, routes, upstream health, key sets and their age, last reload error), `/metrics`, `/coverage` (Phase 7), `/keyset` (edge).

Acceptance: tests for reload success, reload failure keeps old config, SIGHUP, drain order (readyz fails before listener closes), decision log flushed on exit.

---

## Phase 2. Crypto core

### Task 2.1 Algorithm registry and key interfaces

`internal/keys`:

```go
type Algorithm string // "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-256s"

type PublicKey struct {
    KID       string
    Alg       Algorithm
    Raw       []byte    // FIPS 204/205 public key encoding
    NotBefore time.Time // optional
    Status    string    // active | next | retired
}

type Signer interface {
    KID() string
    Algorithm() Algorithm
    Public() PublicKey
    // Sign signs msg with an empty context string (RFC 9964 JOSE convention).
    Sign(ctx context.Context, msg []byte) ([]byte, error)
    Backend() string // "local", "aws-kms", "vault-transit", "vault-kv"
}

type Verifier interface {
    Lookup(kid string) (PublicKey, bool)
    Keys() []PublicKey
}

func Verify(pk PublicKey, msg, sig []byte) error // dispatches by Alg; rejects unknown algs
func NewKID(alg Algorithm, pub []byte) string    // "<alg-lower>-<first 12 b32 chars of SHA-256(pub)>", stable across backends
```

KIDs are derived from the public key so every backend produces the same KID for the same key and a key set can't claim a mismatched KID (verify `NewKID(alg,raw) == kid` on load).

Acceptance: unit tests for every algorithm round-trip, unknown alg rejected, KID derivation stable, wrong-length keys rejected.

### Task 2.2 SLH-DSA

`internal/slhdsa` exposes `GenerateKey(param)`, `NewPrivateKey(param, bytes)`, `NewPublicKey(param, bytes)`, `Sign(sk, msg) []byte` (pure SLH-DSA, empty context, hedged randomness), `Verify(pk, msg, sig) error` for `SHAKE-128s` and `SHAKE-256s`. Implementation per section 2.4.

Acceptance: ACVP keyGen, sigGen (deterministic variant), sigVer vectors for both parameter sets pass (Task 2.6). Benchmarks recorded in `docs` sizing page.

### Task 2.3 Local signer and key directory

`internal/keys/local`: directory layout

```
keys/
  ml-dsa-65-abcdefghijkl.seed    # 0600, 32-byte ML-DSA seed (or SLH-DSA private key)
  ml-dsa-65-abcdefghijkl.pub     # 0644
  active                         # KID used for new signatures
  next                           # optional: KID published but not yet signing (rotation)
```

Load refuses seed files readable by group/other (fix message shows `chmod 600`). `pqproxy keys generate -dir keys [-alg ...]`, `keys list`, `keys export-public -dir keys -out pub/`, `keys rotate -dir keys` (two-step: `rotate --stage` creates `next` and publishes it; `rotate --promote` makes it active after the publish delay; refuses promote before `max_ttl` has passed since staging unless `--force`).

Acceptance: tests for permissions, staged rotation timing, export never copies seeds.

### Task 2.4 Minimal JOSE

`internal/jose`: compact JWS parse/serialize, protected header `{alg, kid, typ}` with `crit` rejected, `b64` header rejected, duplicate JSON keys rejected (use a decoder that detects duplicates), size limits. JWK parse for `kty: AKP` (`alg`, `pub`, `kid`) per RFC 9964, and RSA/EC public JWKs only for `scan` reporting (never for verification). `alg: none` and any non-allowlisted alg are rejected before any crypto runs.

Acceptance: unit tests + `FuzzParseCompact`, `FuzzParseJWKS`.

### Task 2.5 Countersignature v2

`internal/countersign` (and the public mirror `pkg/verify` for verification only).

Wire format: a compact JWS.

```
protected header: {"alg":"ML-DSA-65","kid":"ml-dsa-65-abcdefghijkl","typ":"pqcs+jwt"}
payload:          {"v":2,"use":"access_token","th":"<b64url SHA-384(token bytes)>",
                   "idp":"okta-staff","iss":"https://edge.example.com","iat":1796364000,"exp":1796367600}
signature:        ML-DSA (or SLH-DSA) over ASCII(b64url(header) "." b64url(payload)), empty context
```

- `use` ∈ `access_token`, `id_token`, `saml`, `wsfed`, `scim`. The guard checks that `use` fits where the value was found (bearer header: `access_token` or `scim`; form field: `saml` or `wsfed`).
- `th` binds to the exact bytes of the token or form value.
- Header `PQ-Countersig: <jws>` (detached), form field `PQCountersig=<jws>`, token-response fields `pq_access_token_countersig`, `pq_id_token_countersig`.
- Wrapped form for clients that can send one header only: `pqw2.<b64url(token)>.<jws>` (five dot-separated segments). The guard unwraps and forwards the original token.

API:

```go
type Claims struct { Use, IdP, Iss string; IAT, Exp int64; TH []byte }
func Sign(ctx context.Context, s keys.Signer, token []byte, c Claims) (jws string, err error)
func Wrap(token []byte, jws string) string
func IsWrapped(v string) bool
func Unwrap(v string) (token []byte, jws string, err error)
type Expect struct { Uses []string; Now time.Time; Skew, MaxLifetime time.Duration; Algs []keys.Algorithm }
func Verify(v keys.Verifier, token []byte, jws string, e Expect) (Result, error)
type Result struct { KID string; Alg keys.Algorithm; IdP, Iss, Use string; Exp time.Time }
```

Errors map one-to-one to decision reasons: `malformed`, `alg_not_allowed`, `unknown_kid`, `bad_signature`, `token_mismatch`, `wrong_use`, `expired`, `not_yet_valid`, `lifetime_too_long`.

Size check: an ML-DSA-65 countersignature is about 4.7 KB. Add a test that asserts the detached header for ML-DSA-65 stays under 5,000 bytes and for ML-DSA-87 under 6,600 bytes.

Acceptance: unit tests for each error; `FuzzVerify`, `FuzzUnwrap`; wire-format vectors written to `test/vectors/pqproxy/countersig-v2.json` (valid and invalid cases with expected reason) and tested by both `internal/countersign` and `pkg/verify`.

### Task 2.6 Known-answer vectors

`scripts/fetch-vectors.sh` downloads, at pinned commits, NIST ACVP-Server JSON vectors for ML-DSA (keyGen, sigGen, sigVer) and SLH-DSA (keyGen, sigGen, sigVer), and Project Wycheproof ML-DSA verify vectors. Commit a trimmed subset (≤ 5 MB total, every parameter set, every `testType`, all negative sigVer cases) under `test/vectors/{acvp,wycheproof}` with a `SOURCES.md` listing URLs, commits and SHA-256 of each file.

Tests (`go test -run Vectors ./test/vectors/...`):

- ML-DSA keyGen: `mldsa.NewPrivateKey(params, seed)` → public key equals expected.
- ML-DSA sigGen (external interface, pure, deterministic, with context): `SignDeterministic` with `&mldsa.Options{Context: ctx}` → equals expected.
- ML-DSA sigVer: `mldsa.Verify` result equals `testPassed`.
- Wycheproof: result matches `valid`/`invalid`.
- SLH-DSA: same three for SHAKE-128s and SHAKE-256s.
- Skip (with a logged reason) vector groups for interfaces the library doesn't expose (for example HashML-DSA, internal interface); count skips and fail if more than 30 % of groups are skipped.

Acceptance: `make vectors` passes; skips are listed.

### Task 2.7 Fuzz targets (initial)

Add Go native fuzz targets with seed corpora in `testdata/fuzz`: `FuzzLoad` (config), `FuzzParseCompact`, `FuzzParseJWKS`, `FuzzVerify` (countersign), `FuzzUnwrap`, `FuzzKeysetParse` (Phase 5), `FuzzSAMLForm` (Phase 4), `FuzzForwardAuthRequest` and `FuzzExtAuthzCheck` (Phase 4). Rule: no panics, no allocations over 64 MiB, verification of mutated valid inputs never returns allow.

Acceptance: `make fuzz-smoke` runs each for 20 s with no failures.

---

## Phase 3. Policy engine and decision log

### Task 3.1 Decision type and reasons

`internal/decision`:

```go
type Outcome string // allow | deny | monitor_pass | off
type Reason string  // ok_countersig, ok_native, missing, malformed, alg_not_allowed, unknown_kid,
                    // bad_signature, token_mismatch, wrong_use, expired, not_yet_valid,
                    // lifetime_too_long, issuer_mismatch, audience_mismatch, too_large,
                    // keyset_unavailable, policy_off
type Decision struct {
    Time        time.Time
    RequestID   string            // from x-request-id or generated
    Route, IdP, Protocol, ClientID, Subject string
    Outcome     Outcome
    Reason      Reason
    VerifiedBy  string            // countersig | native | none
    Alg, KID    string
    TLSGroup    string            // from the inline listener, or x-pq-tls-group set by the gateway if configured
    Rule        string            // policy rule that decided
    Mode        string            // monitor | enforce | off
    Front       string            // authz_grpc | authz_http | inline
    Headers     map[string]string // header mutations on allow (not logged)
    UserMessage string            // plain reason for deny bodies
}
```

Deny response body (all fronts): JSON `{"error":"pq_signature_required","reason":"missing","message":"This API requires a post-quantum signed login. The request had no post-quantum signature. Send the request through the pqproxy edge or egress.","request_id":"..."}` with `WWW-Authenticate: Bearer error="invalid_token", error_description="pq signature <reason>"`. Status 401 for missing/invalid signatures, 403 when policy forbids the IdP, 413 for too large, 503 for `keyset_unavailable` in enforce mode.

### Task 3.2 IdP resolution

`internal/policy/resolve.go`. For each request determine `idp`, `protocol`, `client_id`, `subject`:

1. Valid countersignature → `idp` from its payload (signed).
2. Valid native token → the IdP whose `issuers` contains `iss` and whose JWKS verified it.
3. No valid PQ signature → read the unverified `iss` (JWT) or SAML `<Issuer>` and map through the registry; else `unknown`.

Protocol: `oidc` for bearer JWT or opaque bearer, `scim` when the route or path matches `/scim/` or the countersignature `use` is `scim`, `saml` for `SAMLResponse`, `wsfed` for `wresult`. Client ID: `azp`, then `client_id`, then first `aud` from the (verified or unverified) token; SAML: SP entity from `Audience`.

Security note to put in the threat model and as a code comment: choosing a rule from an unverified issuer is safe only because the protected app verifies the classical signature against the issuer named in the token. An attacker who forges Okta's RSA signature but labels the token as `partner` fails the app's own check. `pqproxy check` warns when a monitor rule targets an IdP whose issuers overlap an enforced IdP.

### Task 3.3 Rule evaluation

`internal/policy/engine.go`:

```go
type Input struct { Route, Host, Path, Method string; Protocol, IdP, ClientID string }
type Rule  struct { Name string; Match Match; Mode string; Accept []string }
type Match struct { Route, IdP, Protocol, ClientID, PathPrefix, Host string } // empty = any
func (e *Engine) Evaluate(in Input) (rule Rule)          // first match wins; route `mode` shorthand inserted first
func (e *Engine) Decide(in Input, v Verification) decision.Decision
```

Verification outcome plus rule → decision:

| Rule mode | Valid PQ signature of an accepted kind | No/invalid signature |
| --- | --- | --- |
| `enforce` | allow (`ok_*`) | deny (reason) |
| `monitor` | allow (`ok_*`) | monitor_pass (reason) |
| `off` | off (`policy_off`) and the request passes unchanged; signatures are still stripped/unwrapped if valid | off |

A valid signature of a kind not in `accept` counts as `alg_not_allowed`.

Acceptance: table tests for every row, rule ordering, shorthand, overlap warning detection; property test: for any rule set, a request with no signature is never `allow`.

### Task 3.4 Decision log

`internal/decision/log.go`: JSON lines, one per decision and per `policy_change`. Writer is asynchronous with a bounded queue (10,000); if full, drops allowed decisions first, never denies, and counts `pqproxy_decision_log_dropped_total{outcome}`. Rotation by size with `max_files`. Subjects are omitted unless `subject_hmac_key_file` is set, then logged as `hmac-sha256:<hex>`. Never log tokens, countersignatures, cookies or form values.

Example line:

```json
{"ts":"2026-12-04T08:00:00.123Z","type":"decision","request_id":"9f3c","route":"billing","idp":"okta-staff","protocol":"oidc","client_id":"mobile-app","outcome":"deny","reason":"missing","verified_by":"none","rule":"enforce-staff","mode":"enforce","front":"authz_grpc","tls_group":"X25519MLKEM768"}
```

Acceptance: tests for rotation, sampling, drop order, redaction (a test greps the log for a planted token and must find nothing).

---

## Phase 4. Guard front doors and native tokens

### Task 4.1 Shared guard core

`internal/proxy/guardcore.go` (used by all three fronts):

```go
type Request struct {
    Method, Host, Path string
    Header http.Header           // read-only view
    Body   []byte                // only for form posts within limit; nil otherwise
    ContentType string
    TLSGroup string
    Front string
}
type Result struct {
    Decision decision.Decision
    SetHeaders map[string]string  // e.g. Authorization: Bearer <original>, PQ-Verified-KID, PQ-Verified-By, PQ-IdP
    RemoveHeaders []string        // PQ-Countersig and spoofable inbound PQ-* headers
    NewBody []byte                // inline only: form with PQCountersig removed
}
func (g *Guard) Check(ctx context.Context, r Request) Result
```

Steps: strip spoofable `PQ-*` headers; find credentials (wrapped bearer, bearer + `PQ-Countersig`, form fields); verify countersignature via the IdP's key set verifier, or native token via `internal/native`; resolve IdP; evaluate policy; build result; emit metrics and decision log.

### Task 4.2 Inline guard

Refactor `internal/proxy` guard to call `guardcore`. Behaviour of v0.2 preserved (reverse proxy, failover, form rewriting) with new reasons and policy.

Acceptance: all v0.2 guard tests ported to the v2 format pass; new tests for policy per IdP.

### Task 4.3 Envoy ext_authz gRPC

`internal/authz/extauthz`: implement `envoy.service.auth.v3.Authorization/Check`.

- Map `CheckRequest.attributes.request.http` (method, host, path, headers, body or raw_body) to `guardcore.Request`. TLS group: from header `x-pq-tls-group` only if the gateway is configured to set it (document an Envoy `%DOWNSTREAM_TLS_...%` header mapping if available; otherwise leave empty and take TLS coverage from Envoy stats).
- Allow: `OkHttpResponse` with `headers` (set `Authorization` to the original token, add `PQ-Verified-*`), `headers_to_remove` (`pq-countersig`), and `dynamic_metadata` (`pqproxy.idp`, `pqproxy.reason`) for access logs.
- Deny: `DeniedHttpResponse` with status, JSON body, `WWW-Authenticate`.
- Monitor pass: OK with header `PQ-Monitor-Reason: <reason>` (so apps can log it) and no token rewrite unless a valid signature was found.
- Off: OK, no changes.
- gRPC health service (`grpc.health.v1`) reflects readiness. Keepalive and max message size (default 4 MiB) set. Optional mTLS for the gRPC listener (`authz.grpc_tls` with cert, key, client CA).
- Concurrency limit (default 4,096 in-flight); over the limit return `UNAVAILABLE` quickly so Envoy applies `failure_mode_allow` as configured per mode.

Forms through Envoy: requires `with_request_body {max_request_bytes: 65536, allow_partial_message: false, pack_as_bytes: true}`. ext_authz can't rewrite the body, so the `PQCountersig` field stays in the form the app receives. Document that SAML SPs ignore unknown form fields; if one doesn't, use the inline guard for that ACS path.

Acceptance: unit tests with an in-process gRPC client covering allow/deny/monitor/off, header swap, oversize body, health; `FuzzExtAuthzCheck`; Envoy integration test in Phase 9.

### Task 4.4 HTTP forward-auth

`internal/authz/forward`: `GET|POST|HEAD /authz` (any method accepted; the original method and URI come from headers).

- Original request: `X-Forwarded-Method`, `X-Forwarded-Uri`, `X-Forwarded-Host` (Traefik, Caddy) or `X-Original-Method`, `X-Original-URI`, `X-Original-Host` (NGINX). Trusted only when the peer IP is in `authz.trusted_proxies`; otherwise 400 with a plain message.
- Allow → 200 with `Authorization: Bearer <original>` (Traefik `authResponseHeaders`, Caddy `copy_headers`), the same in `X-PQ-Authorization` (for NGINX `auth_request_set`), plus `PQ-Verified-KID`, `PQ-Verified-By`, `PQ-IdP`.
- Deny → 401/403 with the JSON body. Monitor pass → 200 + `PQ-Monitor-Reason`.
- Bodies: NGINX `auth_request` sends no body, so form posts can't be checked there; document "SAML on NGINX needs the inline guard on the ACS path". Traefik and Caddy also don't forward bodies by default; same note.

Acceptance: unit tests per header dialect, trusted-proxy enforcement, `FuzzForwardAuthRequest`; NGINX and Traefik integration tests in Phase 9.

### Task 4.5 Native ML-DSA token verification

`internal/native`:

- For each IdP with `native`: discover `jwks_uri` from `<issuer>/.well-known/openid-configuration` unless `jwks_url` is set. Fetch over TLS (system roots or configured CA), timeout 5 s, size ≤ 256 KiB. Keep only `kty: AKP` keys whose `alg` is in the IdP's `algorithms`.
- Refresh every 10 min with jitter; on failure keep the last good set and expose its age. Persist last good JWKS to the disk cache dir so a restart without network still verifies.
- On unknown `kid`: one single-flight refresh, at most once per 30 s per IdP, bounded to 500 ms on the request path; otherwise `unknown_kid`.
- Validate: JWS signature (empty context), `iss` exact match, `aud` intersects `audiences`, `exp`, `nbf`, `iat` with skew. Composite or classical `alg` → not native (fall through to countersignature path).
- Demo support: `cmd/demo-idp -native-alg ML-DSA-65` issues RFC 9964 ML-DSA JWTs and publishes an AKP JWKS, so native verification is tested without third-party IdPs.

Acceptance: unit tests with an `httptest` IdP: rotation, unknown kid refresh, rate limit, stale cache, wrong issuer/audience; demo test where native tokens pass with no edge in the path.

### Task 4.6 SAML helpers

Move form logic to `internal/saml`: `FindFields(body, names)`, `InjectAfter(page, field, countersig)`, `Strip(body, field)`, `Issuer(samlResponseB64) (string, error)` (decode, parse `<Issuer>` with `encoding/xml`, limits: 1 MiB decoded, depth 64, no DTDs/entities). Keep the "assertion is never modified" rule.

Acceptance: `FuzzSAMLForm`, tests with real Keycloak, ADFS and Okta-shaped sample responses under `testdata`.

---

## Phase 5. Edge, egress and signed key sets

### Task 5.1 Edge on v2

Update edge handlers to: sign with `keys.Signer` through `countersign.Sign`, set `idp` and `iss` claims, produce wrapped or detached forms, countersign SAML/WS-Fed POST forms with `use: saml|wsfed`. Sign failure → pass the IdP response through unsigned, increment `pqproxy_countersign_total{result="error"}`, log an alarm (unchanged rule). Signing has a 2 s timeout per call; KMS backends use `fallback_key_id` (another region) after 2 consecutive failures for 60 s (circuit breaker).

Rollout note in docs: upgrade order is guards first (they accept v2 immediately), then edges. v1 `pqv1.` values are rejected with reason `malformed` and a log hint "this is a pqproxy 0.2 countersignature; upgrade the edge".

### Task 5.2 Egress on v2

Egress signs bearer tokens with `use: scim` and caches per token hash until 80 % of `egress_ttl`. Route option `countersign_algorithm: SLH-DSA-SHAKE-128s` uses an SLH-DSA signer (local or Vault Transit `slh-dsa`) for back-channel break-glass. Guards accept it only if the IdP entry lists that algorithm (`countersigned_by.algorithms`, default ML-DSA only). Document header size (about 10.6 KB) and the need to raise gateway header limits for these routes.

### Task 5.3 Signed key-set format

`internal/keyset`:

```json
{
  "payload": "<b64url(JSON below)>",
  "signatures": [ { "alg": "SLH-DSA-SHAKE-256s", "kid": "slh-dsa-shake-256s-…", "sig": "<b64url>" } ]
}
```

Payload:

```json
{ "v": 1, "issuer": "https://edge.example.com", "idp": "okta-staff", "seq": 42,
  "iat": 1796364000, "exp": 1796968800,
  "keys": [ { "kty": "AKP", "alg": "ML-DSA-65", "kid": "ml-dsa-65-…", "pub": "<b64url>",
              "status": "active", "nbf": 1796364000 } ] }
```

- Signed bytes: ASCII `"pqproxy-keyset-v1." + payload_b64`.
- Valid if at least one signature verifies with a pinned root (allows root rotation with two signatures).
- Guard rules: `seq` must be ≥ the cached `seq` (rollback protection, cache persisted); `exp` passed → keep using it, alert via `pqproxy_keyset_age_seconds`, `/readyz` stays ready (an expired key set must not cause an outage); every key's KID must equal `NewKID(alg, pub)`; `idp` must equal the registry entry name.
- Publisher (edge): builds the payload from the signer's `active` and `next` keys plus retired keys still inside `max_ttl`, increments `seq` (persisted in the key dir or, for KMS, derived from `iat` in seconds), re-signs when keys change or at half validity. Root signing happens with `pqproxy root sign` offline (local root) or through Vault Transit `slh-dsa` key (online root). For offline roots the edge serves a pre-signed key set file produced by `pqproxy root sign -keyset-in unsigned.json -out keyset.json`; `pqproxy check` warns 14 days before its `exp`.
- Fetcher (guard): polls `keyset_url` every 60 s with ETag, timeout 5 s, size ≤ 1 MiB, on-disk cache in `cache_dir` (default `/var/lib/pqproxy` or `./cache`), loads the cache at start so a guard starts without network.

Commands: `pqproxy root init -dir root [-alg SLH-DSA-SHAKE-256s]`, `pqproxy root sign`, `pqproxy root verify`, `pqproxy keyset show`.

Acceptance: unit tests for each rule (bad root sig, rollback, mismatched KID, expired-but-cached, two roots), `FuzzKeysetParse`, and a staged rotation test: stage `next` → guards see it → promote → old tokens still verify until `max_ttl` → retired key removed.

---

## Phase 6. Key storage backends

### Task 6.1 AWS KMS

`internal/keys/awskms`: key spec `ML_DSA_44|65|87`, `Sign` with `SigningAlgorithm: ML_DSA_SHAKE_256` and `MessageType: RAW` (the JWS signing input is small, well under the 4 KB RAW limit, because the token is hashed into `th`). Public key from `GetPublicKey` (parse SubjectPublicKeyInfo to the raw FIPS 204 encoding; KID derived with `keys.NewKID`). Credentials from the default chain (IRSA web identity, env, shared config, IMDSv2). Verify each new KMS signature locally once at startup (sign a probe, verify with `mldsa.Verify`) and refuse to start if it fails. Confirm the exact enum names against the AWS KMS API reference at implementation time and record them in DECISIONS.md.

Tests: a fake KMS JSON endpoint (`httptest`) implementing `GetPublicKey` and `Sign` with a local ML-DSA key; the SDK is pointed at it with a custom endpoint resolver. Optional live test gated by `PQPROXY_TEST_AWS_KMS_KEY_ID` (skipped otherwise; never in CI by default).

### Task 6.2 Vault Transit (Enterprise)

`internal/keys/vaulttransit`: key type `ml-dsa` with `parameter_set` 44/65/87, and `slh-dsa` with e.g. `slh-dsa-shake-256s` for the online root. Calls: `GET /v1/<mount>/keys/<name>` (public key, latest version), `POST /v1/<mount>/sign/<name>` with base64 `input`, parse `vault:v<N>:<b64sig>`. Auth: token file, Kubernetes (`/v1/auth/kubernetes/login` with the service-account JWT), AppRole. Token renewal before expiry. Confirm request/response fields against the Vault Transit API docs at implementation time; record in DECISIONS.md.

Tests: a fake Vault HTTP server implementing those endpoints with local keys (Vault Enterprise isn't available to CI). Optional live test gated by `PQPROXY_TEST_VAULT_TRANSIT_ADDR`.

### Task 6.3 Vault KV (any edition, OpenBao compatible)

`internal/keys/vaultkv`: reads `{alg, seed, kid}` from KV v2 at `<mount>/data/<path>`, signs in process, re-reads on version change (poll 60 s) so rotation in Vault rolls out without restarts. `pqproxy keys generate -vault-kv secret/pqproxy/edge` writes a new version.

Tests: integration test against a real Vault dev server container (`hashicorp/vault` pinned, dev mode) in Phase 9.

### Task 6.4 Signer selection and safety checks

`pqproxy check` warns in plain words when an edge in front of an enforced IdP uses `local` keys: "Your signing key is a file on this machine. Anyone who copies it can sign logins. Use a KMS or Vault: see docs/keys." Startup logs the backend, KID and algorithm. `/status` shows them.

Acceptance: `go test ./internal/keys/...` passes with fakes; `pqproxy check` golden outputs for each backend.

---

## Phase 7. Operator experience

### Task 7.1 `pqproxy init` v2

Interactive when stdin is a TTY, flags otherwise. Generates a ready-to-run folder with config, keys, root, test certificate, and a `NEXT_STEPS.md` written for the chosen setup.

```
pqproxy init edge   -dir pq-edge  -idp-url http://127.0.0.1:8080 -idp-name corp [-signer local|aws-kms|vault-kv|vault-transit] [-cnsa2]
pqproxy init guard  -dir pq-guard -gateway envoy|istio|envoy-gateway|nginx|traefik|caddy|none -trust pq-edge/trust-bundle [-app-url URL for none]
pqproxy init egress -dir pq-out   -target https://api.partner.example
pqproxy init quickstart -dir pq-demo        # edge + guard + demo IdP/API configs that run on one laptop
```

- `init edge` also writes `trust-bundle/` (root public key + IdP registry snippet) to copy to guards.
- `init guard -gateway X` writes the matching gateway snippet (`envoy.yaml` fragment, Istio `meshConfig` + `AuthorizationPolicy`, Envoy Gateway `SecurityPolicy`, NGINX `location` blocks with header buffer sizes, Traefik middleware, Caddyfile) next to the config.
- Guards start in `monitor` mode by default. `-enforce` exists for tests and demos.

Acceptance: golden tests of generated files for every gateway; generated configs pass `pqproxy check -offline`.

### Task 7.2 `pqproxy check` v2

Plain report in three parts: "What this proxy will do", "Problems that stop it from starting", "Things to look at" (numbered, each with a fix). New checks: IdP overlap between monitor and enforce rules; local keys with enforce; key set or root expiring within 14 days; gateway header limits too small for the configured algorithm (from `init` snippet values or `-gateway-limit 8k`); `profile: cnsa2` consistency; `trusted_proxies` too broad (`0.0.0.0/0`); decision log on stdout in production-looking setups; fewer than 2 replicas declared (`-replicas` flag from Helm); `enforce` while coverage unknown (if `-admin` given, reads `/coverage` and warns if monitor passes > 0 in the last 24 h). `-json` output for CI.

Acceptance: golden tests per check.

### Task 7.3 `pqproxy scan`

Identity-focused readiness scan; read-only; never sends credentials.

```
pqproxy scan -issuer https://login.example.com/realms/corp [-saml-metadata URL] [-endpoint https://api.example.com]... [-cbom out.cdx.json] [-json]
```

Checks and output rows (plain words + status OK/WARN/INFO):

- OIDC discovery: `id_token_signing_alg_values_supported`, JWKS key types and algorithms (classical vs ML-DSA), key sizes.
- SAML metadata: signing certificate algorithms and key sizes, `SignatureMethod` and `DigestMethod` URIs.
- TLS on the IdP and each endpoint: for each group in {X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, P-256} dial with only that group; report which are accepted; certificate algorithm.
- Header budget: with `-probe-headers`, send requests with a dummy `PQ-Countersig` header of 5 KB, 7 KB, 11 KB to each endpoint and report the largest accepted size versus what ML-DSA-65/87 and SLH-DSA need. Opt-in only, and the help text says it sends test traffic.
- Summary: "What a pqproxy rollout here needs" (for example, "raise the NGINX header buffer to 16k on api.example.com").
- CycloneDX 1.6 CBOM (`internal/cbom`): one `cryptographic-asset` component per algorithm found, with `cryptoProperties` (assetType algorithm/certificate/protocol, `parameterSetIdentifier`, `nistQuantumSecurityLevel`) and dependency links to the endpoint.

Acceptance: unit tests against `httptest` servers and TLS servers restricted to each group; CBOM validated against the CycloneDX 1.6 JSON schema committed under `internal/cbom/testdata/`.

### Task 7.4 `pqproxy coverage` (live)

`/coverage` on the admin port returns JSON aggregated from in-memory counters since start and per rolling windows (1 h, 24 h): per IdP, route, protocol and top clients: total, allowed with PQ signature, monitor passes, denies by reason, coverage % (= allowed with valid PQ signature ÷ all checked requests excluding `off`). `pqproxy coverage -admin http://g1:9090,http://g2:9090` merges several guards and prints a table, plus "Ready to enforce?" per IdP/route: yes when monitor passes = 0 over the window and at least N (default 100) requests were seen.

Acceptance: unit tests for aggregation and merge; golden CLI output.

### Task 7.5 `pqproxy enforce` / `pqproxy monitor`

Edit the config file in place (preserving comments for YAML by targeted edits; for JSON, rewrite canonical), changing the matching rule or route `mode`. `enforce` refuses when `/coverage` (from `-admin`, or the admin address in the config) shows monitor passes in the last 24 h for that target, or fewer than 2 healthy guard replicas are reported (`-replicas` or Helm values), unless `-force`. Prints what will be blocked. `monitor` always works (rollback). Both print the exact `kill -HUP`/`helm upgrade` follow-up.

Acceptance: golden tests for edits and refusals.

### Task 7.6 `pqproxy report` (evidence)

Reads decision logs (`-logs 'logs/*.jsonl*'`, gzip supported), the config, and optionally live `/status` of edges. Writes Markdown, self-contained HTML, or JSON. Sections:

1. Scope and period: dates, guards and routes covered, config hash.
2. Coverage summary: per IdP and protocol: share of logins PQ-verified, trend by day, monitor passes, denies.
3. Enforcement history: for each rule, current mode and "enforced since" from `policy_change` events.
4. Remaining classical paths: IdPs/routes/clients still in monitor with non-zero unsigned traffic, with the fix.
5. Cryptography inventory: signing algorithms and KIDs in use, signer backend per edge (local/KMS/Vault), key-set roots and their algorithm, TLS groups seen and PQ share (from inline listeners, or "measured at the gateway; attach Envoy `ssl.curves` stats" when authz-only).
6. Key management: rotation dates (from key-set `seq`/`iat` history in the log), next expiry.
7. Questionnaire mapping: a table mapping each section to the themes of the ASD/CISA/NSA "post-quantum questions to ask your vendors" (November 2026) and CNSA 2.0: inventory of quantum-vulnerable cryptography, migration plan and timeline, algorithms and parameter sets in use, key management and storage, crypto agility, evidence of enforcement, third-party/IdP dependencies. Keep the mapping in `internal/report/mapping.yaml`. Refer to the document by title and date; do not invent question numbers. If the document is reachable at implementation time, read it and map by its actual headings; record the source in DECISIONS.md.
8. Method and limits: what the numbers mean and what pqproxy does not cover (from the threat model).

Acceptance: report generated from a synthetic log fixture matches golden Markdown; HTML passes an HTML validator check (`htmltest` or a simple parser test); no subject, token or IP appears in the output unless `-include-subjects` with HMAC.

---

## Phase 8. High availability hardening

### Task 8.1 Failure behaviour (implement and test each row)

| Failure | Monitor mode | Enforce mode | How it is implemented |
| --- | --- | --- | --- |
| One guard pod dies | Gateway retries another pod | Same | Stateless guards; gRPC health; chart sets PDB, spread, 3 replicas |
| All guards down | Requests pass, alert | Requests denied (403/503), alert; documented break-glass: switch rule to monitor | Chart sets Envoy/Istio `failure_mode_allow` true for monitor-only deployments, false when any rule enforces; `check` explains |
| Guard overloaded | Fast `UNAVAILABLE` → gateway failure mode | Same | Concurrency limit (Task 4.3) |
| Edge signing fails (KMS down) | Unsigned tokens pass, counted | New logins denied at guards; existing tokens keep working | Pass-through + alarm; fallback key; breaker (Task 5.1) |
| Key-set fetch fails | Cached set used | Cached set used; alert after 1 h stale | Disk cache, `pqproxy_keyset_age_seconds` |
| Native JWKS fetch fails | Cached JWKS used | Same | Disk cache (Task 4.5) |
| Bad config pushed | Old config keeps running | Same | Reload validation (Task 1.5) |
| Guard restarts without network | Starts from disk cache, ready | Same | `/readyz` requires cache or fresh fetch |
| Decision log disk full | Logging drops allowed decisions first, decisions continue | Same | Async queue (Task 3.4) |
| Clock skew | Up to `clock_skew` tolerated | Same | Skew handling everywhere |

Acceptance: `internal/runtime/failure_test.go` simulates each row with in-process servers and asserts the outcome; Phase 9 repeats the key rows against Envoy.

### Task 8.2 Performance budget

Benchmarks (`go test -bench`): ML-DSA-65/87 verify, countersign verify end to end, policy evaluate, ext_authz Check in-process. `cmd/pqproxy/loadtest` (hidden subcommand `pqproxy bench-authz -target :9191 -rps 2000 -duration 30s`) reports p50/p95/p99. Record numbers in `site/content/docs/operations/sizing.md`. Budget to assert in a non-flaky way: ext_authz in-process p99 < 2 ms at 1,000 rps on the CI runner (test skipped with `-short`).

### Task 8.3 Graceful operations

Drain sequence tested; `preStop` sleep in chart; SIGTERM path flushes the decision log; `GOMAXPROCS` respects cgroup limits (Go 1.25+ does this; confirm); memory limit via `GOMEMLIMIT` from chart.

---

## Phase 9. Integration tests with real IdPs and gateways

All stacks live under `deploy/compose/integration/` and use one test image built from `Dockerfile.test` (pqproxy, demo apps and test apps). Pin every image by version and record digests in `deploy/compose/integration/IMAGES.md`. Tests are Go tests under `test/integration` with `//go:build integration`; they assume the stack is up (`make integration` handles it) and wait for readiness with timeouts.

### Task 9.1 Compose stack

Services:

| Service | Image | Role |
| --- | --- | --- |
| `keycloak` | `quay.io/keycloak/keycloak:26.8` (newest 26.x at implementation) | Real IdP, `start-dev --import-realm`, realm file `keycloak/realm-pqproxy.json`; `KC_HOSTNAME=https://edge:8443`, `KC_PROXY_HEADERS=xforwarded`, `KC_HTTP_ENABLED=true` |
| `edge` | test image | pqproxy edge, inline TLS `:8443`, in front of `keycloak:8080`, local signer, publishes key set |
| `echo-api` | test image | Returns JSON with the headers it received, and for `/saml/acs` the decoded NameID |
| `guard-inline` | test image | pqproxy guard inline `:9443` → `echo-api` |
| `guard-authz` | test image | pqproxy guard `authz` (gRPC `:9191`, HTTP `:8080`), 2 replicas (`guard-authz-1`, `guard-authz-2`) |
| `envoy` | `envoyproxy/envoy:v1.37-latest` (pin exact) | TLS `:10000` with `ecdh_curves: X25519MLKEM768` only, ext_authz → guard-authz, `failure_mode_allow: false`, `with_request_body` for `/saml/acs` |
| `nginx` | `nginx:1.29` (pin exact) | `auth_request` → guard-authz `/authz`, `large_client_header_buffers 4 16k` |
| `traefik` | `traefik:v3` (pin exact) | `forwardAuth` → guard-authz `/authz`, `authResponseHeaders: [Authorization, PQ-Verified-KID, PQ-IdP]` |
| `demo-idp-native` | test image | `demo-idp -native-alg ML-DSA-65`, second IdP issuing native ML-DSA tokens |
| `vault` | `hashicorp/vault:1.21` (pin exact), dev mode | KV v2 for the `vault-kv` signer test |
| `edge-vault` | test image | Second edge using `vault-kv` signer, fronting `keycloak` on another port |

Keycloak realm `pqproxy` contents (export JSON committed): user `alice` / `alice-password-for-tests`; confidential client `svc-billing` (client credentials, secret `test-only-secret`), public client `web-app` (standard flow with PKCE and direct access grants, redirect `http://localhost:65000/cb`), SAML client `saml-sp` (POST binding, ACS `https://guard-inline:9443/saml/acs` and the Envoy URL, IdP-initiated SSO URL name `saml-sp`, assertions signed). Token lifespan 5 min.

### Task 9.2 Test cases (each is a Go test function)

OIDC through the inline guard:

1. `TestClientCredentialsWrapped`: token from `edge` → `access_token` starts with `pqw2.` → call `guard-inline` → 200 and `echo-api` saw the original Keycloak JWT (`Authorization` equals the inner token).
2. `TestTokenBypassingEdgeRejected`: token straight from `keycloak:8080` (classically valid, no countersignature) → enforce route → 401 reason `missing`; monitor route → 200 with `PQ-Monitor-Reason: missing`.
3. `TestAuthCodePKCE`: script the browser flow over the edge (GET auth URL, parse `kc-form-login` action, POST credentials, read `code` from the redirect without following it, exchange at the edge) → `id_token` unchanged and `pq_id_token_countersig` present and valid via `pkg/verify`.
4. `TestDetachedMode`: `wrap: false` route → token unchanged, `pq_access_token_countersig` sent as `PQ-Countersig` → 200.
5. `TestTamperedCountersig`: flip one byte in the signature → 401 `bad_signature`; swap to another token's countersig → 401 `token_mismatch`.
6. `TestExpiredCountersig`: edge with `max_ttl: 5s`, wait 6 s + skew override in test config → 401 `expired`.

SAML:

7. `TestSAMLIdPInitiated`: GET `edge/realms/pqproxy/protocol/saml/clients/saml-sp`, log in, receive the auto-post page, assert `PQCountersig` input follows `SAMLResponse`, POST both to `guard-inline/saml/acs` → 200 with NameID `alice`; `echo-api` did not receive `PQCountersig`.
8. `TestSAMLStrippedCountersig`: same without `PQCountersig` → 401 `missing`.
9. `TestSAMLViaEnvoy`: POST to Envoy ACS → 200; documents that the app sees `PQCountersig`.

Gateways:

10. `TestEnvoyExtAuthz`: PQ-only client to Envoy `:10000` with wrapped token → 200, original token at app; with no countersig → 401 JSON body; classical-only TLS client (X25519 only) → handshake fails.
11. `TestEnvoyGuardFailover`: stop `guard-authz-1` → requests still succeed via `guard-authz-2`; stop both → 403/503 in enforce (failure_mode_allow false).
12. `TestNginxForwardAuth`: wrapped token → 200, app sees original token via `X-PQ-Authorization` mapping; missing → 401.
13. `TestTraefikForwardAuth`: same with Traefik.
14. `TestForwardedHeadersUntrusted`: call `guard-authz:8080/authz` directly from an untrusted network → 400.

Policy and evidence:

15. `TestPerIdPPolicy`: guard config with `keycloak` (enforce) and `demo-native` (monitor) IdPs. Unsigned Keycloak token → deny; unsigned demo token → monitor_pass; native ML-DSA demo token → allow `ok_native`.
16. `TestDecisionLogAndReport`: after the run, collect the guards' decision logs, run `pqproxy report -format json`, assert per-IdP counts match what the tests sent and no token text appears in logs or report.
17. `TestCoverageEndpoint`: `/coverage` totals equal the sum of decisions; `pqproxy enforce -idp demo-native` refuses (monitor passes > 0); `-force` works; `pqproxy monitor` rolls back; reload observed within `reload_interval`.

Keys:

18. `TestVaultKVSigner`: `edge-vault` signs with a seed stored in Vault; guard verifies via that edge's key set; write a new seed version in Vault → after poll, new KID in use, old tokens still verify.
19. `TestKeysetRotation`: stage `next` on `edge`, wait for guards to fetch, promote, verify old and new tokens, then retire.
20. `TestKeysetRootPinning`: serve a key set signed by an unpinned root (test-only endpoint) → guard keeps the old set and counts `rejected_signature`.

SCIM / egress:

21. `TestSCIMThroughEgress`: legacy client posts to egress on loopback → guard → echo-api 201; the same token straight to the guard → 401.
22. `TestSLHDSABreakGlass`: egress route with `countersign_algorithm: SLH-DSA-SHAKE-128s`, guard IdP entry allowing it → 200; guard entry without it → 401 `alg_not_allowed`.

Acceptance: `make integration` passes from a clean checkout in under 15 minutes on a laptop with Docker, and leaves no containers running.

### Task 9.3 Kubernetes end-to-end (kind + Istio + Helm)

`test/e2e` (`//go:build e2e`), driven by `make e2e`:

1. Create a kind cluster (pinned node image).
2. Install Istio (pinned `istioctl`, minimal profile) with `meshConfig.extensionProviders` for `pqproxy` (`envoyExtAuthzGrpc`, service `pqproxy-guard.pqproxy.svc.cluster.local`, port 9191, timeout 200ms).
3. Load `pqproxy:dev` into kind; `helm install pqproxy charts/pqproxy -f test/e2e/values.yaml` (guard ×3, edge ×2 in front of an in-cluster Keycloak or the demo IdP, `policies` rendering an Istio `AuthorizationPolicy` CUSTOM for `echo-api`).
4. Run a test pod: wrapped token → 200; unsigned → 401; delete one guard pod during a 30 s request loop → zero failures; `helm upgrade` switching monitor→enforce works and `pqproxy coverage` via port-forward shows the change.
5. Optional (`E2E_ENVOY_GATEWAY=1`): same with Envoy Gateway `SecurityPolicy` `extAuth`.

Acceptance: `make e2e` passes locally (requires Docker, kind, ~6 GB RAM); cleans up the cluster.

---

## Phase 10. Helm chart

### Task 10.1 Chart structure

`charts/pqproxy` (apiVersion v2, `kubeVersion: ">=1.29.0-0"`, appVersion from release):

```
templates/
  _helpers.tpl
  guard-deployment.yaml   guard-service.yaml   guard-pdb.yaml   guard-hpa.yaml
  edge-deployment.yaml    edge-service.yaml    edge-pdb.yaml
  egress-sidecar-snippet.txt (NOTES only; egress runs as a sidecar in user pods)
  configmap.yaml          # rendered pqproxy config v2 from values
  secret-keys.yaml        # only when signer.type=local and keys provided (warns in NOTES)
  serviceaccount.yaml     # IRSA / Workload Identity annotations
  networkpolicy.yaml      # guard gRPC/HTTP only from gateway namespaces; admin only from monitoring
  servicemonitor.yaml     # if monitoring.coreos.com CRD present and enabled
  prometheusrule.yaml     # alerts from section 8 and docs
  istio-authorizationpolicy.yaml   # one per entry in .Values.policies when istio.enabled
  envoygateway-securitypolicy.yaml # when envoyGateway.enabled
  grafana-dashboard-configmap.yaml # coverage dashboard JSON (sidecar label)
  NOTES.txt               # plain next steps: monitor mode, how to read coverage, how to enforce
values.yaml  values.schema.json  README.md (generated by helm-docs)  ci/*.yaml (test value sets)
```

Key values and defaults:

```yaml
profile: default            # or cnsa2
guard:
  replicas: 3
  front: authz              # authz | inline
  resources: { requests: { cpu: 100m, memory: 64Mi }, limits: { memory: 256Mi } }
  topologySpread: zone      # zone | hostname | none
  pdb: { minAvailable: 2 }
  hpa: { enabled: true, minReplicas: 3, maxReplicas: 10, targetCPU: 70 }
edge:
  enabled: false
  replicas: 2
  idpURL: ""                # in-cluster IdP service URL
  idpName: ""
signer:
  type: aws-kms             # local | aws-kms | vault-transit | vault-kv
  awsKms: { keyId: "", region: "", roleArn: "" }
  vault: { address: "", authRole: "", transitKey: "", kvPath: "" }
idps: []                    # same shape as config v2 idps
policy: { default: { mode: monitor } , rules: [] }
policies: []                # gateway bindings: { name, namespace, selector, paths, notPaths }
istio: { enabled: false, provider: pqproxy }
envoyGateway: { enabled: false }
failureModeAllow: auto      # auto = true only when no rule enforces
decisionLog: { persistence: false, size: 5Gi }
monitoring: { serviceMonitor: false, prometheusRule: true, grafanaDashboard: true }
podSecurityContext: { runAsNonRoot: true, seccompProfile: { type: RuntimeDefault } }
securityContext: { readOnlyRootFilesystem: true, allowPrivilegeEscalation: false, capabilities: { drop: [ALL] } }
```

Rules: values validated by `values.schema.json`; installing with `signer.type: local` and `policy` containing any `enforce` prints a warning in NOTES; `failureModeAllow: auto` computed in the template; config checksum annotation triggers rolling restart only when the config shape changes (mode changes rely on hot reload via ConfigMap volume).

### Task 10.2 Chart tests

- `helm lint` and `helm template` for every file in `charts/pqproxy/ci/` (minimal, istio, envoy-gateway, vault, cnsa2, edge+guard); output validated with `kubeconform -strict` against the target Kubernetes version and Istio/Envoy Gateway CRD schemas (schemas vendored under `charts/pqproxy/test/schemas`).
- Golden snapshot tests of rendered templates (`helm template` output compared to `charts/pqproxy/test/golden/*.yaml`, update with `make helm-golden`).
- `helm test` hook: a pod calling guard `/readyz`.
- e2e in Task 9.3.

Acceptance: `make helm-lint` passes; e2e installs the chart.

---

## Phase 11. Security program and supply chain

### Task 11.1 Threat model

`site/content/docs/security/threat-model.md` (and linked from `SECURITY.md`). Contents:

- Assets: ML-DSA signing keys, SLH-DSA root, IdP trust registry, decision logs, original tokens.
- Trust boundaries diagram (Mermaid): client ↔ gateway (PQ TLS), gateway ↔ guard (cluster network, optional mTLS), edge ↔ IdP (same pod/host, classical), guard ↔ key-set URL, signer ↔ KMS/Vault.
- Attacker profiles: (A) harvest-now-decrypt-later recorder; (B) quantum or classical-key-theft forger of IdP RSA/ECDSA signatures; (C) network attacker in the cluster; (D) stolen bearer token holder; (E) malicious key-set server; (F) insider with config access.
- What pqproxy protects, stated precisely: tokens and SAML responses forged with a broken classical IdP key are rejected at enforced guards because they lack a countersignature that only the edge (which sees genuine IdP responses on a local hop) produces, or lack a native ML-DSA signature. Answer the objection "a quantum attacker forges the IdP token before your proxy sees it": the forger can't get the edge to countersign because the edge only countersigns responses that come from the IdP upstream over the local hop, never client-supplied tokens.
- What it does not protect: traffic recorded before deployment; the classical hop edge↔IdP and gateway↔app if not local; stolen valid tokens until expiry (bearer semantics); a compromised edge host or signer credentials; paths that bypass the guard; IdP account takeover; SAML artifact/redirect bindings; apps that don't verify the classical signature against the token's issuer (needed for safe per-IdP policy, Task 3.2).
- STRIDE table per component with mitigation and the test that proves it.
- Residual risks and assumptions, review date.

### Task 11.2 Repository security files

- `SECURITY.md`: supported versions, private reporting (GitHub private vulnerability reporting plus a security email placeholder `security@<domain>` marked TODO for the owner), response targets (acknowledge 3 business days, fix critical within 30 days), disclosure policy (coordinated, 90 days), scope, safe harbor, PGP key placeholder, how releases are signed and how to verify them.
- `CONTRIBUTING.md` (DCO sign-off, how to run `make check`, test expectations, crypto change policy: two reviewers and vectors), `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1), `GOVERNANCE.md` (maintainers, decision process), `.github/CODEOWNERS`, issue templates (bug, feature, IdP compatibility report), PR template.
- `docs/security/crypto.md`: every algorithm, parameter set, context string, encoding, and why; links to FIPS 203/204/205, RFC 9964.

### Task 11.3 Static analysis and dependency hygiene

golangci-lint with gosec; govulncheck; CodeQL workflow (Go); OpenSSF Scorecard workflow; Dependabot for gomod, GitHub Actions, Docker and Helm; `go mod verify` in CI; license check (`go-licenses` report committed as `THIRD_PARTY_LICENSES.md`, fail on GPL/AGPL).

### Task 11.4 Fuzzing in CI

`make fuzz-smoke` on every PR; nightly `fuzz.yml` runs each target 10 min with corpus caching and uploads crashers as artifacts. Prepare an `oss-fuzz/` folder (`build.sh`, `Dockerfile`, `project.yaml`) for applying to OSS-Fuzz after the repo goes public (do not submit).

### Task 11.5 Reproducible, signed releases with SBOM and provenance

- `.goreleaser.yaml`: builds `pqproxy` for linux/amd64, linux/arm64, darwin/amd64, darwin/arm64, windows/amd64; `CGO_ENABLED=0`, `-trimpath`, `-buildvcs=true`, `ldflags: -s -w -buildid= -X main.version={{.Version}} -X main.commit={{.Commit}} -X main.date={{.CommitDate}}`, `mod_timestamp: "{{ .CommitTimestamp }}"`; archives with LICENSE, NOTICE, README; `checksums.txt`; SBOMs with syft (SPDX JSON and CycloneDX JSON) for each archive; multi-arch images built `FROM gcr.io/distroless/static-debian12:nonroot` with OCI labels; image SBOM attached; FIPS variant `pqproxy-fips` built with `GOFIPS140=v1.26.0`.
- Signing: in CI, cosign keyless (GitHub OIDC) for `checksums.txt` and images, plus SBOM attestations. Locally, `make release-snapshot` generates a throwaway cosign key pair in `dist/test-keys/` (gitignored), signs `checksums.txt` and the local image, and runs `cosign verify-blob`.
- Provenance: `release.yml` calls `slsa-framework/slsa-github-generator` generic workflow (pinned by SHA) to produce SLSA v1 provenance for the archives; document `slsa-verifier verify-artifact` in SECURITY.md.
- `scripts/repro-check.sh`: builds the linux/amd64 binary twice in two temp dirs with a clean module cache from the same commit; fails unless SHA-256 matches.
- `site/content/docs/security/verify-release.md`: copy-paste commands to verify checksums, signatures, SBOM and provenance.

Acceptance: `make release-snapshot` produces archives, checksums, SBOMs, a signed checksum file that verifies; `make repro-check` passes.

---

## Phase 12. CI workflows

All under `.github/workflows/`, actions pinned by full commit SHA with a version comment, `permissions: contents: read` by default, `concurrency` groups, Go from `go.mod`. These files are written and validated locally (`actionlint`), not run on GitHub in this plan.

| Workflow | Trigger | Jobs |
| --- | --- | --- |
| `ci.yml` | push, pull_request | lint (gofmt, vet, golangci-lint, actionlint), vuln, test (`-race`, matrix ubuntu + macos), vectors, fuzz-smoke, cover-check, build (goreleaser `build --snapshot`), demo (`scripts/demo.sh`), helm-lint, docs-build |
| `integration.yml` | pull_request (paths: code, deploy, test), nightly | `make integration`, upload compose logs on failure |
| `e2e.yml` | nightly, manual | `make e2e` |
| `fuzz.yml` | nightly | each fuzz target 10 min, corpus cache, crash artifacts |
| `codeql.yml` | push to main, PR, weekly | CodeQL Go |
| `scorecard.yml` | weekly, push to main | OpenSSF Scorecard, SARIF upload |
| `release.yml` | tag `v*` | goreleaser release, cosign keyless, SBOM attest, SLSA provenance, Helm chart package + sign (OCI push disabled until the owner enables it) |
| `docs.yml` | push to main (site/**) | build site, htmltest, deploy to GitHub Pages (job present but `if: false` until the owner enables) |

`.github/dependabot.yml` for gomod (root and tools), github-actions, docker, helm.

Acceptance: `actionlint` passes; `make ci` reproduces the `ci.yml` jobs locally and passes.

---

## Phase 13. Documentation site

### Task 13.1 Site

Hugo with the Hextra theme (Hugo module), pinned versions. `site/hugo.yaml`, content under `site/content/`. Build with `make docs-build` (no Node needed); link check with htmltest; search enabled (Hextra FlexSearch). Mermaid diagrams for architecture and trust boundaries. Dark/light. Version selector not needed yet.

### Task 13.2 Information architecture (every page must exist with real content)

```
/                         Landing: positioning line, 3 pillars (Enforce / Policy / Evidence), 5-minute quickstart button
/docs/quickstart/         5 minutes, docker compose: Keycloak + edge + Envoy + guard + echo API; ends with `pqproxy report`
/docs/why/                Why now; "Can signatures wait?" answered honestly; CNSA 2.0 timeline; harvest-now vs forge-later
/docs/concepts/           Edge, guard, egress; countersignature vs native token; IdP registry; policy; coverage and evidence
/docs/rollout/            Day 0 scan → monitor → coverage → enforce per IdP → report; rollback; checklist
/docs/gateways/           envoy, istio, envoy-gateway, nginx, traefik, caddy, standalone-vm (inline), what each supports (SAML caveats table)
/docs/idps/               keycloak, entra-id, okta, auth0, adfs, authentik (native), authelia (native), ping, cognito, generic OIDC/SAML; token paths; known issues
/docs/keys/               local (trials), aws-kms, vault-transit, vault-kv; rotation; SLH-DSA root ceremony (offline); break-glass
/docs/operations/         high availability, failure table, metrics and alerts, dashboards, sizing, upgrades (0.2 → 0.3), troubleshooting
/docs/evidence/           decision log format, coverage, `pqproxy report` walkthrough with a sample report, questionnaire mapping
/docs/scan/               `pqproxy scan` guide and CBOM
/docs/kubernetes/         Helm chart guide, values reference (generated), Istio and Envoy Gateway wiring
/docs/security/           threat model, cryptography, verify a release, reporting vulnerabilities, FIPS notes
/docs/reference/          config (generated), CLI (generated from -h), metrics, wire formats (countersig v2, key set, decision log), HTTP headers, reason codes
/docs/faq/                token size, latency, "Cloudflare/Okta will give us this", lattice doubts and SLH-DSA, hosted IdPs, what if the IdP signs ML-DSA itself
/docs/roadmap/            non-goals and planned work
/docs/glossary/
```

Generated references: `go run ./internal/config/gen-docs` (config), `go run ./cmd/pqproxy gen-docs` hidden subcommand (CLI pages from help text), helm-docs (chart values). CI fails if generated docs are stale (`make docs-gen && git diff --exit-code`).

Acceptance: `make docs-build` builds with zero htmltest errors; every page above exists; quickstart commands are executed by a test (`test/integration/quickstart_test.go` runs the documented commands verbatim, extracted from fenced blocks tagged `{data-test="quickstart"}`).

---

## Phase 14. Launch-ready README, examples and demo

### Task 14.1 README.md (structure and content)

Keep it under about 250 lines. Sections in order:

1. Title `pqproxy` and the one-line positioning: **One post-quantum login policy across every identity provider you run, and the evidence to prove it is enforced.**
2. Badges: CI, Go Reference, OpenSSF Scorecard, License, latest release (placeholders where the repo isn't public).
3. Three-paragraph problem statement: mixed IdPs; each moves on its own schedule; buyers and the CNSA 2.0 questionnaire ask now.
4. **Enforce · Policy · Evidence** (three short paragraphs, adapted from the positioning patch in project files `pqproxy-positioning/README-positioning.patch`, updated to the v0.3 features: per-IdP rules, decision log, `pqproxy report`, ext_authz).
5. Architecture diagram (Mermaid) and a one-paragraph explanation.
6. Quickstart in 5 minutes (`docker compose -f deploy/compose/quickstart/compose.yaml up`), showing the expected output: allowed, blocked, monitor pass, and a report excerpt.
7. Install: binary (verify signature), container, Helm (`helm install pqproxy ./charts/pqproxy`), from source.
8. "Works with" table: gateways (Envoy, Istio, Envoy Gateway, NGINX, Traefik, Caddy, standalone) and IdPs (tested in CI: Keycloak, demo native ML-DSA IdP; documented: Entra, Okta, Auth0, ADFS, authentik, Authelia, Ping, Cognito), and key stores (AWS KMS, Vault, local).
9. Rollout in five commands: `scan`, `init`, `coverage`, `enforce`, `report`.
10. Example policy (the YAML from Task 1.1 policy section, trimmed).
11. Sample evidence report excerpt (table).
12. Staying up (HA bullets, link to failure table).
13. Security: threat model link, how releases are signed, reporting, "not audited yet" status line.
14. Limits (honest list from threat model).
15. FAQ teaser: "Can signatures wait?" in three sentences with a link.
16. Contributing, license (Apache-2.0).

Writing rules: section 2.6; no fear-based language; claims only for what tests cover; anything only documented (not tested in CI) is labeled "documented".

### Task 14.2 Examples and quickstart stack

- `deploy/compose/quickstart/`: Keycloak + edge + Envoy + guard + echo API + a `client` container that runs the walkthrough and prints results, then runs `pqproxy report` and prints a summary.
- `deploy/{envoy,istio,envoy-gateway,nginx,traefik,caddy,systemd}/`: copy-paste configs identical to what `pqproxy init guard -gateway X` generates (a test asserts they match).
- `scripts/demo.sh`: updated to v0.3 (no Docker needed): demo IdP (RSA) + demo native IdP + edge + inline guard + egress, showing per-IdP policy and ending with `pqproxy report -format md` printed to the terminal.

### Task 14.3 Release notes

`CHANGELOG.md` (Keep a Changelog) with `v0.3.0` entry: added, changed (v2 format, config v2, tenants removed, pqkeygen removed), removed, security, upgrade steps. `site/content/docs/operations/upgrade-0.2-to-0.3.md`.

### Task 14.4 Launch checklist (a file, not actions)

`LAUNCH_CHECKLIST.md` for the owner, unchecked items only, since this plan doesn't push: create GitHub repo, enable private vulnerability reporting, set security email, enable Pages, enable release workflow and OCI pushes, register `pqproxy.dev` or choose a docs domain, apply to OSS-Fuzz, request an external audit (scope: guard, key-set format, countersign, policy; OSTIF/OpenSSF funding), Show HN and r/netsec post framed around answering the CNSA 2.0 vendor questionnaire for identity, contact the authors of the ML-DSA issues on authentik, Keycloak, better-auth and Go JWT libraries as early users.

Acceptance: README renders on GitHub (check relative links with htmltest against a rendered copy or a markdown link checker); quickstart test passes.

---

## Phase 15. Final verification

Run on a fresh clone in a new directory:

```sh
git clone <local path> /tmp/pqproxy-verify && cd /tmp/pqproxy-verify
make tools
make release-check
```

Then perform and record in `PROGRESS.md`:

1. Fresh-eyes test: follow `site/content/docs/quickstart` exactly as written, as a new engineer would. Fix any step that needed knowledge not on the page.
2. Threat model walk-through: for each STRIDE row, confirm the named test exists and passes.
3. Plain-words review: run every subcommand's main error paths and confirm each message follows section 2.6.
4. Dependency review: `go list -m all` matches the allowlist; `THIRD_PARTY_LICENSES.md` is current.
5. Size review: header sizes in the docs match measured values from the countersign size test.

---

## 16. Definition of done

All of the following are true on a clean clone:

1. `make release-check` exits 0 (CI-equivalent checks, integration tests with Keycloak/Envoy/NGINX/Traefik/Vault, kind + Istio + Helm e2e, signed snapshot release with SBOMs, reproducible build check).
2. The guard runs as Envoy ext_authz (gRPC v3), as HTTP forward-auth, and inline, all sharing one core, each with passing integration tests.
3. Policy supports an IdP registry and rules by IdP, route, protocol, client and path with `monitor`, `enforce`, `off`; per-IdP policy is proven by `TestPerIdPPolicy`.
4. Countersignature v2 (detached JWS over SHA-384, wrapped form) and native RFC 9964 ML-DSA tokens are both verified; wire-format vectors are committed and pass in `internal/countersign` and `pkg/verify`.
5. Key sets are signed by an SLH-DSA root, pinned by guards, cached on disk, protected against rollback; rotation is tested end to end.
6. Signers: local, AWS KMS (fake-tested), Vault Transit (fake-tested), Vault KV (real Vault tested).
7. Decision log, `/metrics`, `/coverage`, `pqproxy coverage`, `pqproxy report` work; the report maps to the vendor-questionnaire themes and contains no secrets.
8. `pqproxy scan` produces a plain report and a schema-valid CycloneDX 1.6 CBOM.
9. HA failure table rows are each covered by a test; guard pod loss during load causes zero failed requests in e2e.
10. NIST ACVP (ML-DSA, SLH-DSA) and Wycheproof vectors pass; every parser has a fuzz target; nightly fuzz workflow exists.
11. `SECURITY.md`, threat model, crypto doc, verify-release doc exist; releases are signed (cosign), have SPDX and CycloneDX SBOMs and SLSA provenance configuration; build is reproducible.
12. Helm chart lints, renders for every CI value set, validates with kubeconform, installs in e2e, and renders Istio and Envoy Gateway policies.
13. Docs site builds with no broken links, contains every page in Task 13.2, and the quickstart is executed by a test.
14. README follows Task 14.1 and leads with the positioning line.
15. Coverage thresholds in section 2.5 are met; `go test -race ./...` is clean; golangci-lint and govulncheck report nothing.
16. Nothing was pushed: `git remote -v` prints nothing, and `LAUNCH_CHECKLIST.md` lists the owner's publishing steps.

---

## Appendix A. Reason codes (exact strings)

| Code | Meaning in plain words | HTTP (enforce) |
| --- | --- | --- |
| `ok_countersig` | Verified pqproxy countersignature | 200 |
| `ok_native` | Verified native ML-DSA token from the IdP | 200 |
| `missing` | No post-quantum signature on this login | 401 |
| `malformed` | The signature value couldn't be read | 401 |
| `alg_not_allowed` | Signed with an algorithm this route doesn't accept | 401 |
| `unknown_kid` | Signed by a key this guard doesn't know (key not distributed yet?) | 401 |
| `bad_signature` | The signature doesn't match: forged or altered | 401 |
| `token_mismatch` | The signature belongs to a different token | 401 |
| `wrong_use` | A signature for another kind of login was reused here | 401 |
| `expired` / `not_yet_valid` | Outside its time window (check clocks) | 401 |
| `lifetime_too_long` | Signature lifetime longer than allowed | 401 |
| `issuer_mismatch` / `audience_mismatch` | Native token from an unexpected issuer or for another API | 401 |
| `too_large` | Request too large to check | 413 |
| `keyset_unavailable` | Guard has no keys for this IdP yet | 503 |
| `policy_off` | Policy says don't check this path | 200 |

## Appendix B. HTTP headers

| Header | Direction | Meaning |
| --- | --- | --- |
| `PQ-Countersig` | client → guard | Detached countersignature (JWS) |
| `Authorization: Bearer pqw2.…` | client → guard | Wrapped token |
| `PQ-Verified-KID`, `PQ-Verified-By`, `PQ-IdP` | guard → app | Set on allow; inbound copies stripped |
| `PQ-Monitor-Reason` | guard → app | Set on monitor pass |
| `X-PQ-Authorization` | guard → NGINX | Original `Authorization` for `auth_request_set` |
| `x-pq-tls-group` | gateway → guard | Optional, only if the gateway is configured to set it |

## Appendix C. Sizes to document

| Item | Bytes (approx.) |
| --- | --- |
| ML-DSA-44 / 65 / 87 signature | 2,420 / 3,309 / 4,627 |
| Detached countersig header, ML-DSA-65 | ~4,700 |
| Detached countersig header, ML-DSA-87 | ~6,400 |
| SLH-DSA-SHAKE-128s signature / header | 7,856 / ~10,600 |
| SLH-DSA-SHAKE-256s signature (root only) | 29,792 |
| Default NGINX header buffer | 8 KB (raise to 16 KB) |

Measure the header rows in the size test (Task 2.5) and update this table and the docs with the measured values.

## Appendix D. Sources used for this plan

- Existing code: `pq-auth-proxy` v0.2 bundle in project files.
- Design v0.2 and v0.3 pages, market-fit doc, positioning patch in project files.
- Go `crypto/mldsa` API (go1.27.3): https://pkg.go.dev/crypto/mldsa@go1.27.3
- RFC 9964 (ML-DSA for JOSE/COSE): https://datatracker.ietf.org/doc/rfc9964/
- AWS KMS ML-DSA: https://docs.aws.amazon.com/kms/latest/developerguide/mldsa.html
- Vault Transit API (ml-dsa, slh-dsa, hybrid key types, Enterprise): https://developer.hashicorp.com/vault/api-docs/secret/transit
- Envoy ext_authz v3: https://www.envoyproxy.io/docs/envoy/latest/api-v3/service/auth/v3/external_auth.proto
- Keycloak releases (26.8.0, October 2026): https://www.keycloak.org/2026/10/keycloak-2680-released.html
- NIST FIPS 203/204/205: https://csrc.nist.gov/projects/post-quantum-cryptography
