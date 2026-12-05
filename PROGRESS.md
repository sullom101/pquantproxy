# Progress

One line per finished task: date, task, and the command that proved it.

| Date | Task | Proved by |
| --- | --- | --- |
| 2026-12-04 | 0.1 Import, rename, baseline | `go build ./... && go test -race ./... && ./scripts/demo.sh`; `grep -r "pq-auth-proxy" --include='*.go' . \| wc -l` → 0 |
| 2026-12-04 | 0.2 Makefile and tools | `make tools build test lint` (0 lint issues); phase gate `make check` |
| 2026-12-04 | 1.1 Config v2 schema | `go test ./internal/config/...` (41 golden error files, YAML/JSON equivalence, suggestions, paths, env limits; `FuzzLoad`); `go run ./internal/config/gen-docs -check` |
| 2026-12-04 | 1.2 Migration from v1 | `go test ./cmd/pqproxy -run Migrate` (every v0.2 example migrates, golden output, `pqproxy check` passes on each result) |
| 2026-12-04 | 1.3 CLI dispatcher | `go test ./cmd/pqproxy -run 'Help\|ExitCodes'` (every subcommand's `-h`, golden help text, exit codes 0/1/2) |
| 2026-12-04 | 1.4 Metrics package | `go test -race ./internal/metrics` (golden exposition, overflow, concurrency; promtool skipped: not installed) |
| 2026-12-04 | 1.5 Runtime and reload | `go test -race ./internal/runtime ./cmd/pqproxy -run 'Reload\|Drain\|SIGHUP\|Serve'`; `./scripts/demo.sh`; phase gate `make check` |
| 2026-12-04 | 2.1 Algorithm registry and key interfaces | `go test ./internal/keys` (round trip for all five algorithms, unknown algorithms rejected, pinned KID derivation, wrong-length keys rejected) |
| 2026-12-04 | 2.2 SLH-DSA | `go test ./internal/slhdsa`; `make vectors` (ACVP keyGen, deterministic sigGen and sigVer for SHAKE-128s and SHAKE-256s pass); benchmarks in `site/content/docs/operations/sizing.md` |
| 2026-12-04 | 2.3 Local signer and key directory | `go test ./internal/keys/local ./cmd/pqproxy -run Keys` (permissions, staged rotation timing, export never copies seeds) |
| 2026-12-04 | 2.4 Minimal JOSE | `go test ./internal/jose`; `go test -fuzz FuzzParseCompact` and `-fuzz FuzzParseJWKS` |
| 2026-12-04 | 2.5 Countersignature v2 | `go test ./internal/countersign ./pkg/verify ./internal/proxy` (each reason, header sizes 4,767 / 6,525 bytes, wire-format vectors in both packages); `./scripts/demo.sh` |
| 2026-12-04 | 2.6 Known-answer vectors | `./scripts/fetch-vectors.sh` (reproducible, 4.9 MB); `make vectors` (26 ACVP groups / 120 tests, 87 Wycheproof tests; 57 groups skipped with listed reasons, see DECISIONS) |
| 2026-12-04 | 2.7 Fuzz targets (initial) | `make fuzz-smoke` (5 targets × 20s, no failures; later targets arrive in Phases 4 and 5) |
| 2026-12-04 | 3.1 Decision type and reasons | `go test ./internal/decision -run 'Status|WriteDeny|Reason|Passes'` (status per reason, exact deny body and WWW-Authenticate, countersign reasons map 1:1) |
| 2026-12-04 | 3.2 IdP resolution | `go test ./internal/policy -run 'Resolve'` (countersig → native → unverified iss/SAML Issuer → unknown; SCIM by path or use; SAML 2.0 and WS-Fed SAML 1.1); `go test ./cmd/pqproxy -run InitThenCheck` (overlap warning) |
| 2026-12-04 | 3.3 Rule evaluation | `go test ./internal/policy -run 'Decide|Evaluate|Overlap|Property'` (every table row, ordering, route shorthand first, 20,000-case property: no signature is never allow); `go test ./internal/proxy -run Guard` (engine wired into the inline guard) |
| 2026-12-04 | 3.4 Decision log | `go test -race ./internal/decision -run 'Rotation|Sampling|DropOrder|Redaction|DecisionLine'`; `go test ./internal/proxy -run GuardLogRedaction`; `go test ./internal/runtime -run Decisions`; `./scripts/demo.sh` |
| 2026-12-04 | Phase 3 check | `make check` (lint 0 issues, no reachable vulnerabilities, 6 fuzz targets, coverage 83.5%) |
| 2026-12-05 | 4.1 Shared guard core | `go test ./internal/proxy -run GuardCore` (header swap, spoofed PQ-* headers removed, monitor reason header, off, native allow/deny/fall-through, oversize form) |
| 2026-12-05 | 4.2 Inline guard on the core | `go test ./internal/proxy ./internal/runtime` (all v0.2 guard tests, policy per IdP, failover, form rewriting) |
| 2026-12-05 | 4.3 Envoy ext_authz gRPC | `go test -race ./internal/authz/extauthz` (allow/deny/monitor/off, header swap, oversize body, health, overload); `go test ./internal/runtime -run AuthzGRPC`; `FuzzExtAuthzCheck` in `make fuzz-smoke` |
| 2026-12-05 | 4.4 HTTP forward-auth | `go test -race ./internal/authz/forward` (Traefik/Caddy and NGINX dialects, trusted proxies incl. v4-mapped, bodies); `go test ./internal/runtime -run AuthzGRPC` (forward-auth door); `FuzzForwardAuthRequest` |
| 2026-12-05 | 4.5 Native ML-DSA token verification | `go test -race ./internal/native` (rotation, unknown-kid refresh, rate limit, bounded wait, stale and disk cache, wrong issuer/audience, expiry, not-native algorithms); `go test ./internal/proxy -run NativeTokensWithoutEdge` (demo IdP with `-native-alg`, no edge) |
| 2026-12-05 | 4.6 SAML helpers | `go test -race ./internal/saml` (Keycloak, Okta and ADFS-shaped samples in testdata, DTD/entity/depth/size limits, byte-exact Strip, InjectAfter changes nothing else); `FuzzSAMLForm` in `make fuzz-smoke` |
| 2026-12-05 | Phase 4 check | `make check` (lint 0 issues, no vulnerabilities, 9 fuzz targets, coverage 84.5%, every security package ≥ 85%); `./scripts/demo.sh` |
| 2026-12-05 | 5.1 Edge on v2 | `go test -race ./internal/proxy -run 'EdgeSignFailureAndFallback|V1Hint|WrappedTokenFlow|SAMLFlow'` (sign failure passes through and counts `result=error`, fallback key after 2 failures, `pqv1.` → malformed with hint); `go test ./internal/keys -run Breaker` (2 s timeout, 60 s open) |
| 2026-12-05 | 5.2 Egress on v2 | `go test -race ./internal/proxy -run 'EgressSCIM|SLHDSAOnlyWhenListed|NoIDPClaimUsesSingleOwner|BuildEgressAlgorithm|SCIMThroughEgress'` (use scim, reuse until 80% of egress_ttl, SLH-DSA only when listed, header about 10.6 KB) |
| 2026-12-05 | 5.3 Signed key-set format | `go test -race ./internal/keyset` (bad root signature, rollback, mismatched KID, IdP mismatch, expired-but-used, two roots, staged rotation, publisher seq and re-sign, fetcher ETag/cache/limits; 90% coverage); `FuzzKeysetParse`; `go test ./internal/proxy -run KeysetPublishAndFetch`; `go test ./cmd/pqproxy -run 'RootCommands|StaticKeysetWarnings'` |
| 2026-12-05 | Phase 5 check | `make check` (lint 0 issues, no vulnerabilities, 10 fuzz targets incl. FuzzKeysetParse, coverage 84.7%, every security package ≥ 85%); `./scripts/demo.sh` (SCIM through egress now 201) |
| 2026-12-05 | 6.1 AWS KMS | `go test -race ./internal/keys/awskms` (fake KMS: wrong spec/usage, spec mismatch, bad public key, failed probe, short signature, outage, endpoint and region from env; 92%); `go test ./internal/proxy -run BuildAWSKMS` (fallback key, algorithm mismatch) |
| 2026-12-05 | 6.2 Vault Transit | `go test -race ./internal/keys/vault ./internal/keys/vaulttransit` (token/Kubernetes/AppRole login, renewal, re-login on 403, rotation with probe, pinned key_version, PEM/base64 public keys); `go test ./internal/proxy -run BuildVaultBackends` (Transit SLH-DSA root, ML-DSA root refused) |
| 2026-12-05 | 6.3 Vault KV | `go test -race ./internal/keys/vaultkv` (version polling, kid check); `go test ./cmd/pqproxy -run KeysGenerateVaultKV`; real Vault dev server test follows in Phase 9 |
| 2026-12-05 | 6.4 Signer selection and checks | `go test ./internal/keys/...`; `go test ./cmd/pqproxy -run CheckBackends` (golden per backend in `cmd/pqproxy/testdata/check/`, local-key warning); `go test ./internal/runtime -run StatusShowsSigner` |
| 2026-12-05 | Phase 6 check | `make check` (lint 0 issues, no vulnerabilities, 10 fuzz targets, coverage 85.1%, every security package ≥ 85%) |
