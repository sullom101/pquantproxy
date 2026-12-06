# Decisions

Choices the plan left open, or places where the plan could not be followed as
written. Newest at the bottom. Each entry says what was decided and why.

## Phase 0

- **Source of PLAN.md.** The prompt pointed at a claude.ai project link that this
  session could not open. The same plan (with the same prompt text) was found in
  the owner's artifact "pquantproxy implementation plan" and copied into PLAN.md.
- **Import path.** No `pq-auth-proxy.bundle` was available, so the zip import
  route from PLAN.md 0.2 was used: `git init`, commit "import v0.2".
- **v1 countersignature context string.** Renaming the module also renamed the
  v0.2 ML-DSA context string from `pq-auth-proxy/countersig/v1` to
  `pquantproxy/countersig/v1`, so the acceptance grep finds no old name. The v1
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
  `internal/keyring`, and `cmd/pquantproxy` (the serve loop: admin endpoints,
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
  `pquantproxy config migrate`; the v0.2 example files are kept as test data in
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
  is gone: `pquantproxy keys generate|rotate|list|export-public|verify` replace
  it, and `keys generate -tls DIR` replaces `pqkeygen -tls`. `pquantproxy init`
  now writes `pquantproxy.yaml` and copies trusted public keys into `trust/`.
  Single-route container mode keeps `PQUANTPROXY_<FLAG>` variables; a flag given
  on the command line wins over the variable.
- **Admin.** Default address `127.0.0.1:9090` (PLAN) instead of v0.2's
  `127.0.0.1:9901`. `/debug/vars` (expvar) is no longer served; metrics are
  at `/metrics`. The v0.2 guard counters move to the metrics package with the
  guard refactor in Phase 4.
- **Reload limits.** A reload that adds, removes or moves `listen`, `admin`,
  `tls`, `tls.policy` or a tunnel is refused with "restart pquantproxy to apply
  that change"; the running config stays.
- **Metric overflow.** When a metric reaches its series cap, the whole new
  label set is folded into one series whose labels are all `other`, so the
  output keeps a fixed label set.

## Phase 2

- **SLH-DSA library.** Go 1.27's standard library has no SLH-DSA, so
  `internal/slhdsa` wraps `github.com/cloudflare/circl/sign/slhdsa` at
  v1.6.5 (the newest release). The package exists at that version and passes
  the ACVP keyGen, sigGen and sigVer vectors for SHAKE-128s and SHAKE-256s.
  circl brings `golang.org/x/crypto` v0.54.0 and `golang.org/x/sys` v0.47.0
  as indirect dependencies; nothing in pquantproxy imports them directly.
- **ML-DSA private keys** are stored as the 32-byte FIPS 204 seed; SLH-DSA
  private keys as the FIPS 205 private key encoding (64 or 128 bytes),
  because FIPS 205 has no shorter seed form that circl accepts.
- **Hedged signing.** ML-DSA signs through `crypto/mldsa` `Sign`, which is
  hedged; SLH-DSA through circl `SignRandomized` with `crypto/rand`.
- **Key folder.** The `next` file holds the staged KID on its first line and
  `staged=<RFC 3339 time>` on the second, so `rotate --promote` can tell when
  `max_ttl` has passed without trusting file times. `--promote` takes
  `-max-ttl` (default 1h, the edge default) because the key folder does not
  know which config uses it. The first key generated in a folder becomes
  active; later `keys generate` calls add keys without switching (switching
  is what `rotate` is for). Seed files with any group or other permission
  bit are refused (`0400` and `0600` load). Key folders from pq-auth-proxy 0.2 (an
  `alg` file and date-based key names) are refused with a message to create
  new keys: 0.2 countersignatures stop working anyway (see migration), so
  guards must receive new public keys in either case. Publishing staged keys
  to guards through key sets comes with Phase 5; until then `--stage` tells
  the operator to run `keys export-public`.
- **Removed `internal/keyring` and the v1 countersignature code.** Replaced
  by `internal/keys`, `internal/keys/local` and countersignature v2; their
  tests were replaced by tests of the new packages, not dropped.
- **Field names.** PLAN writes `IdP` in Go APIs; the code uses `IDP` (Go
  initialism style, which the linter enforces). The JSON name stays `idp`.
- **Countersignature checks, order.** Parse and allowlist (`malformed`,
  `alg_not_allowed`), payload shape (`malformed`), KID lookup
  (`unknown_kid`), header alg must equal the trusted key's alg
  (`alg_not_allowed`; the key decides how to verify, never the header),
  signature (`bad_signature`), then token hash, use and times. Nothing about
  the token or times is reported before the signature verifies. `exp` is
  compared with skew on both sides; `exp <= iat` is `malformed`.
- **Edge `iss` and guard lifetime.** The edge writes `iss` as
  `https://<route match.host>` (empty when the route has no host) and `idp`
  as the route's `idp`. Guards reject countersignatures that live longer
  than 24h, the largest `max_ttl` an edge accepts. Per-IdP algorithm lists
  filter which trusted keys each IdP contributes; the guard accepts the
  union of all IdPs' algorithms until per-IdP resolution in Phase 3.
- **Forms.** The edge marks a countersignature on a `wresult` field as
  `use: wsfed` and any other form field as `use: saml`.
- **JOSE.** Size limits: 128 KiB compact JWS (largest SLH-DSA signature is
  about 40 KB encoded), 4 KiB header, 1 MiB JWK set, JSON depth 16. Unknown
  header members are ignored except `crit` and `b64`, which are refused. A
  JWK with any private member (`priv`, `d`, ...) fails the whole set. AKP
  JWKs may carry the IdP's own `kid`; only keys from pquantproxy key sets must
  carry the derived KID.
- **`pkg/verify` API.** Own exported types (no internal types leak):
  `NewKeySet`, `LoadDir`, `Verify`, `Unwrap`, `Reason`, `IsWrapped`. Zero
  `Options` mean: any use, now, 60s skew, no lifetime limit, all algorithms.
- **Known-answer vectors, sources.** ACVP-Server commit `c719d09b…`
  (`ML-DSA-keyGen-FIPS204`, `ML-DSA-sigGen-FIPS204-tr1` because only that
  revision gives seed-format keys, `ML-DSA-sigVer-FIPS204`, and the three
  `SLH-DSA-*-FIPS205` sets) and Wycheproof commit `c0cfeee0…` (the three
  `mldsa_*_verify_test.json`). Trimming keeps one positive test per runnable
  group (shortest first), every negative sigVer test of runnable groups, and
  for Wycheproof every group and every flag at least once: 4.9 MB in all.
  The trimmer is Go (`test/vectors/trim`) so the script needs only git and go.
- **Known-answer vectors, the 30 % skip rule is impossible as written.**
  ACVP now ships many interface variants that `crypto/mldsa` does not expose
  (expanded private keys, caller-supplied `rnd`, HashML-DSA, the internal
  interface on raw messages, external-mu verification) and circl does not
  expose the SLH-DSA internal interface. 57 of 83 groups (69 %) cannot run,
  none of them used by pquantproxy. Closest safe alternative, enforced by
  `TestVectorsACVP`: every skip must come from the fixed list of
  unsupported interfaces in `test/vectors/support.go` and is logged with its
  reason; any group of an interface pquantproxy relies on (keyGen, pure external
  signing with seed keys, pure external verification) must run, for every
  supported parameter set and mode; a runnable group with no tests fails.
  Groups that cannot run are kept with an empty test list so the record of
  what was skipped stays in the repository. SLH-DSA pre-hash and randomized
  groups run against circl directly.
- **Fuzzing limits.** "No allocation over 64 MiB" is enforced by the size
  limits every parser checks before decoding (config 1 MiB, JWS 128 KiB, JWK
  set 1 MiB, wrapped value about 214 KiB); seed corpora live in each
  package's `testdata/fuzz`.

## Phase 3

- **Extra reason `idp_forbidden`.** The plan asks for a 403 "when policy
  forbids the IdP" but lists no reason for it. Added `idp_forbidden` so the
  status, the log line and the metric all say the same thing.
- **Requests that carry nothing to check.** A guard request with no bearer
  token, no protected form field and no countersignature (a static file, a
  page behind the app's own session cookie) is not a login. It is forwarded
  without a decision or a log line, as in 0.2; the app applies its own
  rules. Every request that does carry a token or assertion goes through
  the policy engine, so "no signature is never allowed" holds for logins.
- **Route `mode: off` is a real mode.** 0.2 treated `off` as monitor. The
  engine now passes such requests unchanged with outcome `off`
  (`policy_off`), still unwrapping valid countersignatures; `RouteMode`
  and `pquantproxy check` report it as off.
- **A key only speaks for its own IdP.** A guard trusts each key folder for
  one IdP. A countersignature whose `idp` names a different IdP than the
  one whose folder holds the key fails as `unknown_kid`, so one edge's key
  cannot vouch for another IdP's logins.
- **No matching rule means enforce.** The default rule always matches, but
  an engine built without one enforces rather than passing requests.
- **Decision log queue.** When the 10,000-line queue is full: an incoming
  allow is dropped; any other line evicts the oldest queued allow; with no
  allow left, a `monitor_pass` or `off` line is dropped; denies and policy
  changes are always queued, even past the limit. Lines queued after
  shutdown starts are dropped.
- **Decision log timestamps** have millisecond precision in UTC, as in the
  plan's example line; policy_change lines use the same format.
- **Subject HMAC key** must be at least 32 bytes (a trailing newline is
  ignored); a shorter key stops startup with the command to make one.
- **Changing `decision_log` needs a restart,** like moving a listener: the
  log stays open for the life of the process.
- **Old expvar guard counters removed.** `pq_tokens_verified`,
  `pq_assertions_verified`, `pq_rejected_by_reason` and
  `pq_passed_in_monitor_mode` are replaced by `pquantproxy_decisions_total`.

## Phase 4

- **Work on a branch per phase.** From Phase 4 on, each phase is built on a
  local `phase-N` branch and merged into `main` when its checks pass
  (user request, 2026-12-05). Phases 0 to 3 were committed on `main`.
- **gRPC modules and what they pull in.** `google.golang.org/grpc` v1.85.0,
  `google.golang.org/protobuf` v1.36.12 and
  `github.com/envoyproxy/go-control-plane/envoy` v1.40.0 are on the
  allowlist. They bring indirect modules not on it: `github.com/envoyproxy/go-control-plane`
  (root module of the same project), `github.com/cncf/xds/go`,
  `github.com/envoyproxy/protoc-gen-validate`, `cel.dev/expr`,
  `github.com/planetscale/vtprotobuf` and `google.golang.org/genproto/googleapis/{api,rpc}`.
  They are needed by the generated Envoy types and cannot be left out
  without hand-writing the ext_authz protobufs. pquantproxy code imports only
  `genproto/googleapis/rpc/status` (the type of `CheckResponse.status`).
- **GuardRequest has a Route field.** The plan's `Request` has none, but
  the gateway front doors serve many routes on one listener, so the front
  door matches the route (host, then longest path prefix) and passes its
  name in.
- **No route means 403.** A gateway asking about a host and path that no
  authz route covers gets a deny with reason `idp_forbidden` and the
  message "No pquantproxy route covers this host and path", so a gap in the
  config never lets traffic through.
- **Off still unwraps.** With mode `off`, a valid wrapped token is still
  replaced by the original (as the plan's table says for inline), so the
  app can read it. Nothing else changes.
- **`authz.tls_group_header`** (default false) is a new config field: the
  gateway's `x-pq-tls-group` header is trusted only when it is set. Envoy
  has no field for the negotiated group, so the docs point to its
  `ssl.curves.*` statistics instead.
- **Dynamic metadata** is returned on `CheckResponse.dynamic_metadata`
  (the field on `OkHttpResponse` is deprecated), on allows and denies,
  with `pquantproxy.idp`, `pquantproxy.reason`, `pquantproxy.decision` and `pquantproxy.rule`.
- **Partial bodies count as too large.** If Envoy's `Content-Length` is
  larger than the body it sent, the form is treated as too large to check.
- **Forward-auth also reads a body** when a gateway sends one (within
  `max_request_body`), so forms can be checked by gateways that forward it.
- **Changing `authz` needs a restart,** like moving any listener.
- **Gateway setup notes** are in `docs/GATEWAYS.md` until the docs site
  arrives in Phase 13.
- **Native JWKS over http only for loopback.** Discovery and JWKS must use
  https, except http to localhost or a loopback address (the demo IdP and
  tests). Redirects are not followed.
- **Native keys need a kid, tokens need exp.** JWKS entries without `kid`
  are ignored (a token's `kid` must pick the key); a token without `exp`
  fails as `malformed`.
- **Not native means no signature.** A bearer JWT whose `alg` is not
  ML-DSA-44/65/87 (classical, composite such as `ML-DSA-65-ES256`, or
  SLH-DSA) is treated as having no post-quantum signature (`missing`),
  as the plan says ("fall through").
- **Native IdP chosen by the unverified iss.** The token's `iss` picks the
  IdP whose keys are tried; a native token from an issuer no native IdP
  lists fails as `issuer_mismatch`. The signature is then checked with
  that IdP's keys only.
- **Requests wait for a running fetch.** A request whose kid is unknown
  waits (at most 500 ms) for a JWKS fetch that is already running, such as
  the first one at startup, as well as for the one it starts.
- **JWKS cache file** is `<cache_dir>/<idp>.jwks.json`, written atomically.
- **`proxy.Build` takes `Hooks`** (decision and JWKS-fetch callbacks)
  instead of a single decision callback, so the runtime can count
  `pquantproxy_native_jwks_fetch_total` and set `pquantproxy_keyset_age_seconds`.
- **The guard strips the countersignature field byte for byte.** 0.2
  re-encoded the whole form (`url.Values.Encode`), which could reorder
  fields and change how the assertion was escaped. `saml.Strip` removes
  only the `PQCountersig` pairs and keeps every other byte, so the
  assertion reaches the app exactly as the IdP encoded it.
- **Form field matching.** `saml.FindFields` matches `name` and `value`
  attributes only when they are real attributes (quoted or unquoted, any
  case), not parts of other names such as `data-name`; the first of each
  wins; empty values are skipped.
- **Assertion XML limits** are those of the plan (1 MiB decoded, depth 64,
  no DTDs, only the five predefined entities) and are now also used when
  policy reads an assertion's issuer, replacing Phase 3's own reader.

## Phase 5

- **Fallback signer as a breaker in `keys`.** `keys.Breaker` picks the key
  per call (primary, or the fallback for 60 s after 2 failures in a row) and
  wraps each call in the 2 s timeout. Edge and egress take an optional
  `Fallback` signer; Phase 6 fills it from `signer.kms.fallback_key_id`. The
  KID and algorithm in the JWS header always come from the signer that
  actually signs.
- **Old expvar counters removed from edge and egress.**
  `pq_tokens_countersigned`, `pq_assertions_countersigned` and
  `pq_sign_errors` are replaced by `pquantproxy_countersign_total{route, kind,
  result}`, where `kind` is the countersignature use.
- **Egress `idp`.** Egress countersignatures carried no `idp`, so Phase 4
  guards (which check that the key is trusted for the named IdP) refused
  them as `unknown_kid`. Fix: an egress route may set `idp` (the name the far
  guard uses for it); when a countersignature has no `idp`, the guard uses
  the key's owner if exactly one IdP entry trusts that key, and refuses
  otherwise. This keeps the rule that a key trusted for IdP A can never speak
  for IdP B.
- **SLH-DSA egress key.** `countersign_algorithm: SLH-DSA-SHAKE-128s` uses
  the signer folder's active key if it is SLH-DSA, else the SLH-DSA key with
  the lowest KID in the same folder. No second folder setting is needed.
- **0.2 values.** `pqv1.` values (wrapped bearer, detached header or form
  field) map to `countersign.ErrV1`, which is `malformed`; the guard log line
  carries `hint="this is a pq-auth-proxy 0.2 countersignature; upgrade the edge"`.
- **Key set roots.** `pquantproxy root init` makes an ordinary key folder
  holding one SLH-DSA key, plus `root.jwk` (an AKP JWK) for guards. It is
  not `root.pub` because key folders read `*.pub` files as keys named by KID.
  Pinned roots must be SLH-DSA. Tests use ML-DSA-44 roots (by widening
  `RootAlgorithms` in `TestMain`) because SLH-DSA signing takes seconds under
  the race detector; `TestSLHDSARoot` checks the production rule with a real
  SLH-DSA root.
- **Offline root file.** `keyset.publish.root.file` (new field) serves a set
  signed by `pquantproxy root sign`. `root sign -keys DIR -idp NAME` builds the
  set from a key folder, so no separate "unsigned" step is needed; `-keyset-in`
  adds a signature to an existing file (root rotation).
- **Seq.** `seq = max(last + 1, now in seconds)`, with the last value kept in
  `<signer dir>/keyset-seq`. It keeps growing even if that file is lost or
  read-only. Several edge replicas may publish different seqs; guards keep
  the highest and count the others as `rollback`.
- **Retired keys.** `keys rotate --promote` records the old key in the
  key folder's `retired` file with the time. The publisher lists a retired
  key until `retired + max_ttl` (the largest max_ttl/form_ttl of the edge
  routes); a retired key with no recorded time stays until deleted.
- **Key set age** counts from the last time the set was confirmed current
  (a 200 or 304), not from its `iat`, so the "stale for 1 h" alert works
  even though sets are re-signed only every half validity.
- **keyset_unavailable.** When a countersignature's key is unknown and the
  (unverified) `idp` claim names an IdP whose fetched set has not loaded,
  the reason is `keyset_unavailable` (503) instead of `unknown_kid`. The
  claim only chooses between two refusals. `/readyz` fails until every
  fetched set is loaded (network or cache); an expired set counts as loaded.
- **One IdP per published set.** `keyset.publish` requires the edge routes
  in that process to front exactly one IdP.
- **countersigned_by.ca** (new field) for edges with an internal CA. Default
  `cache_dir` is `/var/lib/pquantproxy` when it exists and is writable, else
  `./cache`.
- **`pquantproxy check` builds the runtime**, so with an online root it signs a
  key set and advances `keyset-seq`. Harmless (seq only grows).

## Phase 6: Key storage backends

- **AWS KMS names** (checked 2026-12-05 against
  https://docs.aws.amazon.com/kms/latest/developerguide/mldsa.html and the
  `Sign` API reference): key specs `ML_DSA_44|65|87`, signing algorithm
  `ML_DSA_SHAKE_256`, message type `RAW` (limit 4096 bytes; the JWS signing
  input is far smaller). `EXTERNAL_MU` also exists and is not used.
- **AWS SDK modules.** `aws-sdk-go-v2` core v1.49.0, `config` v1.33.26,
  `service/kms` v1.63.3. `credentials` (for `stscreds` with `role_arn`) and
  `service/sts` come with `config` already; they are part of the allowlisted
  SDK, not new dependencies.
- **KMS startup checks** use `GetPublicKey` (it returns key spec and usage),
  so the role needs only `kms:GetPublicKey` and `kms:Sign`.
  `fallback_key_id` must have the same key spec as `key_id`; its region is
  taken from its ARN when it has one.
- **Vault Transit names** (checked against
  https://developer.hashicorp.com/vault/api-docs/secret/transit): `type
  ml-dsa` with `parameter_set` 44/65/87; SLH-DSA by type name
  (`slh-dsa-shake-128s`, `slh-dsa-shake-256s`). The docs mark these
  Enterprise and experimental and do not pin the `public_key` encoding, so
  pquantproxy accepts PEM SubjectPublicKeyInfo, base64 DER SubjectPublicKeyInfo,
  or base64 raw FIPS 204/205 bytes. Every new version is checked with a test
  signature before use. Signing pins `key_version` so a signature always
  matches the KID in the header.
- **Keys seen since start.** For Vault backends the edge's own verifier and
  the published key set include every key used since the process started
  (current: active, fallback: next, older: retired), so tokens signed before
  a Vault rotation still unwrap.
- **Algorithm must match.** If the backend's key algorithm differs from
  `signer.algorithm` (set by the profile) the proxy refuses to start.
- **SLH-DSA egress keys** stay `local` only: KMS has no SLH-DSA, and the
  rarely used break-glass algorithm does not justify a second remote key.
- **Vault login.** Token file re-read every minute; Kubernetes and AppRole
  tokens renewed at 2/3 of the lease, with a new login when renewal fails or
  Vault answers 403. Vault must be https except to localhost.
- **`keys generate -vault-kv`** reads `VAULT_ADDR`, `VAULT_TOKEN` and
  `VAULT_CACERT` (the standard Vault CLI variables) instead of new flags.
- **Local-key warning.** `pquantproxy check` warns whenever a config with an edge
  route signs with a `local` key. The edge cannot see whether guards enforce,
  so it warns for every edge (simplest safe reading of "edge in front of an
  enforced IdP").
- **Keys doc location.** The warning says "see docs/keys"; until the site
  exists (Phase 13) the page is `docs/KEYS.md` and moves to
  `site/content/docs/keys/` then.
- **Test fakes** `internal/keys/awskms/kmstest` and
  `internal/keys/vault/vaulttest` are excluded from the coverage gate (test
  helpers, like the other `*test` packages).
- **Vault HTTP timeout** is 30 s, an outer limit. Token signing has its own
  2 s deadline from the breaker, and SLH-DSA root signatures (key-set
  publishing) can take several seconds.

## Phase 7: Operator experience

- **init v2 replaces the 0.2 flag form.** `pquantproxy init -idp/-app/-client`
  is gone; `init edge|guard|egress|quickstart` replace it (0.3 is a breaking
  release; the demo script, compose file and README use the new form).
- **Trust bundles** are a folder with `idp.json` (the IdP registry entry,
  with paths relative to the bundle), the files it names (`root.jwk`,
  `edge-ca.pem` for a self-signed edge, or `keys/` for an egress) and a
  README. `init guard -trust A,B` copies each into `trust/<idp-name>/` and
  rewrites the paths. A machine-readable file avoids parsing a YAML snippet.
- **Edge-only processes** no longer need `countersigned_by` or `native` on
  their IdP: with no guard route nothing is verified against the registry,
  and a KMS or Vault edge has no public-key folder to name. The rule still
  applies whenever a guard route exists.
- **init edge public URL** (for the bundle's `keyset_url`):
  `https://<idp-host or listen IP or localhost>:<port>`, overridable with
  `-public-url`. The listen IP is used because `localhost` may resolve to
  `::1` while the edge listens on `127.0.0.1`.
- **Interactive init** asks only for missing required values, and only when
  stdin is a terminal; otherwise it lists the missing flags and exits 2.
- **Remote signers in init** write `token_file: vault-token` for Vault (the
  operator adds the token or switches to Kubernetes/AppRole), and put the
  "create the key" steps before "check" in `NEXT_STEPS.md`.
- **`check -offline` with KMS or Vault** builds with a throwaway local key of
  the same algorithm (and a throwaway SLH-DSA root for a Transit root), so it
  contacts nothing and still checks everything else. The summary says the
  key was not contacted.
- **First key-set fetch retries** after 1 s, doubling up to the poll
  interval, until a set is loaded, so a guard started before its edge is
  ready within seconds instead of a minute.
- **Gateway snippet sizes.** Header need per algorithm is estimated as 2 KiB
  (original token) + base64url signature + 600 bytes. NGINX buffers get a
  power of two with 25% headroom: 16k for ML-DSA, 32k when SLH-DSA is
  accepted. Envoy's default 60 KiB header limit needs no change. Istio
  (`envoyExtAuthzGrpc` with `includeRequestBodyInCheck`) and Envoy Gateway
  (`SecurityPolicy` v1alpha1 `extAuth.grpc` with `bodyToExtAuth`) snippets
  follow those projects' documented fields; Phase 9 integration tests run
  them for real.
- **check v2 output.** Always three parts: "What this proxy will do",
  "Problems that stop it from starting", "Things to look at" (numbered, each
  with `Fix:`). Each finding has a stable `check` ID in `-json` (for CI
  filters): local-key, tls-pq-preferred, self-signed-cert, cert-expiry,
  cert-host, plain-listener, trusted-proxies, private-keys-in-trust,
  monitor-mode, single-upstream, plain-upstream, upstream-unreachable,
  issuer-overlap, keyset-expiring, keyset-fetch, plain-tunnel, header-limit,
  cnsa2, decision-log-stdout, replicas, enforce-coverage, coverage-unknown.
- **Readable private keys** are a startup problem, not advice: the key
  loader already refuses them with the `chmod 600` fix, so the old advice
  could never show and was removed.
- **"Production-looking"** (for the decision-log check) means a guard with a
  real (not self-signed) certificate, or an authz listener on a non-loopback
  address.
- **trusted_proxies too broad** means an IPv4 prefix shorter than /8 or an
  IPv6 prefix shorter than /16 (0.0.0.0/0 and ::/0 included).
- **Header limit** comes from `-gateway-limit` or from
  `large_client_header_buffers` in `nginx-pquantproxy.conf` next to the config
  (written by `init guard -gateway nginx`), and is compared with the
  largest header an accepted countersignature algorithm needs.
- **Coverage before enforce** (`check -admin`) uses the 24 h window of
  `/coverage` and warns for each enforced route, or enforced IdP rule, that
  still saw monitor passes. The `/coverage` document type
  (`internal/coverage`) is defined here and served in Task 7.4.
- **Online key-set check.** Without `-offline`, check fetches and verifies
  each guard's `keyset_url` against its pinned roots and warns when it
  cannot, or when the set expires within 14 days.
- **Header budget counts the encoded token.** `countersign.HeaderBudget`
  now adds the base64url size of a 2 KiB token (2,731 bytes) plus 800
  bytes of header name, protected header and payload. The first estimate
  used the raw token size and was about 700 bytes short; a test now signs a
  real wrapped header with every algorithm and checks it fits.
- **scan: CBOM schema and validator.** The CycloneDX 1.6 schema files
  (`bom-1.6.schema.json`, `spdx.schema.json`, `jsf-0.82.schema.json`) are
  copied from cyclonedx-go v0.12.0 into `internal/cbom/testdata/`. No JSON
  Schema library is on the allowlist, so the test carries a small draft-07
  validator for the keywords the schema uses. It fails on any keyword it
  does not implement, and a test checks that it rejects broken documents.
- **scan: security levels.** `nistQuantumSecurityLevel` follows FIPS
  203/204/205 (ML-DSA-44/65/87 = 2/3/5, SLH-DSA-SHAKE-128s/256s = 1/5,
  ML-KEM-768/1024 = 3/5). A hybrid TLS group gets its ML-KEM level.
  Classical algorithms get 0. SHA-256 is level 2 and SHA-384/512 level 4,
  from NIST's collision-based categories.
- **scan: header probe sizes.** The largest probe is 11 KB, as PLAN asks,
  so the scan can confirm ML-DSA-65 and ML-DSA-87 fit but not
  SLH-DSA-SHAKE-128s (about 13.7 KB). It says so as INFO instead of
  guessing. A probe counts as refused on 400, 413, 431 or 494 (unless the
  plain request got the same status) or on a dropped connection. The advice
  sizes buffers for ML-DSA-87 with a quarter of headroom (16k), with the
  SLH-DSA size in brackets (32k).
- **scan: exit codes and credentials.** Exit 0 when every target was read
  (warnings do not fail the command), 1 when a target could not be read
  at all, 2 for a bad command line. URLs with a user name or password are
  refused. Requests carry no cookies, Authorization header or client
  certificate. `-ca FILE` adds private CAs to the system roots.
- **coverage: 5-minute buckets.** The rolling 1 h and 24 h windows are
  sums of 5-minute buckets (288 per day), so a window can include up to 5
  minutes more than its name says. Counts since start are kept separately.
  Memory is bounded: at most 200 clients per row and bucket (the rest count
  as `(other)`) and 10,000 IdP/route/protocol rows. Restarting a guard
  resets its counts; the decision log is the long-term record (Task 7.6).
- **coverage: what counts.** CHECKED is every request except `off`.
  PQ-SIGNED is `allow` (a valid post-quantum signature). Coverage is
  PQ-SIGNED ÷ CHECKED. "Ready to enforce?" is yes when there were no
  monitor passes in the window and at least `-min` (default 100) checked
  requests. Denials do not block readiness: they are already blocked.
- **coverage: merging.** `pquantproxy coverage` sums the rows of every guard.
  Client lists merge each guard's top 5, so a client that is in no guard's
  top list is not named. The command exits 1 if any guard could not be
  read, after printing what the others reported.
- **enforce/monitor: in-place YAML edits.** The YAML file is parsed with
  yaml.v3 only to find positions. The command then changes just the bytes
  of the `mode` value, or inserts one line or one rule block, so comments,
  key order and layout stay the same. Configs written in flow style
  (`{...}`) are refused with a request to edit by hand. JSON configs are
  rewritten with sorted keys and two-space indentation. The edited bytes
  must load as a config before they are written, and they are written
  atomically with the file's existing permissions.
- **enforce/monitor: targets.** `-route NAME` (also the default
  `route-<n>` names), `-rule NAME`, or `-idp NAME`. For `-idp`, the rule
  whose match is only that IdP changes; if there is none, a rule
  `idp-<name>` is appended to `policy.rules`. Route modes and earlier
  rules win over that rule, so the command prints a note for each one
  that can.
- **enforce: when it refuses (without -force).** Any guard's `/coverage`
  cannot be read, no admin address is known, the guards saw no checked
  requests for the target in 24 h, any monitor pass for the target in
  24 h, or fewer than 2 guard copies. The copy count comes from
  `-replicas`, else `replicaCount` in `-helm-values`, else how many guards
  answered. "No traffic" also refuses: without data nobody can say who
  would be blocked.
- **enforce/monitor: follow-up.** Both print `kill -HUP $(pgrep -x
  pquantproxy)` and `helm upgrade pquantproxy deploy/helm/pquantproxy --reuse-values
  --set-file config=FILE`. Phase 10's chart takes the config through a
  `config` value so this command works as printed.
- **report: questionnaire source.** The ASD/CISA/NSA document
  "Post-quantum questions to ask your vendors" (November 2026) is listed on
  cyber.gov.au, but both the PDF and the page timed out from the build
  machine on 2026-12-05, so it could not be read. As PLAN asks,
  `internal/report/mapping.yaml` refers to it by title and date, uses
  PLAN's themes rather than the document's headings, and invents no
  question numbers. When the document can be read, re-map by its headings.
- **report: key rotation history.** Guards now write a `keyset_loaded`
  line to the decision log each time they start using a key set (the
  cached one at start, then each new sequence number): IdP, seq, issue
  and expiry times, key IDs and root algorithm. Section 6 is built from
  these lines, deduplicated by IdP and seq. Guards that use a key folder
  log none; section 5's first and last use of each key ID covers them.
- **report: privacy.** The report reads but never writes request IDs or
  subjects. The decision log has no IP field. With `-include-subjects
  -subject-key FILE`, users with unsigned logins are listed as
  `hmac:` plus the first 24 hex characters of HMAC-SHA256(key, subject).
  Both flags are required together.
- **report: HTML check.** No HTML validator is on the allowlist. The test
  parses the page: doctype, every element closed in order, no scripts and
  no external `src`/`href`. html/template escapes all data.
- **report: period.** `-since 30d` (days or a Go duration) ending now.
  Lines that are not valid JSON are counted and reported in section 8.
  Files are gzip-decompressed when they start with the gzip magic bytes,
  whatever their name.
- **SIGHUP test waits longer for the edge.** Since init v2, edges have an
  SLH-DSA-SHAKE-256s root, and the edge signs its key set with it at start
  and on each reload. Under the race detector one SLH-DSA signature takes
  over 20 seconds, so `TestServeReloadsOnSIGHUP` now allows 3 minutes for
  readiness and for the reload to finish. Its assertions are unchanged.

## Phase 8

- **Failure tests drive a real guard.** `internal/runtime/failure_test.go`
  starts the guard with `Run` and talks to it through the forward-auth or
  ext_authz door, with in-process key-set, JWKS and token servers. The
  "gateway" in those tests is a small function that copies Envoy's
  ext_authz behaviour: try each guard, move on when one is unreachable or
  answers UNAVAILABLE, then apply `failure_mode_allow` (403 when false,
  Envoy's default `status_on_error`). Phase 9 runs the same rows against
  a real Envoy.
- **When may a gateway fail open?** `config.FailOpenSafe()` is true only
  when no guard route, policy default or policy rule enforces. The Helm
  chart (Phase 10) sets `failure_mode_allow` from it, and `pquantproxy check`
  prints which way the gateway should fail and the break-glass step
  (switch rules to monitor and redeploy).
- **KMS outage in tests.** The edge's signer is wrapped so its Sign calls
  fail, the same way a KMS outage reaches the breaker. The breaker and
  pass-through do not depend on the backend, and the aws-kms fake is
  already tested on its own in Phase 6.
- **Stale key sets.** A fetched key set is stale when it was last
  confirmed current more than one hour ago (`keyset.StaleAfter`). It is
  still used; `/status` shows `"stale": true` and the alert (Phase 10)
  fires on `pquantproxy_keyset_age_seconds > 3600`. A 304 answer now updates
  the cache file's time, so the age survives a restart.
- **Full disk.** A failed decision-log write no longer only records the
  first error: each lost line counts in
  `pquantproxy_decision_log_dropped_total` (with its outcome), and a warning
  is logged at most once a minute. Deciding never waits for the log. The
  queue size is now an option (`decision.Options.QueueSize`), so tests
  can fill it.
- **Failed checks and IdP names.** A countersignature that does not verify
  (for example, not valid yet) is recorded with IdP `unknown`, because
  its claims are not trusted. A native token is named by its issuer even
  when rejected. The tests assert this behaviour as it is.
- **Test fixture restarts.** Each `fixture.start` now has its own result
  channel, so a test can stop and start the same guard.
- **Load generator.** `pquantproxy bench-authz` lives in
  `cmd/pquantproxy/loadtest` and is a hidden command: it runs when typed and
  has `-h`, but is not in the command list or in "did you mean"
  suggestions (new `cli.Command.Hidden`). It sends at a fixed rate
  (open loop) and measures each check from when it was due, so a slow
  guard cannot hide its delay by slowing the sender. Checks that cannot
  start because 512 are already waiting are counted as not sent and make
  the command exit 1.
- **Latency budget test.** `TestLatencyBudget` (p99 < 2 ms at 1,000
  checks per second for 5 s, in-process guard over loopback gRPC) is
  skipped with `-short` and under the race detector, which slows code
  down several times. `make check` still runs it, now in its own
  `make latency` step (see "First CI run on GitHub").
- **Help printed twice.** Found while adding the hidden command: on `-h`
  the flag package printed the help to stderr and pquantproxy printed it
  again to stdout. Help now goes to stdout once for `-h`, and to stderr
  only after a flag error.
- **SIGTERM test uses a real signal.** `TestSIGTERMDrainsAndFlushes`
  runs `pquantproxy run` in-process and sends SIGTERM to the test process after
  readiness (by then the handler is installed). It checks readiness fails
  first, a check during `drain_delay` is answered, the exit code is 0,
  and every decision (including the one during the drain) is in the log.
- **GOMAXPROCS.** Go 1.25+ follows the cgroup CPU limit on Linux when
  go.mod says go 1.25 or later. This cannot run on the macOS test host,
  so a test pins the go.mod version and the absence of a GODEBUG that
  turns it off, `/status` and the start-up log show `gomaxprocs`, and the
  Phase 9 container test checks it under a CPU limit.
- **GOMEMLIMIT from the chart.** A Kubernetes `resourceFieldRef` can only
  write a plain number (for example `512` with divisor `1Mi`), and
  `GOMEMLIMIT=512` would mean 512 bytes. So the chart sets
  `PQUANTPROXY_MEMORY_LIMIT_MIB` from `resources.limits.memory`, and
  `pquantproxy run` sets the Go soft memory limit to 90% of it, unless
  `GOMEMLIMIT` is set, which wins. A bad value stops the start with
  exit 2.
- **Phase 10 chart checklist (from Phase 8).** The chart must: run 3
  replicas with a PodDisruptionBudget and topology spread; add a `preStop`
  sleep (5s) before SIGTERM; set `PQUANTPROXY_MEMORY_LIMIT_MIB` from
  `limits.memory`; set Envoy/Istio `failure_mode_allow` from
  `FailOpenSafe` (true only when nothing enforces); accept
  `--set-file config=`; ship the alert `pquantproxy_keyset_age_seconds >
  3600`. `helm-lint.sh` looks for `charts/pquantproxy` while `pquantproxy
  enforce` prints `deploy/helm/pquantproxy`: settle on PLAN's path then.

## Phase 9

- **Docker could not run tonight, so `make integration` and `make e2e`
  were not run.** Docker Desktop on this machine stops at its licence
  screen, and accepting a licence is the owner's decision, not mine. So
  everything that can be checked without Docker was:
  - `go vet` and `golangci-lint` on the `integration` and `e2e` tagged
    code, now part of `make lint`;
  - `docker compose config -q`, which checks the compose file without a
    daemon;
  - `TestGenAndLoad`, which builds a run folder and loads every pquantproxy
    config of the stack with `config.Load`.
  Run `make integration` and then `make e2e` once Docker is started. Until
  they pass, Tasks 9.1–9.3 are written but not proven, and PROGRESS says
  so.
- **Tests run on the host, not in a container.** The Go tests reach each
  service by its compose name (TLS checks the real host names), and the
  HTTP client dials the matching port published on 127.0.0.1. Every port
  is published on loopback only.
- **Fresh keys for every run.** `test/integration/itsetup gen` makes the
  TLS certificate, the edge keys, three SLH-DSA-SHAKE-128s roots (edge,
  edge-vault and a rogue one) and the egress keys in
  `deploy/compose/integration/.run/` (git-ignored). A one-shot `setup`
  service copies them into the shared volume, owned by the uid pquantproxy
  runs as. Nothing secret is committed. The test-only Vault token, Keycloak
  password and client secret are in `test-credentials.env` and the realm
  file, both under `deploy/compose/`.
- **SLH-DSA-SHAKE-128s roots in the stack.** They make key-set signing
  fast enough for tests that re-sign after rotation. Production
  `pquantproxy root init` still defaults to SLH-DSA-SHAKE-256s.
- **Extra service: `egress`.** PLAN's service list has no egress, but
  tests 21 and 22 need one. It listens on 0.0.0.0 inside its container
  (published on 127.0.0.1 only), because the test client is on the host.
- **edge-vault shares Vault's network** (`network_mode: service:vault`).
  That puts Vault on `http://127.0.0.1:8200`, the only plain-HTTP Vault
  address pquantproxy accepts. Its ports are published on the vault service,
  which carries the network alias `edge-vault`.
- **Two copies of the authz guard from one template.**
  `guard-authz.yaml.tmpl` is rendered into `guard-authz-1.yaml` and
  `guard-authz-2.yaml`, so each copy has its own log file and cache.
  Their `trusted_proxies` list the gateways' fixed addresses
  (172.30.1.10–12/32), so test 14 (a direct call from the host) is
  untrusted.
- **Root pinning through echo-api.** guard-authz fetches Keycloak's key
  set from echo-api's HTTPS copy of the edge's set. `POST /keyset/rogue`
  makes echo-api re-sign it with the rogue root (with seq + 1000, so only
  the signature can stop it).
- **TLS options on the demo programs.** `demo-idp` gained `-cert` and
  `-key`, and its discovery document says https when it is served over
  TLS. pquantproxy accepts native JWKS only over HTTPS, unless the address is
  loopback.
- **Test order.** The test files are named `a_` to `z_` so Go runs them in
  plan order. The decision log and report test (16) runs last. It checks
  that the report's per-IdP counts equal what guard-inline itself counted
  since it started (`/coverage` since_start, which survives reloads). It
  also checks that no token, and no token signature, appears in any log or
  in the report.
- **Config switches inside containers.** Tests 17 and 22 change
  guard-inline's config with `pquantproxy enforce/monitor` and
  `itsetup install`, both through `docker compose exec`, and put the
  original back afterwards. Key-set fetches are sped up with SIGHUP
  (`docker compose kill -s HUP`), at most every 10 seconds.
- **The `watch-demo-native` rule matches only the IdP**, so
  `pquantproxy enforce -idp demo-native` edits that rule rather than adding a
  later rule that the earlier one would hide.
- **e2e pins.**
  - The kind node image is v0.33.0's default:
    `kindest/node:v1.37.0@sha256:a1ed56cf…`.
  - kubectl v1.37.0 and istioctl 1.29.7 are downloaded by the script and
    checked against the `.sha256` files published with them. They are not
    Go modules, so `tools/versions.env` cannot install them.
  - The optional Envoy Gateway step needs an exact chart version in
    `E2E_ENVOY_GATEWAY_VERSION`; there is no default. The test checks the
    chart's SecurityPolicy only, and does not yet drive traffic through
    Envoy Gateway.
- **e2e client.** `test/e2e/e2eclient` runs in a pod inside the mesh,
  driven by `kubectl exec`. Requests must go through the app's Istio
  sidecar, which a port-forward skips.
- **Chart values the e2e uses, for Phase 10:**
  - `image.{repository,tag,pullPolicy}`
  - `edge.tls.secretName`
  - `signer.local.secretName`
  - `keyset.rootSecretName`
  - `trust.secretName`, mounted at `/etc/pquantproxy/trust`
  - the Service names `pquantproxy-guard` (gRPC 9191, admin 9090) and
    `pquantproxy-edge` (8443)
  - the label `app.kubernetes.io/component=guard`
- **Container limits test.** compose gives guard-inline 2 CPUs and
  256 MiB, the way the chart sets limits. `TestContainerLimits` checks
  that `/status` reports `gomaxprocs: 2` and a memory limit of 90% of
  256 MiB. This is the check promised in Phase 8.

## Phase 10

- **Chart path is `charts/pquantproxy`** (PLAN's path). `pquantproxy enforce` now
  prints `helm upgrade pquantproxy charts/pquantproxy ...`; the old
  `deploy/helm/pquantproxy` text is gone.
- **Local keys from a Secret are copied first.** Kubernetes mounts Secrets
  readable by a group (with `fsGroup`) and through symlinks, and pquantproxy
  rightly refuses private key files that others can read. So the edge pod
  runs an init container with the new `pquantproxy keys copy -from DIR -dir DIR`
  command. It copies the folder into a memory-backed `emptyDir` with files
  readable only by the pquantproxy user, and checks that the copy loads. The
  same is done for an online root folder.
- **Hidden `pquantproxy probe -url URL`.** The image has no shell or curl, so
  the Helm test pod uses it to call the guard's `/readyz`. It can also serve
  a Docker `HEALTHCHECK`.
- **Restart only on shape changes.** The pod annotation
  `checksum/config-shape` hashes the values without `policy`, `policies`,
  `failureModeAllow` and `monitoring`. A mode change rewrites the
  ConfigMap. Kubernetes updates the mounted file (within about a minute),
  and the guard's reload picks it up (`reload_interval: 10s`), with no
  restart. A mode set on a guard route (`guard.routes[].mode`) is part of
  the shape, so it does restart; use policy rules for modes that change
  often. A `helm-lint` check covers both cases.
- **`failureModeAllow: auto`.**
  - It is computed from `policy.default.mode`, `policy.rules[].mode` and
    `guard.routes[].mode`, or by a regular-expression search for
    `mode: enforce` when `--set-file config=` is used.
  - It is written into Envoy Gateway SecurityPolicies (`extAuth.failOpen`).
  - Istio's setting lives in the mesh config, not in a namespaced
    resource, so NOTES prints the `extensionProviders` entry with the
    right `failOpen` value.
- **Decision log persistence makes the guards a StatefulSet** with one
  volume per copy. A Deployment cannot give each copy its own
  ReadWriteOnce volume. Without persistence, logs go to stdout.
- **preStop sleep only on Kubernetes 1.30 and later.** The `sleep` action
  is not on by default before 1.30 and the image has no `sleep` binary. On
  1.29 the chart relies on pquantproxy's own `drain_delay` (5s).
- **NetworkPolicy is off by default.** Turned on with no gateway namespaces
  listed, it would block every check. The istio CI value set turns it on
  with `istio-system`.
- **Local-key warning in two places.** NOTES and a comment at the top of the
  rendered edge config both carry it. `helm install --dry-run` still
  contacts a cluster in this Helm version, so the comment is what
  `helm-lint` can test offline.
- **kubeconform runs offline.** It uses vendored schemas
  (`charts/pquantproxy/test/schemas`, with sources and commits in
  `SOURCES.md`): Kubernetes 1.29 strict schemas for the kinds the chart
  renders, plus the Istio, Envoy Gateway, Gateway API and Prometheus
  Operator CRDs. Goldens are rendered with `--kube-version 1.31.0`.
- **Rendered configs are loaded.** `charts/pquantproxy/test/configcheck` reads
  `helm template` output and runs `config.Parse` on every pquantproxy config in
  the ConfigMap, so a chart change cannot produce a config pquantproxy refuses.
- **Envoy Gateway cross-namespace access.** A ReferenceGrant in the release
  namespace is rendered for each namespace that holds a SecurityPolicy, so
  those SecurityPolicies may send checks to the guard Service.
- **Not proven tonight:** `helm test` and the e2e install need a cluster,
  and Docker is unavailable (see Phase 9).

## Phase 11

- **Code of Conduct by reference.** `CODE_OF_CONDUCT.md` adopts the Contributor Covenant 2.1 by link and summary instead of copying its full text, so the file stays short and always points at the canonical wording. Contact addresses are `TODO(owner)` placeholders, like the security address.
- **Threat model test names.** Every STRIDE row names tests that exist today (unit tests, or integration tests marked "(integration)", which need Docker). Phase 15 re-checks each name.
- **Workflows that should stay off.** actionlint rejects `if: false`, so jobs the owner must turn on are gated on repository variables instead (`vars.PUSH_CHART_OCI == 'true'`). Unset variables keep them off.
- **License check scope.** `scripts/licenses.sh` reports on `./cmd/pquantproxy` built for linux/amd64 (the shipped binary), so the file doesn't change with the machine it runs on. It fails on go-licenses' `forbidden` and `restricted` types, which include GPL, AGPL and LGPL: stricter than "GPL/AGPL", and the simplest safe rule.
- **Local signing never touches a transparency log.** cosign v3 uploads to Rekor by default. `make release-snapshot` passes `scripts/release/offline-signing-config.json` (no CA, no log, no timestamp service) and verifies with `--insecure-ignore-tlog`, so nothing is published. CI uses normal keyless signing.
- **Local image signing needs Docker.** cosign signs images in a registry. When Docker is running, `scripts/release-local.sh` builds the linux image, pushes it to a throwaway `registry:3.0.0` on 127.0.0.1 and signs and verifies it there. When Docker is down (as on this machine now), it says so and skips only that step; archives, SBOMs and the signed checksum file are still made and verified. GoReleaser's own image build (`dockers_v2`) runs only in CI.
- **Image SBOM attestations.** `dockers_v2 sbom: true` attaches BuildKit SBOMs; `release.yml` also attests an SPDX SBOM made by syft with `cosign attest`, so `cosign verify-attestation --type spdxjson` works.
- **Release notes.** GoReleaser's changelog is off; release notes come from `CHANGELOG.md` (Phase 14). Releases are created as drafts so the owner reviews them before they go public.
- **OSS-Fuzz base image** is pinned by digest (looked up from gcr.io on 2026-12-05); Dependabot watches it.
- **FIPS builds fall back to P-256.** FIPS 140-3 mode doesn't allow X25519 on its own, so in the `pquantproxy-fips` build the `pq-preferred` classical fallback is P-256 instead of X25519 (`pqtls.ClassicalFallback`). Hybrid ML-KEM groups are unchanged. Found by running the test suite with `GOFIPS140=v1.26.0`.
- **`make deps`** (`go mod verify` plus the license check) is part of `make check` and `make ci`.
- **`pquantproxy scan` in FIPS builds.** FIPS mode refuses X25519, so the FIPS build can't probe it. The scan skips that probe and says so in an INFO row (tested with `TestTLSGroupsFIPSMode`). The full test suite run with `GOFIPS140=v1.26.0` passes except the tests that probe X25519-only servers (`TestTLSGroups`, `TestScanCLI`), which can't pass in FIPS mode by design. CI runs the suite in the standard build; scans should use the standard build.

## Phase 12

- **One job per check in `ci.yml`**, each calling the same `make` target a developer runs, so `make ci` reproduces CI. Jobs install only the pinned tools they need with `scripts/install-tools.sh NAME...`.
- **`make ci` adds** `docs-gen-check` (generated reference docs must be current) and `build-snapshot` (`goreleaser build --snapshot` for every release platform) to the `make check` targets, plus `actionlint` and `demo`.
- **Pins are checked, not just written.** `scripts/check-pins.sh` (run by `make actionlint`) fails on any `uses:` that isn't a 40-character commit SHA with a `# vX.Y.Z` comment.
- **Docs deploy is off by default.** The Pages upload and deploy steps in `docs.yml` run only when the repository variable `DEPLOY_DOCS` is `"true"` (actionlint rejects `if: false`). The build and link check always run.
- **Logs on failure.** `scripts/integration.sh` and `scripts/e2e.sh` save full compose logs or `kind export logs` to `$KEEP_LOGS` when a run fails; the workflows upload that folder.
- **Test matrix** is ubuntu-24.04 and macos-15 (exact runner images, not `-latest`).

## Phase 13

- **Bug fixed: token paths matched only exactly.** The edge compared the request path to `token_paths` exactly, so the defaults (`/protocol/openid-connect/token`, `/oauth2/v2.0/token`) never matched Keycloak's `/realms/<realm>/...` or Entra's `/<tenant>/...` token endpoints, and those responses went out without a countersignature. Found while writing the IdP docs; the Keycloak integration tests would have caught it but can't run without Docker. A path now matches when it equals an entry or ends with it at a `/` boundary (`tokenPathMatcher`, `TestTokenPathMatcher`).
- **Quickstart stack built in Phase 13.** Task 13.2's quickstart test runs the commands from the quickstart page, so the stack it starts (`deploy/compose/quickstart/`) had to exist now rather than in Phase 14. It uses `docker compose run --build --rm client` instead of `up --exit-code-from`, because the one-shot `setup` service exiting would stop the whole stack.
- **Quickstart walkthrough is a small Go program** (`test/quickstart/walkthrough`), not a shell script, so it is tested with `go test` (`TestSetupAndWalk`) without Docker and prints plain-words output for each step. Its demo secret is obviously fake and lives only under `deploy/compose/`.
- **No published ports in the quickstart stack.** Everything runs inside the compose network, so it can't clash with the integration stack or anything else on the reader's machine.
- **Quickstart test not run here.** `test/integration/quickstart_test.go` needs Docker, which is unavailable on this machine (Docker Desktop is waiting for its licence to be accepted, which we must not do for the user). CI runs it in the integration workflow.
- **Docs site served from `baseURL: /` with `relativeURLs: true`.** A subpath `baseURL` broke root-relative links in htmltest; relative URLs make the built site work both on GitHub Pages under `/pquantproxy/` and opened locally.
- **CLI reference is generated** by a hidden `pquantproxy gen-docs` command from each command's `-h` output, and `make docs-gen-check` fails when the page is stale. It sits at weight 15, after the config reference.
- **Chart `policies[].forms`.** The docs showed that SAML and WS-Federation forms behind the chart's Istio and Envoy Gateway policies were never checked, because no body reached the guard. Rather than document a hand-written workaround, a policy entry can set `forms: true`: Envoy Gateway gets `bodyToExtAuth` (64 KiB), Istio gets a second provider `<name>-forms` that the notes print with `includeRequestBodyInCheck`. Only login paths should set it, since larger bodies get 413.
- **Bug fixed: Helm separator.** A right-trim in the SecurityPolicy template glued `---` to the previous line when policies spanned namespaces; found with the new forms CI values.
- **Bug fixed: guard availability alert.** The PrometheusRule counted edges as well as guards in `up`, so it could miss losing guards; it now sums `up{job="<fullname>-guard"}` only.

## Phase 14

- **Positioning patch not available.** Task 14.1 says to adapt the Enforce · Policy · Evidence text from `pquantproxy-positioning/README-positioning.patch` in the project files. No such file exists on this machine, so the section was written from the PLAN's one-line positioning and the v0.3 features.
- **README quickstart uses `compose run`, not `compose up`.** The quickstart page and its test use `docker compose -f deploy/compose/quickstart/compose.yaml run --build --rm client` (see Phase 13: `up` would stop when the one-shot setup service exits, and `run` returns the client's exit code). The README shows the same tested command.
- **"Tested in CI" in the README** means a test in the repository's CI workflows (unit, integration or nightly e2e). The Docker-based ones have not run on this machine (Docker unavailable); they are written and wired into `integration.yml` and `e2e.yml`. AWS KMS and Vault Transit are tested against API fakes, which the README says.
- **Badges** point at the real GitHub, pkg.go.dev and Scorecard URLs for `sullom101/pquantproxy`, with a comment that they go live when the repository is public. Nothing was published to make them work.
- **`deploy/` layout.** One folder per gateway with exactly the files `pquantproxy init guard -gateway X` writes (keys and certificates aside), shown as if created with `-dir pq-guard`, plus a short README. `TestDeployConfigsMatchInit` regenerates them with `UPDATE_GOLDEN=1` and fails on drift or on stale extra files. The `none` gateway lives in `deploy/systemd/guard`, shown with its installed path `/etc/pquantproxy/guard`, next to a template unit `pquantproxy@.service` (one instance per folder, so the same unit runs an edge or a guard); `TestDeploySystemdUnit` checks its ExecStart and hardening settings.
- **Generated files link to the docs pages on GitHub** (`https://github.com/sullom101/pquantproxy/blob/main/site/content/docs/...`) instead of the removed v0.2 `docs/*.md`. No docs domain is chosen yet (see LAUNCH_CHECKLIST.md), and the GitHub source links work as soon as the repository is public.
- **Stale v0.2 files removed:** `docs/{CONFIG,GATEWAYS,KEYS,OPERATIONS,PROTOCOLS}.md` (replaced by the docs site), `examples/` (v0.2 JSON configs; replaced by `deploy/`, the chart and `pquantproxy init`; copies remain in `internal/config/testdata/v1` as migration test input) and the root `docker-compose.yml` (replaced by the quickstart stack). `docs/security/crypto.md` stays.
- **Demo shows a native ML-DSA IdP end to end.** The demo app only verified RS256, so a native token allowed by the guard was then refused by the app. `demo-api -native-idp URL` now also accepts ML-DSA tokens from that IdP's JWKS (`demo.VerifyNative`, tested), standing in for an app that already understands them. `pqclient -token-from URL` makes one call with a token straight from an IdP, because the guard only accepts ML-KEM TLS, which curl on most machines can't do.
- **Demo policy.** The guard registers the legacy IdP's issuer and SAML entity ID (`init guard` can't know them from a trust bundle), so its unsigned logins are attributed to it and its rule can be switched alone. The demo shows `pquantproxy enforce` refusing (one guard copy, a monitor pass seen) before going ahead with `-force`.
- **Markdown link check.** `test/mdlinks` checks every relative link and `#anchor` in the Markdown files GitHub renders (README, CHANGELOG, deploy/, chart README, .github, oss-fuzz). It runs with `make test`; shown to fail on a planted broken link and a planted bad anchor.

## Phase 15

- **Fresh clone in the session scratchpad, not `/tmp/pquantproxy-verify`.** Same steps (`git clone <local path>`, `make tools`, then the checks); only the folder differs, because temporary files for this work go in the session scratchpad. The clone's `origin` remote points at the local repository path; the project repository itself still has no remote.
- **`make release-check` split into its parts.** It runs `ci integration e2e release-snapshot repro-check`. `integration` and `e2e` need Docker, which is unavailable here (Docker Desktop waits for its licence to be accepted, and we must not accept it for the user), so `make integration` stops at once with "Docker is not running". On the fresh clone we ran `make tools`, `make ci`, `make release-snapshot` and `make repro-check` instead. The Docker-based checks are the first item in LAUNCH_CHECKLIST.md.
- **STRIDE walk-through.** All 78 tests named in the threat model exist. The 67 that run without Docker were run by name and pass with no skips; the 11 integration tests (Keycloak/Envoy/NGINX/Traefik stack) compile (`go vet -tags integration`) but could not run.
- **Plain-words review fixes.** File errors from `enforce`, `monitor`, `keyset show -file`, `scan -ca` and `config migrate` were raw Go errors ("open x: no such file or directory"); they now say "cannot read the config file x: it does not exist" (or "permission denied (check who owns it...)") through one helper, `readProblem`. `keyset show -url` says "could not fetch the key set from URL: connection refused". `init` no longer prints an interactive prompt when stdin is `/dev/null`, which is a character device too (CI and scripts often run with it). Tested in `plainwords_test.go`.
- **Size review.** Measured with `TestHeaderSize` (typical claims) and the new log line in `TestHeaderBudgetHolds` (long claims): detached `PQ-Countersig` header 4,767 bytes (ML-DSA-65) and 6,525 bytes (ML-DSA-87); wrapped bearer header over a 2 KiB token 7,738 and 9,496 bytes; SLH-DSA-SHAKE-128s wrapped 13,825 bytes with long claims. The docs' "about 4.8 KB / 6.5 KB / 7.8 KB / 9.5 KB / 13.7 KB" match; the crypto page said 4.7 KB and now says 4.8 KB. PLAN Appendix C's estimates (~4,700 / ~6,400 / ~10,600) were close but low.
- **Quickstart fresh-eyes fix.** The page said "a clone of this repository" without the command; it now shows `git clone` and `cd`.

## After Phase 15: running the container suites with Podman

- **Podman instead of Docker Desktop.** Docker Desktop on the build machine waits for its licence to be accepted, which we must not do for the owner. Podman 5.8 was installed, and the owner approved using it. The scripts only run the `docker` command, so they run unchanged against a Podman machine with `DOCKER_HOST` set to its socket. The kind test needs `KIND_EXPERIMENTAL_PROVIDER=podman` and a rootful machine (`podman machine set --rootful`), because kind's node containers are privileged. CONTRIBUTING.md and the quickstart page say Podman works.
- **`docker build --load`.** Against Podman, the `docker` command builds with a BuildKit container, and without `--load` the image stays in that builder and never reaches the engine (kind then reported `image "pquantproxy:dev" not present locally`). With Docker's default builder `--load` changes nothing, so it is added to the builds in `scripts/e2e.sh`, `scripts/release-local.sh` and `make image`.
- **Disk space.** The build machine had about 4 GB free. Podman's VM disk grows as images and build cache are written and does not shrink by itself; `podman machine ssh sudo fstrim -a` returns freed space to macOS, and `docker buildx prune -af` drops the build cache (about 10 GB after one integration build). Go's build cache was cleared with `go clean -cache`.
- **Bug fixed: Envoy dropped the guard's headers.** The gRPC ext_authz answer set `PQ-Verified-KID`, `PQ-Verified-By` and `PQ-IdP` and also listed them in `headers_to_remove` (to strip client copies). Envoy removes after it sets, so apps behind Envoy or Istio never received them. Headers the guard sets are now left out of the remove list; the set already overwrites a client's copy (`OVERWRITE_IF_EXISTS_OR_ADD`). Unit test in `extauthz_test.go`; `TestEnvoyExtAuthz` now checks the headers reach the app.
- **Bug fixed: NGINX refused to start with the generated config.** Raising `proxy_buffer_size` to 16k without `proxy_buffers` breaks NGINX's rule that busy buffers fit in the buffer pool. `init guard -gateway nginx`, `deploy/nginx`, the integration config and the docs now set `proxy_buffers 8 <size>k` too.
- **Bug fixed: images ran as a named user.** All three Dockerfiles said `USER nonroot`. Kubernetes cannot check a name against `runAsNonRoot: true` (the chart's default), so every chart pod failed with `CreateContainerConfigError`. The images now use `USER 65532:65532` (the same distroless user), the chart sets `runAsUser`/`runAsGroup: 65532`, and `test/images` fails on a named `USER`.
- **Kubernetes mode switches are not instant.** After `helm upgrade --set policy.default.mode=enforce`, each guard reloads when the kubelet updates its mounted ConfigMap, often a minute or more later and pod by pod; the e2e test saw 35 of 94 unsigned requests still pass right after the first 401. The guards behave correctly; the chart README and the Kubernetes page now say to wait until `pquantproxy coverage` shows no monitor passes, and the test waits until a burst across all guards is refused every time.
- **Integration test fixes (the tests were wrong, not the code).** `send()` used `t.Context()`, which Go cancels before Cleanup functions run, so cleanups that restore the stack always failed; it now uses a 30-second background context. `collectLogs` creates its folder (`docker compose cp` does not). `TestPerIdPPolicy` expected `PQ-IdP` on a monitor pass, but PLAN's header table says it is set on allow only (the IdP name of an unverified token must not reach the app); the test now checks the header is absent and that the demo-native monitor decision was counted. `TestKeysetRootPinning` raced with the key rotation in the previous test; it now starts once the guard holds the edge's current key. The `guard-inline` policy rule is block style, because `pquantproxy enforce` deliberately leaves `{...}` flow style alone. The e2e coverage check read one pod through `port-forward` after only a few denials; a burst of unsigned requests now reaches every pod first.
- **Release image step under Podman.** `scripts/release-local.sh` pushes the snapshot image to a throwaway registry on `127.0.0.1:5005` before signing it. Docker allows plain HTTP to `127.0.0.1` registries by default; Podman does not, so the Podman machine got a drop-in `/etc/containers/registries.conf.d/50-pquantproxy-release-local.conf` marking only that address insecure (CONTRIBUTING.md shows it). The script also took the digest from the engine's `RepoDigests`, but Podman re-encodes images when it pushes, so cosign asked for a manifest the registry did not have; the script now reads the digest from the registry (`Docker-Content-Digest`), which is right for both engines.
- **`release-check` run in two parts.** One `make release-check` run passed `ci`, `integration` and `e2e`, then stopped in the image step above. After the two fixes (which touch only `scripts/release-local.sh` and the VM's registry config), `make release-snapshot repro-check` was run instead of repeating the 40-minute run; both exit 0.
- **`make check` does not include `docs-gen-check`.** The first `release-check` attempt stopped because the chart change made `site/content/docs/kubernetes/values.md` stale; `make check` (PLAN's per-phase gate) does not run that step, `make ci` does. Regenerated with `make docs-gen`.

## After the Podman run: the Envoy Gateway e2e variant

- **Envoy Gateway version: 1.10.0**, the newest chart on `oci://docker.io/envoyproxy/gateway-helm` on 2026-12-06. It is passed in `E2E_ENVOY_GATEWAY_VERSION`; the script still has no default, so a run always names its version.
- **Bug fixed: Istio and Envoy Gateway could not be on together.** With both `istio.enabled` and `envoyGateway.enabled`, every `policies` entry got both an AuthorizationPolicy and a SecurityPolicy, and the SecurityPolicy template required `targetRefs` on every entry. A mesh app (selector only) next to an edge route (targetRefs only) made `helm upgrade` fail; the first variant run stopped there. Now, with both on, an entry with `targetRefs` and no `selector` gets only the SecurityPolicy, and an entry without `targetRefs` only the AuthorizationPolicy; an entry with both gets both. With Envoy Gateway alone, `targetRefs` is still required on every entry. New CI values `istio-envoy-gateway-values.yaml` (with a golden) and two `helm-lint.sh` checks cover this; the old templates fail them.
- **The variant now drives traffic.** It used to check only that a SecurityPolicy existed. `test/e2e/envoy-gateway.yaml` adds a GatewayClass, a Gateway, an HTTPRoute and a second echo app `echo-eg` in namespace `e2e-eg`, outside the mesh, so only Envoy Gateway asks the guards about it (a route under both gateways would be checked twice, and the second check would see the token after the first guard removed its countersignature). `test/e2e/values-envoy-gateway.yaml` gives the chart the `echo-eg` policy with `targetRefs`. After the main test switches to enforce, `TestEnvoyGateway` checks through the gateway: countersigned tokens get 200, unsigned tokens 401, and a request with no token reaches the app (it is not a login; see "Requests that carry nothing to check").
- **Not added to helm-lint's golden sets.** `values-envoy-gateway.yaml` only makes sense on top of `values.yaml`, and the script renders one file per set; the mixed case is covered by the new CI values instead.

## Rename to pquantproxy

- **The owner renamed the product to pquantproxy on 2026-12-06** and chose a full rename. Nothing has been released, so no user is broken. The command, Go module (`github.com/sullom101/pquantproxy`), Helm chart, container image, metrics (`pquantproxy_*`), environment variables (`PQUANTPROXY_*`), config folder (`/etc/pquantproxy`), key-set URL (`/.well-known/pquantproxy/keyset`), the key-set signing label (`pquantproxy-keyset-v1.`), the planned repository (`sullom101/pquantproxy`) and docs domain (`pquantproxy.dev`) all changed. Every file and folder with the old name in its path was moved.
- **PLAN.md is left as written.** It is the original spec; read its `pqproxy` as `pquantproxy`.
- **The 0.2 release keeps its own name.** Messages about upgrading from 0.2 say "pq-auth-proxy 0.2", which is what that release was called (see NOTICE), not the new name.
- **No test vectors changed.** The key-set signing label is not in any vector file; the key-set tests compute it from the constant. The countersignature format (`pqw2.`) and the `PQ-*` headers never contained the name.
- **Rename proof:** `git grep -i pqproxy` finds only PLAN.md and the two notes that name the old name on purpose (this section and NOTICE); `make ci`, `make integration` and `make e2e` pass after the rename.

## First CI run on GitHub

The first `ci` run on `main` of sullom101/pquantproxy failed in three places, all from timing on slow shared runners. No test was weakened: every assertion and budget is unchanged.

- **Vault Transit test client waits longer.** `TestTransitSLHDSARoot` gave up after the Vault client's 30-second limit ("Client.Timeout exceeded while awaiting headers") while the fake Transit server was still making one SLH-DSA-SHAKE-128s signature; under `-race` that took over 40 seconds on ubuntu-24.04 and macos-15. The test client in `internal/keys/vaulttransit` now passes its own `http.Client` with a 5-minute limit through the existing `vault.Options.HTTPClient`. The 30-second limit in production code is unchanged: real Vault signs in native code, far faster.
- **`go test` per-package limit raised to 30 minutes.** `cmd/pquantproxy` went over the default 10 minutes under `-race`: `TestServeReloadsOnSIGHUP` and other tests sign SLH-DSA key sets several times. `make test` now passes `-timeout $(TESTTIMEOUT)` (default `30m`), and `scripts/cover-check.sh` uses the same limit. The tests' own waits are unchanged.
- **Latency budget runs on its own, without coverage.** Under `make cover`, `TestLatencyBudget` measured p99 4.1 ms against its 2 ms budget, because coverage instrumentation slows the guard down; the budget is about the real binary, not an instrumented one. The coverage run now leaves it out with `-skip '^TestLatencyBudget$'`, and a new `make latency` target runs it alone with neither `-race` nor coverage. `make check`, `make ci` and the CI coverage job (a step before `make cover`) all run `make latency`, so the assertion still runs everywhere it ran before. The budget stays 2 ms.
- **Scorecard skips a private repository.** OpenSSF Scorecard fails on a private repo, so the job has `if: ${{ !github.event.repository.private }}`. It starts running by itself once the repository is public.

## Guard as a sidecar in the Helm chart

- **The chart renders a ConfigMap and prints the container; it does not inject.** Injection needs a mutating webhook, which is a cluster-wide, high-privilege component the chart otherwise avoids. A ConfigMap `<release>-sidecar` in `sidecar.namespace` plus the snippet in NOTES keeps the app's Deployment in the owner's hands.
- **The sidecar is an inline guard, so TLS is required.** The config loader refuses an inline guard without TLS (logins must not cross plain HTTP, even inside a pod network). `sidecar.tlsSecretName` is required when `sidecar.enabled` is true, and rendering fails with a plain message otherwise.
- **Modes follow `helm upgrade` without a restart.** The sidecar uses the chart's `idps` and `policy` and reloads every 10 s; the e2e test changes the rule to enforce and waits for unsigned tokens to get 401. Listener changes (port, upstream, TLS) need a pod restart.
- **The sidecar ignores `.Values.config`.** That value overrides the central guards' whole config; the sidecar's shape (one inline route to `127.0.0.1`) is fixed so a guard override cannot open the app to traffic that skips the check.
- **Proof:** `scripts/helm-lint.sh` checks that enforce reaches the sidecar ConfigMap, that TLS is required and that NOTES prints the container port; the e2e test runs the sidecar next to an app on kind and checks 200 for countersigned and 401 for unsigned once enforced.
- **Latency budget stays red in CI until the repository is public (owner's choice, 2026-12-06).** The first run with the separate `make latency` step (ci run 47623040265) measured p99 2.26 ms, p50 1.1 ms, against the 2 ms budget; locally p99 is about 0.7 ms. Private repositories get 2-vCPU GitHub runners, and the test runs the load generator and the guard in one process, so they share those two cores. Public repositories get 4-vCPU runners, which should pass; that is unverified until the repo goes public. The owner chose to wait rather than pay for a larger runner. The budget, the assertion and the CI step are unchanged, so the "Coverage thresholds" job fails on `main` until then. The budget still runs in `make check` and `make release-check` locally. LAUNCH_CHECKLIST.md has a step to check the run once the repo is public.


## Okta and Auth0 demo (hosted IdPs)

- **Simulated tenants, not Keycloak dressed up.** Keycloak cannot answer on Okta's or Auth0's paths, so a Keycloak stand-in would only test Keycloak again (the integration suite already does, with OIDC and SAML). `test/hostedidp/sim` answers with Okta's and Auth0's own wire shapes instead: token paths (`/oauth2/default/v1/token`, `/oauth/token`), request formats (form with Basic auth; JSON with `audience`), issuer forms (Auth0's ends with `/`), claims (`cid`, `scp`; `gty`, `permissions`), discovery and JWKS, and for Okta an IdP-initiated SAML login. Each runs over HTTPS on its own host name, so the edge's `preserve_host: false` and `upstream_ca` are exercised as a hosted IdP needs.
- **What it proves and what it does not.** `TestHostedIdPs` in `make integration` runs the demo page's commands verbatim and checks monitor passes, checked countersignatures and 401s after enforce. It does not prove behaviour of real Okta or Auth0 beyond those shapes (rate limits, custom domains, browser sign-in flows). `make hosted-idps-real` runs the same walkthrough against real developer tenants from a git-ignored `real-tenants.env`; it has not been run here, because no tenant is available on this machine. The IdP pages say so.
- **The leaked-key forgery is demo-only.** The simulator serves its RSA private key only with `-leak-key`, to play an attacker who broke RSA. Against a real tenant the walkthrough signs the forged token with a fresh RSA key instead; the guard refuses both for the same reason (`missing`).
- **Found by the demo: Okta's `cid`.** Coverage named every Okta client `api://default`, the audience, because Okta access tokens carry the client in `cid`. The guard now reads `azp`, then `client_id`, then `cid`, then the first `aud`. A policy rule written for the audience value would stop matching Okta access tokens that carry `cid`; nothing is released, so no user is affected.
- **One guard, so the demo uses `-force`.** `pquantproxy enforce` rightly refuses with one guard copy and unsigned traffic in the window. The walkthrough shows the refusal first, then forces it and says why; the docs page says to wait for 100 percent coverage in production.

## Edge as a sidecar in the Helm chart

- **Same pattern as the guard sidecar.** `edgeSidecar.enabled` renders a ConfigMap `<release>-edge-sidecar` in the IdP's namespace and NOTES prints the init containers, the edge container and the volumes. No injection webhook, for the same reason as the guard sidecar.
- **Only for IdPs you host.** A hosted IdP (Okta, Auth0, Entra ID) cannot run your containers; the docs send those to a separate edge.
- **One edge config, two renderings.** The edge config moved into `pquantproxy.edgeConfigWith`, which the shared edge and the sidecar both use, so signer, key set and TLS settings cannot drift. The shared edge's rendered config is unchanged (the goldens differ only in checksum annotations).
- **Admin on 127.0.0.1:9902.** The IdP owns the pod's ports; the edge's admin listener stays on loopback, on a port next to the guard sidecar's 9901, and the readiness probe uses `pquantproxy probe`.
- **Signing keys go into the IdP's namespace.** With `signer.type: local` the key Secret must be copied there, which spreads private keys to a second namespace; KMS or Vault avoid that, and the docs say so. TLS and an IdP name are required, and rendering stops with a plain message without them.
- **Proof:** `scripts/helm-lint.sh` checks the sidecar listens in the pod and forwards to 127.0.0.1, that TLS and the IdP name are required, and that NOTES prints the containers. The e2e test runs an IdP with the edge sidecar on kind: the sidecar publishes a root-signed key set, and the shared guards accept the tokens it countersigns while they refuse unsigned ones.

