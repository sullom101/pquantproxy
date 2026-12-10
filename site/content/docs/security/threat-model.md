---
title: "Threat model"
weight: 10
---

This page says what pquantproxy protects, from whom, and what it leaves to
you. Each mitigation names the test that proves it, so you can run the
test yourself instead of taking our word for it.

Last reviewed: 2026-12-09. Next review: before v0.4.0, or sooner if the
wire formats or the trust boundaries change.

## What we protect (assets)

| Asset | Where it lives | Why it matters |
| --- | --- | --- |
| ML-DSA signing keys (edge and egress) | Local key folder, AWS KMS, Vault Transit or Vault KV | Anyone holding one can make countersignatures that enforced guards accept. |
| SLH-DSA root key | Offline, or in KMS/Vault for the key set publisher | Signs key sets. Anyone holding it can make guards trust a new signing key. |
| IdP trust registry | The `idps:` section of each guard's config | Decides which signing keys and native JWKS count for which IdP. |
| Decision logs | Guard disk (JSON lines) | Evidence for audits. Must not leak tokens or user identities. |
| Original tokens and SAML responses | In flight through the edge and guard | Bearer credentials: whoever holds one can use it until it expires. |

## Trust boundaries

```mermaid
flowchart LR
  client["Client or browser"]
  gw["Gateway<br/>(Envoy, Istio, NGINX, Traefik)"]
  guard["pquantproxy guard"]
  app["App"]
  edge["pquantproxy edge"]
  idp["Identity provider"]
  ksurl["Key set URL"]
  kms["KMS or Vault"]

  client -- "1: post-quantum TLS<br/>(ML-KEM hybrid)" --> gw
  gw -- "2: cluster network<br/>(optional mTLS)" --> guard
  guard -- "plain or TLS,<br/>same pod or host" --> app
  client -- "1: post-quantum TLS" --> edge
  edge -- "3: classical, same pod or host" --> idp
  guard -- "4: HTTPS, key set signed by SLH-DSA root" --> ksurl
  edge -- "5: TLS, signer credentials" --> kms
```

| Boundary | What crosses it | What protects it |
| --- | --- | --- |
| 1. Client to gateway or edge | Tokens, SAML responses, logins | TLS 1.3 with ML-KEM key exchange (`pq-only` by default; `cnsa2` allows only ML-KEM-1024 groups). Recorded traffic can't be decrypted later. |
| 2. Gateway to guard | ext_authz or forward-auth check requests | Cluster network. Turn on mTLS (`client_ca`) when other workloads share the network. Forward-auth trusts `X-Forwarded-*` only from `trusted_proxies`. |
| 3. Edge to IdP | Genuine IdP responses | A local hop (same pod or host). Classical, so it must not cross a network an attacker can record or reach. |
| 4. Guard to key set URL | Signed key sets | An SLH-DSA root signature checked against pinned roots, a sequence number that may not go down, and an on-disk cache. HTTPS is required. |
| 5. Signer to KMS or Vault | Sign requests and credentials | The provider's own TLS and access control. A circuit breaker bounds waiting. |

## Who we defend against (attacker profiles)

- **A. Harvest now, decrypt later.** Records encrypted traffic today and
  breaks it once a large quantum computer exists.
- **B. Forger.** Recovers an IdP's RSA or ECDSA signing key, by a quantum
  computer or by plain key theft, and signs tokens or SAML assertions that
  look genuine.
- **C. Network attacker inside the cluster.** Can send requests to the guard
  or to the app directly, and spoof headers.
- **D. Stolen bearer token holder.** Has a valid token taken from a log,
  browser or device.
- **E. Malicious key set server.** Controls the key set URL or the network
  path to it, and serves its own keys or an older key set.
- **F. Insider with config access.** Can change pquantproxy config or Helm values.

## What pquantproxy protects

**Forged tokens and SAML responses are rejected.** At an enforced guard, a
token or SAML response is accepted only if it carries either:

1. a countersignature (ML-DSA or SLH-DSA) made by the edge, bound to that
   exact value by its SHA-384 hash, to one use (`access_token`, `saml`, and so
   on), to one IdP and to a short lifetime; or
2. a native ML-DSA signature from the IdP itself (RFC 9964), checked against
   the JWKS the registry lists for that IdP.

A forger (B) who recovers an IdP's classical key can sign a token, but has no
post-quantum signature for it. The guard rejects the token with reason
`missing`.

**"A quantum attacker forges the IdP token before your proxy sees it."**
That doesn't help. The edge never countersigns a token a client sends it.
It countersigns only responses that come back from the IdP over the local hop
(boundary 3), for requests the edge forwarded itself. A forged token never
passes through the IdP, so the edge never sees it, and the forger has no way
to ask the edge to sign it. To get a countersignature, the forger would need
the edge's ML-DSA key, or a way to make the real IdP issue the token. Both
are outside profile B.

Other protections:

- Traffic between clients and pquantproxy can't be decrypted later (A): the
  handshake uses ML-KEM, and `pq-only` refuses classical-only clients.
- Spoofed `PQ-Verified-*` headers from clients are removed before the app
  sees them (C).
- A malicious key set server (E) can't add keys: guards accept a key set only
  if a pinned SLH-DSA root signed it, refuse a lower sequence number, and keep
  the last good set on disk. A guard with no set yet refuses an expired one.
- A countersignature can't be reused for a different token, use or IdP, and
  stops working when it expires. One IdP's edge can't vouch for a login
  that names another registered IdP's issuer.
- The decision log and `pquantproxy report` never contain tokens. Subjects are
  written only as HMAC-SHA256 values, and only when you set a subject key.
- A signing key from one IdP's key set is never accepted for another IdP.

## What pquantproxy does not protect

Be honest with your auditors about these:

- **Traffic recorded before you deployed pquantproxy.** Nothing can fix that.
- **Requests the guard never sees.** A gateway only asks the guard about
  the routes you wire up, and only sends the body when you ask it to. SAML
  and WS-Federation forms on a route without `forms: true` (Kubernetes) or
  body forwarding (other gateways) pass unchecked. `pquantproxy coverage` shows
  which routes the guard has seen.
- **Classical hops.** Edge to IdP, and gateway or guard to app, are classical
  unless they stay on one pod or host. If they cross a network, they can be
  recorded and attacked.
- **Stolen valid tokens.** A bearer token works for whoever holds it until it
  expires (D). Countersignatures don't change bearer semantics. Keep token
  lifetimes short. The egress countersignature does limit stolen SCIM tokens:
  they're useless without the egress signing key.
- **A compromised edge host or stolen signer credentials.** Whoever controls
  the edge or its signer can countersign anything.
- **Paths that bypass the guard.** If the app can be reached without going
  through the gateway and guard, nothing is enforced on that path. Use
  network policies (the Helm chart ships one).
- **IdP account takeover.** If an attacker logs in as a real user, the IdP
  issues a genuine token and the edge countersigns it.
- **SAML artifact and redirect bindings, and `multipart/form-data` posts.**
  Only the POST binding is countersigned. A `SAMLResponse` or `wresult`
  field that reaches the guard in any other form (a multipart body, the
  query string, another HTTP method, another letter case, a form Go cannot
  parse) counts as a login with no post-quantum signature, so enforce mode
  blocks it. With the artifact binding the service provider fetches the
  assertion from the IdP itself, so the guard never sees it: that hop gets
  TLS protection only.
- **Apps that don't check the classical signature against the token's
  issuer.** Per-IdP policy assumes the app still verifies the IdP's own
  signature and issuer. pquantproxy adds a check; it doesn't replace the app's.
- **Insiders with config access (F)** can switch an IdP to `monitor` or
  `off`. Every policy change is written to the decision log, and
  `pquantproxy report` shows it, but nothing stops it.

## STRIDE by component

S: spoofing, T: tampering, R: repudiation, I: information disclosure,
D: denial of service, E: elevation of privilege.

### Guard

| Threat | Mitigation | Test that proves it |
| --- | --- | --- |
| S: classical token forged with a broken IdP key | Countersignature or native ML-DSA signature required when enforced | `TestForgedClassicalTokenRejected`, `TestForgedSAMLRejected`, `TestTokenBypassingEdgeRejected` (integration) |
| S: token without any signature passes | Policy never allows a missing signature in `enforce` | `TestPropertyNoSignatureNeverAllowed` |
| S: spoofed `PQ-Verified-*` headers | Removed from every request before forwarding | `TestSpoofedHeadersStripped`, `TestGuardCoreHeaders` |
| S: spoofed `X-Forwarded-*` in forward-auth | Trusted only from `trusted_proxies` | `TestTrustedProxies`, `TestForwardedHeadersUntrusted` (integration) |
| S: forged token sent where the guard does not look (a second `Authorization` header, another scheme beside it, the `DPoP` scheme, an `access_token` parameter in the query string or a form body) | Every such token is checked. A request with more than one counts as a login with no signature, because the guard cannot know which one the app reads | `TestGuardChecksEveryTokenLocation` |
| S: one IdP's edge countersigns a token forged in another IdP's name | A countersigned login whose issuer the registry lists for a different IdP is refused (`issuer_mismatch`) | `TestGuardCountersigIssuerBelongsToIDP` |
| S: key from one IdP used for another | Keys are scoped to the IdP whose key set listed them | `TestGuardKeyBelongsToIDP`, `TestOrganisationsAreIsolated` |
| T: countersignature moved to another token | Bound to SHA-384 of the exact value | `TestEachError`, `TestTamperedCountersig` (integration) |
| T: countersignature reused for another use | `use` claim checked against where the value was found | `TestCountersigUseChecked` |
| T: SAML countersignature removed | Enforced guard rejects the form | `TestSAMLStrippedCountersig` (integration) |
| S: SAML field sent where the guard does not verify it (multipart, query string, other method or letter case, a form Go cannot parse, a compressed body) | A protected field anywhere but the edge's urlencoded form counts as a login with no signature | `TestGuardFormBypass`, `TestGuardFormSigned`, `TestInlineGuardReadsMultipart` |
| T: replay after expiry | `exp` checked with bounded clock skew; lifetime capped | `TestExpiry`, `TestExpiredCountersig` (integration), `TestFailureClockSkew` |
| R: decision can't be traced | Every decision is logged with request ID and reason | `TestDecisionLine`, `TestDecisionsCountedAndLogged`, `TestDecisionLogAndReport` (integration) |
| I: tokens or users leak into logs | Tokens never logged; subjects only as HMAC | `TestRedaction`, `TestGuardLogRedaction`, `TestSubjectsOnlyAsHMAC` |
| D: overload | Concurrency limits, bounded bodies and headers; an overloaded guard answers "unavailable" and reports not ready, so the gateway applies its own failure mode | `TestHealthAndOverload`, `TestFailureGuardOverloaded`, `TestLimitsReported` |
| D: unknown `kid` floods trigger JWKS fetches | Rate limit on unknown-kid refreshes; bounded wait | `TestUnknownKIDRateLimit`, `TestRequestWaitIsBounded` |
| D: hostile input to parsers | Fuzzed parsers with size limits | `FuzzExtAuthzCheck`, `FuzzForwardAuthRequest`, `FuzzVerify`, `FuzzUnwrap`, `FuzzParseCompact`, `FuzzSAMLForm` |
| E: guard bypassed by a classical TLS client | `pq-only` refuses handshakes without ML-KEM | `TestClassicalHandshakeRefused`, `TestHandshakePolicies` |
| E: rogue gateway calls the gRPC front door | Optional mTLS with `client_ca` | `TestServerTLS` |

### Edge

| Threat | Mitigation | Test that proves it |
| --- | --- | --- |
| S: client gets a forged token countersigned | Edge signs only IdP responses it proxied, never client input | `TestWrappedTokenFlow`, `TestDetachedTokenFlow`, `TestClientCredentialsWrapped` (integration) |
| S: an IdP page that is not a login (one that echoes a request parameter, say) shows a `SAMLResponse` field, and the edge countersigns it | Only with `form_paths` set: the edge then countersigns forms on those IdP paths alone. By default it countersigns a form on any path, so set `form_paths` | `TestEdgeFormPaths` |
| T: wrapped token tampered on the way back to the IdP | Edge unwraps only well-formed `pqw2` values | `TestUnwrapRejects`, `FuzzUnwrap` |
| I: signing seed readable by other users | Loader refuses seeds readable by group or others; exports never copy seeds | `TestLoadRefusesReadableSeed`, `TestExportNeverCopiesSeeds` |
| D: signer outage | Circuit breaker, bounded timeout, documented fallback | `TestBreaker`, `TestBreakerTimeout`, `TestEdgeSignFailureAndFallback`, `TestFailureEdgeSigningFails` |
| E: countersignatures oversized for gateways | Header budget checked | `TestHeaderBudgetHolds`, `TestHeaderSize` |

### Key sets and signers

| Threat | Mitigation | Test that proves it |
| --- | --- | --- |
| S: malicious key set server adds a key | Key set must be signed by a pinned SLH-DSA root | `TestRules`, `TestKeysetRootPinning` (integration) |
| T: older key set replayed (rollback) | Sequence number may not go down | `TestRules` |
| T: old key set handed to a guard that has none yet (a new pod), so it trusts a key removed since | A guard refuses an expired key set as its first one. An old set that has not expired yet is still accepted by a new guard: keep key set validity short | `TestFirstKeysetMustBeCurrent` |
| T: malformed key set | Strict parser with size and count limits | `TestParseRejects`, `FuzzKeysetParse` |
| D: key set URL down | Last good set cached on disk; retries | `TestFailureKeysetFetchFails`, `TestFailureRestartWithoutNetwork`, `TestFetcherRetriesFirstFetchSoon` |
| E: attacker who stole a signing key blocks a guard from the key set URL, so the guard keeps trusting that key after it was removed | Not prevented: a guard keeps its last good key set, even expired, so logins work while the edge is unreachable. Expiry raises a log warning, `pquantproxy_keyset_expires_in_seconds` and the `PquantproxyKeysetExpiring` alert; the [compromised key steps](/docs/keys/rotation/#if-a-signing-key-is-compromised) cover the response | `TestFailureKeysetFetchFails` (keeps the last set) |
| D: native IdP JWKS down | Stale cache and disk cache | `TestStaleAndDiskCache`, `TestFailureNativeJWKSFails` |
| S: native JWKS fetched over plain HTTP | HTTPS required | `TestHTTPSRequired` |
| T: key set or native JWKS fetched over TLS 1.2 | TLS 1.3 only. `native.allow_tls12` opts one IdP out, and `pquantproxy check` reports it. The connection is classical TLS either way: the key set is also signed by the root, the JWKS is not | `TestKeysetFetchNeedsTLS13`, `TestJWKSFetchNeedsTLS13` |
| T: wrong key behind a `kid` | `kid` derived from the public key and rechecked | `TestKIDStable`, `TestCheckRejectsMismatchedKID` |
| E: rotation leaves a gap | Staged rotation (`next`, `active`, `retired`) | `TestStagedRotation`, `TestKeysetRotation` (integration) |
| I: KMS or Vault credentials misused | Provider access control; startup refuses wrong key types | `TestStartupRefusals`, `TestKVRefusals`, `TestTransitRefusals` |

### Egress

| Threat | Mitigation | Test that proves it |
| --- | --- | --- |
| S: stolen SCIM token used without the egress | Guard requires the egress countersignature | `TestSCIMThroughEgress`, `TestEgressSCIM` |
| E: SLH-DSA used where not allowed | SLH-DSA accepted only on routes that list it (break-glass) | `TestSLHDSAOnlyWhenListed`, `TestSLHDSABreakGlass` (integration) |

### Config and operations

| Threat | Mitigation | Test that proves it |
| --- | --- | --- |
| T: typo silently disables a check | Unknown fields are errors with a suggestion | `TestUnknownFieldSuggestion`, `TestErrorGolden` |
| T: bad config pushed at runtime | Reload keeps the old config on failure | `TestReloadFailureKeepsOldConfig`, `TestFailureBadConfig` |
| R: policy changed without trace | Policy changes written to the decision log | `TestPolicyChangeLines`, `TestReloadSuccessAndPolicyChange` |
| I: anyone who can reach the admin port reads routes, key set state, traffic counts and metrics | With `admin_token_file`, `/status`, `/coverage` and `/metrics` need the token; `/healthz`, `/readyz` and `/keyset` stay open. Without it the port is open: the default address is loopback, and startup and `pquantproxy check` warn when it is not | `TestAdminToken`, `TestFetchSendsAdminToken` |
| D: one client fills a tunnel with connections, or holds them open and silent | `max_connections` (default 1024) refuses the rest before the TLS handshake; `idle_timeout` (default 1h) closes a connection with no bytes in either direction | `TestTunnelMaxConnections`, `TestTunnelIdleTimeout` |
| E: gateway set to fail open in front of an enforced guard | `pquantproxy check`, the Helm chart and `init` set fail-closed whenever any route enforces. Configs from `init guard` start fail-open (monitor only) and are changed by hand: `pquantproxy enforce` prints the instruction when its change is the first that enforces, but cannot check that the gateway was changed | `TestEnforcesAndFailOpenSafe`, `TestCheckExplainsGatewayFailureMode`, `TestInitGuardGatewayFailsOpenOnlyWhileMonitoring`, `TestEnforceAndMonitor` |

## Assumptions

- The edge runs next to the IdP (same pod, host or trusted segment), so hop 3
  is not reachable by attackers.
- The app is reachable only through the gateway and guard.
- The SLH-DSA root private key is kept offline or in a KMS, and only the
  people who run the key ceremony can use it.
- Clocks are within the configured skew (default 60 seconds).
- Go's `crypto/mldsa`, `crypto/tls` and circl's SLH-DSA are correct. pquantproxy
  checks them against NIST ACVP and Wycheproof vectors (`make vectors`).

## Residual risks

- ML-DSA is new. If a weakness in lattice signatures appears, switch the
  signing algorithm to SLH-DSA (hash-based) for affected routes. The key set
  root is SLH-DSA already.
- pquantproxy has **not had an external security audit yet**.
- Hosted IdPs may change token endpoint paths or response shapes; a change
  shows up as `missing` in monitor mode before it breaks
  enforcement.

Report a vulnerability: see [SECURITY.md](https://github.com/sullom101/pquantproxy/blob/main/SECURITY.md).
