---
title: "Design choices"
weight: 6
---

This page explains choices in pquantproxy that can surprise you the first
time you meet them, and why they were made. Most of them follow one rule:
when in doubt, refuse rather than let a login through unchecked.

## What the guard checks

- **Requests that carry nothing to check pass through.** A request with no
  bearer token, no protected form field and no countersignature (a static
  file, or a page behind the app's own session cookie) is not a login. The
  guard forwards it without a decision or a log line, and the app applies
  its own rules. Every request that does carry a token or assertion goes
  through the policy, so a login without a post-quantum signature is never
  allowed in enforce mode. A protected form field counts wherever a web
  framework might read it: the query string, a multipart body, another
  HTTP method or letter case. Only the edge's own form can be verified, so
  the field anywhere else is a login with no post-quantum signature.
- **No matching rule means enforce.** The default rule always matches, so
  in practice a rule is always found. If a policy is ever built without
  one, it enforces rather than lets requests through.
- **No route means refuse.** When a gateway asks about a host and path that
  no route covers, the answer is a 403 with reason `idp_forbidden` and the
  message "No pquantproxy route covers this host and path". A gap in the
  config never opens a hole.
- **`mode: off` still unwraps.** With mode `off` the guard passes the
  request unchanged, except that a valid wrapped token is replaced by the
  original so the app can read it. Turning a route off never breaks the
  app.
- **A key only speaks for its own IdP.** A guard trusts each set of edge
  keys for one IdP. A countersignature that names a different IdP fails
  as `unknown_kid`, so one edge's key cannot vouch for another IdP's
  logins.
- **Tokens that are not post-quantum count as missing.** A bearer JWT
  signed with a classical or composite algorithm, or with SLH-DSA, has no
  native ML-DSA signature, so it is treated as `missing` and needs a
  countersignature.
- **Native tokens need `kid` and `exp`.** JWKS entries without `kid` are
  ignored, and a token without `exp` fails as `malformed`.
- **Native JWKS must use https.** Plain http is accepted only for
  localhost and loopback addresses, for demos and tests. Redirects are not
  followed.
- **Bodies cut short count as too large.** If a gateway sends less body
  than its `Content-Length` says, the form is treated as too large to
  check instead of being checked in part.

## Key sets

- **One IdP per published key set.** An edge that publishes a key set
  must front exactly one IdP, so a guard never has to guess which IdP a
  key is for.
- **Unknown key, set not loaded yet: 503, not 401.** When a key is unknown
  and the set for that IdP has not loaded, the reason is
  `keyset_unavailable` (503) instead of `unknown_kid` (401), and `/readyz`
  fails until every set has loaded from the network or the cache.
- **Stale sets are still used.** A key set last confirmed more than one
  hour ago is stale. The guard keeps using it, `/status` shows
  `"stale": true`, and the alert fires on
  `pquantproxy_keyset_age_seconds > 3600`. Refusing every login because a
  fetch failed would turn a network blip into an outage.

## Failure behaviour

- **A gateway may fail open only when nothing enforces.** If no route,
  policy default or policy rule is in enforce mode, a gateway can be told
  to let requests through when pquantproxy is down. Otherwise it must fail
  closed. `pquantproxy check` prints which way your gateway should fail,
  and the Helm chart sets Envoy's `failure_mode_allow` from the same rule.
  `pquantproxy init guard` writes gateway configs that fail open, since a
  new guard only monitors, and `pquantproxy enforce` says when the gateway
  has to change.
  See [failures and restarts](/docs/operations/failures-and-restarts/).
- **Deciding never waits for the decision log.** When the log queue (10,000
  lines) is full, allows are dropped first, then monitor and off lines.
  Denies and policy changes are always kept. Every lost line is counted in
  `pquantproxy_decision_log_dropped_total`.

## Cryptography

- **SLH-DSA comes from Cloudflare's circl.** Go's standard library has
  ML-DSA but not SLH-DSA. pquantproxy uses
  `github.com/cloudflare/circl` for SLH-DSA and checks it against the NIST
  ACVP test vectors.
- **Signing is randomised.** ML-DSA signs with the standard library's
  hedged mode and SLH-DSA with circl's randomised mode, so a fault or a
  weak random source is less likely to leak the key.
- **ML-DSA private keys are stored as the 32-byte seed** from FIPS 204.
  SLH-DSA keys are stored in the full FIPS 205 encoding, because FIPS 205
  has no shorter seed form.

See [cryptography](/docs/security/crypto/) and the
[threat model](/docs/security/threat-model/) for more.
