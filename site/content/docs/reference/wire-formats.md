---
title: "Wire formats"
weight: 30
---

The exact bytes pquantproxy puts on the wire and on disk: the countersignature
(version 2), the wrapped token, the signed key set, and the decision log.
Use this page if you verify countersignatures in your own code, write a
parser, or review the design. The reasons behind each choice are on
[Cryptography](/docs/security/crypto/).

Test vectors for the countersignature live in
`test/vectors/pquantproxy/countersig-v2.json` (valid and invalid cases with
the expected reason). Both `internal/countersign` and the public Go
package `pkg/verify` are tested against them.

## Encoding rules (all formats)

- **Base64url** is RFC 4648 URL-safe, without padding, and strict: no
  padding, no non-canonical trailing bits, no whitespace.
- **JSON** is parsed strictly: duplicate keys, unknown fields, deep
  nesting and trailing data are refused.
- **Signatures** are pure ML-DSA (FIPS 204) or SLH-DSA (FIPS 205), no
  pre-hash, with an empty context string.
- **Key IDs** are `<algorithm, lower case>-` plus the first 12 characters
  of lower-case, unpadded base32 of SHA-256(public key), for example
  `ml-dsa-65-abcdefghijkl`. A guard recomputes the KID from the public key
  and refuses a mismatch.

## Countersignature, version 2

A compact JWS (RFC 7515): `base64url(header) "." base64url(payload) "."
base64url(signature)`.

Protected header:

```json
{"alg":"ML-DSA-65","kid":"ml-dsa-65-abcdefghijkl","typ":"pqcs+jwt"}
```

Payload:

```json
{"v":2,"use":"access_token","th":"<base64url SHA-384 of the token>",
 "idp":"okta-staff","iss":"https://edge.example.com","iat":1796364000,"exp":1796367600}
```

The signature is ML-DSA (or SLH-DSA) over the ASCII bytes
`base64url(header) "." base64url(payload)`.

| Field | Type | Meaning | What the guard checks |
| --- | --- | --- | --- |
| `alg` | header | `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` or `SLH-DSA-SHAKE-128s` | In the accepted list for the IdP (`countersigned_by.algorithms`), and equal to the trusted key's own algorithm. The key decides how to verify, never the header (`alg_not_allowed`) |
| `kid` | header | Signing key | A known key, trusted for the IdP named in `idp` (`unknown_kid`) |
| `typ` | header | Always `pqcs+jwt` | Exact match (`malformed`) |
| `v` | payload | Always `2` | Exact match (`malformed`) |
| `use` | payload | `access_token`, `id_token`, `saml`, `wsfed` or `scim` | Fits where the value was found: bearer header accepts `access_token` or `scim`; form field accepts `saml` or `wsfed` (`wrong_use`) |
| `th` | payload | SHA-384 of the exact token or form value bytes (48 bytes, base64url) | Constant-time compare with the value presented (`token_mismatch`) |
| `idp` | payload | IdP registry name; may be left out (an egress with no IdP set) | Must be an IdP that trusts `kid`. If left out and the key is trusted for exactly one IdP, that IdP is used |
| `iss` | payload | The edge's or egress's public URL; may be left out | Recorded |
| `iat`, `exp` | payload | Issue and expiry, Unix seconds; `exp` must be after `iat` | `iat` not after now + `clock_skew` (`not_yet_valid`); `exp` + `clock_skew` after now (`expired`); `exp - iat` at most 24 hours (`lifetime_too_long`) |

Checks run in this order: parse and algorithm list, `typ`, payload, `v`,
`th` shape, `exp > iat`, key lookup, key algorithm, signature, token hash,
use, time window, lifetime. The first failure is the reason.

### Limits

| Item | Limit |
| --- | --- |
| Value the edge countersigns (token or form value) | 64 KiB |
| Compact JWS | 128 KiB |
| Lifetime the edge sets | The token's own `exp` if earlier, else `max_ttl` (default 1 h, at most 24 h); forms: `form_ttl` (default 5 min); egress: `egress_ttl` (default 5 min) |

### Where it travels

| Form | Where |
| --- | --- |
| Detached header | `PQ-Countersig: <jws>`, next to `Authorization: Bearer <token>` |
| Detached form field | `PQCountersig=<jws>`, next to `SAMLResponse` or `wresult` |
| Token response | `pq_access_token_countersig` (with `wrap: false`) and `pq_id_token_countersig` |
| Wrapped | `Authorization: Bearer pqw2.<base64url(token)>.<jws>` |

See [HTTP headers](/docs/reference/headers/) for the full list.

## Wrapped token

For clients that can send only one header:

```text
pqw2.<base64url(token bytes)>.<base64url(header)>.<base64url(payload)>.<base64url(signature)>
```

Exactly five dot-separated segments, starting with `pqw2`. The guard
splits it, verifies the JWS against the decoded token, and forwards
`Authorization: Bearer <original token>` to the app. A value that does not
split this way is `malformed`. With rule mode `off`, a valid wrapped token
is still unwrapped so the app can read it.

### Version 1 (pq-auth-proxy 0.2)

Values starting with `pqv1.` are pq-auth-proxy 0.2 countersignatures or wrapped
tokens. 0.3 refuses them as `malformed` and logs "this is a pq-auth-proxy 0.2
countersignature; upgrade the edge". See
[Upgrade from 0.2](/docs/operations/upgrade-0.2-to-0.3/).

## Signed key set

An edge publishes its public keys as a key set signed by an SLH-DSA root
key, at `/.well-known/pquantproxy/keyset` on its listener (configurable with
`keyset.publish.path`) and at `/keyset` on its admin address.

Document:

```json
{
  "payload": "<base64url(payload JSON)>",
  "signatures": [
    {"alg": "SLH-DSA-SHAKE-256s", "kid": "slh-dsa-shake-256s-…", "sig": "<base64url>"}
  ]
}
```

Payload:

```json
{"v": 1, "issuer": "https://edge.example.com", "idp": "okta-staff", "seq": 42,
 "iat": 1796364000, "exp": 1796968800,
 "keys": [{"kty": "AKP", "alg": "ML-DSA-65", "kid": "ml-dsa-65-…", "pub": "<base64url>",
           "status": "active", "nbf": 1796364000}]}
```

| Field | Meaning |
| --- | --- |
| `v` | Always `1` |
| `issuer` | The edge's public URL |
| `idp` | IdP registry name; must equal the guard's registry entry |
| `seq` | Sequence number. Grows with every new set: one more than the last, and never less than the current time in seconds |
| `iat`, `exp` | Issue and expiry, Unix seconds. Validity: `keyset.publish.validity` (default 168h) for an online root, `pquantproxy root sign -validity` (default 168h) for an offline one |
| `keys[]` | Up to 64 keys: `kty` `AKP` (RFC 9964), `alg`, `kid`, `pub` (raw public key, base64url), `status` (`next`, `active` or `retired`), optional `nbf` |

Each signature is over the ASCII bytes `pquantproxy-keyset-v1.` followed by
the `payload` string exactly as sent (still base64url).

A guard accepts a key set when:

1. it is at most 1 MiB and has 1 to 8 signatures;
2. at least one signature verifies with a root it pins (two signatures
   let you replace a root without a gap);
3. `idp` matches the registry entry;
4. `seq` is not lower than the last accepted one (no rollback; the cache
   on disk remembers it);
5. every key's `kid` matches its public key.

An expired key set is still used, with an alert, so an edge outage never
becomes a login outage. Guards poll every 60 seconds with ETag, a 5 second
timeout, and keep the last good set in `cache_dir`.

Inspect one:

```sh
pquantproxy keyset show -url https://edge.internal/.well-known/pquantproxy/keyset
pquantproxy root verify -roots root/root.jwk -in keyset.json -idp okta-staff
```

## Decision log line

One JSON object per line (JSON Lines), UTF-8. Three types:

```json
{"ts":"2026-12-04T08:00:00.123Z","type":"decision","request_id":"9f3c","route":"billing","idp":"okta-staff","protocol":"oidc","client_id":"mobile-app","outcome":"deny","reason":"missing","verified_by":"none","rule":"enforce-staff","mode":"enforce","front":"authz_grpc","tls_group":"X25519MLKEM768"}
{"ts":"2026-11-02T12:00:00.000Z","type":"policy_change","rule":"corp-saml","old_mode":"monitor","new_mode":"enforce"}
{"ts":"2026-11-01T00:00:01.000Z","type":"keyset_loaded","idp":"corp","seq":4,"issued_at":"2026-10-31T00:00:00.000Z","expires_at":"2026-12-31T00:00:00.000Z","kids":["mldsa65-a1"],"root_alg":"SLH-DSA-SHAKE-256s"}
```

| Field | Types | Values |
| --- | --- | --- |
| `ts` | all | UTC, `2006-01-02T15:04:05.000Z` (millisecond precision) |
| `type` | all | `decision`, `policy_change`, `keyset_loaded` |
| `request_id`, `route`, `idp`, `protocol`, `client_id` | decision | `protocol`: `oidc`, `saml`, `wsfed`, `scim` |
| `subject` | decision | Only with a subject key: `hmac-sha256:<64 hex>` |
| `outcome`, `reason` | decision | `allow`, `deny`, `monitor_pass`, `off`; a [reason code](/docs/reference/reason-codes/) |
| `verified_by`, `alg`, `kid` | decision | `countersig`, `native`, `none` |
| `rule`, `mode`, `front`, `tls_group` | decision | `mode`: `monitor`, `enforce`, `off`; `front`: `authz_grpc`, `authz_http`, `inline` |
| `rule`, `old_mode`, `new_mode` | policy_change | Empty `old_mode` for a new rule, empty `new_mode` for a removed one |
| `idp`, `seq`, `issued_at`, `expires_at`, `kids`, `root_alg` | keyset_loaded | Times in the `ts` format |

Empty fields are left out. Tokens, countersignatures, cookies, form values
and IP addresses are never written. Details:
[Decision log](/docs/evidence/decision-log/).

## Verify in your own Go code

`pkg/verify` checks version 2 countersignatures without running pquantproxy.
It only verifies; it never signs or reads private keys.

```go
ks, err := verify.LoadDir("trust/") // public keys from: pquantproxy keys export-public
res, err := verify.Verify(ks, []byte(accessToken), r.Header.Get(verify.Header), verify.Options{
    Uses: verify.BearerUses,
})
if err != nil {
    log.Printf("rejected: %s", verify.Reason(err)) // for example "expired"
}
```

Check the IdP's classical signature as you do today, then call `Verify`.
