---
title: "Reason codes"
weight: 50
---

Every guard decision has a reason. The same string appears in the deny
body, the `WWW-Authenticate` header, the `PQ-Monitor-Reason` header on a
monitor pass, the decision log (`reason`), metrics
(`pquantproxy_decisions_total{reason=...}`) and the evidence report. The list
below is the full set defined in `internal/decision` (`decision.Reasons()`).

## The codes

The status is what the client gets when the rule is in **enforce**. In
**monitor** the request passes with `PQ-Monitor-Reason: <reason>`; with
**off** nothing is checked.

| Code | Meaning in plain words | Message in the deny body | HTTP (enforce) |
| --- | --- | --- | --- |
| `ok_countersig` | Verified pquantproxy countersignature | (allowed) | passes |
| `ok_native` | Verified native ML-DSA token from the IdP | (allowed) | passes |
| `missing` | No post-quantum signature on this login | The request had no post-quantum signature. | 401 |
| `malformed` | The signature value couldn't be read | The post-quantum signature could not be read. | 401 |
| `alg_not_allowed` | Signed with an algorithm, or a kind of signature, this route doesn't accept | The post-quantum signature uses an algorithm or kind this API does not accept. | 401 |
| `unknown_kid` | Signed by a key this guard doesn't know, or doesn't trust for this IdP | The post-quantum signature was made with a key this API does not trust. | 401 |
| `bad_signature` | The signature doesn't match: forged or altered | The post-quantum signature is not valid. | 401 |
| `token_mismatch` | The signature belongs to a different token | The post-quantum signature belongs to a different token. | 401 |
| `wrong_use` | A signature for another kind of login was reused here | The post-quantum signature was made for a different kind of login. | 401 |
| `expired` | Past its expiry time (check clocks) | The post-quantum signature has expired. | 401 |
| `not_yet_valid` | Issued in the future (check clocks) | The post-quantum signature is not valid yet. Check the clocks. | 401 |
| `lifetime_too_long` | Valid for longer than allowed (24 hours at the guard) | The post-quantum signature is valid for longer than this API allows. | 401 |
| `issuer_mismatch` | Native token from an issuer this IdP entry doesn't list, or a countersigned login whose issuer belongs to a different IdP | The token comes from an identity provider this API does not trust. | 401 |
| `audience_mismatch` | Native token for another API | The token was issued for a different application. | 401 |
| `too_large` | Request too large to check | The request is too large to check. | 413 |
| `keyset_unavailable` | The guard has no keys for this IdP yet | The proxy cannot load the keys it needs to check signatures right now. | 503 |
| `idp_forbidden` | No guard route covers this host and path | No pquantproxy route covers this host and path. | 403 |
| `policy_off` | Policy says don't check this path | (not checked) | passes |

`idp_forbidden` gives a 403 from policy its own reason, so the status, the
log line and the metric all say the same thing. Today it is used when a
gateway asks about a request that no route covers, so a gap in the config
never lets traffic through.

## The deny response

Every front door (Envoy ext_authz, forward-auth, inline) answers a deny
the same way:

```http
HTTP/1.1 401 Unauthorized
Content-Type: application/json
WWW-Authenticate: Bearer error="invalid_token", error_description="pq signature missing"
X-Request-Id: 9f3c

{"error":"pq_signature_required","reason":"missing","message":"This API requires a post-quantum signed login. The request had no post-quantum signature. Send the request through the pquantproxy edge or egress.","request_id":"9f3c"}
```

The `message` is always "This API requires a post-quantum signed login."
plus the sentence from the table, plus "Send the request through the
pquantproxy edge or egress."

## How a reason is chosen

```mermaid
flowchart TD
  A["Request with a token or assertion"] --> B{"Rule mode off?"}
  B -->|yes| OFF["off / policy_off"]
  B -->|no| C{"Valid PQ signature?"}
  C -->|"yes, kind accepted"| OK["allow / ok_countersig or ok_native"]
  C -->|"yes, kind not accepted"| ANA["alg_not_allowed"]
  C -->|no| R["reason from the check: missing, malformed, unknown_kid, ..."]
  ANA --> M{"Rule mode"}
  R --> M
  M -->|monitor| MP["monitor_pass"]
  M -->|enforce| D["deny"]
```

- Requests that carry nothing to check (no bearer token, no protected
  form field, no countersignature) get no decision at all; they are not
  logins.
- When a request carries several credentials (a form assertion and a
  bearer token), every one must verify; the first failure gives the
  reason.
- An unknown key for an IdP whose key set has not loaded yet is
  `keyset_unavailable` instead of `unknown_kid`.
- A countersignature whose `idp` names a different IdP than the one that
  trusts its key is `unknown_kid`: one edge's key cannot vouch for another
  IdP's logins.
- A request without a valid signature is never `allow`, whatever the
  rules say. A property test checks this.

## Reasons and outcomes

| Outcome | Reasons it can carry |
| --- | --- |
| `allow` | `ok_countersig`, `ok_native` |
| `monitor_pass` | Any failure reason |
| `deny` | Any failure reason |
| `off` | `policy_off` |

For fixes, by reason, see [Troubleshooting](/docs/operations/troubleshooting/).
