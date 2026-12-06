---
title: "HTTP headers"
weight: 40
---

Every HTTP header, form field and JSON field pquantproxy reads or writes.
Names are checked against the constants in the code
(`internal/countersign`, `internal/proxy`, `internal/authz/forward`,
`internal/authz/extauthz`, `internal/decision`). HTTP header names are
case-insensitive; gRPC (Envoy ext_authz) sees them in lower case.

## Headers

| Header | Direction | Meaning |
| --- | --- | --- |
| `PQ-Countersig` | client or egress → guard | A detached countersignature (compact JWS) for the bearer token in `Authorization`. The egress sets it on outbound calls. The guard removes it before the app sees the request |
| `Authorization: Bearer pqw2.…` | client → guard | A wrapped token: the original token and its countersignature in one value. The guard checks it and forwards `Authorization: Bearer <original token>` |
| `PQ-Verified-KID` | guard → app | Set on allow: the key ID that verified the signature |
| `PQ-Verified-By` | guard → app | Set on allow: `countersig` or `native` |
| `PQ-IdP` | guard → app | Set on allow: the IdP name from the registry |
| `PQ-Monitor-Reason` | guard → app | Set on a monitor pass: the [reason code](/docs/reference/reason-codes/) the request would have been denied with |
| `PQ-TLS-Group` | inline edge or guard → upstream | The TLS key exchange group the client used on pquantproxy's own listener |
| `X-PQ-Authorization` | guard (forward-auth) → NGINX | The `Authorization` value the app should get (the unwrapped token), for `auth_request_set $pq_auth $upstream_http_x_pq_authorization` |
| `x-pq-tls-group` | gateway → guard | Optional: the key exchange group the client used. Trusted only when `authz.tls_group_header: true`; set that only if the gateway always sets or removes the header |
| `X-Request-Id` | client → guard; guard → client on deny | Used as the decision's request ID if it is 1 to 128 printable characters without quotes or backslashes; otherwise a random one is made. Returned on deny responses |
| `WWW-Authenticate` | guard → client on deny | `Bearer error="invalid_token", error_description="pq signature <reason>"` |

### Headers clients cannot spoof

The guard removes these from every request before the app sees it, then
sets its own: `PQ-Countersig`, `PQ-Verified-KID`, `PQ-Verified-By`,
`PQ-IdP`, `PQ-Monitor-Reason`, `PQ-TLS-Group`. A client that sends
`PQ-Verified-By: countersig` gains nothing. On deny, no `PQ-*` headers are
set.

With a gateway in front (Envoy, Istio, NGINX, Traefik, Caddy), the
gateway applies the guard's header changes. Make sure the gateway passes
them on; the snippets `pquantproxy init guard -gateway ...` writes do this.

## Forward-auth request headers (NGINX, Traefik, Caddy)

The forward-auth door (`authz.http_listen`, path `/authz`) needs to know
which request to check. It reads, in this order:

| Headers | Sent by |
| --- | --- |
| `X-Forwarded-Method`, `X-Forwarded-Uri`, `X-Forwarded-Host` | Traefik, Caddy |
| `X-Original-Method`, `X-Original-URI`, `X-Original-Host` | NGINX |

The URI must start with `/`. A missing method counts as `GET`; a missing
host falls back to the `Host` header. These headers are trusted only from
addresses in `authz.trusted_proxies` (default loopback only); from any
other address the guard answers 400.

## Form fields

| Field | Direction | Meaning |
| --- | --- | --- |
| `PQCountersig` | edge → browser → guard | Hidden form field the edge adds after each `SAMLResponse` or `wresult` field in the IdP's auto-submitting login page. The assertion itself is not changed |
| `SAMLResponse`, `wresult` | browser → guard | The default `form_fields` the guard checks in `application/x-www-form-urlencoded` POSTs (`routes[].form_fields`) |

## Token response fields

The edge changes the IdP's JSON token response:

| Field | When | Meaning |
| --- | --- | --- |
| `access_token` | `wrap: true` (default) | Replaced by the wrapped form `pqw2.<base64url(token)>.<jws>` |
| `pq_access_token_countersig` | `wrap: false` | Detached countersignature for `access_token`, which stays unchanged. Send it as `PQ-Countersig` |
| `pq_id_token_countersig` | An `id_token` is present | Detached countersignature for the ID token. ID tokens always stay byte-for-byte unchanged, because clients parse them |
| `pq_alg` | Always | The edge's signature algorithm, for example `ML-DSA-65` |

## Sizes

Countersignatures make headers larger. Measured in the size tests
(`internal/countersign`):

| Item | Size |
| --- | --- |
| Detached `PQ-Countersig` header, ML-DSA-65 | under 5,000 bytes |
| Detached `PQ-Countersig` header, ML-DSA-87 | under 6,600 bytes |
| ML-DSA-44 / 65 / 87 signature | 2,420 / 3,309 / 4,627 bytes |
| SLH-DSA-SHAKE-128s signature | 7,856 bytes |

A wrapped token adds the base64url-encoded token itself. With a typical
2 KiB token, plan for about 7.8 KB (ML-DSA-65), 9.5 KB (ML-DSA-87) or
13.7 KB (SLH-DSA-SHAKE-128s). NGINX needs
`large_client_header_buffers 4 16k` (32k with SLH-DSA); Envoy's default
60 KiB limit is enough.

See [Wire formats](/docs/reference/wire-formats/) for what is inside each
value.
