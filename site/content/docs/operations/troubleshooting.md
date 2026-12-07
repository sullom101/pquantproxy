---
title: "Troubleshooting"
weight: 70
---

Start from what you see: a deny with a reason code, or a symptom such as a
guard that is not ready. Every fix ends with something you can run.

## First, find the decision

Every deny body names its reason and a request ID:

```json
{"error":"pq_signature_required","reason":"unknown_kid","message":"This API requires a post-quantum signed login. The post-quantum signature was made with a key this API does not trust. Send the request through the pquantproxy edge or egress.","request_id":"9f3c"}
```

The same reason is in the `WWW-Authenticate` header
(`error_description="pq signature unknown_kid"`). Find the decision log
line with that `request_id` to see the route, IdP, client and the rule
that decided:

```sh
grep '"request_id":"9f3c"' /var/log/pquantproxy/decisions.jsonl
```

In monitor mode nothing is blocked. The guard adds `PQ-Monitor-Reason:
<reason>` to the request it forwards, and the decision log line has
`"outcome":"monitor_pass"`. To see all reasons at once across guards:

```sh
pquantproxy coverage -admin http://guard-1:9090,http://guard-2:9090 -window 1h
```

## By reason code

The status codes apply in enforce mode. See the
[reason codes reference](/docs/reference/reason-codes/) for the full list.

| Reason | Status | Usual cause | Fix |
| --- | --- | --- | --- |
| `missing` | 401 | The login did not go through an edge or egress: a client talks to the IdP directly, or a batch job uses a token from somewhere else. Also: a `PQ-Countersig` header with no bearer token | Find the client in the decision log (`client_id`) or with `pquantproxy coverage`. Point its token endpoint at the edge, or put an egress beside it: `pquantproxy init egress -dir pq-out -target https://api.example.com` |
| `malformed` | 401 | The value could not be read: cut off by a proxy, re-encoded, or not a countersignature at all | Check that no proxy between client and guard truncates or rewrites long headers |
| `alg_not_allowed` | 401 | The signature's algorithm is not in the IdP's `countersigned_by.algorithms` (default ML-DSA-44, -65, -87), or the rule's `accept` list leaves out this kind (`countersig` or `native`) | Add the algorithm, for example `algorithms: [ML-DSA-65, SLH-DSA-SHAKE-128s]`, or add the kind to `policy.rules[].accept` |
| `unknown_kid` | 401 | The guard does not have the signing key yet (rotation promoted too early, public keys not copied), or the key is trusted for a different IdP than the countersignature names | `pquantproxy keyset show -url https://edge.internal/.well-known/pquantproxy/keyset` and compare with `curl -s http://guard:9090/status \| jq .keysets`. With `keys_dir`, copy keys again: `pquantproxy keys export-public -dir keys -out pub`. Rotate in two steps (`--stage`, wait `max_ttl`, `--promote`); see [Rotation](/docs/keys/rotation/) |
| `bad_signature` | 401 | The signature does not match: forged, or changed on the way | Treat as a real attack unless one client explains it. Check the decision log for `idp`, `client_id` and the source |
| `token_mismatch` | 401 | The countersignature belongs to a different token: something rewrote the token, or the client sent one token's countersignature with another | Send the token byte for byte as the edge returned it. With `wrap: false`, pair `access_token` with `pq_access_token_countersig` from the same response |
| `wrong_use` | 401 | A countersignature made for another kind of login. Common case: the client sends an ID token as a bearer token with its `pq_id_token_countersig`. Bearer tokens accept only `access_token` and `scim` uses; forms only `saml` and `wsfed` | Send the access token, not the ID token, to the API |
| `expired` | 401 | The countersignature's `exp` passed (beyond `clock_skew`, default 60s). Clients cache tokens longer than the edge's `max_ttl`, or clocks drift | Run NTP on edges and guards. Make clients refresh tokens through the edge |
| `not_yet_valid` | 401 | The edge's clock is ahead of the guard's by more than `clock_skew` | Run NTP everywhere. `clock_skew` can go up to `5m`, but fix the clocks first |
| `lifetime_too_long` | 401 | The countersignature is valid for more than 24 hours, the most a guard accepts. pquantproxy edges cap `max_ttl` at 24h, so this means another signer | Lower the signer's lifetime. Edge: `routes[].max_ttl` (default 1h) |
| `issuer_mismatch` | 401 | A native ML-DSA token whose `iss` is not in the IdP's `issuers` | Add the exact `iss` value to `idps[].issuers` |
| `audience_mismatch` | 401 | A native ML-DSA token whose `aud` is not in `native.audiences` | Add the API's audience to `idps[].native.audiences` |
| `too_large` | 413 | A SAML or WS-Federation form post larger than `authz.max_request_body` (default 64KiB) at a gateway front door, or than 1 MiB inline; or Envoy sent only part of the body | Raise `authz.max_request_body` (up to 1MiB) and the gateway's body limit for the check |
| `keyset_unavailable` | 503 | The guard has no keys for this IdP yet: first start, edge unreachable, no cache | See "A guard is not ready" below |
| `idp_forbidden` | 403 | A gateway asked about a host and path no guard route covers ("No pquantproxy route covers this host and path") | Add a route, or widen `match.host` / `match.path_prefix`. `pquantproxy check` lists what each route covers |
| `policy_off` | 200 | Not an error: the rule is `off`, so the request was not checked | Set the rule to monitor if you want it checked |

## By symptom

### A guard is not ready (`/readyz` 503)

`/readyz` says why: "waiting for the first key set (see /status)" or
"shutting down".

```sh
curl -s http://guard:9090/status | jq '.keysets'
pquantproxy keyset show -url https://edge.internal/.well-known/pquantproxy/keyset -roots trust/corp/root.jwk
# an edge with the self-signed certificate init made: add -ca trust/corp/edge-ca.pem
```

| `last_error` or symptom | Fix |
| --- | --- |
| Connection refused or timeout | The guard cannot reach `keyset_url`. Open the network path, or copy public keys and use `keys_dir` instead |
| Certificate error | Set `countersigned_by.ca` to the edge's CA bundle (for a self-signed edge, the `edge-ca.pem` in its trust bundle) |
| `no pinned root signed this key set` | `roots` points at the wrong file, or the edge signs with another root. Compare `pquantproxy keyset show -file ... -roots ...` output |
| `the key set is for a different IdP` | The registry name differs from the edge's IdP name. Use the same name on both, or `pquantproxy root sign ... -idp NAME` |
| `the key set is older than the one already in use` | Someone served an older copy. The guard keeps the newer one; check which copy the URL serves |

Keep `cache_dir` on storage that survives restarts so the next start does
not depend on the network.

### Requests fail at the gateway before pquantproxy sees them

Countersignatures make headers larger: a detached ML-DSA-65
`PQ-Countersig` header is under 5,000 bytes, and a wrapped token adds the
token itself. NGINX's default 8 KB header buffer is too small.

```nginx
large_client_header_buffers 4 16k;   # 32k if you accept SLH-DSA
```

Envoy's default limit (60 KiB) is enough. Find an app's limit with
`pquantproxy scan -endpoint https://api.example.com -probe-headers` (this
sends test traffic), and check a guard config with
`pquantproxy check -config pquantproxy.yaml -gateway-limit 8k`.

### Forward-auth answers 400

| Body | Fix |
| --- | --- |
| "this address is not in authz.trusted_proxies, so its forwarded headers are not trusted" | Add the gateway's network: `authz.trusted_proxies: [10.0.0.0/8]` |
| "the gateway did not say which request to check" | Send `X-Original-URI` (NGINX) or `X-Forwarded-Uri` (Traefik, Caddy); see [NGINX](/docs/gateways/nginx/) |

### The app no longer sees the original `Authorization` header (NGINX)

The guard unwraps `pqw2.` tokens and returns the original in
`X-PQ-Authorization`. Copy it back, and keep the client's header when the
token was not wrapped (this is what `pquantproxy init guard -gateway nginx`
writes):

```nginx
# http block
map $pq_auth $pq_auth_or_original { "" $http_authorization; default $pq_auth; }

# location block
auth_request_set $pq_auth $upstream_http_x_pq_authorization;
proxy_set_header Authorization $pq_auth_or_original;
```

The answer carries the unwrapped token, so the auth subrequest location
also needs `proxy_buffer_size 16k;` and `proxy_buffers 8 16k;`. With only
the first, NGINX refuses to start: "proxy_busy_buffers_size must be less
than the size of all proxy_buffers minus one buffer".

### TLS handshake fails against an inline listener

`tls.policy: pq-only` (the default) accepts only ML-KEM key exchange.
Clients built on OpenSSL older than 3.5 fail, and so does the `curl` that
ships with macOS (LibreSSL): `curl -k https://localhost:8443/...` ends in
"handshake failure". For a quick test, use `pqclient` from this repository
(`go run ./cmd/pqclient -h`) or a `curl` built on OpenSSL 3.5 or newer.
For real clients, upgrade them, or set `tls.policy: pq-preferred` during
rollout and watch `pquantproxy_tls_handshakes_total{pq="false"}`. Load
balancer health checks should call the admin port (`/readyz`), which is
plain HTTP.

### 421 "TLS server name and Host header do not match"

A client connected with one host name and asked for another. Use the same
name in the URL and the `Host` header.

### A config change did nothing

```sh
curl -s http://guard:9090/status | jq -r .last_reload_error
pquantproxy check -config pquantproxy.yaml
kill -HUP $(pgrep -x pquantproxy)   # reload now instead of waiting reload_interval
```

Moving `listen`, `admin`, `tls` or a tunnel needs a restart; so does
changing `decision_log`.

### `pquantproxy enforce` refuses

It refuses, without changing anything, when guards saw requests without a
valid signature in the last 24 hours, saw no requests at all, cannot be
read, started less than 24 hours ago (a guard forgets what it saw when it
restarts), or fewer than 2 guard copies run. It also refuses when the change
would not block a forged login: the IdP has no `issuers` or
`saml_entity_ids`, a route's own `mode` overrides the rule, or tokens that
matched no IdP (IdP `unknown`) passed on the same routes. The output names
the clients and the fix:

```text
Not switching route billing to enforce:
  - In the last 24 hours, 4 requests for route billing had no valid post-quantum signature and passed only because of monitor mode. Enforce would block them. From: nightly-batch (4).
Fix these first, or run again with -force if you accept the risk. Nothing was changed.
```

Fix those clients first. Use `-force` only if you accept blocking them.

### Edge signing errors

`pquantproxy_countersign_total{result="error"}` rises and logins go out
unsigned. Check the signer in `/status` (`signer`), its credentials, and
KMS or Vault reachability. Each signing call gives up after 2 seconds.
With AWS KMS, add `signer.aws_kms.fallback_key_id` so the edge switches to
a second key for 60 seconds after two failures in a row.

### Decision log lines missing

`pquantproxy_decision_log_dropped_total` counts lost lines by outcome.
Allowed decisions are dropped first; denies are always kept. Free disk
space, or lower `decision_log.sample_allowed`. See
[Decision log](/docs/evidence/decision-log/).

## Still stuck

Run `pquantproxy check -config pquantproxy.yaml -json` and keep the output, the
decision log line and `/status`. See [FAQ](/docs/faq/).
