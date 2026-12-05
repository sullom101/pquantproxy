# Running it without downtime

## Design rules

- The proxy keeps no state between requests. Run at least two copies, on different machines or nodes, behind a load balancer.
- Give every route at least two upstreams if the service has more than one copy.
- Roll out enforcement in monitor mode first.

## What happens when something fails

| Failure | What the proxy does | What users see |
| --- | --- | --- |
| One proxy copy crashes or is restarted | Load balancer sends traffic to the others; the stopping copy fails `/readyz` first and finishes requests in flight | Nothing |
| One copy of the service behind the proxy is down | Health checks mark it down; requests go to the other copies; a request that hit the dead copy is retried on another when safe | Nothing |
| All copies of the service are down | Returns 502 and counts `pq_upstream_errors` | Errors, as without the proxy |
| A config edit is invalid | Keeps the running config, counts `pq_config_reload_errors`, shows the reason at `/status` | Nothing |
| A certificate or key file is half-written during renewal | Same: ignored until the file is complete | Nothing |
| Signing fails at the edge (key unreadable, KMS down) | Each signing call gives up after 2 seconds. The proxy passes the identity provider's response through unsigned and counts `pqproxy_countersign_total{result="error"}`. With a KMS signer and `fallback_key_id`, two failures in a row switch signing to the fallback key for 60 seconds | With guards in monitor mode: nothing. With guards in enforce mode: those logins are rejected until signing is back |
| A guard does not have the signer's new public key | Rejects with reason `unknown_kid` | Rejected logins. Avoid by distributing public keys before switching (see rotation) |
| TLS certificate expires | Clients refuse to connect | Outage. `pqproxy check` warns 14 days ahead; automate renewal |

Retries: a request is sent to another copy only if the first copy never accepted the connection, or if the method is safe to repeat (GET, HEAD, OPTIONS, PUT, DELETE). A POST that may have been processed is never sent twice.

## Health endpoints (admin address)

| Path | Use |
| --- | --- |
| `/healthz` | Liveness. Fails only if the process is broken. It does not depend on upstreams, so an identity provider outage doesn't cause healthy proxies to be restarted. |
| `/readyz` | Readiness. Fails while shutting down. |
| `/status` | JSON: upstream health per route and the last reload error. |
| `/debug/vars` | Metrics, JSON. |

Shutdown sequence on SIGTERM: fail `/readyz`, wait `drain_delay` (default 5s) for the load balancer to notice, finish requests in flight (up to 30s), exit. Set the orchestrator's grace period longer than that.

## Metrics to alert on

| Metric | Alert when | Meaning |
| --- | --- | --- |
| `pqproxy_countersign_total{result="error"}` | increases | The edge or egress can't sign. Enforcing guards will reject new logins. |
| `pqproxy_keyset_age_seconds` | above 3600 | A guard has not fetched a fresh key set for an hour. It keeps using the last one. |
| `pqproxy_keyset_fetch_total{result="rejected_signature"}` or `"rollback"` | increases | Someone served a key set the guard refuses: wrong root, or an old copy. |
| `pq_config_reload_errors` | increases | Someone pushed a config or key that doesn't load. The old one is still running. |
| `pq_upstreams` | any route with `up` = 0 | The service behind a route is unreachable. |
| `pq_upstream_errors` | rate rises | Requests are failing at the service. |
| `pqproxy_decisions_total{decision="deny"}` | `reason="unknown_kid"` or `"expired"` rises | Key distribution or clock problem. `missing` and `bad_signature` are what the proxy is for; investigate spikes. The decision log has one line per request with the rule and IdP. |
| `pqproxy_decisions_total{decision="monitor_pass"}` | not zero before you enforce | Some callers still send unsigned logins. Find them (by `idp` and `client_id` in the decision log) before switching to enforce. |
| `pq_tls_handshakes_by_group` | a non-MLKEM group appears | Classical connections are being accepted (`pq-preferred`). |

## Rolling out

1. Deploy guards in `monitor` mode, optionally with `"tls_policy": "pq-preferred"` if some clients can't do ML-KEM yet.
2. Deploy the edge. Logins now carry signatures.
3. Watch `pqproxy_decisions_total{decision="monitor_pass"}` and `pq_tls_handshakes_by_group`. Fix the callers they reveal.
4. Set `"mode": "enforce"` and `"tls_policy": "pq-only"`, one route at a time.

Rolling back is the same edit in reverse and takes effect within `reload_interval` (default 30s), or at once with `kill -HUP`.

## Upgrading from pqproxy 0.2

pqproxy 0.3 uses a new countersignature format. Upgrade in this order:

1. **Guards first.** They accept the new format at once.
2. **Then edges and egress.** They start sending the new format.

A guard that still receives a 0.2 value (it starts with `pqv1.`) refuses
it with reason `malformed` and logs "this is a pqproxy 0.2
countersignature; upgrade the edge". In monitor mode such requests pass,
so upgrade guards in monitor mode and watch for that log line.

## Back-channel break-glass (SLH-DSA)

An egress route can sign with SLH-DSA instead of ML-DSA:

```yaml
routes:
  - name: scim-out
    role: egress
    countersign_algorithm: SLH-DSA-SHAKE-128s
```

Create the key with `pqproxy keys generate -dir keys -alg SLH-DSA-SHAKE-128s`.
Guards accept it only from IdP entries that list it:
`countersigned_by: {algorithms: [ML-DSA-65, SLH-DSA-SHAKE-128s]}`.

SLH-DSA signatures are large: the `PQ-Countersig` header is about 10.6 KB.
Many gateways and load balancers refuse request headers over 8 KB, so
raise the limit for these routes (for example NGINX
`large_client_header_buffers 4 16k`, Envoy `max_request_headers_kb: 32`).
Signing is also slow (hundreds of milliseconds per signature), which is fine for
provisioning jobs and the reason the egress reuses each countersignature
until 80% of `egress_ttl` has passed.

## Rotating the signing key

Rotate in two steps so no guard ever sees a signature from a key it does
not have yet:

```sh
pqproxy keys rotate --stage -dir keys      # 1. new key, published as "next", not signing yet
# 2. wait until every guard has it (at least max_ttl, default 1h)
pqproxy keys rotate --promote -dir keys    # 3. the new key signs; the old one is "retired"
```

With a published key set (below) guards pick up the staged key by
themselves within a minute. With `keys_dir` on guards, copy the new public
key to them (`pqproxy keys export-public -dir keys -out pub`) between steps
1 and 3. A retired key keeps verifying, so logins signed before the switch
stay valid; the edge drops it from the key set once `max_ttl` has passed
since promotion.

## Publishing keys to guards (key sets)

Instead of copying public keys to every guard, an edge can publish a key
set: a small JSON file listing its keys, signed by an SLH-DSA root key.
Guards pin the root's public key and fetch the set every minute.

```sh
pqproxy root init -dir root          # once; prints root/root.jwk for guards
```

Edge:

```yaml
keyset:
  publish:
    root: {dir: root}                # the edge signs (online root)
    # or: root: {file: keyset.json}  # signed offline with pqproxy root sign
```

Guard:

```yaml
idps:
  - name: okta-staff
    countersigned_by:
      keyset_url: https://login.example.com/.well-known/pqproxy/keyset
      roots: [trust/edge-root.jwk]
```

- The edge serves the set at `keyset.publish.path` on its listener and at
  `/keyset` on the admin address, with an ETag.
- An **offline root** stays on a machine with no network. Sign with
  `pqproxy root sign -dir root -keys keys -idp okta-staff -out keyset.json`,
  copy the file to the edge, and repeat before it expires (`pqproxy check`
  warns 14 days ahead). Re-sign after every `keys rotate` step.
- Guards keep the last good set on disk (`cache_dir`, default
  `/var/lib/pqproxy` or `./cache`), so they start without network.
- Guards refuse a set that no pinned root signed, that is older (lower
  `seq`) than the one they have, that names another IdP, or whose key ids
  do not match the keys.
- An **expired** set is still used, so an edge outage never turns into a
  login outage. Alert on `pqproxy_keyset_age_seconds` above 3600 (no fresh
  set for an hour) and on `pqproxy_keyset_fetch_total{result!="ok"}`.
- A guard with no set at all (first start, edge unreachable, no cache)
  answers 503 `keyset_unavailable` for that IdP and fails `/readyz`.
- To replace a root, sign the set with both roots
  (`pqproxy root sign -dir root2 -keyset-in keyset.json -out keyset.json`),
  give guards the new root, then stop signing with the old one.

## Sizing

Measured on a 2.1 GHz Xeon core (`go test ./internal/countersign -bench .`): signing a token with ML-DSA-65 takes about 0.65 ms and verifying one about 0.16 ms. So one core signs roughly 1,500 logins a second or verifies roughly 6,000 requests a second, before TLS and proxying. Start with 2 replicas at 250m CPU each for a gateway, scale on CPU, and measure with your own traffic.

## Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| `curl` can't connect: handshake failure | Your curl/OpenSSL has no ML-KEM (OpenSSL older than 3.5). That is the `pq-only` policy working. Use a newer client, or `pq-preferred` during rollout. |
| 401 with `"error":"pq_signature_required"` | The request did not come through the edge or egress, or the guard lacks the signer's public key. The `reason` field in the body says which check failed; the decision log line with the same `request_id` says which rule decided. |
| 421 `TLS server name and Host header do not match` | A client connected using one host name and asked for another. |
| 502 | The service behind the proxy is down; see `/status`. |
| Tokens rejected by a load balancer in front | Header size limit. Wrapped tokens are about 5 KB; raise the limit or use `"wrap": false`. |
