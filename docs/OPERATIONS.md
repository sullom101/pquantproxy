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
| Signing fails at the edge (key unreadable, HSM down) | Passes the identity provider's response through unsigned, counts `pq_sign_errors` | With guards in monitor mode: nothing. With guards in enforce mode: those logins are rejected until signing is back |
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
| `pq_sign_errors` | increases | The edge can't sign. Enforcing guards will reject new logins. |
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

## Rotating the signing key

```sh
pqkeygen -keys ./pq-idp/keys                    # 1. new key (becomes active for new processes)
pqkeygen -keys ./pq-idp/keys -public ./pub      # 2. export public halves
# 3. copy ./pub to every guard's keys folder; guards load it automatically
# 4. the edge loads the new key automatically and starts signing with it
```

Do step 3 before the edge picks the new key up: on a single machine, generate the key in a staging folder, distribute the public half, then move the seed and `active` file into place. Old keys keep verifying, so logins signed before the rotation stay valid until they expire. Remove an old `.pub` file from guards once `max_ttl` has passed.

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
