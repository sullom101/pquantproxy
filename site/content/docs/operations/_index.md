---
title: "Operations"
weight: 60
---

How to run pquantproxy in production: keep it up, watch it, size it, upgrade
it, and fix it when a login is blocked.

pquantproxy is built so that an outage of pquantproxy itself does not become a
login outage:

- **Guards keep no state between requests.** Any copy can answer any
  check. Run at least two; the Helm chart runs three.
- **Guards keep the last good key set and JWKS on disk.** They start and
  keep verifying when the edge or the IdP cannot be reached.
- **Bad config never replaces good config.** A reload that does not load
  is refused, and the old config keeps running.
- **Monitor mode never blocks.** Until you switch a rule to enforce, a
  failure only shows up in metrics and the decision log.

## Pages in this section

| Page | Read it when |
| --- | --- |
| [High availability](/docs/operations/high-availability/) | You plan replicas, PodDisruptionBudgets, node drains, and what a gateway does when no guard answers |
| [Metrics and alerts](/docs/operations/metrics-and-alerts/) | You wire pquantproxy into Prometheus and want alerts that mean something |
| [Dashboards](/docs/operations/dashboards/) | You want the Grafana coverage dashboard the chart ships |
| [Failures and restarts](/docs/operations/failures-and-restarts/) | You want to know what happens when a dependency breaks, and how shutdown works |
| [Sizing](/docs/operations/sizing/) | You need CPU numbers for edges and guards |
| [Upgrade from 0.2 to 0.3](/docs/operations/upgrade-0.2-to-0.3/) | You run pq-auth-proxy 0.2 today |
| [Troubleshooting](/docs/operations/troubleshooting/) | A login is blocked, a guard is not ready, or a number looks wrong |

## The admin address

Every pquantproxy process serves these on its admin address (`admin` in the
config, default `127.0.0.1:9090`). Keep it on a private network.

| Path | What it gives you |
| --- | --- |
| `/healthz` | Liveness. Answers `ok` while the process runs. It never depends on upstreams, so an IdP outage does not get healthy proxies restarted. |
| `/readyz` | Readiness. 503 while shutting down, or while a guard waits for its first key set. |
| `/status` | JSON: config hash, routes and modes, upstream health, key sets (`seq`, `stale`, `last_error`), signer, `last_reload_error`, CPU and memory `limits`. |
| `/coverage` | JSON: decision counts per IdP, route, protocol and client, for 1 h, 24 h and since start. Read it with `pquantproxy coverage`. |
| `/metrics` | Prometheus metrics. See the [metrics reference](/docs/reference/metrics/). |
| `/keyset` | An edge's signed key set (also served on its listener at `/.well-known/pquantproxy/keyset`). |

Quick look at a running guard:

```sh
curl -s http://127.0.0.1:9090/status | jq '{ready, last_reload_error, keysets}'
pquantproxy coverage -admin http://127.0.0.1:9090 -window 1h
```

## Day-two commands

| Task | Command |
| --- | --- |
| Explain a config and list what to fix | `pquantproxy check -config pquantproxy.yaml` |
| Is this route ready to enforce? | `pquantproxy coverage -admin http://guard-1:9090,http://guard-2:9090` |
| Switch a route to enforce (refuses if it would block traffic) | `pquantproxy enforce -config pquantproxy.yaml -route billing` |
| Roll back at once (break-glass) | `pquantproxy monitor -config pquantproxy.yaml -route billing` |
| Apply a config change now instead of waiting for `reload_interval` | `kill -HUP $(pgrep -x pquantproxy)` |
| Write an evidence report | `pquantproxy report -logs '/var/log/pquantproxy/decisions.jsonl*' -config pquantproxy.yaml -out report.html` |

See the [CLI reference](/docs/reference/cli/) for every flag.
