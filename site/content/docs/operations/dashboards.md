---
title: "Dashboards"
weight: 30
---

pquantproxy ships one Grafana dashboard, **pquantproxy coverage** (uid
`pquantproxy-coverage`), in `charts/pquantproxy/files/dashboard.json`. It answers
three questions at a glance: how many logins carry a post-quantum
signature, what enforce would block, and whether the edges and key sets
are healthy.

It reads only `pquantproxy_*` metrics from Prometheus, so it works the same on
Kubernetes and on VMs.

## Install it

**With the Helm chart.** `monitoring.grafanaDashboard: true` (the default)
renders a ConfigMap named `<release>-dashboard` with the label
`grafana_dashboard: "1"`. The Grafana dashboard sidecar (for example in
kube-prometheus-stack) picks it up. Prometheus must scrape the guards,
so also turn on the ServiceMonitor:

```sh
helm upgrade pquantproxy charts/pquantproxy --reuse-values \
  --set monitoring.serviceMonitor=true \
  --set monitoring.grafanaDashboard=true
```

If your sidecar watches only some namespaces, install the release in one
of them or copy the ConfigMap.

**Without the chart.** In Grafana, go to Dashboards, New, Import, and
upload `charts/pquantproxy/files/dashboard.json`. Pick your Prometheus data
source for the `Data source` variable.

## Settings

| Setting | Value |
| --- | --- |
| Default time range | Last 24 hours |
| Refresh | Every 1 minute |
| Variables | `datasource` (type Prometheus) |

## Panels

### Top row: the last 24 hours

| Panel | Type | Query | Read it as |
| --- | --- | --- | --- |
| Logins with a post-quantum signature (24h) | Stat, percent | `sum(increase(pquantproxy_decisions_total{decision="allow"}[24h])) / sum(increase(pquantproxy_decisions_total{decision!="off"}[24h]))` | Coverage: allowed with a valid signature, out of every checked request. Rules that are `off` are left out |
| Would be blocked by enforce (24h) | Stat, count | `sum(increase(pquantproxy_decisions_total{decision="monitor_pass"}[24h]))` | Requests that passed only because their rule is in monitor. Get this to 0 before you enforce |
| Blocked (24h) | Stat, count | `sum(increase(pquantproxy_decisions_total{decision="deny"}[24h]))` | Requests an enforcing rule refused |

### Trends

| Panel | Type | Query | Read it as |
| --- | --- | --- | --- |
| Coverage by IdP | Time series, percent | `sum by (idp) (rate(pquantproxy_decisions_total{decision="allow"}[5m])) / sum by (idp) (rate(pquantproxy_decisions_total{decision!="off"}[5m]))` | One line per IdP. A drop after a deploy usually means a client stopped going through the edge |
| Decisions by outcome | Time series, requests/s | `sum by (decision) (rate(pquantproxy_decisions_total[5m]))` | `allow`, `monitor_pass`, `deny` and `off` side by side |
| Blocked or monitored, by reason | Time series, requests/s | `sum by (reason) (rate(pquantproxy_decisions_total{decision=~"deny\|monitor_pass"}[5m]))` | Why requests failed the check. See [reason codes](/docs/reference/reason-codes/) |

### Health

| Panel | Type | Query | Read it as |
| --- | --- | --- | --- |
| Decision time p99 | Time series, seconds | `histogram_quantile(0.99, sum by (le) (rate(pquantproxy_decision_seconds_bucket[5m])))` | Time a guard takes to decide. See [Sizing](/docs/operations/sizing/) for what to expect |
| Key set age | Time series, seconds | `max by (idp) (pquantproxy_keyset_age_seconds)` | One line per IdP. Over 3600 s the `PquantproxyKeysetStale` alert fires |
| Edge signing | Time series, requests/s | `sum by (result) (rate(pquantproxy_countersign_total[5m]))` | `ok` and `error`. Any `error` means new logins go out unsigned |

## Reading it during a rollout

```mermaid
flowchart LR
  A["Monitor: coverage climbs"] --> B["'Would be blocked' reaches 0"]
  B --> C["pquantproxy enforce -route NAME"]
  C --> D["'Blocked' stays flat; no deny spike"]
```

1. With every rule in monitor, watch **Coverage by IdP** climb as edges
   come online.
2. Use **Blocked or monitored, by reason** to see what is left. `missing`
   means a client does not go through an edge; `unknown_kid` means a guard
   lacks a key.
3. When **Would be blocked by enforce** is 0 for a route, confirm with
   `pquantproxy coverage` and switch it with `pquantproxy enforce`.
4. After enforcing, **Blocked** should stay flat. A jump means a client
   was missed; roll back with `pquantproxy monitor` while you find it.

The dashboard shows totals, not clients. To name the clients still
sending unsigned logins, run `pquantproxy coverage -admin URL,URL` or query
`pquantproxy_client_decisions_total` (see
[Metrics and alerts](/docs/operations/metrics-and-alerts/)).

## Limits

- The 24-hour stats need 24 hours of Prometheus data. Right after
  install they cover only what has been scraped so far.
- A guard restart resets its counters. `increase()` and `rate()` handle
  that, but very short ranges around a restart can look odd.
- The dashboard does not show TLS key exchange groups. Query
  `pquantproxy_tls_handshakes_total` for inline listeners.
