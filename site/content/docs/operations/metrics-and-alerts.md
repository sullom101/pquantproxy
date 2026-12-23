---
title: "Metrics and alerts"
weight: 20
---

pquantproxy serves Prometheus metrics at `/metrics` on the admin address
(default `127.0.0.1:9090`). This page covers the metrics you will look at
most and the alerts the Helm chart ships. Every metric, label and series
cap is listed in the [metrics reference](/docs/reference/metrics/).

## Scraping

On Kubernetes with the Prometheus Operator, turn on the ServiceMonitor
(it is off by default) and keep the PrometheusRule (on by default; it is
rendered only when the `monitoring.coreos.com/v1` API exists):

```yaml
# values.yaml
monitoring:
  serviceMonitor: true
  prometheusRule: true
  grafanaDashboard: true
```

Elsewhere, scrape the admin address of each process. Keep the job name
containing `pquantproxy`, because the guards-down alert below matches
`job=~".*pquantproxy.*"`.

```yaml
# prometheus.yml
scrape_configs:
  - job_name: pquantproxy
    static_configs:
      - targets: ["guard-1:9090", "guard-2:9090", "edge-1:9090"]
```

### Protect the admin port with a token

`/metrics`, `/status` and `/coverage` tell a reader which routes exist,
how much traffic each gets and what state the keys are in. On the default
address (`127.0.0.1:9090`) only local programs can read them. When the
admin address is reachable from other machines, set a token:

```bash
head -c 32 /dev/urandom | base64 > /etc/pquantproxy/admin.token
```

```yaml
# pquantproxy.yaml
admin: 0.0.0.0:9090
admin_token_file: /etc/pquantproxy/admin.token
```

Those three endpoints then need `Authorization: Bearer <token>`.
`/healthz`, `/readyz` and `/keyset` stay open, so health probes need no
change. A new token needs a restart.

- **Prometheus:** add `authorization: {credentials_file: /etc/pquantproxy/admin.token}`
  to the scrape job.
- **Helm:** put the token in a Secret and set `admin.tokenSecret.name`.
  The chart mounts it and the ServiceMonitor sends it.
- **`pquantproxy coverage`, `check -admin`, `mode` and `report -status`:**
  set the environment variable `PQUANTPROXY_ADMIN_TOKEN` to the token.

## The metrics that matter

| Metric | Labels | Watch it for |
| --- | --- | --- |
| `pquantproxy_decisions_total` | `route`, `idp`, `protocol`, `decision`, `reason`, `verified_by` | Coverage, monitor passes before you enforce, and denies after. `decision` is `allow`, `deny`, `monitor_pass` or `off`; `reason` is a [reason code](/docs/reference/reason-codes/) |
| `pquantproxy_client_decisions_total` | `idp`, `client_id`, `decision` | Which OAuth client or SAML service provider still sends unsigned logins (at most 200 series) |
| `pquantproxy_decision_seconds` | `front` | Time to decide, per front door (`authz_grpc`, `authz_http`, `inline`) |
| `pquantproxy_countersign_total` | `route`, `kind`, `result` | Edge and egress signing. `result` is `ok` or `error`; `kind` is the use (`access_token`, `id_token`, `saml`, `wsfed`, `scim`) |
| `pquantproxy_sign_seconds` | `backend` | How long one signature takes (local, KMS, Vault) |
| `pquantproxy_keyset_age_seconds` | `idp` | Age of the key set a guard uses. Over 3600 means no fresh key set for an hour |
| `pquantproxy_keyset_expires_in_seconds` | `idp` | Time until the key set in use expires; negative once it has expired. A guard keeps using an expired set, so watch this rather than login errors |
| `pquantproxy_keyset_fetch_total` | `idp`, `result` | `ok`, `error`, `rejected_signature` (no pinned root signed it) or `rollback` (older `seq` than the one in use) |
| `pquantproxy_native_jwks_fetch_total` | `idp`, `result` | JWKS downloads for IdPs that sign with ML-DSA themselves (`ok` or `error`) |
| `pquantproxy_decision_log_dropped_total` | `outcome` | Decision log lines lost to a full or slow disk |
| `pquantproxy_config_reloads_total` | `result` | `ok` or `error`; an error means the old config is still running |
| `pquantproxy_policy_mode` | `rule`, `mode` | 1 for the mode each policy rule is in; shows what is enforced right now |
| `pquantproxy_tls_handshakes_total` | `listener`, `group`, `pq` | Inline listeners only: `pq="false"` means a classical key exchange was accepted (`pq-preferred`) |
| `pquantproxy_upstream_up` | `route`, `upstream` | 1 when an inline upstream passes health checks |
| `pquantproxy_upstream_errors_total` | `route` | Requests no upstream could answer |
| `pquantproxy_tunnel_connections_total` | `tunnel`, `result` | Tunnel connections: `ok` (connected through), `handshake_failed`, `upstream_failed`, `over_limit` (refused at `max_connections`) or `idle_closed` (closed after `idle_timeout`) |
| `pquantproxy_metrics_label_overflow_total` | `metric` | A metric reached its series cap and new label values are counted as `other` |

## Useful queries

Share of checked logins that carried a valid post-quantum signature, per
IdP (requests on rules that are `off` are not counted):

```promql
sum by (idp) (rate(pquantproxy_decisions_total{decision="allow"}[1h]))
  / sum by (idp) (rate(pquantproxy_decisions_total{decision!="off"}[1h]))
```

What enforce would block today, by route and reason:

```promql
sum by (route, reason) (increase(pquantproxy_decisions_total{decision="monitor_pass"}[24h]))
```

Clients that still send unsigned logins:

```promql
topk(10, sum by (idp, client_id) (increase(pquantproxy_client_decisions_total{decision="monitor_pass"}[24h])))
```

Decision time, 99th percentile:

```promql
histogram_quantile(0.99, sum by (le, front) (rate(pquantproxy_decision_seconds_bucket[5m])))
```

For a merged table across guards with a "ready to enforce?" answer, use
`pquantproxy coverage -admin URL,URL` instead. It reads `/coverage`, which
keeps per-client counts the metrics cap.

## Alerts the chart ships

`charts/pquantproxy/templates/prometheusrule.yaml` renders these rules in the
group `pquantproxy`:

| Alert | Fires when | Severity | What to do |
| --- | --- | --- | --- |
| `PquantproxyGuardsDown` | `sum(up{job=~".*pquantproxy.*"}) < 2` for 2m | critical | Fewer than 2 pquantproxy copies are up. With enforce, logins fail when no guard answers. Check the pods and their logs |
| `PquantproxyKeysetStale` | `max by (idp) (pquantproxy_keyset_age_seconds) > 3600` for 5m | warning | A guard keeps using its last good key set. Check it can reach the edge's key-set URL; `/status` shows `last_error` |
| `PquantproxyKeysetExpiring` | `min by (idp) (pquantproxy_keyset_expires_in_seconds) < 86400` for 5m | warning | The key set expires within a day, or already has. Logins keep working, but nobody has signed a new one: with an offline root, run `pquantproxy root sign` and replace the edge's file |
| `PquantproxyDecisionLogDropping` | `sum(rate(pquantproxy_decision_log_dropped_total[5m])) > 0` for 10m | warning | The log disk is full or slow. Deciding is not affected; the evidence report will have gaps |
| `PquantproxyConfigReloadFailing` | `increase(pquantproxy_config_reloads_total{result="error"}[15m]) > 0` | warning | A config change was refused. Run `pquantproxy check -config FILE`, or read `last_reload_error` in `/status` |
| `PquantproxyCountersignErrors` | `sum(rate(pquantproxy_countersign_total{result="error"}[5m])) > 0` for 5m | critical | The edge cannot sign. New logins pass unsigned and are blocked at enforcing guards. Check the signer (KMS or Vault) and its credentials |
| `PquantproxyDenySpike` | `sum(rate(pquantproxy_decisions_total{decision="deny"}[5m])) > 1` for 10m | warning | More than one login a second is blocked. Look at the reasons with `pquantproxy coverage` or the decision log. Right after enforcing, it usually means a client still sends unsigned tokens |

Notes:

- `PquantproxyGuardsDown` counts every scraped pquantproxy target, edges
  included. If you scrape edges in the same job, give guards their own
  job, or edit the rule to match only guards.
- The rules are a starting point. Copy them into your own rule files if
  you do not use the chart.

## Alerts worth adding

These are not in the chart. Each uses only metrics pquantproxy exports.

```yaml
groups:
  - name: pquantproxy-extra
    rules:
      - alert: PquantproxyKeysetRefused
        expr: sum by (idp, result) (increase(pquantproxy_keyset_fetch_total{result=~"rejected_signature|rollback"}[15m])) > 0
        labels: {severity: warning}
        annotations:
          summary: A guard refused a key set (wrong root or an older copy).
      - alert: PquantproxyUnknownKeyDenies
        expr: sum by (idp) (rate(pquantproxy_decisions_total{decision="deny",reason=~"unknown_kid|keyset_unavailable"}[5m])) > 0
        for: 5m
        labels: {severity: warning}
        annotations:
          summary: Logins are blocked because a guard lacks the signing key. Check key distribution and rotation.
      - alert: PquantproxyClockProblem
        expr: sum(rate(pquantproxy_decisions_total{reason=~"expired|not_yet_valid"}[5m])) > 0.1
        for: 10m
        labels: {severity: warning}
        annotations:
          summary: Countersignatures outside their time window. Check NTP on edges and guards.
      - alert: PquantproxyClassicalTLS
        expr: sum(rate(pquantproxy_tls_handshakes_total{pq="false"}[1h])) > 0
        labels: {severity: info}
        annotations:
          summary: An inline listener accepted classical key exchange (pq-preferred).
```

A rise in `missing` or `bad_signature` denies is pquantproxy doing its job.
Look at the decision log for the `idp`, `client_id` and `rule` before you
treat it as a fault. See [Troubleshooting](/docs/operations/troubleshooting/).
