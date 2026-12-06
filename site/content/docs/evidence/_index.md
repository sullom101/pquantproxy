---
title: "Evidence"
weight: 80
---

Evidence is how you show an auditor, a customer or your own security team
what pquantproxy actually did: which logins carried a post-quantum signature,
what was blocked, when each rule moved to enforce, and which keys and
algorithms were in use.

pquantproxy gives you evidence at three levels:

| Source | What it covers | How long it lasts |
| --- | --- | --- |
| `/coverage` on each guard, read with `pquantproxy coverage` | Live counts for 1 h, 24 h and since start | Until the guard restarts |
| Prometheus metrics (`pquantproxy_decisions_total` and others) | Rates and trends, alerts | Your Prometheus retention |
| The **decision log**, turned into a report with `pquantproxy report` | One line per decision, policy change and key set loaded | As long as you keep the files |

The decision log is the long-term record. The report is built from it.

```mermaid
flowchart LR
  G1["guard 1"] -->|JSON lines| L["decision logs"]
  G2["guard 2"] -->|JSON lines| L
  L --> R["pquantproxy report"]
  C["config in force"] --> R
  E["edge /status (optional)"] --> R
  R --> O["Markdown, HTML or JSON report"]
```

## Pages in this section

| Page | What it covers |
| --- | --- |
| [Decision log](/docs/evidence/decision-log/) | The line format, what is never written, subjects as HMACs, rotation, sampling and what happens when the disk is full |
| [Evidence report](/docs/evidence/report/) | Running `pquantproxy report`, its eight sections, and a sample |
| [Questionnaire mapping](/docs/evidence/questionnaire/) | How the report answers vendor questionnaire and CNSA 2.0 themes |

## Set it up in three steps

1. **Write the decision log to a file** on every guard, on storage that
   survives restarts:

   ```yaml
   decision_log:
     path: /var/log/pquantproxy/decisions.jsonl
     max_size: 100MiB
     max_files: 10
   ```

   With the Helm chart, set `decisionLog.persistence: true` (the guards
   then run as a StatefulSet with a volume each), or ship stdout to your
   log system.
2. **Keep the files** long enough for your audit period. pquantproxy keeps
   `max_files` rotated files and deletes older ones; copy them elsewhere
   if you need more.
3. **Run the report** for the period you need:

   ```sh
   pquantproxy report -logs '/var/log/pquantproxy/decisions.jsonl*' \
     -config pquantproxy.yaml -since 30d -out report.html
   ```

## What evidence does not show

- Traffic that bypasses the guards. A route with no guard in front does
  not appear at all.
- That the IdP's own classical signature is quantum-safe. pquantproxy adds a
  post-quantum signature next to it; it does not replace it.
- TLS key exchange for authz-only setups. Guards behind a gateway do not
  see the client's TLS handshake unless the gateway sends `x-pq-tls-group`
  and `authz.tls_group_header` is on.

See the [threat model](/docs/security/threat-model/) for the full list.
