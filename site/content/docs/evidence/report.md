---
title: "Evidence report"
weight: 20
---

`pquantproxy report` turns decision logs into a report you can hand to an
auditor or a customer: how many logins carried a post-quantum signature,
what was blocked, when each rule moved to enforce, which algorithms and
keys were used, and what is left to do. It writes Markdown, a
self-contained HTML page, or JSON.

## Run it

```sh
pquantproxy report -logs '/var/log/pquantproxy/*.jsonl*' -config pquantproxy.yaml -out report.html
```

| Flag | Default | What it does |
| --- | --- | --- |
| `-logs` | required | Decision log files: a glob, repeated or comma-separated. Rotated files are read too; gzip files are detected by content |
| `-config` | `pquantproxy.yaml` | The config in force now: routes, rules and their current modes, profile, signer |
| `-since` | `30d` | How far back, ending now: days (`7d`, `30d`) or a duration (`72h`) |
| `-format` | from `-out`, else `md` | `md`, `html` or `json` |
| `-out` | terminal | File to write |
| `-status` | none | Admin address of each edge (`http://host:9090`), to list its signer backend |
| `-include-subjects` | off | List users with unsigned logins, as keyed hashes. Needs `-subject-key` |
| `-subject-key` | none | File with the HMAC key for `-include-subjects` (at least 32 random bytes) |

Logs from several guards go into one report: give one glob per guard, or
collect the files in one folder first.

```sh
pquantproxy report \
  -logs '/mnt/guard-0/decisions.jsonl*,/mnt/guard-1/decisions.jsonl*' \
  -config pquantproxy.yaml \
  -status http://edge-0:9090,http://edge-1:9090 \
  -since 90d -out q4-report.html
```

## Where to run it

`pquantproxy report` is a command, not a service. Nothing extra needs to
be hosted or kept running. It reads two things, the guards' decision log
files and the config in force, and writes one file (HTML, Markdown or
JSON) that you share or attach to an audit. Run it on any machine that can
read those logs:

| Where | How the logs get there | Good for |
| --- | --- | --- |
| A laptop | Copy the decision log files from each guard | A one-off report or a first look |
| A CI or scheduled job | Mount or download the log files, run the command, keep the output as a build artifact | A monthly or quarterly report |
| A Kubernetes cluster | Install the chart with `decisionLog.persistence: true`, so each guard keeps its log on its own volume (`/var/log/pquantproxy`). Copy the files out with a helper container that has `tar`, for example `kubectl debug` with a shell image; the guard image itself has no shell, so plain `kubectl cp` does not work | Clusters that use the Helm chart |
| Next to your log system | Keep pquantproxy's raw JSON lines in your log store, export them to files, run the command on those files | Teams that already collect logs centrally |

With the Helm chart's default (`decisionLog.persistence: false`), guards
write decisions to stdout. In that case your log collector must keep each
line exactly as written: a collector that adds prefixes makes the lines
unreadable for the report (section 8 then counts them as skipped).

The report never connects to guards. `-status` is the one optional network
call: it asks each edge which signer backend it uses.

Exit codes: 0 when the report was written, 1 when no file matches `-logs`
or a file cannot be read, 2 for a bad command line. An edge that does not
answer on `-status` is a warning, not a failure: its signer is left out.

## The eight sections

| # | Section | What it shows |
| --- | --- | --- |
| 1 | Scope and period | Dates, config file and its hash, profile, number of log files and lines, routes in the config and routes seen in the logs |
| 2 | Coverage summary | Per IdP and protocol: checked requests, PQ-verified, share, how they were verified (countersignature or native ML-DSA), monitor passes, denies. A per-day trend. Denies by reason |
| 3 | Enforcement history | Each rule's mode now and "enforced since", and every `policy_change` in the period |
| 4 | Remaining classical paths | IdP, route and client combinations that still pass without a signature only because of monitor mode, with the fix and the `pquantproxy enforce` command for afterwards |
| 5 | Cryptography inventory | Signature algorithms and key IDs with first and last use, accepted algorithms per IdP, signer backend per edge, TLS key exchange groups and the post-quantum share |
| 6 | Key management | Key sets seen (sequence number, issue and expiry dates, key IDs, root algorithm) and each IdP's next expiry |
| 7 | Questionnaire mapping | Which sections answer which vendor questionnaire and CNSA 2.0 themes; see [Questionnaire mapping](/docs/evidence/questionnaire/) |
| 8 | Method and limits | What the numbers mean and what pquantproxy does not cover |

"Checked" is every decision except `off`. "PQ-verified" is an allowed
decision: a valid ML-DSA countersignature from an edge, or a native ML-DSA
token, of a kind the rule accepts. Share is PQ-verified divided by
checked.

## Sample

This excerpt is the pinned test output
(`internal/report/testdata/report.md.golden`), built from a synthetic log
of one IdP, `corp`, over November 2026.

```markdown
## 2. Coverage summary

| IdP | Protocol | Checked | PQ-verified | Share | By countersignature | By native ML-DSA | Monitor passes | Denied |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| corp | oidc | 18 | 16 | 88.9% | 16 | 0 | 2 | 0 |
| corp | saml | 2 | 1 | 50.0% | 0 | 1 | 0 | 1 |

| Denied, by reason | Count |
| --- | --- |
| bad_signature | 1 |

## 3. Enforcement history

| Rule | Mode now | Enforced since |
| --- | --- | --- |
| route:billing | monitor | - |
| corp-saml | enforce | 2026-11-02T12:00:00Z |

## 4. Remaining classical paths

These passed without a valid post-quantum signature, only because their rule is in monitor mode.

| IdP | Route | Client | Unsigned requests | Fix |
| --- | --- | --- | --- | --- |
| corp | billing | nightly-batch | 2 | Send nightly-batch's logins through a pquantproxy edge for corp, or have corp sign them with ML-DSA; when no monitor passes are left: pquantproxy enforce -route billing |

## 6. Key management

| IdP | Key set | Issued | Expires | First used | Key IDs | Root algorithm |
| --- | --- | --- | --- | --- | --- | --- |
| corp | seq 4 | 2026-10-31 00:00 UTC | 2026-12-31 00:00 UTC | 2026-11-01 00:00 UTC | mldsa65-a1 | SLH-DSA-SHAKE-256s |
| corp | seq 5 | 2026-11-03 07:00 UTC | 2027-01-02 07:00 UTC | 2026-11-03 08:00 UTC | mldsa65-a1, mldsa65-b2 | SLH-DSA-SHAKE-256s |
```

Reading it: OIDC logins to `billing` are 88.9% covered. The gap is one
client, `nightly-batch`, which still sends unsigned tokens. Route it
through an edge, wait for the monitor passes to stop, then run
`pquantproxy enforce -route billing`. SAML is already enforced, and the one
deny was a bad signature. Section 6 shows a key rotation on 3 November:
key set 5 added `mldsa65-b2` next to `mldsa65-a1`.

## Where each section's data comes from

| Section | Source |
| --- | --- |
| 1, 3 (mode now), 5 (accepted algorithms) | The `-config` file |
| 2, 4, 5 (algorithms, key IDs, TLS groups) | `decision` lines |
| 3 (history) | `policy_change` lines |
| 6 | `keyset_loaded` lines (guards with a `keys_dir` write none; section 5's first and last use of each key ID covers them) |
| 5 (signer backend) | Each edge's `/status`, from `-status` |

TLS groups are counted only where pquantproxy terminates TLS (inline routes),
or where the gateway sends `x-pq-tls-group` and `authz.tls_group_header`
is on. For authz-only setups, use your gateway's own TLS statistics (for
Envoy, its `ssl.curves` stats).

## Privacy

The report never prints tokens, request IDs, IP addresses or subjects.
The decision log has no IP field, and request IDs are read but not
written.

With `-include-subjects -subject-key FILE`, section 4 adds up to 50 users
with unsigned logins, shown as `hmac:` plus the first 24 hex characters of
HMAC-SHA256(key, subject). Both flags are required together. This needs
subjects in the decision log, which guards write only with
`decision_log.subject_hmac_key_file` set. Only someone with the key can
check whether a given user is listed.

```sh
pquantproxy report -logs 'logs/*.jsonl*' -config pquantproxy.yaml \
  -include-subjects -subject-key /etc/pquantproxy/report-subject.key -out report.md
```

## HTML and JSON

- **HTML** is one file with no scripts and no external links, so it opens
  offline and can be attached to a ticket. All data is escaped.
- **JSON** has the same content with stable field names (`coverage`,
  `daily`, `denied_by_reason`, `enforcement`, `policy_changes`,
  `remaining_classical`, `inventory`, `keysets`, `next_expiry`,
  `questionnaire_mapping`, `cnsa2_findings`, `method_and_limits`), for
  your own dashboards or CI checks:

  ```sh
  pquantproxy report -logs 'logs/*.jsonl*' -config pquantproxy.yaml -format json \
    | jq '.coverage[] | select(.share < 0.99) | {idp, protocol, share}'
  ```

## What can go wrong

| Symptom | Fix |
| --- | --- |
| "no files match -logs" | Quote the glob so the shell does not expand it: `-logs '/var/log/pquantproxy/*.jsonl*'` |
| Section 8 says some lines could not be read | Lines that are not valid JSON are counted and skipped. Usually a file cut off by a crash, or a log shipper that adds prefixes; give the report pquantproxy's raw lines |
| Section 6 is empty | Guards use `keys_dir`, or the period has no key set loads. Section 5 still lists key IDs |
| Signer backends not listed | Pass `-status` with each edge's admin address |
| Counts lower than `pquantproxy coverage` | Allowed decisions may be sampled (`decision_log.sample_allowed`), or lines were dropped on a full disk (`pquantproxy_decision_log_dropped_total`) |
