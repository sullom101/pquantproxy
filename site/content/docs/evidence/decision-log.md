---
title: "Decision log"
weight: 10
---

Every guard writes one JSON line for each decision it makes, each policy
rule whose mode changes, and each key set it starts using. The decision
log is the record `pquantproxy report` reads, and the first place to look when
a login is blocked.

## Turn it on

```yaml
decision_log:
  path: /var/log/pquantproxy/decisions.jsonl   # default: stdout
  max_size: 100MiB                         # rotate at this size (default 100MiB, at least 1MiB)
  max_files: 10                            # rotated files kept (default 10)
  sample_allowed: 1                        # share of allowed decisions written (default 1)
  subject_hmac_key_file: /etc/pquantproxy/subject.key   # optional
```

| Setting | Default | What it does |
| --- | --- | --- |
| `path` | `stdout` | `stdout`, `stderr`, or a file. The folder is created if needed; the file is mode 0600 |
| `max_size` | `100MiB` | Rotate the file at this size |
| `max_files` | `10` | Rotated files kept |
| `sample_allowed` | `1` | Share of allowed decisions written, 0 to 1. Denies, monitor passes and policy changes are always written |
| `subject_hmac_key_file` | none | If set, subjects are written as HMAC-SHA256 with this key. Otherwise subjects are left out |

Changing `decision_log` needs a restart: the log stays open for the life
of the process. `pquantproxy check` warns (`decision-log-stdout`) when a
production-looking guard logs to stdout.

## Line types

### `decision`

One per checked request. A request with nothing to check (no bearer
token, no protected form field, no countersignature) is not a login: it
gets no decision and no line.

```json
{"ts":"2026-11-01T09:00:00.000Z","type":"decision","request_id":"req-2026-11-01-0","route":"billing","idp":"corp","protocol":"oidc","client_id":"web","subject":"hmac-sha256:3b1f…","outcome":"allow","reason":"ok_countersig","verified_by":"countersig","alg":"ML-DSA-65","kid":"mldsa65-a1","rule":"route:billing","mode":"monitor","front":"inline","tls_group":"X25519MLKEM768"}
```

| Field | Meaning |
| --- | --- |
| `ts` | Time of the decision, UTC, millisecond precision |
| `type` | `decision` |
| `request_id` | The caller's `X-Request-Id` if it is short and plain (1 to 128 printable characters), else a random one. Also in the deny body |
| `route` | Guard route name |
| `idp` | IdP name from the registry. From the countersignature when it verified, else from the token's unverified issuer, else `unknown`. A countersignature that fails to verify is recorded as `unknown` |
| `protocol` | `oidc`, `saml`, `wsfed` or `scim` |
| `client_id` | OAuth `azp`, then `client_id`, then `cid` (Okta access tokens), then the first `aud`; for SAML the service provider |
| `issuer` | Only when `idp` is `unknown`: the token's `iss` or the SAML `<Issuer>`, unverified and cut to 256 characters. Add it under the right IdP's `issuers` (or `saml_entity_ids`) so rules for that IdP apply |
| `subject` | Only with `subject_hmac_key_file`, as `hmac-sha256:<hex>` |
| `outcome` | `allow`, `deny`, `monitor_pass` or `off` |
| `reason` | A [reason code](/docs/reference/reason-codes/) |
| `verified_by` | `countersig`, `native` or `none` |
| `alg`, `kid` | Algorithm and key ID of the signature that verified |
| `rule` | The policy rule that decided (`route:<name>` for a route-level mode) |
| `mode` | `monitor`, `enforce` or `off` |
| `front` | `authz_grpc` (Envoy ext_authz), `authz_http` (forward-auth) or `inline` |
| `tls_group` | Key exchange the client used: from inline listeners, or from the gateway's `x-pq-tls-group` header when `authz.tls_group_header` is on |

Empty fields are left out.

### `policy_change`

Written when a rule's mode changes, for example after `pquantproxy enforce`
and a reload. `old_mode` is empty for a new rule; `new_mode` is empty for
a removed one.

```json
{"ts":"2026-11-02T12:00:00.000Z","type":"policy_change","rule":"corp-saml","old_mode":"monitor","new_mode":"enforce"}
```

The report's "Enforcement history" and "enforced since" come from these
lines.

### `keyset_loaded`

Written when a guard starts using a key set: the cached one at start, then
each new sequence number. Guards that use a `keys_dir` write none.

```json
{"ts":"2026-11-01T00:00:01.000Z","type":"keyset_loaded","idp":"corp","seq":4,"issued_at":"2026-10-31T00:00:00.000Z","expires_at":"2026-12-31T00:00:00.000Z","kids":["mldsa65-a1"],"root_alg":"SLH-DSA-SHAKE-256s"}
```

The report's key rotation history comes from these lines.

## What is never written

The log has a fixed set of fields. It never contains tokens,
countersignatures, cookies, form values, header changes or IP addresses.
A test plants a token, logs a decision, and checks the token appears
nowhere in the output.

## Subjects as keyed hashes

Without a key, the `subject` field is left out. With a key, the same user
always maps to the same value, so you can count distinct users and follow
one user across lines without storing who they are. Only someone with the
key can check whether a given user appears.

```sh
head -c 32 /dev/urandom | base64 > /etc/pquantproxy/subject.key
chmod 600 /etc/pquantproxy/subject.key
```

The key file must hold at least 32 bytes (a trailing newline is ignored).
A shorter key stops startup with this same command as the fix. Use the
same key on every guard, or the same user gets different values on
different guards.

## Rotation

When the next line would take the file past `max_size`, pquantproxy renames
`decisions.jsonl` to `decisions.jsonl.1`, shifts older files up
(`.1` to `.2` and so on), deletes the one past `max_files`, and starts a
new file. pquantproxy does not compress rotated files. If you compress them
with another tool, `pquantproxy report` still reads them: it detects gzip by
content, whatever the file name.

Use a glob that catches the rotated files:

```sh
pquantproxy report -logs '/var/log/pquantproxy/decisions.jsonl*' -config pquantproxy.yaml
```

## Sampling

At high traffic, `sample_allowed: 0.1` writes about one in ten allowed
decisions. Denies, monitor passes, policy changes and key set lines are
always written, so nothing you need to act on is lost. The report says
that allowed counts may be sampled; with sampling on, its coverage shares
understate the allowed share.

## When the disk is full or slow

Writing happens in the background, so deciding never waits for the log.
Up to 10,000 lines can wait. When the queue is full:

1. a new allowed decision is dropped;
2. any other line takes the place of the oldest queued allowed decision;
3. if no allowed decision is queued, a `monitor_pass` or `off` line is
   dropped;
4. denies and policy changes are always queued.

A failed write (for example, a full disk) loses only that line. Each lost
line counts in `pquantproxy_decision_log_dropped_total{outcome}`, and a
warning is logged at most once a minute. The `PquantproxyDecisionLogDropping`
alert fires after 10 minutes of drops. Fix: free disk space or give the
log its own volume.

On SIGTERM, pquantproxy writes every queued line before it exits.

## Reading it by hand

```sh
# denies in the last file, by reason
jq -r 'select(.type=="decision" and .outcome=="deny") | .reason' decisions.jsonl | sort | uniq -c

# clients that would be blocked by enforce
jq -r 'select(.outcome=="monitor_pass") | "\(.idp) \(.route) \(.client_id)"' decisions.jsonl | sort | uniq -c
```

For anything longer, use [`pquantproxy report`](/docs/evidence/report/).
