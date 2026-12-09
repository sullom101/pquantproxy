---
title: "High availability"
weight: 10
---

How to run edges and guards so that losing a pod, a node or a zone does
not block logins. The behavior below is tested in
`internal/runtime/failure_test.go` with a real guard and a small stand-in
for Envoy's ext_authz client. The Helm chart settings are checked by
`make helm-lint` (rendered and validated offline). The same rows against
a real Envoy and a real cluster are written as integration and e2e tests
(`make integration`, `make e2e`), which need Docker.

## The short version

- Run **at least 2 guards** (the chart runs 3, spread across zones).
- Keep a **PodDisruptionBudget** so a drain never takes the guards below 2.
- Give guards a **cache folder**, so they start without network.
- Decide **which way the gateway fails** when no guard answers:
  `pquantproxy check` tells you, and the chart sets it for you.
- Before `pquantproxy enforce`, it checks that at least 2 guard copies run.

## Guards

Guards keep no state between requests. A gateway can send any check to
any guard copy, and Envoy moves to another copy when one is unreachable
or answers `UNAVAILABLE`.

| Setting | Chart default | Why |
| --- | --- | --- |
| `guard.replicas` | `3` | One copy can be down for a drain and one can fail, and checks still have a copy to go to |
| `guard.pdb.minAvailable` | `2` | `kubectl drain` waits instead of taking guards below 2 |
| `guard.topologySpread` | `zone` | `maxSkew: 1` across `topology.kubernetes.io/zone` (`whenUnsatisfiable: ScheduleAnyway`); `hostname` or `none` also work |
| `guard.hpa.enabled` | `true` | Scales on CPU between `minReplicas: 3` and `maxReplicas: 10`, at 70% of requests |
| `guard.resources.limits.memory` | `256Mi` | Passed to pquantproxy as `PQUANTPROXY_MEMORY_LIMIT_MIB`; Go keeps the heap under 90% of it |

Readiness and liveness use the admin port: `/readyz` every 2 s
(2 failures take the pod out), `/healthz` every 10 s.

An overloaded guard does not slow everyone down. After
`authz.max_in_flight` checks at once (default 4096), new checks get
`UNAVAILABLE` immediately, and the gateway tries another copy or applies
its failure mode. Add copies, and see [Sizing](/docs/operations/sizing/).

### When no guard answers

This is the one place where monitor and enforce behave differently:

| Gateway setting | What happens to requests | Safe when |
| --- | --- | --- |
| `failure_mode_allow: true` (fail open) | Requests pass unchecked | No rule enforces |
| `failure_mode_allow: false` (fail closed) | Requests get 403 | Any rule enforces |

pquantproxy decides this from your config: the gateway may fail open only
when no guard route, policy default or policy rule enforces.
`pquantproxy check -config pquantproxy.yaml` prints which way it must be set. The
chart's `failureModeAllow: auto` computes it, writes it into Envoy Gateway
SecurityPolicies (`extAuth.failOpen`), and prints the Istio
`extensionProviders` entry with the right `failOpen` value in the install
notes (Istio keeps it in the mesh config, which the chart does not own).

If every guard is down while you enforce, use break-glass: switch the
rule back to monitor and redeploy.

```sh
pquantproxy monitor -config pquantproxy.yaml -route billing
helm upgrade pquantproxy charts/pquantproxy -n pquantproxy --reuse-values --set-file config=pquantproxy.yaml
```

With the chart's values instead of a config file, drop every rule (the
default mode is monitor):

```sh
helm upgrade pquantproxy charts/pquantproxy -n pquantproxy --reuse-values \
  --set policy.default.mode=monitor --set policy.rules=null
```

Then re-check: with no enforcing rule, `failureModeAllow: auto` lets the
gateway fail open again.

## Draining a node

On SIGTERM a guard reports not ready first, keeps answering for
`drain_delay` (default 5s), lets checks in flight finish, writes every
queued decision log line, and exits 0. Details are on
[Failures and restarts](/docs/operations/failures-and-restarts/).

On Kubernetes 1.30 and later the chart adds a `preStop` sleep of 5 s, so
the pod leaves the Service endpoints before draining starts. On 1.29 it
relies on pquantproxy's own `drain_delay`. `terminationGracePeriodSeconds` is
45 s, longer than the drain.

```sh
kubectl drain node-a --ignore-daemonsets
# the PDB keeps 2 guards up; the drain waits if it cannot
```

## Key sets and caches

Guards fetch each edge's signed key set every 60 seconds and keep the last
good one on disk (`idps[].countersigned_by.cache_dir`, default
`/var/lib/pquantproxy` if writable, else `cache/` next to the config file). Native JWKS are cached
only if you set `idps[].native.cache_dir`.

| What fails | What the guard does |
| --- | --- |
| The edge or key-set URL is unreachable | Keeps using the cached key set. After 1 hour `/status` shows `"stale": true` and `pquantproxy_keyset_age_seconds` passes 3600 |
| The key set expires | Still uses it; `/readyz` stays ready, so an expired key set never causes an outage. `/status` shows `"expired": true`, `pquantproxy_keyset_expires_in_seconds` goes negative (the `PquantproxyKeysetExpiring` alert fires a day before), and the guard logs a warning at every refresh. A guard that starts with no cached key set (a new pod) refuses an expired one and stays not ready, so sign a new key set before the old one expires |
| A guard restarts with no network | Loads the cache and is ready |
| A guard starts with no network and no cache | `/readyz` answers 503 "waiting for the first key set"; checks for that IdP get `keyset_unavailable` (503 in enforce) |

The first fetch retries after 1 s, doubling up to the poll interval, so a
guard started before its edge becomes ready within seconds.

In the chart the cache is an `emptyDir` (64 MiB). It survives a container
restart, not a pod moving to another node. A new pod fetches the key set
on start, so it needs to reach the edge once. Keep at least one guard
running at all times (the PDB does this).

## Edges

Edges are stateless too. The chart runs `edge.replicas: 2` with
`edge.pdb.minAvailable: 1`. Point clients at the edge Service, not a pod.

If the edge cannot sign (for example, KMS is down), it passes the IdP's
response through unsigned and counts
`pquantproxy_countersign_total{result="error"}`. Guards in monitor let those
logins through; guards in enforce block them. With AWS KMS, set
`signer.aws_kms.fallback_key_id` (chart: `signer.awsKms.fallbackKeyId`),
usually a key in another region: after two failures in a row the edge
signs with it for 60 seconds.

Each edge copy publishes its own key set. The sequence number grows with
the clock (or the `keyset-seq` file in a local key folder), so copies stay
close. A guard never goes back to a lower `seq`: if it fetches an older
copy, it keeps the one it has and counts
`pquantproxy_keyset_fetch_total{result="rollback"}`.

## Before you enforce

`pquantproxy enforce` refuses (unless `-force`) when fewer than 2 guard copies
run. It counts copies from `-replicas`, else `guard.replicas` in
`-helm-values`, else how many guards answered on `-admin`.
`pquantproxy check -replicas N` warns about the same thing.

```sh
pquantproxy enforce -config pquantproxy.yaml -route billing \
  -admin http://guard-0:9090,http://guard-1:9090,http://guard-2:9090
```

## Outside Kubernetes

The same rules apply on VMs: two or more guard processes on different
machines behind your gateway or load balancer, health checks on
`/readyz`, a `cache_dir` on a disk that survives restarts, and NTP on
every machine (`clock_skew` allows 60 s by default). See
[Standalone VM](/docs/gateways/standalone-vm/).
