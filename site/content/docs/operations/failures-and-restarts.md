---
title: "Failures and restarts"
weight: 40
---

What pquantproxy does when something it depends on breaks, how it shuts down,
and how it uses CPU and memory in a container. Every row below has a test
in `internal/runtime/failure_test.go`.

## When something breaks

| What breaks | Monitor mode | Enforce mode | What to do |
| --- | --- | --- | --- |
| One guard stops | The gateway sends checks to another guard | Same | Run at least 2 guards (the Helm chart runs 3) |
| Every guard is down | The gateway lets requests through | The gateway blocks requests (403) | Break-glass: switch the rules to monitor (`pquantproxy monitor -config FILE -route NAME`) and redeploy |
| A guard is overloaded | Extra checks get `UNAVAILABLE` at once, and the gateway applies its failure mode | Same | Add guards; see [Sizing](../sizing/) |
| The edge cannot sign (KMS down) | Tokens pass through unsigned and are counted in `pquantproxy_countersign_total{result="error"}` | New logins are blocked at the guards; tokens signed before keep working | After two failures in a row the edge signs with its fallback key for 60 seconds, if you set one |
| The guard cannot fetch the key set | The last good key set is used | Same | `/status` shows `"stale": true` after one hour without a successful fetch; `pquantproxy_keyset_age_seconds` grows |
| The guard cannot fetch the IdP's JWKS | The last good JWKS is used | Same | Set `native.cache_dir` so a restart works too |
| A bad config is pushed | The old config keeps running | Same | `/status` shows `last_reload_error`; `pquantproxy check` explains it |
| A guard restarts without network | It starts from the disk cache and is ready | Same | Keep `cache_dir` on a volume that survives restarts |
| The decision log disk is full or slow | Deciding continues; log lines are dropped, allowed ones first | Same | Watch `pquantproxy_decision_log_dropped_total` |
| Clocks disagree | Up to `clock_skew` (default 60s) is accepted | Same | Run NTP everywhere |

Whether the gateway may let requests through when it cannot reach any
guard (Envoy and Istio `failure_mode_allow`) depends on your rules:
`pquantproxy check` tells you which way it must be set, and the Helm chart sets
it for you: `true` only when nothing enforces.

## Shutting down

On SIGTERM (or Ctrl-C), pquantproxy:

1. Reports not ready (`/readyz` answers 503 and the gRPC health service
   says `NOT_SERVING`), so load balancers stop sending new traffic.
2. Keeps answering for `drain_delay` (default 5s), because load balancers
   take a moment to notice.
3. Stops accepting connections and lets requests in flight finish (at most
   30 seconds).
4. Writes every queued decision log line to disk, then exits with code 0.

On Kubernetes the chart adds a short `preStop` sleep before SIGTERM, so
the pod leaves the Service endpoints before draining starts.

## CPU and memory in containers

- **CPU.** Go 1.25 and later set `GOMAXPROCS` from the container's CPU
  limit on Linux, and pquantproxy is built with a newer Go. You do not need to
  set `GOMAXPROCS`.
- **Memory.** Set a memory limit on the container. The Helm chart passes it
  to pquantproxy as `PQUANTPROXY_MEMORY_LIMIT_MIB`, and pquantproxy tells the Go garbage
  collector to keep the heap under 90% of it. If you set `GOMEMLIMIT`
  yourself, pquantproxy uses that instead.
- **Check.** `/status` shows what the process sees under `limits`
  (`gomaxprocs`, `num_cpu`, `memory_limit_bytes`), and the first log lines
  say the same.
