---
title: "Sizing"
weight: 50
---

How much CPU pquantproxy's signature work needs, so you can size edges and
guards. All numbers come from `go test -bench` on one core and are a guide,
not a promise: measure on your own hardware before you commit to a size.

Measured on 2026-12-04 and 2026-12-05, Apple M3 Max (14 cores), Go 1.27.4.

## Countersignatures (the normal path)

| Operation | Time per operation | Per core, per second |
| --- | --- | --- |
| Edge: sign an ML-DSA-65 countersignature | 0.32 ms | about 3,000 |
| Guard: verify an ML-DSA-65 countersignature, end to end | 0.09 ms | about 11,000 |
| Guard: verify an ML-DSA-87 countersignature, end to end | 0.14 ms | about 7,000 |

Commands: `go test -run '^$' -bench . ./internal/countersign/`

## Guard building blocks

| Operation | Time per operation | Per core, per second |
| --- | --- | --- |
| Verify an ML-DSA-65 signature (the raw maths) | 0.09 ms | about 11,000 |
| Verify an ML-DSA-87 signature (the raw maths) | 0.14 ms | about 7,000 |
| Decide with a 20-rule policy (last rule matches) | 0.0002 ms | about 5,000,000 |
| ext_authz check in-process: parse, verify ML-DSA-65, decide, answer | 0.10 ms | about 10,000 |

Policy evaluation is free next to signature checks: a guard's CPU goes to
verifying signatures.

Commands: `go test -run '^$' -bench . ./internal/keys/ ./internal/policy/ ./internal/authz/extauthz/`

## A running guard under load

`pquantproxy bench-authz` (a hidden command for load tests) sends ext_authz
checks to a running guard at a fixed rate and reports latency. Latency is
counted from when each check was due, so a guard that falls behind shows
it. Here one `pquantproxy run` guard with an enforce route answered checks
over gRPC on the same machine, each with a wrapped ML-DSA-65 token:

| Rate | Checks | Answers | p50 | p95 | p99 | Max |
| --- | --- | --- | --- | --- | --- | --- |
| 2,000/s for 30 s | 60,000 | all allowed | 0.30 ms | 0.34 ms | 0.47 ms | 4.4 ms |
| 8,000/s for 10 s | 80,000 | all allowed | 0.24 ms | 0.42 ms | 0.53 ms | 1.1 ms |
| 2,000/s for 10 s, unsigned tokens | 20,000 | all denied | 0.22 ms | 0.28 ms | 0.45 ms | 5.5 ms |

```bash
pquantproxy bench-authz -target :9191 -rps 2000 -duration 30s \
  -host api.example.com -header "Authorization: Bearer $TOKEN"
```

Run it against a test guard, not production: it sends real checks, and
they appear in the decision log and coverage. It exits with code 1 if any
check failed or the guard could not keep up.

### The latency budget

The test suite checks that an in-process guard answers ext_authz checks
with a p99 under 2 ms at 1,000 checks per second
(`go test ./cmd/pquantproxy/loadtest -run LatencyBudget`; skipped with
`-short` and under the race detector).

### Rule of thumb

Plan for about 10,000 checks per second per core of signature work, and
leave headroom: run at most half of that per core in production. Run at
least two guards (three with the Helm chart) so one can restart.

## SLH-DSA (key-set roots and break-glass routes)

SLH-DSA signs very slowly by design. pquantproxy uses it only where signatures
are rare: the root that signs key sets, and back-channel routes you choose to
protect with it. Do not put it on a busy login path.

| Operation | Time per operation | Signature size |
| --- | --- | --- |
| Sign, SLH-DSA-SHAKE-128s | 618 ms | 7,856 bytes |
| Verify, SLH-DSA-SHAKE-128s | 0.62 ms | |
| Verify, SLH-DSA-SHAKE-256s | 1.28 ms | 29,792 bytes |

Commands: `go test -run '^$' -bench . ./internal/slhdsa/`

## Header sizes

An ML-DSA-65 countersignature header (`PQ-Countersig: ...`) is about 4.8 KB
and an ML-DSA-87 one about 6.5 KB. Check that every proxy and load balancer
in front of your apps accepts request headers of at least 8 KB.
