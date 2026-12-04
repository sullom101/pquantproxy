---
title: "Sizing"
weight: 50
---

How much CPU pqproxy's signature work needs, so you can size edges and
guards. All numbers come from `go test -bench` on one core and are a guide,
not a promise: measure on your own hardware before you commit to a size.

Measured on 2026-12-04, Apple M3 Max, Go 1.27.4.

## Countersignatures (the normal path)

| Operation | Time per operation | Per core, per second |
| --- | --- | --- |
| Edge: sign an ML-DSA-65 countersignature | 0.32 ms | about 3,000 |
| Guard: verify an ML-DSA-65 countersignature, end to end | 0.09 ms | about 11,000 |
| Guard: verify an ML-DSA-87 countersignature, end to end | 0.14 ms | about 7,000 |

Commands: `go test -run '^$' -bench . ./internal/countersign/`

## SLH-DSA (key-set roots and break-glass routes)

SLH-DSA signs very slowly by design. pqproxy uses it only where signatures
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

More numbers (policy evaluation, ext_authz latency under load) are added
with the high availability work.
