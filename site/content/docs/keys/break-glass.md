---
title: "SLH-DSA break-glass"
weight: 70
---

An egress route can countersign with SLH-DSA instead of ML-DSA. SLH-DSA is
a hash-based signature: its security does not depend on the lattice math
behind ML-DSA. If a weakness in ML-DSA is ever found, back-channel routes
such as SCIM provisioning can switch to SLH-DSA with a config change.

**Tested in CI:** the integration stack runs an egress route that signs
with SLH-DSA-SHAKE-128s, and checks that a guard accepts it when the IdP
entry allows it and refuses it (`alg_not_allowed`) when it does not.

This page is about the signing algorithm. For what to do when every guard
is down, see [failures and restarts](/docs/operations/failures-and-restarts/).

## Limits

- **Egress routes only.** Edges always countersign with the profile's
  ML-DSA algorithm.
- **Local keys only.** SLH-DSA egress keys must be in a `local` key folder;
  KMS has no SLH-DSA keys.
- **Large headers.** An SLH-DSA-SHAKE-128s signature makes the
  `PQ-Countersig` header more than 10 KB. Many gateways refuse request
  headers over 8 KB.
- **Slow signing.** Hundreds of milliseconds per signature. That is fine
  for provisioning jobs. The egress reuses each countersignature until 80%
  of `egress_ttl` (default 5m) has passed.

## 1. Add an SLH-DSA key to the egress

```sh
pquantproxy keys generate -dir keys -alg SLH-DSA-SHAKE-128s
```

The folder already has an active ML-DSA key, so the new key does not
become active. A route with `countersign_algorithm` picks the key of that
algorithm by itself.

## 2. Point the route at it

From `deploy/compose/integration/pquantproxy/egress.yaml`:

```yaml
signer: {type: local, local: {dir: keys}}
routes:
  - {name: scim-out, role: egress, idp: scim-egress, match: {path_prefix: /scim/},
     upstreams: ["https://guard-inline:9443"], upstream_ca: tls/cert.pem}
  - {name: slh-out, role: egress, idp: scim-egress, match: {path_prefix: /slh/},
     countersign_algorithm: SLH-DSA-SHAKE-128s,
     upstreams: ["https://guard-inline:9443"], upstream_ca: tls/cert.pem}
```

If the folder has no SLH-DSA key, the proxy refuses to start and prints
the `pquantproxy keys generate ... -alg SLH-DSA-SHAKE-128s` command to run.

## 3. Allow it on the guard

Guards accept only ML-DSA countersignatures by default. List SLH-DSA on the
IdP entry for the egress. From
`deploy/compose/integration/pquantproxy/guard-inline.yaml`:

```yaml
idps:
  - name: scim-egress
    countersigned_by:
      keys_dir: trust/egress-pub
      algorithms: [ML-DSA-65, SLH-DSA-SHAKE-128s]   # break-glass
```

Copy the new public key to the guard:

```sh
pquantproxy keys export-public -dir keys -out pub
```

Allow SLH-DSA only on the IdP entries that need it. Other entries keep
refusing it with `alg_not_allowed`.

## 4. Raise header limits

Raise the request header limit on every gateway and load balancer on the
path of these routes. `pquantproxy scan -probe-headers` suggests at least 32k
for SLH-DSA:

```nginx
large_client_header_buffers 4 32k;
```

For Envoy, set `max_request_headers_kb` on the HTTP connection manager
high enough (Envoy's default of 60 KB is already enough). Then check:

```sh
pquantproxy check -config guard.yaml -gateway-limit 32k
```

## What can go wrong

| Symptom | Fix |
| --- | --- |
| `SLH-DSA egress keys are only supported with signer.type local` | Use a `local` signer for the egress that has break-glass routes |
| `the key folder keys has no SLH-DSA-SHAKE-128s private key` | `pquantproxy keys generate -dir keys -alg SLH-DSA-SHAKE-128s` |
| Guard denies with `alg_not_allowed` | Add `SLH-DSA-SHAKE-128s` to `countersigned_by.algorithms` for that IdP |
| Guard denies with `unknown_kid` | The guard lacks the SLH-DSA public key. Run `keys export-public` and copy it |
| 431 or 400 from a gateway before pquantproxy sees the request | Header limit. Raise it as in step 4 |
