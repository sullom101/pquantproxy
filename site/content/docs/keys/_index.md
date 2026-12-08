---
title: "Keys"
weight: 60
---

An edge or egress signs: it adds a post-quantum countersignature to logins
and outbound calls. Whoever holds its signing key can sign logins that
every guard accepts. Where that key lives is the most important security
choice you make with pquantproxy.

Guards never hold private keys. They verify with public keys, which they
get from the edge's signed key set or from a folder you copy to them.

## Signer backends

Set the backend with `signer.type`:

| `signer.type` | Where the private key is | Tested | Use it for |
| --- | --- | --- | --- |
| [`local`](/docs/keys/local/) | Files on the proxy's disk | Unit and integration tests | Trials, demos, laptops |
| [`aws-kms`](/docs/keys/aws-kms/) | AWS KMS; it never leaves KMS | Against a simulation of the KMS API; an opt-in test runs against a real key | Production on AWS |
| [`vault-transit`](/docs/keys/vault-transit/) | OpenBao or Vault Enterprise Transit; it never leaves the server | Real OpenBao in the integration stack; Vault Enterprise against a simulation of its API | Production with OpenBao or Vault Enterprise |
| [`vault-kv`](/docs/keys/vault-kv/) | A Vault (any edition) or OpenBao KV v2 secret; the proxy loads it into memory | Real Vault in the integration stack | Production without KMS or Vault Enterprise |

```mermaid
flowchart TD
  Q1{Running on AWS?} -- yes --> KMS[aws-kms]
  Q1 -- no --> Q2{OpenBao or Vault Enterprise?}
  Q2 -- yes --> T[vault-transit]
  Q2 -- no --> Q3{Open-source Vault?}
  Q3 -- yes --> KV[vault-kv]
  Q3 -- no --> L["local (trials only)"]
```

## Choosing one

- **The key must not be copyable** (strictest): `aws-kms` or
  `vault-transit`. The proxy asks the service to sign and never sees the
  private key.
- **No KMS, no OpenBao, no Vault Enterprise**: `vault-kv`. The key is in the proxy's
  memory while it runs, but not on disk. Vault audits every read, and
  rotation needs no restart.
- **A trial**: `local`. `pquantproxy check` warns whenever an edge signs with a
  local key, because anyone who copies the file can sign logins.

Whatever you choose, the key's algorithm must match `signer.algorithm`.
That is ML-DSA-65 by default, or ML-DSA-87 with `profile: cnsa2`. If they
differ, the proxy refuses to start and tells you which key to create. Leave
the algorithm alone unless you have a written reason.

## Check which key is in use

- At startup the proxy logs `signing key loaded` with the backend, key ID
  and algorithm.
- `/status` on the admin address shows the same under `signer`.
- `pquantproxy report -status http://edge:9090 ...` lists the signer backend in
  the evidence report.

## The key set and its root

Guards need the edge's public keys. Instead of copying them to every guard,
an edge publishes a **key set**: a small JSON document listing its keys
(active, next, retired), signed by an SLH-DSA **root** key. Guards pin the
root's public key and fetch the set every minute.

| Topic | Page |
| --- | --- |
| Replacing a signing key with no downtime | [Rotation](/docs/keys/rotation/) |
| Keeping the root offline and signing key sets by hand | [Root ceremony](/docs/keys/root-ceremony/) |
| Signing with SLH-DSA instead of ML-DSA on back-channel routes | [Break-glass](/docs/keys/break-glass/) |

## When signing fails

Each signing call gives up after 2 seconds. The edge then passes the IdP's
response through unsigned, logs an error and counts
`pquantproxy_countersign_total{result="error"}`. Guards in monitor mode let
those logins through; guards in enforce mode refuse them until signing
works again. With `aws-kms` and `fallback_key_id`, two failures in a row
switch signing to the fallback key for 60 seconds. See
[failures and restarts](/docs/operations/failures-and-restarts/).
