---
title: "Vault Transit"
weight: 30
---

With `signer.type: vault-transit` the edge or egress signs with an ML-DSA
key in a Transit secrets engine. The private key never leaves the server.
Two servers offer ML-DSA Transit keys:

- **OpenBao** (open source, 2.5 and later): key types `mldsa-44`,
  `mldsa-65` and `mldsa-87`.
- **HashiCorp Vault Enterprise**: key type `ml-dsa` with a
  `parameter_set`. HashiCorp marks these keys experimental. Open-source
  Vault has no ML-DSA Transit keys; use [Vault KV](/docs/keys/vault-kv/)
  there instead.

**Tested:** `make integration` runs a real OpenBao 2.7 server and signs and
verifies with all three key sizes. Vault Enterprise is tested against a
simulation of its Transit API in unit tests, because CI has no Enterprise
licence.

## Create the key

OpenBao:

```sh
bao secrets enable transit
bao write transit/keys/pquantproxy-edge type=mldsa-65
```

Vault Enterprise:

```sh
vault secrets enable transit
vault write transit/keys/pquantproxy-edge type=ml-dsa parameter_set=65
```

Use `mldsa-87` or `parameter_set=87` for `profile: cnsa2`. The key's algorithm must match
`signer.algorithm`, or the proxy refuses to start.

## Give the proxy access

```hcl
path "transit/keys/pquantproxy-edge" {
  capabilities = ["read"]
}
path "transit/sign/pquantproxy-edge" {
  capabilities = ["update"]
}
```

## Config

```yaml
signer:
  type: vault-transit
  vault:
    address: https://vault.internal:8200
    ca: trust/vault-ca.pem                 # if Vault's certificate is not publicly trusted
    auth: {method: kubernetes, role: pquantproxy}
    transit: {key: pquantproxy-edge}           # mount defaults to transit
```

`pquantproxy init edge -signer vault-transit -vault-addr https://vault.internal:8200 -vault-key pquantproxy-edge`
writes this with `token_file: vault-token`. With the Helm chart, set
`signer.type: vault-transit`, `signer.vault.address`,
`signer.vault.authRole` and `signer.vault.transitKey`.

## Logging in to Vault

| `auth.method` | Settings | Notes |
| --- | --- | --- |
| `token` (default) | `token_file` | The file is re-read every minute, so Vault Agent can rotate it. `${ENV_VAR}` is expanded in this field. |
| `kubernetes` | `role`, optional `mount` | Uses the pod's service account token. |
| `approle` | `role_id`, `secret_id_file`, optional `mount` | |

Kubernetes and AppRole tokens are renewed at two thirds of their lease.
When renewal fails, or Vault answers 403, the proxy logs in again. Vault
must be reached over https; plain http is allowed only to localhost.

## What happens at startup and while running

- At startup the proxy reads the key, signs a test message, verifies it
  locally, and refuses to start if that fails.
- Every minute it re-reads the key. When Vault has a new latest version,
  the proxy checks it with a test signature and then signs with it.
- Each signature names the exact key version it used, so a signature
  always matches the key ID in its header.
- Every key the edge has used since it started stays in its key set as
  `retired`, so tokens signed before a rotation keep verifying.

## Rotation

```sh
vault write -f transit/keys/pquantproxy-edge/rotate
```

There is no staging step with Transit: the edge signs with the new version
within a minute. Guards learn the new key at their next key-set fetch
(every minute). In between, enforcing guards can reject a few new logins
with `unknown_kid`. Rotate while traffic is low, or with guards in monitor
mode. See [rotation](/docs/keys/rotation/).

## The key-set root in Transit

Transit can also hold the SLH-DSA root that signs the key set. It uses
`signer.vault` for the address and login:

```sh
vault write transit/keys/pquantproxy-root type=slh-dsa-shake-256s
```

```yaml
keyset:
  publish:
    root: {type: vault-transit, transit: {key: pquantproxy-root}}
```

The proxy refuses a root key that is not SLH-DSA. For a root nobody can
use from a running proxy, see the [root ceremony](/docs/keys/root-ceremony/).

## What can go wrong

| Symptom | Fix |
| --- | --- |
| `reading Transit key ...` with 403 | Grant `read` on `transit/keys/<name>` and `update` on `transit/sign/<name>` |
| `the signing key ... is ML-DSA-87, but signer.algorithm ... is ML-DSA-65` | Create the key with the profile's `parameter_set`, or change the profile |
| `cannot re-read the Vault Transit key; still signing with the current version` in the log | Vault is unreachable; the proxy keeps signing with the version it has. Fix Vault access |
| `unknown_kid` right after a rotation | Guards had not fetched the new key set yet. It clears within a minute or two |
| Old tokens get `unknown_kid` after the edge restarted | Retired versions are only remembered since the process started. Avoid restarting the edge within `max_ttl` (default 1h) after a rotation |

`pquantproxy check -config pquantproxy.yaml -offline` checks everything else
without contacting Vault.
