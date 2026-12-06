---
title: "Vault KV"
weight: 40
---

With `signer.type: vault-kv` the signing key is stored in a Vault KV v2
secret. The proxy reads it and signs in its own memory. This works with
every Vault edition and with OpenBao.

**Tested in CI:** the integration stack runs a real Vault (1.21.4, dev
mode) and a second edge (`edge-vault`) that signs from Vault KV. The test
writes a new key version and checks that the edge switches to it, that
guards fetch the new public key, and that tokens signed before the switch
still verify.

## How strong is it?

Weaker than [AWS KMS](/docs/keys/aws-kms/) or
[Vault Transit](/docs/keys/vault-transit/): the key is in the proxy's
memory while it runs. Stronger than [local files](/docs/keys/local/): the
key is never on disk, Vault audits every read, and rotation needs no
restart.

## Write the key

`pquantproxy keys generate -vault-kv` creates a key and stores it as a new
version of the secret. It uses the standard Vault CLI variables:

```sh
export VAULT_ADDR=https://vault.internal:8200
export VAULT_TOKEN=...                    # a token that may write the secret
export VAULT_CACERT=trust/vault-ca.pem    # if Vault's certificate is private
pquantproxy keys generate -vault-kv secret/pquantproxy/edge
```

```text
Wrote key ml-dsa-65-... (ML-DSA-65) to Vault as version 1 of secret/pquantproxy/edge. Running proxies switch to it within a minute.
```

The argument is `MOUNT/PATH`. The secret holds the algorithm, the seed
(base64) and the key ID. Use `-alg ML-DSA-87` for `profile: cnsa2`.

## Give the proxy access

```hcl
path "secret/data/pquantproxy/edge" {
  capabilities = ["read"]
}
```

The proxy only reads. Keep write access for the people or job that runs
`keys generate`.

## Config

```yaml
signer:
  type: vault-kv
  vault:
    address: https://vault.internal:8200
    auth: {method: approle, role_id: pquantproxy-edge, secret_id_file: /run/secrets/vault-secret-id}
    kv: {mount: secret, path: pquantproxy/edge}    # mount defaults to secret
```

The CI config (`deploy/compose/integration/pquantproxy/edge-vault.yaml`) uses a
token file instead:

```yaml
signer:
  type: vault-kv
  vault:
    address: http://127.0.0.1:8200          # plain http is allowed only to localhost
    token_file: /it/vault-token
    kv: {mount: secret, path: pquantproxy/edge-vault}
```

`auth.method` is `token` (default, with `token_file`), `kubernetes` (with
`role`) or `approle` (with `role_id` and `secret_id_file`). The token file
is re-read every minute. See [Vault Transit](/docs/keys/vault-transit/#logging-in-to-vault)
for renewal details; they are the same.

`pquantproxy init edge -signer vault-kv -vault-addr https://vault.internal:8200 -vault-key secret/pquantproxy/edge`
writes this config. With the Helm chart, set `signer.type: vault-kv`,
`signer.vault.address`, `signer.vault.authRole` and `signer.vault.kvPath`.

## Rotation

Run `keys generate` again:

```sh
pquantproxy keys generate -vault-kv secret/pquantproxy/edge
```

Running proxies check the secret every minute and switch to the new
version. The previous key stays in the edge's key set as `retired`, so
tokens it signed keep verifying.

There is no staging step: the edge signs with the new key as soon as it
reads it, and guards learn the key at their next key-set fetch (every
minute). In between, enforcing guards can reject a few new logins with
`unknown_kid`. Rotate while traffic is low, or with guards in monitor mode.

## What can go wrong

| Symptom | Fix |
| --- | --- |
| `set VAULT_ADDR and VAULT_TOKEN` from `keys generate` | Export both before running it |
| `-vault-kv ... must be MOUNT/PATH` | Write it like `secret/pquantproxy/edge` |
| `reading Vault KV secret ...` with 403 | Grant `read` on `<mount>/data/<path>` |
| `vault KV secret ... says kid X, but the seed is key Y` | The secret was edited by hand. Write a fresh one with `keys generate -vault-kv` |
| `cannot re-read the Vault KV secret; still signing with the current key` in the log | Vault is unreachable; signing continues with the key in memory. Fix Vault access |
| Old tokens get `unknown_kid` after the edge restarted | Retired keys are only remembered since the process started. Avoid restarting the edge within `max_ttl` (default 1h) after a rotation |
| `must use https` | Use an https Vault address. Plain http works only to localhost |

SLH-DSA keys for [break-glass](/docs/keys/break-glass/) routes are
supported only with `signer.type: local`.
