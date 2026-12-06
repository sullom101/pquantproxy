---
title: "Local key files"
weight: 10
---

The `local` signer keeps the private key in a file on the proxy's disk. It
needs nothing else, which makes it right for trials, demos and laptops.
For production, move the key to [AWS KMS](/docs/keys/aws-kms/) or
[Vault](/docs/keys/vault-kv/): anyone who copies the file can sign logins
that every guard accepts. `pquantproxy check` warns about this for every edge
with a local key.

## Create a key

```sh
pquantproxy keys generate -dir keys
```

```text
Created key ml-dsa-65-abcdefghijkl (ML-DSA-65) in keys. It signs from now on.
Share the public half with: pquantproxy keys export-public -dir keys -out pub
```

The first key in a folder becomes the active one. A later
`keys generate` in the same folder adds a key that does not sign; to
switch keys safely, use [rotation](/docs/keys/rotation/).

`-alg` takes ML-DSA-44, ML-DSA-65, ML-DSA-87, SLH-DSA-SHAKE-128s or
SLH-DSA-SHAKE-256s. Keep the default (ML-DSA-65, or ML-DSA-87 with
`profile: cnsa2`) unless you have a written reason. For a quick test setup,
`-tls certs` also writes a self-signed TLS certificate (host names from
`-hosts`, default `localhost,127.0.0.1`).

`pquantproxy init edge` and `pquantproxy init quickstart` create the key folder for
you.

## Use it

```yaml
signer:
  type: local          # the default
  local: {dir: keys}   # relative to the config file's folder
```

## What is in the folder

```text
keys/
  ml-dsa-65-abcdefghijkl.seed   0600  private key (a 32-byte ML-DSA seed, or an SLH-DSA private key)
  ml-dsa-65-abcdefghijkl.pub    0644  public key
  active                        the key ID that signs
  next                          only during rotation: the staged key ID
  retired                       keys that stopped signing, with the time
```

The key ID is derived from the public key, so a file name cannot claim a
key it does not hold. A folder with only `.pub` files is a trust folder for
a guard: it verifies but cannot sign.

## File modes

The proxy refuses to load a private key file that group or other users can
read:

```text
the private key file keys/ml-dsa-65-abcdefghijkl.seed can be read by other users (mode 0644). Fix it with: chmod 600 keys/ml-dsa-65-abcdefghijkl.seed
```

`keys generate` creates the folder with mode 0700 and `.seed` files with
0600. If you copy keys by hand, fix the modes:

```sh
chmod 700 keys && chmod 600 keys/*.seed
```

Kubernetes mounts Secret files readable by group by default. Copy the
mounted folder to a private one at startup:

```sh
pquantproxy keys copy -from /etc/pquantproxy/secret-keys -dir /var/run/pquantproxy/keys
```

The Helm chart does this for you (`signer.local.secretName`). See
[Helm values](/docs/kubernetes/values/).

## Give guards the public keys

Guards that fetch the edge's key set get public keys by themselves. For
guards that use a folder instead (`countersigned_by.keys_dir`), copy only
the public halves:

```sh
pquantproxy keys export-public -dir keys -out pub
```

Private keys are never copied. Never give a guard the `.seed` files.

## Other commands

| Command | What it does |
| --- | --- |
| `pquantproxy keys list -dir keys` | Lists keys with algorithm, status (active, next, retired) and whether the private half is present |
| `pquantproxy keys verify -dir keys` | Loads every key and checks that the active key can sign; a public-only folder passes as a guard folder |
| `pquantproxy keys rotate --stage` / `--promote` | Two-step key change; see [rotation](/docs/keys/rotation/) |

## What can go wrong

| Message | Fix |
| --- | --- |
| `the key folder keys has no active key` | `pquantproxy keys generate -dir keys` |
| `has only the public half of the active key` | This is a guard folder. Point the edge at the folder with the `.seed` file |
| `the signing key ... is ML-DSA-65, but signer.algorithm (set by the profile) is ML-DSA-87` | Create a key of the profile's algorithm: `pquantproxy keys generate -dir keys-87 -alg ML-DSA-87`, then point `signer.local.dir` at it |
| `holds key X; the file name must match the key` | Rename the file to the name the message gives |
