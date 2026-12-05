# Signing keys

An edge or egress proxy signs: it adds a post-quantum countersignature to
tokens. Whoever holds its signing key can sign logins that every guard will
accept. Where that key lives is the most important security choice you make
with pqproxy.

| `signer.type`   | Where the private key is              | Use it for                                |
|-----------------|---------------------------------------|-------------------------------------------|
| `local`         | a file on the proxy's disk            | trials, demos, laptops                    |
| `aws-kms`       | AWS KMS; it never leaves KMS          | production on AWS                         |
| `vault-transit` | Vault Enterprise Transit; never leaves Vault | production with Vault Enterprise   |
| `vault-kv`      | a Vault (any edition) or OpenBao secret; the proxy loads it into memory | production without Enterprise or KMS |

`pqproxy check` warns when an edge signs with a `local` key. At startup the
proxy logs `signing key loaded` with the backend, key ID and algorithm, and
`/status` on the admin port shows the same under `signer`.

The key's algorithm must match `signer.algorithm` (ML-DSA-65 by default,
ML-DSA-87 with the `cnsa2` profile). If they differ the proxy refuses to start
and tells you which key to create.

## local

```yaml
signer: {local: {dir: keys}}
```

```
pqproxy keys generate -dir keys
```

The private key is `keys/<kid>.seed`. Keep it readable only by the proxy
(`chmod 600`); `pqproxy check` warns otherwise. Never copy it to guards: give
them `pqproxy keys export-public`.

## aws-kms

Create an ML-DSA key in KMS (key spec `ML_DSA_65`, or `ML_DSA_87` for CNSA 2.0;
key usage `SIGN_VERIFY`) and give the proxy's role `kms:Sign` and
`kms:GetPublicKey` on it.

```yaml
signer:
  type: aws-kms
  aws_kms:
    key_id: arn:aws:kms:eu-west-1:111122223333:alias/pqproxy-edge
    fallback_key_id: arn:aws:kms:eu-central-1:111122223333:alias/pqproxy-edge   # optional, another region
    role_arn: ${PQPROXY_KMS_ROLE}                                                 # optional
```

Credentials come from the standard AWS chain: IRSA or EKS Pod Identity,
environment variables, shared config, or the instance role (IMDSv2).
`AWS_ENDPOINT_URL_KMS` points at another endpoint (for example a VPC endpoint).

At startup the proxy checks the key spec and usage, signs a test message and
verifies it locally. It refuses to start if any of that fails. If KMS fails
twice in a row while running, the proxy signs with `fallback_key_id` for 60
seconds, then tries the main key again. Both keys are published in the key
set, so guards accept either.

## vault-transit (Vault Enterprise)

```
vault secrets enable transit
vault write transit/keys/pqproxy-edge type=ml-dsa parameter_set=65
```

```yaml
signer:
  type: vault-transit
  vault:
    address: https://vault.internal:8200
    auth: {method: kubernetes, role: pqproxy}
    transit: {key: pqproxy-edge}
```

The proxy needs `read` on `transit/keys/pqproxy-edge` and `update` on
`transit/sign/pqproxy-edge`. It re-reads the key every minute. After
`vault write -f transit/keys/pqproxy-edge/rotate` it checks the new version
with a test signature and then signs with it. Tokens signed with the old
version still verify, because the old key stays in the published key set as
retired.

Transit can also hold the key-set root (`type=slh-dsa-shake-256s`):

```yaml
keyset:
  publish:
    root: {type: vault-transit, transit: {key: pqproxy-root}}
```

## vault-kv (any Vault edition, OpenBao)

The seed is stored in a KV v2 secret and the proxy signs in memory. This is
weaker than KMS or Transit (the key is in the proxy's memory), but the key is
not on disk, access is audited by Vault, and rotation needs no restart.

```
export VAULT_ADDR=https://vault.internal:8200 VAULT_TOKEN=...
pqproxy keys generate -vault-kv secret/pqproxy/edge
```

```yaml
signer:
  type: vault-kv
  vault:
    address: https://vault.internal:8200
    auth: {method: approle, role_id: pqproxy-edge, secret_id_file: /run/secrets/vault-secret-id}
    kv: {mount: secret, path: pqproxy/edge}
```

The proxy needs `read` on `secret/data/pqproxy/edge`. To rotate, run
`pqproxy keys generate -vault-kv secret/pqproxy/edge` again: running proxies
switch to the new version within a minute.

## Logging in to Vault

| `auth.method` | Settings                                   | Notes |
|---------------|--------------------------------------------|-------|
| `token`       | `token_file`                               | The file is re-read every minute, so Vault Agent can rotate it. |
| `kubernetes`  | `role`, optional `mount`                   | Uses the pod's service account token. |
| `approle`     | `role_id`, `secret_id_file`, optional `mount` | |

Tokens are renewed at two thirds of their lease; when renewal stops working
the proxy logs in again. Vault must be reached over https (plain http is
allowed only to localhost). Set `ca` if Vault's certificate is not signed by a
public CA.

## Rotation and the root

See [OPERATIONS.md](OPERATIONS.md) for rotating local keys (`keys rotate
--stage` then `--promote`), signed key sets, the offline SLH-DSA root
ceremony (`pqproxy root init`, `root sign`) and break-glass.
