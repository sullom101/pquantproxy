---
title: "AWS KMS"
weight: 20
---

With `signer.type: aws-kms` the edge or egress signs with an ML-DSA key in
AWS KMS. The private key never leaves KMS: the proxy sends what it wants
signed and gets a signature back.

**Tested:** against a simulation of the KMS API in unit tests, because no
open-source KMS emulator supports ML-DSA keys yet. A test against a real
KMS key runs when `PQUANTPROXY_TEST_AWS_KMS_KEY_ID` is set; run it with
your own key before production.

## Create the key

Create an asymmetric KMS key with key spec `ML_DSA_65` (or `ML_DSA_87` for
`profile: cnsa2`) and key usage `SIGN_VERIFY`:

```sh
aws kms create-key --key-spec ML_DSA_65 --key-usage SIGN_VERIFY \
  --description "pquantproxy edge signing key"
aws kms create-alias --alias-name alias/pquantproxy-edge --target-key-id <key-id>
```

The key spec must match `signer.algorithm` (ML-DSA-65 by default). If it
doesn't, the proxy refuses to start.

## Give the proxy access

The proxy's role needs two actions on the key:

```json
{
  "Effect": "Allow",
  "Action": ["kms:Sign", "kms:GetPublicKey"],
  "Resource": "arn:aws:kms:eu-west-1:111122223333:key/<key-id>"
}
```

Credentials come from the standard AWS chain: IRSA or EKS Pod Identity,
environment variables, shared config, or the instance role (IMDSv2).
`AWS_ENDPOINT_URL_KMS` points the proxy at another endpoint, for example a
VPC endpoint. To assume a role first, set `role_arn`.

## Config

```yaml
signer:
  type: aws-kms
  aws_kms:
    key_id: arn:aws:kms:eu-west-1:111122223333:alias/pquantproxy-edge
    region: eu-west-1                       # optional; default from the AWS environment
    fallback_key_id: arn:aws:kms:eu-central-1:111122223333:alias/pquantproxy-edge   # optional
    role_arn: ${PQUANTPROXY_KMS_ROLE}           # optional; ${ENV_VAR} is expanded here
```

`pquantproxy init edge -signer aws-kms -kms-key-id <arn>` writes this for you.
With the Helm chart, set `signer.type: aws-kms` and `signer.awsKms.keyId`.

## What happens at startup

The proxy:

1. reads the key with `GetPublicKey` and checks its key spec and usage,
2. signs a test message and verifies it locally with the public key,
3. refuses to start if any step fails, with the reason.

It logs `signing key loaded` with backend, key ID and algorithm.
`/status` shows the same under `signer`, including the fallback key ID.

## Fallback key

If KMS fails twice in a row while running, the proxy signs with
`fallback_key_id` for 60 seconds, then tries the main key again. Use a key
in another region. Both keys are published in the key set, so guards accept
either. The fallback key must have the same key spec as the main key; the
proxy refuses to start otherwise. Its region is taken from its ARN when you
give an ARN.

## Rotation

KMS does not rotate asymmetric keys automatically, and the
`keys rotate --stage/--promote` commands work on local key folders only.
The rule is the same as for any key change: guards must have the new
public key before the edge signs with it, or enforcing guards reject new
logins with `unknown_kid`.

The edge publishes the fallback key in its key set (as `next`), so you can
use `fallback_key_id` to stage a new key:

1. Create the new KMS key. Set `fallback_key_id` to it and reload. Guards
   that fetch the key set pick it up within about a minute.
2. Swap the two: `key_id` is the new key, `fallback_key_id` the old one.
   The old key stays published, so tokens it signed keep verifying.
3. After at least `max_ttl` (default 1h), set `fallback_key_id` to a key in
   another region again, or remove it.

This sequence follows from how the key set is built; it is not covered by
an automated test. Try it with guards in monitor mode first and watch for
`unknown_kid` in the decision log. Changing `key_id` directly, without
step 1, leaves a short window in which guards do not know the new key. See
[rotation](/docs/keys/rotation/) for the general rules.

## What can go wrong

| Message or symptom | Fix |
| --- | --- |
| `KMS key ... has key spec ...; pquantproxy needs ML_DSA_44, ML_DSA_65 or ML_DSA_87` | Create a new key with `--key-spec ML_DSA_65` |
| `KMS key ... has key usage ...; create it with key usage SIGN_VERIFY` | Create a new key with `--key-usage SIGN_VERIFY` |
| `cannot read KMS key ...` (access denied) | Allow `kms:GetPublicKey` and `kms:Sign` for the proxy's role |
| `signer.aws_kms.fallback_key_id is ML-DSA-87 but key_id is ML-DSA-65` | Use the same key spec for both keys |
| `pquantproxy_countersign_total{result="error"}` rises | KMS is slow or unreachable. Each call gives up after 2 seconds. Check the KMS endpoint and set `fallback_key_id` |

To check the config without contacting KMS, run
`pquantproxy check -config pquantproxy.yaml -offline`. It uses a throwaway local
key of the same algorithm and says the real key was not contacted.

SLH-DSA keys for [break-glass](/docs/keys/break-glass/) routes are
supported only with `signer.type: local`.
