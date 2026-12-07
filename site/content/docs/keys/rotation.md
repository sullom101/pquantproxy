---
title: "Key rotation"
weight: 50
---

Rotating the signing key means: a new key starts signing, and the old one
stops. Done in the right order, no guard ever sees a signature from a key
it does not have yet, and no login is rejected.

## Key states

Every key an edge publishes has one of three states:

| State | Signs? | Guards accept it? | When |
| --- | --- | --- | --- |
| `next` | No | Yes | Staged: published so guards can learn it before it signs |
| `active` | Yes | Yes | The key that signs now |
| `retired` | No | Yes, until `max_ttl` after it retired | Kept so tokens it signed stay valid until they expire |

```mermaid
stateDiagram-v2
  [*] --> next: keys rotate --stage
  next --> active: keys rotate --promote
  active --> retired: the next key is promoted
  retired --> [*]: dropped max_ttl after retiring
```

## Rotate a local key

```sh
pquantproxy keys rotate --stage -dir keys      # 1. new key, published as "next", not signing yet
# 2. wait until every guard has it (at least max_ttl, default 1h)
pquantproxy keys rotate --promote -dir keys    # 3. the new key signs; the old one is "retired"
```

Running proxies pick up each step at their next reload: within
`reload_interval` (default 30s), or at once with `kill -HUP`.

**Step 1** creates a key of the same algorithm as the active key (or
`-alg`), writes it to the folder, and records it in the `next` file with
the staging time. Only one key can be staged at a time.

**Step 2** is waiting. Guards that fetch the key set get the staged key
within about a minute. `--promote` still refuses to run until `max_ttl`
has passed since staging, because guards may cache an older key set for
that long:

```text
key ml-dsa-65-... was staged at 2026-12-05T09:00:00Z; guards may not have it until 2026-12-05T10:00:00Z (staging time + max_ttl 1h0m0s). Try again after that, or add --force if you are sure every guard has the new public key
```

If your edge uses a different `max_ttl`, pass it: `--promote -max-ttl 2h`.
Add `--force` only after you checked every guard, for example with
`pquantproxy keyset show -url https://edge.example.com/.well-known/pquantproxy/keyset`
and each guard's `/status`.

**Step 3** makes the staged key active and adds the old one to the
`retired` file with the time. The old key keeps verifying, so logins signed
before the switch stay valid. The edge drops it from the key set once
`max_ttl` has passed since it retired.

## Guards that use keys_dir

Guards with `countersigned_by.keys_dir` don't fetch anything. Copy the new
public key to them between steps 1 and 3:

```sh
pquantproxy keys export-public -dir keys -out pub
# copy pub/ into each guard's keys_dir; guards reload it by themselves
```

## Offline root

If guards get the key set from a file signed offline
(`keyset.publish.root.file`), re-sign it after **every** rotate step, so
the published set shows the staged key and later the retired one:

```sh
pquantproxy root sign -dir root -keys keys -idp corp -issuer https://login.example.com -out keyset.json
```

Then copy `keyset.json` to the edge. See [root ceremony](/docs/keys/root-ceremony/).

## Remote signers

`keys rotate` works on local key folders only. KMS and Vault keys rotate
in their own service:

| Backend | How to rotate | Staging |
| --- | --- | --- |
| [`aws-kms`](/docs/keys/aws-kms/#rotation) | New KMS key; stage it as `fallback_key_id`, then swap | Through `fallback_key_id` |
| [`vault-transit`](/docs/keys/vault-transit/#rotation) | `vault write -f transit/keys/<name>/rotate` | None: signs within a minute |
| [`vault-kv`](/docs/keys/vault-kv/#rotation) | `pquantproxy keys generate -vault-kv MOUNT/PATH` | None: signs within a minute |

Without staging, guards learn the new key at their next key-set fetch, up
to about a minute after the edge starts using it. Rotate Vault keys while
traffic is low or with guards in monitor mode. For Vault backends the edge
remembers older keys only since it started, so don't restart the edge
within `max_ttl` after a rotation.

## Check it worked

- `pquantproxy keys list -dir keys` shows each key's state.
- `pquantproxy keyset show -url https://edge.example.com/.well-known/pquantproxy/keyset -roots trust/root.jwk`
  shows what guards see.
- The decision log and `pquantproxy_decisions_total{reason="unknown_kid"}` stay
  quiet. A rise means a guard does not have the key yet.

## If a signing key is compromised

Anyone with a copy of the edge's private key can countersign forged
logins until guards stop trusting that key. Normal rotation keeps the old
key trusted for `max_ttl`, which is too long here. Accept that some logins
fail for a few minutes, and:

1. Make a new key and switch to it at once, without waiting:

   ```sh
   pquantproxy keys rotate --stage -dir keys
   pquantproxy keys rotate --promote --force -dir keys
   ```

   For AWS KMS or Vault, point the signer at a new key instead (see the
   page for your signer under [Remote signers](#remote-signers)).
2. Remove the old key from the key set: delete the files in `keys/` whose
   names start with its key ID (`pquantproxy keys list -dir keys` shows it
   as retired), then reload the edge (`kill -HUP`). The next key set the
   edge publishes no longer lists it.
3. Check every guard has the new key set: each guard's `/status` shows the
   key set's `seq`, which must match `pquantproxy keyset show -url ...`.
   Guards fetch it within about a minute. From then on, logins signed with
   the old key fail with `unknown_kid`. Logins signed with the new key also
   fail with `unknown_kid` on a guard that does not have it yet.
4. Look for misuse: in the decision logs, find decisions with the old
   key's `kid` that you cannot explain.

**A guard that cannot reach the key set URL keeps trusting the old key.**
A guard keeps its last good key set, even after it expires, so that logins
keep working while the edge is unreachable. An attacker who holds the old
key and can cut a guard off from the key set URL can therefore keep using
it there. The expiry shows up as a warning in the guard's log, the
`pquantproxy_keyset_expires_in_seconds` metric and the
`PquantproxyKeysetExpiring` alert. After a compromise, find any guard whose
`/status` still shows the old `seq` and fix its network path, or copy the
new public keys to it (`keys_dir`) and restart it with its `cache_dir`
emptied.

If the **root** key is compromised, every guard must pin a new root: see
[Root ceremony](/docs/keys/root-ceremony/).

## What can go wrong

| Message | Fix |
| --- | --- |
| `key X is already staged; promote it first` | Run `--promote`, or delete the `next` file to discard the staged key |
| `no key is staged in keys` | Run `--stage` first |
| `the staging time of key X is unknown` | The `next` file was written by hand. Add `--force` once every guard has the key |
| Guards reject new logins with `unknown_kid` after promote | A guard never got the staged key. Fix: check its `/status` and `pquantproxy_keyset_fetch_total`; in an emergency, switch it to monitor with `pquantproxy monitor -config FILE -idp NAME` |
