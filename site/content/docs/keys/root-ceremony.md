---
title: "Root key ceremony"
weight: 60
---

Guards learn an edge's public keys from its **key set**: a small JSON
document listing the keys, signed by an SLH-DSA **root** key. Guards pin
the root's public key (`root.jwk`). Anyone who holds the root's private key
can tell every guard to trust a new signing key, so the root deserves more
care than any other key.

SLH-DSA is a hash-based signature. Its security does not depend on the
lattice math behind ML-DSA, so a weakness found in ML-DSA would not let
anyone forge a key set.

## Three ways to hold the root

| `keyset.publish.root` | Who signs the key set | Use it when |
| --- | --- | --- |
| `{dir: root}` (online) | The edge, by itself, whenever its keys change | Trials, and setups where the edge host is well protected |
| `{type: vault-transit, transit: {key: pquantproxy-root}}` | OpenBao or Vault Enterprise Transit, on the edge's request | You already use Vault Transit for the signer |
| `{file: keyset.json}` (offline) | You, on a machine with no network | Production where the strongest separation matters |

With an online root the edge re-signs the key set by itself, including
before it expires. With an offline root nothing signs automatically: you
re-sign by hand after every key change and before the set expires.

## Create the root

On the machine that will keep it (ideally offline):

```sh
pquantproxy root init -dir root
```

```text
Created root key slh-dsa-shake-256s-... (SLH-DSA-SHAKE-256s) in root.
Give guards root/root.jwk and list it under countersigned_by.roots.
Keep root offline if you can: sign key sets with pquantproxy root sign and serve the file (keyset.publish.root.file).
```

The default algorithm is SLH-DSA-SHAKE-256s; `-alg SLH-DSA-SHAKE-128s` is
the only other choice. `root init` refuses a folder that already holds a
key, because guards would not trust a second root.

Copy `root/root.jwk` (public) to every guard:

```yaml
idps:
  - name: corp
    countersigned_by:
      keyset_url: https://login.example.com/.well-known/pquantproxy/keyset
      roots: [trust/corp/root.jwk]
```

Never copy the rest of `root/` anywhere except your backup.

## Sign a key set offline

The offline machine needs the edge's key folder **without** the private
`.seed` files: the `.pub` files, `active`, and if present `next`, `retired`
and `keyset-seq`.

```sh
pquantproxy root sign -dir root -keys edge-keys -idp corp \
  -issuer https://login.example.com -validity 168h -max-ttl 1h -out keyset.json
```

```text
Wrote keyset.json, signed by slh-dsa-shake-256s-.... It expires 2026-12-12T09:00:00Z; sign a new one before then.
```

| Flag | Meaning |
| --- | --- |
| `-idp` | The IdP name guards use for this edge. Guards refuse a set for another IdP. |
| `-issuer` | The edge's public URL. |
| `-validity` | How long the set stays valid (default 168h). |
| `-max-ttl` | How long retired keys stay listed; use the edge's `max_ttl` (default 1h). |

Each signed set gets a higher sequence number (`seq`, remembered in
`keyset-seq` in the key folder). Guards refuse a set with a lower `seq`
than the one they have, so an old copy cannot be replayed. Copy the
updated `keyset-seq` back with the folder next time.

Check the file, then copy it to the edge:

```sh
pquantproxy root verify -roots root/root.jwk -in keyset.json
```

```yaml
keyset:
  publish:
    root: {file: keyset.json}
```

The edge serves the file as is at `keyset.publish.path` (default
`/.well-known/pquantproxy/keyset`) and at `/keyset` on the admin address.

`root sign -keys` reads a local key folder. For an edge whose signing key
is in KMS or Vault, use an online root (`dir` or `vault-transit`).

## Re-sign on time

- After **every** `keys rotate --stage` and `--promote`, so guards see the
  staged key and later the retired one.
- Before the set expires. `pquantproxy check` and `pquantproxy keyset show`
  warn 14 days ahead (or in the last quarter of a shorter validity).

An expired set is still used by guards, so a late re-sign never turns into
a login outage. Alert on it anyway: the `PquantproxyKeysetExpiring` alert
fires when `pquantproxy_keyset_expires_in_seconds` drops below a day.
`pquantproxy_keyset_age_seconds` does not help here: the edge keeps serving
the old file, so every fetch succeeds and the age stays low.

## Replace the root

1. Create the new root: `pquantproxy root init -dir root2`.
2. Add its signature to the current set, which keeps the old signature:
   `pquantproxy root sign -dir root2 -keyset-in keyset.json -out keyset.json`.
3. Add `root2/root.jwk` to every guard's `roots` list next to the old one.
4. Once every guard has both, sign new sets with the new root only, and
   remove the old root from the guards.

A set is valid if at least one pinned root signed it.

## What can go wrong

| Symptom | Fix |
| --- | --- |
| Guard log or `pquantproxy_keyset_fetch_total{result="rejected_signature"}` | No pinned root signed the set. Check `roots` on the guard against the edge's root: `pquantproxy keyset show -url <keyset_url> -roots <root.jwk>` |
| `result="rollback"` | The set's `seq` is lower than the guard's. You signed with an old `keyset-seq`; copy the latest one and re-sign |
| Guard answers 503 `keyset_unavailable` and fails `/readyz` | It has no set at all: first start, edge unreachable, and no cache. Fix the network path, and keep `cache_dir` on a volume that survives restarts |
| `... holds a ML-DSA-65 key, not an SLH-DSA root` | `-dir` points at a signing key folder. Point it at the root folder |
