---
title: "Upgrade from 0.2 to 0.3"
weight: 60
---

pqproxy 0.3 is a breaking release. The config file has a new format
(version 2), the countersignature has a new wire format (version 2), one
process serves one tenant, and `pqkeygen` is replaced by `pqproxy keys`.
This page walks you through the change without blocking logins.

## What changed

| Area | 0.2 | 0.3 | What you do |
| --- | --- | --- | --- |
| Config file | JSON, no version, `tenants` list | YAML or JSON with `version: 2`, an IdP registry (`idps`) and `policy` rules | `pqproxy config migrate` |
| Tenants | Several tenants per process | One tenant per process | Run one process per tenant; migrate with `-tenant NAME` |
| Countersignature | Values start with `pqv1.` | Compact JWS, `typ: pqcs+jwt`, `v: 2`; wrapped tokens start with `pqw2.` | Upgrade guards and edges in the order below |
| Key tool | `pqkeygen` | `pqproxy keys generate`, `rotate`, `list`, `export-public`, `verify`, `copy` | Update scripts |
| Test certificates | `pqkeygen -tls` | `pqproxy keys generate -tls DIR` | Update scripts |
| Setup | `pqproxy init -idp/-app/-client` | `pqproxy init edge`, `guard`, `egress`, `quickstart` | Use the new subcommands |
| Admin address default | `127.0.0.1:9901` | `127.0.0.1:9090` | The migration keeps the address your file set; update scrapers if you relied on the default |
| Metrics | JSON at `/debug/vars` (`pq_*` counters) | Prometheus at `/metrics` (`pqproxy_*`) | Update dashboards; see [Metrics and alerts](/docs/operations/metrics-and-alerts/) |
| Guard `mode: off` | Treated as monitor | A real mode: not checked, outcome `off` | Check any route set to `off` |
| Distributing keys | Copy public key folders | Copy folders, or publish a key set signed by an SLH-DSA root | Optional; see [Rotation](/docs/keys/rotation/) |

A 0.2 config does not start on 0.3. Among the problems they list,
`pqproxy run` and `pqproxy check` say "the version is missing" and print
the migrate command.

## Step 1: convert the config

The converter reads a 0.2 JSON file and writes a version 2 file.

```sh
pqproxy config migrate -in pqproxy.json -out pqproxy.yaml
pqproxy check -config pqproxy.yaml
```

- `-out` may end in `.yaml` or `.json`, or be `-` for standard output.
- It refuses to overwrite an existing `-out` file.
- Relative paths are rewritten so they are still right from the new
  file's folder. Absolute paths stay as they are.
- Notes for you are printed on standard error. Read them.

### Files with several tenants

0.3 runs one tenant per process. Without `-tenant`, a multi-tenant file is
refused (exit 2) with the list of tenants:

```text
pqproxy config migrate: pqproxy 0.3 runs one tenant per process. This file has 2 tenants (acme, globex). Split it with: pqproxy config migrate -in old.json -tenant <name> -out <name>.yaml
```

Convert each tenant into its own file and run a process for each:

```sh
pqproxy config migrate -in pqproxy.json -tenant acme   -out acme.yaml
pqproxy config migrate -in pqproxy.json -tenant globex -out globex.yaml
```

A tenant without a `name` is called `tenant-1`, `tenant-2` and so on.

### What the converter produces

From a 0.2 tenant with an edge route, guard routes and a key folder, it
writes (this is the pinned output for the `gateway` example in
`cmd/pqproxy/testdata/migrate/`):

```yaml
version: 2
admin: :9901
drain_delay: 10s
listen: :8443
tls:
  policy: pq-only
  certificates:
    - hosts: [login.acme.example, api.acme.example, hr.acme.example]
      cert: /tls/tls.crt
      key: /tls/tls.key
signer:
  local:
    dir: /pq-keys
idps:
  - name: migrated-1
    countersigned_by:
      keys_dir: /pq-keys
routes:
  - name: route-1
    role: edge
    match: {host: login.acme.example}
    upstreams: [http://keycloak-0.keycloak:8080, http://keycloak-1.keycloak:8080]
    idp: migrated-1
    health_path: /health/ready
  - name: route-2
    role: guard
    front: inline
    match: {host: api.acme.example}
    mode: enforce
    upstreams: [http://orders-api-a:9100, http://orders-api-b:9100]
  # ... route-3 and route-4 the same way
```

The rules it follows:

| 0.2 | Version 2 |
| --- | --- |
| `listen`, `admin`, `drain_delay`, `reload_interval`, `tunnels` | Kept as they are |
| Tenant `cert`, `key`, `hosts`, top-level `tls_policy` | `tls.certificates[0]` and `tls.policy` |
| Tenant `keys` folder | `signer.local.dir` (if any route signs) and one IdP entry `migrated-1` with `countersigned_by.keys_dir` |
| Routes | `route-1`, `route-2`, ... with `match.host` and `match.path_prefix` |
| Edge routes | `idp: migrated-1`; `token_paths`, `wrap`, `max_ttl`, `form_ttl` kept |
| Guard routes | `front: inline` and an explicit `mode`. 0.2 guards enforced by default, so a guard with no mode becomes `mode: enforce` |
| Egress routes | `egress_ttl` kept |

### Tidy up after converting

The converter prints these as notes. Do them before you go live:

1. **Rename `migrated-1`** to the IdP's real name (for example `corp`) in
   `idps`, in every edge route's `idp`, and add its `issuers`. The name
   shows up in logs, metrics, policy rules and the evidence report.
2. **Split edges and guards** if one process both signs and checks. A
   guard should never hold private keys. Give guards the public keys only:
   `pqproxy keys export-public -dir keys -out pub`, then point
   `countersigned_by.keys_dir` at `pub`. `pqproxy check` warns
   (`private-keys-in-trust`) until you do.
3. **Move guard modes into policy rules** when you add more IdPs. A
   route-level `mode` is a rule placed first, so it wins over
   `policy.rules`.
4. **Check the key folder loads** in 0.3: `pqproxy keys verify -dir keys`.
   If it does not, create a new key with `pqproxy keys generate -dir keys`
   and give guards the new public key before edges sign with it.

Run `pqproxy check -config pqproxy.yaml` until "Problems that stop it from
starting" is empty.

## Step 2: upgrade without blocking logins

0.3 guards do not accept 0.2 countersignatures. A value that starts with
`pqv1.` is refused with reason `malformed`, and the guard logs "this is a
pqproxy 0.2 countersignature; upgrade the edge". So between upgrading a
guard and upgrading its edge, logins signed by the old edge fail the check.

Do the switch in monitor mode, so those requests pass and are counted:

```mermaid
flowchart LR
  A["Guards to monitor"] --> B["Upgrade guards"]
  B --> C["Upgrade edges and egress"]
  C --> D["malformed count back to 0"]
  D --> E["pqproxy enforce, route by route"]
```

1. **Switch enforcing guard routes to monitor** in the converted file
   (`mode: monitor`), or after the switch with
   `pqproxy monitor -config pqproxy.yaml -route route-2`.
2. **Upgrade the guards** to 0.3 with the converted config. They accept
   the new format at once.
3. **Upgrade the edges and egress.** They start sending version 2
   countersignatures.
4. **Watch** until no more 0.2 values arrive:

   ```sh
   pqproxy coverage -admin http://guard-1:9090,http://guard-2:9090 -window 1h
   ```

   Or in Prometheus:
   `sum(rate(pqproxy_decisions_total{reason="malformed"}[5m]))`.
5. **Enforce again**, one route at a time:

   ```sh
   pqproxy enforce -config pqproxy.yaml -route route-2
   ```

   It refuses if the guards still saw requests without a valid signature
   in the last 24 hours, or fewer than 2 guards run.

Tokens an old edge countersigned stop verifying once guards are on 0.3.
They pass in monitor mode; clients get fresh ones at their next login or
token refresh (edge `max_ttl` is 1 h by default).

## Step 3: update scripts and tooling

| Old | New |
| --- | --- |
| `pqkeygen -keys DIR` | `pqproxy keys generate -dir DIR` |
| `pqkeygen -keys DIR -alg ML-DSA-87` | `pqproxy keys generate -dir DIR -alg ML-DSA-87` (later keys: `pqproxy keys rotate --stage -dir DIR -alg ML-DSA-87`) |
| `pqkeygen -keys DIR -public OUT` | `pqproxy keys export-public -dir DIR -out OUT` |
| `pqkeygen -tls DIR` | `pqproxy keys generate -dir keys -tls DIR` |
| `curl http://127.0.0.1:9901/debug/vars` | `curl http://127.0.0.1:9090/metrics` |
| `pqproxy init -idp ... -app ...` | `pqproxy init edge -dir pq-edge -idp-url URL` and `pqproxy init guard -dir pq-guard -gateway GATEWAY -trust pq-edge/trust-bundle` |

Single-route container mode (`pqproxy run -role ... -upstream ...`) still
reads `PQPROXY_<FLAG>` environment variables; a flag on the command line
wins over the variable.

## If something goes wrong

| Symptom | Fix |
| --- | --- |
| `pqproxy run` stops and says "the version is missing" | The file is still 0.2. Run `pqproxy config migrate -in old.json -out pqproxy.yaml` |
| `config migrate` exits 2 with "one tenant per process" | Add `-tenant NAME`, once per tenant |
| `config migrate` says "this pqproxy 0.2 config was already invalid" | Fix the 0.2 file first; the message says what 0.2 itself would have refused |
| Denies with reason `malformed` right after upgrading guards | An edge or egress still runs 0.2. Switch the rule to monitor (`pqproxy monitor -config pqproxy.yaml -route NAME`) and upgrade the edge |
| Denies with reason `unknown_kid` | The guard does not trust the edge's key for this IdP. Check that `countersigned_by` on the guard points at the edge's public keys or key set; see [Troubleshooting](/docs/operations/troubleshooting/) |
| Old dashboards are empty | Metrics moved from `/debug/vars` to `/metrics` with new names; see the [metrics reference](/docs/reference/metrics/) |
