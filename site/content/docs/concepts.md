---
title: "Concepts"
weight: 4
---

This page explains the parts of pquantproxy and how a login moves through
them. The words in **bold** are used the same way everywhere in these docs;
the [glossary](/docs/glossary/) has short definitions.

## Roles: edge, guard, egress

One `pquantproxy` binary plays one or more roles. Each route in the config says
which role it plays (`routes[].role`).

| Role | Where it runs | What it does to traffic |
| --- | --- | --- |
| **edge** | Inline, in front of an IdP, on the same host or pod | Passes logins to the IdP unchanged. On the way back, adds a countersignature to token responses and to SAML and WS-Federation POST forms. Publishes the signed key set. |
| **guard** | Behind a gateway (ext_authz gRPC or HTTP forward-auth), or inline as a reverse proxy | Checks each request for a valid post-quantum signature, applies the policy, allows or denies, and logs the decision. |
| **egress** | Inline, beside a program that calls out (SCIM jobs, backend clients) | Adds a countersignature to the program's outbound bearer tokens and dials the far side over post-quantum TLS. |

pquantproxy also has **tunnels** (`tunnels:`) that carry LDAP, RADIUS or
Kerberos over post-quantum TLS. Tunnels add no signatures. Each tunnel
holds at most `max_connections` (default 1024) and closes a connection
that has been silent for `idle_timeout` (default 1h).

```mermaid
flowchart LR
  subgraph idpside["Next to the IdP"]
    edge["edge"] --> idp["IdP"]
  end
  subgraph appside["In front of your APIs"]
    gw["gateway"] --> guard["guard"]
    gw --> app["app"]
  end
  subgraph clientside["Beside an outbound client"]
    job["SCIM job"] --> egress["egress"]
  end
  user["client"] -- login --> edge
  user -- API call --> gw
  egress -- "post-quantum TLS" --> gw
```

### Guard front doors

A guard route has a `front`:

- `authz`: a gateway asks the guard whether a request may pass. Envoy and
  Istio use the ext_authz v3 gRPC server (`authz.grpc_listen`). NGINX
  `auth_request`, Traefik `ForwardAuth` and Caddy `forward_auth` use the
  HTTP server (`authz.http_listen`, `GET` or `POST /authz`).
- `inline`: pquantproxy is the reverse proxy in front of the app (`listen`,
  `tls`, `routes[].upstreams`). Use it on VMs without a gateway.

On allow, the guard removes the countersignature, gives the app the
original token, and sets `PQ-Verified-By` and `PQ-IdP` for the app. It
always removes inbound copies of its own `PQ-*` headers first, so a client
can't spoof them. See [gateways](/docs/gateways/) for each one.

## Countersignature or native token

A guard accepts two kinds of post-quantum signature. The policy's `accept`
list says which kinds count (default: both).

| | Countersignature | Native token |
| --- | --- | --- |
| Who signs | The pquantproxy edge (or egress), with ML-DSA-65 by default | The IdP itself, with ML-DSA (RFC 9964) |
| Needs an edge? | Yes | No |
| What changes at the IdP | Nothing | The IdP must support ML-DSA signing |
| How it travels | `PQ-Countersig` header, a `PQCountersig` form field, or a wrapped bearer token `pqw2.<base64url(token)>.<signature>` | The token itself |
| What the guard trusts | The edge's key set, signed by a pinned SLH-DSA root, or a folder of public keys | The IdP's JWKS (`AKP` keys), found through OIDC discovery |
| Policy kind name | `countersig` | `native` |

A **countersignature** is bound to the exact token by its SHA-384 hash, to
one use (`access_token`, `id_token`, `saml`, `wsfed` or `scim`), to one IdP
and to a short lifetime (`max_ttl`, default 1h; `form_ttl` for SAML forms,
default 5m). It can't be moved to another token. The edge only
countersigns responses it got from the IdP itself, never a token a client
sends it.

A **native token** needs no edge: when your IdP starts signing ML-DSA
tokens, add `native:` to its registry entry and the guard accepts them side
by side with countersignatures. Wire details are in
[Cryptography](/docs/security/crypto/).

## The IdP registry

Every guard has an `idps:` list: one entry per IdP you run. Policy rules,
logs, metrics and reports refer to IdPs by these names.

```yaml
idps:
  - name: okta-staff
    issuers: ["https://corp.okta.com/oauth2/default"]
    countersigned_by:
      keyset_url: https://edge-okta.internal/.well-known/pquantproxy/keyset
      roots: [trust/okta-root.pub]
  - name: partner-saml
    saml_entity_ids: ["https://idp.partner.example/saml"]
    countersigned_by:
      keys_dir: trust/partner-keys
```

An IdP needs `countersigned_by`, `native`, or both. The guard finds the IdP
of a request in this order:

1. A valid countersignature: the IdP named inside it (signed).
2. A valid native token: the IdP whose `issuers` contains the token's `iss`
   and whose JWKS verified it.
3. No valid signature: the unverified `iss` (JWT) or SAML `<Issuer>`,
   mapped through the registry; otherwise `unknown`.

Step 3 is safe only because your app still checks the IdP's own classical
signature and issuer. Give each IdP its own issuers: `pquantproxy check` warns
when a monitor rule and an enforce rule target IdPs that share an issuer.

## Policy

The policy decides what happens to a request without a valid post-quantum
signature. Each rule has a **mode**:

| Mode | Valid signature of an accepted kind | No signature, or an invalid one |
| --- | --- | --- |
| `enforce` | allow | deny (usually 401; see [reason codes](/docs/reference/reason-codes/)) |
| `monitor` | allow | pass, logged as `monitor_pass` |
| `off` | not checked (`policy_off`); passes | not checked; passes |

A valid signature of a kind the rule doesn't accept counts as
`alg_not_allowed`.

### Rule order

The guard checks rules in this order, and **the first match wins**
(`internal/policy/engine.go`):

1. One rule per guard route that sets `mode:`, in route order (named
   `route:<name>`).
2. `policy.rules`, in the order written.
3. `policy.default` (named `default`).

If nothing matches at all, the guard enforces, so a gap in the rules never
lets a request through. Empty match fields match anything.

```mermaid
flowchart TD
  req["Request: route, IdP, protocol, client, host, path"] --> r1{"Route has mode?"}
  r1 -- yes --> use1["Use the route's mode"]
  r1 -- no --> r2{"A policy rule matches?<br/>(checked top to bottom)"}
  r2 -- "first match" --> use2["Use that rule's mode"]
  r2 -- none --> use3["Use policy.default"]
```

```yaml
policy:
  default: { mode: monitor, accept: [countersig, native] }
  rules:
    - name: enforce-staff
      match: { idp: okta-staff }
      mode: enforce
    - name: watch-partner-saml
      match: { idp: partner-saml, protocol: saml }
      mode: monitor
    - name: scim-everywhere
      match: { protocol: scim }
      mode: enforce
      accept: [countersig]
```

Match fields: `route`, `idp` (a registry name or `unknown`), `protocol`
(`oidc`, `saml`, `wsfed` or `scim`), `client_id`, `path_prefix`, `host`.
A route's `mode` beats every policy rule, so if you set
`mode: monitor` on a route, `pquantproxy enforce -idp` can't override it there
(the command prints a note when this happens).

Policy changes apply on reload (every `reload_interval`, default 30s, or at
once on `SIGHUP`) without a restart. A bad config is refused and the old
one keeps running. Every change is written to the decision log as a
`policy_change` line. Full field list: [config reference](/docs/reference/config/).

## Coverage and evidence

Every decision has an **outcome** (`allow`, `deny`, `monitor_pass`, `off`)
and a **reason** (`ok_countersig`, `ok_native`, `missing`, `expired`, and
so on; see [reason codes](/docs/reference/reason-codes/)).

- **Coverage** is live. Each guard serves `/coverage` on its admin port:
  counts for the last hour, the last 24 hours and since start, per IdP,
  route and protocol. Coverage = requests allowed with a valid post-quantum
  signature, divided by all checked requests (everything except `off`).
  `pquantproxy coverage -admin http://guard-1:9090,http://guard-2:9090` merges
  guards and says, per route, whether it is ready to enforce: no monitor
  passes in the window and at least 100 checked requests (`-min`).
- **Evidence** is the long-term record. The decision log is JSON lines, one
  per decision, policy change and key set loaded. It never holds tokens;
  subjects appear only as HMAC values when you set a subject key.
  `pquantproxy report` reads the logs and the config and writes a dated report
  in Markdown, HTML or JSON: coverage per IdP, enforcement history,
  remaining classical paths, the cryptography inventory, key rotation, and
  a questionnaire mapping.

Restarting a guard resets its live coverage counts; the decision log keeps
the history. See [decision log](/docs/evidence/decision-log/) and
[report](/docs/evidence/report/).
