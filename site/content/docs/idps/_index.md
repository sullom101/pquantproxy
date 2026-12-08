---
title: "Identity providers"
weight: 50
---

pquantproxy works with your identity provider (IdP) as it is. You don't change
the IdP or your apps. This section explains how an IdP is described to
pquantproxy, the two ways a login can carry a post-quantum signature, and what
to set up for each IdP we know about.

## The IdP registry

Every pquantproxy config has an `idps:` list, one entry per IdP you run. Policy
rules, the decision log, metrics and the evidence report all use the
entry's `name`.

```yaml
idps:
  - name: corp                                   # used in rules, logs and metrics
    issuers: ["https://login.example.com/realms/corp"]   # JWT iss values
    saml_entity_ids: ["https://login.example.com/realms/corp"]  # SAML <Issuer> values
    countersigned_by:                            # a pquantproxy edge signs for this IdP
      keyset_url: https://login.example.com/.well-known/pquantproxy/keyset
      roots: [trust/corp/root.jwk]
```

| Field | What it does |
| --- | --- |
| `name` | Short name used in `policy.rules[].match.idp`, logs and metrics. |
| `issuers` | JWT `iss` values this IdP uses. The guard uses them to tell IdPs apart. |
| `saml_entity_ids` | SAML `<Issuer>` values this IdP uses. |

**Set `issuers` (and `saml_entity_ids` for SAML) on every IdP you want to
enforce.** A token with a valid countersignature names its IdP. A token
without one, such as a forged token, is matched to an IdP only by these
values; if none match, it counts as IdP `unknown`, and a rule for your IdP
never blocks it. `pquantproxy check`, `pquantproxy enforce` and the report
warn when they are missing.
| `countersigned_by` | A pquantproxy edge signs for this IdP. Guards get the edge's public keys from `keyset_url` plus pinned `roots`, or from `keys_dir`. |
| `native` | The IdP signs ML-DSA tokens itself (RFC 9964). Needs `issuers` and `native.audiences`. |

An entry may have both `countersigned_by` and `native`. On a process with a
guard route, every entry needs at least one of them; `pquantproxy check` tells
you if one is missing. An edge-only process does not need them. See the
[configuration reference](/docs/reference/config/) for every field.

You rarely write a guard's entry by hand. `pquantproxy init edge` writes a
trust bundle (`trust-bundle/idp.json`) with the right entry, and
`pquantproxy init guard -trust <folder>` copies it in.

## Two ways to get a post-quantum signature

```mermaid
flowchart LR
  subgraph C["Countersignature path (any IdP)"]
    A1[Client] --> E[pquantproxy edge] --> I1[IdP]
    E -. "countersigned token or SAML form" .-> A1
  end
  subgraph N["Native token path (IdP signs ML-DSA)"]
    A2[Client] --> I2[IdP that signs ML-DSA]
  end
  A1 --> G[pquantproxy guard] --> App[App or API]
  A2 --> G
```

**Countersignature path.** An edge sits in front of the IdP. When the IdP
answers a token request, the edge adds an ML-DSA countersignature to the
access token and ID token. When the IdP returns a login page with a SAML
or WS-Federation form, the edge adds a `PQCountersig` field next to it.
The guard checks the countersignature. This works with any IdP whose
responses pass through the edge.

**Native token path.** The IdP signs its access tokens with ML-DSA itself.
No edge is needed. The guard fetches the IdP's JWKS (from `native.jwks_url`,
or by OIDC discovery of the first issuer) and checks the token's
signature, issuer, audience and expiry. This only works for bearer tokens
(OAuth and OIDC). SAML responses always need the countersignature path.

```yaml
idps:
  - name: demo-native
    issuers: ["https://demo-idp-native:9000"]
    native:
      jwks_url: https://demo-idp-native:9000/jwks.json   # optional: found by discovery otherwise
      audiences: [orders-api]                            # required
      cache_dir: /var/lib/pquantproxy                        # keep the last good JWKS for restarts
```

Native accepts ML-DSA-65 and ML-DSA-87 by default (`native.algorithms`).
The JWKS must be fetched over https (plain http only to localhost).

## Token endpoint paths

The edge countersigns a token response only when all of these hold:

- the request path is listed in the route's `token_paths`,
- the IdP answered 200,
- the response has `Content-Type: application/json` and is at most 1 MiB.

A request path matches an entry when it equals it or ends with it at a
`/` boundary, so `/protocol/openid-connect/token` also covers Keycloak's
`/realms/<realm>/protocol/openid-connect/token`, and `/oauth2/v2.0/token`
covers Entra's `/<tenant>/oauth2/v2.0/token`. When `token_paths` is not
set, the edge uses this list:

```text
/oauth/token
/oauth2/token
/token
/oauth2/v1/token
/oauth2/default/v1/token
/oauth2/v2.0/token
/protocol/openid-connect/token
```

Many IdPs put a realm, tenant or app name in front of these, so the
default list often does not match. Always set `token_paths` to the full
path of your IdP's token endpoint. Read it from the discovery document:

```sh
curl -s https://login.example.com/realms/corp/.well-known/openid-configuration | jq -r .token_endpoint
```

```yaml
routes:
  - name: login
    role: edge
    idp: corp
    token_paths: [/realms/corp/protocol/openid-connect/token]
    upstreams: ["http://127.0.0.1:8080"]
```

SAML and WS-Federation forms do not need a path. The edge looks in every
`text/html` response for the fields in `form_fields` (default
`SAMLResponse` and `wresult`).

## Which IdPs are tested

| IdP | Path | Status |
| --- | --- | --- |
| [Keycloak](/docs/idps/keycloak/) | countersignature (OIDC and SAML) | Tested in CI against the real software |
| [authentik](/docs/idps/authentik/) | countersignature (OIDC and SAML), or native when it signs ML-DSA | Tested in CI against the real software |
| [Authelia](/docs/idps/authelia/) | countersignature, or native when it signs ML-DSA | Tested in CI against the real software |
| Demo native ML-DSA IdP (`demo-idp`) | native | Tested in CI |
| [Okta](/docs/idps/okta/) | countersignature | Tested in CI against a simulation of Okta's API |
| [Auth0](/docs/idps/auth0/) | countersignature | Tested in CI against a simulation of Auth0's API |
| [Microsoft Entra ID](/docs/idps/entra-id/) | countersignature | Not yet verified against the real service |
| [AD FS](/docs/idps/adfs/) | countersignature (SAML, WS-Federation, OAuth) | Not yet verified against a real server; SAML handling tested with AD FS-shaped responses |
| [Ping Identity](/docs/idps/ping/) | countersignature | Not yet verified against the real service |
| [Amazon Cognito](/docs/idps/cognito/) | countersignature | Not yet verified against the real service |
| [Social login (Google, Facebook, Apple)](/docs/idps/social-login/) | countersignature, best through one of the IdPs above | Not yet verified against the real services |
| [Any other OIDC or SAML IdP](/docs/idps/generic/) | countersignature, or native | Depends on the IdP; verify in monitor mode |

"Tested in CI against the real software" means the integration stack in
`deploy/compose/integration` starts that IdP in a container and runs real
token requests or logins through the edge and a guard on every change.
"Simulation" means a test server that copies the vendor's token path,
request format, issuer and claims; it is used for hosted IdPs that offer no
self-hosted version. "Not yet verified" means the setup follows from how
pquantproxy works and the IdP's published endpoints, but no test runs
against that IdP yet. For those, run in monitor mode until the decision log
shows every login as `valid`.

## Hosted IdPs: where the edge can run

The edge must sit on the path of the IdP's token responses and login
pages. For an IdP you run yourself, put the edge on the same host or pod.
For a hosted IdP (Entra ID, Okta, Auth0, Ping, Cognito) you don't control
that host, so the edge has to be a reverse proxy in front of the IdP's
endpoints, on a host name you control. Clients must send their token
requests and browser logins to that host name, not to the vendor's.

Whether a hosted IdP accepts traffic forwarded this way depends on the
vendor (custom domain support, Host header, IP allowlists, bot
protection), and has not yet been verified with a real hosted tenant. Try it in monitor mode
first: requests that miss the edge show up as `missing` in the decision
log and in `pquantproxy coverage` before anything is blocked.

## Known issues

- **Unlisted token paths.** A token endpoint whose path doesn't end with an
  entry in `token_paths` is passed through without a countersignature. Fix:
  add the path from the discovery document to `token_paths`.
- **Hosted IdPs may change paths or response shapes.** A change shows up
  as `missing` in monitor mode before it breaks enforcement. Fix: watch
  `pquantproxy_decisions_total{decision="monitor_pass"}` and keep new IdP
  routes in monitor until coverage is complete.
- **SAML artifact binding, redirect binding and `multipart/form-data`
  posts are not countersigned.** Only the browser POST binding is, and in
  enforce mode the guard blocks a SAML field that arrives any other way.
  Fix: switch the SP connection to the POST binding.
- **Wrapped access tokens are several kilobytes larger.** Some load
  balancers refuse large headers. Fix: run
  `pquantproxy check -config pquantproxy.yaml -gateway-limit 8k` to see whether
  your limit is enough, then raise it; or set `wrap: false` on the edge
  route so the token stays unchanged and clients send the countersignature
  in a separate `PQ-Countersig` header.
- **Native tokens without `aud`, `exp` or `kid` are refused.** Fix: make
  the IdP include them, or use the countersignature path.
