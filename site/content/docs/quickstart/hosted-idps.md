---
title: "Demo: Okta and Auth0"
weight: 10
---

This demo is for engineers who run apps behind Okta, Auth0 or a similar
hosted identity provider (IdP). In about ten minutes it shows three
things:

1. **The problem today.** Your apps trust a token because the IdP signed it
   with RSA. Whoever breaks that RSA key can sign tokens your apps accept.
2. **The fix, without breaking anything.** pquantproxy adds a post-quantum
   countersignature to every token. You change the token URL in your
   clients, not your IdP and not your apps. In monitor mode, traffic that has
   not moved yet keeps working.
3. **Time to migrate.** You switch each IdP to enforce only when its traffic
   is ready. One team can enforce today while another keeps moving.

## Run it

You need Docker or Podman. From the repository root:

```bash {data-test="hosted-idps"}
docker compose -f deploy/compose/hosted-idps/compose.yaml run --build --rm client
```

To remove it:

```bash {data-test="hosted-idps"}
docker compose -f deploy/compose/hosted-idps/compose.yaml down -v
```

`make integration` runs these two commands exactly as written here, so
this page stays correct.

## What runs

```mermaid
flowchart LR
  subgraph Clients
    C[client: hostedwalk]
  end
  C -- token request --> EO[edge okta-pq.test]
  C -- token request --> EA[edge auth0-pq.test]
  EO -- forwards --> O[Okta-style tenant\ncorp.okta.test]
  EA -- forwards --> A[Auth0-style tenant\ncorp.auth0.test]
  C -- API call + token --> G[guard] --> API[orders API]
  G -. fetches signed key sets .-> EO & EA
```

| Part | What it does |
|---|---|
| Okta-style tenant | Answers like Okta's `default` authorization server: `/oauth2/default/v1/token`, Basic auth, `scp` and `cid` claims, issuer `https://<host>/oauth2/default`, and an IdP-initiated SAML login. |
| Auth0-style tenant | Answers like Auth0: `/oauth/token` with a JSON body and an `audience`, `gty` and `permissions` claims, and an issuer that ends with `/`. |
| Two edges | One in front of each IdP, on its own host name. Each forwards to the IdP with the IdP's own Host header (`preserve_host: false`) over HTTPS, and countersigns what comes back with ML-DSA-65. |
| Guard | In front of the orders API. It checks the countersignature from either edge. Both IdPs start in monitor mode. |

The two tenants are simulators (`test/hostedidp/sim`). They match the
endpoints, request formats, issuer forms and claims of Okta and Auth0, and
they sign with RSA as both do today. To run the same walkthrough against
your own developer tenants, see [Real tenants](#real-tenants).

## What you will see

**Part 1: today.** The client gets a token straight from the Okta-style
IdP: `alg RS256`. Then it plays an attacker who has broken the IdP's RSA key
(the simulator hands the key over). The attacker signs a token that says
`sub=admin`. Checked against the IdP's published keys, it is valid. An app
cannot tell it from a real token.

This is the "harvest now, forge later" risk. A quantum computer that breaks
RSA does not exist yet, but traffic, tokens and signed documents recorded
today can be attacked later, and moving every app off RSA takes years.

**Part 2: monitor mode.** The client changes one setting: its token URL
points at the edge instead of the IdP. The same IdP issues the token; the
edge adds the countersignature. Through the guard:

| Request | Result |
|---|---|
| Okta token through the edge | 200, countersignature checked |
| Auth0 token through the edge | 200, countersignature checked |
| Legacy client, token straight from the IdP | 200, logged with reason `missing` |
| The forged admin token | 200, logged with reason `missing` |
| SAML login through the Okta edge | 200, countersignature checked |

Nothing breaks. `pquantproxy coverage` shows how much traffic already
carries the countersignature, per route.

**Part 3: enforce one IdP.** `pquantproxy enforce -idp okta-staff` refuses
at first: unsigned requests still reach the app. That check is what stops
you blocking real users. In production you move the legacy clients to the
edge and wait for 100 percent coverage. The demo uses `-force`, because its
leftover unsigned request is the forged token, sent on purpose.

The guard reloads the change without a restart:

| Request | Result |
|---|---|
| The forged admin token | 401, reason `missing` |
| Legacy Okta client | 401, reason `missing` |
| Okta token through the edge | 200 |
| Legacy Auth0 client | 200, still monitor: that team moves at its own pace |

The walkthrough ends with `pquantproxy report`, the evidence for an auditor.

## Why this gives you time

- **The protection does not wait for your IdP.** Okta and Auth0 sign with
  RSA today. The countersignature uses ML-DSA-65 now, and you keep it until
  your IdP signs with a post-quantum algorithm itself.
- **The protection does not wait for your apps.** The guard checks the
  countersignature and passes the original token on, so apps keep their
  RSA-checking libraries until you replace them.
- **You choose when to enforce.** Monitor mode shows every client that has
  not moved, by IdP and route, without blocking it. Enforce one IdP or one
  route at a time, and go back to monitor with one command.

## Real tenants

To run the walkthrough against a real Okta and Auth0 developer tenant:

1. In Okta, make an API Services app (client credentials) and add a custom
   scope to the `default` authorization server.
2. In Auth0, make a Machine to Machine app authorized for an API.
3. Copy `deploy/compose/hosted-idps/real-tenants.env.example` to
   `real-tenants.env` in the same folder (git ignores it) and fill it in.
4. Run `make hosted-idps-real`.

The edges then forward to your tenants over the internet. The SAML step
runs only against the simulator. The forged token is signed with a fresh
RSA key instead of the tenant's: the guard refuses both kinds for the same
reason. Use developer tenants and test apps only, never production
credentials.

See also: [Okta](/docs/idps/okta/), [Auth0](/docs/idps/auth0/),
[rollout](/docs/rollout/).
