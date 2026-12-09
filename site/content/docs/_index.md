---
title: "Documentation"
weight: 1
---

pquantproxy adds post-quantum protection to logins across all the identity
providers (IdPs) you run, without changing the IdPs or your apps. An
**edge** runs next to each IdP and adds an ML-DSA **countersignature** to
the tokens and SAML or WS-Federation responses the IdP issues. A **guard**
sits behind your gateway (Envoy, Istio, NGINX, Traefik, Caddy) or in front
of your app on a VM, and checks every login against one **policy**: per IdP,
route, protocol and client, each rule in **monitor** (log only) or
**enforce** (block). An **egress** signs outbound SCIM calls. The edge
publishes its public keys in a key set signed by an offline SLH-DSA root.
Every decision goes to a decision log and to metrics, which
`pquantproxy coverage` and `pquantproxy report` turn into **evidence**.

## Architecture

```mermaid
flowchart LR
  client["Client or browser"]
  edge["pquantproxy edge"]
  idp["IdP<br/>(Keycloak, Entra, Okta, ...)"]
  gw["Gateway<br/>(Envoy, Istio, NGINX, Traefik, Caddy)"]
  guard["pquantproxy guard<br/>(2 or more copies)"]
  app["Your app or API<br/>(unchanged)"]
  log["Decision log + metrics"]

  client -- "1. login over post-quantum TLS" --> edge
  edge -- "same host or pod" --> idp
  idp -. "token or SAML response" .-> edge
  edge -. "token + countersignature" .-> client
  client -- "2. API call with token" --> gw
  gw -- "ext_authz or forward-auth:<br/>may this request pass?" --> guard
  guard -. "allow or deny" .-> gw
  gw -- "allowed requests" --> app
  guard --> log
```

1. The client logs in through the edge. The IdP answers as usual; the edge
   adds a countersignature on the way back. The IdP does not change.
2. The client calls your API. The gateway asks the guard. The guard checks
   the countersignature (or a native ML-DSA token), applies the policy, and
   answers allow or deny. On allow, the app gets the original token, so the
   app does not change either.

On a VM without a gateway, the guard runs inline as a reverse proxy in
front of the app. See [Concepts](/docs/concepts/) for each part in detail.

## Map of the docs

| Section | What is in it |
| --- | --- |
| [Quickstart](/docs/quickstart/) | Run Keycloak, an edge, Envoy, a guard and a test API in 5 minutes |
| [Why now](/docs/why/) | Harvest now, decrypt later; "can signatures wait?"; the CNSA 2.0 timeline |
| [Concepts](/docs/concepts/) | Edge, guard, egress; countersignature and native token; IdP registry; policy; coverage and evidence |
| [Rollout](/docs/rollout/) | Scan, monitor, coverage, enforce per IdP, report; rollback; a checklist |
| [Design choices](/docs/design/) | Behaviour that can surprise you, and why it works that way |
| [Gateways](/docs/gateways/) | Envoy, Istio, Envoy Gateway, NGINX, Traefik, Caddy, standalone VM |
| [IdPs](/docs/idps/) | Keycloak, Entra ID, Okta, Auth0, ADFS, authentik, Authelia, Ping, Cognito, generic OIDC and SAML |
| [Keys](/docs/keys/) | Local, AWS KMS, Vault Transit, Vault KV; rotation; the root ceremony; break-glass |
| [Operations](/docs/operations/) | High availability, failures, metrics and alerts, sizing, troubleshooting |
| [Evidence](/docs/evidence/) | Decision log, `pquantproxy report`, questionnaire mapping |
| [Scan](/docs/scan/) | `pquantproxy scan` and the cryptography bill of materials (CBOM) |
| [Kubernetes](/docs/kubernetes/) | The Helm chart, its values, Istio and Envoy Gateway wiring |
| [Security](/docs/security/) | Threat model, cryptography, verifying a release, reporting a vulnerability, FIPS |
| [Reference](/docs/reference/) | Config, CLI, metrics, wire formats, headers, reason codes |
| [FAQ](/docs/faq/) | Token size, latency, hosted IdPs, lattice doubts |
| [Roadmap](/docs/roadmap/) | What pquantproxy does not do, and what is planned |
| [Glossary](/docs/glossary/) | Every term these docs use |

## What is tested

The integration suite runs real Keycloak (OIDC and SAML), authentik,
Authelia, Envoy, NGINX, Traefik, Vault and OpenBao in containers, plus a
demo IdP that signs native ML-DSA tokens. A nightly Kubernetes test sends
tokens through Istio and Envoy Gateway. Okta and Auth0 are tested against
simulations of their APIs, because they have no self-hosted version. Entra
ID, AD FS, Ping and Cognito are not yet verified against the real services.
Each IdP and key store page states which applies.
