---
title: "pquantproxy"
---

# pquantproxy

**One post-quantum login policy across every identity provider you run, and the evidence to prove it is enforced.**

pquantproxy puts post-quantum signatures on your logins without changing your
identity providers (IdPs) or your apps. An **edge** next to each IdP
countersigns the tokens and SAML responses it issues. A **guard** in front
of your APIs checks them. You decide, per IdP and per route, whether a
login without a post-quantum signature is blocked or only logged.

**[Start the 5-minute quickstart](/docs/quickstart/)**: Keycloak, an edge,
Envoy, a guard and a test API on your laptop with Docker Compose.

## Enforce

APIs behind a pquantproxy guard accept a login (an OIDC or OAuth token, a SAML
or WS-Federation response, or a SCIM call) only if it carries a valid
post-quantum signature. That is either a pquantproxy countersignature from the
edge, or a native ML-DSA token signed by the IdP itself. The guard plugs
into Envoy and Istio (ext_authz), NGINX, Traefik and Caddy (forward-auth),
or runs as a reverse proxy on a plain VM.

## Policy

One policy covers every IdP you run. For example: enforce for your staff
IdP, monitor a partner's SAML, enforce SCIM everywhere. Rules match on IdP,
route, protocol, client, host and path. Start everything in monitor, then
switch one IdP or route at a time with `pquantproxy enforce`. Changes apply
without a restart, and `pquantproxy monitor` undoes them.

## Evidence

Every decision goes to a decision log and to Prometheus metrics.
`pquantproxy coverage` shows live, per IdP and route, how much traffic is
post-quantum signed and whether it is ready to enforce. `pquantproxy report`
turns the decision logs into a dated evidence report for buyers, auditors
and the CNSA 2.0 vendor questionnaire.

## Where to go next

| If you want to | Read |
| --- | --- |
| See it work in 5 minutes | [Quickstart](/docs/quickstart/) |
| Know why this matters now | [Why now](/docs/why/) |
| Understand the parts | [Concepts](/docs/concepts/) |
| Plan a production rollout | [Rollout](/docs/rollout/) |
| Check what it protects and what it doesn't | [Threat model](/docs/security/threat-model/) |
| Get quick answers | [FAQ](/docs/faq/) |

pquantproxy is open source under the Apache-2.0 license. It has not had an
external security audit yet.
