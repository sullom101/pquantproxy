---
title: "Keycloak"
weight: 10
---

**Status: tested in CI.** The integration stack runs Keycloak 26.8.2 behind
a pquantproxy edge and checks OIDC (authorization code with PKCE, client
credentials) and SAML (IdP-initiated POST binding) logins on every change.

Keycloak is the easiest IdP to protect: you run it, so the edge can sit on
the same host or pod, directly in front of it.

## How it fits

```mermaid
flowchart LR
  B[Browser or client] -- "post-quantum TLS" --> E[pquantproxy edge :8443]
  E -- "local hop" --> K[Keycloak :8080]
  B --> G[pquantproxy guard] --> A[App or API]
```

Clients reach Keycloak only through the edge. The edge countersigns token
responses and SAML forms on their way back. Guards in front of your apps
check the countersignatures.

## Keycloak settings

Keycloak must build its URLs (issuer, redirects, form actions) with the
edge's public address, and trust `X-Forwarded-*` headers from it. The CI
stack uses:

```yaml
environment:
  KC_HOSTNAME: https://edge:8443      # the public URL clients use: the edge
  KC_PROXY_HEADERS: xforwarded        # the edge sets X-Forwarded-*
  KC_HTTP_ENABLED: "true"             # the local hop from edge to Keycloak is plain HTTP
```

Make sure Keycloak itself is not reachable from outside. Otherwise clients
can get tokens without countersignatures.

## Edge config

Start from `pquantproxy init edge`:

```sh
pquantproxy init edge -dir pq-edge -idp-url http://127.0.0.1:8080 \
  -idp-name keycloak -idp-host login.example.com \
  -issuer https://login.example.com/realms/corp
```

The default `token_paths` already cover Keycloak: the entry
`/protocol/openid-connect/token` matches the end of every realm's token
path. You can list your realm's path explicitly, as here, to make the
config self-explanatory:

```yaml
version: 2
listen: :8443
tls: {certificates: [{cert: tls/cert.pem, key: tls/key.pem}]}
signer: {type: local, local: {dir: keys}}       # trials; see /docs/keys/ for production
keyset:
  publish:
    root: {dir: root}
idps:
  - name: keycloak
    issuers: ["https://login.example.com/realms/corp"]
    saml_entity_ids: ["https://login.example.com/realms/corp"]
routes:
  - name: login
    role: edge
    idp: keycloak
    match: {host: login.example.com}
    token_paths: [/realms/corp/protocol/openid-connect/token]
    upstreams: ["http://127.0.0.1:8080"]
```

The working CI configs are in the repository:

| File | What it shows |
| --- | --- |
| `deploy/compose/integration/pquantproxy/edge.yaml` | Edge with three routes picked by host name: wrapped tokens, detached countersignatures (`wrap: false`), and a 5-second `max_ttl` |
| `deploy/compose/integration/pquantproxy/edge-vault.yaml` | Second edge whose signing key lives in Vault KV |
| `deploy/compose/integration/pquantproxy/guard-inline.yaml` | Inline guard that trusts both edges by key set and pinned root |
| `deploy/compose/integration/pquantproxy/guard-authz.yaml.tmpl` | Guard behind Envoy, NGINX and Traefik |
| `deploy/compose/integration/keycloak/realm-pquantproxy.json` | Test realm with an OIDC web client, a service client and a SAML SP |

## Guard config

```yaml
idps:
  - name: keycloak
    issuers: ["https://login.example.com/realms/corp"]
    saml_entity_ids: ["https://login.example.com/realms/corp"]
    countersigned_by:
      keyset_url: https://login.example.com/.well-known/pquantproxy/keyset
      roots: [trust/keycloak/root.jwk]
```

`pquantproxy init guard -trust pq-edge/trust-bundle ...` writes this for you.

## What the client sees

- **Access token**: wrapped (it starts with `pqw2.`), unless the route has
  `wrap: false`. Then the token is unchanged and the response gains
  `pq_access_token_countersig`.
- **ID token**: always unchanged. The response gains `pq_id_token_countersig`.
- **SAML**: the auto-submit form gains a `PQCountersig` field right after
  `SAMLResponse`. The assertion is not modified.
- **Userinfo and introspection**: when a client sends a wrapped token back
  to Keycloak through the edge, the edge unwraps it, so Keycloak sees the
  token it issued.

## Known issues

- **Token responses are not countersigned.** A custom `token_paths` list
  replaces the defaults and doesn't cover the realm's path. Fix: add it, for example
  `token_paths: [/realms/corp/protocol/openid-connect/token]`.
- **Issuer or redirects show `http://127.0.0.1:8080`.** Keycloak doesn't
  know its public URL. Fix: set `KC_HOSTNAME` to the edge's public URL and
  `KC_PROXY_HEADERS: xforwarded`.
- **Several realms.** One edge route can list every realm's token path in
  `token_paths`; all of them are then countersigned under one IdP name.
  For separate policy rules per realm, give each realm its own edge route
  (`match: {path_prefix: /realms/<realm>/}`) and its own `idps` entry.
