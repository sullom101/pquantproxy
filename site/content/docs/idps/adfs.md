---
title: "AD FS"
weight: 50
---

**Status: not yet verified against a real server.** The SAML form handling is tested
with AD FS-shaped sample responses in unit tests, but no test runs against
a real AD FS server. Roll it out in monitor mode first.

Active Directory Federation Services (AD FS) issues SAML 2.0 responses,
WS-Federation responses and OAuth/OIDC tokens, all signed with classical
keys. Use the countersignature path. You run AD FS yourself, so the edge
can sit directly in front of it.

## How it fits

```mermaid
flowchart LR
  B[Browser] -- "post-quantum TLS" --> E["pquantproxy edge<br/>sts.example.com"]
  E -- "https" --> F[AD FS servers]
  B -- "form post" --> G[pquantproxy guard] --> SP[App: SAML or WS-Fed SP]
```

Put the edge where clients reach the federation service name (for example
`sts.example.com`): in front of the AD FS farm, or in front of the Web
Application Proxy if you use one. Keep the default `preserve_host: true` so
AD FS sees its own federation service name.

## What the edge does

| Protocol | Where AD FS answers | What the edge adds |
| --- | --- | --- |
| SAML 2.0 (POST binding) | An auto-submit HTML page with `SAMLResponse` | A `PQCountersig` field after `SAMLResponse` |
| WS-Federation | An auto-submit HTML page with `wresult` | A `PQCountersig` field after `wresult` |
| OAuth / OIDC | JSON from the token endpoint | A wrapped access token and `pq_id_token_countersig` |

The edge finds SAML and WS-Federation fields in every `text/html` response
(`form_fields`, default `SAMLResponse` and `wresult`). Form
countersignatures live for `form_ttl` (default 5 minutes).

## Edge config

The AD FS token endpoint is `/adfs/oauth2/token`, which is not in the
default list. Add it:

```sh
curl -s https://sts.example.com/adfs/.well-known/openid-configuration | jq -r .token_endpoint
```

```yaml
version: 2
listen: :443
tls: {certificates: [{hosts: [sts.example.com], cert: tls/sts.pem, key: tls/sts-key.pem}]}
signer:
  type: vault-kv
  vault:
    address: https://vault.internal:8200
    auth: {method: approle, role_id: pquantproxy-edge, secret_id_file: /run/secrets/vault-secret-id}
    kv: {mount: secret, path: pquantproxy/adfs-edge}
keyset:
  publish:
    root: {dir: root}
idps:
  - name: adfs
    issuers: ["https://sts.example.com/adfs"]
    saml_entity_ids: ["http://sts.example.com/adfs/services/trust"]
routes:
  - name: adfs
    role: edge
    idp: adfs
    match: {host: sts.example.com}
    upstreams: ["https://adfs1.internal", "https://adfs2.internal"]
    upstream_ca: tls/internal-ca.pem
    token_paths: [/adfs/oauth2/token]
```

Copy the SAML entity ID and the OIDC issuer from your AD FS federation
metadata and discovery document. They differ.

## Guard config

The guard in front of the app checks the form post:

```yaml
idps:
  - name: adfs
    issuers: ["https://sts.example.com/adfs"]
    saml_entity_ids: ["http://sts.example.com/adfs/services/trust"]
    countersigned_by:
      keyset_url: https://sts.example.com/.well-known/pquantproxy/keyset
      roots: [trust/adfs/root.jwk]
policy:
  rules:
    - {name: watch-adfs-wsfed, match: {idp: adfs, protocol: wsfed}, mode: monitor}
    - {name: watch-adfs-saml, match: {idp: adfs, protocol: saml}, mode: monitor}
```

The guard requires a valid `PQCountersig` for the exact `SAMLResponse` or
`wresult` value, removes the extra field, and passes the original form to
the app. Behind NGINX `auth_request`, which sends no request body, see the
[NGINX guide](/docs/gateways/nginx/) for checking forms.

## Known issues

- **SAML artifact binding and redirect binding** are not countersigned.
  Fix: configure the relying party trust to use the POST binding.
- **`multipart/form-data` posts** are not countersigned, so in enforce mode
  the guard blocks them. Fix: use the standard
  `application/x-www-form-urlencoded` POST binding.
- **Large WS-Federation responses.** Guards read form posts up to
  `authz.max_request_body` (default 64KiB) when a gateway forwards them.
  Fix: raise `authz.max_request_body` if your tokens are larger.
- **Certificate errors to AD FS.** The edge checks AD FS's certificate.
  Fix: set `upstream_ca` to the CA that signed it.

See the [IdP overview](/docs/idps/) for the registry and the two paths.
