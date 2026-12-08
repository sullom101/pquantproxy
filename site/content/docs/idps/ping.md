---
title: "Ping Identity"
weight: 80
---

**Status: not yet verified against the real service.** The setup below follows from how
the edge works and from Ping's standard endpoints. No test runs against
any Ping product. Roll it out in monitor mode first.

Ping Identity has two common products, and the edge sits in a different
place for each:

| Product | Who runs it | Where the edge runs |
| --- | --- | --- |
| PingFederate | You | In front of the PingFederate servers, on the same network, like [Keycloak](/docs/idps/keycloak/) |
| PingOne | Ping (hosted) | As a reverse proxy on a host name you control, like [Okta](/docs/idps/okta/) |

Both sign tokens and SAML responses with classical keys, so use the
countersignature path.

## PingFederate

PingFederate's token endpoint is not in the default list. Read it from
discovery and add it to `token_paths`:

```sh
curl -s https://sso.example.com/.well-known/openid-configuration | jq -r .token_endpoint
```

```yaml
idps:
  - name: pingfed
    issuers: ["https://sso.example.com"]
    saml_entity_ids: ["sso.example.com"]          # your SAML entity ID
routes:
  - name: pingfed
    role: edge
    idp: pingfed
    match: {host: sso.example.com}
    upstreams: ["https://pf1.internal:9031", "https://pf2.internal:9031"]
    upstream_ca: tls/internal-ca.pem
    token_paths: [/as/token.oauth2]               # replace with the path discovery returns
```

SAML POST-binding responses are countersigned without extra config: the
edge looks for `SAMLResponse` in every `text/html` response. Keep
PingFederate unreachable except through the edge.

## PingOne

PingOne puts the environment ID in its URLs. Read the token endpoint from
your environment's discovery document and list the full path:

```sh
curl -s https://auth.pingone.eu/<environment-id>/as/.well-known/openid-configuration | jq -r .token_endpoint
```

```yaml
routes:
  - name: pingone
    role: edge
    idp: pingone
    match: {host: login-pq.example.com}
    upstreams: ["https://auth.pingone.eu"]
    preserve_host: false
    token_paths: [/<environment-id>/as/token]     # replace with the path discovery returns
```

As with every hosted IdP, back-channel token requests are easy to route
through the edge: point the client's token endpoint at it. Browser sign-in
and SAML pass through the edge only if the browser stays on a host name
that routes through it. Check Ping's custom domain documentation before you
plan on that.

## Guard config

```yaml
idps:
  - name: pingfed
    issuers: ["https://sso.example.com"]
    saml_entity_ids: ["sso.example.com"]
    countersigned_by:
      keyset_url: https://sso.example.com/.well-known/pquantproxy/keyset
      roots: [trust/pingfed/root.jwk]
```

## Known issues

- **Token responses not countersigned.** The path is not listed. Fix: add
  the exact path from discovery to `token_paths`.
- **Reference (opaque) access tokens.** The edge countersigns them too, but
  a guard can only check them by countersignature, never natively. No fix
  needed; just keep the edge on the path.
- **Logins show `missing`.** The client still talks to Ping directly. Fix:
  point it at the edge.

See the [IdP overview](/docs/idps/) for the registry and the two paths.
