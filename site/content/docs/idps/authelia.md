---
title: "Authelia"
weight: 70
---

**Status: tested in CI against the real software.** `make integration`
runs Authelia 4.39 with a client credentials client behind its own edge,
and checks that a guard accepts the countersigned token and refuses the
original. The native token path is tested with pquantproxy's demo native
ML-DSA IdP, because Authelia does not sign ML-DSA tokens yet.

Authelia is self-hosted and acts as an OpenID Connect provider. Like
[authentik](/docs/idps/authentik/), it can use either path:

- **Native token path**, if your Authelia version signs access tokens as
  JWTs with ML-DSA (RFC 9964) and publishes the keys in its JWKS. No edge
  is needed. Check your version's release notes before relying on this.
- **Countersignature path** in every other case: a pquantproxy edge in front of
  Authelia countersigns its token responses.

## Native token path

Authelia can issue opaque access tokens or JWT access tokens, depending on
the client settings. The native path only works with JWT access tokens
signed with ML-DSA. An opaque token has no signature the guard can check;
the guard then requires a countersignature.

```yaml
idps:
  - name: authelia
    issuers: ["https://auth.example.com"]
    native:
      audiences: [orders-api]          # required
      cache_dir: /var/lib/pquantproxy
```

With `jwks_url` empty, the guard finds the JWKS through OIDC discovery of
the first issuer (`<issuer>/.well-known/openid-configuration`, field
`jwks_uri`). The JWKS must be served over https, except on localhost.

## Countersignature path

Run the edge on the same host as Authelia, in front of it. Confirm the
token path with discovery and list it in `token_paths` (an entry matches
when the request path equals it or ends with it at a `/` boundary):

```sh
curl -s https://auth.example.com/.well-known/openid-configuration | jq -r .token_endpoint
```

```yaml
idps:
  - name: authelia
    issuers: ["https://auth.example.com"]
routes:
  - name: authelia
    role: edge
    idp: authelia
    match: {host: auth.example.com}
    upstreams: ["http://127.0.0.1:9091"]
    token_paths: [/api/oidc/token]     # replace with the path discovery returns
```

On the guard, give the entry `countersigned_by` (from the edge's trust
bundle), `native`, or both.

## Authelia as a forward-auth portal

Authelia is often used as a forward-auth portal for NGINX or Traefik,
with session cookies instead of tokens. pquantproxy does not check session
cookies. The guard checks bearer tokens, SAML and WS-Federation form posts,
and SCIM calls. A request with none of these goes to the app without a
decision, and the app's own login check still applies.

## Known issues

- **Opaque access tokens.** They cannot be checked natively. Fix: switch
  the client to JWT access tokens signed with ML-DSA, or use the edge.
- **`audience_mismatch`.** The token's `aud` is not in
  `native.audiences`. Fix: add the audience your API expects, or set the
  audience on the Authelia client.
- **JWKS fetch fails with "must use https".** Fix: serve Authelia over
  https, or set `jwks_url` to an https address.

See the [IdP overview](/docs/idps/) for the registry and the two paths.
