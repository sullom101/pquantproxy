---
title: "Auth0"
weight: 40
---

**Status: tested against a simulator in CI; real tenants opt-in.**
`make integration` runs the [Okta and Auth0 demo](/docs/quickstart/hosted-idps/)
against a simulated Auth0 tenant that uses Auth0's token path, request
format, issuer form and claims, with the edge config shown below. No CI
test runs against Auth0 itself. You can run the same walkthrough against
your own developer tenant (see the demo page). Roll it out in monitor mode
first.

Auth0 signs tokens with classical keys. Use the countersignature path: a
pquantproxy edge countersigns Auth0's token responses, and guards in front of
your APIs check them.

## Where the edge can run

Auth0 is hosted. Run the edge as a reverse proxy on a host name you
control, forwarding to your tenant (`<tenant>.<region>.auth0.com` or your
Auth0 custom domain), and point clients at the edge.

- **Back-channel token requests** (client credentials for machine-to-machine
  apps, code redemption, refresh) work well: set the client's token URL to
  the edge.
- **Browser sign-in and SAML** pass through the edge only if the browser
  stays on a host name that routes through it for the whole login. Auth0
  supports custom domains; whether you can run your own reverse proxy
  behind one depends on your Auth0 plan and setup. Check Auth0's custom
  domain documentation first.

## Token path

Auth0's token endpoint is `/oauth/token`, which is in the default list.
Listing it explicitly keeps the config clear:

```sh
curl -s https://corp.eu.auth0.com/.well-known/openid-configuration | jq -r .token_endpoint
```

## Edge config

```yaml
version: 2
listen: :8443
tls: {certificates: [{hosts: [auth-pq.example.com], cert: tls/cert.pem, key: tls/key.pem}]}
signer:
  type: vault-transit
  vault:
    address: https://vault.internal:8200
    auth: {method: kubernetes, role: pquantproxy}
    transit: {key: pquantproxy-edge}
keyset:
  publish:
    root: {dir: root}
idps:
  - name: auth0-customers
    issuers: ["https://corp.eu.auth0.com/"]
routes:
  - name: auth0-login
    role: edge
    idp: auth0-customers
    match: {host: auth-pq.example.com}
    upstreams: ["https://corp.eu.auth0.com"]
    preserve_host: false
    token_paths: [/oauth/token]
```

Auth0 issuers end with a slash. Copy the exact `iss` from a real token.

## Guard config

```yaml
idps:
  - name: auth0-customers
    issuers: ["https://corp.eu.auth0.com/"]
    countersigned_by:
      keyset_url: https://auth-pq.example.com/.well-known/pquantproxy/keyset
      roots: [trust/auth0-customers/root.jwk]
```

## Known issues

- **SPAs and mobile apps that read the access token.** Wrapping changes the
  token. Fix: set `wrap: false` on the edge route and have the client send
  `pq_access_token_countersig` in the `PQ-Countersig` header.
- **Tokens for the Auth0 Management API.** That API is not behind your
  guard and would refuse a wrapped token. Fix: request Management API
  tokens from Auth0 directly, not through the edge.
- **Logins show `missing`.** The client still calls Auth0 directly. Fix:
  point its token URL at the edge.

See the [IdP overview](/docs/idps/) for the registry and the two paths.
