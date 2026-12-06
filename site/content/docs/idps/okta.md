---
title: "Okta"
weight: 30
---

**Status: tested against a simulator in CI; real tenants opt-in.**
`make integration` runs the [Okta and Auth0 demo](/docs/quickstart/hosted-idps/)
against a simulated Okta tenant that uses Okta's token path, request
format, issuer form and claims, with the edge config shown below. No CI
test runs against Okta itself. You can run the same walkthrough against
your own developer tenant (see the demo page). Roll it out in monitor mode
first.

Okta signs tokens and SAML responses with classical keys. Use the
countersignature path: a pquantproxy edge countersigns what Okta returns, and
guards in front of your apps check it.

## Where the edge can run

Okta is hosted, so the edge cannot run on Okta's host. Run it as a reverse
proxy on a host name you control that forwards to your Okta org, and make
clients send their requests there.

- **Back-channel token requests** (client credentials, code redemption,
  refresh) work well: point the client's token endpoint at the edge.
- **Browser sign-in and SAML** only pass through the edge if the browser
  stays on a host name that routes through it for the whole sign-in. Okta
  offers custom domains for the org's sign-in pages; whether you can put
  your own reverse proxy behind such a domain depends on your Okta setup.
  Check Okta's custom domain documentation first.

## Token paths

A request path matches when it equals an entry in `token_paths` or ends
with it at a `/` boundary. Okta's token paths depend on the authorization
server:

| Authorization server | Token path | In the default list? |
| --- | --- | --- |
| Org authorization server | `/oauth2/v1/token` | Yes |
| The custom server named `default` | `/oauth2/default/v1/token` | Yes |
| Any other custom server | `/oauth2/<server-id>/v1/token` | No: add it |

Confirm with discovery:

```sh
curl -s https://corp.okta.com/oauth2/default/.well-known/openid-configuration | jq -r .token_endpoint
```

## Edge config

```yaml
version: 2
listen: :8443
tls: {certificates: [{hosts: [login-pq.example.com], cert: tls/cert.pem, key: tls/key.pem}]}
signer:
  type: aws-kms
  aws_kms: {key_id: arn:aws:kms:eu-west-1:111122223333:alias/pquantproxy-edge}
keyset:
  publish:
    root: {dir: root}
idps:
  - name: okta-staff
    issuers: ["https://corp.okta.com/oauth2/default"]
routes:
  - name: okta-login
    role: edge
    idp: okta-staff
    match: {host: login-pq.example.com}
    upstreams: ["https://corp.okta.com"]
    preserve_host: false          # Okta must see its own host name
    token_paths: [/oauth2/default/v1/token]
```

## Guard config

```yaml
idps:
  - name: okta-staff
    issuers: ["https://corp.okta.com/oauth2/default"]
    saml_entity_ids: ["http://www.okta.com/<app-entity-id>"]   # if you use Okta SAML apps
    countersigned_by:
      keyset_url: https://login-pq.example.com/.well-known/pquantproxy/keyset
      roots: [trust/okta-staff/root.jwk]
policy:
  rules:
    - {name: enforce-staff, match: {idp: okta-staff}, mode: monitor}   # switch to enforce later
```

Copy the `iss` and SAML `<Issuer>` values from real tokens and assertions
from your org. Switch to enforce with
`pquantproxy enforce -config pquantproxy.yaml -idp okta-staff` once
`pquantproxy coverage` shows the route is ready.

## Known issues

- **Okta access tokens for the org authorization server** are meant for
  Okta's own APIs. A wrapped token would be refused there. Fix: send only
  token requests for your own APIs through the edge, or set `wrap: false`.
- **Custom authorization servers missing from coverage.** The path is not
  in the default list. Fix: add `/oauth2/<server-id>/v1/token` to
  `token_paths`.
- **Logins show `missing`.** The client still calls Okta directly. Fix:
  point its token endpoint at the edge's host name.

See the [IdP overview](/docs/idps/) for the registry and the two paths.
