---
title: "Microsoft Entra ID"
weight: 20
---

**Status: not yet verified against the real service.** The setup below follows from how
the edge works and from Entra ID's standard endpoints. No test runs
against Entra ID. Roll it out in monitor mode first.

Entra ID signs tokens and SAML responses with classical keys today. Use the
countersignature path: a pquantproxy edge adds an ML-DSA countersignature to
what Entra ID returns, and guards in front of your apps check it.

## Where the edge can run

Entra ID is hosted by Microsoft, so you cannot put the edge on the IdP's
own host. The edge has to be a reverse proxy on a host name you control,
forwarding to Microsoft's endpoints, and clients must send their requests
to that host name.

```mermaid
flowchart LR
  S[Your service or client] -- "token request" --> E["pquantproxy edge<br/>login-pq.example.com"]
  E -- "https" --> M[login.microsoftonline.com]
  S --> G[pquantproxy guard] --> A[Your API]
```

What this covers well:

- **Back-channel token requests** (client credentials, authorization code
  redemption, refresh). Point the client's token endpoint setting at the
  edge's host name. The client's other settings stay the same.

What it may not cover:

- **Browser sign-in and SAML.** After the first redirect the browser talks
  to Microsoft's host directly, so the SAML auto-submit page does not pass
  through the edge. This only works if the browser stays on a host name
  that routes through the edge for the whole sign-in. Whether that is
  possible depends on your Microsoft product and plan. Check Microsoft's
  custom domain documentation before you plan on it.

## Edge config

Entra ID puts the tenant in the token path
(`/<tenant>/oauth2/v2.0/token`). The default entry `/oauth2/v2.0/token`
matches the end of that path, so no change is needed for v2.0 tokens. For
the v1 endpoint (`/<tenant>/oauth2/token`), the default `/oauth2/token`
matches too. Confirm your path with the discovery document:

```sh
curl -s https://login.microsoftonline.com/<tenant-id>/v2.0/.well-known/openid-configuration | jq -r .token_endpoint
```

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
  - name: entra
    issuers: ["https://login.microsoftonline.com/<tenant-id>/v2.0"]
routes:
  - name: entra-login
    role: edge
    idp: entra
    match: {host: login-pq.example.com}
    upstreams: ["https://login.microsoftonline.com"]
    preserve_host: false          # send Microsoft's host name upstream, not yours
    token_paths: [/<tenant-id>/oauth2/v2.0/token]
```

`preserve_host: false` makes the edge send the upstream's host name, which
is what a hosted IdP expects. The tokens keep Entra ID's own issuer.

## Guard config

```yaml
idps:
  - name: entra
    issuers: ["https://login.microsoftonline.com/<tenant-id>/v2.0"]
    countersigned_by:
      keyset_url: https://login-pq.example.com/.well-known/pquantproxy/keyset
      roots: [trust/entra/root.jwk]
policy:
  rules:
    - {name: watch-entra, match: {idp: entra}, mode: monitor}
```

Check the `iss` value in a real token from your tenant: v1 and v2 endpoints
use different issuers. List every value your apps see.

## Known issues

- **Access tokens your client cannot parse.** Some Microsoft libraries
  read the access token. Wrapping changes it. Fix: set `wrap: false` on the
  edge route; the token stays unchanged and the response gains
  `pq_access_token_countersig`, which the client sends in the
  `PQ-Countersig` header.
- **Tokens for Microsoft Graph and other Microsoft APIs.** Those APIs are
  not behind your guard, and a wrapped token would be refused there. Fix:
  use `wrap: false`, or send only token requests for your own APIs through
  the edge.
- **Logins show `missing` in the decision log.** The request did not pass
  through the edge, or the token path is not listed. Fix: check the
  client's token endpoint setting and `token_paths`.

See the [IdP overview](/docs/idps/) for token paths and the registry.
