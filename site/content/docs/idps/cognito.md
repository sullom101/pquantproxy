---
title: "Amazon Cognito"
weight: 90
---

**Status: not yet verified against the real service.** The setup below follows from how
the edge works and from Cognito's standard endpoints. No test runs against
Cognito. Roll it out in monitor mode first.

Cognito user pools sign tokens with classical keys. Use the
countersignature path: a pquantproxy edge countersigns Cognito's token
responses, and guards in front of your APIs check them. If you run on AWS,
the edge can sign with an [AWS KMS](/docs/keys/aws-kms/) ML-DSA key.

## Where the edge can run

Cognito is hosted by AWS. Run the edge as a reverse proxy on a host name
you control, forwarding to your user pool's domain, and point clients at
the edge.

- **Back-channel token requests** (client credentials, code redemption,
  refresh) work well: set the client's token URL to the edge.
- **Browser sign-in** through the hosted UI passes through the edge only
  if the browser stays on a host name that routes through it. Cognito
  supports custom domains for the hosted UI; whether you can put your own
  reverse proxy behind one depends on your setup. Check the Cognito
  documentation first.
- **Sign-in through the Cognito API** (for example `InitiateAuth` from an
  SDK) returns tokens from a different AWS endpoint, not from `/oauth2/token`.
  Those tokens do not pass through the edge. Plan for them as `missing` in
  the decision log, or keep those clients in monitor mode.

## Token path

The user pool domain's token endpoint is `/oauth2/token`, which is in the
default list. Listing it keeps the config clear:

```sh
curl -s https://cognito-idp.eu-west-1.amazonaws.com/<user-pool-id>/.well-known/openid-configuration | jq -r .token_endpoint
```

## Edge config

```yaml
version: 2
listen: :8443
tls: {certificates: [{hosts: [auth-pq.example.com], cert: tls/cert.pem, key: tls/key.pem}]}
signer:
  type: aws-kms
  aws_kms:
    key_id: arn:aws:kms:eu-west-1:111122223333:alias/pquantproxy-edge
    fallback_key_id: arn:aws:kms:eu-central-1:111122223333:alias/pquantproxy-edge
keyset:
  publish:
    root: {dir: root}
idps:
  - name: cognito
    issuers: ["https://cognito-idp.eu-west-1.amazonaws.com/<user-pool-id>"]
routes:
  - name: cognito-login
    role: edge
    idp: cognito
    match: {host: auth-pq.example.com}
    upstreams: ["https://<your-domain>.auth.eu-west-1.amazoncognito.com"]
    preserve_host: false
    token_paths: [/oauth2/token]
```

## Guard config

```yaml
idps:
  - name: cognito
    issuers: ["https://cognito-idp.eu-west-1.amazonaws.com/<user-pool-id>"]
    countersigned_by:
      keyset_url: https://auth-pq.example.com/.well-known/pquantproxy/keyset
      roots: [trust/cognito/root.jwk]
```

## Known issues

- **API Gateway or ALB Cognito authorizers in front of your API.** They
  validate the access token themselves and would refuse a wrapped token.
  Fix: set `wrap: false` on the edge route, so the token is unchanged and
  the countersignature travels in the `PQ-Countersig` header.
- **Header size limits on load balancers.** Wrapped tokens are several
  kilobytes larger. Fix: check with
  `pquantproxy check -config pquantproxy.yaml -gateway-limit 8k`, or use
  `wrap: false`.
- **Logins show `missing`.** The client still calls Cognito directly, or
  signs in through the Cognito API. Fix: route the token URL through the
  edge, or keep those clients in monitor mode.

See the [IdP overview](/docs/idps/) for the registry and the two paths.
