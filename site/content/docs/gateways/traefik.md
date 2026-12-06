---
title: "Traefik"
weight: 50
---

Traefik's `forwardAuth` middleware asks the guard about each request. The
guard answers 200 with the headers the app should get, or 401/403 with a
JSON body. A second middleware removes the countersignature before the
request reaches your app. This setup is tested in CI against a real
Traefik.

## 1. Generate the config

```sh
pquantproxy init guard -dir pq-guard -gateway traefik -trust pq-edge/trust-bundle -app-host api.example.com
pquantproxy check -config pq-guard/pquantproxy.yaml
pquantproxy run -config pq-guard/pquantproxy.yaml
```

The guard listens for forward-auth on loopback:

```yaml
authz:
  http_listen: 127.0.0.1:8080
```

## 2. Add the middlewares

Add `traefik-pquantproxy.yaml` to Traefik's dynamic configuration (file
provider):

```yaml
http:
  middlewares:
    pquantproxy:
      forwardAuth:
        address: http://127.0.0.1:8080/authz
        authResponseHeaders: [Authorization, PQ-Verified-KID, PQ-Verified-By, PQ-IdP, PQ-Monitor-Reason]
    strip-countersig:
      headers:
        customRequestHeaders:
          PQ-Countersig: ""
```

Then list both on the router for your app, `pquantproxy` first (it needs
`PQ-Countersig`):

```yaml
http:
  routers:
    app:
      rule: Host(`api.example.com`)
      middlewares: [pquantproxy, strip-countersig]
      service: app
```

What the pieces do:

- Traefik sends the original method, URI and host as `X-Forwarded-*`
  headers. The guard trusts them only from `authz.trusted_proxies`.
- `authResponseHeaders` copies the guard's headers onto the request and
  replaces any copy the client sent. `Authorization` carries the original
  token when the client sent a wrapped one.
- `strip-countersig` removes the countersignature, so the app never sees
  it.

## When Traefik and the guard are on different machines

List Traefik's address in the guard's `trusted_proxies`, or the guard
answers 400:

```yaml
authz:
  http_listen: 0.0.0.0:8080
  trusted_proxies: [10.0.12.10/32]
```

`forwardAuth` takes one address. To run several guards, point it at an
address that spreads requests across them (a load balancer or a Kubernetes
Service). The CI setup uses a single guard here.

## Failure mode

`forwardAuth` has no switch to let requests through when the guard does not
answer: the request fails. That is the right behavior once anything
enforces. In monitor mode, a guard outage still stops traffic, so put
several guards behind the address.

## Header size

A countersigned token is a large header: about 4.8 KB for ML-DSA-65 and
6.5 KB for ML-DSA-87. If anything in front of Traefik limits header size,
check it with:

```sh
pquantproxy check -config pq-guard/pquantproxy.yaml -gateway-limit 8k
```

## SAML and WS-Federation forms

The generated `forwardAuth` sends no request body, so forms are not checked
through Traefik. They pass with no decision, even in enforce mode. The
guard does check a body when a gateway sends one (up to
`authz.max_request_body`, 64 KiB by default), but sending one from Traefik
is not tested. If the app takes SAML logins, route its ACS path to an
[inline guard](/docs/gateways/standalone-vm/):

```sh
pquantproxy init guard -dir pq-guard-acs -gateway none -trust pq-edge/trust-bundle \
  -app-host app.example.com -app-url http://127.0.0.1:3000
```

## What can go wrong

- **400 "this address is not in authz.trusted_proxies".** Fix: add
  Traefik's address to `authz.trusted_proxies`.
- **400 "the gateway did not say which request to check".** The request
  reached `/authz` without `X-Forwarded-Uri`. Fix: make sure only Traefik's
  `forwardAuth` calls the guard, not a plain proxy route.
- **The app still sees `PQ-Countersig`.** `strip-countersig` is missing or
  runs first. Fix: `middlewares: [pquantproxy, strip-countersig]`, in that
  order.
