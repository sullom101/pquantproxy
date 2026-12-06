---
title: "Caddy"
weight: 60
---

Caddy's `forward_auth` directive asks the guard about each request. The
guard answers 200 with the headers the app should get, or 401/403 with a
JSON body. Caddy copies the headers onto the request and sends it to your
app.

Caddy is documented, not tested in CI. The snippet below is what
`pquantproxy init guard -gateway caddy` writes, and it uses the same
forward-auth endpoint that is tested with NGINX and Traefik. Test it in
your own setup before you enforce.

## 1. Generate the config

```sh
pquantproxy init guard -dir pq-guard -gateway caddy -trust pq-edge/trust-bundle -app-host api.example.com
pquantproxy check -config pq-guard/pquantproxy.yaml
pquantproxy run -config pq-guard/pquantproxy.yaml
```

The guard listens for forward-auth on loopback:

```yaml
authz:
  http_listen: 127.0.0.1:8080
```

## 2. Merge `Caddyfile.pquantproxy`

Replace `app:8000` with your app's address:

```caddyfile
api.example.com {
    forward_auth 127.0.0.1:8080 {
        uri /authz
        copy_headers Authorization PQ-Verified-KID PQ-Verified-By PQ-IdP PQ-Monitor-Reason
    }
    request_header -PQ-Countersig
    reverse_proxy app:8000   # your app
}
```

```sh
caddy reload
```

What the pieces do:

- Caddy sends the original method, URI and host as `X-Forwarded-*`
  headers. The guard trusts them only from `authz.trusted_proxies`
  (127.0.0.1 and ::1 by default).
- `copy_headers` copies the guard's headers onto the request.
  `Authorization` carries the original token when the client sent a
  wrapped one.
- `request_header -PQ-Countersig` removes the countersignature, so the app
  never sees it.

## Check that clients cannot fake the PQ headers

Your app may read `PQ-Verified-KID`, `PQ-IdP` or `PQ-Monitor-Reason`.
Because Caddy is not tested in CI, confirm that a client's own copy does
not reach the app. Send a request with a fake header and look at what the
app receives:

```sh
curl -H 'PQ-IdP: fake' -H 'PQ-Verified-KID: fake' https://api.example.com/
```

If the app sees `fake`, do not rely on those headers in the app. The
guard's decision still holds: a denied request never reaches the app.

## When Caddy and the guard are on different machines

List Caddy's address in the guard's `trusted_proxies`, or the guard answers
400:

```yaml
authz:
  http_listen: 0.0.0.0:8080
  trusted_proxies: [10.0.12.10/32]
```

## Failure mode

Caddy has no pquantproxy-specific switch to let requests through when the guard
does not answer. Plan as if the request fails: run more than one guard
behind the address you give `forward_auth`.

## SAML and WS-Federation forms

The generated `forward_auth` sends no request body, so forms are not
checked through Caddy. They pass with no decision, even in enforce mode. If
the app takes SAML logins, put an [inline guard](/docs/gateways/standalone-vm/)
on its ACS path:

```sh
pquantproxy init guard -dir pq-guard-acs -gateway none -trust pq-edge/trust-bundle \
  -app-host app.example.com -app-url http://127.0.0.1:3000
```

## What can go wrong

- **400 "this address is not in authz.trusted_proxies".** Fix: add Caddy's
  address to `authz.trusted_proxies`.
- **The app gets the wrapped token instead of the original.**
  `Authorization` is missing from `copy_headers`. Fix: copy the line above
  exactly.
- **Requests rejected for header size somewhere in front of Caddy.** A
  countersigned token is about 4.8 KB (ML-DSA-65) to 6.5 KB (ML-DSA-87).
  Fix: raise that proxy's limit, and check it with
  `pquantproxy check -config pq-guard/pquantproxy.yaml -gateway-limit 8k`.
