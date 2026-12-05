# Using pqproxy with a gateway

If you already run Envoy, Istio, NGINX, Traefik or Caddy in front of your
apps, pqproxy does not need to carry the traffic. The gateway asks pqproxy
about each request and acts on the answer. Set the route's `front: authz`
and turn on one or both front doors:

```yaml
authz:
  grpc_listen: 127.0.0.1:9191   # Envoy and Istio (ext_authz v3)
  http_listen: 127.0.0.1:8080   # NGINX, Traefik, Caddy (GET /authz)
routes:
  - name: api
    role: guard
    front: authz
    mode: monitor
    match: {host: api.example.com}
```

pqproxy picks the route by the request's host and path. A request no route
covers is refused with 403, so a gap in the config never lets traffic
through.

What the gateway gets back:

| Decision | Answer | Headers for the app |
| --- | --- | --- |
| allow | pass | `Authorization: Bearer <original token>` (when the token was wrapped), `PQ-Verified-KID`, `PQ-Verified-By`, `PQ-IdP` |
| monitor pass | pass | `PQ-Monitor-Reason: <reason>` |
| off | pass | none (a valid wrapped token is still unwrapped) |
| deny | 401, 403, 413 or 503 with a JSON body and `WWW-Authenticate` | none |

Requests with no token and no signed form (static files, pages behind the
app's own session cookie) pass with no changes and no decision.

## Envoy and Istio

```yaml
http_filters:
  - name: envoy.filters.http.ext_authz
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
      transport_api_version: V3
      grpc_service:
        envoy_grpc: {cluster_name: pqproxy}
        timeout: 0.5s
      failure_mode_allow: false        # true only while the route is in monitor mode
      with_request_body:               # needed to check SAML and WS-Federation forms
        max_request_bytes: 65536
        allow_partial_message: false
        pack_as_bytes: true
```

- pqproxy answers the gRPC health service (`grpc.health.v1`); it reports
  NOT_SERVING while shutting down.
- When more than `authz.max_in_flight` checks (default 4,096) are running,
  pqproxy answers UNAVAILABLE at once, and Envoy applies
  `failure_mode_allow`.
- Use `authz.grpc_tls` with `client_ca` to require a client certificate
  from Envoy if the gRPC port can be reached from other machines.
- Access logs can include `%DYNAMIC_METADATA(envoy.filters.http.ext_authz:pqproxy.idp)%`
  and `pqproxy.reason`, `pqproxy.decision`, `pqproxy.rule`.

**Forms.** ext_authz cannot change the request body, so the `PQCountersig`
field stays in the form your app receives. SAML service providers ignore
form fields they do not know. If yours does not, put the inline guard
(`front: inline`) on that one ACS path.

**Key exchange group.** Envoy has no header or access-log field for the
key exchange group a client used. Leave `authz.tls_group_header` off and
watch Envoy's `ssl.curves.X25519MLKEM768` statistics for post-quantum TLS
coverage. If your gateway can set `x-pq-tls-group` itself, and always
removes any copy the client sent, set `authz.tls_group_header: true`.

## NGINX

```nginx
location = /_pqproxy {
    internal;
    proxy_pass http://127.0.0.1:8080/authz;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header X-Original-Method $request_method;
    proxy_set_header X-Original-URI $request_uri;
    proxy_set_header X-Original-Host $host;
}
location / {
    auth_request /_pqproxy;
    auth_request_set $pq_auth $upstream_http_x_pq_authorization;
    auth_request_set $pq_kid  $upstream_http_pq_verified_kid;
    auth_request_set $pq_by   $upstream_http_pq_verified_by;
    auth_request_set $pq_idp  $upstream_http_pq_idp;
    auth_request_set $pq_mon  $upstream_http_pq_monitor_reason;
    proxy_set_header Authorization   $pq_auth_or_original;  # see the map below
    proxy_set_header PQ-Countersig   "";
    proxy_set_header PQ-Verified-KID $pq_kid;
    proxy_set_header PQ-Verified-By  $pq_by;
    proxy_set_header PQ-IdP          $pq_idp;
    proxy_set_header PQ-Monitor-Reason $pq_mon;
    proxy_pass http://app;
}
# in the http block:
map $pq_auth $pq_auth_or_original { "" $http_authorization; default $pq_auth; }
```

NGINX answers 401 or 403 itself when pqproxy denies; add
`error_page 401 403 = @pq_denied` if you want to send pqproxy's JSON body.

**Forms.** `auth_request` sends no body, so SAML and WS-Federation forms
cannot be checked through NGINX. Put the inline guard on the ACS path.

## Traefik

```yaml
http:
  middlewares:
    pqproxy:
      forwardAuth:
        address: http://127.0.0.1:8080/authz
        authResponseHeaders: [Authorization, PQ-Verified-KID, PQ-Verified-By, PQ-IdP, PQ-Monitor-Reason]
    strip-countersig:
      headers:
        customRequestHeaders: {PQ-Countersig: ""}
  routers:
    api:
      middlewares: [pqproxy, strip-countersig]   # pqproxy first: it needs PQ-Countersig
```

`authResponseHeaders` replaces any copy of those headers the client sent.
`strip-countersig` removes the countersignature so the app never sees it.

## Caddy

```caddyfile
api.example.com {
    forward_auth 127.0.0.1:8080 {
        uri /authz
        copy_headers Authorization PQ-Verified-KID PQ-Verified-By PQ-IdP PQ-Monitor-Reason
    }
    request_header -PQ-Countersig
    reverse_proxy app:8000
}
```

**Forms (Traefik and Caddy).** Neither sends the request body to
forward-auth by default, so forms are not checked. Use the inline guard on
the ACS path.

## Trusted proxies

The HTTP front door believes `X-Forwarded-*` and `X-Original-*` headers
only from addresses in `authz.trusted_proxies` (default: 127.0.0.1 and ::1).
Anything else gets 400. Add your gateway's addresses, and nothing more.
