---
title: "NGINX"
weight: 40
---

NGINX asks the guard about each request with `auth_request`: a subrequest
to the guard's `/authz` endpoint. The guard answers 200 (with the headers
the app should get) or 401/403 with a JSON body. NGINX then copies the
headers onto the request it sends to your app. This setup is tested in CI
against a real NGINX with two guards.

## 1. Generate the config

```sh
pquantproxy init guard -dir pq-guard -gateway nginx -trust pq-edge/trust-bundle -app-host api.example.com
pquantproxy check -config pq-guard/pquantproxy.yaml
pquantproxy run -config pq-guard/pquantproxy.yaml
```

The guard listens for forward-auth on loopback:

```yaml
authz:
  http_listen: 127.0.0.1:8080
```

## 2. Merge `nginx-pquantproxy.conf`

The `map` goes in the `http` block; the rest goes in the `server` block for
your app. Replace `http://app` with your app's address.

```nginx
# In the http block:
map $pq_auth $pq_auth_or_original { "" $http_authorization; default $pq_auth; }

# In the server block for api.example.com:
# Post-quantum tokens make large headers; NGINX's default buffers (8k) are too small.
large_client_header_buffers 4 16k;

location = /_pquantproxy {
    internal;
    proxy_pass http://127.0.0.1:8080/authz;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header X-Original-Method $request_method;
    proxy_set_header X-Original-URI $request_uri;
    proxy_set_header X-Original-Host $host;
    proxy_buffer_size 16k;   # pquantproxy answers with the unwrapped token
    proxy_buffers 8 16k;     # NGINX refuses to start if these are smaller than proxy_buffer_size
}

location / {
    auth_request /_pquantproxy;
    auth_request_set $pq_auth $upstream_http_x_pq_authorization;
    auth_request_set $pq_kid  $upstream_http_pq_verified_kid;
    auth_request_set $pq_by   $upstream_http_pq_verified_by;
    auth_request_set $pq_idp  $upstream_http_pq_idp;
    auth_request_set $pq_mon  $upstream_http_pq_monitor_reason;
    proxy_set_header Authorization     $pq_auth_or_original;
    proxy_set_header PQ-Countersig     "";
    proxy_set_header PQ-Verified-KID   $pq_kid;
    proxy_set_header PQ-Verified-By    $pq_by;
    proxy_set_header PQ-IdP            $pq_idp;
    proxy_set_header PQ-Monitor-Reason $pq_mon;
    proxy_pass http://app;  # your app
}
```

```sh
nginx -t && nginx -s reload
```

What the pieces do:

- The guard puts the original token in `X-PQ-Authorization`. The `map`
  sends it to the app as `Authorization`, or keeps the client's own header
  when the guard did not change it.
- `PQ-Countersig ""` removes the countersignature, so the app never sees
  it.
- The `PQ-*` lines overwrite anything the client sent with what the guard
  said. When the guard set nothing, NGINX sends no header.

## Header buffers

A countersigned token is a large header: about 4.8 KB for ML-DSA-65 and
6.5 KB for ML-DSA-87. `init` picks the buffer size from the algorithms
your guard accepts: 16k for ML-DSA, 32k when SLH-DSA is accepted. Two
settings matter:

- `large_client_header_buffers` for the request from the client. Too small,
  and NGINX refuses the request before pquantproxy sees it.
- `proxy_buffer_size` on the `/_pquantproxy` location, because the guard's
  answer carries the unwrapped token.

`pquantproxy check` reads `large_client_header_buffers` from
`nginx-pquantproxy.conf` next to the config and warns if it is too small. Fix:

```nginx
large_client_header_buffers 4 32k;
```

## Several guards

The CI setup uses an `upstream` with two guards and moves to the next one
on errors:

```nginx
upstream pquantproxy_guards {
    server 10.0.12.21:8080 max_fails=1 fail_timeout=5s;
    server 10.0.12.22:8080 max_fails=1 fail_timeout=5s;
}

location = /_pquantproxy {
    internal;
    proxy_pass http://pquantproxy_guards/authz;
    # ... the same proxy_set_header lines as above ...
    proxy_next_upstream error timeout;
}
```

When the guards run on other machines, list NGINX's addresses in the
guards' `authz.trusted_proxies`, or they answer 400:

```yaml
authz:
  http_listen: 0.0.0.0:8080
  trusted_proxies: [10.0.12.10/32]
```

## Failure mode

NGINX has no switch to let requests through when no guard answers: the
request fails. That is the right behavior once anything enforces. In
monitor mode, it means a guard outage still stops traffic, so run at least
two guards.

On a deny, NGINX answers 401 or 403 itself. To send pquantproxy's JSON body to
clients, add `error_page 401 403 = @pq_denied` and a named location that
returns it.

## SAML and WS-Federation forms

`auth_request` sends no request body, so forms are not checked through
NGINX. They pass with no decision, even in enforce mode. If the app takes
SAML logins, send its ACS path to an inline guard instead:

```sh
pquantproxy init guard -dir pq-guard-acs -gateway none -trust pq-edge/trust-bundle \
  -app-host app.example.com -app-url http://127.0.0.1:3000 -listen 127.0.0.1:8443
```

Set the route's `match.path_prefix` to your ACS path, then route that path
to it in NGINX:

```nginx
location /saml/acs {
    proxy_pass https://127.0.0.1:8443;
}
```

The inline listener asks for hybrid post-quantum key exchange by default
(`tls.policy: pq-only`). If NGINX's TLS library cannot do that, set
`tls.policy: pq-preferred` on that guard: the hop stays on the same
machine. See [inline guard on a VM](/docs/gateways/standalone-vm/).

## What can go wrong

- **400 "this address is not in authz.trusted_proxies".** NGINX calls the
  guard from an address not in `trusted_proxies`. Fix: add NGINX's address,
  for example `trusted_proxies: [10.0.12.10/32]`.
- **400 "Request Header Or Cookie Too Large" from NGINX itself.** The
  header buffers are too small, so the request never reaches the guard. Fix: raise `large_client_header_buffers` as above.
- **500 on every request.** The guard is down or unreachable, or its answer
  is larger than `proxy_buffer_size`. Fix: check the guard's `/readyz` and
  raise `proxy_buffer_size` to match `large_client_header_buffers`.
