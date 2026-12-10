---
title: "Envoy"
weight: 10
---

Envoy asks the guard about each request through its `ext_authz` v3 filter
over gRPC. The guard answers allow or deny and tells Envoy which headers to
set and remove. Envoy then sends the request on to your app. This setup is
tested in CI against a real Envoy, for tokens and for SAML forms.

## 1. Generate the config

```sh
pquantproxy init guard -dir pq-guard -gateway envoy -trust pq-edge/trust-bundle -app-host api.example.com
pquantproxy check -config pq-guard/pquantproxy.yaml
pquantproxy run -config pq-guard/pquantproxy.yaml
```

The guard config listens for gRPC on loopback:

```yaml
version: 2
admin: 127.0.0.1:9090
authz:
  grpc_listen: 127.0.0.1:9191
idps:
  - name: corp
    issuers: [https://login.example.com/realms/corp]
    countersigned_by:
      keyset_url: https://login.example.com/.well-known/pquantproxy/keyset
      roots: [trust/corp/root.jwk]
      ca: trust/corp/edge-ca.pem
routes:
  - name: app
    role: guard
    front: authz
    match: {host: api.example.com}
    mode: monitor
```

## 2. Merge the snippet into Envoy

`envoy-ext-authz.yaml` holds a cluster and two HTTP filters. Put the
cluster under `static_resources.clusters`, and the `ext_authz` filter
before the router filter of the listener for your app.

```yaml
static_resources:
  clusters:
    - name: pquantproxy
      type: STRICT_DNS
      connect_timeout: 1s
      typed_extension_protocol_options:
        envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
          "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
          explicit_http_config: {http2_protocol_options: {}}
      load_assignment:
        cluster_name: pquantproxy
        endpoints:
          - lb_endpoints:
              - endpoint: {address: {socket_address: {address: 127.0.0.1, port_value: 9191}}}

http_filters:
  - name: envoy.filters.http.ext_authz
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
      transport_api_version: V3
      grpc_service:
        envoy_grpc: {cluster_name: pquantproxy}
        timeout: 0.5s
      failure_mode_allow: true     # set to false before you enforce
      with_request_body:            # needed to check SAML and WS-Federation forms
        max_request_bytes: 65536
        allow_partial_message: false
        pack_as_bytes: true
  - name: envoy.filters.http.router
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
```

Envoy's default header limit (`max_request_headers_kb: 60`) is large
enough for countersigned tokens. You do not need to change it.

## Several guards, health checks and failover

The CI setup runs two guards behind one Envoy cluster. Envoy uses the
guard's gRPC health service (`grpc.health.v1`), which reports
`NOT_SERVING` while the guard shuts down, and retries on another guard:

```yaml
grpc_service:
  envoy_grpc:
    cluster_name: pquantproxy-guards
    retry_policy:
      num_retries: 2
      retry_back_off: {base_interval: 0.01s, max_interval: 0.05s}
  timeout: 0.5s
```

```yaml
- name: pquantproxy-guards
  type: STRICT_DNS
  connect_timeout: 0.25s
  typed_extension_protocol_options:
    envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
      "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
      explicit_http_config: {http2_protocol_options: {}}
  health_checks:
    - {timeout: 0.5s, interval: 1s, unhealthy_threshold: 1, healthy_threshold: 1, no_traffic_interval: 1s, grpc_health_check: {}}
  outlier_detection:
    consecutive_5xx: 1
    consecutive_gateway_failure: 1
    base_ejection_time: 5s
    max_ejection_percent: 100
  load_assignment:
    cluster_name: pquantproxy-guards
    endpoints:
      - lb_endpoints:
          - endpoint: {address: {socket_address: {address: guard-1, port_value: 9191}}}
          - endpoint: {address: {socket_address: {address: guard-2, port_value: 9191}}}
```

With one guard stopped, every request still passes. With both stopped and
`failure_mode_allow: false`, Envoy answers 403 or 503.

## Send the body only where forms arrive

Sending the body on every request costs memory. The CI setup turns it on
only for the ACS path, with a per-route setting:

```yaml
routes:
  - match: {prefix: /saml/acs}
    route: {cluster: app}
    typed_per_filter_config:
      envoy.filters.http.ext_authz:
        "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
        check_settings:
          with_request_body: {max_request_bytes: 65536, allow_partial_message: false, pack_as_bytes: true}
  - match: {prefix: /}
    route: {cluster: app}
```

If Envoy sends only part of a body, the guard treats the form as too large
to check (413 in enforce mode). Keep `allow_partial_message: false`.

ext_authz cannot change the body, so the `PQCountersig` field stays in the
form your app receives. If your SAML service provider rejects unknown
fields, put the [inline guard](/docs/gateways/standalone-vm/) on that ACS
path.

## Failure mode

| Your rules | `failure_mode_allow` | When no guard answers |
| --- | --- | --- |
| Everything in monitor | `true` is allowed | Requests pass |
| Any route or rule enforces | `false` | Requests are refused |

`pquantproxy init guard` writes `true`, because a new guard only monitors: it
blocks nothing, so a gateway that refused requests during a guard outage
would stop logins and no forged ones. Set `false` before you enforce.
`pquantproxy enforce` reminds you when its change is the first that enforces,
and `pquantproxy check` says which value your config needs. If the switch
stays `true` in front of an enforcing guard, unsigned logins pass whenever
the guards are down.

## Access logs and TLS coverage

The guard returns dynamic metadata on allows and denies. Add it to the
access log format:

```text
%DYNAMIC_METADATA(envoy.filters.http.ext_authz:pquantproxy.idp)% %DYNAMIC_METADATA(envoy.filters.http.ext_authz:pquantproxy.decision)% %DYNAMIC_METADATA(envoy.filters.http.ext_authz:pquantproxy.reason)% %DYNAMIC_METADATA(envoy.filters.http.ext_authz:pquantproxy.rule)%
```

Envoy has no header or log field for the key exchange group a client used.
Leave `authz.tls_group_header` off and watch Envoy's
`ssl.curves.X25519MLKEM768` statistics for post-quantum TLS coverage. Set
`authz.tls_group_header: true` only if your gateway always sets
`x-pq-tls-group` itself and removes any copy the client sent.

## When the gRPC port is reachable from other machines

Require a client certificate from Envoy:

```yaml
authz:
  grpc_listen: 0.0.0.0:9191
  grpc_tls:
    cert: tls/authz.pem
    key: tls/authz-key.pem
    client_ca: tls/envoy-ca.pem
```

Changing the `authz` section needs a restart, like moving any listener.

## What can go wrong

- **Every request gets 403 with "No pquantproxy route covers this host and
  path".** The route's `match.host` does not equal the request's host. Fix:
  set `match.host` to the host clients use, or leave it empty to match any.
- **Requests fail when the guard is busy.** Over `authz.max_in_flight`
  (default 4,096) checks, the guard answers UNAVAILABLE and Envoy applies
  its failure mode. Fix: add guards; see [sizing](/docs/operations/sizing/).
- **SAML logins never show up in coverage.** Envoy does not send the body,
  so the guard sees no signed form and lets the request pass unchecked.
  Fix: add `with_request_body` (globally or on the ACS route) as shown
  above.
