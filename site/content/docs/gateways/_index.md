---
title: "Gateways"
weight: 40
---

The guard checks the countersignature (or native token) on each login and
API call, and decides allow, monitor pass or deny. It can sit next to the
gateway you already run, or carry the traffic itself. This section shows
how to plug it into each gateway.

`pquantproxy init guard -gateway <name>` writes the guard's config and the
gateway snippet for you. The repository's `deploy/` folder has the same
files for each gateway (and a systemd unit), kept identical to the
command's output by a test, so you can read them before you install
anything.

## Three ways to put a guard in the path

| Front door | Who carries the traffic | How the gateway asks | Config |
| --- | --- | --- | --- |
| ext_authz gRPC | Envoy, Istio, Envoy Gateway | Envoy's `ext_authz` v3 filter calls the guard over gRPC | `authz.grpc_listen` (port 9191 by convention) |
| HTTP forward-auth | NGINX, Traefik, Caddy | The gateway sends a subrequest to `GET` or `POST /authz` | `authz.http_listen` (port 8080 by convention) |
| Inline | pquantproxy itself | No gateway: pquantproxy is the reverse proxy | `listen`, `tls` and `upstreams` on the route |

```mermaid
flowchart LR
  C[Client] --> G[Gateway]
  G -- "ext_authz gRPC or /authz" --> P[pquantproxy guard]
  P -- "allow / deny + headers" --> G
  G --> A[App]
  C2[Client] --> I["pquantproxy guard (inline)"] --> A2[App]
```

With a gateway, set `front: authz` on the guard route and turn on one or
both front doors:

```yaml
version: 2
authz:
  grpc_listen: 127.0.0.1:9191   # Envoy, Istio, Envoy Gateway
  http_listen: 127.0.0.1:8080   # NGINX, Traefik, Caddy
routes:
  - name: app
    role: guard
    front: authz
    mode: monitor
    match: {host: api.example.com}
```

The fastest way to get a working config is to let pquantproxy write it:

```sh
pquantproxy init guard -dir pq-guard -gateway nginx -trust pq-edge/trust-bundle -app-host api.example.com
```

`-gateway` takes `envoy`, `istio`, `envoy-gateway`, `nginx`, `traefik`,
`caddy` or `none` (none: the inline guard). The folder gets a
`pquantproxy.yaml`, the gateway snippet and a `NEXT_STEPS.md`. The guard starts
in monitor mode.

## What the gateway gets back

| Decision | Answer | Headers for the app |
| --- | --- | --- |
| allow | pass | `Authorization: Bearer <original token>` (when the token was wrapped), `PQ-Verified-KID`, `PQ-Verified-By`, `PQ-IdP` |
| monitor pass | pass | `PQ-Monitor-Reason: <reason>` |
| off | pass | none (a valid wrapped token is still unwrapped) |
| deny | 401, 403, 413 or 503 with a JSON body and `WWW-Authenticate` | none |

- 403 means no IdP or route allows the request, 413 means a form was too
  large to check, 503 means the guard has no key set yet. Everything else
  is 401. See [reason codes](/docs/reference/reason-codes/).
- Requests with no token and no signed form (static files, pages behind
  the app's own session cookie) pass unchanged, with no decision.
- A request that no guard route covers gets 403, so a gap in the config
  never lets traffic through.
- The forward-auth answer also carries the original token in
  `X-PQ-Authorization`, for NGINX's `auth_request_set`.

Header names are listed in the [headers reference](/docs/reference/headers/).

## What each gateway supports

| Gateway | Front door | Checks tokens | Checks SAML and WS-Federation forms | Removes `PQCountersig` from the form | Fail-open switch | Tested in CI |
| --- | --- | --- | --- | --- | --- | --- |
| [Envoy](/docs/gateways/envoy/) | ext_authz gRPC | yes | yes, with `with_request_body` | no (the app sees the extra field) | `failure_mode_allow` | yes (compose integration tests, including SAML) |
| [Istio](/docs/gateways/istio/) | ext_authz gRPC | yes | yes, with `includeRequestBodyInCheck` (documented) | no | `failOpen` in the mesh config | tokens: yes (kind e2e, nightly); forms: documented |
| [Envoy Gateway](/docs/gateways/envoy-gateway/) | ext_authz gRPC | yes (documented) | yes, with `bodyToExtAuth` (documented) | no | `extAuth.failOpen` | the chart's SecurityPolicy is rendered; traffic is not driven (documented) |
| [NGINX](/docs/gateways/nginx/) | forward-auth | yes | no: `auth_request` sends no body | n/a | none | yes (compose integration tests) |
| [Traefik](/docs/gateways/traefik/) | forward-auth | yes | no with the generated snippet (no body is sent) | n/a | none | yes (compose integration tests) |
| [Caddy](/docs/gateways/caddy/) | forward-auth | yes (documented) | no with the generated snippet (no body is sent) | n/a | none | no (documented) |
| [Inline on a VM](/docs/gateways/standalone-vm/) | inline | yes | yes | yes | none: it is in the path | yes (compose integration tests) |

**Forms through a gateway.** A gateway's ext_authz filter cannot change the
request body. So with Envoy, Istio and Envoy Gateway the `PQCountersig`
field stays in the form the app receives. SAML service providers usually
ignore form fields they do not know. The forward-auth door also checks a
body when a gateway sends one (up to `authz.max_request_body`, 64 KiB by
default), but the NGINX, Traefik and Caddy snippets send none. A form the
guard never sees is not checked: it passes with no decision, even in
enforce mode, and does not show up in coverage.

**Where the guard looks for SAML fields.** Web frameworks read a field
such as `SAMLResponse` from the query string, from multipart bodies, and
from forms in other spellings, not only from the form the edge sends. So
the guard looks in all of those places, on every route with `form_fields`
(the default: `SAMLResponse`, `wresult`). A protected field it cannot
verify there counts as a login with no post-quantum signature, and enforce
mode blocks it. A form or multipart body larger than
`authz.max_request_body` (inline: 1 MiB) cannot be checked, so enforce
mode answers 413. If a route takes large uploads and never takes SAML
logins, give it its own guard route with `form_fields: []`.

If the app takes SAML logins through NGINX, Traefik or Caddy, or its
service provider rejects the extra field, put an inline guard on the ACS
path only:

```sh
pquantproxy init guard -dir pq-guard-acs -gateway none -trust pq-edge/trust-bundle \
  -app-host app.example.com -app-url http://127.0.0.1:3000
```

Then edit the route's `match` to `path_prefix: /saml/acs` (your ACS path)
and send that path to the inline guard.

## Rules that apply to every gateway

**Failure mode.** If every guard is down and any route or policy rule
enforces, the gateway must block requests. Let it fail open only while
everything is in monitor mode. `pquantproxy check` prints which way your config
needs, and the [Helm chart](/docs/kubernetes/) sets it for you
(`failureModeAllow: auto`). Break-glass: switch the rules to monitor and
redeploy.

```sh
pquantproxy check -config pq-guard/pquantproxy.yaml
pquantproxy monitor -config pq-guard/pquantproxy.yaml -route app
```

**Header size.** A countersigned token makes a large request header (about
4.8 KB for ML-DSA-65, 6.5 KB for ML-DSA-87). Envoy's default 60 KiB limit is
enough. NGINX's default 8k is not; the generated snippet sets 16k (32k when
SLH-DSA is accepted). Ask `check` to compare your gateway's limit:

```sh
pquantproxy check -config pq-guard/pquantproxy.yaml -gateway-limit 8k
```

**Trusted proxies.** The forward-auth door reads `X-Forwarded-*` and
`X-Original-*` headers only from addresses in `authz.trusted_proxies`
(default 127.0.0.1 and ::1). Any other caller gets 400. Add your gateways'
addresses and nothing more; `check` warns about very broad ranges.

```yaml
authz:
  http_listen: 0.0.0.0:8080
  trusted_proxies: [10.0.12.5/32, 10.0.12.6/32]
```

**More than one guard.** Guards keep no state, so run at least two and let
the gateway spread checks across them. When more than
`authz.max_in_flight` checks (default 4,096) run at once, the guard answers
the extra ones with UNAVAILABLE at once, and the gateway applies its
failure mode. See [sizing](/docs/operations/sizing/) and
[failures and restarts](/docs/operations/failures-and-restarts/).

**Then roll out.** Watch coverage while in monitor mode, then enforce:

```sh
pquantproxy coverage -admin http://127.0.0.1:9090
pquantproxy enforce -config pq-guard/pquantproxy.yaml -route app
```

See [rollout](/docs/rollout/).

## Pages in this section

- [Envoy](/docs/gateways/envoy/)
- [Istio](/docs/gateways/istio/)
- [Envoy Gateway](/docs/gateways/envoy-gateway/)
- [NGINX](/docs/gateways/nginx/)
- [Traefik](/docs/gateways/traefik/)
- [Caddy](/docs/gateways/caddy/)
- [Inline guard on a VM](/docs/gateways/standalone-vm/)
- On Kubernetes, start with the [Helm chart](/docs/kubernetes/).
