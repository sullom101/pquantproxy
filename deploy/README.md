# Ready-to-copy configs

Each folder holds what `pquantproxy init guard -gateway <name>` writes, for an
app at `api.example.com` behind an edge for the IdP `corp` at
`login.example.com`. A test (`TestDeployConfigsMatchInit`) keeps them
identical to the command's output, so they never drift.

| Folder | Gateway | Guide |
| --- | --- | --- |
| [envoy](envoy) | Envoy (ext_authz over gRPC) | [Envoy](../site/content/docs/gateways/envoy.md) |
| [istio](istio) | Istio (ext_authz provider) | [Istio](../site/content/docs/gateways/istio.md) |
| [envoy-gateway](envoy-gateway) | Envoy Gateway (SecurityPolicy) | [Envoy Gateway](../site/content/docs/gateways/envoy-gateway.md) |
| [nginx](nginx) | NGINX (auth_request) | [NGINX](../site/content/docs/gateways/nginx.md) |
| [traefik](traefik) | Traefik (forwardAuth) | [Traefik](../site/content/docs/gateways/traefik.md) |
| [caddy](caddy) | Caddy (forward_auth) | [Caddy](../site/content/docs/gateways/caddy.md) |
| [systemd](systemd) | None: pquantproxy is the reverse proxy, run by systemd | [Inline guard on a VM](../site/content/docs/gateways/standalone-vm.md) |
| [compose/quickstart](compose/quickstart) | The 5-minute quickstart (Docker Compose) | [Quickstart](../site/content/docs/quickstart/_index.md) |
| [compose/integration](compose/integration) | The integration test stack | |

For Kubernetes, use the Helm chart in [charts/pquantproxy](../charts/pquantproxy).

## What you still need

These folders leave out what is made per install:

- `trust/corp/`: copy `trust-bundle/` from your edge (`pquantproxy init edge`
  writes it). It holds public keys only.
- `tls/` (systemd only): your certificate and key.

It is usually quicker to run `pquantproxy init guard` yourself with your own
names; these files show what you will get.

```sh
pquantproxy init guard -dir pq-guard -gateway nginx -trust pq-edge/trust-bundle -app-host api.example.com
pquantproxy check -config pq-guard/pquantproxy.yaml
```
