---
title: "Kubernetes"
weight: 50
---

The Helm chart in `charts/pquantproxy` runs the guards (3 copies by default)
that check countersignatures on logins and API calls. It can also run an
edge in front of an IdP in the same cluster. It starts in monitor mode:
nothing is blocked until you enforce a rule. The chart needs Kubernetes
1.29 or later.

The chart is tested with `helm lint`, `helm template` on every value set in
`charts/pquantproxy/ci/`, schema checks with kubeconform, golden snapshots, and
a check that every rendered pquantproxy config loads. The nightly end-to-end
test installs it on kind with Istio, with 3 guards and 2 edges.

## Install

1. Put the edge's public material in a Secret. Guards and edges mount it at
   `/etc/pquantproxy/trust`. Use the files from the edge's trust bundle:

   ```sh
   kubectl create namespace pquantproxy
   kubectl -n pquantproxy create secret generic pquantproxy-trust \
     --from-file=root.jwk=pq-edge/trust-bundle/root.jwk \
     --from-file=ca.pem=pq-edge/trust-bundle/edge-ca.pem
   ```

2. Write `my-values.yaml`. The smallest useful install runs guards only,
   for one IdP whose edge runs elsewhere:

   ```yaml
   idps:
     - name: corp
       issuers: ["https://login.example.com"]
       countersigned_by:
         keyset_url: https://edge.example.com/.well-known/pquantproxy/keyset
         roots: [/etc/pquantproxy/trust/root.jwk]
         ca: /etc/pquantproxy/trust/ca.pem
   trust: {secretName: pquantproxy-trust}
   ```

   `idps` and `policy` use the same shape as the
   [config file](/docs/reference/config/).

3. Install from the repository checkout:

   ```sh
   helm install pquantproxy ./charts/pquantproxy -n pquantproxy -f my-values.yaml
   ```

   The notes print the guard Service, the current mode and the gateway
   failure mode to use.

4. Connect your gateway: [Istio](/docs/kubernetes/istio/) or
   [Envoy Gateway](/docs/kubernetes/envoy-gateway/). For NGINX or Traefik
   ingress, point forward-auth at `http://pquantproxy-guard.pquantproxy:8080/authz`
   (see [NGINX](/docs/gateways/nginx/) and
   [Traefik](/docs/gateways/traefik/)).

5. Watch coverage, then enforce:

   Each guard pod keeps its own counts, and a port-forward to the service
   reaches only one pod, so forward each guard pod to its own local port:

   ```sh
   i=9090
   for pod in $(kubectl -n pquantproxy get pods -l app.kubernetes.io/component=guard -o name); do
     i=$((i+1)); kubectl -n pquantproxy port-forward "$pod" "$i:9090" >/dev/null &
   done
   pquantproxy coverage -admin http://127.0.0.1:9091,http://127.0.0.1:9092,http://127.0.0.1:9093
   ```

   Enforce one IdP at a time, and only when `coverage` says `yes` under
   READY TO ENFORCE for it. Each IdP you enforce needs `issuers` (and
   `saml_entity_ids` for SAML) in your values; without them a forged token
   counts as IdP `unknown` and the rule never blocks it. Add a rule to
   `policy.rules` in `my-values.yaml`:

   ```yaml
   policy:
     default: {mode: monitor}
     rules:
       - {name: idp-corp, match: {idp: corp}, mode: enforce}
   ```

   ```sh
   helm upgrade pquantproxy ./charts/pquantproxy -n pquantproxy -f my-values.yaml
   ```

   Helm does not run the checks that `pquantproxy enforce` makes on a
   config file (who would be blocked, how many guards run, whether the
   rule can match, whether a guard restarted in the last 24 hours), so
   read `coverage` from every pod first, check that no pod restarted in
   the last day (`kubectl get pods` shows restarts and age), and keep
   `guard.replicas` at 2 or more.

   To undo it, drop every rule (the default mode is monitor):

   ```sh
   helm upgrade pquantproxy ./charts/pquantproxy -n pquantproxy --reuse-values \
     --set policy.default.mode=monitor --set policy.rules=null
   ```

The guards reload the new mode without a restart, but Kubernetes updates
the mounted config in each pod on its own schedule, often a minute or more
after `helm upgrade` returns. Until then some guards still monitor. Wait
until `pquantproxy coverage` shows no monitor passes before you rely on enforce.

Every value is listed in the [values reference](/docs/kubernetes/values/).
To use your own complete guard config instead of the one rendered from
values, pass `--set-file config=pquantproxy.yaml`.

## What gets installed

| Object | Name (release `pquantproxy`) | Notes |
| --- | --- | --- |
| Guard Deployment | `pquantproxy-guard` | A StatefulSet when `decisionLog.persistence` is on |
| Guard Service | `pquantproxy-guard` | gRPC 9191, HTTP 8080, admin 9090 (inline: https 8443, admin 9090) |
| ConfigMap | `pquantproxy-config` | `guard.yaml`, and `edge.yaml` when the edge is on |
| PodDisruptionBudget | `pquantproxy-guard` | `guard.pdb.minAvailable: 2` |
| HorizontalPodAutoscaler | `pquantproxy-guard` | On by default: 3 to 10 copies at 70% CPU |
| Edge Deployment, Service, PDB | `pquantproxy-edge` | Only with `edge.enabled` |
| PrometheusRule | | On by default, if you have the Prometheus Operator |
| Grafana dashboard ConfigMap | | On by default, for the Grafana sidecar |
| ServiceMonitor | | Off by default |
| NetworkPolicy | | Off by default |
| Istio AuthorizationPolicy / Envoy Gateway SecurityPolicy | `pquantproxy-<name>` | One per entry in `policies`, when `istio.enabled` or `envoyGateway.enabled`. With both on, entries with `targetRefs` and no `selector` get only the SecurityPolicy, entries without `targetRefs` only the AuthorizationPolicy |

## The guards

- `guard.front: authz` (default): a gateway asks the guards. The rendered
  config listens on `0.0.0.0:9191` (gRPC) and `0.0.0.0:8080` (forward-auth).
- `guard.front: inline`: the guards proxy traffic to `guard.upstreams` and
  need `guard.tlsSecretName`.
- `guard.routes` empty means one route that covers every host and path.
- `guard.trustedProxies` (default: the private ranges 10.0.0.0/8,
  172.16.0.0/12, 192.168.0.0/16) are the networks allowed to send
  `X-Forwarded-*` headers to forward-auth. Narrow it to your ingress pods'
  range if you can.
- Pods run as non-root with a read-only root filesystem, drop all
  capabilities, and spread across zones (`guard.topologySpread`).
- The memory limit is passed to pquantproxy as `PQUANTPROXY_MEMORY_LIMIT_MIB`, so the
  heap stays under 90% of it. On Kubernetes 1.30 and later a 5 second
  `preStop` sleep lets a pod leave the Service before it drains.
- The key-set cache lives in an `emptyDir` at `/var/lib/pquantproxy`.

## The edge (optional)

Set `edge.enabled`, `edge.idpURL`, `edge.idpName` (an entry in `idps`) and
`edge.tls.secretName`. The edge signs with `signer.type`:

| `signer.type` | Values | Use |
| --- | --- | --- |
| `aws-kms` (default) | `signer.awsKms.keyId`, `region`, `fallbackKeyId`, `roleArn`; IRSA via `serviceAccount.annotations` | Production |
| `vault-transit` | `signer.vault.address`, `authRole`, `transitKey`, `caSecretName` | Production (OpenBao or Vault Enterprise) |
| `vault-kv` | `signer.vault.address`, `authRole`, `kvPath`, `caSecretName` | Production (any Vault edition) |
| `local` | `signer.local.secretName`, or `signer.local.keys` | Trials only |

The key set is signed by the SLH-DSA root: either an online root folder in
`keyset.rootSecretName`, or a key set signed offline in
`keyset.signedSecretName`. See [keys](/docs/keys/).

With `signer.type: local` and any rule in enforce, the notes and the edge
config carry a warning: anyone who can read that Secret can sign logins.
Fix: switch to `aws-kms`, `vault-transit` or `vault-kv` before you rely on
enforce.

## Failure mode (`failureModeAllow`)

`failureModeAllow: auto` (default) is `true` only when no rule enforces. It
looks at `policy.default.mode`, `policy.rules[].mode` and
`guard.routes[].mode`, or searches for `mode: enforce` in `--set-file
config`. The value goes straight into Envoy Gateway SecurityPolicies
(`extAuth.failOpen`). Istio keeps the setting in its mesh config, so the
notes print the `extensionProviders` entry with the right `failOpen` for
you to apply. You can also set `true` or `false` yourself.

## Mode changes without restarts

Pods restart only when the shape of the config changes. A change to
`policy`, `policies`, `failureModeAllow` or `monitoring` rewrites the
ConfigMap; Kubernetes updates the mounted file (within about a minute) and
the guards reload it with no restart. A mode set on `guard.routes[].mode`
is part of the shape and does restart the pods, so use policy rules for
modes that change often.

## NetworkPolicy

With `networkPolicy.enabled`, the guards accept checks only from
namespaces matching `networkPolicy.gatewayNamespaceLabels` (default:
`istio-system`) and the admin port only from
`networkPolicy.monitoringNamespaceLabels` (default: `monitoring`).

With Istio sidecars, the sidecar in each app's namespace calls the guards,
not `istio-system`. Add those namespaces, or every check is blocked:

```yaml
networkPolicy:
  enabled: true
  gatewayNamespaceLabels:
    - {kubernetes.io/metadata.name: istio-system}
    - {kubernetes.io/metadata.name: shop}
```

## Availability: replicas, PDB, HPA

- Run at least 2 guards before you enforce (`guard.replicas: 3`).
- The PDB keeps 2 guards up during node drains. Keep
  `guard.pdb.minAvailable` below the replica count, or drains stall.
- The HPA is on by default (3 to 10 copies at 70% CPU). When it is on,
  `guard.replicas` is not set on the Deployment.
- Deleting a guard pod while requests flow loses none: the end-to-end test
  checks this.

## Monitoring and evidence

- `monitoring.serviceMonitor: true` scrapes `/metrics` on the admin port
  every 30s (needs the Prometheus Operator CRDs).
- `monitoring.prometheusRule` alerts when fewer than 2 guards are up, when
  a key set is more than an hour old, on decision log drops, refused config
  reloads, signing errors and deny spikes. See
  [metrics and alerts](/docs/operations/metrics-and-alerts/).
- Decision logs go to stdout. With `decisionLog.persistence: true`, each
  guard gets its own volume (`decisionLog.size`, default 5Gi) and the guards
  run as a StatefulSet. See [decision log](/docs/evidence/decision-log/).
- `helm test pquantproxy -n pquantproxy` runs a pod that calls the guards'
  `/readyz`.

## Sidecars

For apps with no mesh or gateway, `sidecar.enabled: true` renders the
guard config for a second container in the app's own pod. For an IdP you
host, `edgeSidecar.enabled: true` does the same for the edge, in the IdP's
pod. See [Sidecars: guard and edge](/docs/kubernetes/sidecar/).

## Egress

The chart does not install the egress. It runs as a sidecar in your own
client pods; `templates/egress-sidecar-snippet.txt` in the chart shows the
container to add.

## Pages in this section

- [Istio with the Helm chart](/docs/kubernetes/istio/)
- [Envoy Gateway with the Helm chart](/docs/kubernetes/envoy-gateway/)
- [Sidecars: guard and edge](/docs/kubernetes/sidecar/)
- [Values reference](/docs/kubernetes/values/)
