# pquantproxy Helm chart

![Version: 0.3.0](https://img.shields.io/badge/Version-0.3.0-informational?style=flat-square) ![AppVersion: 0.3.0](https://img.shields.io/badge/AppVersion-0.3.0-informational?style=flat-square)

Post-quantum login policy for every identity provider you run. Guards check post-quantum signatures on logins and API calls; an optional edge adds them in front of an identity provider.

The chart runs the **guards** (3 copies by default) that check post-quantum
signatures on logins and API calls. It can also run an **edge** in front of
an identity provider in the same cluster. It starts in monitor mode: nothing
is blocked until you enforce a rule.

## Install

```sh
helm install pquantproxy charts/pquantproxy -n pquantproxy --create-namespace -f my-values.yaml
```

Then watch coverage and enforce when it is complete:

```sh
kubectl -n pquantproxy port-forward svc/pquantproxy-guard 9090:9090
pquantproxy coverage -admin http://127.0.0.1:9090
helm upgrade pquantproxy charts/pquantproxy -n pquantproxy --reuse-values --set policy.default.mode=enforce
```

Mode changes are reloaded by the guards without a restart. Kubernetes
updates the mounted config in each pod on its own schedule, often a minute
or more after `helm upgrade` returns, so the guards switch one at a time.
Wait until `pquantproxy coverage` shows no monitor passes from any guard before
you rely on enforce.

To use your own pquantproxy config file for the guards instead of the one
rendered from these values, pass it with `--set-file config=pquantproxy.yaml`.

## What the chart sets for you

- `PQUANTPROXY_MEMORY_LIMIT_MIB` from the memory limit, so the Go garbage
  collector keeps the heap under 90% of it.
- A 5 second `preStop` sleep (Kubernetes 1.30 and later), so a pod leaves
  the Service endpoints before it drains.
- A PodDisruptionBudget, topology spread and (optionally) an autoscaler.
- `failureModeAllow: auto`: gateways may let requests through when no
  guard answers only while nothing enforces. NOTES shows the value to use in
  Istio's mesh config; the Envoy Gateway SecurityPolicy gets it directly.
- An alert when a guard's key set is more than an hour old, and others for
  signing errors, dropped decision log lines and refused config changes.

## Values

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| admin.tokenSecret.key | string | `"token"` | Key in that Secret. |
| admin.tokenSecret.name | string | `""` | Secret holding a token (32 characters or more) that /status, /coverage and /metrics on the admin port then require. Health probes stay open. The ServiceMonitor sends it. Empty: the admin port has no token, so limit who can reach it (networkPolicy.enabled). |
| config | string | `""` | A complete pquantproxy config for the guards, used instead of the one this chart renders from the values below. Use with: --set-file config=pquantproxy.yaml |
| decisionLog.persistence | bool | `false` | Keep decision logs on a volume per guard (the guards then run as a StatefulSet). Off: logs go to stdout. |
| decisionLog.size | string | `"5Gi"` | Volume size per guard. |
| decisionLog.storageClass | string | `""` | Storage class. Empty: the cluster default. |
| edge.affinity | object | `{}` | Affinity for edge pods. |
| edge.enabled | bool | `false` | Run an edge in front of an identity provider in this cluster. |
| edge.host | string | `""` | Host name clients use to reach the edge; empty matches any host. |
| edge.idpName | string | `""` | Name of that IdP in the registry (idps). |
| edge.idpURL | string | `""` | URL of the identity provider's service, for example http://keycloak.idp:8080. |
| edge.nodeSelector | object | `{}` | Node selector for edge pods. |
| edge.pdb.minAvailable | int | `1` | Edge copies that must stay up during voluntary disruptions. |
| edge.podAnnotations | object | `{}` | Extra pod annotations. |
| edge.replicas | int | `2` | Edge copies. |
| edge.resources | object | `{"limits":{"memory":"256Mi"},"requests":{"cpu":"100m","memory":"64Mi"}}` | CPU and memory for the edge. |
| edge.tls.secretName | string | `""` | Secret of type kubernetes.io/tls with the edge's certificate. |
| edge.tolerations | list | `[]` | Tolerations for edge pods. |
| edgeSidecar.enabled | bool | `false` | Render an edge config for a sidecar in the pods of an identity provider you host (Keycloak, Authentik). Hosted IdPs (Okta, Auth0) need the edge as its own proxy (edge.enabled) instead. Install prints the containers to add. Uses the signer and keyset settings below. |
| edgeSidecar.host | string | `""` | Host name clients use to reach the edge; empty matches any host. |
| edgeSidecar.idpName | string | `""` | Required: name of the IdP in the registry (idps). |
| edgeSidecar.namespace | string | `""` | Namespace of the IdP's pods. The ConfigMap goes there; copy the TLS, key set root and (with signer.type local) key Secrets there too. |
| edgeSidecar.port | int | `8443` | Port the edge listens on. Point the IdP's public Service at it. |
| edgeSidecar.tlsSecretName | string | `""` | Required: Secret (type kubernetes.io/tls) in that namespace with the listener certificate. |
| edgeSidecar.upstream | string | `"http://127.0.0.1:8080"` | The IdP inside the pod. Make it listen on 127.0.0.1 only, so token requests cannot go around the edge. |
| envoyGateway.enabled | bool | `false` | Render an Envoy Gateway SecurityPolicy (extAuth) per entry in policies. |
| failureModeAllow | string | `"auto"` | Whether gateways let requests through when no guard answers. auto: true only when no rule enforces. Or true / false. |
| guard.affinity | object | `{}` | Affinity for guard pods. |
| guard.front | string | `"authz"` | authz (a gateway such as Istio or Envoy asks the guard) or inline (the guard proxies traffic to guard.upstreams). |
| guard.hpa.enabled | bool | `true` | Scale on CPU between minReplicas and maxReplicas. |
| guard.hpa.maxReplicas | int | `10` | Most copies the autoscaler starts. |
| guard.hpa.minReplicas | int | `3` | Fewest copies the autoscaler keeps. |
| guard.hpa.targetCPU | int | `70` | Target CPU use, in percent of requests. |
| guard.nodeSelector | object | `{}` | Node selector for guard pods. |
| guard.pdb.minAvailable | int | `2` | Copies that must stay up during voluntary disruptions. |
| guard.replicas | int | `3` | Guard copies. Run at least 2 before you enforce. |
| guard.resources | object | `{"limits":{"memory":"256Mi"},"requests":{"cpu":"100m","memory":"64Mi"}}` | CPU and memory. The memory limit is passed to pquantproxy as PQUANTPROXY_MEMORY_LIMIT_MIB. |
| guard.routes | list | `[]` | Guard routes. Empty: one route that covers every host and path. |
| guard.tlsSecretName | string | `""` | Inline only: Secret of type kubernetes.io/tls with the listener certificate. |
| guard.tolerations | list | `[]` | Tolerations for guard pods. |
| guard.topologySpread | string | `"zone"` | Spread copies across zone, hostname or none. |
| guard.trustedProxies | list | `["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"]` | Networks (CIDR) allowed to send X-Forwarded-* headers to forward-auth. |
| guard.upstreams | list | `[]` | Inline only: URLs of the protected service. |
| idps | list | `[]` | The IdP registry, in the config v2 shape (see the configuration reference). |
| image.pullPolicy | string | `"IfNotPresent"` | Image pull policy. |
| image.repository | string | `"ghcr.io/sullom101/pquantproxy"` | Image repository. |
| image.tag | string | `""` | Image tag. Default: the chart's appVersion. |
| imagePullSecrets | list | `[]` | Secrets for pulling the image from a private registry. |
| istio.enabled | bool | `false` | Render an Istio AuthorizationPolicy (action CUSTOM) per entry in policies. |
| istio.provider | string | `"pquantproxy"` | Name of the extension provider in Istio's meshConfig. |
| keyset.rootSecretName | string | `""` | Existing Secret holding the edge's SLH-DSA root key folder (pquantproxy root init -dir). |
| keyset.signedSecretName | string | `""` | Or a key set signed offline (pquantproxy root sign): Secret with keyset.json. |
| monitoring.grafanaDashboard | bool | `true` | ConfigMap with the coverage dashboard, for the Grafana sidecar. |
| monitoring.prometheusRule | bool | `true` | PrometheusRule with pquantproxy's alerts. |
| monitoring.serviceMonitor | bool | `false` | ServiceMonitor for the Prometheus Operator. |
| networkPolicy.enabled | bool | `false` | Allow guard traffic only from the listed namespaces and the admin port only from monitoring. |
| networkPolicy.gatewayNamespaceLabels | list | `[{"kubernetes.io/metadata.name":"istio-system"}]` | Labels of namespaces whose pods (gateways, sidecars) call the guards. |
| networkPolicy.monitoringNamespaceLabels | list | `[{"kubernetes.io/metadata.name":"monitoring"}]` | Labels of namespaces allowed to scrape the admin port. |
| podSecurityContext | object | `{"runAsGroup":65532,"runAsNonRoot":true,"runAsUser":65532,"seccompProfile":{"type":"RuntimeDefault"}}` | Pod security context. pquantproxy runs as a non-root user. |
| policies | list | `[]` | Gateway bindings: {name, namespace, selector (pod labels, Istio), targetRefs (Envoy Gateway), paths, notPaths, forms}. With both istio and envoyGateway on, an entry with targetRefs and no selector goes to Envoy Gateway only, and an entry without targetRefs to Istio only. forms: true sends request bodies up to 64 KiB to the guard, so SAML and WS-Federation form logins are checked; without it the guard never sees forms and lets them through. Use it on the login (ACS) paths only: larger bodies get 413. |
| policy.default.mode | string | `"monitor"` | monitor, enforce or off for logins no rule matches. |
| policy.rules | list | `[]` | Policy rules, in the config v2 shape. The first match wins. |
| profile | string | `"default"` | default, or cnsa2 for the CNSA 2.0 suite (ML-DSA-87, ML-KEM-1024 only). |
| securityContext | object | `{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"readOnlyRootFilesystem":true}` | Container security context. |
| serviceAccount.annotations | object | `{}` | Annotations, for example for IRSA (eks.amazonaws.com/role-arn) or Workload Identity. |
| sidecar.enabled | bool | `false` | Render a guard config for a sidecar in your own pods. The chart cannot add containers to pods it does not own: install prints the container to add. Mode changes (helm upgrade) reach the sidecar by hot reload. |
| sidecar.namespace | string | `""` | Namespace of the pods that run the sidecar. The ConfigMap goes there. |
| sidecar.port | int | `8081` | Port the sidecar listens on. Point your Service at it. |
| sidecar.tlsSecretName | string | `""` | Required: Secret (type kubernetes.io/tls) in that namespace with the listener certificate. pquantproxy serves logins over TLS only. |
| sidecar.upstream | string | `"http://127.0.0.1:8080"` | The app inside the pod. Make it listen on 127.0.0.1 only, so traffic cannot go around the guard. |
| signer.awsKms.fallbackKeyId | string | `""` | Optional second key, used for 60s after two failures in a row. |
| signer.awsKms.keyId | string | `""` | KMS key ARN or alias (ML_DSA_65 or ML_DSA_87). |
| signer.awsKms.region | string | `""` | AWS region. Default: from the standard AWS environment. |
| signer.awsKms.roleArn | string | `""` | Optional role to assume. |
| signer.local.keys | object | `{}` | Or the key files themselves (file name to content). Kept in a Secret the chart creates. For trials only. |
| signer.local.secretName | string | `""` | Existing Secret holding a key folder (pquantproxy keys generate -dir). |
| signer.type | string | `"aws-kms"` | local (keys in a Secret; for trials), aws-kms, vault-transit or vault-kv. |
| signer.vault.address | string | `""` | Vault address, for example https://vault.vault.svc:8200. |
| signer.vault.authRole | string | `""` | Vault Kubernetes auth role. |
| signer.vault.caSecretName | string | `""` | Secret with ca.crt for Vault's certificate. |
| signer.vault.kvPath | string | `""` | KV v2 secret path holding the seed (MOUNT/PATH), for vault-kv. |
| signer.vault.transitKey | string | `""` | Transit key name, for vault-transit. |
| trust.secretName | string | `""` | Secret mounted at /etc/pquantproxy/trust in guards and edges: pinned root public keys, CA bundles, public key folders the idps entries name. |
