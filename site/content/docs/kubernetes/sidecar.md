---
title: "Sidecars: guard and edge"
weight: 30
---

pquantproxy can run inside the pod it protects: the **guard** next to an
app, and the **edge** next to an identity provider (IdP) you host. The
chart cannot add containers to pods it does not own, so for each it renders
the config as a ConfigMap in your namespace, and `helm install` prints the
containers to paste into your pod spec.

## Guard next to an app

Use the guard sidecar when an app has no mesh or gateway in front of it, or when
you want the check to happen inside the app's own pod. The guard runs as a
second container next to the app. It is an inline guard: it takes the
request on its own TLS port, checks the countersignature, and passes the
request to the app on `127.0.0.1`.

The end-to-end test runs this setup on kind: a countersigned token gets
200, and an unsigned token gets 401 after the mode change reaches the
sidecar.

### How it works

```
client ──TLS──▶ Service :8443 ──▶ pod: [ pquantproxy guard :8443 ] ──▶ [ app 127.0.0.1:8080 ]
```

- The app listens on `127.0.0.1` only, so nothing can reach it without
  passing the guard.
- The Service points at the guard's port, not the app's.
- The guard serves TLS only. It carries logins, so plain HTTP is refused
  when the config loads.

### Values

```yaml
sidecar:
  enabled: true
  namespace: shop                 # the namespace of the app's pods
  port: 8443                      # the port the guard listens on in the pod
  upstream: http://127.0.0.1:8080 # where the app listens inside the pod
  tlsSecretName: storefront-tls   # kubernetes.io/tls Secret in that namespace
```

The chart cannot add a container to your Deployment. Instead it renders a
ConfigMap named `<release>-sidecar` in `sidecar.namespace`, with the guard
config, and `helm install` prints the container and volumes to paste into
your pod spec. The printed snippet mounts:

| Volume | From | Path |
|---|---|---|
| config | ConfigMap `<release>-sidecar` | `/etc/pquantproxy/config` |
| cache | `emptyDir` | `/var/lib/pquantproxy` |
| trust | the trust Secret (copy it into the app namespace) | `/etc/pquantproxy/trust` |
| tls | `sidecar.tlsSecretName` | `/etc/pquantproxy/tls` |

The sidecar uses the same `idps` and `policy` as the guards, so one
`helm upgrade` changes both.

### Changing modes

The sidecar reloads its config every 10 seconds. When you change a rule from
monitor to enforce with `helm upgrade`, Kubernetes updates the ConfigMap in
the pod and the sidecar picks it up, with no restart. Kubernetes can take
about a minute to update a mounted ConfigMap.

Changes to the port, the upstream or the TLS Secret need a pod restart
(`kubectl rollout restart deploy/<app>`), because they change the listener.

### What can go wrong

- **`sidecar.tlsSecretName is required`**: the guard serves logins over TLS
  only. Create a `kubernetes.io/tls` Secret in the app namespace first.
- **The app is still reachable directly**: the app listens on `0.0.0.0`, or
  the Service points at the app's port. Bind the app to `127.0.0.1` and point
  the Service at the guard's named port `pq-guard`.
- **The pod never gets ready**: the trust Secret is missing from the app
  namespace. Secrets cannot be read across namespaces; copy it.

## Edge next to an IdP you host

Use the edge sidecar for an IdP that runs in your cluster, such as Keycloak
or Authentik, when you want the countersignature added inside the IdP's
own pod instead of by a separate edge Deployment (`edge.enabled`). Hosted
IdPs (Okta, Auth0, Entra ID) cannot run your containers: use a separate
edge for those (see [Okta](/docs/idps/okta/) and the
[Okta and Auth0 demo](/docs/quickstart/hosted-idps/)).

The end-to-end test runs this setup on kind: an IdP and the edge in one
pod. The edge publishes a key set signed by the root, and the shared guards
accept the tokens it countersigns while they refuse unsigned ones.

```
client ──TLS──▶ Service :8443 ──▶ pod: [ pquantproxy edge :8443 ] ──▶ [ IdP 127.0.0.1:8080 ]
```

```yaml
edgeSidecar:
  enabled: true
  namespace: idp                  # the namespace of the IdP's pods
  port: 8443                      # the port the edge listens on in the pod
  upstream: http://127.0.0.1:8080 # where the IdP listens inside the pod
  idpName: corp                   # the IdP's name in idps
  host: login.example.com         # optional: only this host name
  tlsSecretName: login-tls        # kubernetes.io/tls Secret in that namespace
```

The edge sidecar uses the chart's `signer` and `keyset` settings, so it
signs with the same keys as a shared edge would. The chart renders the
ConfigMap `<release>-edge-sidecar`, and `helm install` prints:

- **Init containers** that copy the signing keys (with `signer.type:
  local`) and the key set root into a private in-memory folder. Kubernetes
  mounts Secrets readable by a group, which pquantproxy refuses for private
  keys.
- **The edge container**, with its admin port on `127.0.0.1:9902` so it
  does not clash with the IdP's ports.
- **The volumes.** Copy these Secrets into the IdP's namespace first: the
  TLS Secret, the key set root (`keyset.rootSecretName` or
  `keyset.signedSecretName`) and, with local keys, the key Secret.

With a Vault signer, the IdP pod's service account must be allowed by the
Vault role, and the pod needs `automountServiceAccountToken: true`. With
AWS KMS, give the IdP pod's service account the KMS permissions.

### Things to check

- **Make the IdP listen on `127.0.0.1` only**, or keep its own port off
  every Service. Otherwise clients can get tokens without the
  countersignature, and coverage shows them as `missing`.
- **Point clients and guards at the edge's port.** Guards fetch the key
  set from `https://<IdP host>:<port>/.well-known/pquantproxy/keyset`.
- **The IdP's issuer stays the same.** The edge forwards the client's Host
  header, so the IdP keeps building URLs and issuers from its public name.

