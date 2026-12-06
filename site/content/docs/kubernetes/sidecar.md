---
title: "Guard as a sidecar"
weight: 30
---

Use the sidecar when an app has no mesh or gateway in front of it, or when
you want the check to happen inside the app's own pod. The guard runs as a
second container next to the app. It is an inline guard: it takes the
request on its own TLS port, checks the countersignature, and passes the
request to the app on `127.0.0.1`.

The end-to-end test runs this setup on kind: a countersigned token gets
200, and an unsigned token gets 401 after the mode change reaches the
sidecar.

## How it works

```
client ──TLS──▶ Service :8443 ──▶ pod: [ pquantproxy guard :8443 ] ──▶ [ app 127.0.0.1:8080 ]
```

- The app listens on `127.0.0.1` only, so nothing can reach it without
  passing the guard.
- The Service points at the guard's port, not the app's.
- The guard serves TLS only. It carries logins, so plain HTTP is refused
  when the config loads.

## Values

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

## Changing modes

The sidecar reloads its config every 10 seconds. When you change a rule from
monitor to enforce with `helm upgrade`, Kubernetes updates the ConfigMap in
the pod and the sidecar picks it up, with no restart. Kubernetes can take
about a minute to update a mounted ConfigMap.

Changes to the port, the upstream or the TLS Secret need a pod restart
(`kubectl rollout restart deploy/<app>`), because they change the listener.

## What can go wrong

- **`sidecar.tlsSecretName is required`**: the guard serves logins over TLS
  only. Create a `kubernetes.io/tls` Secret in the app namespace first.
- **The app is still reachable directly**: the app listens on `0.0.0.0`, or
  the Service points at the app's port. Bind the app to `127.0.0.1` and point
  the Service at the guard's named port `pq-guard`.
- **The pod never gets ready**: the trust Secret is missing from the app
  namespace. Secrets cannot be read across namespaces; copy it.
