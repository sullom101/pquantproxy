---
title: "Istio"
weight: 20
---

Istio uses Envoy's `ext_authz` filter under the hood. You register the
guard once as an extension provider in the mesh config, then an
`AuthorizationPolicy` with `action: CUSTOM` sends the requests for an app
to it. The sidecar (or ingress gateway) of the app asks the guard before
the request reaches the app.

This page covers the files `pquantproxy init guard -gateway istio` writes. If
you install the guards with the Helm chart, read
[Istio with the Helm chart](/docs/kubernetes/istio/) instead: the chart
renders the policies for you.

Token checks through Istio are tested by the nightly kind end-to-end test
(Istio 1.29, minimal profile). Form checks through Istio
(`includeRequestBodyInCheck`) are documented, not tested in CI.

## 1. Generate the files

```sh
pquantproxy init guard -dir pq-guard -gateway istio -trust pq-edge/trust-bundle -app-host api.example.com
```

The folder gets `pquantproxy.yaml`, `istio-meshconfig.yaml` and
`istio-authorizationpolicy.yaml`. The guard listens on `:9191` (all
addresses) because sidecars in other pods call it:

```yaml
authz:
  grpc_listen: :9191
```

## 2. Run the guard in the cluster

Run it with the [Helm chart](/docs/kubernetes/), or as your own Deployment
with a Service named `pquantproxy` in namespace `pquantproxy` on port 9191 (the
address the snippet uses). Run at least two copies.

## 3. Register the extension provider

Add this to the mesh config (`istioctl install -f`, IstioOperator
`spec.meshConfig`, or the `istio` ConfigMap):

```yaml
meshConfig:
  extensionProviders:
    - name: pquantproxy
      envoyExtAuthzGrpc:
        service: pquantproxy.pquantproxy.svc.cluster.local
        port: 9191
        timeout: 0.5s
        failOpen: true             # set to false before you enforce
        includeRequestBodyInCheck:   # needed to check SAML and WS-Federation forms
          maxRequestBytes: 65536
          allowPartialMessage: false
          packAsBytes: true
```

If you installed with the Helm chart, the Service is `<release>-guard`, for
example `pquantproxy-guard.pquantproxy.svc.cluster.local`.

## 4. Send the app's requests to the guard

Edit the namespace and selector to match your app's pods, then apply:

```yaml
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata:
  name: pquantproxy
  namespace: default        # the app's namespace
spec:
  selector:
    matchLabels:
      app: my-app           # the app's pod labels
  action: CUSTOM
  provider:
    name: pquantproxy
  rules:
    - to:
        - operation:
            hosts: ["api.example.com"]
```

```sh
kubectl apply -f pq-guard/istio-authorizationpolicy.yaml
```

Requests must go through the app's sidecar to be checked. A
`kubectl port-forward` to the pod skips the sidecar, so test from a pod
inside the mesh.

## Failure mode

`failOpen` in the extension provider is Istio's name for Envoy's
`failure_mode_allow`. `pquantproxy init guard` writes `true`, because a new
guard only monitors and a guard outage should not stop logins. Set it to
`false` before any route or policy rule enforces; left `true`, unsigned
logins pass whenever the guards are down. `pquantproxy enforce` reminds you
when its change is the first that enforces, and `pquantproxy check` says
which value your config needs. With the Helm chart, `helm install` prints the right
value in its notes.

## Forms

With `includeRequestBodyInCheck`, the guard checks SAML and WS-Federation
forms. ext_authz cannot change the body, so the `PQCountersig` field stays
in the form your app receives. Without it, forms are not checked at all:
they pass with no decision.

## What can go wrong

- **No request is checked.** The selector does not match the app's pods,
  or the pods have no sidecar. Fix: check the labels with
  `kubectl get pods --show-labels -n <namespace>` and that the namespace
  has sidecar injection on.
- **Every request is refused.** Istio cannot reach the guard Service, so
  `failOpen: false` blocks traffic. Fix: check the `service` name and port
  in the mesh config, and that a NetworkPolicy allows the app's namespace
  to reach the guards on port 9191.
- **403 "No pquantproxy route covers this host and path".** The guard route's
  `match.host` differs from the host the sidecar reports. Fix: leave
  `match.host` empty or set it to the host clients use.
