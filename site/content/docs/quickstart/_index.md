---
title: "Quickstart"
weight: 1
---

In about five minutes you'll run a complete pquantproxy setup on your laptop
and watch it allow, block and monitor requests, then print the evidence
report you'd give an auditor.

What runs (all in Docker, nothing installed on your machine):

```mermaid
flowchart LR
  client["client<br/>(the walkthrough)"]
  edge["pquantproxy edge"]
  kc["Keycloak<br/>(your IdP, unchanged)"]
  envoy["Envoy"]
  guard["pquantproxy guard"]
  api["echo API<br/>(your app, unchanged)"]
  client -- "post-quantum TLS" --> edge --> kc
  client -- "post-quantum TLS" --> envoy -- "ext_authz" --> guard
  envoy --> api
```

- **Keycloak** issues normal RS256 tokens. It knows nothing about post-quantum
  cryptography.
- The **edge** sits in front of Keycloak and adds a post-quantum
  countersignature (ML-DSA-65) to every token Keycloak issues.
- **Envoy** asks the **guard** about every request. The guard enforces on
  `/orders` and only monitors on `/reports`.
- The **echo API** shows what reached the app.

## What you need

- Docker with Compose v2 (`docker compose version` prints 2.x). Podman
  works too: start `podman machine`, point Compose at it, then use the same
  `docker compose` commands:

  ```bash
  export DOCKER_HOST=unix://$(podman machine inspect --format '{{.ConnectionInfo.PodmanSocket.Path}}')
  ```
- About 2 GB of free memory, and about 3 GB of free disk for the images
  (Keycloak alone is about 500 MB) and the build. No ports are opened on your machine: the
  stack talks over its own Docker network.
- A clone of this repository. Run every command from its root folder:

  ```bash
  git clone https://github.com/sullom101/pquantproxy.git
  cd pquantproxy
  ```

## Run it

```bash {data-test="quickstart"}
docker compose -f deploy/compose/quickstart/compose.yaml run --build --rm client
```

The first run builds the image and downloads Keycloak and Envoy (about
1.5 GB), which takes a few minutes. Compose starts the stack in the background, then runs the
`client`, which waits for everything to start, walks through four requests
and prints the report. The command exits with 0 when everything behaved as
expected.

## What you'll see

```text
== 1. Get a token through the edge
   Keycloak issued the token; the edge added a post-quantum countersignature (5012 bytes in all).

== 2. Call the enforced /orders route with it
   ALLOWED  200  the guard checked the countersignature (key ml-dsa-65-...) and passed the original token to the app.

== 3. Get a token straight from Keycloak, skipping the edge, and call /orders
   BLOCKED  401  reason "missing": no post-quantum signature. A token forged with a broken IdP key gets the same answer.

== 4. Call the /reports route (monitor mode) with the same unsigned token
   PASSED (monitor)  200  the app got the request; the guard logged reason "missing" so you can see it before you enforce.

== 5. Evidence: pquantproxy report
# Post-quantum login evidence report
...
quickstart: done. Allowed, blocked and monitor-mode requests all behaved as expected.
```

Your token size and key ID will differ: keys are made fresh on every run.

What happened:

1. The token from step 1 is `pqw2.<original token>.<countersignature>`. The
   edge made the countersignature over a hash of Keycloak's exact token.
2. The guard verified it, removed it, and passed `Bearer <original token>` to
   the app, plus a `PQ-Verified-KID` header. The app didn't change.
3. A token that never went through the edge has no countersignature, so the
   enforced route refuses it. That is exactly what happens to a token forged
   with a stolen or broken RSA key: it can't get a countersignature.
4. In monitor mode the same request passes, and the decision log records
   that it would have been blocked. This is how you roll out safely.
5. `pquantproxy report` reads the guard's decision log and summarizes what was
   allowed, blocked and monitored.

## Clean up

```bash {data-test="quickstart"}
docker compose -f deploy/compose/quickstart/compose.yaml down -v
```

This removes the containers and the volume with the demo keys.

## Look around while it runs

The stack keeps running until you clean up. Run the walkthrough again, or
ask the guard how much traffic was signed:

```bash
docker compose -f deploy/compose/quickstart/compose.yaml run --rm client
docker compose -f deploy/compose/quickstart/compose.yaml exec guard pquantproxy coverage -admin http://127.0.0.1:9090
```

The configs are in `deploy/compose/quickstart/pquantproxy/`. Try switching
`/reports` to `mode: enforce` in `guard.yaml` (this changes a file in your
checkout; `git checkout deploy/compose/quickstart` puts it back), restart the guard with
`docker compose -f deploy/compose/quickstart/compose.yaml restart guard`, and
run the client again: step 4 now fails, because the route blocks unsigned
tokens.

## If something goes wrong

| What you see | What to do |
| --- | --- |
| `Cannot connect to the Docker daemon` | Start Docker Desktop (or the Docker service) and run the command again. |
| `no token from the edge after 3 minutes` | Keycloak is slow to start on small machines. Give Docker more memory and run the command again. |
| `a countersigned token on /orders got 503` | The guard hasn't fetched the edge's key set yet. Run the client again: `docker compose -f deploy/compose/quickstart/compose.yaml run --rm client`. |

## Next steps

- [Concepts](/docs/concepts/): edge, guard, egress and policy in a few minutes.
- [Rollout](/docs/rollout/): from a first scan to enforcing per IdP.
- [Gateways](/docs/gateways/) and [IdPs](/docs/idps/): connect your own.
