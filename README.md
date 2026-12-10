# pquantproxy

**One post-quantum login policy across every identity provider you run, and the evidence to prove it is enforced.**

[![CI](https://github.com/sullom101/pquantproxy/actions/workflows/ci.yml/badge.svg)](https://github.com/sullom101/pquantproxy/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/sullom101/pquantproxy.svg)](https://pkg.go.dev/github.com/sullom101/pquantproxy)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/sullom101/pquantproxy/badge)](https://scorecard.dev/viewer/?uri=github.com/sullom101/pquantproxy)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/sullom101/pquantproxy?include_prereleases)](https://github.com/sullom101/pquantproxy/releases)
[![Docs](https://img.shields.io/badge/docs-sullom101.github.io%2Fpquantproxy-blue.svg)](https://sullom101.github.io/pquantproxy/)

**Documentation:** [sullom101.github.io/pquantproxy](https://sullom101.github.io/pquantproxy/) has the quickstart, IdP and gateway guides, operations and the full reference.

Most companies don't run one identity provider. There is a staff IdP, a customer IdP, a partner's SAML IdP, a Keycloak that a team set up years ago, and a provisioning tool calling SCIM with a static token. Every login they issue is signed with RSA or elliptic curves, which a large quantum computer would break.

Each of those IdPs will add post-quantum signatures on its own schedule, and some never will. You can't switch them all on one day, and you can't change every app that checks their tokens.

Meanwhile buyers already ask. Customers, auditors and the CNSA 2.0 vendor questionnaire want to know which logins are post-quantum protected today, and how you know.

## Enforce · Policy · Evidence

**Enforce.** A pquantproxy *edge* sits in front of each IdP and adds an ML-DSA countersignature to every token, SAML response and WS-Federation login it issues. A *guard* in front of each app checks it, either inline as a reverse proxy or behind your gateway through Envoy `ext_authz` or HTTP forward-auth. An IdP that already signs ML-DSA tokens needs no edge: the guard verifies those natively. Neither your IdPs nor your apps change.

**Policy.** One config lists every IdP and how it is trusted. Rules decide `monitor`, `enforce` or `off` per IdP, protocol, route and path, so you can enforce your staff IdP while a partner's stays in monitor. `pquantproxy enforce` switches one rule at a time, without a restart, and refuses while the last 24 hours of guard traffic show it would still block someone.

**Evidence.** Every decision is written to a decision log with a reason code. `pquantproxy report` turns the logs into a dated report: coverage per IdP, what was blocked, what still passes only because of monitor mode, which algorithms and keys are in use, and how that maps to the CNSA 2.0 questionnaire.

## How it fits together

```mermaid
flowchart LR
  C[Client] -- "ML-KEM TLS" --> E[pquantproxy edge]
  E --> I1[Legacy IdP<br/>RSA]
  N[IdP with native<br/>ML-DSA tokens] -.-> C
  C -- "token + ML-DSA countersignature" --> G[Gateway or<br/>pquantproxy guard]
  G -- "ext_authz / forward-auth" --> Q[pquantproxy guards]
  G --> A[Your app]
  Q -- "decision log" --> R[pquantproxy report]
```

The edge countersigns what the IdP issues and publishes its public keys as a key set signed by an SLH-DSA root. Guards fetch that key set, cache it, and check every login against the policy. A login forged with a stolen or cracked RSA key has no valid countersignature, so an enforced rule blocks it. The [concepts page](site/content/docs/concepts.md) explains each piece.

## Quickstart in 5 minutes

Needs Docker or Podman (with Podman, first run `export DOCKER_HOST=unix://$(podman machine inspect --format '{{.ConnectionInfo.PodmanSocket.Path}}')`). The first run downloads about 1.5 GB of images. This starts Keycloak, an edge, Envoy, guards and an echo API, then a client that walks through four requests and prints the evidence report:

```sh
docker compose -f deploy/compose/quickstart/compose.yaml run --build --rm client
```

```text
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

Clean up with `docker compose -f deploy/compose/quickstart/compose.yaml down -v`. The [quickstart page](site/content/docs/quickstart/_index.md) explains each step, and a test runs its commands exactly as written. No Docker? `make demo` runs a similar walk-through with Go only, including an IdP that signs ML-DSA tokens itself.

## Install

**From source.** Go 1.27 or newer: `make build` writes the binaries to `dist/bin`, and `make image` builds the container image. Use this to try an unreleased commit; for anything else, install a release as below.

**Binary.** Download the archive for your platform and `checksums.txt` from the [releases page](https://github.com/sullom101/pquantproxy/releases), then check the signature before you install ([how](site/content/docs/security/verify-release.md)):

```sh
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/sullom101/pquantproxy/.github/workflows/release.yml@refs/tags/v${VERSION}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com checksums.txt
sha256sum --ignore-missing -c checksums.txt
```

**Container.** `ghcr.io/sullom101/pquantproxy:${VERSION}`, signed with cosign, with an SBOM attached. Pin it by digest in production.

**Helm.** `helm install pquantproxy ./charts/pquantproxy -n pquantproxy --create-namespace -f my-values.yaml` ([guide](site/content/docs/kubernetes/_index.md)).

## Works with

| | Tested in CI against the real software | Tested in CI against a simulation of the vendor's API | Not yet verified against the real service |
| --- | --- | --- | --- |
| **Gateways** | Envoy (`ext_authz`), NGINX and Traefik (forward-auth), Istio and Envoy Gateway (nightly Kubernetes test), standalone inline guard | | Caddy |
| **Identity providers** | Keycloak and authentik (OIDC and SAML), Authelia, the demo IdP with native ML-DSA tokens | Okta, Auth0 | Entra ID, ADFS, Ping, Cognito |
| **Key stores** | Local files, Vault KV, OpenBao Transit (ML-DSA-44, -65 and -87 keys) | AWS KMS, Vault Enterprise Transit | |

"Real software" means the integration suite starts the actual product in containers and runs logins or signatures through it on every change. "Simulation" means a test server that copies the vendor's request and response formats, used where the vendor offers no self-hosted version; AWS KMS also has an opt-in test against a real key (`PQUANTPROXY_TEST_AWS_KMS_KEY_ID`). For anything in the last column, roll out in monitor mode first and check the decision log before you enforce.

Gateway guides are in [site/content/docs/gateways](site/content/docs/gateways/_index.md), IdP guides in [site/content/docs/idps](site/content/docs/idps/_index.md), and ready-to-copy configs in [deploy/](deploy/README.md).

## Who does what

Neither team changes its IdP or app code. Each runs one setup command, the identity team hands over a folder of public keys, and nothing is blocked until both agree to enforce a route.

```mermaid
flowchart TB
  subgraph idt["Identity team: owns the IdPs"]
    direction LR
    e1["pquantproxy init edge<br/>point it at the IdP"] --> e2["Send logins through the edge<br/>IdP config unchanged"] --> e3["Share pq-edge/trust-bundle<br/>public keys only"]
  end
  subgraph bet["Backend team: owns the apps and APIs"]
    direction LR
    g1["pquantproxy init guard -trust ...<br/>name your gateway"] --> g2["Paste the gateway snippet<br/>app code unchanged"] --> g3["Guards start in monitor<br/>nothing is blocked yet"]
  end
  subgraph both["Both teams, one route at a time"]
    direction LR
    c["pquantproxy coverage<br/>unsigned traffic left"] --> f["pquantproxy enforce<br/>refuses if unsafe"] --> r["pquantproxy report<br/>evidence for auditors"]
  end
  idt -. "trust bundle" .-> bet
  bet --> both
```

## Roll out in six commands

```sh
pquantproxy scan -issuer https://login.example.com/realms/corp -endpoint https://api.example.com
pquantproxy init edge -dir pq-edge -idp-url http://127.0.0.1:8080 -idp-name corp -issuer https://login.example.com/realms/corp
pquantproxy init guard -dir pq-guard -gateway envoy -trust pq-edge/trust-bundle -admin 10.0.0.11:9090   # on each guard host, with its own private address
pquantproxy coverage -admin http://10.0.0.11:9090,http://10.0.0.12:9090
pquantproxy enforce -config pq-guard/pquantproxy.yaml -idp corp -admin http://10.0.0.11:9090,http://10.0.0.12:9090
pquantproxy report -logs 'pq-guard/decisions.jsonl*' -config pq-guard/pquantproxy.yaml -out evidence.html
```

`scan` shows what your IdP and apps support today. `init` writes a working config and `NEXT_STEPS.md`. `-issuer` is the `iss` value in the IdP's tokens: it lets guards recognise a forged token that claims to be from `corp`. `init edge` uses the same value for SAML; if your IdP's SAML `<Issuer>` differs (Entra ID and Okta), pass `-saml-entity-id` too, or a forged SAML login will not be blocked. The edge logs a warning when it countersigns a login from an issuer it does not list.

Guards start in monitor mode: they log logins without a post-quantum signature but block nothing. `-admin` on `init guard` is where the guard answers `coverage` and `enforce`; use a private address that the machine running those commands can reach, never a public one. (On one machine with the edge, use `127.0.0.1:9091`, since the edge has `127.0.0.1:9090`.) `coverage` shows, per IdP and route, whether it is safe to enforce. `enforce` refuses when the guards, over the last 24 hours, saw a request it would block or one that matched no IdP; when fewer than 2 guards run; and when a guard restarted within the last 24 hours, because a guard forgets what it saw when it restarts. A test runs these commands and checks that a forged token and a forged SAML login are both blocked at the end. The [rollout guide](site/content/docs/rollout.md) walks through each step.

`report` is a command, not a service: there is nothing extra to host. Run it on any machine that can read the guards' decision logs (a laptop with copied files, a CI job, or a scheduled job), and share the HTML file it writes. The [report guide](site/content/docs/evidence/report.md#where-to-run-it) shows each option.

## Example policy

The IdP and policy part of a guard config (a full config also needs `routes`; `init guard` writes one):

```yaml
version: 2
idps:
  - name: okta-staff
    issuers: ["https://corp.okta.com/oauth2/default"]
    countersigned_by:
      keyset_url: https://edge-okta.internal/.well-known/pquantproxy/keyset
      roots: [trust/okta-root.jwk]
  - name: pq-idp
    issuers: ["https://login.example.com"]
    native: {audiences: [orders-api]}
policy:
  default: {mode: monitor}
  rules:
    - {name: enforce-staff, match: {idp: okta-staff}, mode: enforce}
    - {name: scim-everywhere, match: {protocol: scim}, mode: enforce, accept: [countersig]}
    - {name: health, match: {path_prefix: /healthz}, mode: off}
```

Every setting is in the [config reference](site/content/docs/reference/config.md).

## What the evidence looks like

From `pquantproxy report -format md`, after `make demo`:

| IdP | Protocol | Checked | PQ-verified | Share | By countersignature | By native ML-DSA | Monitor passes | Denied |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| idp | oidc | 3 | 1 | 33.3% | 1 | 0 | 1 | 1 |
| idp | saml | 2 | 1 | 50.0% | 1 | 0 | 0 | 1 |
| pq-idp | oidc | 1 | 1 | 100.0% | 0 | 1 | 0 | 0 |
| scim | scim | 1 | 1 | 100.0% | 1 | 0 | 0 | 0 |
| unknown | scim | 1 | 0 | 0.0% | 0 | 0 | 0 | 1 |

The `unknown` row is the demo's stolen SCIM token sent straight to the app: SCIM tokens are opaque, so it matches no IdP, and the rule that enforces the `scim` protocol blocks it. The full report adds the enforcement history, the remaining classical paths with a fix for each, the cryptography inventory, key-set rotations and the questionnaire mapping ([sample and fields](site/content/docs/evidence/report.md)).

## Staying up

A login check that goes down takes logins with it, so:

- **Guards are stateless.** Run three or more; any copy answers any request. The chart sets a PodDisruptionBudget and spreads guards across zones.
- **Key sets are cached on disk.** An unreachable edge or an expired key set never stops a running guard; it raises an alert instead. A guard that starts for the first time (a new pod, for example) needs to reach the edge once, and the key set it gets must not have expired.
- **Config changes don't need restarts.** A broken config is refused and the old one keeps running.
- **Shutdown drains.** A stopping guard reports not ready first, then finishes requests in flight.
- **Fail-open is tied to policy.** While nothing enforces, a guard outage must not stop logins: the Envoy, Istio and Envoy Gateway configs that `init guard` writes let requests through when no guard answers, and so does the Helm chart. Once something enforces, the gateway must refuse them instead. The Helm chart switches by itself (for Istio it prints the value to set); with `init guard` configs you set it, and `pquantproxy enforce` tells you when.

Each failure and what pquantproxy does about it: [high availability](site/content/docs/operations/high-availability.md).

## Security

- [Threat model](site/content/docs/security/threat-model.md): what pquantproxy protects, what it doesn't, and the test behind each claim.
- Releases are reproducible, with SBOMs, cosign signatures and SLSA provenance ([verify a release](site/content/docs/security/verify-release.md)).
- Report a vulnerability privately: [SECURITY.md](SECURITY.md).
- **Status: not audited yet.** An external audit is planned before 1.0. Until then, monitor mode is the safe default: it gives you coverage and the evidence report, and a guard outage cannot stop logins. Enforcing puts unaudited code in the login path against a threat that is not here yet; treat that as a risk you accept on purpose, route by route.

## Limits

- **Traffic recorded before you deploy stays as weak as it was.** Nothing can fix that.
- **Hops behind pquantproxy are classical.** Edge to IdP and guard to app use whatever those systems support. Keep them on one host or pod.
- **Stolen tokens still work until they expire.** Countersignatures don't change bearer tokens. Keep lifetimes short.
- **Requests the guard never sees pass unchecked.** Make the guard the only way in, and send SAML form bodies to it.
- **TLS certificates are still classical.** That matters only against an attacker with a quantum computer at the moment of connection.
- **A compromised edge can sign anything.** Protect it and its keys like the IdP itself.

## Can signatures wait?

Partly. A forged signature needs a quantum computer at the moment of forging, so it is less urgent than encryption. But each IdP moves on its own schedule and a safe rollout takes months, so start in monitor mode now. [The full answer](site/content/docs/why.md#can-signatures-wait).

## Contributing and license

Contributions are welcome: read [CONTRIBUTING.md](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md). `make ci` runs what CI runs on a pull request; `make integration` and `make e2e` need Docker. Release notes are in [CHANGELOG.md](CHANGELOG.md).

Licensed under [Apache-2.0](LICENSE).
