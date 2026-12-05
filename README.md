# pq-auth-proxy

Put post-quantum protection in front of your login systems without changing them.

`pqproxy` is one small program. You run it in front of your identity provider and in front of your apps. It does two things:

1. **Encrypts connections so recordings can't be decrypted later.** Clients connect with TLS 1.3 using hybrid ML-KEM key exchange. Clients that can't do that are refused.
2. **Adds a second, post-quantum signature to every login.** Tokens (OAuth, OpenID Connect), SAML and WS-Federation logins, and SCIM calls get an ML-DSA signature on top of the one your identity provider already makes. Apps behind the proxy accept a login only if that second signature is valid, so a login forged with a stolen or cracked RSA key is rejected.

Your identity provider and your apps are not modified. You don't need to know cryptography to set it up: there are no algorithms to choose, and `pqproxy check` tells you in plain words what your setup does and what to fix.

> **Status:** reference implementation. Not audited. Read [Limits](#limits) before relying on it.

## Try it in one minute

Needs Go 1.27 or newer. No other dependencies.

```sh
./scripts/demo.sh
```

This starts a pretend identity provider and a pretend app that only know RSA, sets a proxy up in front of each with `pqproxy init`, and walks through a token login, a SAML login and a SCIM call, each followed by a forged version that gets blocked:

```
2. API call through the guard with the wrapped token
   HTTP 200 {... "pq_verified":true,"subject":"billing-service"}
3. API call with a classically valid token but no PQ countersignature
   HTTP 401 post-quantum countersignature missing or invalid
5. SAML login: the IdP's login form through the edge, posted to the app's guard
   HTTP 200 {... "pq_verified":true,"saml_subject":"alice@example.com"}
6. The same SAML response with the countersignature removed
   HTTP 401 post-quantum countersignature missing or invalid
7. SCIM: a legacy provisioning tool posts a user to the local egress proxy over plain HTTP
   HTTP 201 {... "pq_verified":true,"userName":"bob@example.com"}
8. The same SCIM token sent straight to the guard, as someone who stole it would
   HTTP 401 post-quantum countersignature missing or invalid
```

With Docker: `docker compose up --build`, then read the `client` output.

## Set it up for real

Three commands per machine: `init` creates everything, `check` explains it, then run.

**1. In front of your identity provider** (Keycloak, Entra ID, Okta, ADFS, your own login service):

```sh
pqproxy init edge -dir pq-edge -idp-url http://127.0.0.1:8080 -idp-name corp
pqproxy check -config pq-edge/pqproxy.yaml
pqproxy run -config pq-edge/pqproxy.yaml
```

`init edge` creates a signing key, a key-set root, a test certificate, the config and `NEXT_STEPS.md`. It also creates `pq-edge/trust-bundle`: public material only. Copy that folder to each guard. For production keys use `-signer aws-kms`, `vault-transit` or `vault-kv` (see [docs/KEYS.md](docs/KEYS.md)).

**2. In front of each app or API**, for the gateway you already run (or `none` to put pqproxy itself in front):

```sh
pqproxy init guard -dir pq-guard -gateway nginx -trust pq-edge/trust-bundle -app-host api.example.com
pqproxy check -config pq-guard/pqproxy.yaml
pqproxy run -config pq-guard/pqproxy.yaml
```

`-gateway` is one of `envoy`, `istio`, `envoy-gateway`, `nginx`, `traefik`, `caddy` or `none`; init writes the matching gateway snippet next to the config. The guard starts in **monitor** mode: it logs logins that lack the new signature but lets them through, so nothing breaks on day one. When monitor passes stay at zero, switch it on with `pqproxy enforce -config pq-guard/pqproxy.yaml -route app`. The proxy notices the change by itself; no restart.

**3. Roll out in five commands.** Each prints what to do next.

```sh
pqproxy scan -issuer https://login.example.com/realms/corp -endpoint https://api.example.com -cbom crypto.cdx.json
pqproxy init edge ...  &&  pqproxy init guard ...
pqproxy coverage -admin http://guard-1:9090,http://guard-2:9090
pqproxy enforce -config pq-guard/pqproxy.yaml -route app
pqproxy report -logs '/var/log/pqproxy/*.jsonl*' -config pq-guard/pqproxy.yaml -out evidence.html
```

`scan` reads your identity provider and apps (it never sends credentials) and writes a CycloneDX 1.6 cryptography bill of materials. `coverage` shows, per IdP and route, how much traffic carries a post-quantum signature and whether it is ready to enforce. `enforce` refuses while guards still let unsigned requests through or fewer than two guards run; `pqproxy monitor` undoes it. `report` writes evidence for auditors and vendor questionnaires.

**3. Beside a program that calls another service** (SCIM provisioning, backend jobs):

```sh
pqproxy init egress -dir pq-out -target https://api.partner.example
pqproxy run -config pq-out/pqproxy.yaml
```

Then point the program at `http://127.0.0.1:8480` instead of the remote address, and give the receiving side's guard `pq-out/trust-bundle`.

To try everything on one laptop: `pqproxy init quickstart -dir pq-demo`. Run `pqproxy init <edge|guard|egress> -h` for all options; on a terminal, init asks for anything you leave out. Add `-cnsa2` for the CNSA 2.0 parameter sets (ML-KEM-1024, ML-DSA-87).

### What `pqproxy check` looks like

```
What this proxy will do

  Listens on :8443. Clients must use post-quantum key exchange (ML-KEM); others are refused.
  - All requests: app or API at http://127.0.0.1:3000.
      Only logs tokens and SAML logins that lack a post-quantum signature (monitor mode). Nothing is blocked yet.

OK  It will start. 3 thing(s) to look at:

  1. ./pq-app/tls/cert.pem is the self-signed test certificate. Browsers and clients will not trust it. ...
  2. This route is in "monitor" mode, so it does not protect yet. ...
  3. This route has one upstream (http://127.0.0.1:3000). If that stops, logins through it stop too. ...
```

## What it protects

| You use | What the proxy does | Details |
| --- | --- | --- |
| OAuth 2.0 / OpenID Connect | Signs access and ID tokens at the identity provider; apps require the signature | [docs/PROTOCOLS.md](docs/PROTOCOLS.md#oauth-20-and-openid-connect) |
| SAML 2.0, WS-Federation | Signs the login response in the browser form; apps require the signature | [docs/PROTOCOLS.md](docs/PROTOCOLS.md#saml-20-and-ws-federation) |
| SCIM, other REST calls with a bearer token | Sends the call over post-quantum TLS and signs the token | [docs/PROTOCOLS.md](docs/PROTOCOLS.md#scim-and-other-outbound-calls) |
| LDAP, RADIUS over TCP, Kerberos over TCP, database logins | Carries the connection through a post-quantum TLS tunnel | [docs/PROTOCOLS.md](docs/PROTOCOLS.md#ldap-radius-kerberos-tcp-tunnels) |
| Anything else over HTTPS | Post-quantum TLS in front of it | |

## Where to run it

The same binary runs in four ways. Pick by how short you can make the unprotected hop between the proxy and your service.

| Mode | The proxy runs | Start here if | Example |
| --- | --- | --- | --- |
| **Sidecar** | In the same pod as the service | You use Kubernetes. Strongest: the unprotected hop never leaves the pod. | [examples/sidecar](examples/sidecar) |
| **Reverse proxy** | On the same machine as the service | You have a VM or a single server. Simplest. | [examples/reverse-proxy](examples/reverse-proxy) |
| **Gateway** | As one shared entry point for many services | You have many services and want one place to manage. | [examples/gateway](examples/gateway) |
| **Managed** | Operated by someone else for several customers | You run this as a service, each customer with their own keys and certificate. | [examples/managed](examples/managed) |

## Staying up

A login proxy that goes down takes logins with it, so the proxy is built to keep running:

- **No state.** Run two or more copies behind any load balancer. Any copy can serve any request.
- **Failover.** List several copies of a service in `"upstreams"`. The proxy checks their health, skips the ones that are down and retries on another copy when that is safe.
- **Changes without restarts.** New keys, renewed certificates and config edits are picked up automatically. A broken config or half-written file is ignored and the running setup stays in place.
- **Clean shutdown.** On stop, the proxy first tells the load balancer to stop sending traffic, then finishes requests in flight.
- **Signing problems don't block logins.** If signing fails, the identity provider's response is passed through and an alarm metric counts it.
- **Monitor mode** lets you roll out and roll back enforcement with a one-word config change.

See [docs/OPERATIONS.md](docs/OPERATIONS.md) for the failure table, the metrics to alert on and key rotation.

## Limits

- **It can't protect what was already recorded.** Traffic captured before you deploy stays as weak as it was. Rotate long-lived secrets that were sent before.
- **The hop between the proxy and your service is not post-quantum.** Keep it on the same machine or pod. In managed mode that hop crosses the internet unless your service supports post-quantum TLS itself.
- **Certificates are still classical** (ECDSA or RSA), because browsers don't accept post-quantum certificates yet. This matters only against someone with a quantum computer at the moment of connection, not for recordings.
- **Anything that bypasses the app proxy is unprotected.** Make the proxy the only way in.
- **Hosted identity providers** (Okta, Entra ID, Auth0): you can't put a proxy inside their network. The proxy can sit on your custom login domain in front of them, and the hop from the proxy to the provider then uses whatever the provider supports.
- **SAML:** only the browser POST binding is signed. Artifact and redirect bindings get the TLS protection only. Multipart form posts are not inspected.
- **Tunnels** protect the connection but don't add signatures.
- **ML-KEM and ML-DSA are both lattice-based.** TLS keeps classical X25519 alongside ML-KEM as a hedge. A hash-based signature option (SLH-DSA) is planned.
- **Not audited.** Signing keys are files on disk; an HSM or cloud KMS signer is on the roadmap.

## Why now

On 2 December 2026 the NSA [advised an immediate acceleration of the move to post-quantum cryptography](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/), warning that adversaries already collect encrypted traffic to decrypt later. NIST's standards are [FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA)](https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization). Changing every identity provider, SDK and app takes years. This proxy protects logins while that work happens.

## Words used here

| Word | Meaning |
| --- | --- |
| Edge | The proxy in front of your identity provider. It signs. |
| Guard | The proxy in front of an app. It checks signatures. |
| Egress | The proxy beside a program that calls out. It signs outgoing calls. |
| Countersignature | The extra post-quantum signature added on top of the original one. |
| Upstream | The service behind the proxy. |
| Monitor / enforce | Log only / block. |

## Reference

- [docs/CONFIG.md](docs/CONFIG.md): every config field and command-line flag
- [docs/PROTOCOLS.md](docs/PROTOCOLS.md): how each protocol is handled, with wire formats
- [docs/OPERATIONS.md](docs/OPERATIONS.md): high availability, metrics, rotation, troubleshooting

```sh
go test ./...     # includes end-to-end tests over real post-quantum TLS
```

Built on the Go 1.27 standard library only (`crypto/mlkem`, `crypto/mldsa`, `crypto/tls`).

## License

Apache-2.0
