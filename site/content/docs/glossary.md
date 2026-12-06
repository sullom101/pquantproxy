---
title: "Glossary"
weight: 99
---

The words these docs use, in alphabetical order. The terms in the first
table are used the same way everywhere: in the CLI, logs, metrics, config
and docs.

## Core terms

| Term | Meaning |
| --- | --- |
| **countersignature** | A post-quantum signature that a pquantproxy edge or egress adds to a token, SAML or WS-Federation response, or SCIM call, without changing it. It is bound to that exact value (by its SHA-384 hash), to one use, to one IdP and to a short lifetime. It travels in the `PQ-Countersig` header, the `PQCountersig` form field, or a wrapped bearer token (`pqw2.`). Policy name: `countersig`. |
| **coverage** | The share of checked requests that carried a valid post-quantum signature of an accepted kind. Requests on rules that are `off` are not counted. Live per guard at `/coverage`, merged across guards by `pquantproxy coverage`. |
| **edge** | The pquantproxy role that runs in front of an IdP, on the same host or pod. It passes logins through and countersigns what the IdP issues. It also publishes the signed key set. |
| **egress** | The pquantproxy role that runs beside a program that calls out (for example a SCIM job). It countersigns the program's outbound bearer tokens and dials over post-quantum TLS. |
| **enforce** | A policy mode. Requests without a valid post-quantum signature of an accepted kind are blocked (outcome `deny`). Switch with `pquantproxy enforce`. |
| **evidence** | The record that shows what was enforced and when: the decision log, metrics, and the report `pquantproxy report` writes from them. |
| **guard** | The pquantproxy role that checks requests before they reach your app. It verifies the post-quantum signature, applies the policy, allows or denies, and logs the decision. It runs behind a gateway (ext_authz or forward-auth) or inline as a reverse proxy. |
| **IdP** | Identity provider: the service that issues logins (tokens or SAML responses), such as Keycloak, Entra ID, Okta or ADFS. Each IdP you run has an entry in the IdP registry (`idps:`). |
| **monitor** | A policy mode. Requests without a valid post-quantum signature still pass, and are logged as `monitor_pass`. The default for new guards, and the rollback target (`pquantproxy monitor`). |
| **native token** | A token the IdP signs with ML-DSA itself (RFC 9964). No edge is needed. The guard checks it against the IdP's JWKS. Policy name: `native`. |
| **route** | A set of host names and paths in the config (`routes:`), with the role pquantproxy plays for them (edge, guard or egress). Policy rules, logs and metrics refer to routes by name. |

## Other terms

| Term | Meaning |
| --- | --- |
| **break-glass** | An emergency fallback. In pquantproxy it means two things: SLH-DSA countersignatures for back-channel routes in case ML-DSA is ever weakened ([break-glass keys](/docs/keys/break-glass/)), and switching enforced rules back to monitor when every guard is down. |
| **CBOM** | Cryptography bill of materials: a list of the cryptographic algorithms, certificates and protocols a system uses. `pquantproxy scan -cbom FILE` writes one in CycloneDX 1.6 format. |
| **CNSA 2.0** | The NSA's Commercial National Security Algorithm Suite 2.0 (2022). It names ML-KEM-1024 and ML-DSA-87, among others. `profile: cnsa2` makes pquantproxy use only those for key exchange and signing. See [Why now](/docs/why/). |
| **decision** | What the guard did with one request: an outcome (`allow`, `deny`, `monitor_pass`, `off`) and a reason (`ok_countersig`, `missing`, `expired`, and so on). |
| **decision log** | JSON lines, one per decision, policy change and key set loaded (`decision_log:`). Tokens are never written; subjects only as HMAC values when you set a subject key. Input for `pquantproxy report`. |
| **ext_authz** | Envoy's external authorization API. Envoy (and Istio, and Envoy Gateway) asks an outside service, here the guard over gRPC (`authz.grpc_listen`), whether each request may pass. |
| **forward-auth** | The same idea over HTTP: NGINX `auth_request`, Traefik `ForwardAuth` and Caddy `forward_auth` send a subrequest to the guard (`authz.http_listen`, `/authz`) and pass the request only on a 2xx answer. |
| **front door** | How a guard route receives requests: `authz` (a gateway asks) or `inline` (pquantproxy is the reverse proxy). |
| **harvest now, decrypt later** | Recording encrypted traffic today in order to decrypt it once a quantum computer exists. Post-quantum key exchange (ML-KEM) prevents it. |
| **hybrid key exchange** | A TLS key exchange that combines ML-KEM with a classical curve (for example X25519MLKEM768). It stays secure if either part holds. |
| **key set** | A JSON document that lists an edge's public signing keys (status `next`, `active` or `retired`), signed by one or more SLH-DSA roots. Guards fetch it from `keyset_url`, accept it only with a pinned root's signature and a sequence number that never goes down, and cache it on disk. |
| **kid** | Key ID. In pquantproxy it is derived from the public key: the algorithm name plus 12 characters of a hash of the key, for example `ml-dsa-65-abcdefghijkl`. Guards recompute it, so a key set can't put a different key behind a known kid. |
| **ML-DSA** | Module-Lattice Digital Signature Algorithm (FIPS 204). The post-quantum signature pquantproxy uses for countersignatures: ML-DSA-65 by default, ML-DSA-87 with `profile: cnsa2`. |
| **ML-KEM** | Module-Lattice Key Encapsulation Mechanism (FIPS 203). The post-quantum key exchange in pquantproxy's TLS, used in hybrid groups such as X25519MLKEM768. |
| **monitor pass** | Outcome `monitor_pass`: a request that would have been blocked, but passed because its rule is in monitor mode. A route is ready to enforce when it has none. |
| **policy** | The rules (`policy:`) that decide what happens to requests without a valid post-quantum signature. The first matching rule wins; a route's `mode` is checked before the rules, and `policy.default` last. |
| **profile** | One switch for the algorithm suite: `default` or `cnsa2`. |
| **root** | The SLH-DSA key that signs key sets. Create it with `pquantproxy root init` and keep it offline ([root ceremony](/docs/keys/root-ceremony/)). Guards pin its public key. |
| **SLH-DSA** | Stateless Hash-Based Digital Signature Algorithm (FIPS 205). Its security rests only on hash functions. pquantproxy uses it for the root (SLH-DSA-SHAKE-256s by default) and as an opt-in break-glass countersignature (SLH-DSA-SHAKE-128s). Slow to sign, so not for busy login paths. |
| **trust bundle** | The folder `pquantproxy init edge` (or `init egress`) writes for guards: the IdP registry entry and the root public key or public keys it needs. `pquantproxy init guard -trust` reads it. |
| **wrapped token** | `Authorization: Bearer pqw2.<base64url(token)>.<countersignature>`, for clients that can send only one header. The guard checks it and forwards the original token to the app. |
