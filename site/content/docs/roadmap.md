---
title: "Roadmap"
weight: 95
---

This page lists what pquantproxy v0.3 deliberately does not do, the known
limits of what it does, and what is tracked for later. Nothing here has a
date. If one of these matters to you, open an issue and say why.

## Non-goals for v0.3

These were decided against for this release. Some may come later; none is
in progress.

| Not built | What to do instead today |
| --- | --- |
| A managed, multi-tenant SaaS mode | Run your own edges and guards, one process per tenant. |
| A Kubernetes operator and CRDs | The [Helm chart](/docs/kubernetes/) renders the Istio and Envoy Gateway policies for you. |
| A PKCS#11 HSM signer | It needs cgo, which the static binary avoids. Use AWS KMS or Vault Transit ([keys](/docs/keys/)). The signer interface is ready for an HSM backend. |
| Composite (hybrid ML-DSA + ECDSA) JWTs | Tracked only. Use countersignatures, or native ML-DSA tokens. |
| Post-quantum JWT-SVIDs (SPIFFE) | Tracked only. |
| Native NGINX or Traefik plugins, and Wasm filters | Tracked only. Use forward-auth ([NGINX](/docs/gateways/nginx/), [Traefik](/docs/gateways/traefik/)) or ext_authz ([Envoy](/docs/gateways/envoy/)). |
| Google Cloud KMS and Azure Key Vault signers | Tracked only. Use AWS KMS, Vault Transit, Vault KV, or local keys. |
| Verification SDKs in other languages | pquantproxy ships the Go package `pkg/verify` and shared test vectors. Other languages can use the vectors and the [wire formats](/docs/reference/wire-formats/). |

## Known limits in v0.3

From the [threat model](/docs/security/threat-model/) and the design
decisions. These are honest gaps, not bugs.

- **SAML artifact and redirect bindings, and `multipart/form-data`
  posts, are not countersigned.** Only the SAML and WS-Federation POST
  binding is. In enforce mode the guard blocks a SAML field it finds
  anywhere else; the artifact binding gets TLS protection only.
- **Classical hops stay classical.** Edge to IdP, and gateway or guard to
  app, are not post-quantum unless they stay on one host or pod (or the
  upstream supports hybrid ML-KEM TLS).
- **Bearer semantics don't change.** A stolen valid token works until it
  expires. Keep token lifetimes short. The egress countersignature limits
  stolen SCIM tokens.
- **Form logins through Istio and Envoy Gateway are not tested with
  traffic.** The nightly Kubernetes test sends tokens through both; SAML
  and WS-Federation forms through them are documented only.
- **Some IdPs are not yet verified against the real service.** Keycloak,
  authentik, Authelia and the demo native IdP run in CI. Okta and Auth0 run
  against simulations of their APIs. Entra ID, AD FS, Ping and Cognito need
  vendor accounts or licensed servers that CI does not have yet; reports
  from real deployments are welcome.
- **`pquantproxy scan` in the FIPS build can't test X25519.** Run scans with
  the standard build. See [FIPS](/docs/security/fips/).
- **The scan's largest header probe is 11 KB**, enough to confirm
  ML-DSA-65 and ML-DSA-87 fit, but not SLH-DSA-SHAKE-128s (about 13.7 KB).
- **The questionnaire mapping in `pquantproxy report`** refers to the
  ASD/CISA/NSA ["Post-quantum questions to ask your vendors"](https://www.cyber.gov.au/business-government/secure-design/quantum/post-quantum-questions-to-ask-your-vendors) (November 2026)
  by title and date, and maps by theme. It will be re-mapped by that
  document's own headings once they can be checked.
- **No external security audit yet.**

## Planned work

- **An external security audit** of the guard, the key set format,
  countersignatures and the policy engine.
- **OSS-Fuzz** continuous fuzzing (the fuzz targets and build files are in
  the repository).
- **Re-mapping the evidence report** to the vendor questionnaire's own
  headings.
- **Tracking IdP support for native ML-DSA tokens** and adding tested
  integrations as IdPs ship them.
- Revisit the non-goals above as standards settle (composite JWTs,
  PQ JWT-SVIDs) and as users ask (more KMS backends, HSMs).
