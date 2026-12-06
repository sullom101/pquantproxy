---
title: "Security"
weight: 80
---

pquantproxy sits on the login path, so you should be able to check what it
protects, how, and what it leaves to you. This section has the details.
pquantproxy has **not had an external security audit yet**; every mitigation in
the threat model names the test that proves it, so you can run them
yourself.

| Page | What it covers |
| --- | --- |
| [Threat model](/docs/security/threat-model/) | Assets, trust boundaries, attacker profiles, what pquantproxy protects and what it doesn't, STRIDE tables with test names |
| [Cryptography](/docs/security/crypto/) | Every algorithm, parameter and encoding pquantproxy uses, and why |
| [Verify a release](/docs/security/verify-release/) | Check signatures, checksums, SBOMs and SLSA provenance before you run a binary or image |
| [Report a vulnerability](/docs/security/reporting/) | How to report privately, what to expect, scope and safe harbor |
| [FIPS build](/docs/security/fips/) | The `pquantproxy-fips` variant built with the Go Cryptographic Module, and what it changes |

## In short

- **What it protects.** At an enforced guard, a token or SAML response is
  accepted only with a post-quantum signature: an edge countersignature
  bound to that exact value, or a native ML-DSA token from the IdP. A
  forger who recovers an IdP's classical key still has no post-quantum
  signature, so the guard rejects the token. TLS key exchange uses hybrid
  ML-KEM, so traffic recorded today can't be decrypted later.
- **What it doesn't.** Traffic recorded before you deployed, classical hops
  that cross a network, stolen valid tokens, a compromised edge or signer,
  paths that bypass the guard, IdP account takeover, and SAML bindings
  other than POST. The [threat model](/docs/security/threat-model/) lists
  them all.
- **How releases are signed.** Checksums and container images are signed
  with cosign keyless signing from the release workflow, with SBOMs (SPDX
  and CycloneDX) and SLSA v1 provenance. Builds are reproducible.
- **Supported versions.** 0.3.x gets security fixes. 0.2.x and older don't;
  see the [upgrade guide](/docs/operations/upgrade-0.2-to-0.3/).
