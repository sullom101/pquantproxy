# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.3.x | Yes: security fixes |
| 0.2.x and older | No. Upgrade with the [0.2 to 0.3 guide](site/content/docs/operations/upgrade-0.2-to-0.3.md). |

pquantproxy has **not had an external security audit yet**.

## Reporting a vulnerability

Please report privately. Don't open a public issue.

- **GitHub:** use "Report a vulnerability" on the repository's Security tab
  (GitHub private vulnerability reporting).
- **Email:** `security@<domain>` <!-- TODO(owner): set the real address before publishing -->
- **PGP:** key fingerprint `TODO(owner): publish a key and put its fingerprint here`.

Include what you found, how to reproduce it, the version (`pquantproxy version`)
and the config shape (remove secrets). A proof of concept helps but isn't
required.

## What to expect

| Step | Target |
| --- | --- |
| We acknowledge your report | Within 3 business days |
| We confirm or rule out the issue | Within 10 business days |
| Fix released for a critical issue | Within 30 days |
| Fix released for other issues | In the next minor release, or sooner |

We keep you informed along the way and credit you in the release notes
unless you ask us not to.

## Disclosure policy

Coordinated disclosure. We ask you to keep the issue private until a fix is
released or 90 days have passed since your report, whichever comes first.
If we need longer, we'll explain why and agree a new date with you.

## Scope

In scope:

- The `pquantproxy` binary: edge, guard (all front doors), egress, tunnel, CLI.
- Wire formats: countersignature v2, key sets, decision log.
- The Helm chart in `charts/pquantproxy` and the configs under `deploy/`.
- Release artifacts: binaries, images, SBOMs, signatures and provenance.

Out of scope:

- Problems listed under "What pquantproxy does not protect" in the
  [threat model](site/content/docs/security/threat-model.md), unless you
  show a way around a mitigation we claim.
- The demo programs (`demo-idp`, `demo-api`) and test-only stacks under
  `test/` and `deploy/compose/`, which use fake credentials on purpose.
- Bugs in identity providers, gateways or Go itself (report those upstream;
  tell us if pquantproxy users are affected).
- Denial of service that needs more traffic than the documented limits.

## Safe harbor

We won't take legal action against you for research done in good faith
under this policy: you avoid privacy violations, data destruction and
service disruption, you test only systems you own or are allowed to test,
and you give us reasonable time to fix the issue before you disclose it.

## How releases are signed

Every release has:

- `checksums.txt` with the SHA-256 of every archive, signed with cosign
  keyless signing (GitHub Actions OIDC identity of the release workflow);
- container images signed the same way, with SBOM attestations;
- SBOMs in SPDX JSON and CycloneDX JSON for each archive;
- SLSA v1 build provenance for the archives, made by
  `slsa-framework/slsa-github-generator`.

Verify a download in two steps (full commands in
[Verify a release](site/content/docs/security/verify-release.md)):

```sh
cosign verify-blob \
  --certificate-identity-regexp '^https://github.com/sullom101/pquantproxy/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --bundle checksums.txt.sigstore.json checksums.txt
sha256sum --ignore-missing -c checksums.txt
```

Check provenance with `slsa-verifier`:

```sh
slsa-verifier verify-artifact pquantproxy_0.3.0_linux_amd64.tar.gz \
  --provenance-path multiple.intoto.jsonl \
  --source-uri github.com/sullom101/pquantproxy \
  --source-tag v0.3.0
```

## More

- [Threat model](site/content/docs/security/threat-model.md)
- [Cryptography](docs/security/crypto.md)
- [Verify a release](site/content/docs/security/verify-release.md)
