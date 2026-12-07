---
title: "Report a vulnerability"
weight: 40
---

If you find a security problem in pquantproxy, please report it privately.
**Don't open a public issue.** The full policy is in
[SECURITY.md](https://github.com/sullom101/pquantproxy/blob/main/SECURITY.md);
this page summarizes it.

## How to report

Use "Report a vulnerability" on the repository's
[Security tab](https://github.com/sullom101/pquantproxy/security/advisories/new)
(GitHub private vulnerability reporting). Only you and the maintainers can
see the report. Please don't open a public issue.

Include:

- what you found and how to reproduce it;
- the version, from `pquantproxy version`;
- the shape of your config, with secrets removed.

A proof of concept helps but isn't required. This prints everything about
the build that we need:

```bash
pquantproxy version -json
```

## What to expect

| Step | Target |
| --- | --- |
| We acknowledge your report | Within 3 business days |
| We confirm or rule out the issue | Within 10 business days |
| Fix released for a critical issue | Within 30 days |
| Fix released for other issues | In the next minor release, or sooner |

We keep you informed along the way and credit you in the release notes
unless you ask us not to.

## Disclosure

Coordinated disclosure: please keep the issue private until a fix is
released or 90 days have passed since your report, whichever comes first.
If we need longer, we explain why and agree a new date with you.

## Scope

In scope:

- the `pquantproxy` binary: edge, guard (all front doors), egress, tunnel and
  CLI;
- the wire formats: countersignature v2, key sets, decision log;
- the Helm chart in `charts/pquantproxy` and the configs under `deploy/`;
- release artifacts: binaries, images, SBOMs, signatures and provenance.

Out of scope:

- problems listed under "What pquantproxy does not protect" in the
  [threat model](/docs/security/threat-model/), unless you show a way
  around a mitigation we claim;
- the demo programs (`demo-idp`, `demo-api`) and the test stacks under
  `test/` and `deploy/compose/`, which use fake credentials on purpose;
- bugs in IdPs, gateways or Go itself (report those upstream, and tell us
  if pquantproxy users are affected);
- denial of service that needs more traffic than the documented limits.

## Safe harbor

We won't take legal action against research done in good faith under this
policy: you avoid privacy violations, data destruction and service
disruption, you test only systems you own or are allowed to test, and you
give us reasonable time to fix the issue before you disclose it.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.3.x | Yes: security fixes |

To check that a fixed release is genuine before you deploy it, see
[Verify a release](/docs/security/verify-release/).
