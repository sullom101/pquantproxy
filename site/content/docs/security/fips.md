---
title: "FIPS build"
weight: 50
---

Each release has a second variant, `pquantproxy-fips`, for environments that
require FIPS 140-3 cryptography. It is the same source code built with the
Go Cryptographic Module v1.26.0 (`GOFIPS140=v1.26.0`), which also turns
FIPS 140-3 mode on by default. Use the standard build unless you have that
requirement.

## Get it

| Artifact | Name |
| --- | --- |
| Archives (Linux amd64 and arm64 only) | `pquantproxy-fips_${VERSION}_linux_amd64.tar.gz`, `pquantproxy-fips_${VERSION}_linux_arm64.tar.gz` |
| Container image | `ghcr.io/sullom101/pquantproxy-fips:${VERSION}` |
| Version string | `${VERSION}-fips` |

Archives and images are signed and come with SBOMs and provenance, like the
standard build: see [Verify a release](/docs/security/verify-release/).

To build it yourself from source:

```bash
CGO_ENABLED=0 GOFIPS140=v1.26.0 go build -trimpath -o pquantproxy ./cmd/pquantproxy
```

Check which build you are running:

```bash
pquantproxy version
```

The FIPS build prints `FIPS 140-3 mode: on (Go Cryptographic Module)`.
`pquantproxy version -json` has `"fips_mode": true`.

## What the Go Cryptographic Module covers

| Algorithm | In the FIPS build |
| --- | --- |
| ML-KEM (TLS key exchange) | Go Cryptographic Module |
| ML-DSA-44, -65, -87 (countersignatures, native tokens) | Go Cryptographic Module |
| SHA-256, SHA-384, HMAC-SHA256 | Go Cryptographic Module |
| SLH-DSA-SHAKE-128s, -256s (key set root, break-glass) | `github.com/cloudflare/circl`, **outside** the Go Cryptographic Module |

SLH-DSA is used to sign and check key sets, and for break-glass
countersignatures on routes that list it. If your FIPS boundary must cover
every signature a guard checks, keep that in mind when you use key sets
(`keyset_url`) or SLH-DSA routes. A guard that reads public keys from a
folder (`countersigned_by.keys_dir`) and accepts only ML-DSA doesn't use
SLH-DSA.

Whether a given version of the Go Cryptographic Module is validated, and
for which platforms, is decided by NIST's CMVP. Check its current status
before you rely on it in a compliance claim.

## What changes in FIPS mode

**`pq-preferred` falls back to P-256, not X25519.** FIPS 140-3 mode doesn't
allow X25519 on its own, so the classical fallback of `tls.policy:
pq-preferred` (and `upstream_tls_policy: pq-preferred`) is P-256. The hybrid
ML-KEM groups are unchanged, so `pq-only` and `cnsa2` behave the same in
both builds.

| Policy | Standard build | FIPS build |
| --- | --- | --- |
| `pq-only` | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM1024 | Same |
| `cnsa2` | SecP384r1MLKEM1024, MLKEM1024 | Same |
| `pq-preferred` | Hybrids, then X25519 | Hybrids, then P-256 |

If old clients only offer X25519 and you depend on the `pq-preferred`
fallback during migration, they fail the handshake with the FIPS build.
Find them first on the standard build: `pquantproxy_tls_handshakes_total` counts
handshakes by `group` and has a `pq` label that shows the classical ones.

**`pquantproxy scan` can't test X25519.** The FIPS build can't offer X25519
alone, so the scan skips that probe and says so in an INFO row. Run scans
with the standard build:

```bash
docker run --rm ghcr.io/sullom101/pquantproxy:${VERSION} \
  scan -issuer https://login.example.com/realms/corp
```

**Tests.** CI runs the test suite with the standard build. Run with
`GOFIPS140=v1.26.0`, the suite passes except the tests that probe
X25519-only servers, which can't pass in FIPS mode by design.

More detail: [Cryptography](/docs/security/crypto/).
