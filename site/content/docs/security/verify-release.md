---
title: "Verify a release"
weight: 30
---

Every pquantproxy release is signed and comes with SBOMs and build provenance.
These commands check that what you downloaded is exactly what the release
workflow built from the tagged source. Run them before you install.

You need [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) v3
and, for provenance, the [GitHub CLI](https://cli.github.com/) (`gh`).

Set the version once:

```sh
VERSION=0.3.0
```

## 1. Download

```sh
base=https://github.com/sullom101/pquantproxy/releases/download/v${VERSION}
curl -fsSLO "$base/pquantproxy_${VERSION}_linux_amd64.tar.gz"
curl -fsSLO "$base/checksums.txt"
curl -fsSLO "$base/checksums.txt.sigstore.json"
curl -fsSLO "$base/provenance.intoto.jsonl"
```

Pick the archive for your platform: `linux_amd64`, `linux_arm64`,
`darwin_amd64`, `darwin_arm64` or `windows_amd64` (a `.zip`). FIPS builds
are named `pquantproxy-fips_${VERSION}_linux_amd64.tar.gz`.

## 2. Check the signature on the checksum file

```sh
cosign verify-blob \
  --certificate-identity "https://github.com/sullom101/pquantproxy/.github/workflows/release.yml@refs/tags/v${VERSION}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --bundle checksums.txt.sigstore.json \
  checksums.txt
```

`Verified OK` means GitHub Actions signed this file while running the
release workflow for this tag. Anything else: stop, don't install.

## 3. Check the archive against the checksum file

```sh
sha256sum --ignore-missing -c checksums.txt
```

On macOS use `shasum -a 256 --ignore-missing -c checksums.txt`. Your archive
must show `OK`.

## 4. Check the build provenance

```sh
gh attestation verify "pquantproxy_${VERSION}_linux_amd64.tar.gz" \
  --repo sullom101/pquantproxy \
  --signer-workflow sullom101/pquantproxy/.github/workflows/release.yml \
  --source-ref "refs/tags/v${VERSION}"
```

This proves the archive was built by this repository's release workflow on
GitHub Actions, from this tag (SLSA build level 2). `gh` fetches the
provenance from GitHub. To check without asking GitHub, use the copy
attached to the release: add `--bundle provenance.intoto.jsonl`.

## 5. Read the SBOM

Each archive has an SPDX and a CycloneDX SBOM next to it:

```sh
curl -fsSLO "$base/pquantproxy_${VERSION}_linux_amd64.tar.gz.spdx.json"
curl -fsSLO "$base/pquantproxy_${VERSION}_linux_amd64.tar.gz.cdx.json"
grep "pquantproxy_${VERSION}_linux_amd64.tar.gz.spdx.json" checksums.txt || true
```

Feed them to your scanner, for example `grype sbom:pquantproxy_${VERSION}_linux_amd64.tar.gz.spdx.json`.

## Container images

```sh
IMAGE=ghcr.io/sullom101/pquantproxy:${VERSION}
cosign verify "$IMAGE" \
  --certificate-identity "https://github.com/sullom101/pquantproxy/.github/workflows/release.yml@refs/tags/v${VERSION}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
cosign verify-attestation "$IMAGE" --type spdxjson \
  --certificate-identity "https://github.com/sullom101/pquantproxy/.github/workflows/release.yml@refs/tags/v${VERSION}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com > /dev/null && echo "SBOM attestation OK"
```

Pin images by digest in production (`ghcr.io/sullom101/pquantproxy@sha256:...`).

## Helm chart

```sh
curl -fsSLO "$base/pquantproxy-${VERSION}.tgz"
curl -fsSLO "$base/pquantproxy-${VERSION}.tgz.sigstore.json"
cosign verify-blob \
  --certificate-identity "https://github.com/sullom101/pquantproxy/.github/workflows/release.yml@refs/tags/v${VERSION}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --bundle "pquantproxy-${VERSION}.tgz.sigstore.json" "pquantproxy-${VERSION}.tgz"
```

## Build it yourself

Builds are reproducible: the same commit gives byte-identical binaries.

```sh
git clone https://github.com/sullom101/pquantproxy && cd pquantproxy
git checkout "v${VERSION}"
make repro-check
```

`make repro-check` builds the linux/amd64 binary twice from clean copies
and compares the hashes. To compare with a release binary, build with the
flags in `.goreleaser.yaml` and compare against the binary inside the
archive.
