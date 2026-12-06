#!/usr/bin/env bash
# Builds a snapshot release on this machine and signs it with a throwaway
# key, so the release pipeline can be checked without publishing anything:
#
#   1. goreleaser release --snapshot: archives for every platform, the FIPS
#      variant, checksums.txt and SPDX + CycloneDX SBOMs (syft) in dist/.
#   2. A new cosign key pair in dist/test-keys/ (gitignored, never reused).
#   3. checksums.txt signed with that key, then verified with cosign
#      verify-blob and checked against every archive.
#   4. If Docker is running: the linux image is built, pushed to a
#      throwaway registry on 127.0.0.1, signed and verified, then removed.
#
# Nothing goes to a transparency log or any other remote service: signing
# uses scripts/release/offline-signing-config.json, which lists none.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$PWD/bin:$PATH"
for t in goreleaser syft cosign; do
  command -v "$t" >/dev/null || { echo "release-local: $t is missing. Run: make tools" >&2; exit 1; }
done

docker_up=false
if command -v docker >/dev/null && docker info >/dev/null 2>&1; then docker_up=true; fi

echo "== 1. snapshot build"
# Keyless signing and image builds are CI's job; the local key and image
# steps follow below.
goreleaser release --snapshot --clean --skip=sign,docker

dist=dist
ls "$dist"/checksums.txt >/dev/null
archives=$(awk '{print $2}' "$dist/checksums.txt")
n=0
for a in $archives; do
  case "$a" in *.tar.gz|*.zip) ;; *) continue ;; esac
  n=$((n + 1))
  for kind in spdx cdx; do
    [[ -s "$dist/$a.$kind.json" ]] || { echo "release-local: no $kind SBOM for $a" >&2; exit 1; }
  done
done
((n >= 7)) || { echo "release-local: expected at least 7 archives, found $n" >&2; exit 1; }
python3 - "$dist" <<'PY'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1])
for p in d.glob("*.spdx.json"):
    doc = json.loads(p.read_text())
    assert doc.get("spdxVersion", "").startswith("SPDX-"), p
for p in d.glob("*.cdx.json"):
    doc = json.loads(p.read_text())
    assert doc.get("bomFormat") == "CycloneDX", p
print("release-local: every SBOM parses (SPDX and CycloneDX)")
PY

echo "== 2. throwaway signing key"
keys="$dist/test-keys"
rm -rf "$keys" && mkdir -p "$keys"
COSIGN_PASSWORD="" cosign generate-key-pair --output-key-prefix "$keys/cosign" >/dev/null

echo "== 3. sign and verify checksums.txt"
sc=scripts/release/offline-signing-config.json
COSIGN_PASSWORD="" cosign sign-blob --yes --key "$keys/cosign.key" --signing-config "$sc" \
  --bundle "$dist/checksums.txt.sigstore.json" "$dist/checksums.txt" >/dev/null
# --insecure-ignore-tlog: the throwaway signature was never sent to a log.
cosign verify-blob --key "$keys/cosign.pub" --insecure-ignore-tlog=true \
  --bundle "$dist/checksums.txt.sigstore.json" "$dist/checksums.txt" 2>&1 | grep -v '^WARNING'
(cd "$dist" && shasum -a 256 -c --ignore-missing checksums.txt >/dev/null)
echo "release-local: checksums.txt is signed, the signature verifies, and every archive matches it"
# A changed checksum file must fail verification.
cp "$dist/checksums.txt" "$keys/tampered.txt"
echo "0000  extra" >>"$keys/tampered.txt"
if cosign verify-blob --key "$keys/cosign.pub" --insecure-ignore-tlog=true \
  --bundle "$dist/checksums.txt.sigstore.json" "$keys/tampered.txt" >/dev/null 2>&1; then
  echo "release-local: a tampered checksums.txt verified; signing is broken" >&2
  exit 1
fi
rm -f "$keys/tampered.txt"

echo "== 4. image"
if ! $docker_up; then
  echo "release-local: Docker is not running, so the image was not built or signed (archives, SBOMs and checksums were)."
  echo "release-local: done"
  exit 0
fi
arch=$(go env GOARCH)
ctx=$(mktemp -d)
reg=pquantproxy-release-local-registry
trap 'rm -rf "$ctx"; docker rm -f "$reg" >/dev/null 2>&1 || true' EXIT
bin=$(find "$dist" -path "*pquantproxy_linux_${arch}*" -name pquantproxy -type f | head -1)
mkdir -p "$ctx/linux/$arch"
cp "$bin" "$ctx/linux/$arch/pquantproxy"
docker run -d --rm --name "$reg" -p 127.0.0.1:5005:5000 \
  registry:3.0.0@sha256:6c5666b861f3505b116bb9aa9b25175e71210414bd010d92035ff64018f9457e >/dev/null
img=127.0.0.1:5005/pquantproxy:snapshot
docker build -q --load --platform "linux/$arch" -f Dockerfile.release -t "$img" "$ctx" >/dev/null
docker push -q "$img" >/dev/null
# Ask the registry for the digest it stores. The engine's RepoDigests can
# differ: Podman re-encodes the image when it pushes.
accept='application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json'
sum=$(curl -fsSI -H "Accept: $accept" "http://127.0.0.1:5005/v2/pquantproxy/manifests/snapshot" |
  tr -d '\r' | awk 'tolower($1) == "docker-content-digest:" {print $2}')
if [ -z "$sum" ]; then
  echo "release-local: the local registry did not return a digest for $img" >&2
  exit 1
fi
digest=127.0.0.1:5005/pquantproxy@$sum
COSIGN_PASSWORD="" cosign sign --yes --key "$keys/cosign.key" --signing-config "$sc" "$digest" >/dev/null
cosign verify --key "$keys/cosign.pub" --insecure-ignore-tlog=true "$digest" >/dev/null
echo "release-local: image $digest is signed and verifies"
echo "release-local: done"
