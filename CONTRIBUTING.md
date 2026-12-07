# Contributing to pquantproxy

Thanks for helping. This page says how to get a change merged.

## Before you start

- For anything bigger than a small fix, open an issue first so we can agree
  on the approach.
- Security problems: don't open an issue. Follow [SECURITY.md](SECURITY.md).
- Be kind. The [Code of Conduct](CODE_OF_CONDUCT.md) applies everywhere.

## Set up

You need Go (the version in `go.mod`), `make` and `git`. Docker is needed
only for the integration and end-to-end tests. Podman works too: the
scripts only run the `docker` command, so point it at Podman's socket.

```sh
podman machine init --memory 6144 && podman machine start
export DOCKER_HOST="unix://$(podman machine inspect --format '{{.ConnectionInfo.PodmanSocket.Path}}')"
make integration
```

The `docker` command and its Compose plugin must still be installed; only
the engine behind them changes. For `make e2e`, also run
`podman machine set --rootful` (kind's nodes are privileged containers) and
set `KIND_EXPERIMENTAL_PROVIDER=podman`. For `make release-check`, let
Podman push to the throwaway local registry over HTTP, as Docker does by
default:

```sh
podman machine ssh "printf '[[registry]]\nlocation = \"127.0.0.1:5005\"\ninsecure = true\n' | sudo tee /etc/containers/registries.conf.d/50-pquantproxy-release-local.conf"
```

```sh
make tools   # installs pinned linters and helpers into ./bin
make check   # what must pass before you open a pull request
```

`make tools` builds 13 pinned tools from source (Hugo, Helm, kind,
golangci-lint and others). It takes several minutes and its Go build
cache grows by about 6 GB; run `go clean -cache` afterwards if disk is
tight. To install only what one target needs, run
`scripts/install-tools.sh NAME` (for example `golangci-lint`). `make check`
takes about 15 minutes. `make e2e` needs a kind cluster with Istio, so
about 6 GB of free memory.

`make help` lists every target. Useful ones:

| Target | What it does |
| --- | --- |
| `make test` | Unit tests with the race detector |
| `make lint` | gofmt, go vet, golangci-lint (with gosec) |
| `make vectors` | NIST ACVP and Wycheproof known-answer tests |
| `make fuzz-smoke` | Every fuzz target for 20 seconds |
| `make latency` | ext_authz latency budget (p99 under 2 ms), without race detector or coverage |
| `make cover` | Coverage with per-package minimums |
| `make integration` | Docker Compose tests with Keycloak, Envoy, NGINX, Traefik, Vault |
| `make e2e` | kind + Istio + Helm |
| `make ci` | Everything CI runs on a pull request |

## Sign your commits (DCO)

Every commit needs a `Signed-off-by` line, which certifies the
[Developer Certificate of Origin](https://developercertificate.org/): you
wrote the change or have the right to submit it under the project's license.

```sh
git commit -s -m "guard: explain unknown_kid in the deny body"
```

## What we expect in a change

- **Tests.** New behavior comes with tests. Bug fixes come with a test that
  failed before the fix. Don't weaken, skip or delete a test to make it pass.
- **Parsers get fuzz targets.** Anything that reads untrusted input needs a
  `Fuzz*` function and a size limit.
- **Plain words.** CLI output, errors and docs are for engineers who aren't
  security specialists: say what happened, why it matters, and what to do.
  No jargon without a short explanation.
- **Dependencies.** The core stays close to the standard library. Only
  these Go modules may be required directly (their own dependencies come
  with them):

  | Module | Why |
  | --- | --- |
  | `google.golang.org/grpc`, `google.golang.org/protobuf`, `google.golang.org/genproto/googleapis/rpc` | ext_authz gRPC server and its status types |
  | `github.com/envoyproxy/go-control-plane/envoy` | ext_authz v3 generated types only |
  | `github.com/aws/aws-sdk-go-v2/...` (`config`, `credentials`, `service/kms`, `service/sts`) | AWS KMS signer and the standard credential chain |
  | `go.yaml.in/yaml/v3` | YAML config |
  | `github.com/cloudflare/circl` | SLH-DSA, which the standard library does not have |

  Vault is called over its HTTP API with `net/http` (no Vault SDK), and
  Prometheus metrics are written in-house. Dev tools are pinned in
  `tools/versions.env` and never enter the main `go.mod`. Adding a module
  needs a maintainer's agreement in an issue first.
- **Pinned versions.** Tools, images and GitHub Actions are pinned to exact
  versions (actions by commit SHA).
- **Linters.** `//nolint` only on a single line, with a reason. Never for a
  whole file.
- **Generated docs.** If you change config fields, CLI help or chart values,
  run `make docs-gen` and commit the result.
- **Changelog.** Add a line under "Unreleased" in `CHANGELOG.md` for
  anything a user would notice.

## Crypto change policy

A change to any of these needs **two maintainer approvals** and updated or
new test vectors in the same pull request:

- signature or key exchange algorithms, parameter sets or context strings;
- wire formats (countersignature, key set, decision log);
- key IDs, key loading or key storage;
- the checks a guard makes before it allows a request.

Describe the change in `site/content/docs/security/crypto.md` and, if it changes what is
protected, in the threat model.

## Pull requests

- Keep them focused: one change per pull request.
- Fill in the template, including how you tested.
- CI must be green. A maintainer reviews within a week; ping the pull
  request if you hear nothing.
