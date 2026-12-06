# Launch checklist

Everything here is for the project owner to do by hand. None of it has been
done: the build plan keeps everything on one machine (no pushes, no
releases, no published images).

## Repository

- [ ] Create the GitHub repository `sullom101/pquantproxy` and push `main`.
- [ ] Turn on private vulnerability reporting (Settings → Code security).
- [ ] Set the security contact email in `SECURITY.md` (it says
      `security@<domain>` for now).
- [ ] Protect `main`: require the `ci` workflow checks and one review.
- [ ] Turn on Dependabot alerts and security updates (`.github/dependabot.yml`
      is already in place).
- [ ] Check that the CODEOWNERS user (`.github/CODEOWNERS`) is right.
- [ ] Replace the README badge placeholders once the repository is public.
- [ ] After making the repository public, check that the `ci` run on `main`
  is green, in particular the `make latency` step in the "Coverage
  thresholds" job (p99 under 2 ms), and that the Scorecard workflow runs.
  While the repo is private that step fails on GitHub's 2-vCPU runners; see
  DECISIONS.md, "First CI run on GitHub".

## Docs site

- [ ] Turn on GitHub Pages with "GitHub Actions" as the source.
- [ ] Set the repository variable `DEPLOY_DOCS` to `true` so `docs.yml`
      deploys.
- [ ] Register `pquantproxy.dev` or choose another docs domain, and set it in
      Pages and in `site/hugo.yaml` (`baseURL`).

## Releases

- [ ] Check that Actions may write packages and create releases
      (`release.yml` runs on `v*` tags).
- [ ] Set the repository variable `PUSH_CHART_OCI` to `true` to push the
      Helm chart to `oci://ghcr.io/sullom101/charts`.
- [ ] Check that GitHub Container Registry packages are public after the
      first release.
- [ ] Tag `v0.3.0`, check the draft release (archives, SBOMs, signatures,
      provenance), then publish it.
- [ ] Verify the published release as a user would:
      `cosign verify-blob` on `checksums.txt` and `cosign verify` on the
      image (commands in the install docs).

## Testing that could not run here

- [ ] Run `make release-check` once with Docker itself. On the build
      machine it passed with Podman instead (Docker Desktop was waiting for
      its licence to be accepted); see `DECISIONS.md`, "After Phase 15".
- [x] Run the optional Envoy Gateway variant of the e2e test. Passed on
      2026-12-06 with Envoy Gateway 1.10.0 (on Podman):
      `E2E_ENVOY_GATEWAY=1 E2E_ENVOY_GATEWAY_VERSION=1.10.0 make e2e`.

## Security and outreach

- [ ] Apply to OSS-Fuzz with `oss-fuzz/project.yaml`.
- [ ] Request an external security audit. Scope: the guard, the key-set
      format, countersignatures and the policy engine. Ask OSTIF or the
      OpenSSF about funding.
- [ ] Post a Show HN and an r/netsec thread framed around answering the
      CNSA 2.0 vendor questionnaire for identity systems.
- [ ] Contact the people who opened ML-DSA issues on authentik, Keycloak,
      better-auth and the Go JWT libraries, and invite them to try pquantproxy
      as early users.
