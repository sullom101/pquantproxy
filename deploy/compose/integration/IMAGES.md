# Images used by the integration stack

Every image is pinned by version and by digest in `compose.yaml` and
`Dockerfile.test`. The digest is the multi-platform index digest, so the
same pin works on amd64 and arm64 laptops. To update one, pull the new tag,
read its digest with `docker buildx imagetools inspect IMAGE:TAG`, and
change both the tag and the digest in the same commit.

| Image | Tag | Digest | Used for |
| --- | --- | --- | --- |
| quay.io/keycloak/keycloak | 26.8.2 | sha256:7e66a96e4739239070aeaf72e4c5decf0f7f682cfc725b9f7ea2b336eaba38b3 | Real IdP (OIDC and SAML) |
| envoyproxy/envoy | v1.37.11 | sha256:7765ad61185fca9c9a770c9e2cad640d085d708ae9c22f3741345e88331472a4 | Gateway with ext_authz and post-quantum-only TLS |
| nginx | 1.29.8 | sha256:1881968aff6f7cdcc4b888c00a11f4ce241ad7ec957e0cb4a9e19e93a3ff87ea | Gateway with auth_request |
| traefik | v3.8.0 | sha256:00c9734983e74ae35a1fc18eaee9e9da13f3dde95c4e45b3b8c3b60e0dbd2d17 | Gateway with forwardAuth |
| hashicorp/vault | 1.21.4 | sha256:4e33b126a59c0c333b76fb4e894722462659a6bec7c48c9ee8cea56fccfd2569 | KV v2 store for the vault-kv signer (dev mode) |
| authelia/authelia | 4.39.28 | sha256:bd97cff4fcbf715b5ff1f9ae286afbe6033afce385302520b0368122d43a6f54 | Real IdP (OpenID Connect, client credentials) |
| ghcr.io/goauthentik/server | 2026.11.0 | sha256:2621c13c611ef730d1c8bbc807bd4d7e2e786738347352f1c9cc05dcbd005398 | Real IdP (OpenID Connect, client credentials): server and worker |
| postgres | 17.7-alpine | sha256:bb377b7239d2774ac8cc76f481596ce96c5a6b5e9d141f6d0a0ee371a6e7c0f2 | authentik's database |
| openbao/openbao | 2.7.3 | sha256:ba4b133eb9586630024e71a617e66f37f29cc3534cdd46a6233e098ceded8dc9 | Transit with ML-DSA keys for the vault-transit signer (dev mode) |
| golang | 1.27.4 | sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5 | Builds the test image (`Dockerfile.test`) |
| gcr.io/distroless/static-debian12 | nonroot | sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab | Base of the test image |

The test image itself (`pquantproxy-test:dev`) is built locally from
`Dockerfile.test` on every run and never pushed.
