---
title: "authentik"
weight: 60
---

**Status: tested in CI against the real software (OIDC and SAML).** `make
integration` runs authentik 2026.11 behind its own edge. It checks that a
guard accepts a countersigned client credentials token and refuses the
original, and that real SAML logins, with and without a consent step,
reach the app only with their countersignature. The native token path is
tested with pquantproxy's demo native ML-DSA IdP, because authentik does
not sign ML-DSA tokens yet.

authentik is self-hosted, so you can use either path:

- **Native token path**, if your authentik version signs access tokens
  with ML-DSA (JOSE algorithms from RFC 9964) and publishes the keys in its
  JWKS. No edge is needed. Check your version's release notes; ML-DSA
  signing support in authentik is still being discussed upstream.
- **Countersignature path** in every other case: a pquantproxy edge in front of
  authentik countersigns what it issues.

You can also configure both on one IdP entry. The guard accepts either.

## Native token path

The guard reads the token header. If the algorithm is ML-DSA, it looks up
the issuer in the registry, fetches that IdP's JWKS, and checks the
signature, `aud`, `exp` (and `nbf` and `iat` if present). Tokens signed
with classical algorithms are not native and fall through to the
countersignature check.

```yaml
idps:
  - name: authentik
    issuers: ["https://auth.example.com/application/o/orders/"]
    native:
      # Empty: found by OIDC discovery of the first issuer.
      jwks_url: ""
      audiences: [orders-api]          # required: the aud your API expects
      algorithms: [ML-DSA-65, ML-DSA-87]
      cache_dir: /var/lib/pquantproxy      # keep the last good JWKS for restarts
policy:
  default: {mode: monitor, accept: [native, countersig]}
```

What pquantproxy needs from authentik's tokens and JWKS:

| Requirement | If it is missing |
| --- | --- |
| JWKS reachable over https (plain http only to localhost) | The guard cannot load keys: `keyset_unavailable` |
| JWKS keys with `kty: AKP`, a `kid` and an accepted ML-DSA `alg` | Other keys are ignored. A token whose key is not loaded fails with `unknown_kid`, or `keyset_unavailable` if no key loaded at all |
| Token header has a `kid` | `malformed` |
| `iss` matches an entry in `issuers` | `issuer_mismatch` |
| `aud` contains one of `native.audiences` | `audience_mismatch` |
| `exp` is present | `malformed` |

The guard re-reads the JWKS every 10 minutes. When a token names an unknown
key, it re-fetches at most once every 30 seconds per IdP and waits at most
500 ms for that.

authentik uses one issuer per application by default. List each issuer
your APIs see, or switch the provider to a shared issuer.

## Countersignature path

Put the edge in front of authentik on the same host or pod, and make sure
authentik is not reachable from outside. Set `token_paths` to the full
token path; confirm it with discovery:

```sh
curl -s https://auth.example.com/application/o/orders/.well-known/openid-configuration | jq -r .token_endpoint
```

```yaml
routes:
  - name: authentik
    role: edge
    idp: authentik
    match: {host: auth.example.com}
    upstreams: ["http://127.0.0.1:9000"]
    token_paths: [/application/o/token/]
```

An entry matches when the request path equals it or ends with it at a `/`
boundary; a trailing slash counts, so list the path as discovery shows it. On the
guard, add `countersigned_by` to the same IdP entry.

### SAML

The same edge countersigns authentik's SAML logins; no extra route is
needed. authentik hands the SAML response to the browser in one of two
ways, and the edge handles both:

- **An HTML page that posts itself**, when the login flow needs nothing
  more from the user. The edge adds a `PQCountersig` field to the form.
- **A JSON answer from authentik's flow API**, after an interactive step
  such as a consent screen. authentik's login page builds the form from
  the answer's `attrs`. The edge adds `PQCountersig` to `attrs`, and the
  browser posts it with the SAML response.

List the provider's issuer in `saml_entity_ids` on the edge and on the
guards, so a forged copy of a login is matched to authentik. authentik
uses `https://<host>/application/saml/<slug>/metadata/` unless you set an
issuer on the provider:

```yaml
idps:
  - name: authentik
    issuers: ["https://auth.example.com/application/o/orders/"]
    saml_entity_ids: ["https://auth.example.com/application/saml/my-app/metadata/"]
```

The edge logs a warning if it countersigns a SAML login whose issuer is
not listed.

## Known issues

- **Native tokens show `unknown_kid`.** The JWKS has no AKP key with that
  `kid`, or its algorithm is not in `native.algorithms`. Fix: check the
  JWKS with `curl -s <jwks_url> | jq '.keys[] | {kty, alg, kid}'`.
- **ID tokens and SAML.** Native checks cover bearer access tokens only.
  Fix: use the countersignature path for SAML apps.
- **Restart without network.** Without `native.cache_dir` a guard has no
  keys until it reaches authentik. Fix: set `cache_dir` to a folder that
  survives restarts.

See the [IdP overview](/docs/idps/) for the registry and the two paths.
