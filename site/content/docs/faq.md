---
title: "FAQ"
weight: 90
---

## How much bigger do tokens get?

Post-quantum signatures are larger than RSA or ECDSA ones. What travels
with each request:

| What | Size |
| --- | --- |
| `PQ-Countersig` header, ML-DSA-65 (default) | about 4.8 KB |
| `PQ-Countersig` header, ML-DSA-87 (`profile: cnsa2`) | about 6.5 KB |
| A wrapped bearer header with a 2 KiB token, ML-DSA-65 | about 7.8 KB |
| The same, ML-DSA-87 | about 9.5 KB |
| The same, SLH-DSA-SHAKE-128s (break-glass routes only) | about 13.7 KB |

The token itself doesn't change. A countersignature has the same size no
matter how large the token is, because it signs a SHA-384 hash of the
token. Values larger than 64 KiB are not countersigned.

What to do: make sure every proxy and load balancer in front of your APIs
accepts large request headers. Envoy's default (60 KiB) is enough. For
NGINX, which `pquantproxy init guard -gateway nginx` configures for you:

```nginx
large_client_header_buffers 4 16k;   # 32k if a route accepts SLH-DSA
```

`pquantproxy scan -endpoint https://api.example.com -probe-headers` finds the
real limit of each endpoint, and `pquantproxy check -gateway-limit 8k` warns
when a limit is too small for the algorithms you accept.

## How much latency does the guard add?

Very little. Measured on one core ([sizing](/docs/operations/sizing/)):

| Step | Time |
| --- | --- |
| Guard verifies an ML-DSA-65 countersignature | about 0.09 ms |
| Full ext_authz check in process (parse, verify, decide, answer) | about 0.10 ms |
| Policy decision with 20 rules | about 0.0002 ms |
| Running guard over gRPC at 2,000 checks/s, p99 | 0.47 ms |
| Edge signs an ML-DSA-65 countersignature with a local key | about 0.32 ms |

The test suite checks that an in-process guard answers with a p99 under
2 ms at 1,000 checks per second. With AWS KMS or Vault Transit, the edge
adds a network round trip to the signer for each token it countersigns;
measure it in your environment. Plan for about 10,000 checks per second
per core, and run at most half that per core in production.

## Won't Cloudflare, Okta or our cloud provider give us this?

They may give you parts of it, and pquantproxy works with that:

- **Post-quantum key exchange** on TLS is already offered by many CDNs,
  load balancers and browsers. That protects the hop it covers from
  harvest now, decrypt later. It doesn't sign your logins, and it doesn't
  tell an API whether a token was issued with a post-quantum signature.
- **Native ML-DSA tokens** from an IdP are the end goal. When your IdP
  ships them, add `native:` to its registry entry and the guard accepts
  them next to countersignatures. Once coverage shows only native tokens for that IdP, you can retire its edge.

What a single vendor can't give you is **one policy across every IdP you
run** (including a partner's SAML IdP and the old Keycloak that will never
add ML-DSA) and **one set of evidence** for all of them. That is what
pquantproxy is for.

## What if ML-DSA turns out to be weak?

ML-DSA is new, and lattice cryptography is younger than hash functions.
pquantproxy has two answers:

- **The root that signs key sets is SLH-DSA** (SLH-DSA-SHAKE-256s by
  default), whose security rests only on hash functions. A weakness in
  lattices doesn't let anyone publish keys your guards trust.
- **SLH-DSA countersignatures as break-glass**, for back-channel routes
  such as SCIM and service-to-service calls. On the egress:

  ```yaml
  routes:
    - name: scim-out
      role: egress
      countersign_algorithm: SLH-DSA-SHAKE-128s
  ```

  And on the guard, accept it only from that egress:

  ```yaml
  idps:
    - name: egress
      countersigned_by:
        keys_dir: trust/egress/keys
        algorithms: [SLH-DSA-SHAKE-128s]
  ```

SLH-DSA signs slowly (about 0.6 seconds per signature) and its signatures
are large, so don't put it on a busy login path. TLS key exchange uses
hybrids (for example X25519MLKEM768), which stay secure as long as either
ML-KEM or the classical curve holds. See [break-glass](/docs/keys/break-glass/)
and [cryptography](/docs/security/crypto/).

## We use a hosted IdP (Okta, Entra ID, Auth0, Cognito). Does this work?

The edge is a reverse proxy, so it can sit in front of any IdP reachable
over HTTPS: clients use the edge's address for the token endpoint, and the
edge forwards to the IdP. Things to know:

- **How each one is tested.** Okta and Auth0 are tested in CI against
  simulations of their APIs. Entra ID and Cognito are not yet verified
  against the real services. Each [IdP page](/docs/idps/) states which
  applies; roll out in monitor mode first either way.
- **The edge-to-IdP hop crosses a network.** The threat model assumes the
  edge runs next to the IdP. With a hosted IdP that hop is protected by the
  provider's TLS. pquantproxy uses hybrid ML-KEM on it when the provider
  supports it (`upstream_tls_policy: pq-preferred`, the default). Run the
  edge close to the provider, and say this in your evidence.
- **Token endpoint paths.** The edge countersigns responses from known
  token paths (Okta-style, Entra-style, Keycloak and generic ones). If your
  IdP uses another path, set `routes[].token_paths`. If a provider changes
  its paths, the change shows up as `missing` in monitor mode before it
  breaks enforcement.

## We use "Sign in with Google" or Facebook. Does this work?

Yes, best when the social button sits in your IdP (Auth0, Okta, Cognito,
Keycloak, Entra ID): your APIs then see the IdP's tokens, and the edge goes
in front of the IdP as usual. If your APIs accept Google or Facebook tokens
directly, it only partly works. See [Social login](/docs/idps/social-login/).

## What if our IdP signs ML-DSA tokens itself?

Then you don't need an edge for that IdP. Add `native:` to its registry
entry:

```yaml
idps:
  - name: corp
    issuers: ["https://login.example.com/realms/corp"]
    native:
      audiences: ["api://billing"]   # accepted aud values
      # jwks_url: empty means OIDC discovery of the first issuer
      # algorithms: default ML-DSA-65, ML-DSA-87
```

The guard fetches the IdP's JWKS over HTTPS, accepts `AKP` keys (RFC 9964) with the
algorithms you list (default `ML-DSA-65` and `ML-DSA-87`; add `ML-DSA-44` if
your IdP uses it), and checks `iss`, `aud`
(if configured), `exp` and `nbf`. Decisions show `verified_by: native` and
reason `ok_native`. An IdP can have both `countersigned_by` and `native`
while it migrates. To accept only native tokens on a rule, set
`accept: [native]`. Native tokens are tested in CI with the demo IdP;
authentik and Authelia are documented on their [IdP pages](/docs/idps/).

## Does pquantproxy replace my app's token checks?

No. The app must still verify the IdP's own signature, issuer and audience
as it does today. pquantproxy adds a post-quantum check in front; it doesn't
replace the app's. See the [threat model](/docs/security/threat-model/).

## Has pquantproxy been audited?

Not yet. The [threat model](/docs/security/threat-model/) lists every
mitigation with the test that proves it, so you can run them yourself.
