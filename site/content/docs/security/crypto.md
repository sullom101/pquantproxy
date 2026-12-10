---
title: "Cryptography"
weight: 20
---

This page lists every algorithm pquantproxy uses, with its parameters, encoding
and the reason it was chosen. If you change any of it, follow the crypto
change policy in [CONTRIBUTING.md](https://github.com/sullom101/pquantproxy/blob/main/CONTRIBUTING.md): two reviewers and
updated test vectors.

Standards referenced:

- [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final): ML-KEM (key exchange)
- [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final): ML-DSA (lattice signatures)
- [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final): SLH-DSA (hash-based signatures)
- [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964): ML-DSA in JOSE (`AKP` keys, `ML-DSA-*` algorithm names)
- [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515): JSON Web Signature (compact form)

## Implementations

| Algorithm | Implementation | Checked by |
| --- | --- | --- |
| ML-KEM (in TLS 1.3) | Go standard library `crypto/tls` | Handshake tests (`internal/pqtls`) |
| ML-DSA-44, -65, -87 | Go standard library `crypto/mldsa` | NIST ACVP and Wycheproof vectors (`make vectors`) |
| SLH-DSA-SHAKE-128s, -256s | `github.com/cloudflare/circl/sign/slhdsa` | NIST ACVP vectors (`make vectors`) |
| SHA-256, SHA-384, HMAC-SHA256 | Go standard library | Go's own tests |

pquantproxy has no cryptographic code of its own beyond encoding and checks.
Builds with `GOFIPS140=v1.26.0` (the `pquantproxy-fips` variant) use the Go
Cryptographic Module for ML-KEM, ML-DSA and the hashes. circl's SLH-DSA is
not part of that module. In FIPS mode the `pq-preferred` classical
fallback is P-256, because FIPS mode doesn't allow X25519 on its own.
For the same reason, `pquantproxy scan` from the FIPS build can't test X25519;
run scans with the standard build. See [FIPS build](/docs/security/fips/).

## TLS key exchange

TLS 1.3 only. The allowed groups depend on `tls.policy`:

| Policy | Groups, in order of preference | When to use |
| --- | --- | --- |
| `pq-only` (default) | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM1024 | Normal use. Clients without ML-KEM fail the handshake. |
| `cnsa2` | SecP384r1MLKEM1024, MLKEM1024 | CNSA 2.0, which asks for ML-KEM-1024. |
| `pq-preferred` | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519 | Rollout only. Watch the classical-fallback metric. |

Why hybrids: a hybrid group stays secure if either ML-KEM or the classical
curve holds, and every major browser and TLS library supports
X25519MLKEM768 today. Certificates stay classical (RSA or ECDSA): a quantum
attacker who breaks a certificate later can't decrypt traffic recorded
today, because the session keys came from ML-KEM.

## Signature algorithms

| Name | Standard | Public key | Signature | Used for |
| --- | --- | --- | --- | --- |
| ML-DSA-44 | FIPS 204, category 2 | 1,312 B | 2,420 B | Accepted from native IdPs only |
| ML-DSA-65 | FIPS 204, category 3 | 1,952 B | 3,309 B | Default for edge and egress countersignatures |
| ML-DSA-87 | FIPS 204, category 5 | 2,592 B | 4,627 B | `profile: cnsa2` (CNSA 2.0 asks for ML-DSA-87) |
| SLH-DSA-SHAKE-128s | FIPS 205, category 1 | 32 B | 7,856 B | Break-glass countersignatures; fast key set root |
| SLH-DSA-SHAKE-256s | FIPS 205, category 5 | 64 B | 29,792 B | Key set root (default) |

Why ML-DSA for countersignatures: small enough to fit in an HTTP header
(about 4.8 KB for ML-DSA-65) and fast to verify (about 0.09 ms).

Why SLH-DSA for the root: its security rests only on hash functions, so a
future weakness in lattices doesn't break the root. Its large, slow
signatures don't matter for a document signed a few times a day.

All signatures are **pure** (no pre-hash) with an **empty context string**,
the convention RFC 9964 uses for JOSE. Domain separation comes from the
signed bytes instead: a JWS signing input always starts with a protected
header carrying `typ`, and key sets start with the prefix
`pquantproxy-keyset-v1.`. ML-DSA signing is hedged (fresh randomness mixed in);
SLH-DSA signing is hedged too.

AWS KMS signs with `SigningAlgorithm: ML_DSA_SHAKE_256` and
`MessageType: RAW`, which produces plain FIPS 204 ML-DSA signatures that
verify like local ones. JWS signing inputs stay under KMS's 4,096-byte RAW
limit.

## Key IDs

```
kid = "<algorithm, lower case>-" + first 12 characters of base32(SHA-256(public key))
example: ml-dsa-65-abcdefghijkl
```

Base32 is RFC 4648 without padding, lower-cased. A guard recomputes the
`kid` from the public key whenever it loads one and refuses a mismatch, so
a key set can't put a different key behind a known `kid`.

## Key storage

| Backend | What is stored | Notes |
| --- | --- | --- |
| Local folder | `<kid>.seed`: the 32-byte ML-DSA seed (FIPS 204 `ξ`), or the SLH-DSA private key; `<kid>.pub`: the public key | Seed files must be mode 0600; pquantproxy refuses group- or world-readable seeds. Public exports never copy seeds. |
| AWS KMS | Nothing local | Key specs `ML_DSA_44`, `ML_DSA_65`, `ML_DSA_87`. The private key never leaves KMS. |
| Vault Transit | Nothing local | Vault signs. pquantproxy follows the key's latest version. |
| Vault KV | The seed, in a KV v2 secret | pquantproxy reads it into memory and signs locally. |

## Countersignature (version 2)

A compact JWS (RFC 7515) with this protected header and payload:

```json
{"alg":"ML-DSA-65","kid":"ml-dsa-65-abcdefghijkl","typ":"pqcs+jwt"}
```

```json
{"v":2,"use":"access_token","th":"<base64url SHA-384 of the token>",
 "idp":"okta-staff","iss":"https://edge.example.com","iat":1764950400,"exp":1764951300}
```

| Field | Meaning | Checked by the guard |
| --- | --- | --- |
| `alg` | Signature algorithm | Must be in the route's allowed list |
| `kid` | Signing key | Must be a known, current key for this IdP |
| `typ` | Always `pqcs+jwt` | Exact match |
| `v` | Always `2` | Exact match; a v1 value gets a hint to upgrade the edge |
| `use` | `access_token`, `id_token`, `saml`, `wsfed` or `scim` | Must match where the value was found (bearer header or form) |
| `th` | SHA-384 of the exact token or form value, base64url without padding | Constant-time compare with the value presented |
| `idp` | IdP registry name | Must match the IdP whose key set holds `kid` |
| `iat`, `exp` | Issue and expiry times (Unix seconds) | Within `clock_skew` (default 60 s); lifetime at most the configured maximum |

Why SHA-384 and not the token itself: the signature stays the same size no
matter how large the token is, and the guard compares hashes in constant
time. SHA-384 gives 192-bit collision resistance, matching CNSA 2.0.

Base64url is strict: no padding, no non-canonical trailing bits, no
whitespace. The JSON parser rejects duplicate keys, deep nesting,
trailing data and `alg: none`.

Where it travels:

| Form | Where |
| --- | --- |
| Detached | `PQ-Countersig` header; `PQCountersig` form field next to `SAMLResponse` or `wresult`; `pq_access_token_countersig` and `pq_id_token_countersig` fields in token responses |
| Wrapped | `Authorization: Bearer pqw2.<base64url(token)>.<jws>`, for clients that can send only one header. The guard forwards the original token. |

Values larger than 64 KiB are not countersigned.

## Native ML-DSA tokens (RFC 9964)

An IdP that signs tokens with ML-DSA itself needs no edge. The guard
fetches the IdP's JWKS over HTTPS with TLS 1.3 (found through OIDC
discovery; `native.allow_tls12: true` accepts TLS 1.2 from an IdP that
cannot do better), reads
`AKP` keys with `alg` `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`, and verifies
the JWS with an empty context. It also checks `iss`, `aud` (if
configured), `exp` and `nbf`.

## Key set

```json
{"payload": "<base64url(JSON)>",
 "signatures": [{"alg": "SLH-DSA-SHAKE-256s", "kid": "slh-dsa-shake-256s-...", "sig": "<base64url>"}]}
```

Each signature is over the ASCII bytes `pquantproxy-keyset-v1.` followed by
the payload string exactly as sent (still base64url). The payload holds
`v` (1), `issuer`, `idp`, `seq`, `iat`, `exp`, and up to 64 `keys`, each
with `kty` (`AKP`), `alg`, `kid`, `pub`, `status` (`next`, `active` or
`retired`) and an optional `nbf`.

A guard accepts a key set when:

1. at least one signature verifies with a root it pins (up to 8 signatures,
   so a root can be replaced by signing with old and new roots for a while);
2. `idp` matches the registry entry;
3. `seq` is not lower than the last accepted one (no rollback);
4. the document is at most 1 MiB;
5. it has not expired, if the guard holds no key set yet. A new guard has
   no sequence number to compare with, so its first set must be current.

A guard that already holds a key set keeps using it after it expires, with
a warning, so an outage at the publisher doesn't stop logins.

## Decision log subjects

Subjects (user or client IDs) are left out of the decision log unless you
set a subject key. With a key (at least 32 random bytes), they are written
as `hmac-sha256:<hex>`. The same subject maps to the same value, so you
can count distinct users without storing who they are. Tokens are never
logged.
