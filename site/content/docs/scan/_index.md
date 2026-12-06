---
title: "Scan"
weight: 70
---

`pquantproxy scan` checks an identity provider and the apps behind it for
post-quantum readiness, before you deploy anything. It tells you how the
IdP signs tokens and SAML assertions, which TLS key exchange each host
accepts, and (if you ask) whether each app accepts the larger headers
countersignatures make. It ends with a short list of what a pquantproxy
rollout there needs, and can write a CycloneDX 1.6 cryptography bill of
materials (CBOM).

The scan is read-only. It never sends credentials: no cookies, no
`Authorization` header, no client certificate. URLs with a user name or
password are refused.

## Run it

```sh
pquantproxy scan -issuer https://login.example.com/realms/corp \
  -endpoint https://api.example.com \
  -cbom crypto.cdx.json
```

| Flag | What it does |
| --- | --- |
| `-issuer URL` | OpenID Connect issuer of the IdP. Reads its discovery document and JWKS |
| `-saml-metadata URL` | The IdP's SAML metadata |
| `-endpoint URL` | An app or API to check. Repeat, or give a comma list |
| `-probe-headers` | Send a few test requests with large dummy headers to each `-endpoint`, to find its header size limit. **This sends test traffic** |
| `-cbom FILE` | Also write a CycloneDX 1.6 CBOM to this file |
| `-json` | Print the result as JSON (for CI) |
| `-ca FILE` | PEM file with extra CA certificates to trust (private IdPs). Added to the system roots |
| `-timeout D` | Time limit for each request or TLS handshake (default `10s`) |

You need at least one of `-issuer`, `-saml-metadata` or `-endpoint`.

Exit codes: 0 when every target was read (warnings do not fail the
command), 1 when a target could not be read at all, 2 for a bad command
line.

## What it checks

| Check | Target | What it looks at |
| --- | --- | --- |
| `oidc` | `-issuer` | `id_token_signing_alg_values_supported` in the discovery document; warns on classical-only signing, on `alg: none`, and on an issuer that differs from the one you gave |
| `jwks` | `-issuer` | Each key in the JWKS: type, algorithm and size (RSA bits, curve, or ML-DSA); warns on classical keys and on RSA keys under 2048 bits |
| `saml` | `-saml-metadata` | Signing certificate algorithm and key size and its expiry, `SignatureMethod` and `DigestMethod` URIs; warns on SHA-1 |
| `tls` | The IdP host and each endpoint | Dials once per group, with only that group offered: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, P-256. Reports which are accepted, and warns when no post-quantum group is, or when TLS 1.3 is not offered |
| `tls-cert` | Same | The certificate's key and signature algorithm and its expiry |
| `headers` | Each endpoint, only with `-probe-headers` | Sends a dummy `PQ-Countersig` header of 5 KB, 7 KB and 11 KB and reports the largest accepted |

Each finding is **OK**, **WARN** (a quantum computer could break it, or
it blocks a rollout) or **INFO** (worth knowing).

A probe counts as refused on 400, 413, 431 or 494 (unless a plain request
gets the same status) or a dropped connection. 11 KB is the largest
probe, so the scan can confirm ML-DSA-65 and ML-DSA-87 fit but not
SLH-DSA-SHAKE-128s (about 13.7 KB); it says so as INFO.

## Sample output

This is the pinned test output (`cmd/pquantproxy/testdata/scan/report.golden`)
for an IdP that signs with RS256 and an app with no post-quantum key
exchange and an 8 KB header limit. Host names are replaced with
placeholders.

```text
https://<idp>/realms/corp
  WARN  ID tokens are signed with RS256 only. A quantum computer could forge these signatures.
  WARN  Signing key corp-2026: RSA, 2048 bits (classical; a quantum computer could forge its signatures).

<idp>
  OK    Accepts post-quantum key exchange: X25519MLKEM768.
  INFO  Also accepts classical key exchange: X25519, P-256 (needed for older clients).
  INFO  Certificate for example.com: RSA-2048 key, signed with SHA256-RSA (classical; fine for now, because a recorded handshake does not help a future attacker forge it). Expires 2084-01-29.

<api>
  WARN  No post-quantum key exchange. Traffic recorded today could be decrypted later by a quantum computer.
  INFO  Also accepts classical key exchange: X25519, P-256 (needed for older clients).
  INFO  Certificate for example.com: RSA-2048 key, signed with SHA256-RSA (classical; fine for now, because a recorded handshake does not help a future attacker forge it). Expires 2084-01-29.
  WARN  The largest test header accepted was 7 KB. Too small for ML-DSA-65 (about 7.8 KB), ML-DSA-87 (about 9.5 KB).
  INFO  SLH-DSA-SHAKE-128s needs about 13.7 KB, more than the largest test header (11 KB). If you use it, make sure the limit is at least 32k.

What a pquantproxy rollout here needs
  1. Put a pquantproxy edge in front of the identity provider so its tokens get a post-quantum (ML-DSA) countersignature: pquantproxy init edge. The identity provider itself does not change.
  2. Turn on X25519MLKEM768 key exchange on the TLS server for <api> (Go 1.24+, OpenSSL 3.5+ and current browsers support it), or put pquantproxy's TLS listener in front.
  3. Raise the request header limit to 16k on <api> (32k if you use SLH-DSA). NGINX: large_client_header_buffers 4 16k; Envoy's default of 60 KB is enough.

Wrote the cryptography bill of materials (CycloneDX 1.6, 9 cryptographic assets) to <bom>.
1 OK, 4 to look at (WARN), 5 for information (INFO).
```

The header sizes in the scan include a typical 2 KiB token, because a
wrapped token carries the token and its countersignature in one header.

## The CBOM

With `-cbom FILE`, the scan writes a CycloneDX 1.6 JSON document
(`specVersion: "1.6"`, `bomFormat: "CycloneDX"`). Give it to whoever keeps
your cryptography inventory, or attach it to a vendor questionnaire.

What it contains:

| Part | Content |
| --- | --- |
| `metadata` | Timestamp and the tool (`pquantproxy` and its version) |
| `services` | One per scanned target (`bom-ref` `service:<url>`), with its endpoint URL |
| `components` | One `cryptographic-asset` per algorithm, certificate and TLS protocol found |
| `dependencies` | Links from each service to the assets it uses, from certificates to their algorithms, and from each TLS protocol to its groups |

Each component's `cryptoProperties` has an `assetType`:

- **`algorithm`** (`bom-ref` `crypto:algorithm:<name>`): `primitive`
  (`signature`, `kem`, `key-agree`, `hash`, `pke`), `parameterSetIdentifier`
  (for example `65` for ML-DSA-65, `2048` for RSA-2048), `curve` where it
  applies, `classicalSecurityLevel`, an `oid` where known, and
  `nistQuantumSecurityLevel`.
- **`certificate`** (`crypto:certificate:<sha256>`): subject, issuer,
  validity dates, format `X.509`, and references to its signature
  algorithm and public key.
- **`protocol`** (`crypto:protocol:tls:<host>`): type `tls`, version, and
  the accepted key exchange groups.

`nistQuantumSecurityLevel` follows FIPS 203, 204 and 205:

| Algorithm | Level |
| --- | --- |
| ML-DSA-44 / 65 / 87 | 2 / 3 / 5 |
| SLH-DSA-SHAKE-128s / 256s | 1 / 5 |
| ML-KEM-768 / 1024, and hybrid groups using them | 3 / 5 |
| SHA-256 / SHA-384, SHA-512 | 2 / 4 |
| RSA, ECDSA, X25519, P-256 and other classical algorithms | 0 |

Level 0 means a quantum computer breaks it. That is the list to migrate.

One component, as the CBOM writer builds it for the hybrid group
X25519MLKEM768:

```json
{
  "type": "cryptographic-asset",
  "bom-ref": "crypto:algorithm:X25519MLKEM768",
  "name": "X25519MLKEM768",
  "cryptoProperties": {
    "assetType": "algorithm",
    "algorithmProperties": {
      "primitive": "kem",
      "parameterSetIdentifier": "768",
      "curve": "x25519",
      "classicalSecurityLevel": 128,
      "nistQuantumSecurityLevel": 3
    }
  }
}
```

The output is checked in tests against the CycloneDX 1.6 JSON schema
(`internal/cbom/testdata/bom-1.6.schema.json`). The same findings always
give the same document, apart from the serial number and timestamp.

## Use it in CI

```sh
pquantproxy scan -issuer https://login.example.com/realms/corp -json \
  | jq -e '[.rows[] | select(.check=="tls" and .status=="WARN")] | length == 0'
```

The JSON has `rows` (each with `target`, `check`, `status`, `text`),
`needs` (the rollout list) and `failed`.

## Limits

- The scan checks what the IdP and apps publish and accept. It does not
  log in, so it cannot see tokens or assertions themselves.
- Run it from a host that reaches the targets the way clients do. A
  proxy in between can change the TLS results.
- The FIPS build (`pquantproxy-fips`) cannot offer X25519 on its own, so a
  server that accepts only X25519 shows as "Could not check". Scan with
  the standard build.
- `-probe-headers` sends real requests with a large dummy header. They
  carry no credentials, but they show up in the app's logs. Tell the app
  owner first.

## Next steps

Set up the edge and guard with [Quickstart](/docs/quickstart/) and roll
out in monitor mode with [Rollout](/docs/rollout/).
