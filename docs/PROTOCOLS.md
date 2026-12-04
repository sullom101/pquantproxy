# How each protocol is handled

Every protocol gets the same transport protection: TLS 1.3 with hybrid ML-KEM key exchange between the client and the proxy. On top of that, the proxy adds an ML-DSA signature (a "countersignature") wherever the protocol carries a signed login.

All countersignatures use one construction. The proxy signs

```
pqv1.<kid>.<exp>.<value>
```

with ML-DSA (FIPS 204) under the context string `pq-auth-proxy/countersig/v1`. `<value>` is the exact token or form value, `<kid>` names the signing key, and `<exp>` is a Unix time after which the signature is refused. A signature can't be moved to another value or have its lifetime extended.

## OAuth 2.0 and OpenID Connect

| Where | What happens |
| --- | --- |
| Edge, on token endpoint responses | `access_token` is replaced by `pqv1.<kid>.<exp>.<b64url(token)>.<b64url(sig)>`. `id_token` is left unchanged and a `pq_id_token_countersig` field is added. |
| Guard, on requests with `Authorization: Bearer` | Verifies the signature and expiry, then forwards `Bearer <original token>` plus `PQ-Verified-KID`. |
| Edge, on requests carrying a wrapped token (userinfo, introspection) | Unwraps it so the identity provider sees what it issued. |

Token endpoints are recognised by path. The defaults cover Keycloak, Okta-style, Entra-style and generic paths; set `token_paths` for others. If clients parse access tokens themselves, set `"wrap": false`: the token stays unchanged, the response gains `pq_access_token_countersig`, and clients send it in the `PQ-Countersig` header.

A wrapped ML-DSA-65 token is about 5 KB. Check header limits on load balancers in the path.

## SAML 2.0 and WS-Federation

With the browser POST binding, the identity provider answers with a page that makes the browser post a form to the app:

```html
<input type="hidden" name="SAMLResponse" value="PHNhbWxwOl...">
```

| Where | What happens |
| --- | --- |
| Edge, on HTML responses | After each `SAMLResponse` (or `wresult`) input, adds `<input type="hidden" name="PQCountersig" value="pqv1.<kid>.<exp>.<sig>">`. The assertion is not modified. |
| Guard, on form posts containing `SAMLResponse` or `wresult` | Requires a valid `PQCountersig` for that exact value, removes the extra field, and forwards the original form. |

The countersignature lives for `form_ttl` (default 5 minutes). Field names are set with `form_fields`.

Not covered: the artifact binding (the assertion travels on a back channel; it gets TLS protection only), responses sent with the redirect binding, and `multipart/form-data` posts.

## SCIM and other outbound calls

SCIM clients are usually the identity provider or a sync tool, calling an app with a long-lived bearer token. Neither side can be changed, so the proxy sits on both:

```
SCIM client --plain HTTP, loopback--> pqproxy egress ==post-quantum TLS==> pqproxy guard --> SCIM server
```

| Where | What happens |
| --- | --- |
| Egress | Accepts the client's request on loopback, dials the remote service with ML-KEM-only TLS, and adds `PQ-Countersig: pqv1.<kid>.<exp>.<sig>` for the bearer token. Signatures live for `egress_ttl` (default 5 minutes) and are cached. |
| Guard | Requires the header, removes it, forwards the request with the original token. |

Effect: a stolen SCIM token is useless without the egress proxy's signing key, and provisioning traffic can't be decrypted later. The same works for any REST call that uses a bearer token.

Bind the egress listener to `127.0.0.1`. Anything that can reach it gets its requests signed.

## LDAP, RADIUS, Kerberos: TCP tunnels

For protocols that aren't HTTP, run a tunnel on each side:

```
client --plain TCP, loopback--> tunnel "out" ==post-quantum TLS==> tunnel "in" --plain TCP, loopback--> server
```

See [examples/ldap-tunnel](../examples/ldap-tunnel). The tunnel protects the connection. It doesn't understand the protocol inside, so it adds no signatures. UDP protocols (classic RADIUS, Kerberos over UDP) need their TCP variants.

## Trusting more than one signer

A guard verifies with every public key in its `keys` folder. To trust an additional signer (a second identity provider, an egress proxy), copy that signer's `pub` folder contents in:

```sh
pqkeygen -keys ./their-pub -public ./pq-app/keys
```

The guard picks the new key up without a restart. All keys in one folder must use the same parameter set (ML-DSA-65 or ML-DSA-87).
