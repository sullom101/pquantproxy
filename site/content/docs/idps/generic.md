---
title: "Generic OIDC and SAML"
weight: 100
---

**Status: depends on the IdP.** The IdPs tested in CI are listed on the
[IdP overview](/docs/idps/#which-idps-are-tested); for any other, verify in
monitor mode first. The steps below work for any IdP whose token
responses or SAML login pages pass through the edge.

## 1. Find out what your IdP does

Run a scan. It reads the IdP's discovery document and SAML metadata and
reports which algorithms it signs with today:

```sh
pquantproxy scan -issuer https://login.example.com -saml-metadata https://login.example.com/saml/metadata
```

See [scan](/docs/scan/) for the output. Then decide:

| Your IdP | Use |
| --- | --- |
| Signs access tokens with ML-DSA (JWKS has `kty: AKP` keys) | The native token path. No edge needed. |
| Signs with RSA or ECDSA, and you run it | The countersignature path, edge on the same host or pod. |
| Signs with RSA or ECDSA, and it is hosted | The countersignature path, edge as a reverse proxy on a host name you control. See the [hosted IdP notes](/docs/idps/#hosted-idps-where-the-edge-can-run). |

## 2. Countersignature path

Get the exact token path from discovery:

```sh
curl -s https://login.example.com/.well-known/openid-configuration | jq -r .token_endpoint
```

Create an edge folder and set the path:

```sh
pquantproxy init edge -dir pq-edge -idp-url http://127.0.0.1:8080 \
  -idp-name corp -idp-host login.example.com -issuer https://login.example.com
```

```yaml
routes:
  - name: login
    role: edge
    idp: corp
    match: {host: login.example.com}
    upstreams: ["http://127.0.0.1:8080"]
    token_paths: [/connect/token]          # the exact path from discovery
    # wrap: false                          # if clients read the access token
    # form_fields: [SAMLResponse, wresult] # the default; add others if your IdP uses them
    # form_paths: [/saml/sso]              # recommended: the paths your IdP answers SAML logins on
```

For a quick trial without a config file, single-route mode takes the same
settings as flags:

```sh
pquantproxy run -role edge -upstream http://127.0.0.1:8080 -idp corp \
  -token-paths /connect/token -keys ./keys -cert tls/cert.pem -key tls/key.pem
```

Check the result with `pquantproxy check -config pq-edge/pquantproxy.yaml`, then
copy `pq-edge/trust-bundle` to each guard and run `pquantproxy init guard -trust`.

### SAML

The edge looks in every `text/html` response from the IdP for the fields
in `form_fields` and adds a `PQCountersig` field after each one. This
covers the SAML 2.0 POST binding (`SAMLResponse`) and WS-Federation
(`wresult`). Add `saml_entity_ids` to the IdP entry so guards can name the
IdP in SAML decisions:

```yaml
idps:
  - name: corp
    issuers: ["https://login.example.com"]
    saml_entity_ids: ["https://login.example.com/saml"]
```

## 3. Native token path

```yaml
idps:
  - name: corp
    issuers: ["https://login.example.com"]
    native:
      audiences: [api://orders]            # required
      # jwks_url: https://login.example.com/jwks   # optional; discovery otherwise
      # ca: trust/idp-ca.pem                       # if the IdP's certificate is private
      cache_dir: /var/lib/pquantproxy
```

The guard checks the ML-DSA signature, `iss`, `aud` and `exp`. Classical
tokens from the same IdP are not native; they need a countersignature.

## 4. Roll out

1. Guards in monitor mode. Watch `pquantproxy coverage -admin http://guard:9090`.
2. Fix what shows up as `missing`: clients that bypass the edge, token
   paths that are not listed.
3. `pquantproxy enforce -config pquantproxy.yaml -idp corp`.

See [rollout](/docs/rollout/) for the full sequence.

## Known issues

- **Token path with a tenant or realm prefix.** The default list will not
  match it. Fix: set `token_paths` to the full path.
- **Token responses that are not `application/json`, not 200, or larger
  than 1 MiB** pass through without a countersignature. Fix: none in
  pquantproxy; they appear as `missing` at the guard.
- **SAML artifact or redirect binding.** Not countersigned. Fix: use the
  POST binding.
- **Non-HTTP protocols** (LDAP, RADIUS, Kerberos) get no signatures. Fix:
  carry them through a post-quantum TLS tunnel (`tunnels:` in the
  [configuration reference](/docs/reference/config/)).
