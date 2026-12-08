---
title: "Social login (Google, Facebook, Apple)"
weight: 95
---

**Status: not yet verified against the real services.** No test runs against Google,
Facebook, Apple or any other social login provider. Roll out in monitor
mode first.

"Sign in with Google" (or Facebook, Apple, GitHub) is a way for users to
prove who they are. pquantproxy does not change that step. It protects the
**token your apps send to your APIs afterwards**. So the question is not
"do we use social login?" but "whose tokens reach our APIs?". There are
three common setups.

| Setup | Who issues the tokens your APIs see | Works with pquantproxy? |
| --- | --- | --- |
| [1. Social login behind an IdP](#1-social-login-behind-an-idp-recommended) | Your IdP (Auth0, Okta, Cognito, Keycloak, Entra ID, ...) | Yes. Recommended |
| [2. Your backend issues its own tokens](#2-your-backend-issues-its-own-tokens) | Your own login service | Yes |
| [3. Your APIs accept Google or Facebook tokens directly](#3-your-apis-accept-google-or-facebook-tokens-directly) | Google or Facebook | Partly. Read the limits first |

## 1. Social login behind an IdP (recommended)

```mermaid
flowchart LR
  U[User] -- "Sign in with Google" --> IdP[Your IdP]
  IdP -. "checks the user with" .-> S[Google / Facebook / Apple]
  App[Your app] -- token request --> E[pquantproxy edge] --> IdP
  App -- "countersigned token" --> G[pquantproxy guard] --> API[Your API]
```

Most companies add social login as a button in their IdP: Auth0 calls these
"social connections", Cognito "federated identity providers", Keycloak
"identity brokering", Okta and Entra ID "external identity providers".
The IdP checks the user with Google or Facebook, then issues **its own**
tokens. Your APIs never see a Google or Facebook token.

For pquantproxy this is the same as any other login through that IdP. Put
the edge in front of the IdP as its page describes ([Auth0](/docs/idps/auth0/),
[Okta](/docs/idps/okta/), [Cognito](/docs/idps/cognito/),
[Keycloak](/docs/idps/keycloak/), [Entra ID](/docs/idps/entra-id/)).
Users who sign in with Google, Facebook or a password all get the same
countersigned tokens, with the IdP's issuer, so `enforce -idp` works and
the [rollout](/docs/rollout/) applies as written.

If you are choosing a setup today, choose this one: one issuer to list,
one token endpoint to countersign, and a token you control.

## 2. Your backend issues its own tokens

Some apps talk to Google themselves, check the user, and then issue their
own token (often a JWT) for their APIs. Here your backend **is** the IdP.
Google's tokens stay inside your backend and never reach your APIs.

Put the edge in front of the endpoint that hands out your tokens and
follow [Generic OIDC and SAML](/docs/idps/generic/):

- The edge countersigns a response only if it is a 200 with
  `Content-Type: application/json` and an `access_token` field (an
  `id_token` field is countersigned too). Set `token_paths` to that
  endpoint's path.
- Put your tokens' `iss` value under `issuers`. If your tokens have no
  `iss`, add one: without it, a forged token counts as IdP `unknown`.
- If your app uses a **session cookie** instead of a token, pquantproxy
  has nothing to check. Requests that carry no bearer token and no signed
  form pass through the guard with no decision. Move the API calls to
  bearer tokens first.

## 3. Your APIs accept Google or Facebook tokens directly

Some APIs take a Google or Facebook token straight from the client and
check it with the provider. This partly works, and the limits matter.

**Guards check access tokens, not ID tokens.** A guard accepts a
countersignature on a bearer token only if it was made for an access
token. An ID token is meant for the client that asked for it, not for
APIs, so in enforce mode a Google ID token sent to your API is refused,
even when the edge countersigned it. Only the access token can be used.

**Google and Facebook access tokens are opaque.** They are random-looking
strings, not JWTs, so they carry no issuer. A countersigned one is fine:
the countersignature names the IdP. But a forged or unsigned one cannot be
matched to an IdP, so it counts as IdP `unknown`, and a rule that enforces
`google` never blocks it. Enforce the whole guard route that serves these
APIs instead of the IdP:

```bash
pquantproxy enforce -config pq-guard/pquantproxy.yaml -route social-api \
  -admin http://10.0.0.11:9090,http://10.0.0.12:9090
```

**Only tokens that pass through the edge can be countersigned.** The edge
sits between your backend and the provider's token endpoint, where your
backend swaps the login code for tokens. Tokens the provider hands straight
to the browser or a mobile SDK never pass through it, for example Google
One Tap and other JavaScript sign-in buttons, or the Facebook and Apple
mobile SDKs. They always arrive unsigned, so a route that accepts them can
never be enforced.

**The edge-to-provider hop crosses the internet.** The threat model
assumes the edge runs next to the IdP. With a provider you don't run, the
hop is protected only by the provider's TLS (pquantproxy uses hybrid
ML-KEM when the provider offers it). Say this in your evidence.

**Wrapping breaks calls to the provider's own APIs.** If your backend also
uses the access token to call Google or Facebook APIs, a wrapped token is
refused there. Set `wrap: false`: the token stays unchanged, the response
gets a `pq_access_token_countersig` field, and clients send that value in
the `PQ-Countersig` header to your APIs.

### Edge config

Run the edge as a reverse proxy on a host name you control and point your
backend's token URL at it:

| Provider | Token endpoint | Upstream | `token_paths` |
| --- | --- | --- | --- |
| Google | `https://oauth2.googleapis.com/token` | `https://oauth2.googleapis.com` | `/token` |
| Facebook | `https://graph.facebook.com/vNN.N/oauth/access_token` | `https://graph.facebook.com` | `/oauth/access_token` |
| Apple | `https://appleid.apple.com/auth/token` | `https://appleid.apple.com` | `/auth/token` |

A path matches when the request path equals it or ends with it at a `/`,
so `/oauth/access_token` covers every Graph API version. Read the current
endpoint from the provider's documentation or discovery document before
you rely on this table.

```yaml
routes:
  - name: google-login
    role: edge
    idp: google
    match: {host: google-pq.example.com}
    upstreams: ["https://oauth2.googleapis.com"]
    preserve_host: false      # send Google its own host name
    token_paths: [/token]
    wrap: false               # keep the token usable with Google's APIs
```

### Guard config

```yaml
idps:
  - name: google
    # Google ID tokens use either form of iss; list both.
    issuers: ["https://accounts.google.com", "accounts.google.com"]
    countersigned_by:
      keyset_url: https://google-pq.example.com/.well-known/pquantproxy/keyset
      roots: [trust/google/root.jwk]
```

The `issuers` list matters only for JWTs. Google's access tokens are
opaque, so it does not help the guard name a forged access token;
enforcing the route does that job.

## Known issues

- **Google One Tap, JavaScript sign-in buttons and mobile SDKs** return
  tokens without passing through the edge. Fix: move to setup 1, or to the
  server-side code flow with the token URL pointed at the edge.
- **A Google or Facebook ID token sent to your API is refused** in
  enforce mode. Fix: send an access token, or
  your own token (setup 1 or 2).
- **Forged opaque tokens count as IdP `unknown`.** Fix: enforce the route
  (`enforce -route`), not the IdP.
- **Calls to Google or Facebook APIs fail with a wrapped token.** Fix:
  `wrap: false` on the edge route.
- **The provider may refuse forwarded requests or change its endpoints.**
  Neither shows up as an error at the edge: logins that miss the edge
  appear as `missing` in the decision log and in `pquantproxy coverage`.
  Fix: keep these routes in monitor until coverage is complete.

See the [IdP overview](/docs/idps/) for the registry and the two paths.
