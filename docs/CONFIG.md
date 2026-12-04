# Configuration reference

`pqproxy init` writes a config for you. This page lists every field for when you need to edit one.

The file is JSON. Relative paths are resolved against the config file's folder. Unknown fields are an error, so typos are caught. Durations are strings such as `"30s"` or `"1h"`.

## Top level

| Field | Default | Meaning |
| --- | --- | --- |
| `listen` | `:8443` | Address clients connect to |
| `admin` | none | Address for `/healthz`, `/readyz`, `/status`, `/debug/vars` |
| `tls_policy` | `pq-only` | `pq-only`: ML-KEM required. `cnsa2`: ML-KEM-1024 required. `pq-preferred`: ML-KEM when the client supports it, classical otherwise |
| `drain_delay` | `5s` | Wait between failing readiness and closing connections on shutdown |
| `reload_interval` | `30s` | How often to look for changed config, key and certificate files |
| `tenants` | | List of tenants |
| `tunnels` | | List of TCP tunnels |

## Tenant

One tenant is one set of keys and one certificate. Most setups have exactly one.

| Field | Meaning |
| --- | --- |
| `name` | Label used in logs |
| `hosts` | Host names served with this tenant's certificate |
| `cert`, `key` | TLS certificate and private key (PEM). Not needed for egress-only |
| `keys` | ML-DSA key folder. Private seeds for edge and egress; public keys only for guards |
| `routes` | List of routes |

## Route

| Field | Default | Meaning |
| --- | --- | --- |
| `role` | required | `edge` (in front of an identity provider), `guard` (in front of an app), `egress` (beside a client) |
| `upstreams` | required | One or more base URLs of the service. More than one enables failover |
| `host` | any | Match requests for this host name |
| `path` | `/` | Match requests whose path starts with this. Longest match wins |
| `mode` | `enforce` | Guard: `enforce` blocks, `monitor` logs only |
| `token_paths` | common IdP paths | Edge: token endpoint paths whose JSON responses are signed |
| `wrap` | `true` | Edge: wrap access tokens, or add a separate field |
| `max_ttl` | `1h` | Edge: longest lifetime of a token signature |
| `form_fields` | `["SAMLResponse","wresult"]` | Edge and guard: form fields carrying signed logins. `[]` disables |
| `form_ttl` | `5m` | Edge: lifetime of a form signature |
| `egress_ttl` | `5m` | Egress: lifetime of each signature |
| `health_path` | TCP connect | Path to GET for upstream health checks |
| `health_interval` | `5s` | Time between health checks |
| `response_timeout` | `30s` | How long to wait for the service to start answering |
| `preserve_host` | `true` (`false` for egress) | Pass the client's Host header to the service |
| `upstream_tls_policy` | `pq-preferred` (`pq-only` for egress) | Key exchange policy for `https` upstreams |
| `upstream_ca` | system roots | CA file for `https` upstreams |

## Tunnel

| Field | Meaning |
| --- | --- |
| `name` | Label |
| `mode` | `in`: accept post-quantum TLS, forward plain TCP. `out`: accept plain TCP, forward over post-quantum TLS |
| `listen` | Address to accept on |
| `upstream` | `host:port` to forward to |
| `cert`, `key` | Mode `in`: TLS certificate and key |
| `ca`, `server_name` | Mode `out`: CA file and expected server name, if not the upstream host |
| `tls_policy` | Default `pq-only` |

## Commands

| Command | Does |
| --- | --- |
| `pqproxy init ...` | Creates keys, a test certificate and a config. Run it without arguments for help |
| `pqproxy check -config FILE [-offline]` | Explains the config and lists problems. Exit code 1 if it would not start |
| `pqproxy -config FILE` | Runs. `kill -HUP` reloads at once |
| `pqproxy -role ... -upstream ...` | Runs a single route from flags or `PQPROXY_*` environment variables, for containers |
| `pqkeygen -keys DIR [-alg ML-DSA-87]` | Creates a new signing key and makes it active |
| `pqkeygen -keys DIR -public OUT` | Copies public keys into OUT |
