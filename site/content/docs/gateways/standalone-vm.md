---
title: "Inline guard on a VM"
weight: 70
---

With no gateway, pqproxy itself is the reverse proxy. Clients connect to
the guard over TLS; the guard checks each login and API call and sends
allowed requests on to your app. This is the inline front door. It is the
only one that can also remove the `PQCountersig` field from SAML and
WS-Federation forms before the app sees them. The inline guard is tested in
CI for tokens, SAML forms, SCIM and per-IdP policy.

Use it when:

- the app runs on a VM with no gateway in front;
- your gateway cannot send form bodies to the guard (NGINX, Traefik,
  Caddy) and the app takes SAML logins: put the inline guard on the ACS
  path only;
- your SAML service provider rejects the extra form field.

## 1. Generate the folder

```sh
pqproxy init guard -dir pq-guard -gateway none -trust pq-edge/trust-bundle \
  -app-host api.example.com -app-url http://127.0.0.1:3000
```

`-app-url` takes several addresses, comma-separated, for failover. `-listen`
sets the address (default `:8443`); `-cert` and `-key` take your real
certificate (default: a self-signed one for testing). The config:

```yaml
version: 2
admin: 127.0.0.1:9090
listen: :8443
tls:
  certificates:
    - hosts: [api.example.com]
      cert: tls/cert.pem
      key: tls/key.pem
idps:
  - name: corp
    issuers: [https://login.example.com/realms/corp]
    countersigned_by:
      keyset_url: https://login.example.com/.well-known/pqproxy/keyset
      roots: [trust/corp/root.jwk]
      ca: trust/corp/edge-ca.pem
routes:
  - name: app
    role: guard
    front: inline
    match: {host: api.example.com}
    mode: monitor
    upstreams:
      - http://127.0.0.1:3000
```

Then point clients at the guard instead of the app, and make sure the app
is not reachable from outside (bind it to 127.0.0.1 or firewall it).

## 2. Install and run with systemd

Put the folder in `/etc/pqproxy`, owned by a `pqproxy` user, and keep the
TLS key readable only by that user:

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin pqproxy
sudo cp -r pq-guard /etc/pqproxy
sudo chown -R pqproxy:pqproxy /etc/pqproxy
sudo chmod 600 /etc/pqproxy/tls/key.pem
sudo -u pqproxy pqproxy check -config /etc/pqproxy/pqproxy.yaml
```

`/etc/systemd/system/pqproxy.service`:

```ini
[Unit]
Description=pqproxy guard
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/pqproxy run -config /etc/pqproxy/pqproxy.yaml
ExecReload=/bin/kill -HUP $MAINPID
Restart=always
RestartSec=1
User=pqproxy
# /var/lib/pqproxy holds the last good key set, so a restart without network still verifies.
StateDirectory=pqproxy
# For decision_log.path: /var/log/pqproxy/decisions.jsonl
LogsDirectory=pqproxy
# drain_delay (5s) plus up to 30s for requests in flight.
TimeoutStopSec=45
# Only needed to listen on a port below 1024, such as :443.
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now pqproxy
curl -s http://127.0.0.1:9090/readyz
```

Get the binary from a release and check it first: see
[verify a release](/docs/security/verify-release/).

## Reloads and restarts

- pqproxy looks for changes to its config and the files it names every
  `reload_interval` (default 30s). `systemctl reload pqproxy` sends SIGHUP
  and reloads at once. A config that does not load is refused and the old
  one keeps running; `/status` shows the reason.
- `pqproxy enforce` and `pqproxy monitor` edit the file; the running guard
  picks up the change without a restart.
- Changing `listen` needs a restart: `systemctl restart pqproxy`.
- On stop, the guard reports not ready, keeps answering for `drain_delay`
  (default 5s), lets requests in flight finish (up to 30s), and writes the
  queued decision log lines.

## Failure mode

The inline guard carries the traffic, so there is nothing to fail open: if
it stops, requests to the app stop. Run two VMs behind your load balancer,
with `/readyz` on the admin port as the health check. For the app side,
list more than one upstream; the guard moves traffic to the copies that
pass the health check (TCP connect by default, or `health_path`):

```yaml
routes:
  - name: app
    role: guard
    upstreams: [http://10.0.1.11:3000, http://10.0.1.12:3000]
    health_path: /healthz
```

## Client TLS

The inline listener asks for hybrid post-quantum key exchange by default
(`tls.policy: pq-only`). Clients that cannot do it cannot connect. During
migration, allow them and watch the count fall:

```yaml
tls:
  policy: pq-preferred
```

Then watch `pqproxy_tls_handshakes_total{pq="false"}` and go back to
`pq-only` when it stays at 0. Before real traffic, replace the self-signed
test certificate with your own under `tls.certificates`.

## SAML on one path only

To guard just the ACS path behind another proxy, narrow the route:

```yaml
listen: 127.0.0.1:8443
routes:
  - name: saml-acs
    role: guard
    front: inline
    match: {path_prefix: /saml/acs}
    mode: monitor
    upstreams: [http://127.0.0.1:3000]
```

The inline guard removes `PQCountersig` from the form, so the app gets the
form exactly as the IdP posted it.

## What can go wrong

- **pqproxy does not start: "route is served inline, but there is no listen
  address" or "the listener needs TLS".** Fix: add `listen: ":8443"` and a
  `tls` section with your certificate.
- **Permission denied on :443.** Fix: keep `AmbientCapabilities=CAP_NET_BIND_SERVICE`
  in the unit, or listen on a high port behind your load balancer.
- **Clients fail the TLS handshake.** They do not support hybrid
  post-quantum key exchange. Fix: set `tls.policy: pq-preferred` while you
  migrate, as above.
- **The guard cannot write its key-set cache.** Fix: keep
  `StateDirectory=pqproxy` in the unit, or set
  `countersigned_by.cache_dir` to a folder the `pqproxy` user can write.
