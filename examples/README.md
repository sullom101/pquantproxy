# Deployment examples

All four modes run the same `pqproxy` binary. They differ only in where it runs and how many routes one process serves.

| Folder | Mode | Use it when |
| --- | --- | --- |
| [sidecar](sidecar) | Sidecar | You run Kubernetes and want the unprotected hop to stay inside the pod. Strongest option. |
| [reverse-proxy](reverse-proxy) | Reverse proxy | One service on a VM or bare metal. The simplest way to start. |
| [gateway](gateway) | Gateway | Many services behind one highly available entry point. |
| [managed](managed) | Managed (multi-tenant) | You operate the proxy for several customers or teams, each with their own keys and certificate. |
| [scim-egress](scim-egress) | Egress | A provisioning tool or backend job calls out to another service (SCIM, REST). |
| [ldap-tunnel](ldap-tunnel) | TCP tunnel | LDAP, RADIUS over TCP, Kerberos over TCP or database logins: protocols that are not HTTP. |

The configs use placeholder paths and host names. Replace them, then check the result:

```sh
pqproxy check -config pqproxy.json
```
