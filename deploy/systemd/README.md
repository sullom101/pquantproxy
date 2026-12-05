# pqproxy with systemd

- `pqproxy@.service`: the unit. One instance per folder under
  `/etc/pqproxy`: `/etc/pqproxy/guard` runs as `pqproxy@guard`.
- `guard/`: what `pqproxy init guard -gateway none` writes, with paths shown
  as installed in `/etc/pqproxy/guard`. Add your certificate in `tls/` and
  the edge's trust bundle in `trust/corp/`.

Install steps are in [Inline guard on a VM](../../site/content/docs/gateways/standalone-vm.md).
