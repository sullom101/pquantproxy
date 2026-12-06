# pquantproxy with systemd

- `pquantproxy@.service`: the unit. One instance per folder under
  `/etc/pquantproxy`: `/etc/pquantproxy/guard` runs as `pquantproxy@guard`.
- `guard/`: what `pquantproxy init guard -gateway none` writes, with paths shown
  as installed in `/etc/pquantproxy/guard`. Add your certificate in `tls/` and
  the edge's trust bundle in `trust/corp/`.

Install steps are in [Inline guard on a VM](../../site/content/docs/gateways/standalone-vm.md).
