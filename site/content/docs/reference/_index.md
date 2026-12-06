---
title: "Reference"
weight: 110
---

Exact details for when you need them. The configuration, CLI, metrics and
chart values pages are generated from the code (`make docs-gen`), and CI
fails if they are out of date, so they always match the binary.

| Page | What it covers |
| --- | --- |
| [Configuration](/docs/reference/config/) | Every config setting, its type, default and meaning |
| [CLI](/docs/reference/cli/) | Every `pquantproxy` command and flag, as printed by `-h` |
| [Metrics](/docs/reference/metrics/) | Every Prometheus metric, its labels and limits |
| [Wire formats](/docs/reference/wire-formats/) | Countersignature v2, the wrapped token form, key sets and decision log lines |
| [HTTP headers](/docs/reference/headers/) | Headers pquantproxy reads, sets and removes |
| [Reason codes](/docs/reference/reason-codes/) | Every decision reason, what it means and the HTTP status in enforce mode |
| [Chart values](/docs/kubernetes/values/) | Every Helm chart value |
