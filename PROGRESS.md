# Progress

One line per finished task: date, task, and the command that proved it.

| Date | Task | Proved by |
| --- | --- | --- |
| 2026-12-04 | 0.1 Import, rename, baseline | `go build ./... && go test -race ./... && ./scripts/demo.sh`; `grep -r "pq-auth-proxy" --include='*.go' . \| wc -l` → 0 |
| 2026-12-04 | 0.2 Makefile and tools | `make tools build test lint` (0 lint issues); phase gate `make check` |
