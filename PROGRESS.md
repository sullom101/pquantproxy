# Progress

One line per finished task: date, task, and the command that proved it.

| Date | Task | Proved by |
| --- | --- | --- |
| 2026-12-04 | 0.1 Import, rename, baseline | `go build ./... && go test -race ./... && ./scripts/demo.sh`; `grep -r "pq-auth-proxy" --include='*.go' . \| wc -l` → 0 |
| 2026-12-04 | 0.2 Makefile and tools | `make tools build test lint` (0 lint issues); phase gate `make check` |
| 2026-12-04 | 1.1 Config v2 schema | `go test ./internal/config/...` (41 golden error files, YAML/JSON equivalence, suggestions, paths, env limits; `FuzzLoad`); `go run ./internal/config/gen-docs -check` |
| 2026-12-04 | 1.2 Migration from v1 | `go test ./cmd/pqproxy -run Migrate` (every v0.2 example migrates, golden output, `pqproxy check` passes on each result) |
| 2026-12-04 | 1.3 CLI dispatcher | `go test ./cmd/pqproxy -run 'Help\|ExitCodes'` (every subcommand's `-h`, golden help text, exit codes 0/1/2) |
| 2026-12-04 | 1.4 Metrics package | `go test -race ./internal/metrics` (golden exposition, overflow, concurrency; promtool skipped: not installed) |
| 2026-12-04 | 1.5 Runtime and reload | `go test -race ./internal/runtime ./cmd/pqproxy -run 'Reload\|Drain\|SIGHUP\|Serve'`; `./scripts/demo.sh`; phase gate `make check` |
