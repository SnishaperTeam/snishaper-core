---
extends:
- SnishaperTeam/review-guidelines:core.md
- SnishaperTeam/review-guidelines:backend/api.md
---

# REVIEW.md

## What matters in this repository

- Enforce zero global mutable state. No `init()`, no package-level mutable variables, no implicit environment reads, no `os.Exit`. All behavior is injected via functional options; logging goes through `log.Logger` (default `Nop`), never `log.Printf`.
- Preserve the strict dependency direction `singtun` → `proxy` → `dohresolver` → `netiface`, with `config`, `log`, `atomicfile`, and `openutil` as leaf packages. A new import that creates a cycle is a blocking finding.
- Keep per-instance semantics: `netiface.Selector`, `sysproxy.Manager`, and `singtun.Manager` / `Handler` are instantiated per owner. Reverting to a process-wide route snapshot or global proxy state breaks concurrent consumers.
- Treat the exported API as a three-downstream contract (SniShaper / Snishaper-Droid / FlowWeaver). Any signature, default, or error-semantics change must keep `examples/basic` compiling and be reflected in `docs/api/api.md`, `docs/DESIGN.md`, and the online API docs in the same change.
- Keep security constraints from prior fixes intact: bounded response reads and hostname checks in `cfpool` / `dohresolver`, atomic file writes via `atomicfile`, and CA private keys confined to the per-user config dir.

## Severity calibration

- **Critical**: reintroduced global state or `init()`; unbounded external response read; private key or CA trust-store exposure; cycle in the dependency graph; privilege-boundary regression; exported API break without documentation and example updates.
- **Warning**: missing injected logger, missing `with_gvisor` verification on TUN changes, untested edge cases, platform-specific behavior verified on only one OS, new third-party dependency without downstream impact assessment.
- Do not flag formatting-only differences when tooling already enforces them.

## Verification expectations

- Any Go change: `go build ./...`, `go build -tags with_gvisor ./...`, `go vet ./...`, and `go test ./...` all pass. Concurrency changes additionally require `go test -race ./...`.
- `proxy/` exported API or rule engine: `examples/basic` compiles and runs, and `proxy/proxy_integration_test.go` passes.
- `singtun/`, `tlsfrag/`, `quicrewrite`: build under `with_gvisor`; TUN smoke test when the environment permits.
- `sysproxy/`: verify toggle on at least one of Windows / macOS / Linux without introducing global state.
- `certmanager/`: CA generation, MITM issuance, and system trust installation all work; verify all three OS paths for trust-store changes.
- `cfpool/` / `dohresolver/`: response length and hostname checks still apply; failover does not panic.
- Exported API changes: `docs/api/api.md`, `docs/DESIGN.md`, and the online API docs are synced to `go doc`; Wiki pages (zh/en) updated when package boundaries change.
