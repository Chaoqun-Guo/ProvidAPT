# Library Package Triage (Unwired from Binaries)

Inventory of the 22 `internal/` and `pkg/` packages not transitively imported by any `cmd/*` binary after removing 21 zero-reference orphan packages in commit `19c33ee`.

## Summary

| Disposition | Count | Packages |
| --- | ---: | --- |
| Keep — covered by CI / integration tests / examples | 8 | `compact`, `edgereduce`, `deception`, `response`, `rulescanner`, `stitcher/dist`, `stitcher/orch`, `pkg/client` |
| Keep (deferred) — referenced by Makefile or architecture docs | 11 | `filter`, `fold`, `forensic`, `memforensic`, `query`, `ratelimit`, `taint`, `selfheal`, `supplychain`, `storage/export`, `storage/grpcexport` |
| Keep (deferred) — plugin SDK examples / docs | 3 | `pkg/plugin/scoring`, `pkg/plugin/sigma`, `pkg/plugin/threatintel` |

## Detailed Matrix

| Package | Files | Non-test LOC | External References | Recommended Next Action |
| --- | ---: | ---: | --- | --- |
| `internal/engine/compact` | 3 | 650 | `.github/workflows/ci.yml` | Keep; evaluate wiring into `storage` compaction |
| `internal/engine/edgereduce` | 1 | 301 | `.github/workflows/ci.yml`, `Makefile` | Keep; evaluate wiring into ingestion pipeline |
| `internal/engine/filter` | 3 | 549 | `docs/architecture/system-architecture.md` | Decide: wire into collector or archive |
| `internal/engine/fold` | 3 | 506 | `docs/architecture/system-architecture.md` | Decide: wire into graph builder or archive |
| `internal/engine/forensic` | 3 | 376 | `Makefile` | Consolidate with `memforensic` (both shell out to YARA) |
| `internal/engine/memforensic` | 5 | 1,541 | `Makefile`, `docs/architecture/overview.md` | Consolidate with `forensic` or wire into alert responder |
| `internal/engine/query` | 3 | 940 | `Makefile` | Consolidate with `internal/engine/graphquery` (ProvQL) |
| `internal/engine/ratelimit` | 1 | 364 | `Makefile` | Decide: replace/wire with collector or remove |
| `internal/engine/taint` | 1 | 443 | `Makefile`, `docs/architecture/system-architecture.md` | Decide: wire into analyzer or archive |
| `internal/policy/deception` | 4 | 1,197 | `.github/workflows/ci.yml`, `Makefile`, `deception.bpf.c` | Keep paired with `cmd/bpf/probes/lsm/deception.bpf.c` |
| `internal/policy/response` | 4 | 714 | `.github/workflows/ci.yml` | Keep; consolidate overlap with `internal/policy/heal` |
| `internal/policy/rulescanner` | 4 | 1,286 | `.github/workflows/ci.yml`, `Makefile` | Keep; consolidate overlap with `internal/policy/sigma` |
| `internal/policy/selfheal` | 3 | 842 | `Makefile` | Decide: wire into watchdog/daemon or archive |
| `internal/policy/supplychain` | 5 | 1,387 | `Makefile`, `docs/architecture/overview.md` | Decide: wire into CLI/daemon or archive |
| `internal/stitcher/dist` | 3 | 498 | `test/integration/dist_test.go` | Keep (integration tested) |
| `internal/stitcher/orch` | 3 | 380 | `test/integration/orch_test.go` | Keep (integration tested) |
| `internal/storage/export` | 4 | 620 | `docs/architecture/system-architecture.md` | Decide: wire into `providaptctl` or archive |
| `internal/storage/grpcexport` | 2 | 455 | `Makefile`, `docs/architecture/system-architecture.md` | Decide: wire into daemon/collector or archive |
| `pkg/client` | 1 | 235 | `examples/client-status/main.go` | Keep (public SDK example) |
| `pkg/plugin/scoring` | 1 | 302 | `docs/developer/plugin-development.md` | Keep (plugin contract reference) |
| `pkg/plugin/sigma` | 1 | 244 | `docs/developer/plugin-development.md` | Keep (plugin contract reference) |
| `pkg/plugin/threatintel` | 1 | 264 | `docs/developer/plugin-development.md` | Keep (plugin contract reference) |
