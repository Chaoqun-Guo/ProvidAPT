# Library Package Triage (Updated After Integration)

After removing 21 zero-reference orphan packages (`19c33ee`) and wiring all 11 previously deferred library packages into `cmd/*` binaries, **65 / 76 (86%)** of `internal/` and `pkg/` packages are transitively reachable from `cmd/*` on `linux/amd64`.

## Newly Wired Packages (11)

| Package | Integrated Into | Role |
| --- | --- | --- |
| `internal/engine/query` | `pkg/api` (`GET/POST /api/v1/graph/query`) | ProvQL query execution against provenance graph |
| `internal/engine/filter` | `cmd/agent/daemon/ingest_stages.go` | Baseline/reputation evaluation telemetry |
| `internal/engine/fold` | `cmd/agent/daemon/ingest_stages.go` | IO aggregation, redundancy check, adaptive throttle controller |
| `internal/engine/ratelimit` | `cmd/agent/daemon/ingest_stages.go` | Event drop-pressure tracking (no kernel map mutation by default) |
| `internal/engine/taint` | `cmd/agent/daemon/ingest_stages.go` | External socket, fork, read/write taint propagation and alerts |
| `internal/policy/supplychain` | `cmd/agent/daemon/ingest_stages.go` | Package-manager session and untrusted binary execution monitoring |
| `internal/storage/grpcexport` | `cmd/agent/daemon/compliance_siem.go` | CEF and ASIM JSON formatting in SIEM test event export |
| `internal/engine/forensic` | `cmd/cli/providapt-heal` (`-forensic`) | Binary hash/anomaly summary and YARA availability check |
| `internal/engine/memforensic` | `cmd/cli/providapt-heal` (`-forensic`) | Memory scanner readiness check |
| `internal/policy/selfheal` | `cmd/agent/watchdog` (`-selfheal`) | Optional eBPF self-healing monitor (off by default) |
| `internal/storage/export` | `cmd/collector` (`--export-addr`) | Optional cross-host socket export client |

## Remaining Standalone Packages (11)

| Disposition | Count | Packages |
| --- | ---: | --- |
| CI / integration test / SDK example | 8 | `internal/engine/compact`, `internal/engine/edgereduce`, `internal/policy/deception`, `internal/policy/response`, `internal/policy/rulescanner`, `internal/stitcher/dist`, `internal/stitcher/orch`, `pkg/client` |
| Plugin contract reference | 3 | `pkg/plugin/scoring`, `pkg/plugin/sigma`, `pkg/plugin/threatintel` |
