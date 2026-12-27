# ProvidAPT

ProvidAPT is a Linux provenance-based threat detection platform built on eBPF and
BPF LSM. It captures kernel-level activity, builds a provenance graph, and
supports detection, investigation, audit, support, ticketing, and
upgrade workflows for production operations.

[![Go Version](https://img.shields.io/badge/Go-1.26+-blue)](https://golang.org)
[![Release](https://img.shields.io/badge/Release-v1.2.3-orange)](CHANGELOG.md)
[![License](https://img.shields.io/badge/License-Apache--2.0-green)](LICENSE)

## Overview

ProvidAPT combines:

- eBPF kernel telemetry collection
- provenance graph construction and query
- threat scoring, alerting, and response
- fleet and control-plane operations
- audit logging, support bundle export, and release governance

## Project Layout

```text
ProvidAPT/
├── cmd/                # binaries and entry points
├── internal/           # engine, policy, storage, and stitching internals
├── pkg/                # public packages: API, config, notify, support, telemetry
├── docs/               # product, developer, architecture, and project docs
├── deploy/             # Helm, Terraform, Ansible, and deployment assets
├── scripts/            # operational helper scripts
├── test/               # integration, benchmark, and validation assets
├── build/              # packaging, Docker, and build-time assets
└── examples/           # example configurations and usage samples
```

Detailed documentation starts at `docs/INDEX.md`; repository layout guidance is
available in `docs/project/project-layout.md`.

## Ubuntu Development Quick Start

```bash
make verify-env
sudo make install-deps
make verify-env

make build-core
make test-core
sudo make loader-smoke
```

See `docs/getting-started/ubuntu-development.md` for the full Ubuntu workflow,
BPF LSM setup, and Docker development shell.

## eBPF Loader Notes

- ProvidAPT prefers BPF LSM hooks and falls back to kprobe mode when LSM attachment fails at runtime.
- The loader searches for precompiled objects in `build/ebpf/lsm_hooks.bpf.o` and `/usr/local/lib/providapt/ebpf/lsm_hooks.bpf.o`.
- You can override the object path with `PROVIDAPT_BPF_OBJECT_PATH=/path/to/lsm_hooks.bpf.o`.
- If the object file is missing, run `make build-ebpf` before starting `providaptd`.

## Build Outputs

```text
build/bin/providaptd          # Main daemon
build/bin/providaptctl        # CLI control
build/bin/providapt-watchdog  # Watchdog
build/bin/providapt-verify    # System check
build/bin/providapt-deanon    # De-anonymization
build/bin/providapt-heal      # Auto-healing
build/ebpf/*.bpf.o            # Compiled eBPF programs
```

## Documentation

| Section | Description |
| ------- | ----------- |
| [Documentation Index](docs/INDEX.md) | Audience-based entry point for all maintained docs |
| [Getting Started](docs/getting-started/INDEX.md) | Installation, deployment, and first-run guidance |
| [Architecture](docs/architecture/INDEX.md) | System design, data flow, provenance model |
| [User Guide](docs/user-guide/INDEX.md) | CLI, operations, ProvQL, detection rules |
| [Developer Guide](docs/developer/INDEX.md) | API, schema, testing, upgrade, release notes |
| [Project Docs](docs/project/INDEX.md) | Project layout, release evidence, handoff, approval, and docs hygiene |
| [Benchmarks](docs/benchmarks/INDEX.md) | Performance and benchmark material |
| [Compliance](docs/compliance/INDEX.md) | Security, privacy, and governance posture |

## Release Status

- Current release target: `v1.2.3`
- Release notes: `docs/developer/release-notes-v1.2.3-rc.1.md` (historical RC notes)
- Release checklist: `docs/developer/release-readiness.md`
- Product changelog: `CHANGELOG.md`

## Requirements

- Linux kernel 5.8+; 5.11+ is recommended for BPF LSM
- BTF support through `CONFIG_DEBUG_INFO_BTF=y`
- `clang` 12+, `llvm-strip`, and `libbpf` 1.0+
- Go 1.26+

## License

Apache 2.0
