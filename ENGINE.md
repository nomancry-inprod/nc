# ENGINE.md — NC Ecosystem Lockstep Development Guide

This document defines the cross-repository engineering rule for the **`nomancry-inprod`** organization so compiler/language changes in `nc` and all downstream repositories evolve **together in lockstep** instead of drifting apart.

## Core Rule: Always Develop & Propagate Together

Whenever a language feature, capability, builtin, manifest field, CLI flag, or breaking change lands in `nomancry-inprod/nc`:

1. **Check every downstream repository immediately** — do not leave downstream repos broken against `nc` `main`.
2. **Split work across parallel agents (one agent/branch per repo)** so updates, checks, and incremental improvements move forward together.
3. **Follow the same PR discipline on every repo**: feature branch → local verification (`nc check`, `nc test`, `nc prove` / ASan when relevant) → PR → CI green → squash-merge → delete branch. Never push directly to `main`.

## `nomancry-inprod` Ecosystem Matrix (10 Repos)

| Repository | Role | Lockstep Check on `nc` Change |
| :--- | :--- | :--- |
| `nomancry-inprod/nc` | Core Pure Rust compiler, ISO C99 runtime, CLI, LSP, MCP, `packages/` (`3.0.0` baseline) | `cargo test`, `z3` proof gate, ASan/UBSan/LSan (`-Wall -Wextra -Werror` incl. `isurus_simd.h`), `naga-cli` WGSL smoke, `bench/bench_v31_perf.py`, 4-OS CI |
| `nomancry-inprod/nc-shoal` | Signed time/duration/cron package & v3.1 Track 3 deterministic GPU kernels | `nc check --manifest isurus.toml`, `nc test`, `nc prove`, CPU↔WGSL parity & BLAKE2b-256 checkpoint determinism |
| `nomancry-inprod/nc-sonar` | Post-Quantum + Honey acoustic dialect & Rosetta CLI (Track 1 SIMD/borrow + Track 2 registry) | `nc check --manifest isurus.toml`, `nc check src/translate.isr`, `nc test`, `nc prove` |
| `nomancry-inprod/nc-seabox` | Autonomous ML ecosystem daemon, Live Aquarium & Sonar Mesh (`#[no_heap]` + MCP v3.1) | `nc check --manifest isurus.toml`, `--leak-check`, sync `shoal`/`sonar` deps |
| `nomancry-inprod/registry` | Canonical ML-DSA-65 signed package index (Track 2 yank records + mandatory signatures) | Re-publish/update version records when `shoal`/`sonar` change API or entry; `verify_registry.py` |
| `nomancry-inprod/showcase` | Ecosystem demos and example apps | Re-run showcase checks against latest `nc` |
| `nomancry-inprod/setup-nc` | GitHub Action & installers (`install.sh`, `install.ps1`) | Update version/checksums on `nc` release |
| `nomancry-inprod/homebrew-tap` | Homebrew formula | Update formula on `nc` release |
| `nomancry-inprod/scoop-bucket` | Scoop manifest | Update manifest on `nc` release |
| `nomancry-inprod/.github` | Org profile & shared community metadata | Keep ecosystem matrix and links in sync |

## Propagation Checklist (Per Compiler Change)

- [ ] **Capability / signature change** (e.g. PR #103 moving `cli_flag` from `Env` to `CLI`): grep all downstream repos for affected builtins (`cli_flag`, `args_get`, `env_get`, etc.) and open companion PRs immediately (e.g. `nomancry-inprod/nc-sonar#6`).
- [ ] **Package / manifest change**: verify `entry` (`lib.isr` vs `src/main.isr`), `isurus.lock`, and `nomancry-inprod/registry` records match.
- [ ] **New language/runtime primitive** (e.g. `str_split`/`str_join`, `tcp_connect_timeout`, `packages/micro_mind/`): identify downstream repos that can adopt it to simplify code or remove workarounds, and queue follow-up PRs in parallel.
- [ ] **Regression guard**: never squash-merge overlapping PRs without rebasing cleanly on `main` first (check EOF of `tests/integration.rs`).
- [ ] **v3.1 Track 1 (Borrow / `#[no_heap]` / SIMD / DWARF — `agent_01`–`agent_04`)**: verify no borrow-escape (`E261`) or heap-alloc (`E262`) regressions; keep `runtime/isurus_simd.h` UBSan-clean (`isurus_vec4u` wrapping arithmetic, `fb228c4`) across all 3 SIMD modes; run `bench/bench_v31_perf.py`.
- [ ] **v3.1 Track 2 (`bindgen` / Registry / MCP & LSP v3.1 — `agent_05`–`agent_07`)**: verify default ML-DSA-65 signature enforcement (`E266`) and yank checks (`E265`) against `nomancry-inprod/registry`.
- [ ] **v3.1 Track 3 (`--target wgsl` / Shoal GPU — `agent_08`–`agent_09`)**: run `naga-cli` WGSL smoke validation, CPU ↔ WGSL parity, and BLAKE2b-256 checkpoint determinism tests in `nomancry-inprod/nc-shoal`.
- [ ] **v3.1 CI gates (`agent_10`)**: keep Ubuntu `z3` (`nc prove examples/contracts.isr`), ASan/UBSan/LSan `isurus_simd.h` (`bench/test_simd_adv.c`), and `bench/bench_v31_perf.py` checks green.
