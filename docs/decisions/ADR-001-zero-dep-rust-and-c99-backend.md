# ADR-001: Zero-Dependency Rust Frontend with Strict ISO C99 Backend

- **Status:** Accepted
- **Date:** 2026-12-30
- **Scope:** `nomancry`

## Context

`nc` is designed for high-assurance, auditable systems and infrastructure daemons (`ncp-*`) where supply-chain minimalism, deterministic builds, and cross-OS portability (Linux x86_64/arm64, macOS, Windows MSVC/Clang) are primary requirements. Depending on massive third-party compiler frameworks (such as LLVM) or hundreds of transitive Cargo crates inflates build times, increases supply-chain risk, and complicates reproducible audits.

## Decision

Build the `nc` compiler frontend (lexer, parser, type/capability checker, `pre`/`post` lowering, and tooling) in **zero-dependency Rust**, emitting **strict ISO C99** paired with a self-contained runtime (`runtime/nc_rt.h`) compiled by the host C toolchain (`cc`, `clang`, `gcc`, or `cl`).

## Alternatives Considered

| Option | Pros | Cons | Reason Rejected |
| :--- | :--- | :--- | :--- |
| LLVM IR backend | Mature global optimizer and native target support | Massive build/link dependency (~GBs), slow compile times, complex ABI version pinning | Violates zero-dependency supply-chain and fast-bootstrap goals. |
| Custom x86_64/arm64-only backend | Full control over machine code | High maintenance burden across OSes, ABIs, sanitizers, and debuggers | C99 gives immediate portability plus ASan/UBSan/TSan and mature platform optimizers. |
| Cranelift-only backend | Fast Rust-native codegen | Pulls a large Cargo dependency graph | Retained only as an optional experimental tool (`tools/nc-cranelift`), not the core zero-dep compiler. |

## Consequences

- **Positive:** Sub-second bootstrap, zero Cargo crate supply-chain surface, immediate access to ASan/UBSan/TSan/Callgrind and mature C99 compilers on every OS.
- **Negative / Trade-offs:** Codegen must strictly avoid C99 undefined behavior and handle MSVC/GCC/Clang portability differences explicitly (such as atomic intrinsics and stack-size linker flags).
- **Follow-up / Verification:** Verified continuously via `scripts/run_sanitizers.sh`, `tests/cross_c99_portability_test.c`, and `ncp-benchmark`.
