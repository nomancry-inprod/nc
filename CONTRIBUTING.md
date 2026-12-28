# Contributing to NC

NC (`nomancry-inprod/nomancry`, crate `nc`) is a Rust compiler with zero external crate dependencies that generates strict ISO C99 and WebAssembly/WASI output. Read `AGENTS.md` for full engineering invariants before opening a pull request.

## Prerequisites

- Rust toolchain (Edition 2021) for building `nc`.
- A C compiler (Clang, GCC, MSVC, or Zig) for `nc run`, `nc build`, `nc test`, `nc fuzz`, and runtime tests. Set `CC` to override the default.
- Optional: Z3 for `nc prove examples/contracts.nc`.

## Repository layout

- `src/`: Rust compiler frontend, checker, macro expander, prover, codegen, LSP, DAP, and MCP server.
- `runtime/`: self-contained ISO C99 runtime headers (`nc_rt.h`, `nc_crypto_audited.h`, `nc_os_sandbox.h`, `nc_async_runtime.h`, PQC headers).
- `packages/`: standard and ecosystem `.nc` packages.
- `tests/`: Rust integration tests, installed runtime tests, and C99/sanitizer test suites.
- `examples/`: runnable `.nc` programs and project templates.
- `docs/`: user guides, specs, audit records, and localized site pages.
- `bench/`: performance and AI self-repair benchmarks.

## Core rules

- Keep `[dependencies]` empty in `Cargo.toml`. Do not add third-party Rust crates.
- Keep `runtime/` headers and generated C strict ISO C99 clean (`-std=c99 -Wall -Wextra -Werror -pthread`, with Windows guards under `#ifdef _WIN32`).
- Route C compilation, linker libraries, and executable paths through `src/cc.rs`.
- Gate new side effects with explicit capabilities (`uses [...]`) and preserve `secret[T]`, `untrusted[T]`, `canary[T]`, `linear struct`, and `Send` checks.
- Use `nc`, `Nomancry`, `nomancry-inprod`, and the `.nc` extension in docs and user-facing text.
- Do not bump versions or create release tags unless asked.

## Build and test

```sh
cargo build --release
cargo test --release
./target/release/nc check --manifest examples/nc_project/nc.toml
./target/release/nc audit examples/v07_proc_http.nc
sh scripts/run_sanitizers.sh
```

## Pull request workflow

1. Create a branch (`feat/...`, `fix/...`, or `docs/...`). Do not push directly to `main`.
2. Add or update tests covering your change.
3. Update `SPEC.md`, `ROADMAP.md`, `README.md`, and `docs/` when syntax, builtins, CLI flags, or diagnostic codes change.
4. Open a pull request against `main` and squash-merge after review.

## Licensing

By contributing to this repository, you agree that your contributions are licensed under the MIT License in `LICENSE`.
