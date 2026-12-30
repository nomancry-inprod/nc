# AGENTS.md: Working Guide for AI Agents on `nc`

`nc` is an AI-native (90/10) systems programming language (`v0.0.41`, `nc` crate) written in **zero-dependency Pure Rust** that compiles to **strict ISO C99** and **WebAssembly 1.0/WASI** across **Linux, macOS, Windows, Browser, and Edge**.

## Core Architectural Invariants (Never Violate)

1. **Zero external Rust crate dependencies**: `Cargo.toml` must keep `[dependencies]` empty. Do not add third-party crates.
2. **Strict ISO C99 runtime (`runtime/nc_rt.h`)**: All generated C and runtime headers (including vendored PQC headers `runtime/nc_mlkem.h`, `runtime/nc_mldsa.h`, `runtime/nc_xwing.h`) must compile cleanly with `cc -std=c99 -Wall -Wextra -Werror -pthread` on Unix and with MSVC/Clang/MinGW (`ws2_32`, `bcrypt`) on Windows.
3. **Cross-OS compatibility (Linux, macOS, Windows)**:
   - Never invoke `"cc"` directly; always route C compilation, linker libraries (`ws2_32`, `bcrypt`), and executable path resolution through `src/cc.rs` (`cc::compile_c`, `cc::exe_path`).
   - Guard platform-specific runtime code in `runtime/nc_rt.h` with `#ifdef _WIN32` / `#else`.
   - Keep `#define _DARWIN_C_SOURCE` before system includes on macOS so `arc4random_buf` remains visible under `_POSIX_C_SOURCE 200809L`.
   - Avoid `/tmp` hardcoding or Unix-only shell commands (`printf`, `true`, `uname`) in tests and examples; normalize `\r\n` when comparing stdout or checking `nc fmt --check`.
   - Avoid declaring `extern fn` against C stdlib functions whose parameter/return widths differ between LP64 and LLP64 in cross-OS tests; prefer fixed-width signatures such as `fabs(f64) -> f64`.
4. **Backward-compatible language & schemas**: Preserve `SPEC.md` syntax, capability names, JSON diagnostic schema (`--ai`), SARIF 2.1.0 output (`nc audit --sarif`), LSP methods, and all **17 MCP tool contracts**.
5. **Security, taint, and capability boundaries**:
   - All side effects must remain statically capability-gated: `IO`, `FS.Read`, `FS.Write`, `Net.Http`, `Net.Https`, `Net.Listen`, `Env`, `Clock`, `Proc`, `FFI`, `Crypto.Rng`, `Crypto.KeyStore`, `Crypto.HardwareKey`, `Deception.Alert`, `Deception.Tarpit`.
   - All runtime policy guards (`allow_hosts`, `allow_paths`, `allow_cmds`, `allow_env`) must enforce allowlists without shell injection.
   - `vec[T]`, `map[K, V]`, `str` and composites of them may cross threads: once a thread exists, reference counts are atomic and a write copies any buffer whose count is above one. A new kind of handle must keep both properties. `iter`, `dyn`, raw pointers, `linear` values inside a `vec` or `map`, task handles that yield a `vec` or `map`, and closures that may capture any of these must remain statically rejected across `spawn` (`E215_NON_SEND_SPAWN_ARG`).
   - Checked `i64` arithmetic traps with exit code `106`; use `wrapping_add` / `wrapping_sub` / `wrapping_mul` / `wrapping_neg` only when wrapping is explicit.
   - Preserve taint and isolation checks: `secret[T]` (`E216`-`E217`, `E220`, constant-time `ct_eq`, auto `nc_zeroize`, `nc_secret_barrier`), `untrusted[T]` (`E223`), raw-Env guard (`E222`), `linear struct` (`E219`), `canary[T]` (`E224`), and lure isolation (`E225`, `E226`).
   - `extern fn` declarations must require `uses [FFI]` (`E204_MISSING_CAPABILITY`).
   - Under `nc build --hardened` (`-DNC_HARDENED=1`), strip contract internals, disable `.nc` runtime stack traces (zero-oracle), and enable MTD layout randomization.

## Repository Map

| Path | Responsibility |
| --- | --- |
| `src/lexer.rs`, `src/parser.rs`, `src/ast.rs` | Lexer, recursive-descent parser, AST definitions (`u8`/`u32`/`u64`, `f32`/`f64`, `tensor[T, ...]`, `bytes[N]`, `secret[T]`, `untrusted[T]`, `canary[T]`, `linear struct`, closures, `extern fn`) |
| `src/loader.rs`, `src/manifest.rs`, `src/lockfile.rs`, `src/pkg.rs`, `src/registry.rs`, `src/semver.rs`, `src/cache.rs`, `src/sha256.rs` | DAG module loader, `nc.toml`, `nc.lock`, SHA-256 package checksums, Git deps, and incremental build cache |
| `src/checker.rs`, `src/policy.rs`, `src/diag.rs`, `src/prove.rs`, `src/macro_expand.rs` | Type, capability, `Send`, taint, linear move, lure isolation, FFI, and interval/contract proof checks; declarative macro expansion; `--ai` JSON diagnostics (`E201`-`E267`); `nc prove` (`--emit-smt2` / Z3) |
| `src/mono.rs`, `src/codegen_c.rs`, `src/cc.rs` | Generic monomorphization, ISO C99 codegen (`#line` source maps, `nc_zeroize`, `nc_secret_barrier`, `--debug`, `--hardened`), and cross-OS C compiler driver |
| `src/pqc.rs` | Embedded post-quantum cryptography bindings (`ML-KEM-768`, `X-Wing` hybrid KEM, `ML-DSA-65`) |
| `src/fmt.rs`, `src/audit.rs`, `src/tester.rs`, `src/fuzz.rs` | Canonical formatter, human/diff/SARIF auditor, `test_*` runner, contract fuzzer |
| `src/lsp.rs`, `src/dap.rs`, `src/mcp.rs` | LSP server (`nc lsp`), DAP server (`nc dap`), and **17-tool** JSON-RPC MCP server (`nc mcp`) |
| `runtime/nc_rt.h`, `runtime/nc_mlkem.h`, `runtime/nc_mldsa.h`, `runtime/nc_xwing.h` | Self-contained cross-platform C99 runtime (checked ints, CSPRNG, `ct_eq`, `nc_zeroize`, `nc_secret_barrier`, Perceus RC incl. dynamic `str`, WebSocket frames, streaming stdout, native `HardwareKey`, HTTP/TLS, binary-safe `tcp_read_exact_hex`/`tcp_write_hex`, PQC, policy guards) |
| `packages/` | **118** standard and ecosystem `.nc` library packages |
| `tests/` | Integration (`tests/integration.rs`), standalone runtime (`tests/installed.rs`), and PQC conformance suites (`tests/mlkem.rs`, `tests/mldsa.rs`) |
| `examples/`, `docs/`, `ROADMAP.md`, `SPEC.md` | Canonical `.nc` examples, EN/TH/ZH website (`docs/`), roadmap tracking, and language spec |
| `bench/` | AI self-repair benchmark (`bench/self_repair_bench.py`, `bench/RESULTS.md`) |

## Build, Test & Verification Commands

```bash
# 1. Build & run full test suite
cargo build --release
cargo test --release

# 2. Verify canonical formatting, manifest, audit, and proofs
./target/release/nc fmt --check examples/v02_modeling.nc
./target/release/nc fmt --check examples/v03_opt_res_vec.nc
./target/release/nc fmt --check examples/v04_stdlib_concurrency.nc
./target/release/nc fmt --check examples/v06_app_map.nc
./target/release/nc fmt --check examples/v07_proc_http.nc
./target/release/nc check --manifest examples/nc_project/nc.toml
./target/release/nc audit examples/v07_proc_http.nc

# 3. Verify strict C99 runtime cleanliness (Unix)
printf '#include "nc_rt.h"\nint main(void) { nc_print("ok"); return 0; }\n' > /tmp/nc_strict.c
cc -std=c99 -Wall -Wextra -Werror -pthread -I runtime /tmp/nc_strict.c -o /tmp/nc_strict && /tmp/nc_strict
rm -f /tmp/nc_strict.c /tmp/nc_strict
```

## Using `nc` as an AI Agent

- **CLI**: `nc check --ai`, `nc test --ai`, `nc fuzz --ai`, `nc prove --emit-smt2`, `nc audit --sarif`, `nc audit --diff --autonomy-gate`, `nc attest`, `nc cap-diff`, `nc sbom`, `nc fmt --check`, `nc build --debug`, `nc build --hardened`, `nc build --os-sandbox-strict`, `nc doctor --json`, `nc dev`, `nc dap`
- **MCP Server (`nc mcp`)**: exposes **17 tools** over stdio JSON-RPC:
  `nc_check`, `nc_audit`, `nc_audit_diff`, `nc_fuzz`, `nc_test`, `nc_attest`, `nc_fmt`, `nc_emit_c`, `nc_run`, `nc_context_pack`, `nc_prove`, `nc_replay`, `nc_trace_diff`, `nc_bindgen_preview`, `nc_audit_capabilities`, `nc_wgsl_preview`, `nc_bench_summary`

## Versioning

- Strictly follow **`MAJOR.FEATURE.HOTFIX` (`X.Y.Z`)**:
  - **Major (`X`)**: breaking language, ABI, or architecture changes.
  - **Feature (`Y`)**: backward-compatible features and enhancements.
  - **Hotfix (`Z`)**: bug fixes and security fixes.
- **Never bump versions or cut release tags autonomously** unless the user explicitly requests it.

## Brand & Extension

- Use strictly **`nc`** / **Nomancry**, GitHub org **`nomancry-inprod`**, and the **`.nc`** file extension only.
- Do not introduce legacy brand names or deprecated extensions (such as `.isr`) in docs or user-facing copy.
- Preserve existing internal C runtime symbols (e.g., `nc_print`, `nc_zeroize`, `nc_secret_barrier`, `NC_HARDENED`) and MCP tool names (e.g., `nc_check`, etc.) **only where they genuinely exist in source code** for compatibility.

## Git & Pull Request Workflow

- Never push directly to `main`. Always work on a feature/docs branch (`feat/...`, `fix/...`, `docs/...`), open a Pull Request against `main`, and squash-merge it.
- Small changes don't have to wait for CI. Run the tests that cover the change locally, then merge when the user asks. Wait for the PR's CI on changes to `runtime/`, `src/codegen_c.rs`, `src/cc.rs`, or capability, taint and crypto checks.
- PRs run Linux, sanitizer and database jobs only; docs-only changes skip CI. The full OS matrix (Linux, macOS, Windows) runs on `main`. To run it on a branch: `gh workflow run ci.yml --ref <branch>`.
- If CI on `main` turns red, fix it before merging more features. Never release from a commit whose full matrix hasn't passed; `release.yml` doesn't run the tests.
- Keep `SPEC.md`, `ROADMAP.md`, `README.md`, `docs/`, and [`nomancry-inprod/ncp-skills`](https://github.com/nomancry-inprod/ncp-skills) (`SKILL.md` guides and `llms.txt`) in sync whenever language syntax, stdlib builtins, CLI flags, MCP tools, runtime APIs, diagnostic codes, or release versions change. After updating skills, run `python scripts/validate_skills.py` in `ncp-skills` and avoid em-dashes in docs.
- For releases, resolve the full 40-character commit SHA on `main` (`git rev-parse <ref>`) and pass it to `gh release create vX.Y.Z --target <full-sha>` so `.github/workflows/release.yml` builds and attaches binaries cleanly across Linux, macOS, and Windows.
