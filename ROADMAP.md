# NC Roadmap (Current: `v3.6.0` + `main`)

Baseline: `nc 3.6.0` (`nomancry-inprod/nomancry`, tag `v3.6.0`, `main` @ `1dcabd2`).
This roadmap reflects the current codebase and the 12-repository `nomancry-inprod`
layout. Historical release details live in [`CHANGELOG.md`](CHANGELOG.md),
language rules and diagnostic codes in [`SPEC.md`](SPEC.md), and package
maturity guarantees in [`STABILITY.md`](STABILITY.md).

Legend: `[x]` shipped · `[~]` partial · `[ ]` planned

---

## Shipped (`v0.1` – `v3.6.0` & current `main`)

### Core Language, Safety & Memory
- [x] Static capabilities (`uses [...]`), scoped targets (`FS.Read("./public/*")`,
  `Net.Https("...")`, `FFI("<id>")`), and transitive policy enforcement (`nc.toml` / `nc.lock`).
- [x] Type & contract core: `struct`, tagged `enum`, exhaustive `match`, `opt[T]`/`res[T, E]` + `?`,
  generics, closures, `trait`/`impl`, declarative hygienic macros, `const` eval, recursive types,
  `pre`/`post` contracts, and loop invariants (`src/prove.rs` with Z3 + interval fallback).
- [x] Numeric & memory safety: checked `i64` arithmetic (exit `106`), `u8`/`u32`/`u64`/`f32`/`f64`,
  `bytes[N]`, `linear struct` (`E219_USE_AFTER_MOVE`), Perceus RC (`vec`, `map`, sharded `str` RC table),
  borrow inference / RC elision (`src/perceus_opt.rs`), and `#[no_heap]` (`src/no_heap.rs`,
  `E262_NO_HEAP_VIOLATION`, opt-in `-DNC_NO_HEAP=1` guard in `runtime/nc_rt.h`).
- [x] Security & deception primitives: `secret[T]` taint tracking, constant-time `ct_eq`, zeroize-on-drop,
  `untrusted[T]` sink guard, `canary[T]`, honey encryption, adaptive SHA-256 PoW, and bounded tarpits.
- [x] Cryptography (unaudited — see `docs/CRYPTO_AUDIT_PACKAGE.md`): OS CSPRNG (`Crypto.Rng`),
  BLAKE2b-256, XChaCha20-Poly1305, Argon2id, Ed25519, X25519, ML-KEM-768, X-Wing, ML-DSA-65,
  and hybrid `Ed25519 + ML-DSA-65`.

### Backends, Performance & Tooling
- [x] ISO C99 backend with incremental per-module compilation, `restrict`/`static inline` hints,
  `--hardened` compiler flags, `--static` musl linking, and cross-OS kernel sandbox
  (`--os-sandbox` via `seccomp-bpf`/Landlock, Seatbelt, and Win32 Job Object).
- [x] Portable C99 SIMD (`runtime/nc_simd.h`, `src/simd.rs`, 27 builtins; AVX2/SSE2/NEON/scalar fallback)
  and SSE2-vectorized substring search + 1-slot in-place `nc_str_concat_take` in `runtime/nc_rt.h`.
- [x] First-class `extern "C"` FFI interop (`opaque type`, `#[repr(C)]`, `#[link(...)]`) and
  `nc bindgen` (`src/bindgen.rs`).
- [x] Alternate targets: pure-Rust `wasm32-wasi` / `wasm32-browser` (+ WASI Preview 2 `.wit`),
  WGSL compute shader codegen (`src/codegen_wgsl.rs`), and standalone `tools/nc-cranelift/` YDIR v1 validator.
- [x] Developer & AI-agent tooling: `nc fmt`, `nc test` (`prop_*` + replay), `nc fuzz`, `nc bench`,
  `nc prove`, `nc audit --diff` / `--sarif` / `--autonomy-gate`, `nc cap-diff`, `nc attest`,
  `nc doc`, `nc dap`, `nc lsp` (with inlay hints & quick-fixes in `src/lsp_v31_hints.rs`),
  `#line` source maps (`src/line_map.rs`), and `nc mcp` (**17 tools**, including `nc_bench_summary`).
- [x] Backend stack & post-`v3.6.0` additions: concurrent HTTP server (`epoll`/`kqueue`/`WSAPoll`),
  PostgreSQL driver/pool, `#[derive(Json, OpenApi, Validate, Default, Hash, Ord, Row)]`,
  typed routing attributes, `nc make model|controller|migration`, and **15 built-in zero-import stdlib modules**.

### Package Management & Supply Chain
- [x] Workspaces, Git dependencies, SemVer 2.0 backtracking resolver, SHA-256 tree checksums,
  CycloneDX/SPDX SBOM (`src/sbom_spdx.rs`), `nc add`/`remove`/`update`, and private registry mirrors.
- [x] ML-DSA-65 signed registry (`nomancry-inprod/registry`): `nc keygen`, `nc publish`, signed `yank`,
  `nc registry verify`, and **default-on signature enforcement in `nc lock`**
  (`E266_REGISTRY_SIGNATURE_REQUIRED`, `legacy-records.txt` allowlist, `--allow-unsigned-dev`).

---

## Near-Term (`v3.7.0`)

### 1. Supply-Chain & Release Polish
- [ ] **Release `v3.7.0`** bundling post-`v3.6.0` features (`nc make`, typed routing, 15 built-in stdlib,
  `nc_bench_summary`, default-on ML-DSA-65 `nc lock`, `-DNC_NO_HEAP=1`), plus up-to-date release notes.
- [ ] **Sync `nomancry-inprod/setup-nc` release tag** so `setup-nc@v1` (or `@v2`) installs `nc >= 3.6.0` cleanly,
  and remove duplicate `setup-nc` copies inside `nomancry` (`.github/actions/setup-nc/`, `tools/setup-nc-v2/`).
- [ ] **Re-sign legacy registry records** in `nomancry-inprod/registry` where maintainers hold keys,
  keeping `legacy-records.txt` strictly for immutable historical records.

### 2. Compiler & Runtime Hardening
- [~] **Borrow-escape enforcement**: reject returning borrowed aliases or storing them inside owned structs
  across all edge cases in `src/perceus_opt.rs` / `src/checker.rs`.
- [ ] **Strict `#[no_heap]` C99 verification**: add an automated test compiling a `#[no_heap]` unit with
  `-DNC_NO_HEAP=1` and linking it to verify zero `malloc`/`calloc`/`realloc` references.
- [ ] **String performance**: close the remaining `str_concat` / `str_search` gap vs C99/Rust
  (length-tracked string buffers and updated cross-language benchmark report).
- [ ] **Cross-platform test parity**: verify `ffi_sqlite`, `ffi_postgres`, `nc_simd.h`, and `#line`
  source maps on macOS and Windows CI (not only Linux).

### 3. Practical Stdlib Gaps
- [ ] Directory traversal helpers and streaming `stdout` APIs.
- [ ] CSV/TOML encoders (parsers already shipped) and timezone conversion helpers.
- [ ] Async reactor-integrated tarpit scheduling and HTTP middleware hooks (`Deception.Tarpit`).

---

## Medium / Long-Term (`v4.0+`)

### 1. Cryptography & Hardware Trust
- [ ] Independent third-party cryptographic audit of `runtime/nc_crypto_audited.h` and PQC stack.
- [ ] Native `Crypto.HardwareKey` provider bindings (`Keychain`, `tpm2-tss`, `secret-tool`)
  and Windows asymmetric provider support.
- [ ] Track finalized IETF/CFRG hybrid signature draft for `Ed25519 + ML-DSA-65`.
- [ ] Default-on Clang CFI and full cross-target MTD parity under `--hardened`.

### 2. Backends & Execution
- [ ] **Cranelift live JIT backend** (`--backend auto|cranelift|c99`) for sub-100ms dev loops
  (building on `tools/nc-cranelift/`).
- [ ] **WGSL GPU completeness**: deterministic fixed-order reduction semantics, host dispatch stubs
  (`uses [GPU.Compute]`), and `naga-cli`/`tint` CI validation gate.
- [ ] **Dynamic `str` full Perceus RC** unification and broader `nc prove` loop/slice axioms.

### 3. Ecosystem (`ncp-*` Infrastructure Stack)
Keep all 6 reference pure-`.nc` daemons green against `nomancry` `main` CI:
- `ncp-db` (`:7432`) · `ncp-broker` (`:7433`) · `ncp-vault` (`:7434`)
- `ncp-gateway` (`:7435`) · `ncp-metrics` (`:7436`) · `ncp-storage` (`:7437`)
- [ ] Clean up remaining legacy filename/doc references (e.g. `ncp-broker/examples/strata_conduit_e2e.sh`).
- [ ] Add multi-version / namespaced package support in `nomancry-inprod/registry`.

---

## Cross-Cutting Release Gates
- [x] **Zero external Rust crate dependencies** (`Cargo.toml` `[dependencies]` empty).
- [x] **Strict ISO C99 runtime** (`-Wall -Wextra -Werror`, ASan/UBSan/LSan on Linux CI).
- [x] **Spec sync**: `SPEC.md` documents `E260`, `E262`–`E266`, `E270`.
- [x] **Unit test baseline**: `cargo test --bin nc` (314/314 passing).
- [ ] **4-OS CI parity** across Linux, macOS, and Windows (including WGSL shader validation).
- [ ] **Benchmark archive**: update `bench/CROSS_LANG.md` and `bench/RESULTS.md` for `v3.7.0`.
