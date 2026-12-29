# NC Roadmap (`v3.7` → `v4.0`)

Baseline: `nc 3.6.0` (`nomancry-inprod/nomancry`, `main` @ `83650f3`).
Draft release notes for the next release: [`docs/RELEASE_NOTES_v3.7.0.md`](docs/RELEASE_NOTES_v3.7.0.md).

Legend: `[x]` shipped · `[~]` in progress / partial · `[ ]` planned (external/future)

---

## Wave 1 (`v3.7`) — Performance, Ergonomics & Supply Chain

- [x] **String hot-path optimizations (`runtime/nc_rt.h`):** `nc_str_len_fast` across `trim`/`eq`/`starts_with`/`slice`/`concat`/`concat_take`/`replace`, **AVX2 32-byte fast path** in `nc_str_find_needle`, and zero-hash-lookup **`nc_strbuf_t`** (PR #47, **2.08x speedup** on 100k appends).
- [x] **`#[no_heap]` link-time guard & test:** `-DNC_NO_HEAP=1` in `runtime/nc_rt.h` + `tests/no_heap_guard.rs`.
- [x] **Default-on ML-DSA-65 verification in `nc lock`:** `E266_REGISTRY_SIGNATURE_REQUIRED`, `legacy-records.txt`, `--allow-unsigned-dev`.
- [x] **Native child process runtime (PR #45):** `CreateProcessW` / `posix_spawnp`, `proc_stop`, `fs_rmdir` (zero PowerShell/shell).
- [x] **Docs, skills & benchmarks:** removed duplicate `setup-nc` dirs, updated `STABILITY.md` (`3.6.0 / 112 stable, 6 experimental`), `AGENTS.md` (17 MCP tools, 118 packages), `docs/llms.txt`, `landing.html`, **`nomancry-inprod/ncp-skills`**, and **`nomancry-inprod/ncp-benchmark`**.
- [ ] **Cut `v3.7.0` release tag & sync `setup-nc@v1`/`homebrew-tap`/`scoop-bucket`** (explicit human approval required).

## Wave 2 (`v3.8`) — `ncp-*` Reference Stack

- [x] **Legacy reference cleanup (docs/SVG)** across all 6 `ncp-*` repos (`ncp-db`, `ncp-broker`, `ncp-vault`, `ncp-gateway`, `ncp-metrics`, `ncp-storage`).
- [ ] **End-to-end connected mesh & lockstep CI** running `nc check` / `nc test` across all 6 `ncp-*` repos on `nomancry` changes.
- [ ] **Shared signed packages** (extract repeated `merkle.nc` / wire framing into ML-DSA-65 signed registry packages).

## Wave 3 (`v3.9`) — AI Agent Loop & Language Ergonomics

- [x] **`defer <stmt>`** (PR #48): LIFO scope-exit & early-return cleanup.
- [x] **`provide { MemFs, FakeClock, MemEnv }`** (PR #46 + `b02e4fb`): built-in TLS mock capability handlers with `nc_fakeclock_set`/`advance` & `nc_memenv_set`/`reset`.
- [x] **`nc verify` model checker** (`src/model_check.rs`): bounded BFS concurrent state-space explorer.
- [x] **Global cache & incremental test/fn-check caching:** `global_cache_dir()`, `.pass` test-skip cache, `fn-check/<sha256>.ok`.
- [x] **Levenshtein `"did you mean ...?"` hints** on `E206_UNKNOWN_CAPABILITY`.
- [x] **Project toolchain pinning (`nc_version` + `NC_AUTO_INSTALL=1`)**.
- [x] **17th MCP tool (`nc_bench_summary`)** & turnkey **`setup-nc` `audit-pr` gate**.
- [ ] **Contract-verified `untrusted[T] -> T` sanitization** replacing bare `trust(...)`.
- [ ] **User-defined `provide` handlers** beyond the 3 built-in providers.

## Wave 4 (`v4.0`) — Production Trust & Language Freeze

- [ ] **Independent third-party crypto audit** of `runtime/nc_crypto_audited.h` & PQC stack.
- [ ] **Native `Crypto.HardwareKey` OS providers** (Windows CNG/TPM, macOS Keychain/Secure Enclave, Linux TPM2).
- [ ] **Language & ABI `4.0` freeze** (fix pre-existing Linux CI `live_sqlite_ffi_e2e_when_available`, complete 4-OS matrix, launch live hosted playground on `ncp-*`).
- [ ] **Self-hosting milestone** (`nc`-in-`.nc` bootstrap compiler once `SPEC.md` is frozen).

## Release Gates
- [x] Zero external Rust crate dependencies (`Cargo.toml` `[dependencies]` empty).
- [x] Strict ISO C99 runtime + AVX2/SSE2/scalar SIMD paths.
- [x] All 4 feature PRs (#45–#48) merged cleanly on `main`.
- [ ] Fix pre-existing Linux CI `live_sqlite_ffi_e2e_when_available` (`tests/ffi_wrappers.rs:481`).
- [ ] Independent third-party cryptographic audit.
