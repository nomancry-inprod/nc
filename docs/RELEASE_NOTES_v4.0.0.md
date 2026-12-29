# Nomancry (`nc`) `v4.0.0` Release Notes

> **Security notice:** NC's cryptographic primitives have **not** yet undergone an independent third-party audit. See [Known limits](../README.md#known-limits) before using them for high-assurance production secrets.

## What's New in `v4.0.0` (since `v3.6.0`)

### Language & Effect System
- **`defer <stmt>`** (PR #48): contextual keyword executing cleanup statements in **LIFO** order on normal scope exit, `break`/`continue`, early `return`, and `?` propagation across C99 codegen and all compiler passes.
- **`provide { MemFs, FakeClock, MemEnv } { ... }`** (PR #46 + `b02e4fb`): built-in thread-local mock capability handlers for deterministic testing with `nc_fakeclock_set`/`advance` and `nc_memenv_set`/`reset` KV isolation.
- **Native Child Process Runtime** (PR #45): direct argv execution (`CreateProcessW` on Windows, `posix_spawnp` on POSIX) with synchronized handle registry, `proc_stop`, and `fs_rmdir` — removing PowerShell/shell dependencies.

### Performance & Developer Loop
- **Zero-hash-lookup `nc_strbuf_t`** (PR #47): length/capacity-headered C99 string builder with geometric growth (`cap *= 2`, **2.08x measured speedup** over `nc_str_concat_take` on 100k appends).
- **AVX2 32-byte substring search & cached string lengths**: added `__AVX2__` fast path in `nc_str_find_needle` and cached `nc_str_len_fast` across `nc_str_concat`, `nc_str_concat_take`, `nc_str_replace`, `nc_str_trim`, `nc_str_starts_with`, and `nc_str_slice`.
- **TLS Foreign String Safety Fix (`59f3bcd`)**: fixed `nc_str_len_slow` caching non-RC foreign C pointers (such as SQLite's reused column buffers), resolving `live_sqlite_ffi_e2e_when_available`.
- **Global Content-Addressed Cache**: `global_cache_dir()` (`NC_CACHE_DIR`, `%LOCALAPPDATA%\nc\cache`, `~/.cache/nc`), incremental `.pass` test-skip cache, and function-level `fn-check/<sha256>.ok` cache.
- **Levenshtein `"did you mean ...?"` hints**: fuzzy typo suggestions on `E206_UNKNOWN_CAPABILITY` in terminal output and `--ai` JSON patches.

### Verification, Supply Chain & Tooling
- **Default-on ML-DSA-65 verification in `nc lock`** (`E266_REGISTRY_SIGNATURE_REQUIRED`, `legacy-records.txt` allowlist, `--allow-unsigned-dev` for local dev indexes).
- **`nc verify [--max-states <N>] [--ai] <file.nc>`**: bounded BFS concurrent state-space model checker (`src/model_check.rs`).
- **17th MCP Tool (`nc_bench_summary`)**: discovers `bench_*` functions and summarizes `nc bench` JSON baselines.
- **`-DNC_NO_HEAP=1` link-time guard**: traps `malloc`/`calloc`/`realloc` via undefined `nc_no_heap_forbidden_alloc` (`tests/no_heap_guard.rs`).
- **Project toolchain pinning (`nc_version`)**: warns on mismatch with `pinned_release_url()` and supports opt-in `NC_AUTO_INSTALL=1`.

### Ecosystem & AI Agent Support
- **[`nomancry-inprod/ncp-skills`](https://github.com/nomancry-inprod/ncp-skills)**: 5 `agentskills.io`-validated `SKILL.md` guides + `llms.txt`.
- **[`nomancry-inprod/ncp-benchmark`](https://github.com/nomancry-inprod/ncp-benchmark)**: live cross-language performance (`nc` vs C99, Rust, Go, Node.js, Python 3) and compile-time security defense probes (plus Blood architecture matrix).
- **[`nomancry-inprod/setup-nc`](https://github.com/nomancry-inprod/setup-nc)**: added turnkey `audit-pr` & `audit-base-ref` PR capability escalation gate.
