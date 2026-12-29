# Nomancry (`nc`) `v3.7.0` Release Notes (Draft)

Prepared from `main` @ `83650f3` (`v3.6.0..83650f3`).

## Highlights

### Language & Effect System
- **`defer <stmt>`** (PR #48): contextual keyword running cleanup statements in **LIFO** order on normal scope exit, `break`/`continue`, early `return`, and `?` propagation across C99 codegen and compiler passes.
- **`provide { MemFs, FakeClock, MemEnv } { ... }`** (PR #46 + `b02e4fb`): built-in thread-local mock capability handlers for deterministic testing with `nc_fakeclock_set`/`advance` and `nc_memenv_set`/`reset` KV isolation.
- **Native Child Process Runtime** (PR #45): direct argv execution (`CreateProcessW` on Windows, `posix_spawnp` on POSIX) with synchronized handle registry, `proc_stop`, and `fs_rmdir` — removing PowerShell/shell dependencies.

### Performance & Developer Loop
- **Zero-hash-lookup `nc_strbuf_t`** (PR #47): length/capacity-headered C99 string builder with geometric growth (`cap *= 2`, **2.08x measured speedup** over `nc_str_concat_take` on 100k appends).
- **AVX2 32-byte substring search & cached string lengths**: added `__AVX2__` fast path in `nc_str_find_needle` and replaced `strlen` with `nc_str_len_fast` across `nc_str_concat`, `nc_str_concat_take`, `nc_str_replace`, `nc_str_eq`, `nc_str_starts_with`, `nc_str_trim`, and `nc_str_slice`.
- **Global Content-Addressed Cache**: added `global_cache_dir()` (`NC_CACHE_DIR`, `%LOCALAPPDATA%\nc\cache`, `~/.cache/nc`), incremental test-skip cache (`.pass`), and function-level check fingerprint cache (`fn-check/<sha256>.ok`).
- **Levenshtein `"did you mean ...?"` hints**: added fuzzy typo suggestions for `E206_UNKNOWN_CAPABILITY` in both terminal output and `--ai` JSON patches.

### Verification, Supply Chain & Tooling
- **Default-on ML-DSA-65 verification in `nc lock`** (`E266_REGISTRY_SIGNATURE_REQUIRED`, `legacy-records.txt` allowlist, `--allow-unsigned-dev` for local dev indexes).
- **`nc verify [--max-states <N>] [--ai] <file.nc>`**: bounded BFS concurrent state-space model checker (`src/model_check.rs`).
- **17th MCP Tool (`nc_bench_summary`)**: discovers `bench_*` functions and summarizes `nc bench` JSON baselines.
- **`-DNC_NO_HEAP=1` link-time guard**: traps `malloc`/`calloc`/`realloc` via undefined `nc_no_heap_forbidden_alloc` (tested in `tests/no_heap_guard.rs`).
- **Project toolchain pinning (`nc_version`)**: warns on mismatch with `pinned_release_url()` and supports opt-in `NC_AUTO_INSTALL=1`.

### Ecosystem & AI Agent Support
- **[`nomancry-inprod/ncp-skills`](https://github.com/nomancry-inprod/ncp-skills)**: 5 `agentskills.io`-validated `SKILL.md` guides + `llms.txt`.
- **[`nomancry-inprod/ncp-benchmark`](https://github.com/nomancry-inprod/ncp-benchmark)**: live cross-language performance (`nc` vs C99, Rust, Go, Node.js, Python 3) and compile-time security defense probes (plus Blood architecture matrix).
- **[`nomancry-inprod/setup-nc`](https://github.com/nomancry-inprod/setup-nc)**: added turnkey `audit-pr` & `audit-base-ref` PR capability escalation gate.
