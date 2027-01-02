# Changelog

All notable changes to `nc` (Nomancry) are documented here.

## [Unreleased]

### Fixed
- WebAssembly now compares string contents for `in`, `not in` and `.contains()` on `vec[str]`, including strings created with `str_concat` and `str_slice`.

## [0.0.45] - 2027-01-01

### Added
- **Pythonic Ergonomics Pack Parts 3–8** (PR #106 `73d90da`, PR #107 `2dc29b7`, PR #110 `63431bd`, PR #111 `14efa88`, PR #112 `e929bfa`, PR #113 `305e23f`):
  - **Control flow & comparisons**: chained comparisons (`0 <= x < 10`, `"a" < mid < "z"`), inline Pythonic ternary (`a if cond else b`), contextual `elif` (stmt + expr), lexicographical `str` ordering (`<`, `<=`, `>`, `>=`), and `for k, v in m.items()`.
  - **Operators**: right-associative `**` exponentiation with Python unary precedence (`-2 ** 2 == -4`, `2 ** 3 ** 2 == 512`), `str + str` (`+=`), `str * i64` / `i64 * str` (`*=`), `vec + vec` (`+=`), `vec * i64` / `i64 * vec`, and Python 3.9+ `map | map` union.
  - **f-string format specifiers**: `{pi:.2f}`, `{n:05d}`, `{n:x}`, `{n:04X}`, `{n:b}`, `{n:+d}`, `{s:>6}`, `{s:<6}`, `{s:*^6}`, `{s:.5}` (with `E216_SECRET_LEAK` enforcement on `secret[T]`).
  - **Shadowable builtins**: `any`, `all`, `sorted`, `reversed`, `str` (rejecting `secret[T]`), `int`, `float`, `bool`, `round(x[, ndigits])`, `pow(a, b[, mod])`, `chr`/`ord` (UTF-8), `hex`, `bin`, `oct`.
  - **Rich `str`, `vec`, and `map` methods**:
    - `str`: `strip`/`trim`, `lstrip`, `rstrip`, `lower`, `upper`, `startswith`, `endswith`, `split`, `splitlines`, `replace`, `join`, `find`, `rfind`, `count`, `isdigit`/`isnumeric`, `isalpha`, `isalnum`, `isspace`, `islower`, `isupper`, `istitle`, `isascii`, `capitalize`, `title`, `swapcase`, `removeprefix`, `removesuffix`, `zfill`, `ljust`, `rjust`, `center`.
    - `vec`: `append`, `extend`, `copy`, `reverse`, `clear`, `index`, value-based `count(x)` (preserving closure `count(|x| ...)`), and `pop(index)` with negative-index support.
    - `map`: `get(k, default)`, `keys()`, `values()`, `pop(k[, default])`, `update(other)`, `setdefault(k, default)`, `clear()`, and `copy()` across both `NC_DEFINE_MAP` and `NC_DEFINE_I64_FLAT_MAP`.
- **WebAssembly Pythonic Parity** (PR #108 `51f5a8c`): lowered `**`, `vec.append`, `in`/`not in`/`.contains()`/`.is_empty()`, and shadowable builtins (`abs`, `min`, `max`, `sum`, `any`, `all`, `int`, `float`, `bool`) for `wasm32-browser` and `wasm32-wasi`, verified E2E in Node.js `WebAssembly.instantiate`.

### Performance
- **Wave-4 & Wave-5 Compiler Optimizations** (`1737d19`, `cc82582`): hardware `ctz` multi-shift Collatz step and benchmark suite reaching `6/6` vs Rust and `5/6` vs C99.

### Fixed
- **Structural `vec` and `map` equality (`==` / `!=`)** (PR #113 `305e23f`): replaced accidental C pointer comparison with element-by-element `vec` equality and order-independent `map` key/value equality.
- **`print(...)` multi-argument double-evaluation** (PR #110 `63431bd`): reused pre-emitted argument temporaries instead of re-emitting expressions inside `print(...)`.
- **Docs Sync** (PR #109 `ff1cf59`): updated `README.md`, `docs/llms.txt`, `docs/features.md`, `docs/getting-started.md`, and `docs/download.md` for prebuilt macOS bottles and Pythonic Ergonomics.

## [0.0.44] - 2026-12-31

### Added
- **Pythonic Ergonomics Pack Parts 1 & 2** (PR #102 `457fd0f`, PR #103 `e8f058b`):
  - Infix `x in y` and `x not in y` membership operators across `vec[T]`, `map[K, V]`, `str`, and comprehension filters (plus `.contains()` on `vec`/`map`).
  - Direct Pythonic `str` slicing (`s[a:b]`, `s[:b]`, `s[-3:]`, `s[::-1]`, `s[::2]`, `s[a..b]`) and indexing (`s[i]`, `s[-1]`) backed by UB-free C99 `nc_str_py_slice`, `nc_str_slice_range`, and `nc_str_at`.
  - Polymorphic `print(...)` (0+ arguments of any formattable type) and automatic `vec`/`map` pretty-printing in both `print(...)` and `f"{...}"` while preserving `IO` capability and `E216_SECRET_LEAK` / `E223_UNTRUSTED_SINK` / `E248_UNCERTAIN_UNHANDLED` checks.
  - Direct map indexing & mutation (`m[k]` and `m[k] = v`), unparenthesized `for k, v in m`, `for i, x in enumerate(seq[, start])`, `for a, b in zip(xs, ys)`, `range(n)` / `range(a, b)` in loops & comprehensions, and shadowable builtins `len`, `sum`, `abs`, `min`, `max`.
- **WebAssembly Pythonic Lowering** (PR #101 `bfe10eb`): lowered `VecLit`, negative indexing with OOB `unreachable` trap, `IndexAssign`, `.push()` auto-grow, `.pop()`, `.len()`, range & colon slicing, `str_len()` / zero-copy `str_slice()`, dynamic `print(str)`, `for x in vec`, `if`-expressions, and scalar `match` (`Int`/`Or`/`Bind`/`Wildcard`) for `wasm32-browser` and `wasm32-wasi`.

### Performance
- **HashMap Runtime Optimization** (PR #100 `4c1da25`): eliminated double SwissTable probing on miss-insert paths in `NC_DEFINE_I64_FLAT_MAP` and `NC_MAP_OPS`, synchronized `(new_cap * 7) / 8` backing array growth, and simplified `nc_eq_str_hash` (`int_upsert` median -7.8% release / -21% ASan).

### Fixed
- **`nc prove` Interval-Prover Overflow Soundness & CLI Docs** (PR #99 `b527e17`): tracked machine-integer bounds in `eval_iv_checked` with concrete overflow witnesses (catching `0 - i64::MIN` / `-i64::MIN` as `[COUNTEREXAMPLE]`, exit `1`) and documented `nc <file.nc>` / `nc -c | --eval` in `nc --help`.
- **Safety, C99 & DX Hardening** (PR #97 `30a2d34`, PR #98 `824ee96`): `nc fuzz` crash/exit-status checks, `cap-diff` bare `"FS"` & case-insensitive escalation detection, C99 `body_always_returns`, `nc audit` internal helper filtering, `httpd_listen` `host:port` + `strerror(errno)` reporting, `nc add` lock-fail exit code, `repair.rs` `E210_POLICY_DENIED_CAPABILITY`, and LSP hover dedup.

## [0.0.43] - 2026-12-31

### Fixed
- **Release binaries (`release.yml`)**: replaced missing `examples/hello.nc` copy with an inline smoke-test fixture so all 5 platform builds (Linux x86_64/arm64, macOS arm64/x86_64, Windows x86_64) succeed, and switched Linux x86_64 runner to `ubuntu-22.04` (`glibc 2.35`) to eliminate `GLIBC_2.39 not found` warnings on Debian 12 / Ubuntu 22.04+.
- **`nc init --template backend`**: removed extra blank line so freshly generated projects pass `nc fmt --check`.
- **`nc fmt --diff`**: stripped leading `/` from absolute paths so headers no longer print `--- a//...`.

### Added
- **UB-free Pythonic `vec[T]` slicing** (PR #91, `d1dfb86`): added `xs[start:end:step]` (including `xs[:3]`, `xs[2:]`, `xs[-3:]`, `xs[:-1]`, `xs[::2]`, `xs[::-1]`) backed by `nc_py_slice_bounds` and `NAME##_py_slice` in `runtime/nc_rt.h`, trapping on `step == 0` and preserving strict `xs[start..end]` slices.

## [0.0.42] - 2026-12-31 *(renumbered from 4.5.0)*

### Added
- **Escaped f-string quotes and dict comprehensions** (PR #88, `9b68ac0`): added support for escaped quotes inside f-strings and dict comprehension syntax `{ k: v for ... }`.
- **Tuple return types, literals, and `let` destructuring** (PR #86, `b0611ce`): added `(T0, T1, ...)` tuple types synthesized as deduplicated structural structs in `src/parser.rs`, tuple literals in `return` and typed `let` bindings, and `let (a, b) = expr` destructuring with `mut` and `_` wildcards while keeping `for (k, v) in m` unchanged.
- **Default parameters and compile-time keyword arguments** (PR #84, `8699c99`): added pure-const default parameter values and `name = expr` keyword arguments in `src/parser.rs` with forward/backward call resolution, f-string interpolation support, and rejection of mutable/dynamic defaults, required-after-default, positional-after-keyword, unknown, duplicate, and missing arguments.
- **List comprehensions** (PR #71, `32b1f71`): added `[expr for x in xs]` and `[expr for x in xs if cond]` syntax in `src/parser.rs`, desugaring to `xs.map(...)` and `xs.filter(...).map(...)` with inferred closure types.
- **Direct CLI execution and inline eval** (PR #72, `3d70ec8`): added `nc -c "<code>"` / `nc --eval "<code>"` in `src/main.rs` with quote-, comment-, and f-string-aware semicolon splitting, support for full `mod ...` inputs or bare statements wrapped in `mod eval` with `uses [IO]`, `--backend <auto|cranelift|c99>`, and `--jit`. Arguments ending in `.nc` (case-insensitive, non-flag) now forward directly to `nc run <file.nc> [args...]`.
- **Vector negative indexing** (PR #76, `0c4addc`): added UB-free `nc_resolve_vec_idx` in `runtime/nc_rt.h` so `vec[T]` indexing (`get`, `at`, `slot`) accepts negative indices relative to `len` and traps cleanly on out-of-bounds values including `INT64_MIN` without affecting `at_unchecked` or `map[i64, V]`.
- **Map/dict literals** (PR #80, `328266f`): added `let [mut] name [: map[K, V]] = { k: v, ... }` in `src/parser.rs` with literal type inference, duplicate key checks, empty-map annotation enforcement, and unique synthetic spans for `.set(k, v)` lowering.
- **Range comprehensions and comprehension capability/capture fixes**: added exclusive (`0..5`) and inclusive (`0..=5`) range iterables to list comprehensions (overflow-safe `Stmt::For` materialization into `vec[i64]`), inherited enclosing function `uses [...]` capabilities into synthesized comprehension closures (`L-1`), lowered annotated `let [mut] name: vec[T] = [expr for x in xs (if cond)]` directly to `Stmt::For` so mutable and linear outer variables work without closures (`L-2`), and rejected untyped `[x for x in []]` with a `vec[T]()` hint (`L-3`).
- **Contextual `with` statements** (PR #73, `c80d5e4`): added `with expr as [mut] name (, expr as [mut] name)* { body }` in `src/parser.rs`, lowering to nested `Stmt::Scope` + `Stmt::Defer` (`defer name.close()`) with strict LIFO close order. `with` stays contextual (`let with = 42` remains valid), and `no_as_cast` prevents `as` in the header from parsing as a cast.

### Fixed
- **Policy and sandbox flag forwarding in `nc -c`/`--eval`** (PR #83, `0913d03`): forwarded `--allow`, `--deny`, `--os-sandbox`, `--os-sandbox-strict`, `--sandbox-ro`, and `--sandbox-rw` in `cmd_eval` via `nc run` on a temporary `.nc` file while preserving the fast in-process path when no policy flags are passed.
- **Deferred close checking for `with` on linear structs** (PR #77, `5528740`): updated `src/checker.rs` to check `Stmt::Defer` bodies at `Stmt::Scope` exit in LIFO order instead of immediately at declaration, fixing false `E219_USE_AFTER_MOVE` errors inside `with` blocks while rejecting moves before close.
- **Pythonic CLI and parser hardening**: handled `//` comments and nested f-string quotes inside `split_eval_stmts`, clamped bracket depth to zero, rejected unknown flags passed before inline code in `cmd_eval`, guarded direct `.nc` forwarding with `!is_unknown_flag`, and reset `no_as_cast` inside parenthesized expressions in `src/parser.rs`.

### Performance (Waves 3â€“9)
- **Runtime CPUID AES-NI dispatch & overlapping tail loader** (PR #63, #81): hardware-accelerated keyed map hashing with SipHash-1-3 fallback and OOB-safe overlapping `n <= 8` tail loader (`nc_siphash_aesni` **-27.3%** `Ir` in Wave 7, `Bcm` **-81.8%** in Wave 9).
- **16-way SSE2 SwissTable & single-load group probing** (PR #69, #85): replaced hash-index probing with 16-way SSE2 SwissTable (`nc_swiss_group_t` single-load reuse) and portable `NC_SWISS_USE_SSE2=0` fallback across `NC_MAP_OPS`, `NC_DEFINE_STR_MAP_FAST_OPS`, and `NC_DEFINE_I64_FLAT_MAP`.
- **Per-map bump key arena, stack keys & `str_len` folding** (PR #68, #70, #81): bump-allocated short map keys with `all_keys_arena` fast-drop, 1-byte length prefix + branchless `nc_eq_bytes_exact`, `nc_fmt_lit_i64_stack` including `str_len(k)` (`keys.format_len` **0.117x** Blood), and O(1) slab length check before inline short-key scan in `nc_eq_str_hash` (PR #89).
- **Partitioned inline-metadata small-string slab & JSON fast paths** (PR #70, #74, #81): 16-slot inline-metadata slab (`0x00FFU` general / `0xFF00U` reserved for `nc_str_dup_len`) + Tier-2 freelist, single pre-reserve + unchecked `nc_strbuf_push_*_fast`, and peeled `nc_fmt_u64_rev` (`hashmap-nc` `Bcm` **-33.3%** to `19,719` = **0.811x** Blood; `main` `Bcm` **-58.7%**).
- **Outlined cold paths & high-32 `i64` hash** (PR #74, #81, #85, #89): `NC_RT_NOINLINE` outlined COW/insert/miss paths in `NC_MAP_OPS`, `NC_DEFINE_STR_MAP_FAST_OPS`, and `NC_DEFINE_I64_FLAT_MAP`, fused `get_slot`/`set_slot` upsert with miss-only hash stores, and high-32 multiplicative `nc_eq_i64_hash`.
- **Verified live profiler results vs `Blood 0.0.27`** (`ncp-benchmark` Run `52807492617`, Clang 18.1.3, 36 runs, 0 leaks, 100% checksums): `keys.format_len` **0.117x**, `json.decode_hot` **0.579x**, `json_rt` **0.654x** (`Ir` **0.550x**, `Bcm` **0.487x**), `secure` **0.689x** (upsert **0.670x**), `json.roundtrip` **0.703x**, `long` **0.725x**, `json.decode_vec`/`decode_index` **0.729x/0.736x**, `json.encode_len` **0.835x**, `map` **0.842x**, `hashmap` **0.873x** (`Ir` **0.525x**, `Bcm` **0.811x**), `keys.direct_read`/`cached_read` **0.964x/0.974x**.
- **Test fix** (PR #89): updated stale `tests/derive_json.rs::checker_rejects_map_field_derive` diagnostic assertion to include `, validated types` (48/48 targeted Cargo tests pass).

## [0.0.41] - 2026-12-30 *(renumbered from 4.4.0)*

### Performance (Wave 2)
- **Single-pass zero-alloc-key `#[derive(Json)]` struct decoder** (PR #58, `ca97a18`): added `nc_jx_key_eq` in `runtime/nc_rt.h` and replaced O(N Ã— fields) repeated rescans in `src/codegen_c.rs` with a single-pass O(N) member scan using zero-initialized `__nc_fvs`/`__nc_fve` while preserving `nc_raw_json_is_valid` and escaped-key fallback (`json_rt` **2.01x faster**, `-50.3%`, `1.22x` of C99).
- **Fused `str_concat` + `i64_to_str` emission** (PR #58, `ca97a18`): added `nc_str_concat_lit_i64` and `nc_str_concat_i64_lit` in `runtime/nc_rt.h` with match-guarded emission in `src/codegen_c.rs`, eliminating temporary string allocations in hot map-key loops while preserving DoS-resistant SipHash (`hashmap` **1.27x faster**, `-21.2%`, `1.16x` of C99).
- **Hardware-sized async worker pool & Collatz overflow guard** (PR #58, `ca97a18`): sized `__nc_get_global_rt()` from online CPU count (`sysconf(_SC_NPROCESSORS_ONLN)` / `GetSystemInfo`, clamped to `[1, 16]`) instead of hardcoded `8U` to eliminate oversubscription, and reordered Collatz overflow checks to `(n > 3074457345618258602LL) && odd` (`mt_collatz` reduced from `1.53x` to `1.03x` of C99).
- **Regression & sanitizer coverage** (PR #58, `ca97a18`): added `tests/perf_wave2.rs` covering happy and negative paths under strict ISO C99 (`-std=c99 -Wall -Wextra -Werror`) with ASan (`detect_leaks=1`) and UBSan.

## [4.3.0] - 2026-12-30

### Added
- **Validated Types (`v4.1.0`)** (PR #52, `16e3466`): nominal numeric newtypes (`type T = i64 where ...`) with compile-time literal/widening checks (`E4101`â€“`E4106`), interval solver (`src/validated.rs`), and taint-discharging `T.parse()` / `T.new()` without `trust(...)`.
- **AI Self-Repair (`v4.2.0`)** (PR #53, `4967e03`): deterministic zero-escalation `nc fix --preview/--safe [--ai]` (`src/repair.rs`) and `nc explain <CODE|--list> [--ai]`, refusing capability or taint escalations (`E204`, `E223`, `E216`).
- **O(1) HTTP server reactor & zero-hop direct `await` (`v4.3.0`)** (PR #55, `5af3ee2`): upgraded `runtime/nc_http_serve.h` to `epoll` (Linux) / `kqueue` (macOS/BSD) with lazy-disarm (0 `epoll_ctl` per keep-alive request, 3.38x throughput & -62.2% p95 at 2,000 idle connections) and `poll()`/`WSAPoll()` fallback; batched 64-event `epoll_wait` in `runtime/nc_rt.h`; zero-hop direct `await foo(args)` in `src/codegen_c.rs` (530x faster direct `await`).
- **Compiler & loop performance (`v4.3.0`)** (PR #54, `04042bb`): bounded-trip-count accumulator range analysis (`src/range_opt.rs`), branchless `nc_i64_select_fast` (`cmovne`/`csel`), default `-O0` dev builds (2.7xâ€“5.4x faster), and `NC_CACHE_DIR` support in `rt_cache_dir()`.

### Previous `main` highlights (since `v3.6.0`)
- **Typed routing attributes** (`700bbdc`, 2026-12-29): added typed routing attributes with OpenAPI schema generation.
- **CLI scaffold generators** (`3a594cf`, 2026-12-29): added `nc make model|controller|migration` generators.
- **Built-in `nc_reflex` module** (PR #34, `a24252d`, 2026-12-29): embedded `nc_reflex` into `BUILTIN_MODULES` in `src/loader.rs` alongside `http_server`.
- **Built-in backend stdlib & hardened template** (PR #35, `af2a3fd`, 2026-12-29): embedded 5 zero-import modules (`env_config`, `http_security_headers`, `health_probe`, `idempotency_store`, `json_codec`) and hardened `nc new/init --template backend` with `/readyz` and security headers.
- **Built-in stdlib batch 2**: embedded 8 more zero-import pure modules (`http_router`, `cors_policy`, `http_problem`, `obs_log`, `openapi`, `pagination`, `rate_limit`, `cli_args`; 15 total built-ins).
- **Cross-module language server** (`src/lsp_modules.rs`): hover shows the signature, capabilities and contracts of imported symbols, Find All References covers every project file that can see the symbol, and a quick fix adds the missing `import` for project files, `nc.toml` dependencies and built-in modules. Imported names no longer show as `E201_UNKNOWN_SYMBOL` in the editor.
- **Full backend stack** (PR #29, `bf67042`, 2026-12-29): `derive(OpenApi, Validate)`, Web Framework, live HTTP client, `nc db` CLI, and `nc_connectors`.
- **Binary-safe TCP hex primitives** (PR #27, `b70e4ea`, 2026-12-29): added `tcp_read_exact_hex` and `tcp_write_hex` runtime primitives.
- **Pure applied-math package** (PR #31, `19eec56`, 2026-12-29): added `nc_math_ops` (subsequently renamed to `nc_reflex` in PR #32).
- **Backend Notes API** (PRs #24, #25, `399c38b`, `2f5a3d9`, 2026-12-28): verified Notes API contract and database recovery, added idempotent note creation, and completed OpenAPI.

### Changed
- **Faster counted loops** (`src/loop_guard.rs`): innermost loops over scalars, such as `while i < n` and `for i in 0..n`, test vector lengths and the size of loop constants once before the loop instead of checking every index and operation. When the test fails, the fully checked loop runs, so traps, their timing and copy-on-write behave as before. Debug builds keep one checked loop.
- **Faster cold builds on Windows**: programs that make no OS call no longer include `<windows.h>`. The check that should have skipped it searched the runtime header instead of the program, so it always said yes.
- **Package rename** (PR #32, `0693c7e`, 2026-12-29): renamed `nc_math_ops` to `nc_reflex`.

### Fixed
- **Cross-module string corruption** (`runtime/nc_rt.h`): the append cache added in `f446650` (shipped in `v4.0.0`) was private to each module object, so a string appended to in one module could be read with a stale length, or truncated, in another. All modules now share one cache. Rebuild multi-module programs built with `v4.0.0`.
- **Cache GC sidecar extension** (`src/cache.rs`): updated protected sidecar check from legacy `*.isr_hash` to `*.nc_hash` (matching `src/main.rs`).
- **MCP bindgen preview prefix** (`src/mcp.rs`): renamed legacy `isr_` FFI symbol prefix to `nc_` in C/Rust/Python emitters and tests.
- **Registry default URL** (PR #36, `d70aa77`, 2026-12-29): updated `DEFAULT_REGISTRY_URL` to `https://github.com/nomancry-inprod/registry.git` and cleared legacy `benthica` URL fixtures in `src/`.
- **CI** (PR #26, `3db3ece`, 2026-12-28): use runner PostgreSQL for Notes API recovery.

### Documentation
- Synced `AGENTS.md` and `README.md` to `v3.6.0` (PR #28, `7703ad9`, 2026-12-29).
- Unslopped prose, removed `benthica` references, and added required docs (PR #30, `739e58b`, 2026-12-29).

## [3.6.0] - 2026-12-28

Tag `v3.6.0` @ `c594f18` (PR #23; version bump in `509738a`, PR #22).

### Changed
- **Nomancry / `nc` rebrand & repository migration** (PRs #4-#23, 2026-12-28):
  - Renamed Cargo package, binary, and release assets from `isurus` to `nc`, updated `release.yml` for `nc` binary and `nc-*` archive names, and pointed repo URLs (`Cargo.toml`, `install.sh`, `oci-release.yml`, `install.yml`, Homebrew README, gateway service) to `nomancry-inprod/nomancry`.
  - Migrated all 379 `.isr` source files and references to `.nc`, enforcing `.nc` only in CLI, loader, and CI test discovery (`verify_unreferenced_tests.sh`).
  - Renamed `isurus.toml`/`isurus.lock` to `nc.toml`/`nc.lock`, `runtime/isurus_*.h` to `runtime/nc_*.h`, `packages/isurus_*` to `packages/nc_*`, `isurus-cranelift` to `nc-cranelift`, `products/isurus-*` to `products/nc-*`, setup actions, and final 37 legacy Isurus paths; refreshed `nc.lock` hashes, renamed unquoted dep keys to `nc_*`, and regenerated `STABILITY.md`.
  - Updated 251 markdown docs and core guides (`README.md`, `AGENTS.md`, `SPEC.md`, `ENGINE.md`, `ROADMAP.md`) to Nomancry / `nc` / `nomancry-inprod`.

### Added
- **Kubernetes 24h staging soak** (PRs #1-#3, 2026-12-28): added Kubernetes staging soak runner, `--rss-metric` flag for cgroup v2, and staging soak manifests (namespace, Postgres StatefulSet/Service/secret example, prod-service ConfigMap/Deployment/Service, RBAC, README).
- **Backend kit & production daemon** (PRs #267-#269, 2026-12-27 to 2026-12-28): added `nc_backend_kit` production starter (later migrated to `nc_*`), live HTTP/1.1 TCP daemon, `FFI(pq)` Postgres adapter, Caddy/Docker deploy stack, JWT/OIDC auth, per-IP rate limiter, and Veil ephemeral secret bridge.
- **Incremental C99 module cache & perf baseline** (PR #270, 2026-12-28): added benchmark baseline, incremental C99 module cache, and codegen hints.
- **Stdlib stability promotions (`112/115` stable)** (2026-12-27): promoted `nc_protobuf` (`103/115`), `nc_async_std` and `worker_scheduler` (`105/115`), `daemon_lifecycle`/`ops_telemetry`/`stream_guard` (`108/115`), `ffi_postgres` and `nc_zlib` (`110/115`), `ffi_tls` (`111/115`), and `nc_ffi` (`112/115`).
- **CLI & terminal UX** (PRs #261-#264, 2026-12-27): added `init`/`new --template backend`, upgraded `run_soak_24h.sh` to live daemon soak, ASCII banner/logo with `black-ocean`/`mono` themes, grouped help, colorized diff, bench bars, cache dashboard, and TTY spinner.

### Security & Fixes
- Added CT secret-flow lint (`W260`-`W262`) and PQC/C99/fuzz hardening (PRs #265, #266, 2026-12-27).
- Renamed `E105_MACRO_DEPTH` to `E106_MACRO_DEPTH`, forwarded `--link-lib` in tests, fixed `void*` libc ABI, enforced `SOAK_MAX_WORKERS` drain, fixed OSS-Fuzz blockers, `FD_SETSIZE`/QPC guards, protobuf exit code, `build.rs` copy in Dockerfile, `deploy` strict OS sandbox/error-handling, `recursive_types.rs` unique `temp_dir`, and `verify_unreferenced_tests.sh` `.nc` discovery.

## [3.5.0] - 2026-12-27

### Added
- **Stdlib Stability Milestone (`102/115` stable packages)**: Promoted Waves 1-3 across HTTP/AppSec guards, DB utilities, OTLP/Redis/NATS/S3 infrastructure clients, gRPC, OAuth2/OIDC, OpenAPI, SQL query/migration, and pure-Nomancry service stacks (PRs #226, #231, #232, #233, #234, #237).
- **LSP, DAP, VS Code & Tree-sitter IDE Upgrades**: Added UTF-16 safety, `signatureHelp`, `references`, `rename`, `workspace/symbol`, `semanticTokens/full`, `uses [...]` capability completion, v3.4 snake_case hints, monotonic DAP breakpoints with variable-ref cleanup, VS Code v3.5.0 grammar/formatter gating, and expanded Tree-sitter attribute parsing (PRs #235, #236).
- **Cross-Platform Parity**: Hardened Win32 Job Object + `SetProcessMitigationPolicy` + cross-OS fail-closed `nc_sandbox_check_fs_path()`, and added WASI Preview 2 (`wasi@0.2.0`) Component Model `.wit` emitter (`emit_wasi_p2_wit`) (PR #238).
- **Static Builds, Distroless Containers & Signed OCI**: Added `--static` musl linking (`-static-pie`/`-static`), `--debug`-gated `#line` directives + `--keep-c`, `deploy/Dockerfile` on `gcr.io/distroless/static-debian12:nonroot`, and `.github/workflows/oci-release.yml` with SBOM, keyless Cosign, and SLSA Build Provenance (PRs #229, #230, #241).
- **Testing, Continuous Fuzzing & Security Audit Readiness**: Added C99 ASan/UBSan/TSan harnesses (`scripts/run_sanitizers.sh`), live loopback TCP wire-protocol integration tests (NATS Core, S3 SigV4, OTLP/HTTP, Redis RESP3), configurable 24h production soak harness (`scripts/run_soak_24h.sh`), OSS-Fuzz packaging (`fuzz/oss-fuzz/`), `docs/SECURITY_AUDIT_SCOPE.md`, and `docs/INTERNAL_SECURITY_AUDIT_REPORT.md` (PRs #228, #239, #240).

### Security & Fixes
- Enforced caller `uses [...]` capability checks on `Type::Fn` callbacks across all 12 `vec`/`opt`/`res`/`iter` combinators (PR #224).
- Hardened Linux seccomp-bpf (`prog[96]`) & Landlock ABI v2/v3/v5 and rejected empty SNI when `verify_peer` is enabled (PR #225).
- Added `pg_rollback` on transaction error + autovacuum tuning in `examples/production_service` (PR #227).

## [3.4.0] - 2026-12-27

### Added
- **Cross-OS kernel capability sandbox** (`runtime/nc_os_sandbox.h`, `docs/OS_SANDBOX.md`): `--os-sandbox`, `--os-sandbox-strict`, `--sandbox-ro <path>`, and `--sandbox-rw <path>` across Linux (`seccomp-bpf` + Landlock LSM), macOS (Seatbelt), and Windows (Job Object), deriving kernel syscall masks from `fn main() uses [...]` (PRs #215, #217, #218, #219).
- **Compile-time declarative & cross-module hygienic macros** (`src/macro_expand.rs`, `docs/MACROS.md`): fixed parameters, variadic repetition (`$($x),*`), `pub macro` exports across modules, automatic hygiene, depth guard (`E105_MACRO_DEPTH`), and arity diagnostics (`E105_MACRO_ERROR`) (PRs #218, #221).
- **Expanded `#[derive(...)]`**: added `Default` (`T_default`), `Hash` (`T_hash`), and `Ord` (`T_cmp`) for structs and enums (PR #217).
- **Stable service packages & production template**: promoted 16 core service packages to `stable` + added `cli_args` (`26 stable, 87 experimental`) and added `examples/production_service/` + 24h soak harness (PRs #220, #222).

### Added
- `crypto_argon2id(password, salt, memory_kib, passes)`: Argon2id (RFC 9106) for passwords (`tests/argon2id.rs`). `crypto_kdf` is not memory-hard and is not meant for them.
- `examples/backend_api`: a notes API with login, PostgreSQL and concurrent requests, its specification, a conformance test and a load generator. `bench/backend_api` has the same API in Go and Rust.
- PostgreSQL for backends: a connection pool (`pg_pool`, `pg_acquire`, `pg_release`), parameterised statements (`pg_exec`), transactions (`pg_begin`, `pg_commit`, `pg_rollback`), `NULL`-aware rows, `#[derive(Row)]`, SCRAM-SHA-256 sign-in and optional verified TLS through OpenSSL (`tests/pg_driver.rs`, `examples/pg_backend.nc`).
- Recursion through `opt[...]`, `res[...]` and enum payloads, with no new syntax: `struct Tree { left: opt[Tree] }`, `enum Expr { Neg(Expr) }`. The compiler boxes what needs a box (`tests/recursive_types.rs`). `E228_CYCLIC_TYPE` is now for types with no finite value and for cycles through shared handles.
- A concurrent HTTP server: `httpd_listen`, `httpd_port`, `httpd_serve`, `httpd_stop` and the built-in module `http_server` (types, replies, routing with path parameters). The handler is written in Nomancry and runs on worker threads; request data is `untrusted[str]`; limits, timeouts and graceful shutdown are built in (`tests/http_serve.rs`, `examples/v34_http_json_api.nc`). All four need `Net.Listen`.

### Changed
- The cross-language benchmark (`bench/cross_lang_bench.py`) now compares equal work. Go is no longer built without inlining, Go and C++ run the same `str_concat` as the others, Rust is also measured with overflow checks, Nomancry and C share one compiler and CPU target, and peak memory is each program's own. `str_search` replaces `str_len`, which compared a stored length with C's `strlen` scan; the `str_len` ratios published for v3.3.0 should not be used.
- Threads that work with `str` values no longer wait for one global lock. A program that splits and joins strings on four threads ran about 9 times faster in our test. Single-threaded speed is unchanged.
- PostgreSQL connections keep up to 64 statements prepared (`prepare=0` turns it off).
- `vec`, `map`, and structs, enums, `opt`, `res` and channels holding them may now be passed to `spawn` (both forms). Nothing is copied at the boundary; a write copies a buffer that is still shared (`tests/cross_thread_values.rs`).
- `E215_NON_SEND_SPAWN_ARG` now says which value may not cross, and why. It now also rejects a `fn` argument whose closure may have captured an iterator, a `dyn` value, a raw pointer or a `linear` value in a `vec` or `map`.
- Programs that do not call `rc_reuses()` no longer count in-place reuses. With several threads writing vectors, that shared counter took most of the run time.
- `pg_query` now refuses a host that is not in `[policy].allow_hosts`.

### Fixed
- `return` inside a `match` arm or `for` body no longer leaks the temporary values of the `match` or `for` head, as in `match pg_exec(db, sql, []) { Ok(_) => return 1, ... }`.
- A local variable named like a top-level function was compiled as that function, and the C did not build.
- `reactor_server_*` sockets had no timeouts, so as many silent clients as workers stopped the server, and large replies could be cut off.
- JSON text with an escaped U+0000 (`"a\u0000b"`) is no longer cut short at that point. A derived `_from_json` returns an error for such a value, `json_get_str` returns `None`, and such a key matches nothing.
- `json_is_valid` and derived `_from_json` now reject invalid UTF-8, as RFC 8259 requires.
- `json_escape`, `json_quote` and derived `_to_json` now write U+FFFD for each byte that is not valid UTF-8. Before, they passed it through and the result was not valid JSON.
- The build cache now takes `CC` and the `NC_*` build variables into account. Before, a build with `NC_CC_FLAGS` set, for example for TLS or a sanitizer, could return an older binary built without those flags.
- `let t = spawn x` for a variable, field or element now takes its own reference to the value.
- The result of a `spawn f(x)` statement is now released.
- `pre` clauses on trait methods are now checked. Before, they were accepted and ignored.
- A trait method called on a temporary, such as `make().total()`, no longer leaks the temporary (`tests/trait_methods.rs`).
- A trait method that returns a struct no longer fails to compile with gcc.
- Discarding the result of a program function call, such as `f()?`, no longer leaks a returned `vec`, `res` or struct value.
- Awaiting a task twice, through the handle or a copy of it, no longer reads freed memory or returns zero. The program stops with `NC CONCURRENCY FAILURE: task was already awaited` (exit `104`). The same applies after `async_timeout_task` and `async_race_2`.
- A task that could not be queued was dropped silently. It now runs on the thread that spawned it.
- Tasks that await their own subtasks no longer deadlock when they outnumber the 8 pool threads.
- A task that spawns while `main` is returning, and a runtime failure inside a task, no longer hang the program.
- `vec[Task[T]]` and structs with a `Task` field now compile.

## [3.3.1] - 2026-12-26

### Added
- Recursive data types. A `struct` or `enum` may refer to itself, directly or through other types, when every such cycle passes through `vec[...]` or `map[K, ...]` values, generic types included (`tests/recursive_types.rs`). Releasing a deep value does not use the call stack. `==`, `debug` and `to_json` on recursive types stop with `NC DEPTH FAILURE` (exit `108`) past 1000 levels (64 for JSON). `push`, `pop`, `set` and `remove` on a recursive value need a `let mut` variable that owns it (`E203_IMMUTABLE_ASSIGN`). The WebAssembly, WGSL and Cranelift backends do not support these types, and `nc prove` reports `UNSUPPORTED`. `E228_CYCLIC_TYPE` now says which cycles are rejected and why.
- `vec[T]` element mutation: `v[i] = x` (including `grid[r][c] = x`, `s.items[i] = x` and `v[i].field = x`), `v.swap(i, j)` and a stable `v.sort()` for integers, floats and `str` (`tests/vec_mutation.rs`).
- Compound assignment `+=`, `-=`, `*=`, `/=`, `%=` on variables, fields and elements, evaluating each index once.
- Top-level `const` and `pub const` (integers, floats, `bool`, `str`), evaluated at compile time. New diagnostic `E270_CONST_EVAL`.
- `if` as an expression: `let x = if a { 1 } else { 2 }`.
- `v.sort_by(before)`, `v.insert(i, x)`, `v.remove(i)` and the slice `v[a..b]` (`tests/everyday_syntax.rs`).
- `nc build --release --stack-trace` (also `run`) keeps the call stack in a release build.
- On a terminal, diagnostics show the source line with an ASCII marker under the problem, and `nc test` ends with a pass/fail bar. Piped output and `--ai` are unchanged. `NC_DISPLAY=rich|plain` overrides the choice and `NO_COLOR` turns colour off.

### Changed
- `map[K, V]` finds keys through a hash index instead of a scan. Iteration order is unchanged. `str` keys use SipHash-1-3 with a random seed per process.
- `--release` builds no longer record the `.nc` call stack, so traps print the error without `Stack trace:`. Exit codes are unchanged. Programs that call `backtrace_capture` or `backtrace_depth` keep it.

### Fixed
- Memory corruption when a `str` was shared with a task started by `let t = spawn f(s)`: reference counts were not atomic there (`tests/hash_map_and_threads.rs`).
- `nc keygen` and `nc attest` could fail when several processes used them for the first time at once.
- `let t = spawn f(x)` now rejects `vec`, `map` and other values that cannot cross threads with `E215_NON_SEND_SPAWN_ARG`, as the statement form already did.
- `v[i].push(x)`, `pop`, `set` and `remove` through an index on a `let mut` variable no longer change copies of the vector, and `v[i].field.push(x)` now compiles.
- Use-after-free when the result of `v.first()` or `v.last()` outlived the vector.
- `v.push(x)` and `m.set(k, x)` take their reference on `x` before copying a shared buffer.
- Out-of-bounds read: a bounds check was dropped after `i < v.len()` even when `v` had since shrunk (for example `v.pop()` inside another expression or a loop body) or an inner binding shadowed `v`.
- Closure parameters that the body does not use no longer make the generated C warn.
- Use-after-free when the body of a `for x in v` or `for (k, v) in m` loop reassigned or changed the collection. The loop now holds its own reference and visits the elements the collection had when it started.

## [3.3.0] - 2026-12-26

### Wave 16-17 Production Parity Highlights (PRs #192-#200)
- **First-Class `extern "C"` C FFI Interop (PR #197)**: `extern "C"` blocks, `pub extern "C" fn`, nominal `opaque type`, `#[repr(C)]`, `#[link(...)]`, variadics, typed pointers (`Ptr[T]`, `MutPtr[T]`, `c_str`), `uses [FFI("<lib>")]` capability enforcement, `nc bindgen` v2, and pure-Nomancry packages (`nc_ffi`, `nc_zlib`, `nc_sqlite3`, `nc_libsodium`) benchmarking `0.92xâ€“0.97x` native C99.
- **Async I/O C10K+ Reactor, Live HTTP/2 & TLS 1.3 (PR #194, #195, #196)**: Non-blocking `epoll`/`kqueue`/`WSAPoll` reactor (`56 B`/conn, O(1) hashed timer wheel, `219,555.8 req/s` under 10K idle sockets), Live HTTP/2 server, Live OpenSSL 3 TLS 1.3 termination (`81,603.3 req/s`, ALPN/SNI/mTLS/hot cert reload), Realtime WS/SSE hub, zero-drop graceful shutdown, and zero-leak live soak + fault-injection verification (`tests/soak_fault_injection_test.py`).
- **Developer Experience, DAP & Pure-Rust WASM/WASI (PR #193)**: `nc fmt`, `nc doc` (offline HTML/MD/JSON), `nc bench` (Welch's t-test & baseline regression), Pure-Rust DAP 1.65 debugger (`nc dap` + VS Code F5 + GDB/LLDB Pretty Printers v2), Pure-Rust WebAssembly 1.0 backend (`--target wasm32-wasi|wasm32-browser`), and offline in-browser WASM Playground.
- **Ecosystem, Multi-Package Workspaces & Cross-Compilation (PR #192, #198)**: `nc targets` (9 aliases) + Managed Zig `0.13.0` auto-bootstrapper, `nc build --workspace` (completing `check`/`test`/`build --workspace`), 6 ML-DSA-65 signed core packages (`nc_sql_migrate`, `nc_sql_query`, `nc_oauth2_oidc`, `nc_otel_otlp`, `nc_protobuf`, `nc_grpc`), and 5-workload cross-language parity (`str_len` `0.69x` Rust / `0.12x` C99, `str_concat` `0.95x` Rust, `collatz` `1.02x` C99).
- **Crypto Audit Hardening (PR #198)**: Upgraded default password KDF `NC_ARGON2_DEFAULT_ALG` to RFC 9106 / OWASP `NC_ARGON2_ID` (54/54 KAT assertions under strict C99 & ASan+UBSan) and added `docs/CRYPTO_AUDIT_PACKAGE.md`.
- **Cross-OS CI Maintenance (PR #199, #200)**: Migrated retired `macos-14` runners to `macos-15` and fixed `dsymutil` object retention for macOS ARM64 DWARF verification.

### Added
- Channel timeout and cancellation-aware operations (`chan_send_timeout`, `chan_recv_timeout`, `chan_send_cancel`, `chan_recv_cancel`) with type-checked `i64` timeout/cancel handles across Linux, macOS, and Windows (`tests/async_channels.rs`).
- Loop invariants now support multiple clauses per loop (`invariant A invariant B` or comma-separated), and `nc prove` emits inductive SMT-LIB2 obligations (`base_case`, `inductive_step`, `exit_condition`) for `for` range loops (`a..b` / `a..=b`) in addition to `while` loops (`tests/prove_for_range.rs`).
- Web backend packages: `packages/sse` (RFC-compatible SSE formatter/parser with limits and header-injection rejection, 10/10 tests), `packages/multipart` (zero-capability multipart/form-data parser with boundary validation, limits, and traversal rejection, 7/7 tests), and `packages/session_manage` (HMAC-signed session tokens, expiry/skew checks, rotation, CSPRNG session IDs, and hardened `__Host-` cookie helpers, 7/7 tests).
- Seeded `prop_*` property tests in `nc test` (`--seeds N`, default 64) and deterministic `isr1_` replay tokens (`--seed` accepts decimal, `0x` hex, or a replay token) shared with `nc fuzz`; failures shrink to a minimal counterexample, `nc fuzz --ai` reports its replay seed, and the `nc test`/`nc_fuzz` MCP tools accept `seed` (and `nc_test` accepts `seeds`).
- `nc attest <file.nc>` emits a deterministic `nc.attest/v1` document recording the source SHA-256, compiler version, capabilities, `ffi_scopes`, and counts of functions, contracts, properties, invariants, secret boundaries and `declassify` sites; `--key <file>` (or `NC_SIGNING_KEY`) appends an ML-DSA-65 signature, `--out <file>` writes the document, and `--ai` prints JSON. `nc attest --verify <file.attest> [<file.nc>] [--allow-unsigned]` verifies the schema, signature, and optional source digest, and MCP exposes `nc_attest`.
- `for .. in` loops (`01b759b`, `tests/for_in_ergonomics.rs`): exclusive (`a..b`) and inclusive (`a..=b`) `i64` ranges (with overflow-safe `i64::MAX..=i64::MAX`), `for (k, v) in map` / `for k in map` iteration, and `for b in bytes[N]` byte iteration, all supporting `break` and `continue`.
- `f"..."` string interpolation (`0378d4a`, `tests/fstring_interpolation.rs`): supports `{expr}` interpolation for `str`, `i64`, `u8`, `u32`, `u64`, `f32`, `f64`, and `bool`, literal `{{`/`}}` brace escapes, and nested quotes/`f"..."` strings; rejects `secret[T]` with `E216_SECRET_LEAK`, unsupported types (including `untrusted[T]`) with `E202_TYPE_MISMATCH`, and non-literal `f"..."` in `#[no_heap]` with `E262_NO_HEAP_VIOLATION`.
- Expanded `#[derive(Json)]` (`5965cd1`, `tests/derive_json.rs`): supports `enum` declarations (unit variants as JSON strings and single-payload variants as single-key objects), unsigned integers (`u8`, `u32`, `u64`) with strict range/token checks, `f32`, `opt[T]`, `vec[T]`, and `map[str, V]` fields.
- `examples/v33_ergonomics_serde.nc`: showcase combining `for .. in`, `f"..."` interpolation, and expanded `#[derive(Json)]`.
- Packages `jsonrpc`, `yaml`, `md` and `diff`. None needs a capability.
- `examples/agent_tools`: a tool server that does no damage when an agent obeys a poisoned document.

### Fixed
- `nc fmt` removed parentheses that change the meaning of an expression, such as `a && (b || c)` and `x - (y - z)`. Contract messages and `nc doc` had the same problem.
- `nc fmt` silently deleted comments, closure bodies, traits and impls. It now leaves such a file unchanged and exits with 1. The MCP tool `nc_fmt` returns an error, and the language server returns no edits.
- `nc test` printed `failed=0` when a test stopped the whole process. It now reports that test as failed and counts the tests that did not run.
- Linux CI discovers unreferenced `tests/` C, `.nc`, Python, and MJS tests, runs them with strict C99 plus ASan/UBSan where applicable, and fails when a test file has no execution rule.

Post-`v3.2.0` changes on `main` (`c738dd4..f13342a`, PRs #146-#166):

### Waves G-S (PRs #154-#166)
- **Wave S (PR #166, `f13342a`)**: fixed generic struct `#[derive(Json)]` ordering bug (`tests/derive_json.rs` 10/10, 0 ignored), added `nc_jwt_verify_hs256` (`tests/test_jwt_hs256.c` 26/26 ASan+UBSan), verified Ed25519 JWT on vendored `monocypher` (`tests/test_jwt_ed25519.c` 17/17 ASan+UBSan), added `NC_HTTP_MAX_HEADERS` + `nc_http_has_cl_te_conflict` (`tests/test_http_cl_te.c`), added thread-safe `nc_cancel_token` (`tests/test_cancel_token.c`), added `tests/test_reactor_mod.c` (31/31), wired Wave R C99 tests into CI, recorded `docs/audits/phase_d13_wave_r_bench.md`, and updated `SPEC.md` and `ROADMAP.md`.
- **Wave R (PR #165, `e59fa2f`)**: added `MSG_NOSIGNAL` in reactor send helpers, RFC 2104 `nc_hmac_sha256` (5/5 RFC 4231), strict unpadded RFC 4648 `nc_base64url_{encode,decode}`, `nc_reactor_mod`, `nc_mono_ms`/`nc_deadline_expired`, `tests/derive_json.rs` (9/9 + 1 ignored generic bug), `tests/test_derive_json_fuzz.c` (173/173, 1,000 PRNG inputs), `NC_DEFINE_OPT_RC`/`NC_DEFINE_RES_RC` emit, `v32_rest_api.c` dead-section cut (-1,200 lines / -17.4% bytes), and single-pass `nc update --fail-on-escalation`.
- **Wave Q (PR #164, `87aa647`)**: shipped `#[derive(Json)]` MVP E2E (`src/checker.rs` + `src/codegen_c.rs`, 0 warnings), fixed `nc update --fail-on-escalation` lockfile safety (`tests/pkg_ux_cli.rs` 7/7), added opt-in `NC_DEFINE_OPT_RC`/`NC_DEFINE_RES_RC` macros, added fast CI lint guards (~0.026s), added `packaging/homebrew/` starter, and saved JWT/HTTP2/concurrency/`v32`-bloat audit plans.
- **Wave P (PR #163, `cdd0c84`)**: added `ItemAttrs` + `StructDecl::derives` in `src/ast.rs`/`src/parser.rs`, added `tests/pkg_ux_cli.rs` (7/7), fixed `src/prove.rs` unbound-var fallback, added Windows zip support to `install.sh` and `setup-nc`, recorded `docs/audits/phase_d13_wave_o_bench.md` (`str_heavy` -41.3%), upgraded `editors/vscode/` grammar/config, and synced `AGENTS.md`, `STABILITY.md`, `CHANGELOG.md`, and `ROADMAP.md`.
- **Wave O (PR #162, `628b1b5`)**: wired `add`/`update`/`remove` CLI (0 warnings), lockfile tests (8/8), OS-aware FFI `verify.sh`, CI reactor step, `prove` `eval_block_return` if-merge, `README.md` `v3.2.0` sync, tree-sitter / `setup-nc` starters, and rt-cache & JSON-derive specs.
- **Wave N (PR #161, `ef4b624`)**: HTTP fuzz 101/101 + CI, relock `kv_wal` (40/40 SBOM), manifest/lockfile pkg-UX foundation, dev `-O1`, `prove` if-merge, `STABILITY.md`, `install.sh`, and cross-OS CI audit.
- **Wave M (PR #160, `2f4ea86`)**: fixed 9 HTTP/JSON bugs + `%25` double-encoding, gated stdlib wrappers (-56% C size), wired `password_policy`, `prove` axioms, SBOM tree-hash, `SPEC.md` cleanup, and CI updates.
- **Wave L (PR #159, `1380440`)**: `policy_new` rename, `sbom_manifest` kit wiring, CI Wave K, `SPEC.md` error codes, strbuf fuzz, `gen_sbom`, and Phase C/D audits.
- **Wave K (PR #158, `9c3b5a6`)**: renamed `ValidationResult`, CI Wave J, 7 AppSec 0-cap packages, and `appsec_pipeline_kit`.
- **Wave J (PR #157, `a59a1ea`)**: `E263` loader tests, CI Wave I, 7 AppSec 0-cap packages, and `defense_in_depth_kit`.
- **Wave I (PR #156, `ae37681`)**: added `E263_SYMBOL_CONFLICT` diagnostic in `src/loader.rs` (preserving diamond deduplication), updated `.github/workflows/ci.yml` for Wave H packages and `examples/http_conditional_kit`, added 7 pure 0-cap packages (`oauth_scope`, `audit_event`, `ip_cidr`, `url_ssrf_guard`, `json_patch_guard`, `graphql_guard`, `sbom_manifest`), and `examples/zero_trust_edge_kit`.
- **Wave H (PR #155, `e52ba01`)**: fixed `NC_NOOP_RC` use-after-free for `vec[Struct]` and `map[K,V]` with `str`/RC fields in `src/codegen_c.rs`, updated CI for Wave G and `examples/api_web_edge_kit`, renamed colliding `ParseResult` structs (`EtagParseResult`, `CacheControlParseResult`, `RangeParseResult`), added 7 pure 0-cap packages (`http_date`, `csrf_policy`, `circuit_breaker`, `structured_log`, `http_forwarded`, `mime_sniff`, `tenant_isolation`), and `examples/http_conditional_kit`.
- **Wave G (PR #154, `78806b1`)**: fixed all 7 semantic edge cases in `nc_raw_json_get` (`test_json_get_fuzz` 2055/2055 pass, 0 findings), fixed C99 codegen ordering for structs containing `vec[T]` fields (renamed `CodegenC` -> `CGen`), updated CI for Wave F, `security_gateway_kit`, and `test_json_get_fuzz` (ASan+UBSan), added 6 pure 0-cap packages (`http_etag`, `content_negotiation`, `http_cache_control`, `jwt_policy`, `http_range`, `health_probe`), and `examples/api_web_edge_kit`.

### Phases A-F & Post-Tag Ecosystem/CI (PRs #146-#153)
- **Phase F (PR #153, `97a172d`)**: wired fused JSON helpers (`json_raw_field_{raw,str,i64,bool}`, `json_raw_object_{1,2,3}`) and `strbuf` JSON helpers (`strbuf_{reset,reserve,push_i64,push_json_str,finish_own}`) into checker, `codegen_c`, `no_heap`, and `json_codec`; wired pure `i64` two-branch `nc_i64_select` into `Stmt::If` codegen; added `bench/http_baselines/nc_server_reactor_v2.nc` (8,785 req/s keep-alive, 140 KiB RSS) and `REACTOR_V2_REPORT.md`; added `tests/test_json_get_fuzz.c` (ASan+UBSan, 2,048/2,048 pass); added 4 pure 0-cap packages (`url_query`, `cookie_policy`, `pagination`, `retry_budget`) and `examples/security_gateway_kit`.
- **Phase E (PR #152, `1345cfb`)**: JSON `strbuf` 1.00x C99 parity, nested `json_get` fix, keep-alive 9,178 rps, reactor status API, `i64_select`, and 4 security packages.
- **Phase D (PR #151, `ee96a77`)**: JSON 3.81x/7.3x-RSS fast path, `arena_reset` TLS fix, reactor 6,051 rps, HTTP keep-alive, and 4 Phase B packages.
- **Phase A (PR #150, `fba37a8`)**: `str_len` 2.79x, codegen toposort, 9 pure DB/Redis packages, hardened SQLite/PG shims, and HTTP bench.
- **Roadmap (PR #149, `9668a3f`)**: added 20-item post-`v3.2.0` main-product readiness roadmap (`ROADMAP.md`).
- **Cap-diff & CI (PR #148, `6036b92`)**: added `--old-record`/`--new-record` support to `nc cap-diff` and live Postgres/SQLite CI job.
- **HTTP client & CI (PR #147, `a667fd0`)**: added pure `http_client` package, loop invariant proof fixture, and full backend CI.
- **Ecosystem (PR #146, `0168c0c`)**: added `env_config`, `openapi`, `api_service_kit` (Docker/Caddy), and WinGet `3.2.0` manifests (`packaging/winget/3.2.0/`).

## [v3.2.0] - 2026-12-23

Tag `v3.2.0` @ `c738dd4` (shallow clone; commits prior to `f7663be` are not present in this repository's git history).

### Changed
- **Release bump (PR #145, `c738dd4`)**: bumped Nomancry crate (`Cargo.toml`, `Cargo.lock`) and VS Code extension (`editors/vscode/package.json`, `editors/vscode/package-lock.json`) to `3.2.0`; added `invariant` syntax highlighting in `editors/vscode/syntaxes/nc.tmLanguage.json`.
- **Included base commit (PR #144, `f7663be`, grafted)**: fast `str_len` + pre-seeded `range_opt`, `obs_log` & `db_migrate` packages, and `cap-diff` CLI.

## [v3.1.2]
- _Release date and commit history not available in this shallow clone (no `v3.1.2` tag; commits prior to `f7663be` are omitted)._ WinGet manifests exist under `packaging/winget/3.1.2/`.

## [v3.1.1]
- _Release date and commit history not available in this shallow clone (no `v3.1.1` tag; commits prior to `f7663be` are omitted)._ Referenced by `bench/results_v311.json`.

## [v3.1.0]
- _Release date and commit history not available in this shallow clone (no `v3.1.0` tag; commits prior to `f7663be` are omitted)._

## [v3.0.0]
- _Release date and commit history not available in this shallow clone (no `v3.0.0` tag; commits prior to `f7663be` are omitted)._ WinGet manifests exist under `packaging/winget/3.0.0/`; `ROADMAP.md` records baseline `v3.0.0` @ `fb228c4`.

## [v2.8.0] - 2026-12-23

### Added (Wave 2, PR #111, `68204bb`)
- **Signed package revocation (`nc yank`)**: ML-DSA-65 signed, immutable sibling `<version>.yank` records bound to `record_sha256` and the original schema-2+ publisher key (`src/publish.rs`, `src/registry.rs`, `src/lockfile.rs`, `src/resolver.rs`).
- **Yanked lockfile warnings (`W252_PKG_YANKED`)**: `nc audit` detects yanked dependencies in `nc.lock` and emits SARIF `"level":"warning"` diagnostics (`src/audit.rs`).
- **Cache garbage collection (`nc cache gc`)**: `--max-mb`, `--max-age-days`, `--dry-run`, `--manifest` with atomic `.gc.lock`, `.use-<pid>` lease markers, `.atime/` tracking, `*.isr_hash` sidecar protection, deterministic `(last_used_secs, fingerprint)` eviction, and stale marker reaping (`src/cache.rs`).
- **Backend routing (`nc run --backend <auto|cranelift|c99>`)**: routes runs through `nc-cranelift` when available with C99 fallback/enforcement and checks for C99-only flags (`--hardened`, `--target`, `--record`).
- **Target matrix builds (`nc build --targets <a,b,c>`)**: builds multiple target triples and writes `SHA256SUMS` atomically (`src/main.rs`).
- **Stdlib encoders & route params**: `csv_encode_field`, `csv_encode_row`, `toml_encode_kv`, and `http_route_param` (`src/checker.rs`, `src/codegen_c.rs`, `runtime/nc_rt.h`).

### Security & Hardening (Wave 2, PR #111, `68204bb`)
- Added `nc_path_has_parent_segment`, `nc_http_path_has_traversal` (including percent-encoded traversal checks), strict UTF-8 decoding for route parameters, `NC_HWKEY_STRICT_HW`, and overflow-checked `nc_str_format_i64` in `runtime/nc_rt.h`.

### Added & Fixed (PR #109, `493105b`)
- **Hardened C99 builds (`--hardened`)**: target/compiler-aware PIE, Full RELRO, NX stack, stack canary, `_FORTIFY_SOURCE=3` (`=2` fallback), CET/BTI, `-fzero-call-used-regs=used-gpr`, and opt-in Clang CFI (`NC_ENABLE_CFI=1`), preserving `check_native_min_cc` (`E255_NATIVE_CC_UNSUPPORTED`).
- **Hybrid PQC signatures**: `Ed25519 + ML-DSA-65` (`runtime/nc_hybrid_sig.h`, `runtime/nc_hybrid_sig_core.h`, `tests/hybrid_sig.rs`).
- **Unix `hwkey` probes**: `macos_keychain`, `tpm2_tss2`, and `secret_tool` probes with thread-local error buffers and fail-closed `E245_HWKEY_BACKEND_UNAVAILABLE`.
- **Deception runtime**: SHA-256 PoW (`nc_deception_pow_*`) and bounded tarpit helper; GCC 15 `-Werror=unterminated-string-initialization` fix for `nc-pow-v1` tag.
- **FFI, TCC & YDIR v1**: scoped `FFI("<id>")` capability, `src/native_spec.rs` (`E254_INVALID_NATIVE_SPEC`), `CompilerKind::Tcc` (`src/cc.rs`), `src/codegen_ydir.rs`, and standalone `tools/nc-cranelift/` with direct YDIR v1 evaluator (`--run`).
- **Language & compiler**: `\xNN` ASCII hex escapes (`E101_LEX_ERROR`), `continue`/`break` (`E252`/`E253`), arbitrary-depth RC-safe `Stmt::FieldAssign`, integer literal `match` patterns, `--debug` `#line` directives, and SIMD/string-replace optimizations.
- **Perceus RC & memory safety**: struct RC helpers (`nc_struct_<Name>_inc/_dec`), Group-2 `nc_rt.h` leak fixes, `nc_str_own` wrappers at Nomancry-facing boundaries, immortal static string RC elision, struct field collection handle write-back, and releasing owned temp `str` args in `print()`.
- **CLI/UX**: reject unknown flags in `emit-c` and top-level, clearer struct comma diagnostic, `vec.at` hint, and octal-escaping control bytes in `c_escape`.

## [v2.7.0]
- Earlier release history (v2.7.0 and prior) is available in git history.
