<p align="center">
  <img src="docs/assets/logo.jpg" width="140" alt="Nomancry logo" style="border-radius: 18px;">
</p>

<p align="center">
  <b>A systems language where every function declares what it can touch.</b>
</p>

<p align="center">
  <a href="https://nomancry-inprod.github.io/nomancry/playground">Try it in your browser</a> ·
  <a href="#get-started">Get started</a> ·
  <a href="https://nomancry-inprod.github.io/nomancry/">Docs</a> ·
  <a href="https://nomancry-inprod.github.io/nomancry/th/">ภาษาไทย</a> ·
  <a href="https://nomancry-inprod.github.io/nomancry/zh/">中文</a>
</p>

> [!WARNING]
> **NC's cryptography has not been independently audited.** Read [Known limits](#known-limits) before you use it for anything sensitive.

NC is built for code that AI agents write and people review. It compiles to C99 and runs on Linux, macOS and Windows. The compiler is written in Rust with no external crates.

- **Visible side effects.** A function that reads files, uses the network or starts a process must say so in its signature. The compiler rejects it otherwise.
- **Tainted AI output.** Model replies have the type `untrusted[str]`. They can't reach a shell command or a file path until your code explicitly trusts them.
- **Contracts that find bugs.** Write `pre` and `post` conditions, and `nc fuzz` searches for inputs that break them.
- **Short reviews.** `nc audit --diff` lists the permissions a change adds, and can stop CI until a person approves them.
- **Made for agents.** Errors are available as JSON with a suggested fix, and an MCP server is built in.

> [!TIP]
> **Using an AI coding agent?** Point it to [`nomancry-inprod/ncp-skills`](https://github.com/nomancry-inprod/ncp-skills) (`SKILL.md` guides and [`llms.txt`](https://github.com/nomancry-inprod/ncp-skills/blob/main/llms.txt)) for writing, auditing, and shipping NC code. For working on the compiler itself, read [AGENTS.md](AGENTS.md).

## Get started

**1. Install NC.**

Linux and macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/nomancry-inprod/setup-nc/main/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://raw.githubusercontent.com/nomancry-inprod/setup-nc/main/install.ps1 | iex
```

Both scripts check the download against its published SHA-256 checksum. On Linux and macOS, NC goes in `~/.local/bin`; add that to your `PATH` if it isn't there.

**2. Have a C compiler.** `run`, `build`, `test` and `fuzz` need one: Clang, GCC, MSVC or [Zig](https://ziglang.org/download/). Set `CC` to choose. `check`, `audit` and `fmt` work without one.

**3. Create and run a project.**

```sh
nc init my_app
cd my_app
nc run
```

It prints `hello from my_app`.

<details>
<summary>Other ways to install</summary>

- **Homebrew, on macOS and Linux:** `brew install nomancry-inprod/tap/nc`
- **Scoop, on Windows:** `scoop bucket add nomancry-inprod https://github.com/nomancry-inprod/scoop-bucket`, then `scoop install nc`
- **Prebuilt binaries:** [GitHub Releases](https://github.com/nomancry-inprod/nomancry/releases/latest) has Linux and macOS builds for x86-64 and arm64, and Windows for x86-64.
- **From source, with Cargo:** `cargo install --locked --git https://github.com/nomancry-inprod/nomancry --tag v4.4.0 nc`
- **GitHub Actions:** `uses: nomancry-inprod/setup-nc@2e74ff0d5298aa0c33d4b4d3bab0555cb6389bef`. The [action's](https://github.com/nomancry-inprod/setup-nc) `v1` tag is out of date and can't install NC 3.6.0.
- **VS Code:** download the `.vsix` from [Releases](https://github.com/nomancry-inprod/nomancry/releases/latest). See the [extension guide](editors/vscode/README.md).

</details>

## Examples

Save each example in an empty folder under the file name shown. The first three are wrong on purpose, to show what NC catches.

### Catch a hidden side effect

`load_config` reads a file but doesn't declare it. Save this as `config.nc`:

```nc
mod config

fn load_config() -> str {
    match fs_read("config.txt") {
        Ok(text) => return text,
        Err(e) => return e,
    }
}

pub fn main()
    uses [IO]
{
    print(load_config())
}
```

```console
$ nc check config.nc
[E204_MISSING_CAPABILITY] config.nc:4:11: call to 'fs_read' requires capability 'FS.Read'
  hint: add 'FS.Read' to caller signature: uses [FS.Read]
```

Capabilities can be narrower, such as `FS.Read("./public/*")` or `Net.Https("api.example.com")`.

### Find a bug the test missed

The test passes, but `page_count` rounds down when the last page is partly full. Save this as `pages.nc`:

```nc
mod pages

pub fn page_count(rows: i64) -> i64
    pre  rows >= 0 && rows <= 1000000
    post (pages) => pages * 25 >= rows
{
    return rows / 25
}

fn test_full_pages() -> bool {
    return page_count(50) == 2
}
```

```console
$ nc test pages.nc
  [PASS] test_full_pages
TEST: total=1, passed=1, failed=0

$ nc fuzz pages.nc
FUZZ: targets=1, passed=1, skipped_pre=0, failed=1
  [FAIL] page_count(rows=1) violated post-contract 'pages * 25 >= rows' (line 5)
```

Change the body to `return (rows + 24) / 25` and `nc fuzz` passes.

### Keep model output away from the shell

This function runs whatever the model replies. Save it as `agent.nc`. Checking it doesn't call a model.

```nc
mod agent

pub fn run_suggestion(prompt: str) -> res[str, str]
    uses [AI.Infer("llama3"), Proc]
{
    let reply: untrusted[str] = ai_infer("llama3", prompt)?
    return proc_run(reply)
}
```

```console
$ nc check agent.nc
[E223_UNTRUSTED_SINK] agent.nc:7:21: cannot pass untrusted value of type untrusted[str] to privileged sink 'proc_run' without validation
  hint: validate the input with a contracted helper and unwrap via trust(...)
[E247_CAPABILITY_RATCHET] agent.nc:7:12: capability ratchet: 'proc_run' cannot be invoked after AI.Infer in the same function without 'Human.Approve'
  hint: add 'Human.Approve' to uses [...] and gate the mutation with human_approve(...), or isolate the side effect in a pure/approved boundary
```

### Review what a change is allowed to do

Save this as `old.nc`:

```nc
mod report

pub fn save(path: str, text: str) -> res[i64, str]
    uses [FS.Write]
{
    return fs_write(path, text)
}
```

Copy it to `new.nc` and change the `uses` line to `uses [FS.Write, Net.Https("example.com")]`. Then compare the two:

```console
$ nc audit --diff old.nc new.nc
AUDIT DIFF report -> report (risks: 2, total changes: 2)
  [RISK] CAPABILITY_ADDED (report): module gained capability 'Net.Https("example.com")'
  [RISK] FN_CAPABILITY_ADDED (save): function gained capability 'Net.Https("example.com")'
```

In CI, add `--autonomy-gate`. It exits with 0 if the change adds no capabilities and weakens no contracts, and 2 if a person should look.

More programs are in [`ncp-examples`](https://github.com/nomancry-inprod/ncp-examples), including [agent tools that stay harmless when the agent is fooled](https://github.com/nomancry-inprod/ncp-examples/blob/main/agent_tools/README.md), an [MCP firewall](https://github.com/nomancry-inprod/ncp-examples/blob/main/mcp_firewall/README.md), an [API service](https://github.com/nomancry-inprod/ncp-examples/blob/main/api_service_kit/README.md), a [production service template](https://github.com/nomancry-inprod/ncp-examples/blob/main/production_service/README.md), and a [backend with login, PostgreSQL, and OpenAPI contract verification](https://github.com/nomancry-inprod/ncp-examples/tree/main/backend_api), [measured against Go and Rust](https://github.com/nomancry-inprod/ncp-benchmark/blob/main/legacy-from-nc/backend_api/README.md). For a React + TypeScript + WASM starter, see [`nc-tasks-app`](https://github.com/nomancry-inprod/nc-tasks-app).

## Use it with an AI agent

Give your agent the [NC skill](.agents/skills/nc/SKILL.md), or connect the MCP server:

```json
{
  "mcpServers": {
    "nc": { "command": "nc", "args": ["mcp"] }
  }
}
```

`nc check --ai` and `nc test --ai` print JSON. `nc context <file> <function>` prints only the signatures and contracts an agent needs to work on one function. `nc attest <file.nc>` records the source SHA-256, capability surface, contracts, properties and secret-boundary metrics in a deterministic `nc.attest/v1` document; pass `--key <file>` to sign it with ML-DSA-65 and `nc attest --verify <file.attest> <file.nc>` to verify both the signature and the source digest.

## Commands

| Command | What it does |
|---|---|
| `nc init` | Create a project |
| `nc make` | Generate a model, typed-route controller, or SQL migration |
| `nc dev`, `nc db` | Rebuild and rerun a project on changes, or manage SQL migrations |
| `nc check` | Check types, capabilities, taint and policy |
| `nc run`, `nc build` | Run a program, or build a native binary |
| `nc test`, `nc fuzz` | Run `test_*` unit tests and seeded `prop_*` property tests, or search for inputs that break contracts; failures shrink and report an `isr1_` replay seed (`--seed`) |
| `nc prove` | Try to prove contracts for all inputs (needs [Z3](https://github.com/Z3Prover/z3)) |
| `nc audit` | Summarize capabilities and contracts, compare versions or export SARIF |
| `nc attest` | Emit a deterministic, optionally ML-DSA-65-signed attestation of source digest, capabilities, contracts and secret boundaries (`--verify` checks it) |
| `nc fmt` | Format code, keeping comments, closures, traits, impls and attributes |
| `nc lock`, `nc fetch` | Pin dependencies, or restore them |
| `nc run --record`, `nc replay` | Record a run, then replay it offline |
| `nc emit-c` | Print the generated C |
| `nc mcp`, `nc lsp` | Start the MCP server or the language server |

Run `nc --help` for all commands and options.

On a terminal, errors also show the source line:

```text
[E203_IMMUTABLE_ASSIGN] main.nc:7:6: cannot assign to an element of immutable variable 'v'
   |
 7 |     v[0] = 9
   |      ^
  hint: declare with 'let mut v = ...'
```

Piped output leaves the excerpt out. Set `NC_DISPLAY=rich` or `plain` to choose yourself, and `NO_COLOR=1` to turn colour off.

## Libraries

The 15 embedded built-in stdlib modules live in [`packages/`](packages/) (`cli_args`, `cors_policy`, `env_config`, `health_probe`, `http_problem`, `http_router`, `http_security_headers`, `http_server`, `idempotency_store`, `json_codec`, `nc_reflex`, `obs_log`, `openapi`, `pagination`, `rate_limit`). The other **103 standalone ecosystem packages** live in [`nomancry-inprod/ncp-packages`](https://github.com/nomancry-inprod/ncp-packages). Most need no capabilities: they parse, check or build values, and your program does the I/O.

| Area | Packages |
|---|---|
| HTTP | [`http_router`](packages/http_router/), [`http_client`](packages/http_client/), [`http_guard`](packages/http_guard/), [`http_problem`](packages/http_problem/), [`content_negotiation`](packages/content_negotiation/), [`cookie_policy`](packages/cookie_policy/), [`url_query`](packages/url_query/), [`openapi`](packages/openapi/), [`sse`](packages/sse/), [`multipart`](packages/multipart/), [`session_manage`](packages/session_manage/) |
| Databases | [`ffi_sqlite`](packages/ffi_sqlite/), [`ffi_postgres`](packages/ffi_postgres/), [`sql_builder`](packages/sql_builder/), [`db_pool`](packages/db_pool/), [`db_tx`](packages/db_tx/), [`db_migrate`](packages/db_migrate/), [`redis_client`](packages/redis_client/), [`redis_cache`](packages/redis_cache/) |
| Agent tools and text | [`jsonrpc`](packages/jsonrpc/), [`yaml`](packages/yaml/), [`md`](packages/md/), [`diff`](packages/diff/) |
| Data and configuration | [`json_codec`](packages/json_codec/), [`json_snapshot`](packages/json_snapshot/), [`env_config`](packages/env_config/), [`pagination`](packages/pagination/), [`feature_flags`](packages/feature_flags/) |
| Sign-in and access | [`jwt_policy`](packages/jwt_policy/), [`auth_claims`](packages/auth_claims/), [`oauth_scope`](packages/oauth_scope/), [`api_key_policy`](packages/api_key_policy/), [`password_policy`](packages/password_policy/), [`csrf_policy`](packages/csrf_policy/), [`tenant_isolation`](packages/tenant_isolation/) |
| Safety checks | [`url_ssrf_guard`](packages/url_ssrf_guard/), [`path_traversal_guard`](packages/path_traversal_guard/), [`sql_guard`](packages/sql_guard/), [`graphql_guard`](packages/graphql_guard/), [`cors_policy`](packages/cors_policy/), [`csp_headers`](packages/csp_headers/), [`log_redaction`](packages/log_redaction/) |
| Reliability | [`rate_limit`](packages/rate_limit/), [`circuit_breaker`](packages/circuit_breaker/), [`retry_budget`](packages/retry_budget/), [`idempotency_store`](packages/idempotency_store/), [`health_probe`](packages/health_probe/) |
| Logs and tracing | [`structured_log`](packages/structured_log/), [`obs_log`](packages/obs_log/), [`audit_event`](packages/audit_event/), [`otel_trace`](packages/otel_trace/) |
| C FFI & Native | [`nc_ffi`](packages/nc_ffi/), [`nc_zlib`](packages/nc_zlib/), [`nc_sqlite3`](packages/nc_sqlite3/), [`nc_libsodium`](packages/nc_libsodium/) |
| Networking & RPC | [`nc_net_server`](packages/nc_net_server/), [`nc_h2_tls`](packages/nc_h2_tls/), [`nc_protobuf`](packages/nc_protobuf/), [`nc_grpc`](packages/nc_grpc/) |
| Cloud & SQL | [`nc_sql_migrate`](packages/nc_sql_migrate/), [`nc_sql_query`](packages/nc_sql_query/), [`nc_oauth2_oidc`](packages/nc_oauth2_oidc/), [`nc_otel_otlp`](packages/nc_otel_otlp/) |

The SQLite and PostgreSQL packages call the native C libraries. To publish your own package, see the [registry guide](registry/README.md).

## Known limits

- **Cryptography:** no independent third-party audit covers NC's cryptography yet and NC is not FIPS validated. `runtime/nc_crypto_audited.h` routes BLAKE2b (RFC 7693), XChaCha20-Poly1305 AEAD, and Argon2id (RFC 9106) through pinned [Monocypher 4.0.2](runtime/vendor/README.md) (with optional libsodium Argon2id); ML-KEM-768, ML-DSA-65, and X25519 come from pinned upstream sources. Use `crypto_argon2id` for passwords (`crypto_kdf` is for non-password key derivation only). See the [Cryptography Audit Package](docs/CRYPTO_AUDIT_PACKAGE.md).
- **Compile-time capabilities vs OS sandbox:** capability checks apply to NC code; C code called through `FFI` and child processes started through `Proc` inherit process privileges unless you build with `--os-sandbox` / `--os-sandbox-strict` (Linux `seccomp-bpf` + Landlock, macOS Seatbelt, Windows Job Object). See [OS Sandbox](docs/OS_SANDBOX.md).
- **`trust(...)` vs Validated Types:** `trust(...)` still bypasses taint checking on arbitrary values without compiler verification, so prefer validated numeric types (`type UserId = i64 where self > 0` with `UserId.parse(raw_id)?` or `UserId.new(x)?`) to discharge `untrusted[T]` at parse/check time without calling `trust(...)`.
- **Fuzzing vs formal verification:** a clean `nc fuzz` finds no counterexample within its budget rather than proving absence of bugs; use `nc prove` (interval / Z3 SMT prover) for `pre`/`post` proofs and `nc verify` for bounded state-space checking.
- **Package & backend stability:** 115 of 118 packages (100% of pure-`.nc` packages) are `stable` in [STABILITY.md](STABILITY.md); the 3 external C-FFI wrappers (`ffi_zstd`, `nc_libsodium`, `nc_sqlite3`), protocol surfaces, and the WGSL/Cranelift backends remain `experimental`.

## Performance

The [cross-language benchmark](https://github.com/nomancry-inprod/ncp-benchmark/blob/main/legacy-from-nc/CROSS_LANG.md) compares version 4.0.0 with C, C++, Go and Rust on one Windows laptop at `-O2`. NC always checks integer overflow, so Rust appears with and without that check. The numbers are NC time divided by the other language's time; below 1.00x, NC was faster.

| Workload | C99 | Rust | Rust, overflow checks | Go | C++ |
| --- | ---: | ---: | ---: | ---: | ---: |
| Integer loop (`collatz`) | 1.31x | 1.29x | 0.71x | 0.85x | 1.33x |
| Nested loop (`dot2d`) | 1.18x | 1.16x | 1.02x | 1.20x | 1.17x |
| String append (`str_concat`) | 1.47x | 1.13x | 1.08x | 0.34x | 0.27x |
| Search, first byte every 8 bytes (`str_search`) | 0.11x | 1.07x | 1.03x | 0.03x | 0.06x |
| Search, first byte absent (`str_search_absent`) | 0.93x | 1.46x | 1.48x | 1.67x | 1.55x |
| Search, first byte twice every 8 bytes (`str_search_dense`) | 0.11x | 1.41x | 1.34x | 0.37x | 0.03x |

On `collatz`, NC is slower than C and default Rust, and faster than overflow-checked Rust and Go. On `dot2d` it matches overflow-checked Rust and is slower than the rest. String append is slower than C, close to Rust, and faster than Go and C++.

Substring search depends on the data. NC took 70 to 85 ms on all three patterns, while Go ranged from 51 to 2242 ms and C++ from 55 to 2956 ms. NC is far faster than Go and C++ when the needle's first byte is common in the text, slower than both when it is absent, and behind Rust on two of the three patterns. These builds target the baseline CPU, so NC's search uses SSE2 here, not its AVX2 path.

Timings on this laptop vary between runs, so check the spread in the report before relying on small differences. For a whole backend with PostgreSQL, see the [comparison with Go and Rust](https://github.com/nomancry-inprod/ncp-benchmark/blob/main/legacy-from-nc/backend_api/README.md).

First-class `extern "C"` FFI runs at **0.92x-0.97x native C99** ([report](https://github.com/nomancry-inprod/ncp-benchmark/blob/main/legacy-from-nc/WAVE16_FFI_BENCHMARK.md)), and the C10K `epoll` server sustains **219,555.8 req/s** while holding 10,000 idle sockets and **81,603.3 req/s** over live TLS 1.3 ([C10K report](https://github.com/nomancry-inprod/ncp-benchmark/blob/main/legacy-from-nc/WAVE16_C10K_BENCHMARK.md), [soak report](https://github.com/nomancry-inprod/ncp-benchmark/blob/main/legacy-from-nc/PRODUCTION_SOAK_REPORT.md)).

### Incremental C99 builds and simulation benchmark

Multi-module builds emit per-module `<module>.h` / `<module>.c` units, hash signatures (`sig_hash`) and bodies (`body_hash`) with SHA-256, cache `.o` files under `.nc-cache/obj/<profile>/`, compile dirty modules in parallel, and auto-detect fast linkers (`mold`, `lld`). Release builds emit `static inline` for small pure leaf helpers, `restrict` on provably non-aliasing parameters, cold trap/clone slow paths, and `-O3 -fno-semantic-interposition` (plus optional Clang `-flto=thin` via `NC_LTO=thin`).

On the deterministic 2D physics + offscreen framebuffer suite ([`bench/run_bench.sh`](bench/run_bench.sh), 5 campaigns, verified checksum `1338917343`, median of 5 runs on Linux x86_64; full tables in [RESULTS.md](bench/RESULTS.md) and [BASELINE.md](bench/BASELINE.md)):

| Metric | NC Before | NC After | Rust | C99 |
| --- | ---: | ---: | ---: | ---: |
| Fresh dev build (ms) | 367.6 | 346.5 | 205.7 | 119.2 |
| Incremental dev, 1-line body edit (ms) | 370.0 | **121.4** (3.05x) | 112.9 | 40.9 |
| Fresh release build (ms) | 555.6 | 407.1 (1.36x) | 282.6 | 194.1 |
| Incremental release, 1-line body edit (ms) | 558.4 | **133.9** (4.17x) | 246.1 | 52.0 |
| Five campaigns, release (ms) | 211.71 | 212.13 | 113.67 | 119.56 |
| Uncapped offscreen FPS, release | 5,668.0 | 5,656.9 | 10,556.7 | 10,036.7 |
| Peak RAM (MiB) | 6.62 | 6.62 | 6.62 | 6.62 |

## Learn more

- [Getting started](https://nomancry-inprod.github.io/nomancry/getting-started) and [tutorial](https://nomancry-inprod.github.io/nomancry/tutorial)
- [Language specification](SPEC.md)
- Current release: `v4.4.0` ([release notes](https://github.com/nomancry-inprod/nomancry/releases/tag/v4.4.0)) and [Changelog](CHANGELOG.md)
- Deployment and integration guides: [Cross-Compilation](docs/CROSS_COMPILATION.md) · [Crypto Audit Package](docs/CRYPTO_AUDIT_PACKAGE.md)
- [Guide for agents working on the compiler](AGENTS.md)
- [AI agent skills (`ncp-skills`)](https://github.com/nomancry-inprod/ncp-skills): `SKILL.md` guides and [`llms.txt`](https://github.com/nomancry-inprod/ncp-skills/blob/main/llms.txt) for AI coding agents writing, auditing, and shipping NC code
- [Other nomancry-inprod projects](https://github.com/nomancry-inprod), including apps written in NC

To work on the compiler, run `cargo build --release` and `cargo test --release`.

## License

[MIT](LICENSE)
