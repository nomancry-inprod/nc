<p align="center">
  <img src="docs/assets/logo.jpg" width="140" alt="Nomancry logo">
</p>

<h1 align="center">Nomancry (<code>nc</code>)</h1>

<p align="center">
  <b>A systems language where every function declares what it can touch.</b>
</p>

<p align="center">
  <a href="https://nomancry-inprod.github.io/nomancry/playground">Try it in your browser</a> ·
  <a href="#install">Install</a> ·
  <a href="https://nomancry-inprod.github.io/nomancry/">Docs</a> ·
  <a href="https://nomancry-inprod.github.io/nomancry/th/">ภาษาไทย</a> ·
  <a href="https://nomancry-inprod.github.io/nomancry/zh/">中文</a>
</p>

NC is built for code that AI agents write and people review. If a function reads files, uses the network or starts a process, its signature says so, and the compiler rejects it otherwise.

```nc
pub fn save(path: str, text: str) -> res[i64, str]
    uses [FS.Write]
{
    return fs_write(path, text)
}
```

- **Visible side effects.** Capabilities can be as narrow as `FS.Read("./public/*")` or `Net.Https("api.example.com")`.
- **Tainted AI output.** Model replies have the type `untrusted[str]` and can't reach a shell command until your code validates or explicitly trusts them.
- **Contracts that find bugs.** Write `pre` and `post` conditions, and `nc fuzz` searches for inputs that break them.
- **Short reviews.** `nc audit --diff` lists the permissions a change adds, and can stop CI until a person approves them.
- **Pythonic ergonomics.** List/map/set comprehensions, `in`/`not in`, chained comparisons (`0 <= x < 10`), `a if cond else b`, `elif`, `**`, negative indexing & slicing, rich `str`/`vec` methods, and built-ins (`abs`, `min`, `max`, `sum`, `any`, `all`, `sorted`, `reversed`, `str`, `int`, `float`, `bool`) — compiled to strict ISO C99 and WebAssembly.

NC compiles to C99 and runs on Linux, macOS and Windows. It can also target WebAssembly. The compiler is written in Rust with no external crates.

> [!WARNING]
> NC's cryptography has not been independently audited. Read [Known limits](#known-limits) before you use it for anything sensitive.

## Install

| Platform | Command |
|---|---|
| Linux (x86-64, arm64) | `curl -fsSL https://raw.githubusercontent.com/nomancry-inprod/setup-nc/main/install.sh \| bash` |
| Windows (x86-64, PowerShell) | `irm https://raw.githubusercontent.com/nomancry-inprod/setup-nc/main/install.ps1 \| iex` |
| macOS | `brew install nomancry-inprod/tap/nc` |

The Linux, macOS and Windows installers verify downloads against published SHA-256 checksums. On Linux and macOS, NC goes in `~/.local/bin`; add that to your `PATH` if it isn't there. Release `v0.0.45` ships prebuilt binaries for Linux (x86-64/arm64), macOS (Apple Silicon/Intel), and Windows (x86-64), including prebuilt Homebrew bottles.

You also need a C compiler for `run`, `build`, `test` and `fuzz`: Clang, GCC, MSVC or [Zig](https://ziglang.org/download/). Set `CC` to choose one, and run `nc doctor` to check your setup. `check`, `audit` and `fmt` work without one.

<details>
<summary>Other ways to install</summary>

- **Scoop, on Windows:** `scoop bucket add nomancry-inprod https://github.com/nomancry-inprod/scoop-bucket`, then `scoop install nc`
- **Cargo, on any platform:** `cargo install --locked --git https://github.com/nomancry-inprod/nomancry --tag v0.0.45 nc`
- **Direct download:** [GitHub Releases](https://github.com/nomancry-inprod/nomancry/releases/latest)
- **GitHub Actions:** `uses: nomancry-inprod/setup-nc@main` on Linux, macOS or Windows runners. See the [action's options](https://github.com/nomancry-inprod/setup-nc).
- **VS Code:** download the `.vsix` from [Releases](https://github.com/nomancry-inprod/nomancry/releases/latest). See the [extension guide](editors/vscode/README.md).

</details>

## Start a project

```sh
nc init my_app
cd my_app
nc run
```

It prints `hello from my_app`. From here, follow the [tutorial](https://nomancry-inprod.github.io/nomancry/tutorial), or start a web service with `nc new --template backend my_api`.

## See what it catches

The first three programs are wrong on purpose. Save each one under the file name shown and run the command yourself.

### A hidden side effect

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

`nc explain E204` describes the error in more detail.

### A bug the test missed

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
FUZZ: targets=1, passed=1, skipped_pre=0, failed=1, seed=isr1_9e3779b97f4a7c15
  [FAIL] page_count(rows=1) violated post-contract 'pages * 25 >= rows' (line 5, iteration 1)
  replay: nc fuzz --seed isr1_9e3779b97f4a7c15 <file.nc>
```

Change the body to `return (rows + 24) / 25` and `nc fuzz` passes.

### Model output reaching the shell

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

### A change that asks for more access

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

### Larger programs

- [Agent tools that stay harmless when the agent is fooled](https://github.com/nomancry-inprod/ncp-examples/tree/main/agent_tools)
- [MCP firewall](https://github.com/nomancry-inprod/ncp-examples/tree/main/mcp_firewall)
- [Backend with login, PostgreSQL and OpenAPI checks](https://github.com/nomancry-inprod/ncp-examples/tree/main/backend_api)
- [React, TypeScript and WebAssembly starter app](https://github.com/nomancry-inprod/nc-tasks-app)
- [All examples](https://github.com/nomancry-inprod/ncp-examples)

## Use it with an AI agent

Connect the built-in MCP server, which gives the agent 17 tools for checking, testing and auditing NC code:

```json
{
  "mcpServers": {
    "nc": { "command": "nc", "args": ["mcp"] }
  }
}
```

To teach an agent the language, give it the guides in [`ncp-skills`](https://github.com/nomancry-inprod/ncp-skills).

Without MCP, `nc check --ai` and `nc test --ai` print JSON, and `nc context <file> <function>` prints only the signatures and contracts needed to work on one function. `nc fix --safe` applies mechanical fixes. It refuses any fix that would add a capability or trust tainted data.

### Run code directly

Run a file without the `run` subcommand:

```sh
nc script.nc arg1 arg2
```

Evaluate an inline snippet (uses `IO` by default; pass a full `mod ...` declaration or semicolon-separated statements):

```sh
nc -c 'print("hello")'
nc --eval 'let sq = [x * x for x in 0..4]; print(f"{sq[-1]}")'
nc --eval 'let m = {"a": 1, "b": 2}; let v = m.get("b").unwrap_or(0); print(f"{v}")'
nc -c 'print("ok")' --backend c99
nc -c 'print("allowed")' --allow IO
nc --eval 'let xs = [10, 20, 30, 40]; let rev = xs[::-1]; print(f"{rev[0]}")'
```

## Commands

| Command | What it does |
|---|---|
| `nc init`, `nc new` | Create a project |
| `nc run`, `nc build` | Run a program, or build a native binary |
| `nc dev` | Rebuild and rerun when files change |
| `nc check` | Check types, capabilities, taint and policy |
| `nc fix`, `nc explain` | Fix simple errors, or explain an error code |
| `nc fmt` | Format code |
| `nc test` | Run `test_*` unit tests and `prop_*` property tests |
| `nc fuzz` | Search for inputs that break contracts |
| `nc prove` | Try to prove contracts for all inputs (needs [Z3](https://github.com/Z3Prover/z3)) |
| `nc audit` | Summarize capabilities and contracts, compare versions or export SARIF |
| `nc attest` | Record a file's hash, capabilities and contracts, optionally signed |
| `nc add`, `nc lock`, `nc fetch` | Add, pin or restore dependencies |
| `nc run --record`, `nc replay` | Record a run, then replay it offline |
| `nc mcp`, `nc lsp`, `nc dap` | Start the MCP, language or debug server |

Run `nc --help` for every command and option.

## Libraries

Fifteen modules are built in, so you can `import` them without adding a dependency:

| Area | Modules |
|---|---|
| HTTP | [`http_server`](packages/http_server/), [`http_router`](packages/http_router/), [`http_problem`](packages/http_problem/), [`http_security_headers`](packages/http_security_headers/), [`cors_policy`](packages/cors_policy/), [`openapi`](packages/openapi/), [`pagination`](packages/pagination/) |
| Running a service | [`env_config`](packages/env_config/), [`health_probe`](packages/health_probe/), [`obs_log`](packages/obs_log/), [`rate_limit`](packages/rate_limit/), [`idempotency_store`](packages/idempotency_store/) |
| Data and tools | [`json_codec`](packages/json_codec/), [`cli_args`](packages/cli_args/), [`nc_reflex`](packages/nc_reflex/) |

Another 103 packages are in [`ncp-packages`](https://github.com/nomancry-inprod/ncp-packages), covering databases, sign-in, input checks, tracing and more. To use one, clone that repository next to your project and add the package by path:

```sh
git clone https://github.com/nomancry-inprod/ncp-packages ../ncp-packages
nc add diff --path ../ncp-packages/diff
```

To publish your own package, see the [registry guide](registry/README.md).

## Known limits

- **Cryptography is unaudited.** No independent audit covers it, and NC is not FIPS validated. The primitives come from pinned upstream sources, listed in the [cryptography audit package](docs/CRYPTO_AUDIT_PACKAGE.md). For passwords, use `crypto_argon2id`, not `crypto_kdf`.
- **Capabilities cover NC code only.** C code called through `FFI` and processes started through `Proc` get the full rights of your program. Building with `--os-sandbox` or `--os-sandbox-strict` adds operating system limits, which differ by platform. See [OS sandbox](docs/OS_SANDBOX.md).
- **`trust(...)` is not checked.** It removes the taint from any value. For numbers, prefer a validated type such as `type UserId = i64 where self > 0`, and parse input with `UserId.parse(raw)?`.
- **A clean `nc fuzz` is not a proof.** It means no failing input was found within its budget. Use `nc prove` where you need more.
- **Some parts are experimental.** That includes three packages that wrap C libraries (`ffi_zstd`, `nc_libsodium`, `nc_sqlite3`), and the WGSL and Cranelift backends. [STABILITY.md](STABILITY.md) lists the status of every package and what "stable" promises.

## Performance

NC checks integer overflow even in release builds, so the fairest comparison is Rust with overflow checks on. These are median whole-process times in milliseconds for `nc 0.0.44` (`cc82582`, Wave-5) on a GitHub-hosted Linux runner (`ubuntu-24.04`, 4 vCPUs, Intel Xeon 6973P-C, `zig cc -std=c99 -O2 -mcpu=baseline -maes`), nine timed runs each ([Run #53078943319](https://github.com/nomancry-inprod/ncp-benchmark/actions/runs/53078943319)). Lower is better.

| Workload | NC (`cc82582`) | C (`-O2 -maes`) | Rust (`-O2`) | Rust (overflow checks) | Go | Node.js | Python 3 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Recursive calls (`fib(38)`) | **75.89** | 74.30 | 84.91 | 139.11 | 152.73 | 301.50 | 2907.89 |
| Trial division (`primes`) | **6.54** | 11.65 | 11.90 | 11.78 | 19.30 | 35.26 | 237.01 |
| Collatz (`collatz`) | **17.28** | 24.71 | 24.88 | 40.98 | 39.61 | 145.78 | 929.89 |
| Hash map (`hashmap`) | **7.54** | 13.84 | 16.43 | 16.33 | 15.71 | 42.20 | 50.42 |
| JSON round trips (`json_rt`) | **1.48** | 3.20 | 5.89 | 5.58 | 25.61 | 35.75 | 80.23 |
| Four threads (`mt_collatz`) | **29.05** | 38.29 | 39.55 | 82.31 | 72.14 | 487.76 | 5265.79 |

NC beats unchecked Rust (`-O2`), overflow-checked Rust, Go, Node.js, and Python 3 on **all 6 workloads**, and beats C99 on **5 of 6** (`fib(38)` is within 2%). In a separate head-to-head run against Blood `0.0.27` with Clang 18.1.3 ([Run #53076872302](https://github.com/nomancry-inprod/ncp-benchmark/actions/runs/53076872302)), NC (`1737d19`) won **6/6 workloads (120/120 pairs, `1.498x` geometric mean speedup)**.

These are small programs, so expect different results from your own code. [`ncp-benchmark`](https://github.com/nomancry-inprod/ncp-benchmark) has the full method, workflows, and raw JSON data.

## Learn more

- [Getting started](https://nomancry-inprod.github.io/nomancry/getting-started) and [tutorial](https://nomancry-inprod.github.io/nomancry/tutorial)
- [Coming from Go, Rust, Python or PHP](docs/MIGRATION_FROM_GO_RUST_PYTHON_PHP.md)
- [Language specification](SPEC.md)
- [Changelog](CHANGELOG.md)
- [Security policy](SECURITY.md)

## Contributing

You need Rust and a C compiler.

```sh
cargo build --release
cargo test --release
```

Read [CONTRIBUTING.md](CONTRIBUTING.md) before you open a pull request. AI agents working on the compiler should start with [AGENTS.md](AGENTS.md).

## License

[MIT](LICENSE)
