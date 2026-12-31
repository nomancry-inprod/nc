---
lang: en
alt_url: /th/getting-started
title: Quick start
---

# Quick start

[Download Nomancry](./download.md) and put the executable on your PATH. To compile the compiler from source, install Rust and a C compiler and run the following commands. They build the v0.0.44 release.

```bash
git clone --branch v0.0.44 https://github.com/nomancry-inprod/nomancry.git
cd nomancry
cargo test --locked --release
cargo install --locked --path .
```

## Initialize a project

Create a project directory containing `nc.toml` and `src/main.nc`:

```bash
nc init my_app
cd my_app
```

Default `nc.toml`:

```toml
[package]
name = "my_app"
version = "0.1.0"
entry = "src/main.nc"

[policy]
allow = ["IO"]
deny = ["Proc", "Net.Http", "FFI"]

[fuzz]
iters = 500
```

When no `.nc` file is passed, `nc` loads `./nc.toml` automatically (or pass `--manifest <path>`):

```bash
nc check
nc run
nc build
nc audit
nc fuzz --ai
```

## Command reference

| Command | Action |
| --- | --- |
| `nc init [dir]` | Scaffold `nc.toml` and `src/main.nc` |
| `nc make model <Name> [--dir <path>] [--fields <name:type,...>] [--force]` | Create `src/<snake>_model.nc` with a `#[derive(Json, OpenApi)]` struct |
| `nc make controller <Name> [--dir <path>] [--force]` | Create `src/<snake>_controller.nc` with typed `#[get]`/`#[post]`/`#[delete]` routes |
| `nc make migration <name> [--dir <path>]` | Create the next numbered SQL file in `migrations/` |
| `nc db <init\|status\|migrate> [--dir <dir>] [--state <file>] [--dry-run]` | Initialize, inspect, or apply checksummed SQL migrations |
| `nc check [--ai] [--manifest <nc.toml>] [--allow <caps>] [--deny <caps>] [<file.nc>]` | Check types, capabilities, and policy |
| `nc run [--release] [--manifest <nc.toml>] [<file.nc>] [-- <args...>]` | Compile to ISO C99 native binary and execute with optional CLI args |
| `nc build [--release] [--manifest <nc.toml>] [<file.nc>] [-o <out>]` | Build a native binary (`--release` enables `-O3 -DNDEBUG`) |
| `nc audit [--sarif] [--manifest <nc.toml>] [<file.nc>]` | Print the 10% human audit surface (or SARIF 2.1.0 JSON) |
| `nc audit --diff [--ai] <old.nc> <new.nc>` | Compare capability and contract changes between revisions |
| `nc attest <file.nc> [--key <file>] [--out <file>] [--ai]` | Emit a deterministic, optionally ML-DSA-65-signed `nc.attest/v1` attestation |
| `nc attest --verify <file.attest> [<file.nc>] [--allow-unsigned] [--ai]` | Verify an attestation signature and optional source digest |
| `nc test [--ai] [--seeds N] [--seed <token>] [<file.nc>]` | Run `test_*` unit tests and seeded `prop_*` property tests |
| `nc fuzz [--ai] [--iters N] [--seed <token>] [<file.nc>]` | Fuzz pure contracted functions for counterexamples with a reproducible `isr1_` seed |
| `nc lock [--ai] [--manifest <nc.toml>]` | Generate `nc.lock` and verify `[dep_caps]` budgets |
| `nc lsp` | Start the built-in Language Server over stdio |
| `nc fmt [--check \| --stdout] <file.nc>` | Format source to canonical layout |
| `nc mcp` | Start the 17-tool JSON-RPC 2.0 MCP stdio server |

## Connect an agent over MCP

```json
{
  "mcpServers": {
    "nc": {
      "command": "/path/to/nc",
      "args": ["mcp"]
    }
  }
}
```

Tools exposed by `nc mcp`: `nc_check`, `nc_audit`, `nc_audit_diff`, `nc_fuzz`, `nc_test`, `nc_attest`, `nc_fmt`, `nc_emit_c`, `nc_run`, `nc_context_pack`, `nc_prove`, `nc_replay`, `nc_trace_diff`, `nc_bindgen_preview`, `nc_audit_capabilities`, `nc_wgsl_preview`, and `nc_bench_summary`.
