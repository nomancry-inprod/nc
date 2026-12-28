# Nomancry Wave 16: DX Tooling, Native DAP, Pretty Printers & WebAssembly

Wave 16 delivers Cargo/Go-parity developer experience across formatting, documentation, benchmarking, debugging, IDE integration, and WebAssembly 1.0 execution—all with **zero external Rust crates** (`std` only) and **zero external CDNs**.

## 1. Formatting (`nc fmt`)

```bash
nc fmt src/main.nc
nc fmt --check src/main.nc
nc fmt --stdout src/main.nc
```

- Canonical 4-space indentation, deterministic brace spacing, and import ordering.
- Integrated into VS Code via `DocumentFormattingEditProvider` and the `nc.formatDocument` command (`nc.fmt.enable`).

## 2. Documentation Generator (`nc doc`)

```bash
# Single file Markdown (default)
nc doc src/geom.nc

# Structured JSON output
nc doc src/geom.nc --format json --out geom.json

# Searchable static HTML documentation site (recursive .nc scan)
nc doc src/ --format html --out-dir docs/ --title "My Nomancry API"

# Include non-pub items
nc doc src/ --format html --out-dir docs/ --include-private
```

- Extracts `//!` module-level docs and `///` item-level docs.
- Parses `@param`, `@return`/`@returns`, `@example`, `@deprecated`, and `@effect`.
- Emits `index.html`, `<module>.html`, `search_index.json`, and self-contained `search.js` (client-side fuzzy/substring search, dark/light toggle, strict HTML/XSS escaping, zero CDNs).

## 3. Benchmarking (`nc bench`)

```bash
nc bench path/to/file.nc
```

- Discovers and runs `fn bench_*()` functions and reports measured execution throughput and latency.
- Also available directly inside the browser playground's **Bench (bench)** tab using real WebAssembly 1.0 execution.

## 4. Native DAP Server (`nc dap`)

```bash
nc dap
```

- Speaks **Debug Adapter Protocol (DAP 1.65)** over stdin/stdout with `Content-Length: N\r\n\r\n{json}` framing.
- Supports `initialize`, `launch`, `attach`, `setBreakpoints`, `configurationDone`, `threads`, `stackTrace`, `scopes`, `variables`, `evaluate`, `continue`, `next`, `stepIn`, `stepOut`, `pause`, `disconnect`, and `terminate`.
- Uses `gdb --interpreter=mi3` when requested for native binaries and falls back cleanly to built-in deterministic `.nc` line-map inspection mode when `gdb` is unavailable.
- Includes the **Nomancry C99 Pretty Formatter** for `str`/`IsrStr`, `vec`/`IsrVec`, `Option`, `Result`, `dyn Trait`, `IsrTask`, `Map`, and Perceus RC headers.
- Security invariant: `secret[T]` (`isurus_secret_*`) values are always redacted as `<REDACTED secret[T]>` with zero child fields exposed.

## 5. GDB & LLDB Pretty Printers v2

- `tools/debug/nc_gdb.py` — GDB pretty-printers + `nc-rc` and `nc-bt` commands.
- `tools/debug/nc_lldb.py` — LLDB summary/synthetic providers + `nc-rc` and `nc-bt` commands.
- `tools/debug/nc_debug_launch.json` — three ready-to-use launch configs:
  1. `Nomancry: Debug (Native DAP)` (`type: "nc"`)
  2. `Nomancry: Debug with LLDB + Pretty Printers` (`type: "lldb"`)
  3. `Nomancry: Debug with GDB + Pretty Printers` (`type: "cppdbg"`)

Both Python modules expose pure-stdlib standalone formatting functions for direct testing without `gdb` or `lldb` installed.

## 6. VS Code Extension DAP & DX Integration

Updated manifests and handlers for both `editors/vscode/` and `editors/vscode-nc/`:

- Debugger contribution: `type: "nc"`, `label: "Nomancry Native Debugger (DAP)"`, `launch`/`attach` schemas, `initialConfigurations`, and `configurationSnippets`.
- `IsurusDebugAdapterDescriptorFactory` spawning `nc dap` + `IsurusDebugConfigurationProvider` for zero-config F5 debugging.
- DX commands: `nc.formatDocument`, `nc.generateDocs`, `nc.runBenchmarks`, `nc.buildWasm`, `nc.debugCurrentFile`.
- Settings: `nc.debug.backend`, `nc.fmt.enable`, `nc.wasm.defaultTarget`.
- Zero new npm runtime dependencies.

## 7. WebAssembly Targets, Playground & Edge Runtime

- Targets: `--target wasm32-wasi` and `--target wasm32-freestanding` / browser runtime.
- **Offline Playground (`playground/index.html`)**: embeds a pure vanilla-JS Nomancry-to-WebAssembly 1.0 binary compiler, executes real bytecode with `WebAssembly.instantiate()`, validates with `WebAssembly.validate()`, and offers **Run (WASM)**, **WAT**, **Format (fmt)**, **Docs (doc)**, and **Bench (bench)** tabs plus 6 built-in examples, `.wasm` download, and shareable `#code=...` URLs.
- **Edge Worker Example (`examples/nc_wasm_edge/`)**: Cloudflare Workers / WinterCG ES module (`worker.mjs`) with local Node.js verification:

```bash
nc build examples/nc_wasm_edge/edge_handler.nc --target wasm32-wasi -o edge_handler.wasm
node examples/nc_wasm_edge/worker.mjs --self-test ./edge_handler.wasm
```

## 8. Unified Verification

```bash
./scripts/verify_wave16.sh
```

Runs Rust unit tests (when `cargo` is invoked on the integrated repo), Track 02 doc site test, Track 04 DAP protocol test, Track 05 pretty printer tests, Track 06 VS Code parity & `node --check` tests, Track 09 Playground WASM Node.js tests, and Edge Worker syntax check.
