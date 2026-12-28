---
name: nc
description: Author, verify, audit, fuzz, and build Nomancry (.nc) programs using the Nomancry compiler CLI and 16-tool MCP server. Use when writing or reviewing .nc code, checking capability policies, or running verifiable C99 native builds.
---

# Nomancry AI Agent Skill

**Nomancry** (`github.com/nomancry-inprod/nc`) is an AI-native (90/10) systems programming language compiling to strict ISO C99 across Linux, macOS, and Windows.

## Fast Agent Loop

Always prefer Nomancry's machine-readable flags and canonical formatter:

```sh
# 1. Pack minimal exact context for a target function
nc context path/to/file.nc target_fn

# 2. Check types, transitive/scoped capabilities, taint, and policy (JSON output)
nc check --ai path/to/file.nc

# 3. Format canonically
nc fmt path/to/file.nc

# 4. Run built-in unit tests and contract fuzzer
nc test --ai path/to/file.nc
nc fuzz --ai --iters 500 path/to/file.nc

# 5. Verify capability safety before merging (exit 0 = auto-approve, exit 2 = escalate)
nc audit --diff --autonomy-gate old.nc new.nc

# 6. Record a signed, reproducible attestation (source digest + capability/contract surface)
nc attest path/to/file.nc --out app.attest --key signing-key.toml
nc attest --verify app.attest path/to/file.nc

# 7. Build native binaries
nc build --release path/to/file.nc -o app
nc build --hardened path/to/file.nc -o app_hardened
nc build --debug path/to/file.nc -o app_debug
```

## Security & Language Invariants

- **Capabilities (`uses [...]`)**: Every side effect is statically gated (`IO`, `FS.Read`, `FS.Write`, `Net.Http`, `Net.Https`, `Net.Listen`, `Env`, `Clock`, `Proc`, `FFI`, `Crypto.Rng`, `Crypto.KeyStore`, `Crypto.HardwareKey`, `Deception.Alert`, `Deception.Tarpit`, `AI.Infer`, `AI.Embed`, `AI.Tool`, `Human.Approve`). Use static scopes like `Net.Https("api.service.internal")` or `FS.Read("./public/*")` whenever possible.
- **Secrets & Taint**: Wrap sensitive values in `secret(x)` (constant-time `ct_eq`, auto `zeroize`, no print/log leaks `E216`, no secret-dependent branching `E217`). Wrap external/AI outputs in `untrusted(x)` and validate before `trust(x)` (`E223`).
- **Built-in Crypto** (not independently audited): Prefer built-in `csprng_bytes()`, `crypto_blake2b`, `crypto_blake2b_keyed`, `crypto_kdf`, `crypto_aead_encrypt`/`crypto_aead_decrypt` (XChaCha20-Poly1305), and `honey_encrypt`/`honey_decrypt`.
- **MCP Server**: Run `nc mcp` for stdio JSON-RPC 2.0 access to all 16 tools (`isurus_check`, `isurus_audit`, `isurus_audit_diff`, `isurus_fuzz`, `isurus_test`, `isurus_attest`, `isurus_fmt`, `isurus_emit_c`, `isurus_run`, `isurus_context_pack`, `isurus_prove`, `isurus_replay`, `isurus_trace_diff`, `isurus_bindgen_preview`, `isurus_audit_capabilities`, `isurus_wgsl_preview`).
