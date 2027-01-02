# Nomancry Stability & Compatibility Policy (`STABILITY.md`)

> **Repository baseline:** `nc` crate version `0.0.41` (`Cargo.toml`, `115 stable, 3 experimental; 18 runtime/product surfaces`).

This document defines Nomancry's stability tiers, Semantic Versioning (SemVer 2.0.0) rules, breaking-change boundaries, error-code compatibility, and deprecation policy.

---

## 1. Stability Tiers

The terms in this section apply to individual packages as well as selected runtime and product surfaces. **Stable** means the listed package passed every promotion gate below; it does not certify deployments, operational readiness, or security beyond the tested scope. **Experimental** is the default and means no compatibility promise is made. `packages/TIERS.toml` is the machine-readable source of truth; package manifests are deliberately unchanged because manifest contents contribute to package tree checksums and registry signatures.

### Checkable package promotion gates

A package is `stable` only when all of these are true:

1. Its named Nomancry test file exists and is invoked by the required Linux CI workflow. The test must exercise public behavior and pass in CI.
2. Its `README.md` documents the public API and declared capabilities (including an explicit zero-capability statement where applicable).
3. The package is used by a checked-in example or another package, with that file recorded in the index.
4. A maintainer has checked the repository's open defect reports and known failing CI results and recorded `defects = "none-known"`. A newly known defect returns the package to experimental until resolved and the gates are reviewed again.
5. The package directory has one explicit tier entry. Missing, duplicate, stale, malformed, or incomplete entries fail `scripts/check_package_tiers.py`.

The generated lists below are checked in CI against `packages/TIERS.toml`. To refresh the human-readable list after a deliberate index change, run `python scripts/check_package_tiers.py --write-docs`, then run it without arguments to verify. A new package starts experimental.

The `nc` CLI emits `W263_PKG_EXPERIMENTAL` (stderr, non-fatal; also present in `nc audit --ai` and `--sarif`) when a project's `nc.toml` declares a dependency listed as experimental in `packages/TIERS.toml`. The warning is derived from the checked-in index, so it disappears automatically once a package is promoted.

### Runtime and product surfaces

The index also records selected non-package surfaces. Raft, Kafka, and QUIC/HTTP3 are experimental by maintainer decision, regardless of where their code is stored. AMQP, MQTT, NATS, CRDT, LSM, the listed scheduler, job, and rate-limiter runtime headers, and all listed `products/nc-*` applications are also experimental because the package-level promotion gates do not establish a production support commitment for those systems. Other runtime APIs inherit no package tier from this list.

<!-- package-tiers:start -->
## Package tiers

This list is generated from [`packages/TIERS.toml`](packages/TIERS.toml).

### Stable (15)

- `cli_args` — test `packages/cli_args/test_cli_args.nc`; documented in `packages/cli_args/README.md`; defects: none-known.
- `cors_policy` — test `packages/cors_policy/test_cors_policy.nc`; documented in `packages/cors_policy/README.md`; defects: none-known.
- `env_config` — test `packages/env_config/test_env_config.nc`; documented in `packages/env_config/README.md`; defects: none-known.
- `health_probe` — test `packages/health_probe/test_health_probe.nc`; documented in `packages/health_probe/README.md`; defects: none-known.
- `http_problem` — test `packages/http_problem/test_http_problem.nc`; documented in `packages/http_problem/README.md`; defects: none-known.
- `http_router` — test `packages/http_router/test_http_router.nc`; documented in `packages/http_router/README.md`; defects: none-known.
- `http_security_headers` — test `packages/http_security_headers/test_http_security_headers.nc`; documented in `packages/http_security_headers/README.md`; defects: none-known.
- `http_server` — test `packages/http_server/test_http_server.nc`; documented in `packages/http_server/README.md`; defects: none-known.
- `idempotency_store` — test `packages/idempotency_store/test_idempotency_store.nc`; documented in `packages/idempotency_store/README.md`; defects: none-known.
- `json_codec` — test `packages/json_codec/test_json_codec.nc`; documented in `packages/json_codec/README.md`; defects: none-known.
- `nc_reflex` — test `packages/nc_reflex/test_nc_reflex.nc`; documented in `packages/nc_reflex/README.md`; defects: none-known.
- `obs_log` — test `packages/obs_log/test_obs_log.nc`; documented in `packages/obs_log/README.md`; defects: none-known.
- `openapi` — test `packages/openapi/test_openapi.nc`; documented in `packages/openapi/README.md`; defects: none-known.
- `pagination` — test `packages/pagination/test_pagination.nc`; documented in `packages/pagination/README.md`; defects: none-known.
- `rate_limit` — test `packages/rate_limit/test_rate_limit.nc`; documented in `packages/rate_limit/README.md`; defects: none-known.

### Experimental (0)
<!-- package-tiers:end -->

---

## 2. Semantic Versioning (`SemVer 2.0.0`) Policy

Nomancry uses **SemVer 2.0.0** for both the compiler crate (`Cargo.toml`) and registry dependency resolution (`src/semver.rs`, `SPEC.md`):

- **`MAJOR` (`X.0.0`)**: Breaking changes to Tier 1 surfaces (core syntax, type/capability semantics, frozen stdlib signatures, CLI/MCP/LSP/manifest schemas, or removal of deprecated features).
- **`MINOR` (`x.Y.0`)**: Backward-compatible additions (new syntax, builtins, stdlib functions, optional flags, new MCP tools, new diagnostic codes, new additive JSON fields, or experimental Tier 3 updates).
- **`PATCH` (`x.y.Z`)**: Bug fixes, performance improvements, documentation updates, security fixes, and internal compiler/runtime refactors with no intended breaking change to Tier 1 contracts.
- **Pre-`1.0.0` packages (`0.y.z`)**: Minor bumps (`0.y.0`) may contain breaking changes; patch bumps (`0.y.z`) should remain compatible. Nomancry's SemVer resolver enforces standard `^0.y.z` and `^0.0.z` caret semantics and requires explicit opt-in for prerelease versions (`-alpha`, `-rc`, etc.).

---

## 3. Breaking-Change Rules

### Considered Breaking (Require `MAJOR` for Tier 1)
1. **Language & Grammar**: Rejecting previously valid `.nc` syntax, changing operator precedence, or altering default integer/float literal typing rules.
2. **Capabilities & Effects**: Requiring a *new* capability in `uses [...]` for an existing builtin or stdlib function, or widening the implicit capability footprint of a package (caught by `nc cap-diff` / `E214_DEPENDENCY_CAP_EXCEEDED`).
3. **Stdlib & Types**: Removing or renaming a public builtin/type, changing parameter/return types, or altering `secret[T]` / `untrusted[T]` / `canary[T]` / `linear` / `uncertain[T]` semantics in a way that breaks valid Tier 1 programs.
4. **Error Codes & Schemas**: Removing, renaming, or repurposing a documented `E2xx_*` diagnostic code; removing or changing the type of existing fields in `--ai` JSON, SARIF 2.1.0, `nc.toml`, `nc.lock` (legacy lockfiles without `checksum` remain readable per `SPEC.md`), or the 16 `nc mcp` tool contracts.
5. **Runtime Exit Codes**: Changing the meaning of documented exit codes (`101`ΓÇô`107`).
6. **Security Weakening**: Relaxing default capability, taint, `Send`, or checked-arithmetic guarantees without an explicit opt-in escape hatch (e.g., `wrapping_*`, `declassify`, `trust`).

### Generally Non-Breaking (`MINOR` or `PATCH`)
1. Adding new optional syntax, keywords (when non-conflicting), builtins, stdlib helpers, or CLI flags.
2. Adding new `E2xx_*` / `W2xx_*` diagnostic codes for previously undefined or invalid code.
3. Adding new optional fields to `--ai` JSON, SARIF, `nc.toml`, `nc.lock`, or registry records (preserving existing `schema = 1` / `schema = 2` readers).
4. Adding new tools to `nc mcp` without altering the 16 existing tool schemas.
5. Tightening static analysis to fix a proven compiler soundness or security bug (e.g., a missed `secret[T]` leak, capability bypass, or memory-safety bug). Such fixes are called out explicitly in release notes.
6. Changes to **Tier 3 (Experimental)** features (`--target wgsl`, Cranelift/YDIR v1).

---

## 4. Error-Code & Runtime Exit-Code Compatibility

### Compiler Diagnostics (`E2xx` / `W2xx`)
- **Stable identifier format**: `E<digits>_<UPPER_SNAKE_CASE>` for errors and `W<digits>_<UPPER_SNAKE_CASE>` for warnings (e.g., `E204_MISSING_CAPABILITY`, `E221_CAPABILITY_SCOPE_EXCEEDED`, `E249_PKG_CHECKSUM_MISMATCH`, `W252_PKG_YANKED`).
- **Immutability**: Once documented in `SPEC.md`, a diagnostic code is never silently repurposed for an unrelated condition. If a check is retired, its code is reserved (tombstoned) rather than reused.
- **Current allocation & note**: `SPEC.md` documents implemented codes through `E263_SYMBOL_CONFLICT` (with `E262_NO_HEAP_VIOLATION` in `src/no_heap.rs` and `E263_SYMBOL_CONFLICT` in `src/loader.rs`). Note that `ROADMAP.md` still references `E260` as the last existing code and proposes `E261`ΓÇô`E270` for v3.1/WGSL work; new codes should verify uniqueness against `src/` and be recorded in `SPEC.md` before release.
- **Short vs. full form**: Tooling and callers should match on the full code string where available; any documented prefix aliases (e.g., `E204`, `E210`) must remain stable.

### Runtime Exit Codes (Frozen)
Per `SPEC.md`, generated binaries reserve the following deterministic trap exit codes:

| Exit Code | Meaning |
| :--- | :--- |
| `101` | Contract failure (`pre` / `post` violation) |
| `102` | Bounds / shift-range / tensor-shape runtime failure |
| `103` | Out-of-memory (OOM) |
| `104` | Concurrency runtime failure |
| `105` | Built-in `assert*` failure |
| `106` | Checked integer arithmetic failure (overflow, underflow, div/mod by zero) |
| `107` | Deterministic replay mismatch (`nc replay`) |

In addition, `tools/nc-cranelift/` uses exit code `75` to signal fallback to the C99 backend (`ROADMAP.md`).

---

## 5. Deprecation Policy & Window

> **Policy Status:** The repository currently implements package revocation (`nc yank` + `W252_PKG_YANKED`) but has no prior written deprecation timeline for language/CLI features. The window below is the **proposed standard policy** for Phase D #18 and requires maintainer sign-off before taking effect as a binding commitment.

### Lifecycle
1. **Announce & Warn**: Mark the feature deprecated in `SPEC.md`, `CHANGELOG.md`, and release notes, naming the replacement and earliest removal version. Emit a compiler/audit warning (non-fatal under default checks; surfaced in `--ai` JSON and SARIF `"level":"warning"`).
2. **Deprecation Window (Proposed)**:
   - **Tier 1 (Core Language, Stdlib, CLI/MCP/Manifest schemas)**: Minimum **2 minor releases** *or* **6 months** (whichever is longer), and removal only in the next **`MAJOR`** release (`X.0.0`).
   - **Tier 2 (0-cap Packages / FFI Shims)**: Deprecated via release notes and, for published registry versions with critical bugs or security issues, via signed **`nc yank`** (`<version>.yank`, ML-DSA-65 signed, triggering `W252_PKG_YANKED` in `nc audit`). Removed only on a package `MAJOR` bump (or `0.x` minor bump).
   - **Tier 3 (Experimental)**: No mandatory window; best-effort notice of **1 minor release** when practical.
3. **Security Exceptions**: Active security vulnerabilities, soundness holes, or memory-safety bugs may bypass the standard deprecation window and be fixed or yanked immediately, with migration guidance in the release notes.

### Package Revocation & Lockfile Stability
- Registry records (`packages/<name>/<version>.toml`) are **immutable** once published.
- Deprecated/unsafe versions are marked with a signed sibling `<version>.yank` record (`nc yank`) bound to `record_sha256` and the original schema-2+ publisher key (`CHANGELOG.md`).
- Existing `nc.lock` files continue to build offline with warnings (`W252_PKG_YANKED`) unless a checksum fails (`E249_PKG_CHECKSUM_MISMATCH` / legacy `E241_PKG_CHECKSUM_MISMATCH`) or a policy explicitly blocks yanked dependencies.
- Manifest migrations that alter dependency capabilities are auditable via `nc cap-diff` (including `--old-record` / `--new-record`).
