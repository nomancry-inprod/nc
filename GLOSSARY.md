# GLOSSARY.md — Domain Vocabulary for Nomancry (`nc`)

Pure domain definitions for the `nc` language and toolchain (`v0.0.41`). Definitions describe concepts in problem-space terms rather than internal compiler structs or C99 symbols.

| Term | Domain Definition | Invariants & Edge Cases | Not to Be Confused With |
| :--- | :--- | :--- | :--- |
| **Capability** | An explicit, statically checked permission attached to a function declaring what external effects it may perform (such as network, filesystem, clock, or scoped FFI). | A function without a declared capability cannot invoke operations requiring it; bare unscoped `FFI` is forbidden. | Runtime RBAC/ABAC user roles inside an application. |
| **Capability Injection (`provide`)** | Scoped substitution of a capability implementation (such as `provide { FakeClock }`) without modifying global state. | Applies deterministically within its lexical/dynamic scope and restores the prior handler on exit. | Global monkey-patching or environment-variable test flags. |
| **Contract (`pre` / `post`)** | Executable precondition and postcondition clauses declared directly on a function boundary. | `pre` guards caller inputs before body execution; `post` validates return invariants before returning to the caller. | Advisory doc comments that are never verified. |
| **Defer (`defer`)** | A cleanup statement scheduled to run automatically when the enclosing scope exits, regardless of early return. | Unwinds in strict LIFO order, preventing leaked sockets, file descriptors, or locks. | Garbage collection finalizers with non-deterministic timing. |
| **Linear Lease** | A resource handle (such as `SecretLease` or `ConnLease`) that must be consumed or explicitly released exactly once. | Prevents use-after-close and silent resource leaks across daemon boundaries. | Reference-counted shared handles. |
| **Strict ISO C99 Backend** | The compiler code-generation target emitting portable, warning-clean ISO C99 with a zero-dependency runtime header. | Must compile cleanly across GCC, Clang, and MSVC without undefined behavior or external package dependencies. | C11/GNU-extension-dependent codegen. |
| **`nc_reflex`** | Zero-dependency, deterministic applied-math and probabilistic data-structure builtin module embedded in `nc`. | No ML training phase or cold-start latency; deterministic results across platforms. | External machine-learning runtimes. |
| **`MAJOR.FEATURE.HOTFIX`** | The three-part versioning scheme (`X.Y.Z`) used across `nomancry` and all `nomancry-inprod` repositories. | `MAJOR` = breaking/architecture changes; `FEATURE` = backward-compatible features; `HOTFIX` = bug/security fixes. | Arbitrary date-based calver tags. |
