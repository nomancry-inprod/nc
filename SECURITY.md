# Security policy

This policy covers the `nc` compiler (`nomancry-inprod/nomancry`, crate `nc` `3.6.0`), the C99 runtime headers in `runtime/`, and the first-party packages in `packages/`.

## Supported versions

| Version | Status |
| --- | --- |
| `3.6.x` | Supported for security fixes |
| `< 3.6.0` | Unsupported; upgrade to the latest release |

## Reporting a vulnerability

Do not open a public GitHub issue for security vulnerabilities. Use GitHub private vulnerability reporting for this repository (`Security` tab, then `Report a vulnerability`).

Include:

- Affected component and file path (for example `src/checker.rs`, `runtime/nc_os_sandbox.h`, or `runtime/nc_crypto_audited.h`).
- Compiler version (`nc --version`), target OS, and C compiler.
- Minimal `.nc` or C reproduction steps, plus any `isr1_` seed from `nc fuzz` or `nc test`.
- Impact summary (capability bypass, sandbox escape, taint leak, memory corruption, or cryptographic flaw).

Maintainers aim to acknowledge reports within 3 business days and share a fix plan after triage.

## Security scope and known limits

In-scope areas and invariants are defined in `docs/SECURITY_AUDIT_SCOPE.md` and `docs/CRYPTO_AUDIT_PACKAGE.md`:

- Capability checks (`uses [...]`), `secret[T]`, `untrusted[T]`, `canary[T]`, and `linear struct` checks in `src/checker.rs`.
- OS sandbox enforcement (`--os-sandbox`, `--os-sandbox-strict`, `--sandbox-ro`, `--sandbox-rw`) in `runtime/nc_os_sandbox.h`.
- TLS 1.3 and X.509 verification in `runtime/nc_tls_transport.h`, `runtime/nc_tls_server_live.h`, and `runtime/nc_x509_der.h`.
- Audited C99 cryptography wrappers in `runtime/nc_crypto_audited.h` (Monocypher `4.0.2`), PQC bridges in `runtime/nc_pqc_bridge.h`, and ML-DSA-65 registry signing in `src/mldsa_host.rs`.

Known limits:

- No independent third-party audit covers NC cryptography yet, and NC is not FIPS validated.
- Capabilities restrict checked NC code, not arbitrary C code called through `FFI` or subprocesses started through `Proc`. Use `--os-sandbox-strict` for OS-level containment where supported (`docs/OS_SANDBOX.md`).
- `trust(...)` marks data as validated without proving validation logic.
- A passing `nc fuzz` run means no counterexample was found, not that none exists.
- Use `crypto_argon2id` for passwords; legacy `crypto_kdf` is not memory-hard.
