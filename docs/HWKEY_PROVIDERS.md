# Hardware Key Providers (`Crypto.HardwareKey`)

Nomancry gates all hardware-key operations behind the `Crypto.HardwareKey` capability
and enforces compile-time and runtime fail-closed guards in `runtime/nc_rt.h`.

## Security Contract

| Guard / Code | Phase | Meaning |
| --- | --- | --- |
| `E244_HWKEY_EXPORT_FORBIDDEN` | Static (`checker.rs`) | `hwkey_export` is unconditionally forbidden; use `hwkey_sign` / `hwkey_pubkey` |
| `E246_HWKEY_RAW_ENV_ORIGIN` | Static (`checker.rs`) | Raw `Env` values may not flow directly into `hwkey_open` |
| `E245_HWKEY_BACKEND_UNAVAILABLE` | Runtime (`nc_rt.h`) | No hardware provider backend is linked or the requested operation is unsupported |
| `NC_HWKEY_REQUIRE_HARDWARE=1` | Compile-time (`nc_rt.h`) | Sets `NC_HWKEY_STRICT_HW=1`; disables the Unix software AEAD fallback so `hwkey_seal` / `hwkey_unseal` fail closed with `E245_HWKEY_BACKEND_UNAVAILABLE` |

When `NC_HWKEY_REQUIRE_HARDWARE` is unset or `0` (`NC_HWKEY_STRICT_HW=0`),
Unix builds fall back to a portable host-keyed XChaCha20-Poly1305 AEAD implementation
for `hwkey_seal` / `hwkey_unseal` so development round-trips continue to work.
Asymmetric handle operations (`hwkey_open`, `hwkey_sign`, `hwkey_pubkey`,
`hwkey_close`) **always** fail closed unless a native provider hook is compiled in.

## Provider Matrix

| Provider | Enum Value | Status | Compile Flag | Runtime Probe | Notes |
| --- | --- | --- | --- | --- | --- |
| Windows DPAPI | `NC_HWKEY_PROVIDER_WINDOWS_DPAPI` | Live (`seal`/`unseal`) | Built-in on `_WIN32` | Always selected on Windows | Uses `CryptProtectData` / `CryptUnprotectData` with `CRYPTPROTECT_UI_FORBIDDEN`. Asymmetric handle ops return `E245_HWKEY_BACKEND_UNAVAILABLE`. |
| macOS Keychain | `NC_HWKEY_PROVIDER_MACOS_KEYCHAIN` | Hook / Probe | `-DNC_HWKEY_ENABLE_KEYCHAIN` | `/usr/bin/security` exists (`F_OK`) | Dispatches to `nc_hwkey_keychain_*` hooks when enabled on `__APPLE__`. |
| Linux TPM2 | `NC_HWKEY_PROVIDER_TPM2_TSS2` | Hook / Probe | `-DNC_HWKEY_ENABLE_TPM2` | `/dev/tpmrm0` (preferred kernel RM) or `/dev/tpm0` (`F_OK`, plus `R_OK \| W_OK` access check) | Dispatches to `nc_hwkey_tpm2_*` hooks when enabled. Non-root callers typically need `tss` group membership or udev rules for `rw` access. |
| Linux Secret Service | `NC_HWKEY_PROVIDER_SECRET_TOOL` | Hook / Probe | `-DNC_HWKEY_ENABLE_SECRET_TOOL` | `/usr/bin/secret-tool` or `/bin/secret-tool` exists **and** non-empty `DBUS_SESSION_BUS_ADDRESS` | Dispatches to `nc_hwkey_secret_tool_*` hooks when enabled. Used as desktop fallback when no TPM device node is present. |
| None | `NC_HWKEY_PROVIDER_NONE` | Fail-closed |: | No provider detected | Returns `E245_HWKEY_BACKEND_UNAVAILABLE` on handle ops and on `seal`/`unseal` when `NC_HWKEY_STRICT_HW=1`. |

## Runtime Capability Probe & Diagnostics

- `nc_hwkey_probe_linux()` (non-Windows) returns a `nc_hwkey_linux_probe_t`
  struct with non-destructive `access()` / `getenv()` checks:
  - `tpmrm0_exists`, `tpmrm0_accessible` (`/dev/tpmrm0`: `F_OK` and `R_OK | W_OK`)
  - `tpm0_exists`, `tpm0_accessible` (`/dev/tpm0`: `F_OK` and `R_OK | W_OK`)
  - `secret_tool_exists` (`/usr/bin/secret-tool` or `/bin/secret-tool`)
  - `dbus_session_available` (`DBUS_SESSION_BUS_ADDRESS` is non-null and non-empty)
  - `recommended_provider` (TPM2 if device node exists, else Secret Service if
    both `secret-tool` and D-Bus session are available, else `NONE`)
- `nc_hwkey_probe_provider()` wraps the platform check (Windows DPAPI, macOS
  Keychain on `__APPLE__`, then `nc_hwkey_probe_linux().recommended_provider`).
- `nc_hwkey_backend_info()` returns a thread-local diagnostic string containing
  no key material or secrets:
  - Unix format: `provider=<active> strict_hw=<0|1> detected=<probe> tpmrm0=<none|exists|rw> tpm0=<none|exists|rw> secret_tool=<0|1> dbus=<0|1>`
  - Windows format: `provider=windows_dpapi strict_hw=<0|1> detected=windows_dpapi asymmetric=unavailable`
