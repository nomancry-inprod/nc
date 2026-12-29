# NC Roadmap (`v3.7` → `v4.0`)

Baseline: `nc 3.6.0` (`nomancry-inprod/nomancry`, tag `v3.6.0`, `main` @ `e1fc54b`).
This roadmap defines the 4-Wave plan across the 12-repository `nomancry-inprod` ecosystem.
Historical details live in [`CHANGELOG.md`](CHANGELOG.md), language rules and error codes in
[`SPEC.md`](SPEC.md), and package maturity guarantees in [`STABILITY.md`](STABILITY.md).

Legend: `[x]` shipped · `[~]` in progress / partial · `[ ]` planned

- [x] Direct Windows and Linux child processes under `Proc`, with literal arguments, per-child working directories for synchronous builds, and owned tokens for service shutdown. See [native processes](docs/native-processes.md).

---

## Wave 1 (`v3.7`) — Zero-Friction Onboarding & Performance Parity

Goal: remove every friction point a new user hits on `README.md` and bring string hot paths closer to C99/Rust.

- [ ] **String performance (`runtime/nc_rt.h`):** use `nc_str_len_fast` cached lengths in string helpers
  (`nc_str_eq`, `nc_str_starts_with`, `nc_str_slice`, `nc_str_concat`), evolve toward length-headered/SSO
  dynamic strings, and refresh `bench/CROSS_LANG.md`.
- [ ] **Strict `#[no_heap]` link-time test:** automated test compiling a `#[no_heap]` unit with
  `-DNC_NO_HEAP=1` to confirm zero `malloc`/`calloc`/`realloc` references.
- [~] **One-command onboarding:** sync `nomancry-inprod/setup-nc` tags so `@v1` / `@v3` installs latest `nc`,
  remove duplicate `setup-nc` copies in `nomancry` (`.github/actions/setup-nc/`, `tools/setup-nc-v2/`)
  once unreferenced, and automate `homebrew-tap` / `scoop-bucket` updates on release.
- [~] **Docs & registry clean slate:** sync `STABILITY.md` header to `v3.6.0+` / actual stable count,
  publish `v3.7.0` release notes, and publish ML-DSA-65 signed `nc_*` packages in `nomancry-inprod/registry`.

---

## Wave 2 (`v3.8`) — Unified `ncp-*` Reference Cloud Stack

Goal: turn the 6 standalone pure-`.nc` daemons into one connected, lockstep-tested reference stack
with zero `FFI` and zero `Proc`.

- [ ] **End-to-end connected mesh:** `ncp-gateway` (`:7435`) → `ncp-vault` (`:7434`, linear `SecretLease`)
  → `ncp-db` (`:7432`) → `ncp-broker` (`:7433`) → `ncp-storage` (`:7437`) → `ncp-metrics` (`:7436`).
- [ ] **Shared signed packages:** extract repeated helper modules (`merkle.nc`, wire framing) into
  ML-DSA-65 signed packages consumed via `nc.lock`.
- [ ] **Cross-repo lockstep CI:** run `nc check` / `nc test` across all 6 `ncp-*` repos on `nomancry` changes.
- [~] **Legacy ref cleanup:** remove stale `strata`/`conduit`/`veil`/`aegis`/`pulse`/`stash` names in
  docs, scripts, and examples across all 6 repos.

---

## Wave 3 (`v3.9`) — Proof-Carrying AI Agent Loop

Goal: make the AI write → check → prove → test → review loop sub-50ms and cryptographically auditable.

- [ ] **Sub-50ms dev loop:** precompiled `nc_rt.o` cache by profile/flags + connect `tools/nc-cranelift/`
  via `--backend auto|cranelift|c99`.
- [ ] **Contract-verified sanitization:** upgrade `untrusted[T] -> T` so taint removal requires a
  validator with a `post` contract checked by `nc prove` or `nc fuzz` instead of bare `trust(...)`.
- [~] **Turnkey GitHub PR capability gate:** add optional `audit-pr` mode in `nomancry-inprod/setup-nc`
  running `nc audit --diff --autonomy-gate` and posting a concise summary to `$GITHUB_STEP_SUMMARY`.
- [ ] **Stdlib & tooling polish:** directory traversal, streaming `stdout`, CSV/TOML encoders, timezone
  helpers, and async reactor-integrated `Deception.Tarpit`.

---

## Wave 4 (`v4.0`) — Production Trust & Language Freeze

Goal: production-grade trust boundaries, audited crypto, and frozen `4.0` language/ABI stability.

- [ ] **Independent crypto audit:** third-party audit of `runtime/nc_crypto_audited.h` and PQC stack;
  align `Ed25519 + ML-DSA-65` with finalized IETF/CFRG hybrid signature draft.
- [ ] **Native `Crypto.HardwareKey` providers:** Windows CNG/TPM, macOS Keychain/Secure Enclave,
  and Linux Kernel Keyring/TPM2 (`tpm2-tss`).
- [ ] **Hardening & GPU completeness:** default-on Clang CFI under `--hardened`, WGSL deterministic
  fixed-order reductions, `uses [GPU.Compute]` host stubs, and `naga-cli`/`tint` CI gate.
- [ ] **Language & ABI `4.0` freeze:** lock `SPEC.md`, diagnostic codes `E1xx–E2xx`, C99 ABI, and ship
  a live hosted playground + demo running on the `ncp-*` stack.

---

## Already Shipped Baseline (`v0.1` – `v3.6.0` + `main` @ `1dcabd2`)

- **Core:** static/scoped capabilities (`uses [...]`), `struct`/`enum`/`match`, generics, closures,
  `trait`/`impl`, hygienic macros, `const` eval, `linear struct`, `secret[T]`, `untrusted[T]`, `canary[T]`,
  `#[no_heap]` + `-DNC_NO_HEAP=1`, `pre`/`post` contracts, Z3 + interval prover, Perceus RC + borrow inference.
- **Backends & Perf:** ISO C99 (incremental module cache, `restrict`/`static inline`, `--hardened`, `--static`),
  cross-OS kernel sandbox (`seccomp-bpf`/Landlock, Seatbelt, Win32 Job Object), portable SIMD (27 builtins),
  `extern "C"` FFI + `nc bindgen`, `wasm32-wasi`/`wasm32-browser`, WGSL codegen, `tools/nc-cranelift/`.
- **Tooling & Ecosystem:** `nc fmt`/`test`/`fuzz`/`bench`/`prove`/`audit`/`cap-diff`/`attest`/`doc`/`dap`/`lsp`,
  `#line` source maps, **17 MCP tools** (incl. `nc_bench_summary`), 15 built-in zero-import stdlib modules,
  `nc make`, typed routing, `#[derive(Json, OpenApi, Validate, Default, Hash, Ord, Row)]`,
  ML-DSA-65 signed registry, and **default-on signature verification in `nc lock`** (`E266_REGISTRY_SIGNATURE_REQUIRED`).

## Release Gates
- [x] Zero external Rust crate dependencies (`Cargo.toml` `[dependencies]` empty).
- [x] Strict ISO C99 runtime (`-Wall -Wextra -Werror`, ASan/UBSan/LSan on Linux CI).
- [x] Unit test baseline (`cargo test --bin nc`: 314/314 passing).
- [ ] 4-OS CI parity across Linux, macOS, and Windows (including WGSL validation).
