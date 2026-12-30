# Changelog

## [Unreleased]

## 4.0.0

- Sync extension with Nomancry `v4.0.0` (`defer`, `provide`, LIFO cleanup, `nc verify`, ML-DSA-65 lock verification, and 17th MCP tool).
- Add one-click LSP Quick Fix for compiler `suggested_patch` diagnostics: directly applicable patches (such as `E203_IMMUTABLE_ASSIGN` and `E206_UNKNOWN_CAPABILITY` typos) apply a workspace edit; advisory hints surface via **Nomancry: Show Suggested Patch**.
- Update homepage to `nomancry-inprod.github.io/nomancry` and align Marketplace keywords with the Nomancry brand.

## 3.5.0

- Sync extension with Nomancry `v3.5.0` (LSP `signatureHelp`, `references`, `rename`, `workspace/symbol`, `semanticTokens/full`, UTF-16 safety, DAP breakpoint/stepping fixes, and `102` stable stdlib packages).

## 3.4.0

- Sync lockfile metadata (`nc` `3.4.0`) and Tree-sitter grammar version (`3.4.0`).
- Highlight `async`, `await`, `const`, `macro`, `test`, `mock`, and block comments (`/* ... */`).
- Gate fallback CLI document formatter so it only runs when the Nomancry LSP server is disabled, avoiding duplicate formatting edits.

## 3.3.1

- Sync extension version with Nomancry `v3.3.1`.
- Fix `package.json` grammar `scopeName` mismatch (`source.nc` → `source.nc`) and duplicate keyword.
- Fix `test/smoke.js` extension ID (`Bitx.nc-lang` → `Bitx.nc`).
- Highlight `f"..."` interpolated strings, attribute arguments (`#[derive(Json)]`), range operators (`..`, `..=`), and `GPU.Compute` capability.

## 3.2.0

- Sync extension version with Nomancry `v3.2.0`.
- Add `invariant` contract keyword highlighting.

## 1.3.1

Initial release with Nomancry syntax highlighting, snippets, language server support and commands for checking and auditing files.
