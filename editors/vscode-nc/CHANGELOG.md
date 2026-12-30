# Changelog

## 4.0.0

- Sync extension with Nomancry `v4.0.0`.
- Add one-click LSP Quick Fix for compiler `suggested_patch` diagnostics and the **Nomancry: Show Suggested Patch** command.
- Update homepage and keywords to the Nomancry brand.

## 3.2.0

- Initial release of `vscode-nc` (Wave 13 Track 4).
- Added full TextMate grammar covering Nomancry keywords, capabilities, attributes, primitive/generic types, operators, strings, f-strings, numbers, and comments.
- Added `language-configuration.json` with comments, brackets, auto-closing/surrounding pairs, folding, indentation rules, and word pattern.
- Added practical developer snippets (`fn`, `fnet`, `fcontract`, `struct`, `test`, `match res`, `match opt`).
- Added zero-dependency Node.js stdio LSP client (`src/extension.js`) supporting diagnostics, hover, completion, go-to-definition, document symbols, inlay hints, and formatting/format-on-save.
