---
lang: en
alt_url: /th/download
title: Download
---

# Download Nomancry

[Get the latest release on GitHub](https://github.com/nomancry-inprod/nomancry/releases/latest) or [try the browser playground](./playground). Choose the archive for your system from **Assets**.

| System | Archive |
| --- | --- |
| Windows x64 | `nc-windows-x86_64.zip` |
| macOS Apple silicon | `nc-macos-arm64.tar.gz` |
| macOS Intel | `nc-macos-x86_64.tar.gz` |
| Linux x64 (glibc) | `nc-linux-x86_64.tar.gz` |
| Linux ARM64 (glibc) | `nc-linux-arm64.tar.gz` |

Compare the archive's SHA-256 digest with the matching entry in **SHA256SUMS**. Use `Get-FileHash` in PowerShell, `shasum -a 256` on macOS or `sha256sum` on Linux.

Extract the archive and add the directory containing `nc` or `nc.exe` to your PATH. Open a fresh terminal in the extracted folder.

```sh
nc --version
nc check hello.nc
nc run hello.nc
```

**Native builds** need a C compiler. Install GCC or Clang on Linux, Xcode Command Line Tools on macOS, or Clang or Zig on Windows. Set `CC` to select a compiler executable. The runtime is included in Nomancry.

## One-line installers

The [`nomancry-inprod/setup-nc`](https://github.com/nomancry-inprod/setup-nc) scripts install the latest release (4.0.0 at the time of writing) and check the download against its published SHA-256 checksum.

macOS and Linux (installs to `~/.local/bin`; add it to your PATH if it isn't there):

```sh
curl -fsSL https://raw.githubusercontent.com/nomancry-inprod/setup-nc/main/install.sh | sh
```

Windows x64, in PowerShell (installs to `%LOCALAPPDATA%\Programs\nc` and adds it to your user PATH):

```powershell
irm https://raw.githubusercontent.com/nomancry-inprod/setup-nc/main/install.ps1 | iex
```

## Build from source with Cargo

Nomancry is not published on crates.io. With Rust and Git installed, build the 4.0.0 tag from GitHub:

```sh
cargo install --locked --git https://github.com/nomancry-inprod/nomancry --tag v4.0.0 nc
```

## GitHub Actions

Pin the action to this commit. The `v1` tag is older and cannot install 4.0.0.

```yaml
- uses: nomancry-inprod/setup-nc@2e74ff0d5298aa0c33d4b4d3bab0555cb6389bef
  with:
    version: v4.0.0
```

## Homebrew and Scoop

The [Homebrew tap](https://github.com/nomancry-inprod/homebrew-tap) works on macOS and Linux:

```sh
brew install nomancry-inprod/tap/nc
```

The [Scoop bucket](https://github.com/nomancry-inprod/scoop-bucket) works on Windows x64:

```powershell
scoop bucket add nomancry-inprod https://github.com/nomancry-inprod/scoop-bucket
scoop install nc
```

Neither installs a C compiler.

## WinGet on Windows x64

On Windows with WinGet 1.28.0 or newer:

```powershell
winget install NomancryLang.Nomancry
```

The `nc` command is added to your PATH as a portable alias. Manifests live under `packaging/winget/` and are validated in CI.

## Visual Studio Code

Install the **Nomancry Language** extension (`Bitx.nc`) from the [Visual Studio Marketplace](https://marketplace.visualstudio.com/items?itemName=Bitx.nc) or [Open VSX](https://open-vsx.org/extension/Bitx/nc), or run:

```sh
code --install-extension Bitx.nc
```

Alternatively, download the [Nomancry extension VSIX](https://github.com/nomancry-inprod/nomancry/releases/download/v4.0.0/nc-lang-4.0.0.vsix) and compare its digest with the [VSIX checksum](https://github.com/nomancry-inprod/nomancry/releases/download/v4.0.0/nc-lang-4.0.0.vsix.sha256), then run `code --install-extension nc-lang-4.0.0.vsix` or select **Extensions → Install from VSIX** in VS Code.

Open a `.nc` file for highlighting and snippets. Install the compiler separately for diagnostics, hover, F12, formatting and one-click Quick Fixes. In a trusted workspace, set `nc.executablePath` to the absolute executable path if Nomancry is outside PATH. Run **Nomancry: Restart Language Server**, then try **Nomancry: Check Current File**, **Nomancry: Audit Current File**, or a suggested patch Quick Fix from the lightbulb menu.

[Create your first project](./getting-started)
