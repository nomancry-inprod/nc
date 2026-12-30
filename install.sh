#!/bin/sh
# Nomancry installer (POSIX sh, curl | sh compatible)
# Repository: https://github.com/nomancry-inprod/nomancry
# Release assets & checksums convention from .github/workflows/release.yml:
#   nc-linux-x86_64.tar.gz   (x86_64-unknown-linux-gnu)
#   nc-linux-arm64.tar.gz    (aarch64-unknown-linux-gnu)
#   nc-macos-arm64.tar.gz    (aarch64-apple-darwin)
#   nc-macos-x86_64.tar.gz   (x86_64-apple-darwin)
#   nc-windows-x86_64.zip    (x86_64-pc-windows-msvc)
#   SHA256SUMS               (sha256sum output for all release archives)

set -eu

REPO="nomancry-inprod/nomancry"
GITHUB_BASE_URL="${NC_GITHUB_BASE_URL:-https://github.com}"
DEFAULT_VERSION="latest"
DEFAULT_PREFIX="${HOME:-/usr/local}/.local"

usage() {
    cat <<'EOF'
Usage: install.sh [OPTIONS]

Install the Nomancry compiler binary from official GitHub Releases.
If no prebuilt binary is published for the current platform (HTTP 404), the
installer automatically falls back to building the requested release tag from
source with cargo.

Options:
  --version <ver>    Release version to install (e.g. 0.0.41, v0.0.41, or latest)
                     [default: latest; env: NC_VERSION]
  --prefix <dir>     Installation prefix; binary goes to <dir>/bin/nc
                     [default: $HOME/.local; env: NC_PREFIX]
  --from-source      Build and install from source using cargo
  --no-modify-path   Do not edit shell profile files to add <prefix>/bin to PATH
                     [env: NC_NO_MODIFY_PATH=1]
  --dry-run          Print the resolved target, URLs, and install plan without
                     downloading or modifying any files
  --insecure         Allow installation if SHA-256 verification cannot be
                     performed (NOT recommended)
  -q, --quiet        Suppress informational output (errors still print)
  -h, --help         Show this help message and exit

Examples:
  curl -fsSL https://raw.githubusercontent.com/nomancry-inprod/setup-nc/main/install.sh | sh
  sh install.sh --version v0.0.41 --prefix /usr/local
  sh install.sh --from-source --prefix "$HOME/.local"
  sh install.sh --dry-run
EOF
}

log() {
    [ "${QUIET:-0}" -eq 0 ] || return 0
    printf 'nc-install: %s\n' "$*" >&2
}

die() {
    printf 'nc-install: error: %s\n' "$*" >&2
    exit 1
}

detect_asset() {
    os="$(uname -s 2>/dev/null || printf 'unknown')"
    arch="$(uname -m 2>/dev/null || printf 'unknown')"

    case "$os" in
        Linux)
            os_name="linux"
            archive_ext="tar.gz"
            ;;
        Darwin)
            os_name="macos"
            archive_ext="tar.gz"
            ;;
        MINGW*|MSYS*|CYGWIN*)
            os_name="windows"
            archive_ext="zip"
            ;;
        *)
            die "unsupported operating system: $os"
            ;;
    esac

    case "$arch" in
        x86_64|amd64)
            arch_name="x86_64"
            ;;
        arm64|aarch64)
            arch_name="arm64"
            ;;
        *)
            die "unsupported CPU architecture: $arch (on $os)"
            ;;
    esac

    if [ "$os_name" = "windows" ]; then
        if [ "$arch_name" != "x86_64" ]; then
            die "unsupported Windows architecture: $arch (only nc-windows-x86_64.zip is published)"
        fi
        printf 'nc-windows-x86_64.zip'
    else
        printf 'nc-%s-%s.%s' "$os_name" "$arch_name" "$archive_ext"
    fi
}

normalize_version() {
    raw="$1"
    if [ -z "$raw" ]; then
        die "--version requires a non-empty value"
    fi
    case "$raw" in
        latest)
            printf 'latest'
            ;;
        v*)
            printf '%s' "$raw"
            ;;
        *)
            printf 'v%s' "$raw"
            ;;
    esac
}

find_downloader() {
    if command -v curl >/dev/null 2>&1; then
        printf 'curl'
    elif command -v wget >/dev/null 2>&1; then
        printf 'wget'
    else
        die "neither curl nor wget is available"
    fi
}

download_file() {
    dl_tool="$1"
    dl_url="$2"
    dl_dest="$3"
    case "$dl_tool" in
        curl)
            case "$dl_url" in
                https://*)
                    curl -fsSL --proto '=https' --tlsv1.2 -o "$dl_dest" "$dl_url"
                    ;;
                *)
                    curl -fsSL -o "$dl_dest" "$dl_url"
                    ;;
            esac
            ;;
        wget)
            wget -qO "$dl_dest" "$dl_url"
            ;;
        *)
            die "unknown downloader: $dl_tool"
            ;;
    esac
}

# Downloads a release asset and returns 44 specifically on HTTP 404.
download_asset_checked() {
    dl_tool="$1"
    dl_url="$2"
    dl_dest="$3"
    case "$dl_tool" in
        curl)
            case "$dl_url" in
                https://*)
                    dl_code="$(curl -sSL --proto '=https' --tlsv1.2 -w '%{http_code}' -o "$dl_dest" "$dl_url" || true)"
                    ;;
                *)
                    dl_code="$(curl -sSL -w '%{http_code}' -o "$dl_dest" "$dl_url" || true)"
                    ;;
            esac
            case "$dl_code" in
                200) return 0 ;;
                404) rm -f "$dl_dest"; return 44 ;;
                *)   rm -f "$dl_dest"; die "failed to download $dl_url (HTTP ${dl_code:-000})" ;;
            esac
            ;;
        wget)
            dl_err="${dl_dest}.wget.err"
            if wget --server-response -qO "$dl_dest" "$dl_url" 2>"$dl_err"; then
                rm -f "$dl_err"
                return 0
            fi
            if grep -qE 'HTTP/[0-9.]+ 404' "$dl_err"; then
                rm -f "$dl_dest" "$dl_err"
                return 44
            fi
            rm -f "$dl_dest" "$dl_err"
            die "failed to download $dl_url"
            ;;
        *)
            die "unknown downloader: $dl_tool"
            ;;
    esac
}

resolve_release_tag() {
    dl_tool="$1"
    req_ver="$2"
    if [ "$req_ver" != "latest" ]; then
        printf '%s' "$req_ver"
        return 0
    fi
    latest_url="$GITHUB_BASE_URL/$REPO/releases/latest"
    case "$dl_tool" in
        curl)
            case "$latest_url" in
                https://*)
                    eff_url="$(curl -fsSL --proto '=https' --tlsv1.2 -o /dev/null -w '%{url_effective}' "$latest_url")"
                    ;;
                *)
                    eff_url="$(curl -fsSL -o /dev/null -w '%{url_effective}' "$latest_url")"
                    ;;
            esac
            res_tag="${eff_url##*/}"
            ;;
        wget)
            eff_url="$(wget --max-redirect=0 --server-response -O /dev/null "$latest_url" 2>&1 \
                | awk 'tolower($1) == "location:" { print $2; exit }' \
                | tr -d '\r')"
            res_tag="${eff_url##*/}"
            ;;
        *)
            die "unknown downloader: $dl_tool"
            ;;
    esac
    if [ -z "$res_tag" ] || [ "$res_tag" = "latest" ] || [ "$res_tag" = "releases" ]; then
        die "could not resolve latest release tag from $latest_url"
    fi
    printf '%s' "$res_tag"
}

require_cargo() {
    ctx_msg="$1"
    if command -v cargo >/dev/null 2>&1; then
        return 0
    fi
    case "$(uname -s 2>/dev/null || printf 'unknown')" in
        Darwin)
            die "cargo is required to $ctx_msg. Install Rust from https://rustup.rs or install via Homebrew: brew install nomancry-inprod/tap/nc"
            ;;
        *)
            die "cargo is required to $ctx_msg. Install Rust from https://rustup.rs"
            ;;
    esac
}

install_binary_file() {
    src_file="$1"
    dst_dir="$2"
    dst_path="$3"
    mkdir -p "$dst_dir"
    staged_file="${dst_path}.tmp.$$"
    if command -v install >/dev/null 2>&1; then
        install -m 0755 "$src_file" "$staged_file"
    else
        cp "$src_file" "$staged_file"
        chmod 0755 "$staged_file"
    fi
    mv -f "$staged_file" "$dst_path"
}

verify_installed_bin() {
    bin_path="$1"
    if installed_ver="$("$bin_path" --version 2>&1)"; then
        log "Verified: $installed_ver"
    else
        die "installed binary at $bin_path failed to execute (--version check failed)"
    fi
}

install_from_source_tag() {
    src_dl="$1"
    src_tag="$2"
    src_tmp="$3"
    src_bin_name="$4"
    src_bin_dir="$5"
    src_install_path="$6"

    require_cargo "build Nomancry $src_tag from source"

    src_url="$GITHUB_BASE_URL/$REPO/archive/refs/tags/$src_tag.tar.gz"
    src_archive="$src_tmp/nomancry-$src_tag.tar.gz"
    src_extract="$src_tmp/src"
    mkdir -p "$src_extract"

    log "Downloading source archive $src_url"
    download_file "$src_dl" "$src_url" "$src_archive"

    log "Extracting source archive for $src_tag"
    tar -xzf "$src_archive" -C "$src_extract"

    src_manifest="$(find "$src_extract" -maxdepth 2 -type f -name 'Cargo.toml' | head -n 1 || true)"
    if [ -z "$src_manifest" ]; then
        die "source archive for $src_tag did not contain Cargo.toml"
    fi
    src_dir="$(dirname "$src_manifest")"

    log "Building Nomancry $src_tag from source with cargo build --release --locked"
    if [ -f "$src_dir/Cargo.lock" ]; then
        (cd "$src_dir" && cargo build --release --locked)
    else
        (cd "$src_dir" && cargo build --release)
    fi

    built_bin="$src_dir/target/release/$src_bin_name"
    [ -f "$built_bin" ] || die "cargo build succeeded but $built_bin was not found"

    install_binary_file "$built_bin" "$src_bin_dir" "$src_install_path"
    log "Installed binary built from source ($src_tag) to $src_install_path"
}

find_sha256_tool() {
    if command -v sha256sum >/dev/null 2>&1; then
        printf 'sha256sum'
    elif command -v shasum >/dev/null 2>&1; then
        printf 'shasum'
    else
        printf 'none'
    fi
}

compute_sha256() {
    tool="$1"
    file="$2"
    case "$tool" in
        sha256sum)
            sha256sum "$file" | awk '{print $1}'
            ;;
        shasum)
            shasum -a 256 "$file" | awk '{print $1}'
            ;;
        *)
            die "no SHA-256 tool available"
            ;;
    esac
}

extract_expected_sha256() {
    sums_file="$1"
    asset_name="$2"
    awk -v target="$asset_name" '
        {
            name = $2
            sub(/^\*/, "", name)
            if (name == target) {
                print $1
                exit 0
            }
        }
    ' "$sums_file"
}

extract_archive() {
    archive_path="$1"
    dest_dir="$2"
    case "$archive_path" in
        *.tar.gz)
            tar -xzf "$archive_path" -C "$dest_dir"
            ;;
        *.zip)
            if command -v unzip >/dev/null 2>&1; then
                unzip -q "$archive_path" -d "$dest_dir"
            else
                if command -v pwsh >/dev/null 2>&1; then
                    ps_bin="pwsh"
                elif command -v powershell.exe >/dev/null 2>&1; then
                    ps_bin="powershell.exe"
                elif command -v powershell >/dev/null 2>&1; then
                    ps_bin="powershell"
                else
                    die "neither unzip nor PowerShell (pwsh/powershell.exe) is available to extract $archive_path"
                fi
                ps_src="$archive_path"
                ps_dst="$dest_dir"
                if command -v cygpath >/dev/null 2>&1; then
                    ps_src="$(cygpath -w "$archive_path")"
                    ps_dst="$(cygpath -w "$dest_dir")"
                fi
                NC_ZIP_SRC="$ps_src" NC_ZIP_DST="$ps_dst" "$ps_bin" \
                    -NoProfile -NonInteractive -Command \
                    'Expand-Archive -LiteralPath $env:NC_ZIP_SRC -DestinationPath $env:NC_ZIP_DST -Force'
            fi
            ;;
        *)
            die "unsupported archive format: $archive_path"
            ;;
    esac
}

configure_path() {
    target_bin_dir="$1"
    no_mod="$2"

    case ":${PATH:-}:" in
        *":$target_bin_dir:"*)
            return 0
            ;;
    esac

    if [ "$no_mod" -eq 1 ] || [ -n "${CI:-}" ] || [ -n "${GITHUB_ACTIONS:-}" ] || [ -z "${HOME:-}" ]; then
        log "Note: $target_bin_dir is not in your PATH. Add it with:"
        log "  export PATH=\"$target_bin_dir:\$PATH\""
        return 0
    fi

    shell_name="$(basename "${SHELL:-sh}")"
    host_os="$(uname -s 2>/dev/null || printf 'unknown')"
    case "$shell_name" in
        zsh)
            prof_file="${ZDOTDIR:-$HOME}/.zshrc"
            prof_shell="zsh"
            ;;
        bash)
            if [ "$host_os" = "Darwin" ] && [ ! -f "$HOME/.bashrc" ]; then
                prof_file="$HOME/.bash_profile"
            else
                prof_file="$HOME/.bashrc"
            fi
            prof_shell="bash"
            ;;
        fish)
            prof_file="${XDG_CONFIG_HOME:-$HOME/.config}/fish/config.fish"
            prof_shell="fish"
            ;;
        *)
            prof_file="$HOME/.profile"
            prof_shell="sh"
            ;;
    esac

    case "$target_bin_dir" in
        "$HOME"/*)
            path_expr="\$HOME/${target_bin_dir#"$HOME"/}"
            ;;
        *)
            path_expr="$target_bin_dir"
            ;;
    esac

    if [ -f "$prof_file" ] && (grep -Fq "$target_bin_dir" "$prof_file" || grep -Fq "$path_expr" "$prof_file"); then
        log "PATH entry already present in $prof_file"
        return 0
    fi

    mkdir -p "$(dirname "$prof_file")"
    if [ "$prof_shell" = "fish" ]; then
        {
            printf '\n# Added by Nomancry installer\n'
            printf 'fish_add_path "%s"\n' "$path_expr"
        } >> "$prof_file"
    else
        {
            printf '\n# Added by Nomancry installer\n'
            printf 'export PATH="%s:$PATH"\n' "$path_expr"
        } >> "$prof_file"
    fi
    log "Added $target_bin_dir to $prof_file (restart your shell or run: export PATH=\"$target_bin_dir:\$PATH\")"
}

main() {
    version="${NC_VERSION:-$DEFAULT_VERSION}"
    version_explicit=0
    if [ -n "${NC_VERSION:-}" ]; then
        version_explicit=1
    fi
    prefix="${NC_PREFIX:-$DEFAULT_PREFIX}"
    from_source=0
    dry_run=0
    insecure=0
    QUIET=0
    no_modify_path=0
    if [ "${NC_NO_MODIFY_PATH:-0}" = "1" ]; then
        no_modify_path=1
    fi

    while [ $# -gt 0 ]; do
        case "$1" in
            --version)
                [ $# -ge 2 ] || die "--version requires a value"
                version="$2"
                version_explicit=1
                shift 2
                ;;
            --version=*)
                version="${1#--version=}"
                version_explicit=1
                shift
                ;;
            --prefix)
                [ $# -ge 2 ] || die "--prefix requires a value"
                prefix="$2"
                shift 2
                ;;
            --prefix=*)
                prefix="${1#--prefix=}"
                shift
                ;;
            --from-source)
                from_source=1
                shift
                ;;
            --no-modify-path)
                no_modify_path=1
                shift
                ;;
            --dry-run)
                dry_run=1
                shift
                ;;
            --insecure)
                insecure=1
                shift
                ;;
            -q|--quiet)
                QUIET=1
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                die "unknown option: $1 (try --help)"
                ;;
        esac
    done

    [ -n "$prefix" ] || die "--prefix requires a non-empty directory"
    version="$(normalize_version "$version")"
    asset="$(detect_asset)"

    if [ "$version" = "latest" ]; then
        base_url="$GITHUB_BASE_URL/$REPO/releases/latest/download"
    else
        base_url="$GITHUB_BASE_URL/$REPO/releases/download/$version"
    fi

    archive_url="$base_url/$asset"
    checksums_url="$base_url/SHA256SUMS"
    bin_dir="${prefix%/}/bin"
    case "$asset" in
        *.zip)
            bin_name="nc.exe"
            ;;
        *)
            bin_name="nc"
            ;;
    esac
    install_path="$bin_dir/$bin_name"
    sha_tool="$(find_sha256_tool)"

    if [ "$dry_run" -eq 1 ]; then
        printf 'Dry run: no files will be downloaded or modified.\n'
        printf '  repo:        %s\n' "$REPO"
        printf '  mode:        %s\n' "$([ "$from_source" -eq 1 ] && printf 'from-source' || printf 'binary-release')"
        printf '  version:     %s\n' "$version"
        printf '  asset:       %s\n' "$asset"
        printf '  archive URL: %s\n' "$archive_url"
        printf '  checksums:   %s\n' "$checksums_url"
        printf '  sha256 tool: %s\n' "$sha_tool"
        printf '  insecure:    %s\n' "$insecure"
        printf '  destination: %s\n' "$install_path"
        exit 0
    fi

    if [ "$from_source" -eq 1 ]; then
        if [ -f "Cargo.toml" ] && [ "$version_explicit" -eq 0 ]; then
            require_cargo "--from-source installation"
            log "Building Nomancry from local checkout with cargo build --release"
            if [ -f "Cargo.lock" ]; then
                cargo build --release --locked
            else
                cargo build --release
            fi
            [ -f "target/release/$bin_name" ] || die "cargo build succeeded but target/release/$bin_name was not found"
            install_binary_file "target/release/$bin_name" "$bin_dir" "$install_path"
            log "Installed binary built from local source to $install_path"
        else
            downloader="$(find_downloader)"
            tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/nc-install.XXXXXX")"
            cleanup() {
                rm -rf "$tmp_dir"
            }
            trap cleanup EXIT INT TERM
            resolved_tag="$(resolve_release_tag "$downloader" "$version")"
            install_from_source_tag "$downloader" "$resolved_tag" "$tmp_dir" "$bin_name" "$bin_dir" "$install_path"
        fi
        verify_installed_bin "$install_path"
        configure_path "$bin_dir" "$no_modify_path"
        exit 0
    fi

    downloader="$(find_downloader)"
    tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/nc-install.XXXXXX")"
    cleanup() {
        rm -rf "$tmp_dir"
    }
    trap cleanup EXIT INT TERM

    archive_path="$tmp_dir/$asset"
    sums_path="$tmp_dir/SHA256SUMS"
    verified=0

    log "Downloading $archive_url"
    dl_rc=0
    download_asset_checked "$downloader" "$archive_url" "$archive_path" || dl_rc=$?

    if [ "$dl_rc" -eq 44 ]; then
        resolved_tag="$(resolve_release_tag "$downloader" "$version")"
        log "No prebuilt binary ($asset) published for $resolved_tag; falling back to building from source"
        install_from_source_tag "$downloader" "$resolved_tag" "$tmp_dir" "$bin_name" "$bin_dir" "$install_path"
        verify_installed_bin "$install_path"
        configure_path "$bin_dir" "$no_modify_path"
        exit 0
    fi

    if [ "$insecure" -eq 1 ]; then
        log "WARNING: --insecure specified; skipping SHA-256 verification"
    else
        if [ "$sha_tool" = "none" ]; then
            die "neither sha256sum nor shasum found; refusing unverified install (pass --insecure to override)"
        fi
        log "Downloading $checksums_url"
        if ! download_file "$downloader" "$checksums_url" "$sums_path"; then
            die "failed to download SHA256SUMS; refusing unverified install (pass --insecure to override)"
        fi
        expected_sha="$(extract_expected_sha256 "$sums_path" "$asset")"
        if [ -z "$expected_sha" ]; then
            die "checksum entry for $asset not found in SHA256SUMS; refusing unverified install (pass --insecure to override)"
        fi
        actual_sha="$(compute_sha256 "$sha_tool" "$archive_path")"
        case "$expected_sha" in
            *[!0-9a-fA-F]*)
                die "invalid checksum format in SHA256SUMS for $asset"
                ;;
        esac
        if [ "${#expected_sha}" -ne 64 ]; then
            die "unexpected checksum length in SHA256SUMS for $asset"
        fi
        expected_lower="$(printf '%s' "$expected_sha" | tr 'A-F' 'a-f')"
        actual_lower="$(printf '%s' "$actual_sha" | tr 'A-F' 'a-f')"
        if [ "$expected_lower" != "$actual_lower" ]; then
            die "SHA-256 mismatch for $asset (expected $expected_lower, got $actual_lower)"
        fi
        verified=1
        log "SHA-256 verified ($sha_tool): $actual_lower"
    fi

    extract_archive "$archive_path" "$tmp_dir"
    [ -f "$tmp_dir/$bin_name" ] || die "expected binary '$bin_name' not found inside $asset"

    install_binary_file "$tmp_dir/$bin_name" "$bin_dir" "$install_path"

    if [ "$verified" -eq 1 ]; then
        log "Installed verified binary to $install_path"
    else
        log "Installed UNVERIFIED binary to $install_path"
    fi

    verify_installed_bin "$install_path"
    configure_path "$bin_dir" "$no_modify_path"
}

main "$@"
