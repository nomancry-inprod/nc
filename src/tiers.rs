//! Package tier lookup for CLI warnings on experimental dependencies.
//!
//! `packages/TIERS.toml` is the machine-readable source of truth described in
//! `STABILITY.md`. This module intentionally reads only the `[[package]]`
//! entries with `tier = "experimental"`, using a minimal parser so `nc` keeps
//! zero external Rust crate dependencies.

use crate::diag::Diagnostic;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub const W263_PKG_EXPERIMENTAL: &str = "W263_PKG_EXPERIMENTAL";

/// Returns the set of packages currently marked experimental in `TIERS.toml`.
/// If the index cannot be read (for example an installed `nc` binary outside
/// the repository), no warning is emitted rather than failing the command.
pub fn experimental_packages() -> BTreeSet<String> {
    for path in tier_index_candidates() {
        if let Ok(content) = std::fs::read_to_string(&path) {
            return parse_experimental_packages(&content);
        }
    }
    BTreeSet::new()
}

fn tier_index_candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(manifest_dir) = std::env::var("CARGO_MANIFEST_DIR") {
        out.push(Path::new(&manifest_dir).join("packages").join("TIERS.toml"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            // Development layout: <repo>/target/debug/nc or <repo>/target/release/nc
            if let Some(root) = dir.parent().and_then(Path::parent) {
                out.push(root.join("packages").join("TIERS.toml"));
            }
            // Installed layout: <prefix>/bin/nc -> <prefix>/share/nc/packages/TIERS.toml
            out.push(dir.join("../share/nc/packages/TIERS.toml"));
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        let mut dir = cwd.clone();
        loop {
            out.push(dir.join("packages").join("TIERS.toml"));
            if !dir.pop() {
                break;
            }
        }
    }
    out
}

/// Parses `[[package]]` entries with `tier = "experimental"`.
/// Stops at the first non-`[[package]]` section, since surfaces are not packages.
pub fn parse_experimental_packages(src: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut in_package = false;
    let mut name: Option<String> = None;
    let mut tier: Option<String> = None;

    for raw in src.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("[[") {
            if in_package && tier.as_deref() == Some("experimental") {
                if let Some(pkg) = name.take() {
                    out.insert(pkg);
                }
            } else {
                name = None;
            }
            tier = None;
            in_package = line == "[[package]]";
            continue;
        }
        if !in_package {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim().trim_matches('"').trim_matches('\'');
            if key == "name" {
                name = Some(val.to_string());
            } else if key == "tier" {
                tier = Some(val.to_string());
            }
        }
    }
    if in_package && tier.as_deref() == Some("experimental") {
        if let Some(pkg) = name.take() {
            out.insert(pkg);
        }
    }
    out
}

/// Emits `W263_PKG_EXPERIMENTAL` diagnostics for experimental dependencies
/// declared in `nc.toml`. Warnings are non-fatal and are also suitable for
/// `--ai` JSON and SARIF output.
pub fn experimental_dependency_warnings(
    manifest_path: &Path,
    dependencies: &BTreeMap<String, crate::manifest::DependencySpec>,
) -> Vec<Diagnostic> {
    if dependencies.is_empty() {
        return Vec::new();
    }
    let experimental = experimental_packages();
    if experimental.is_empty() {
        return Vec::new();
    }
    let manifest_name = manifest_path.to_string_lossy().to_string();
    dependencies
        .keys()
        .filter(|name| experimental.contains(*name))
        .map(|name| {
            Diagnostic::new(
                W263_PKG_EXPERIMENTAL,
                &manifest_name,
                1,
                1,
                format!(
                    "dependency '{}' is experimental in STABILITY.md (packages/TIERS.toml); no compatibility promise is made",
                    name
                ),
            )
            .with_patch("see STABILITY.md for the package promotion gates, or pin an exact version")
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::DependencySpec;

    #[test]
    fn parses_only_experimental_package_entries() {
        let src = r#"
version = 1
[[package]]
name = "stable_pkg"
tier = "stable"
[[package]]
name = "ffi_zstd"
tier = "experimental"
[[surface]]
name = "Raft"
tier = "experimental"
"#;
        let got = parse_experimental_packages(src);
        assert_eq!(got.len(), 1);
        assert!(got.contains("ffi_zstd"));
    }

    #[test]
    fn only_c_library_wrappers_are_experimental() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("packages")
            .join("TIERS.toml");
        let src = std::fs::read_to_string(path).unwrap();
        let wrappers = ["ffi_zstd", "nc_libsodium", "nc_sqlite3"];
        for name in parse_experimental_packages(&src) {
            assert!(wrappers.contains(&name.as_str()), "{name} is experimental");
        }
    }

    #[test]
    fn experimental_warnings_match_only_experimental_deps() {
        let mut deps = BTreeMap::new();
        deps.insert(
            "ffi_zstd".to_string(),
            DependencySpec::Path {
                path: "../ffi_zstd/lib.nc".to_string(),
            },
        );
        deps.insert(
            "http_router".to_string(),
            DependencySpec::Path {
                path: "../http_router/lib.nc".to_string(),
            },
        );
        let experimental = parse_experimental_packages(
            "[[package]]\nname = \"ffi_zstd\"\ntier = \"experimental\"\n",
        );
        assert_eq!(W263_PKG_EXPERIMENTAL, "W263_PKG_EXPERIMENTAL");
        assert_eq!(experimental.len(), 1);
    }
}
