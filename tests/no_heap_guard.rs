//! Link-time guard verification for `-DNC_NO_HEAP=1` in `runtime/nc_rt.h`.

use std::path::PathBuf;
use std::process::Command;

fn find_c99_compiler() -> Option<String> {
    let mut candidates = Vec::new();
    if let Ok(cc) = std::env::var("CC") {
        let trimmed = cc.trim().to_string();
        if !trimmed.is_empty() {
            candidates.push(trimmed);
        }
    }
    candidates.extend(["cc", "clang", "gcc"].into_iter().map(String::from));

    for cand in candidates {
        let ok = Command::new(&cand)
            .arg("--version")
            .output()
            .map(|o| {
                if !o.status.success() {
                    return false;
                }
                let text = format!(
                    "{}{}",
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr)
                )
                .to_lowercase();
                text.contains("gcc") || text.contains("clang") || text.contains("free software foundation") || text.contains("llvm")
            })
            .unwrap_or(false);
        if ok {
            return Some(cand);
        }
    }
    None
}

fn runtime_include_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("runtime")
}

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nc_no_heap_guard_{label}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn no_heap_guard_rejects_malloc_at_link_time() {
    let Some(cc) = find_c99_compiler() else {
        eprintln!("skipping no_heap_guard_rejects_malloc_at_link_time: no GCC/Clang C99 compiler in PATH");
        return;
    };

    let dir = temp_dir("reject_malloc");
    let src = dir.join("bad.c");
    let bin = dir.join(if cfg!(windows) { "bad.exe" } else { "bad" });
    std::fs::write(
        &src,
        r#"#include "nc_rt.h"
int main(void) {
    void* p = malloc(16);
    return p ? 0 : 1;
}
"#,
    )
    .unwrap();

    let out = Command::new(&cc)
        .args(["-std=c99", "-DNC_NO_HEAP=1", "-I"])
        .arg(runtime_include_dir())
        .arg(&src)
        .arg("-o")
        .arg(&bin)
        .output()
        .expect("failed to invoke C compiler");

    let _ = std::fs::remove_dir_all(&dir);

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !out.status.success(),
        "expected linking to fail under -DNC_NO_HEAP=1 when calling malloc(16), but succeeded.\n{combined}"
    );
    assert!(
        combined.contains("nc_no_heap_forbidden_alloc"),
        "expected linker error to mention nc_no_heap_forbidden_alloc, got:\n{combined}"
    );
}

#[test]
fn no_heap_guard_allows_pure_code() {
    let Some(cc) = find_c99_compiler() else {
        eprintln!("skipping no_heap_guard_allows_pure_code: no GCC/Clang C99 compiler in PATH");
        return;
    };

    let dir = temp_dir("allow_pure");
    let src = dir.join("good.c");
    let bin = dir.join(if cfg!(windows) { "good.exe" } else { "good" });
    std::fs::write(
        &src,
        r#"#include "nc_rt.h"
static int add_i32(int a, int b) {
    return a + b;
}
int main(void) {
    return add_i32(2, 3) == 5 ? 0 : 1;
}
"#,
    )
    .unwrap();

    let out = Command::new(&cc)
        .args(["-std=c99", "-DNC_NO_HEAP=1", "-I"])
        .arg(runtime_include_dir())
        .arg(&src)
        .arg("-o")
        .arg(&bin)
        .output()
        .expect("failed to invoke C compiler");

    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        out.status.success(),
        "expected pure snippet to compile and link cleanly under -DNC_NO_HEAP=1.\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
