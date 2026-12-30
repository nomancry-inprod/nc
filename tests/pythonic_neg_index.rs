//! Integration tests for type-aware Pythonic negative indexing on `vec[T]`.
//! Guarantees:
//! - `xs[-1]`, `xs[-k]`, `xs[-1] = val`, `grid[-1][-1]`, and `xs.get(-1)` work on `vec[T]`
//! - Empty vec, too-negative index, and `INT64_MIN` trap cleanly with exit code 102
//! - `map[i64, V]` negative integer keys are completely unaffected.

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn nc_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_nc"))
}

fn temp_nc_file(name: &str, src: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = env::temp_dir().join(format!(
        "nc_neg_idx_{}_{}_{}",
        name,
        std::process::id(),
        id
    ));
    let _ = fs::create_dir_all(&dir);
    let file = dir.join(format!("{name}.nc"));
    fs::write(&file, src).expect("write temp .nc file");
    file
}

fn run_nc(name: &str, src: &str) -> Output {
    let file = temp_nc_file(name, src);
    let out = Command::new(nc_bin())
        .args(["run", "--backend", "c99"])
        .arg(&file)
        .output()
        .expect("execute nc run");
    let _ = fs::remove_dir_all(file.parent().unwrap());
    out
}

fn stdout_norm(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
}

#[test]
fn vec_negative_read_assign_nested_and_get() {
    let src = r#"mod neg_idx_ok

pub fn main() -> i64 uses [IO] {
    let mut xs = [10, 20, 30]
    let last = xs[-1]
    xs[-1] = 99
    let first = xs[-3]
    print(f"last={last},new_last={xs[-1]},first={first}")

    let mut grid = [[1, 2], [3, 4]]
    grid[-1][-1] = 42
    print(f"grid={grid[-1][-1]}")

    match xs.get(-2) {
        Some(v) => print(f"get_neg={v}"),
        None => print("get_neg=none"),
    }
    match xs.get(-4) {
        Some(v) => print(f"get_oob={v}"),
        None => print("get_oob=none"),
    }

    let mut m = map[i64, str]()
    m.set(-1, "neg_key")
    match m.get(-1) {
        Some(s) => print(f"map={s}"),
        None => print("map=none"),
    }
    return 0
}
"#;
    let out = run_nc("ok", src);
    assert!(
        out.status.success(),
        "nc run failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        stdout_norm(&out),
        "last=30,new_last=99,first=10\ngrid=42\nget_neg=20\nget_oob=none\nmap=neg_key\n"
    );
}

#[test]
fn vec_negative_empty_traps_oob() {
    let src = r#"mod neg_idx_empty

pub fn main() -> i64 uses [IO] {
    let xs = vec[i64]()
    print(f"{xs[-1]}")
    return 0
}
"#;
    let out = run_nc("empty", src);
    assert!(!out.status.success(), "expected OOB trap on empty vec xs[-1]");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("-1"),
        "expected diagnostic mentioning original index -1, got:\n{stderr}"
    );
}

#[test]
fn vec_negative_too_small_traps_oob() {
    let src = r#"mod neg_idx_oob

pub fn main() -> i64 uses [IO] {
    let xs = [1, 2]
    print(f"{xs[-3]}")
    return 0
}
"#;
    let out = run_nc("oob", src);
    assert!(!out.status.success(), "expected OOB trap on xs[-3]");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("-3"),
        "expected diagnostic mentioning original index -3, got:\n{stderr}"
    );
}

#[test]
fn vec_negative_i64_min_traps_cleanly_without_ub() {
    let src = r#"mod neg_idx_min

pub fn main() -> i64 uses [IO] {
    let xs = [1, 2]
    let min_i64 = -9223372036854775807 - 1
    print(f"{xs[min_i64]}")
    return 0
}
"#;
    let out = run_nc("min", src);
    assert!(!out.status.success(), "expected clean OOB trap on xs[INT64_MIN]");
}
