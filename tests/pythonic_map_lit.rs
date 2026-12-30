//! Integration tests for Pythonic map literal syntax:
//! `let [mut] m [: map[K, V]] = { k1: v1, k2: v2, ... }`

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
        "nc_map_lit_{}_{}_{}",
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

fn check_nc(name: &str, src: &str) -> Output {
    let file = temp_nc_file(name, src);
    let out = Command::new(nc_bin())
        .args(["check"])
        .arg(&file)
        .output()
        .expect("execute nc check");
    let _ = fs::remove_dir_all(file.parent().unwrap());
    out
}

fn stdout_norm(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
}

#[test]
fn map_lit_inferred_mutable_empty_and_negative_keys() {
    let src = r#"mod map_lit_ok

pub fn main() -> i64 uses [IO] {
    let scores = {"alice": 10, "bob": 20,}
    match scores.get("bob") {
        Some(v) => print(f"bob={v}"),
        None => print("bob=none"),
    }

    let mut counts = {"x": 1}
    counts.set("y", 2)
    print(f"counts_len={counts.len()}")

    let empty: map[str, i64] = {}
    print(f"empty_len={empty.len()}")

    let neg: map[i64, str] = {-1: "neg", 1: "pos"}
    match neg.get(-1) {
        Some(s) => print(f"neg={s}"),
        None => print("neg=none"),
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
        "bob=20\ncounts_len=2\nempty_len=0\nneg=neg\n"
    );
}

#[test]
fn map_lit_empty_without_annotation_rejected() {
    let src = r#"mod map_lit_empty_bad

pub fn main() -> i64 {
    let bad = {}
    return bad.len()
}
"#;
    let out = check_nc("empty_bad", src);
    assert!(!out.status.success(), "expected error for unannotated empty map");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("map[K, V]"),
        "expected diagnostic mentioning map[K, V], got:\n{stderr}"
    );
}

#[test]
fn map_lit_duplicate_literal_key_rejected() {
    let src = r#"mod map_lit_dup_key

pub fn main() -> i64 {
    let bad = {"a": 1, "a": 2}
    return bad.len()
}
"#;
    let out = check_nc("dup_key", src);
    assert!(!out.status.success(), "expected error for duplicate key");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("duplicate key"),
        "expected duplicate key error, got:\n{stderr}"
    );
}

#[test]
fn map_lit_heterogeneous_values_rejected() {
    let src = r#"mod map_lit_hetero

pub fn main() -> i64 {
    let bad = {"a": 1, "b": "two"}
    return bad.len()
}
"#;
    let out = check_nc("hetero", src);
    assert!(!out.status.success(), "expected type error for heterogeneous values");
}

#[test]
fn map_comprehension_range_filter_mut_and_fstr_quotes() {
    let src = r#"mod map_comp_ok

pub fn main() -> i64 uses [IO] {
    let mut bonus = 10
    let squares: map[i64, i64] = { x: x * x + bonus for x in 1..=4 if x != 2 }
    bonus = 999
    let s1 = squares.get(1).unwrap_or(0)
    let s2 = squares.get(2).unwrap_or(-1)
    let s4 = squares.get(4).unwrap_or(0)
    print(f"len={squares.len()},s1={s1},s2={s2},s4={s4}")

    let named: map[str, i64] = { f"k{x}": x * 10 for x in 1..=3 }
    print(f"k2={named.get(\"k2\").unwrap_or(0)}")
    return 0
}
"#;
    let out = run_nc("map_comp_ok", src);
    assert!(
        out.status.success(),
        "nc run failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(stdout_norm(&out), "len=3,s1=11,s2=-1,s4=26\nk2=20\n");
}

#[test]
fn map_comprehension_untyped_non_literal_rejected() {
    let src = r#"mod map_comp_bad
pub fn main() -> i64 {
    let m = { x: x * 2 for x in 1..4 }
    return m.len()
}
"#;
    let out = check_nc("map_comp_bad", src);
    assert!(!out.status.success(), "expected untyped map comp to be rejected");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("map[K, V]"), "unexpected stderr:\n{stderr}");
}
