//! Integration tests for Pythonic Ergonomics Phase 3:
//! - Dict comprehensions in `let` bindings (`{k: v for x in iter}` and `{k: v for x in iter if cond}`)
//!   with type inference from the iterable element type (as well as explicit `: map[K, V]`).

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
        "nc_pythonic_phase3_{}_{}_{}",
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
fn phase3_dict_comprehension_basic() {
    let src = r#"mod phase3_basic

pub fn main() -> i64 uses [IO] {
    let xs = [1, 2, 3, 4]
    let m = {k: k * 2 for k in xs}
    print(f"len={m.len()}")
    print(f"vals={m.get(1).unwrap_or(-1)},{m.get(2).unwrap_or(-1)},{m.get(3).unwrap_or(-1)},{m.get(4).unwrap_or(-1)}")
    return 0
}
"#;
    let out = run_nc("basic", src);
    assert!(
        out.status.success(),
        "nc run failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(stdout_norm(&out), "len=4\nvals=2,4,6,8\n");
}

#[test]
fn phase3_dict_comprehension_filtered() {
    let src = r#"mod phase3_filtered

pub fn main() -> i64 uses [IO] {
    let xs = [1, 2, 3, 4]
    let m = {k: k + 10 for k in xs if k > 1}
    print(f"len={m.len()}")
    print(f"has1={m.contains(1)}")
    print(f"vals={m.get(2).unwrap_or(-1)},{m.get(3).unwrap_or(-1)},{m.get(4).unwrap_or(-1)}")
    return 0
}
"#;
    let out = run_nc("filtered", src);
    assert!(
        out.status.success(),
        "nc run failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(stdout_norm(&out), "len=3\nhas1=false\nvals=12,13,14\n");
}

#[test]
fn phase3_dict_comprehension_empty() {
    let src = r#"mod phase3_empty

pub fn main() -> i64 uses [IO] {
    let xs: vec[i64] = []
    let m = {k: k * 2 for k in xs}
    print(f"len={m.len()}")
    return 0
}
"#;
    let out = run_nc("empty", src);
    assert!(
        out.status.success(),
        "nc run failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(stdout_norm(&out), "len=0\n");
}
