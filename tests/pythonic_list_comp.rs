//! Integration tests for Pythonic list comprehensions (`[expr for x in xs]` and
//! `[expr for x in xs if cond]`), desugared in `src/parser.rs` onto core `vec.filter`/`vec.map`.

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
        "nc_list_comp_{}_{}_{}",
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
fn list_comp_basic_transform() {
    let src = r#"mod list_comp_basic

pub fn main() -> i64 uses [IO] {
    let xs = [1, 2, 3, 4]
    let sq = [x * x for x in xs]
    for v in sq {
        print(f"{v}")
    }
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
    assert_eq!(stdout_norm(&out), "1\n4\n9\n16\n");
}

#[test]
fn list_comp_with_filter_and_type_change() {
    let src = r#"mod list_comp_filter

pub fn main() -> i64 uses [IO] {
    let xs = [1, 2, 3, 4, 5, 6]
    let evens = [x * 10 for x in xs if x % 2 == 0]
    for v in evens {
        print(f"{v}")
    }
    let labels = [f"n={x}" for x in xs if x >= 5]
    for s in labels {
        print(s)
    }
    return 0
}
"#;
    let out = run_nc("filter", src);
    assert!(
        out.status.success(),
        "nc run failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(stdout_norm(&out), "20\n40\n60\nn=5\nn=6\n");
}

#[test]
fn list_comp_no_outer_shadowing_and_empty_filter() {
    let src = r#"mod list_comp_scope

pub fn main() -> i64 uses [IO] {
    let x = 99
    let xs = [1, 2, 3]
    let ys = [x * 2 for x in xs]
    let none = [x for x in xs if x > 100]
    print(f"outer={x}")
    print(f"ys_len={ys.len()}")
    print(f"none_len={none.len()}")
    return 0
}
"#;
    let out = run_nc("scope", src);
    assert!(
        out.status.success(),
        "nc run failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(stdout_norm(&out), "outer=99\nys_len=3\nnone_len=0\n");
}

#[test]
fn list_comp_missing_in_keyword_rejected() {
    let src = r#"mod list_comp_bad_in

pub fn main() -> i64 {
    let xs = [1, 2, 3]
    let ys = [x * 2 for x]
    return ys.len()
}
"#;
    let out = check_nc("bad_in", src);
    assert!(!out.status.success(), "expected parse error for missing 'in'");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("in"),
        "expected diagnostic mentioning 'in', got:\n{stderr}"
    );
}

#[test]
fn list_comp_missing_if_condition_rejected() {
    let src = r#"mod list_comp_bad_if

pub fn main() -> i64 {
    let xs = [1, 2, 3]
    let ys = [x for x in xs if]
    return ys.len()
}
"#;
    let out = check_nc("bad_if", src);
    assert!(
        !out.status.success(),
        "expected parse error for missing 'if' condition"
    );
}

#[test]
fn list_comp_regular_vec_literals_unchanged() {
    let src = r#"mod list_comp_regular

pub fn main() -> i64 uses [IO] {
    let single = [42]
    let multi = [1, 2, 3]
    print(f"{single[0]}")
    print(f"{multi[0]},{multi[1]},{multi[2]}")
    return 0
}
"#;
    let out = run_nc("regular", src);
    assert!(
        out.status.success(),
        "nc run failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(stdout_norm(&out), "42\n1,2,3\n");
}
