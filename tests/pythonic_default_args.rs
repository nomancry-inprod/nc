//! Integration tests for Pythonic pure-const default parameters and
//! compile-time keyword arguments in `src/parser.rs`.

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
        "nc_default_args_{}_{}_{}",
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
fn default_and_keyword_args_work_with_forward_calls() {
    let src = r#"mod default_kw_ok

pub fn main() -> i64 uses [IO] {
    print(greet("nc"))
    print(greet("nc", "hi"))
    print(greet("nc", loud = true))
    print(greet(loud = true, greeting = "yo", name = "world"))
    print(f"calc={calc(10)}")
    print(f"calc_kw={calc(offset = -3, base = 10, mult = 2)}")
    return 0
}

fn greet(name: str, greeting: str = "hello", loud: bool = false) -> str {
    if loud {
        return f"{greeting}, {name}!"
    }
    return f"{greeting}, {name}"
}

fn calc(base: i64, mult: i64 = 3, offset: i64 = -1) -> i64 {
    return base * mult + offset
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
        "hello, nc\nhi, nc\nhello, nc!\nyo, world!\ncalc=29\ncalc_kw=17\n"
    );
}

#[test]
fn mutable_default_parameter_rejected() {
    let src = r#"mod bad_mut_default

fn f(xs: vec[i64] = []) -> i64 {
    return xs.len()
}

pub fn main() -> i64 {
    return f()
}
"#;
    let out = check_nc("mut_default", src);
    assert!(!out.status.success(), "expected mutable default to be rejected");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("pure literal constant"),
        "unexpected stderr:\n{stderr}"
    );
}

#[test]
fn required_param_after_default_rejected() {
    let src = r#"mod bad_order

fn f(a: i64 = 1, b: i64) -> i64 {
    return a + b
}

pub fn main() -> i64 {
    return f(1, 2)
}
"#;
    let out = check_nc("req_after_def", src);
    assert!(!out.status.success(), "expected required param after default to be rejected");
}

#[test]
fn positional_after_keyword_rejected() {
    let src = r#"mod bad_pos_after_kw

fn f(a: i64, b: i64 = 2) -> i64 {
    return a + b
}

pub fn main() -> i64 {
    return f(a = 1, 2)
}
"#;
    let out = check_nc("pos_after_kw", src);
    assert!(!out.status.success(), "expected positional after keyword to be rejected");
}

#[test]
fn unknown_duplicate_and_missing_keyword_args_rejected() {
    let unknown = r#"mod bad_kw_unknown
fn f(a: i64, b: i64 = 2) -> i64 { return a + b }
pub fn main() -> i64 { return f(1, nope = 3) }
"#;
    assert!(!check_nc("unknown_kw", unknown).status.success());

    let dup = r#"mod bad_kw_dup
fn f(a: i64, b: i64 = 2) -> i64 { return a + b }
pub fn main() -> i64 { return f(1, a = 3) }
"#;
    assert!(!check_nc("dup_kw", dup).status.success());

    let missing = r#"mod bad_kw_missing
fn f(a: i64, b: i64 = 2) -> i64 { return a + b }
pub fn main() -> i64 { return f(b = 3) }
"#;
    assert!(!check_nc("missing_req", missing).status.success());
}
