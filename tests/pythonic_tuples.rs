//! Integration tests for Pythonic tuple return types, tuple literals,
//! and destructuring (`let (q, r) = divmod(17, 5)`).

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
        "nc_tuples_{}_{}_{}",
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
fn tuple_return_destructure_wildcard_swap_and_annotation() {
    let src = r#"mod tuples_ok

fn divmod(a: i64, b: i64) -> (i64, i64) {
    return (a / b, a % b)
}

fn status() -> (i64, str, bool) {
    return (200, "ok", true)
}

pub fn main() -> i64 uses [IO] {
    let (q, r) = divmod(17, 5)
    print(f"q={q},r={r}")

    let (code, msg, _) = status()
    print(f"code={code},msg={msg}")

    let x = 10
    let y = 20
    let (sx, sy) = (y, x)
    print(f"swap={sx},{sy}")

    let pair: (i64, str) = (42, "answer")
    let (n, s) = pair
    print(f"pair={n},{s}")

    let (mut mq, mr) = divmod(10, 3)
    mq = mq + 5
    print(f"mut={mq},{mr}")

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
        "q=3,r=2\ncode=200,msg=ok\nswap=20,10\npair=42,answer\nmut=8,1\n"
    );
}

#[test]
fn tuple_invalid_arity_and_single_element_rejected() {
    let single_ty = r#"mod bad_tup_ty
fn f() -> (i64) { return 1 }
pub fn main() -> i64 { return f() }
"#;
    assert!(!check_nc("single_ty", single_ty).status.success());

    let bad_ret_arity = r#"mod bad_ret_arity
fn f() -> (i64, i64) { return (1, 2, 3) }
pub fn main() -> i64 { let (a, b) = f(); return a + b }
"#;
    assert!(!check_nc("bad_ret_arity", bad_ret_arity).status.success());

    let bad_destr_arity = r#"mod bad_destr_arity
pub fn main() -> i64 {
    let (a, b) = (1, 2, 3)
    return a + b
}
"#;
    assert!(!check_nc("bad_destr_arity", bad_destr_arity).status.success());

    let single_destr = r#"mod bad_single_destr
pub fn main() -> i64 {
    let (a) = (1, 2)
    return a
}
"#;
    assert!(!check_nc("single_destr", single_destr).status.success());
}
