//! Integration tests for Pythonic vec slicing (`xs[start:end:step]`,
//! `xs[-3:]`, `xs[::-1]`, etc.) backed by UB-free `nc_py_slice_bounds`.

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
        "nc_slice_{}_{}_{}",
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
fn vec_pythonic_slicing_variants() {
    let src = r#"mod py_slice_ok

fn fmt_vec(v: vec[i64]) -> str {
    let mut s = ""
    let mut i = 0
    while i < v.len() {
        if i > 0 { s = f"{s}," }
        s = f"{s}{v[i]}"
        i = i + 1
    }
    return s
}

pub fn main() -> i64 uses [IO] {
    let xs = [10, 20, 30, 40, 50]
    print(f"a={fmt_vec(xs[1:4])}")
    print(f"b={fmt_vec(xs[:3])}")
    print(f"c={fmt_vec(xs[2:])}")
    print(f"d={fmt_vec(xs[-3:])}")
    print(f"e={fmt_vec(xs[:-1])}")
    print(f"f={fmt_vec(xs[::2])}")
    print(f"g={fmt_vec(xs[::-1])}")
    print(f"h={fmt_vec(xs[4:1:-1])}")
    print(f"i={fmt_vec(xs[-100:100])}")
    print(f"j={fmt_vec(xs[1..4])}")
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
        concat!(
            "a=20,30,40\n",
            "b=10,20,30\n",
            "c=30,40,50\n",
            "d=30,40,50\n",
            "e=10,20,30,40\n",
            "f=10,30,50\n",
            "g=50,40,30,20,10\n",
            "h=50,40,30\n",
            "i=10,20,30,40,50\n",
            "j=20,30,40\n",
        )
    );
}

#[test]
fn vec_slice_zero_step_traps() {
    let src = r#"mod py_slice_zero_step
pub fn main() -> i64 {
    let xs = [1, 2, 3]
    let ys = xs[::0]
    return ys.len()
}
"#;
    let out = run_nc("zero_step", src);
    assert!(!out.status.success(), "expected zero step slice to trap");
}

#[test]
fn non_vec_pythonic_slice_rejected() {
    let src = r#"mod py_slice_non_vec
pub fn main() -> i64 {
    let s: i64 = 42
    let t = s[1:3]
    return 0
}
"#;
    let out = check_nc("non_vec", src);
    assert!(!out.status.success(), "expected slicing non-vec to be rejected");
}
