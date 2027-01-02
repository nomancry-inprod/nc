//! Integration tests for Pythonic Ergonomics Phase 2:
//! - List comprehensions in `let` bindings (`[expr for x in iter]` and `[expr for x in iter if cond]`)
//! - Sequence destructuring (`let [a, b, ...] = expr` and `let (a, b, ...) = vec_expr`)
//! Verified via parser desugaring on both C99 and WASM backends.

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
        "nc_pythonic_phase2_{}_{}_{}",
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

fn build_wasm_nc(name: &str, src: &str) -> (Output, Vec<u8>) {
    let file = temp_nc_file(name, src);
    let out_wasm = file.parent().unwrap().join(format!("{name}.wasm"));
    let out = Command::new(nc_bin())
        .args(["build", "--target", "wasm32-wasi", "-o"])
        .arg(&out_wasm)
        .arg(&file)
        .output()
        .expect("execute nc build --target wasm32-wasi");
    let bytes = fs::read(&out_wasm).unwrap_or_default();
    let _ = fs::remove_dir_all(file.parent().unwrap());
    (out, bytes)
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
fn phase2_list_comprehensions_doubled_and_evens() {
    let src = r#"mod phase2_comp

pub fn main() -> i64 uses [IO] {
    let nums = [1, 2, 3, 4]
    let doubled = [x * 2 for x in nums]
    print(f"doubled={doubled[0]},{doubled[1]},{doubled[2]},{doubled[3]}")

    let evens = [x for x in 0..10 if x % 2 == 0]
    print(f"evens_len={evens.len()}")
    print(f"evens={evens[0]},{evens[1]},{evens[2]},{evens[3]},{evens[4]}")

    let mut shifted: vec[i64] = [x + 10 for x in 0..3]
    shifted.push(99)
    print(f"shifted={shifted[0]},{shifted[1]},{shifted[2]},{shifted[3]}")
    return 0
}
"#;
    let out = run_nc("comp", src);
    assert!(
        out.status.success(),
        "nc run failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        stdout_norm(&out),
        "doubled=2,4,6,8\nevens_len=5\nevens=0,2,4,6,8\nshifted=10,11,12,99\n"
    );
}

#[test]
fn phase2_sequence_destructuring_vec_and_brackets() {
    let src = r#"mod phase2_destr

fn make_triple() -> vec[i64] {
    return [7, 8, 9]
}

fn sum_pair(xs: vec[i64]) -> i64 {
    let (a, b) = xs
    return a + b
}

pub fn main() -> i64 uses [IO] {
    let pair = [10, 20]
    let (first, second) = pair
    print(f"pair={first},{second}")

    let (x, y) = [100, 200]
    print(f"lit={x},{y}")

    let [t0, _, t2] = make_triple()
    print(f"triple={t0},{t2}")

    let [mut m0, m1] = pair
    m0 = m0 + 5
    print(f"mut={m0},{m1}")

    print(f"sum={sum_pair(pair)}")
    return 0
}
"#;
    let out = run_nc("destr", src);
    assert!(
        out.status.success(),
        "nc run failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        stdout_norm(&out),
        "pair=10,20\nlit=100,200\ntriple=7,9\nmut=15,20\nsum=30\n"
    );
}

#[test]
fn phase2_wasm_backend_compiles_comprehensions_and_destructuring() {
    let src = r#"mod phase2_wasm

pub fn compute() -> i64 {
    let nums = [1, 2, 3, 4]
    let doubled = [x * 2 for x in nums]
    let evens = [x for x in 0..10 if x % 2 == 0]
    let pair = [doubled[3], evens[4]]
    let (first, second) = pair
    let [a, b] = [first, second]
    return a + b
}

pub fn main() -> i64 {
    return compute()
}
"#;
    let (out, wasm) = build_wasm_nc("wasm_ok", src);
    assert!(
        out.status.success(),
        "nc build --target wasm32-wasi failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(wasm.len() > 8, "expected non-empty wasm binary");
    assert_eq!(
        &wasm[0..8],
        &[0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00],
        "expected valid wasm magic + version header"
    );
}

#[test]
fn phase2_empty_bracket_destructuring_rejected() {
    let src = r#"mod phase2_bad_empty
pub fn main() -> i64 {
    let xs = [1, 2]
    let [] = xs
    return 0
}
"#;
    let out = check_nc("bad_empty", src);
    assert!(
        !out.status.success(),
        "expected parse error for empty sequence destructuring"
    );
}

#[test]
fn string_vector_membership_native() {
    let out = run_nc("str_membership", include_str!("wave16_wasm_programs/str_membership.nc"));
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "12");
}
