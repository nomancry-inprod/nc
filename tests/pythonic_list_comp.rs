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

#[test]
fn list_comp_inherits_enclosing_capabilities() {
    let src = r#"mod list_comp_caps

fn log_double(x: i64) -> i64 uses [IO] {
    print(f"seen={x}")
    return x * 2
}

pub fn main() -> i64 uses [IO] {
    let xs = [1, 2, 3]
    let ys = [log_double(x) for x in xs]
    print(f"sum={ys[0] + ys[1] + ys[2]}")
    return 0
}
"#;
    let out = run_nc("caps", src);
    assert!(
        out.status.success(),
        "nc run failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(stdout_norm(&out), "seen=1\nseen=2\nseen=3\nsum=12\n");
}

#[test]
fn list_comp_annotated_allows_mutable_outer_vars() {
    let src = r#"mod list_comp_mut_outer

pub fn main() -> i64 uses [IO] {
    let mut factor = 3
    let mut min_x = 1
    let xs = [1, 2, 3, 4]
    let ys: vec[i64] = [x * factor for x in xs if x > min_x]
    factor = 10
    min_x = 100
    print(f"{ys[0]},{ys[1]},{ys[2]}")
    return 0
}
"#;
    let out = run_nc("mut_outer", src);
    assert!(
        out.status.success(),
        "nc run failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(stdout_norm(&out), "6,9,12\n");
}

#[test]
fn list_comp_empty_untyped_vec_literal_rejected_with_hint() {
    let src = r#"mod list_comp_empty_err

pub fn main() -> i64 {
    let ys = [x for x in []]
    return ys.len()
}
"#;
    let out = check_nc("empty_err", src);
    assert!(
        !out.status.success(),
        "expected error for untyped empty vec literal in comprehension"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("vec[T]()"),
        "expected hint mentioning vec[T](), got:\n{stderr}"
    );
}

#[test]
fn list_comp_range_exclusive_inclusive_and_type_change() {
    let src = r#"mod list_comp_range

pub fn main() -> i64 uses [IO] {
    let sq = [x * x for x in 0..5]
    print(f"sq={sq[0]},{sq[1]},{sq[2]},{sq[3]},{sq[4]}")
    let odds = [x for x in 1..=5 if x % 2 == 1]
    print(f"odds={odds[0]},{odds[1]},{odds[2]}")
    let labels = [f"r{x}" for x in 0..3]
    print(f"labels={labels[0]},{labels[1]},{labels[2]}")
    return 0
}
"#;
    let out = run_nc("range", src);
    assert!(
        out.status.success(),
        "nc run failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        stdout_norm(&out),
        "sq=0,1,4,9,16\nodds=1,3,5\nlabels=r0,r1,r2\n"
    );
}

#[test]
fn list_comp_range_i64_max_inclusive_no_overflow() {
    let src = r#"mod list_comp_range_max

pub fn main() -> i64 uses [IO] {
    let m = 9223372036854775807
    let one = [x for x in m..=m]
    print(f"len={one.len()},val={one[0]}")
    return 0
}
"#;
    let out = run_nc("range_max", src);
    assert!(
        out.status.success(),
        "nc run failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(stdout_norm(&out), "len=1,val=9223372036854775807\n");
}
