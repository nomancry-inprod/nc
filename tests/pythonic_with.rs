//! Integration tests for Pythonic contextual `with` context manager:
//! `with expr as [mut] name (, expr as [mut] name)* { body }`
//! lowered directly onto `Stmt::Scope` + `Stmt::Defer` (`defer name.close()`).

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
        "nc_with_{}_{}_{}",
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
fn with_single_and_lifo_multiple_close_order() {
    let src = r#"mod with_lifo

trait Closer {
    fn close(g: Guard) uses [IO]
}

struct Guard {
    name: str,
}

impl Closer for Guard {
    fn close(g: Guard) uses [IO] {
        print(f"close:{g.name}")
    }
}

fn open_guard(name: str) -> Guard uses [IO] {
    print(f"open:{name}")
    return Guard { name: name }
}

pub fn main() -> i64 uses [IO] {
    with open_guard("a") as a, open_guard("b") as b {
        print(f"body:{a.name},{b.name}")
    }
    print("after")
    return 0
}
"#;
    let out = run_nc("lifo", src);
    assert!(
        out.status.success(),
        "nc run failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        stdout_norm(&out),
        "open:a\nopen:b\nbody:a,b\nclose:b\nclose:a\nafter\n"
    );
}

#[test]
fn with_runs_close_on_early_return_and_allows_casts_in_body() {
    let src = r#"mod with_early_return

trait Closer {
    fn close(g: Guard) uses [IO]
}

struct Guard {
    id: i64,
}

impl Closer for Guard {
    fn close(g: Guard) uses [IO] {
        print(f"close:{g.id}")
    }
}

fn make_guard(id: i64) -> Guard {
    return Guard { id: id }
}

fn early(flag: bool) -> i64 uses [IO] {
    with make_guard(7) as g {
        let casted = g.id as f64
        print(f"cast={casted}")
        if flag {
            return 1
        }
        print("unreachable")
    }
    return 0
}

pub fn main() -> i64 uses [IO] {
    let r = early(true)
    print(f"ret={r}")
    return 0
}
"#;
    let out = run_nc("early_return", src);
    assert!(
        out.status.success(),
        "nc run failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = stdout_norm(&out);
    assert!(stdout.contains("close:7\nret=1\n"), "got stdout:\n{stdout}");
    assert!(!stdout.contains("unreachable"), "early return did not exit body:\n{stdout}");
}

#[test]
fn with_remains_contextual_identifier() {
    let src = r#"mod with_ident

pub fn main() -> i64 uses [IO] {
    let with = 42
    print(f"val={with}")
    return 0
}
"#;
    let out = run_nc("ident", src);
    assert!(
        out.status.success(),
        "nc run failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(stdout_norm(&out), "val=42\n");
}

#[test]
fn with_missing_as_rejected() {
    let src = r#"mod with_bad_as

trait Closer { fn close(g: Guard) }
struct Guard { id: i64 }
impl Closer for Guard { fn close(g: Guard) {} }

fn make_guard(id: i64) -> Guard { return Guard { id: id } }

pub fn main() -> i64 {
    with make_guard(1) {
        return 0
    }
    return 0
}
"#;
    let out = check_nc("bad_as", src);
    assert!(!out.status.success(), "expected parse error for missing 'as'");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("as"), "expected diagnostic mentioning 'as', got:\n{stderr}");
}

#[test]
fn with_missing_block_rejected() {
    let src = r#"mod with_bad_block

trait Closer { fn close(g: Guard) }
struct Guard { id: i64 }
impl Closer for Guard { fn close(g: Guard) {} }

fn make_guard(id: i64) -> Guard { return Guard { id: id } }

pub fn main() -> i64 {
    with make_guard(1) as g
    return 0
}
"#;
    let out = check_nc("bad_block", src);
    assert!(!out.status.success(), "expected parse error for missing '{{'");
}
