//! Integration tests for Pythonic CLI entry points:
//! - `nc -c "<code>"` / `nc --eval "<code>"`
//! - `nc <file.nc>` direct script execution without requiring `run`.

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn nc_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_nc"))
}

fn stdout_norm(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
}

#[test]
fn eval_inline_expression_and_list_comp() {
    let out = Command::new(nc_bin())
        .args([
            "-c",
            r#"let xs = [1, 2, 3]; let sq = [x * x for x in xs]; print(f"sq2={sq[2]}")"#,
            "--backend",
            "c99",
        ])
        .output()
        .expect("execute nc -c");
    assert!(
        out.status.success(),
        "nc -c failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(stdout_norm(&out), "sq2=9\n");
}

#[test]
fn eval_preserves_semicolon_inside_string_literal() {
    let out = Command::new(nc_bin())
        .args(["-c", r#"print("a;b"); print("done")"#, "--backend", "c99"])
        .output()
        .expect("execute nc -c with semicolon in string");
    assert!(
        out.status.success(),
        "nc -c failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(stdout_norm(&out), "a;b\ndone\n");
}

#[test]
fn eval_accepts_full_module() {
    let code = "mod inline_mod\npub fn main() uses [IO] {\n    print(\"full mod ok\")\n}\n";
    let out = Command::new(nc_bin())
        .args(["--eval", code, "--backend", "c99"])
        .output()
        .expect("execute nc --eval");
    assert!(
        out.status.success(),
        "nc --eval failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(stdout_norm(&out), "full mod ok\n");
}

#[test]
fn direct_nc_script_execution_without_run_subcommand() {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = env::temp_dir().join(format!("nc_direct_cli_{}_{}", std::process::id(), id));
    let _ = fs::create_dir_all(&dir);
    let script = dir.join("hello.nc");
    fs::write(
        &script,
        "mod hello\npub fn main() -> i64 uses [IO] {\n    print(\"direct ok\")\n    return 0\n}\n",
    )
    .expect("write temp script");

    let out = Command::new(nc_bin())
        .arg(&script)
        .output()
        .expect("execute nc hello.nc");
    let _ = fs::remove_dir_all(&dir);

    assert!(
        out.status.success(),
        "nc hello.nc failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(stdout_norm(&out), "direct ok\n");
}

#[test]
fn eval_missing_code_rejected() {
    let out = Command::new(nc_bin())
        .arg("-c")
        .output()
        .expect("execute nc -c with no code");
    assert!(!out.status.success(), "expected non-zero exit when code is missing");
}

#[test]
fn eval_syntax_error_rejected() {
    let out = Command::new(nc_bin())
        .args(["-c", "let x = {"])
        .output()
        .expect("execute nc -c with invalid syntax");
    assert!(!out.status.success(), "expected non-zero exit on syntax error");
}

#[test]
fn direct_missing_script_rejected() {
    let out = Command::new(nc_bin())
        .arg("definitely_missing_script_12345.nc")
        .output()
        .expect("execute nc missing.nc");
    assert!(!out.status.success(), "expected non-zero exit on missing script");
}

#[test]
fn eval_ignores_semicolon_inside_line_comment() {
    let out = Command::new(nc_bin())
        .args([
            "-c",
            "// comment; print(\"BAD\")\nprint(\"ok\")",
            "--backend",
            "c99",
        ])
        .output()
        .expect("execute nc -c with comment containing semicolon");
    assert!(
        out.status.success(),
        "nc -c failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(stdout_norm(&out), "ok\n");
}

#[test]
fn eval_preserves_semicolon_inside_nested_fstring_quotes() {
    let out = Command::new(nc_bin())
        .args([
            "-c",
            r#"let s = f"x={"a;b"}"; print(s)"#,
            "--backend",
            "c99",
        ])
        .output()
        .expect("execute nc -c with nested f-string quotes");
    assert!(
        out.status.success(),
        "nc -c failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(stdout_norm(&out), "x=a;b\n");
}

#[test]
fn eval_unknown_flag_before_code_rejected() {
    let out = Command::new(nc_bin())
        .args(["-c", "--no-such-flag", r#"print("hi")"#])
        .output()
        .expect("execute nc -c with unknown flag before code");
    assert!(!out.status.success(), "expected non-zero exit for unknown flag");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unknown eval option"),
        "expected unknown eval option error, got:\n{stderr}"
    );
}

#[test]
fn flag_ending_in_dot_nc_not_forwarded_as_script() {
    let out = Command::new(nc_bin())
        .arg("--bad.nc")
        .output()
        .expect("execute nc --bad.nc");
    assert!(!out.status.success(), "expected non-zero exit for --bad.nc");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unknown flag"),
        "expected unknown flag error, got:\n{stderr}"
    );
}

#[test]
fn eval_forwards_allow_and_deny_policy_flags() {
    let ok = Command::new(nc_bin())
        .args(["-c", r#"print("allowed")"#, "--allow", "IO"])
        .output()
        .expect("run nc -c with --allow IO");
    assert!(
        ok.status.success(),
        "expected --allow IO to succeed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ok.stdout),
        String::from_utf8_lossy(&ok.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&ok.stdout).trim(), "allowed");

    let denied = Command::new(nc_bin())
        .args(["-c", r#"print("blocked")"#, "--deny", "IO"])
        .output()
        .expect("run nc -c with --deny IO");
    assert!(
        !denied.status.success(),
        "expected --deny IO to fail, got stdout: {}",
        String::from_utf8_lossy(&denied.stdout)
    );
}
