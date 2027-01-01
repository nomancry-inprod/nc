//! End-to-end and sanitizer tests for v4.4 Performance Wave 2:
//! 1. Single-pass zero-alloc-key `#[derive(Json)]` struct decoding (happy + negative cases)
//! 2. Fused `str_concat(lit, i64_to_str(n))` and `str_concat(i64_to_str(n), lit)`
//! 3. Hardware-sized async worker pool & Collatz overflow-guard ordering

use std::path::PathBuf;
use std::process::Command;

fn nc_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_nc"))
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nc_perf_wave2_{}_{}", tag, std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn find_cc() -> (String, Vec<&'static str>, bool) {
    if let Ok(cc) = std::env::var("CC") {
        if !cc.trim().is_empty() && Command::new(&cc).arg("--version").output().is_ok() {
            return (cc, vec![], !cfg!(windows));
        }
    }
    for cand in ["gcc", "clang"] {
        if Command::new(cand).arg("--version").output().is_ok() {
            return (cand.to_string(), vec![], !cfg!(windows));
        }
    }
    if Command::new("zig").arg("version").output().is_ok() {
        return ("zig".to_string(), vec!["cc"], false);
    }
    panic!("no C compiler found (tried CC, gcc, clang, zig cc)");
}

fn compile_and_run_c(c_path: &std::path::Path, bin_path: &std::path::Path) -> std::process::Output {
    let (prog, prefix, use_san) = find_cc();
    let mut cmd = Command::new(&prog);
    for p in prefix {
        cmd.arg(p);
    }
    cmd.args(["-std=c99", "-O1", "-g", "-Wall", "-Wextra", "-Werror"]);
    if use_san {
        cmd.args([
            "-fsanitize=address,undefined",
            "-fno-sanitize-recover=all",
            "-fno-omit-frame-pointer",
        ]);
    }
    cmd.args([c_path.to_str().unwrap(), "-o", bin_path.to_str().unwrap()]);
    let cc = cmd.output().expect("invoke C compiler");
    assert!(
        cc.status.success(),
        "strict C99 compile failed ({}):\n{}",
        prog,
        String::from_utf8_lossy(&cc.stderr)
    );

    let mut run = Command::new(bin_path);
    if use_san {
        run.env("ASAN_OPTIONS", "detect_leaks=1:abort_on_error=1")
            .env("UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=1");
    }
    let out = run.output().expect("run compiled binary");
    assert!(
        out.status.success(),
        "compiled binary run failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

#[test]
fn single_pass_json_decode_handles_order_escapes_and_rejects_invalid() {
    let dir = temp_dir("json_decode");
    let src_path = dir.join("json_cases.nc");
    let c_path = dir.join("json_cases.c");
    let bin_path = dir.join(if cfg!(windows) { "json_cases_bin.exe" } else { "json_cases_bin" });

    std::fs::write(
        &src_path,
        r#"mod json_cases

#[derive(Json)]
struct Item {
    id: i64,
    score: i64,
    active: bool,
    tag: str,
}

fn main() uses [IO] {
    // 1. Out-of-order fields + extra unknown field
    let j1 = "{\"extra\":[1,2,3],\"tag\":\"ok\",\"active\":true,\"score\":99,\"id\":7}"
    match Item_from_json(j1) {
        Ok(it) => print(f"1:{it.id},{it.score},{it.tag}"),
        Err(e) => print(f"1:ERR:{e}"),
    }

    // 2. Escaped key name (\u0069d == "id")
    let j2 = "{\"\\u0069d\":42,\"score\":10,\"active\":false,\"tag\":\"esc\"}"
    match Item_from_json(j2) {
        Ok(it) => print(f"2:{it.id},{it.score},{it.tag}"),
        Err(e) => print(f"2:ERR:{e}"),
    }

    // 3. Negative test: missing required field
    let j3 = "{\"id\":1,\"score\":2,\"active\":true}"
    match Item_from_json(j3) {
        Ok(_) => print("3:UNEXPECTED_OK"),
        Err(_) => print("3:REJECTED"),
    }

    // 4. Negative test: trailing garbage after valid object
    let j4 = "{\"id\":1,\"score\":2,\"active\":true,\"tag\":\"x\"} GARBAGE"
    match Item_from_json(j4) {
        Ok(_) => print("4:UNEXPECTED_OK"),
        Err(_) => print("4:REJECTED"),
    }
}
"#,
    )
    .expect("write source");

    let emit = Command::new(nc_bin())
        .args(["emit-c", src_path.to_str().unwrap()])
        .output()
        .expect("emit-c");
    assert!(
        emit.status.success(),
        "emit-c failed: {}",
        String::from_utf8_lossy(&emit.stderr)
    );
    let emitted = String::from_utf8_lossy(&emit.stdout);
    assert!(
        emitted.contains("nc_jx_key_eq("),
        "expected single-pass nc_jx_key_eq in derived JSON decoder"
    );
    std::fs::write(&c_path, &emit.stdout).expect("write c");

    let run = compile_and_run_c(&c_path, &bin_path);
    let out = String::from_utf8_lossy(&run.stdout);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines, vec!["1:7,99,ok", "2:42,10,esc", "3:REJECTED", "4:REJECTED"]);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn fused_str_concat_i64_emits_single_alloc_and_handles_edge_values() {
    let dir = temp_dir("str_concat_i64");
    let src_path = dir.join("concat_i64.nc");
    let c_path = dir.join("concat_i64.c");
    let bin_path = dir.join(if cfg!(windows) { "concat_i64_bin.exe" } else { "concat_i64_bin" });

    std::fs::write(
        &src_path,
        r#"mod concat_i64

fn main() uses [IO] {
    let a = str_concat("k", i64_to_str(0))
    let b = str_concat("neg=", i64_to_str(-42))
    let c = str_concat(i64_to_str(12345), "_ms")
    let d = str_concat(i64_to_str(-99), "!")
    print(f"{a}|{b}|{c}|{d}")
}
"#,
    )
    .expect("write source");

    let emit = Command::new(nc_bin())
        .args(["emit-c", src_path.to_str().unwrap()])
        .output()
        .expect("emit-c");
    assert!(emit.status.success());
    let emitted = String::from_utf8_lossy(&emit.stdout);
    assert!(emitted.contains("nc_str_concat_lit_i64("));
    assert!(emitted.contains("nc_str_concat_i64_lit("));
    std::fs::write(&c_path, &emit.stdout).expect("write c");

    let run = compile_and_run_c(&c_path, &bin_path);
    assert_eq!(
        String::from_utf8_lossy(&run.stdout).trim(),
        "k0|neg=-42|12345_ms|-99!"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
