use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn nc_bin() -> &'static str {
    env!("CARGO_BIN_EXE_nc")
}

fn tmp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nc_x64_cli_{}_{}", tag, std::process::id()));
    let _ = fs::create_dir_all(&dir);
    dir
}

fn sample_src() -> &'static str {
    r#"
mod x64_demo

pub fn add(a: i64, b: i64) -> i64 {
    return a + b
}

fn main() -> i64 {
    return 0
}
"#
}

#[test]
fn nc_ir_x64_emits_asm_and_bytes() {
    let dir = tmp_dir("basic");
    let src_path = dir.join("sample.nc");
    fs::write(&src_path, sample_src()).unwrap();

    // Default (host ABI)
    let out = Command::new(nc_bin())
        .args(["ir", "--x64"])
        .arg(&src_path)
        .output()
        .expect("run nc ir --x64");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("; module x64_demo (x86_64,"), "{}", stdout);
    assert!(stdout.contains("; fn add"), "{}", stdout);
    assert!(stdout.contains(" bytes ["), "{}", stdout);
    assert!(stdout.contains("add:"), "{}", stdout);
    assert!(stdout.contains("push rbp"), "{}", stdout);
    assert!(stdout.contains("add rax, rcx"), "{}", stdout);
    assert!(stdout.contains("ret"), "{}", stdout);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn nc_ir_x64_supports_abi_flag_and_json() {
    let dir = tmp_dir("abi_json");
    let src_path = dir.join("sample.nc");
    fs::write(&src_path, sample_src()).unwrap();

    let sysv = Command::new(nc_bin())
        .args(["ir", "--x64", "--abi", "sysv"])
        .arg(&src_path)
        .output()
        .expect("run nc ir --x64 --abi sysv");
    assert!(
        sysv.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&sysv.stderr)
    );
    let sysv_out = String::from_utf8_lossy(&sysv.stdout);
    assert!(sysv_out.contains("abi=sysv"), "{}", sysv_out);
    assert!(sysv_out.contains("mov [rbp - 8], rdi"), "{}", sysv_out);

    let win64 = Command::new(nc_bin())
        .args(["ir", "--x64", "--abi=win64", "--json"])
        .arg(&src_path)
        .output()
        .expect("run nc ir --x64 --abi=win64 --json");
    assert!(
        win64.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&win64.stderr)
    );
    let win64_out = String::from_utf8_lossy(&win64.stdout);
    assert!(win64_out.contains("\"module\":\"x64_demo\""), "{}", win64_out);
    assert!(win64_out.contains("\"abi\":\"win64\""), "{}", win64_out);
    assert!(win64_out.contains("\"name\":\"add\""), "{}", win64_out);
    assert!(win64_out.contains("\"bytes_len\":"), "{}", win64_out);
    assert!(win64_out.contains("ret"), "{}", win64_out);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn nc_ir_without_x64_preserves_ir_output() {
    let dir = tmp_dir("plain_ir");
    let src_path = dir.join("sample.nc");
    fs::write(&src_path, sample_src()).unwrap();

    let out = Command::new(nc_bin())
        .args(["ir"])
        .arg(&src_path)
        .output()
        .expect("run nc ir");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("push rbp"), "{}", stdout);
    assert!(stdout.contains("add"), "{}", stdout);

    let _ = fs::remove_dir_all(&dir);
}
