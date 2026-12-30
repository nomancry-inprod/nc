use std::process::Command;

#[test]
fn strbuf_handle_roundtrip() {
    let nc_bin = env!("CARGO_BIN_EXE_nc");
    let dir = std::env::temp_dir().join(format!("nc_strbuf_test_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let src = dir.join("sb_test.nc");
    std::fs::write(
        &src,
        r#"mod sb_test

pub fn main() -> i64 uses [IO] {
    let sb = sb_with_cap(32)
    defer sb_free(sb)
    sb_append(sb, "hello")
    sb_append(sb, " ")
    sb_append(sb, "nc ")
    sb_append_i64(sb, 4)
    sb_append(sb, ":")
    sb_append_i64(sb, -42)
    let n = sb_len(sb)
    let out = sb_finish(sb)
    print(out)
    print(i64_to_str(n))
    print(i64_to_str(sb_len(sb)))

    sb_append(sb, "again")
    sb_reset(sb)
    sb_append(sb, "ok")
    print(sb_finish(sb))
    return 0
}
"#,
    )
    .unwrap();

    let out = Command::new(nc_bin)
        .args(["run", "--no-manifest", "--no-cache"])
        .arg(&src)
        .output()
        .expect("run nc");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "nc run failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n");
    assert_eq!(stdout.trim(), "hello nc 4:-42\n14\n0\nok");
}
