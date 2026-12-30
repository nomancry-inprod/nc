use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn nc_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_nc"))
}

fn temp_file(tag: &str, content: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "nc_ai_repair_{}_{}",
        tag,
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir temp");
    let path = dir.join("main.nc");
    fs::write(&path, content).expect("write temp nc");
    path
}

#[test]
fn explain_short_full_list_and_unknown() {
    let out = Command::new(nc_bin())
        .args(["explain", "E223"])
        .output()
        .expect("run nc explain E223");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("E223_UNTRUSTED_SINK"), "stdout: {}", stdout);
    assert!(stdout.contains("UserId.parse"), "stdout: {}", stdout);

    let out_ai = Command::new(nc_bin())
        .args(["explain", "e4104", "--ai"])
        .output()
        .expect("run nc explain e4104 --ai");
    assert!(out_ai.status.success());
    let json = String::from_utf8_lossy(&out_ai.stdout);
    assert!(json.contains("\"code\":\"E4104_VALIDATED_BYPASS\""), "json: {}", json);
    assert!(json.contains("\"auto_fixable\":true"), "json: {}", json);

    let out_list = Command::new(nc_bin())
        .args(["explain", "--list", "--ai"])
        .output()
        .expect("run nc explain --list --ai");
    assert!(out_list.status.success());
    let list_json = String::from_utf8_lossy(&out_list.stdout);
    assert!(list_json.contains("E204_MISSING_CAPABILITY"));
    assert!(list_json.contains("E4101_VALIDATED_LITERAL"));

    let out_bad = Command::new(nc_bin())
        .args(["explain", "E99999"])
        .output()
        .expect("run nc explain unknown");
    assert!(!out_bad.status.success());
}

#[test]
fn fix_preview_and_safe_repair_mut_and_unwrap_trust() {
    let original = r#"mod repair_demo

type UserId = i64 where self > 0

pub fn parse_and_count(raw: untrusted[str]) -> res[i64, str] {
    let count = 0
    count = count + 1
    let id = UserId.parse(trust(raw))?
    return Ok(id.raw() + count)
}

pub fn main() -> i64 {
    return 0
}
"#;
    let file = temp_file("preview_safe", original);

    // 1. Preview mode must not modify file on disk, and must verify 2 -> 0 errors.
    let prev = Command::new(nc_bin())
        .args(["fix", "--preview", "--ai", file.to_str().unwrap()])
        .output()
        .expect("run nc fix --preview");
    assert!(
        prev.status.success(),
        "preview failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&prev.stdout),
        String::from_utf8_lossy(&prev.stderr)
    );
    let prev_json = String::from_utf8_lossy(&prev.stdout);
    assert!(prev_json.contains("\"verified\":true"), "{}", prev_json);
    assert!(prev_json.contains("\"written\":false"), "{}", prev_json);
    assert!(prev_json.contains("\"after_errors\":0"), "{}", prev_json);
    assert_eq!(fs::read_to_string(&file).unwrap(), original);

    // 2. Safe mode applies verified patch and leaves file passing `nc check`.
    let safe = Command::new(nc_bin())
        .args(["fix", "--safe", "--ai", file.to_str().unwrap()])
        .output()
        .expect("run nc fix --safe");
    assert!(
        safe.status.success(),
        "safe failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&safe.stdout),
        String::from_utf8_lossy(&safe.stderr)
    );
    let safe_json = String::from_utf8_lossy(&safe.stdout);
    assert!(safe_json.contains("\"written\":true"), "{}", safe_json);
    assert!(safe_json.contains("\"after_errors\":0"), "{}", safe_json);

    let updated = fs::read_to_string(&file).unwrap();
    assert!(updated.contains("let mut count = 0"), "{}", updated);
    assert!(updated.contains("UserId.parse(raw)?"), "{}", updated);
    assert!(!updated.contains("trust(raw)"), "{}", updated);

    let chk = Command::new(nc_bin())
        .args(["check", file.to_str().unwrap()])
        .output()
        .expect("run nc check after fix");
    assert!(
        chk.status.success(),
        "check failed after fix: {}",
        String::from_utf8_lossy(&chk.stderr)
    );
}

#[test]
fn fix_safe_refuses_capability_escalation_and_trust_insertion() {
    let cap_src = r#"mod cap_guard

fn read_secret() -> res[str, str] {
    return fs_read("secret.txt")
}

pub fn main() -> i64 {
    return 0
}
"#;
    let cap_file = temp_file("refuse_cap", cap_src);
    let cap_out = Command::new(nc_bin())
        .args(["fix", "--safe", "--ai", cap_file.to_str().unwrap()])
        .output()
        .expect("run nc fix on E204");
    assert!(!cap_out.status.success());
    let cap_json = String::from_utf8_lossy(&cap_out.stdout);
    assert!(cap_json.contains("\"written\":false"), "{}", cap_json);
    assert!(cap_json.contains("security_boundary:"), "{}", cap_json);
    assert_eq!(fs::read_to_string(&cap_file).unwrap(), cap_src);

    let taint_src = r#"mod taint_guard

pub fn sink(raw: untrusted[str]) -> res[str, str] uses [FS.Read] {
    return fs_read(raw)
}

pub fn main() -> i64 {
    return 0
}
"#;
    let taint_file = temp_file("refuse_taint", taint_src);
    let taint_out = Command::new(nc_bin())
        .args(["fix", "--safe", "--ai", taint_file.to_str().unwrap()])
        .output()
        .expect("run nc fix on E223");
    assert!(!taint_out.status.success());
    let taint_json = String::from_utf8_lossy(&taint_out.stdout);
    assert!(taint_json.contains("\"written\":false"), "{}", taint_json);
    assert!(taint_json.contains("security_boundary:"), "{}", taint_json);
    let after = fs::read_to_string(&taint_file).unwrap();
    assert_eq!(after, taint_src);
    assert!(!after.contains("trust("));
}

#[test]
fn fix_safe_prepends_missing_mod_header() {
    let no_mod = "pub fn main() -> i64 {\n    return 0\n}\n";
    let file = temp_file("missing_mod", no_mod);
    let out = Command::new(nc_bin())
        .args(["fix", "--safe", file.to_str().unwrap()])
        .output()
        .expect("run nc fix missing mod");
    assert!(
        out.status.success(),
        "fix missing mod failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let updated = fs::read_to_string(&file).unwrap();
    assert!(updated.starts_with("mod main\n"), "{}", updated);
}
