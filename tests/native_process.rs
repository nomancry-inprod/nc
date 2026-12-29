use std::{env, fs, path::Path, process::Command};

fn compile(dir: &Path, name: &str, source: &str) {
    let input = format!("{name}.nc");
    fs::write(dir.join(&input), source).unwrap();
    let bin = format!("{name}{}", env::consts::EXE_SUFFIX);
    let result = Command::new(env!("CARGO_BIN_EXE_nc"))
        .current_dir(dir)
        .args(["build", "--release", &input, "-o", &bin])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn native_children_keep_argv_and_own_their_handles() {
    let root = env::temp_dir().join(format!("nc proc & args {}", std::process::id()));
    fs::create_dir_all(root.join("working directory")).unwrap();
    compile(
        &root,
        "child",
        r#"mod child
pub fn main() -> i64 uses [CLI, FS.Write, Clock] {
    let mode = args_get(1).unwrap_or("missing")
    if str_eq(mode, "block") { sleep_ms(30000) return 0 }
    if !str_eq(mode, "quoted & | $ ( ) ; *") { return 11 }
    if !str_eq(args_get(2).unwrap_or("missing"), "") { return 12 }
    if !str_eq(args_get(3).unwrap_or("missing"), "a\\b\"c\\") { return 13 }
    if fs_write("receipt", "ok").is_err() { return 14 }
    return 17
}
"#,
    );
    compile(
        &root,
        "parent",
        r#"mod parent
pub fn main() -> i64 uses [CLI, Proc, FS.Write] {
    let exe = args_get(1).unwrap_or("")
    let params: vec[str] = ["quoted & | $ ( ) ; *", "", "a\\b\"c\\"]
    if proc_exec(exe, params, "working directory") != 17 { return 1 }
    if proc_exec(exe, params, "missing-cwd") != -1 { return 2 }
    if proc_spawn("./program-does-not-exist", []) != -1 { return 3 }
    if proc_stop(0) || proc_stop(-1) || proc_stop(999999) { return 4 }
    let one = proc_spawn(exe, ["block"])
    let two = proc_spawn(exe, ["block"])
    if one <= 0 || two <= 0 || one == two { return 5 }
    if !proc_stop(one) || proc_stop(one) || !proc_stop(two) { return 6 }
    if fs_rmdir("working directory") { return 7 }
    return 0
}
"#,
    );
    let program = |base: &str| root.join(format!("{base}{}", env::consts::EXE_SUFFIX));
    let result = Command::new(program("parent"))
        .arg(program("child"))
        .current_dir(&root)
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    assert_eq!(
        fs::read(root.join("working directory/receipt")).unwrap(),
        b"ok"
    );
    assert!(!root.join("receipt").exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn native_calls_require_capabilities() {
    for (i, call) in [
        "proc_exec(\"git\", [\"--version\"], \"\")",
        "proc_spawn(\"git\", [\"--version\"])",
        "proc_stop(123)",
        "fs_rmdir(\"unused\")",
    ]
    .iter()
    .enumerate()
    {
        let path = env::temp_dir().join(format!("nc_deny_{}_{i}.nc", std::process::id()));
        fs::write(
            &path,
            format!("mod deny\npub fn main() {{ let _result = {call} }}\n"),
        )
        .unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_nc"))
            .arg("check")
            .arg(&path)
            .output()
            .unwrap();
        fs::remove_file(path).unwrap();
        assert!(!out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("E204"),
            "{out:?}"
        );
    }
}
