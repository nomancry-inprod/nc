use std::path::PathBuf;
use std::process::Command;

const PART: &str = r#"mod part

pub fn make_line(n: i64) -> str {
    let mut s: str = str_concat("row", "|")
    s = str_concat(s, i64_to_str(n))
    s = str_concat(s, "|")
    s = str_concat(s, "abcdefghij")
    s = str_concat(s, "|end")
    return s
}
"#;

const MAIN: &str = r#"mod main

import part

pub fn main() -> i64 uses [IO] {
    let mut bad: i64 = 0
    let mut i: i64 = 0
    while i < 200 {
        let line: str = make_line(1)
        if str_len(line) != 20 { bad = bad + 1 }
        if !str_eq(str_concat(line, "\n"), "row|1|abcdefghij|end\n") { bad = bad + 1 }
        i = i + 1
    }
    print_i64(bad)
    return 0
}
"#;

// Each module is its own C object, so what the runtime remembers about a string has to be
// shared by them: a string appended to in one module is measured and freed in another.
#[test]
fn string_grown_in_one_module_keeps_its_length_in_another() {
    let dir: PathBuf = std::env::temp_dir().join(format!("nc_cross_concat_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("part.nc"), PART).unwrap();
    std::fs::write(dir.join("main.nc"), MAIN).unwrap();
    let exe = dir.join(if cfg!(windows) { "app.exe" } else { "app" });
    let build = Command::new(env!("CARGO_BIN_EXE_nc"))
        .current_dir(&dir)
        .args(["build", "--release", "main.nc", "-o"])
        .arg(&exe)
        .output()
        .unwrap();
    assert!(build.status.success(), "{}", String::from_utf8_lossy(&build.stderr));
    let out = Command::new(&exe).output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "0");
}
