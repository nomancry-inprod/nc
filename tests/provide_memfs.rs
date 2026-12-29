use std::fs;
use std::process::Command;

fn nc_bin() -> &'static str {
    env!("CARGO_BIN_EXE_nc")
}

#[test]
fn provide_memfs_typechecks_and_emits_c_hooks() {
    let dir = std::env::temp_dir().join(format!("nc_memfs_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let src_path = dir.join("memfs_demo.nc");
    fs::write(
        &src_path,
        r#"mod memfs_demo

pub fn main() uses [IO] {
    provide { MemFs } {
        let _w = fs_write("virtual.txt", "hello-memfs")
        match fs_read("virtual.txt") {
            Ok(txt) => print(txt),
            Err(e) => print(e),
        }
    }
}
"#,
    )
    .unwrap();

    // 1. nc check must succeed without declaring FS.Read / FS.Write on main.
    let chk = Command::new(nc_bin())
        .args(["check", src_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        chk.status.success(),
        "nc check failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&chk.stdout),
        String::from_utf8_lossy(&chk.stderr)
    );

    // 2. nc emit-c must wrap the body in nc_memfs_enable() / nc_memfs_disable().
    let emit = Command::new(nc_bin())
        .args(["emit-c", src_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        emit.status.success(),
        "nc emit-c failed:\n{}",
        String::from_utf8_lossy(&emit.stderr)
    );
    let c_code = String::from_utf8_lossy(&emit.stdout);
    assert!(c_code.contains("nc_memfs_enable();"), "missing nc_memfs_enable");
    assert!(c_code.contains("nc_memfs_disable();"), "missing nc_memfs_disable");

    // 3. If zig is available, compile and run to verify live in-memory read/write.
    let has_zig = Command::new("zig")
        .arg("version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if has_zig {
        let c_file = dir.join("memfs_demo.c");
        let exe_file = dir.join(if cfg!(windows) { "memfs_demo.exe" } else { "memfs_demo" });
        fs::write(&c_file, c_code.as_bytes()).unwrap();
        let cc = Command::new("zig")
            .args(["cc", "-std=c99", "-O1", c_file.to_str().unwrap(), "-o", exe_file.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            cc.status.success(),
            "zig cc failed:\n{}",
            String::from_utf8_lossy(&cc.stderr)
        );
        let run = Command::new(&exe_file).current_dir(&dir).output().unwrap();
        assert!(run.status.success(), "binary failed: {}", String::from_utf8_lossy(&run.stderr));
        assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "hello-memfs");
        assert!(
            !dir.join("virtual.txt").exists(),
            "MemFs must NOT write virtual.txt to disk"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn provide_fakeclock_and_memenv_isolate_clock_and_env() {
    let dir = std::env::temp_dir().join(format!("nc_prov_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let src_path = dir.join("prov_demo.nc");
    fs::write(
        &src_path,
        r#"mod prov_demo

pub fn main() uses [IO] {
    provide { FakeClock } {
        print(i64_to_str(clock_now_ms()))
    }
    provide { MemEnv } {
        match env_get("PATH") {
            Some(_) => print("LEAKED"),
            None => print("ISOLATED"),
        }
    }
}
"#,
    )
    .unwrap();

    let chk = Command::new(nc_bin())
        .args(["check", src_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        chk.status.success(),
        "nc check failed:\n{}\n{}",
        String::from_utf8_lossy(&chk.stdout),
        String::from_utf8_lossy(&chk.stderr)
    );

    let emit = Command::new(nc_bin())
        .args(["emit-c", src_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(emit.status.success());
    let c_code = String::from_utf8_lossy(&emit.stdout);
    assert!(c_code.contains("nc_fakeclock_enable();"));
    assert!(c_code.contains("nc_fakeclock_disable();"));
    assert!(c_code.contains("nc_memenv_enable();"));
    assert!(c_code.contains("nc_memenv_disable();"));

    let has_zig = Command::new("zig")
        .arg("version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if has_zig {
        let c_file = dir.join("prov_demo.c");
        let exe_file = dir.join(if cfg!(windows) { "prov_demo.exe" } else { "prov_demo" });
        fs::write(&c_file, c_code.as_bytes()).unwrap();
        let cc = Command::new("zig")
            .args(["cc", "-std=c99", "-O1", c_file.to_str().unwrap(), "-o", exe_file.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(cc.status.success(), "zig cc failed:\n{}", String::from_utf8_lossy(&cc.stderr));
        let run = Command::new(&exe_file).output().unwrap();
        assert!(run.status.success());
        assert_eq!(
            String::from_utf8_lossy(&run.stdout).replace("\r\n", "\n").trim(),
            "1700000000000\nISOLATED"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fakeclock_and_memenv_helpers_in_c99() {
    let has_zig = Command::new("zig")
        .arg("version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !has_zig {
        eprintln!("skipping C99 helper test: zig not available");
        return;
    }

    let dir = std::env::temp_dir().join(format!("nc_prov_helpers_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let runtime_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("runtime");
    let c_file = dir.join("prov_helpers.c");
    let exe_file = dir.join(if cfg!(windows) {
        "prov_helpers.exe"
    } else {
        "prov_helpers"
    });

    fs::write(
        &c_file,
        r#"#include "nc_rt.h"
#include <stdio.h>
#include <string.h>

int main(void) {
    nc_fakeclock_enable();
    if (nc_clock_now_ms() != 1700000000000LL) return 1;
    nc_fakeclock_set(42000LL);
    if (nc_clock_now_ms() != 42000LL) return 2;
    nc_fakeclock_advance(500LL);
    if (nc_clock_now_ms() != 42500LL) return 3;
    nc_fakeclock_advance(-1000LL);
    if (nc_clock_now_ms() != 41500LL) return 4;
    nc_fakeclock_disable();

    nc_memenv_enable();
    if (nc_raw_env_get("PATH") != NULL) return 10;
    nc_memenv_set("APP_MODE", "test");
    if (!nc_raw_env_get("APP_MODE") || strcmp(nc_raw_env_get("APP_MODE"), "test") != 0) return 11;
    nc_memenv_set("APP_MODE", "prod");
    if (!nc_raw_env_get("APP_MODE") || strcmp(nc_raw_env_get("APP_MODE"), "prod") != 0) return 12;

    nc_memenv_enable();
    if (!nc_raw_env_get("APP_MODE") || strcmp(nc_raw_env_get("APP_MODE"), "prod") != 0) return 13;
    nc_memenv_disable();
    if (!nc_raw_env_get("APP_MODE") || strcmp(nc_raw_env_get("APP_MODE"), "prod") != 0) return 14;

    nc_memenv_disable();

    nc_memenv_enable();
    if (nc_raw_env_get("APP_MODE") != NULL) return 15;
    nc_memenv_disable();

    printf("OK\n");
    return 0;
}
"#,
    )
    .unwrap();

    let cc = Command::new("zig")
        .args([
            "cc",
            "-std=c99",
            "-O1",
            "-I",
            runtime_dir.to_str().unwrap(),
            c_file.to_str().unwrap(),
            "-o",
            exe_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        cc.status.success(),
        "zig cc failed:\n{}",
        String::from_utf8_lossy(&cc.stderr)
    );

    let run = Command::new(&exe_file).output().unwrap();
    assert!(
        run.status.success(),
        "prov_helpers exited with {:?}: {}",
        run.status.code(),
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "OK");

    let _ = fs::remove_dir_all(&dir);
}
