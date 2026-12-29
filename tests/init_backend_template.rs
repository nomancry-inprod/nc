use std::fs;
use std::process::Command;

fn nc_bin() -> &'static str {
    env!("CARGO_BIN_EXE_nc")
}

#[test]
fn init_backend_template_uses_httpd_serve_and_checks_cleanly() {
    let dir = std::env::temp_dir().join(format!("nc_init_backend_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);

    let init = Command::new(nc_bin())
        .args(["init", "--template", "backend", dir.to_str().unwrap()])
        .output()
        .expect("run nc init --template backend");
    let init_stdout = String::from_utf8_lossy(&init.stdout);
    let init_stderr = String::from_utf8_lossy(&init.stderr);
    assert!(
        init.status.success(),
        "nc init failed:\nstdout:\n{init_stdout}\nstderr:\n{init_stderr}"
    );
    assert!(
        init_stdout.contains("initialized NC project (backend)"),
        "unexpected init stdout: {init_stdout}"
    );

    let manifest_path = dir.join("nc.toml");
    let entry_path = dir.join("src").join("main.nc");
    assert!(manifest_path.exists(), "missing {}", manifest_path.display());
    assert!(entry_path.exists(), "missing {}", entry_path.display());

    let main_src = fs::read_to_string(&entry_path).expect("read generated src/main.nc");
    assert!(main_src.contains("import http_server"), "missing import http_server:\n{main_src}");
    assert!(main_src.contains("httpd_listen"), "missing httpd_listen:\n{main_src}");
    assert!(main_src.contains("httpd_serve"), "missing httpd_serve:\n{main_src}");
    assert!(main_src.contains("GET /healthz"), "missing GET /healthz route:\n{main_src}");
    assert!(!main_src.contains("http_serve_once"), "must not use http_serve_once:\n{main_src}");

    let chk = Command::new(nc_bin())
        .args(["check", "--manifest", manifest_path.to_str().unwrap()])
        .output()
        .expect("run nc check --manifest");
    let chk_stdout = String::from_utf8_lossy(&chk.stdout);
    let chk_stderr = String::from_utf8_lossy(&chk.stderr);
    assert!(
        chk.status.success(),
        "nc check failed:\nstdout:\n{chk_stdout}\nstderr:\n{chk_stderr}"
    );

    let _ = fs::remove_dir_all(&dir);
}
