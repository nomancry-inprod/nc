use std::fs;
use std::process::Command;

fn nc_bin() -> &'static str {
    env!("CARGO_BIN_EXE_nc")
}

#[test]
fn derive_openapi_and_validate_end_to_end() {
    let dir = std::env::temp_dir().join(format!("nc_oas_val_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let src = dir.join("main.nc");
    fs::write(
        &src,
        r#"mod main

#[derive(Json, OpenApi, Validate)]
struct Meta {
    tag: str,
    priority: i64,
}

#[derive(Json, OpenApi, Validate)]
struct CreateOrder {
    id: i64,
    customer: str,
    amount: f64,
    note: opt[str],
    meta: Meta,
}

pub fn main() -> i64 uses [IO] {
    let schema: str = CreateOrder_openapi_schema()
    assert(str_contains(schema, "\"title\":\"CreateOrder\""))
    assert(str_contains(schema, "\"customer\":{\"type\":\"string\"}"))
    assert(str_contains(schema, "\"amount\":{\"type\":\"number\",\"format\":\"double\"}"))
    assert(str_contains(schema, "\"required\":[\"id\",\"customer\",\"amount\",\"meta\"]"))

    let ok_order: CreateOrder = CreateOrder {
        id: 1,
        customer: "Alice",
        amount: 42.5,
        note: Some("rush"),
        meta: Meta { tag: "vip", priority: 1 },
    }
    match CreateOrder_validate(ok_order) {
        Ok(b) => assert(b),
        Err(_) => return 1,
    }

    let bad_nan: CreateOrder = CreateOrder {
        id: 2,
        customer: "Bob",
        amount: 0.0 / 0.0,
        note: None,
        meta: Meta { tag: "std", priority: 0 },
    }
    match CreateOrder_validate(bad_nan) {
        Ok(_) => return 2,
        Err(e) => assert(str_contains(e, "CreateOrder.amount")),
    }
    return 0
}
"#,
    )
    .unwrap();

    let out = Command::new(nc_bin()).args(["run", src.to_str().unwrap()]).output().unwrap();
    let _ = fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "nc run failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn derive_openapi_rejects_secret_field() {
    let dir = std::env::temp_dir().join(format!("nc_oas_sec_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let src = dir.join("bad.nc");
    fs::write(
        &src,
        r#"mod main

#[derive(OpenApi)]
struct BadSecret {
    token: secret[str],
}

pub fn main() -> i64 {
    return 0
}
"#,
    )
    .unwrap();

    let out = Command::new(nc_bin()).args(["check", src.to_str().unwrap()]).output().unwrap();
    let _ = fs::remove_dir_all(&dir);
    assert!(!out.status.success(), "expected #[derive(OpenApi)] on secret[str] to fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("secret[T] cannot appear in OpenAPI schema"), "stderr={stderr}");
}

#[test]
fn cli_db_init_status_migrate_and_drift_detection() {
    let dir = std::env::temp_dir().join(format!("nc_db_cli_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // init
    let o1 = Command::new(nc_bin()).current_dir(&dir).args(["db", "init"]).output().unwrap();
    assert!(o1.status.success(), "db init failed: {}", String::from_utf8_lossy(&o1.stderr));

    // status (1 pending)
    let o2 = Command::new(nc_bin()).current_dir(&dir).args(["db", "status"]).output().unwrap();
    assert!(o2.status.success());
    let s2 = String::from_utf8_lossy(&o2.stdout);
    assert!(s2.contains("PENDING 0001_init.sql"), "stdout={s2}");
    assert!(s2.contains("applied=0 pending=1"), "stdout={s2}");

    // migrate
    let o3 = Command::new(nc_bin()).current_dir(&dir).args(["db", "migrate"]).output().unwrap();
    assert!(o3.status.success());
    assert!(String::from_utf8_lossy(&o3.stdout).contains("APPLIED 0001_init.sql"));

    // status (up to date)
    let o4 = Command::new(nc_bin()).current_dir(&dir).args(["db", "status"]).output().unwrap();
    assert!(o4.status.success());
    assert!(String::from_utf8_lossy(&o4.stdout).contains("applied=1 pending=0"));

    // tamper applied migration -> drift error
    fs::write(dir.join("migrations/0001_init.sql"), "-- tampered!\n").unwrap();
    let o5 = Command::new(nc_bin()).current_dir(&dir).args(["db", "status"]).output().unwrap();
    assert!(!o5.status.success(), "expected checksum drift to fail");
    assert!(String::from_utf8_lossy(&o5.stderr).contains("checksum drift detected"));

    let _ = fs::remove_dir_all(&dir);
}
