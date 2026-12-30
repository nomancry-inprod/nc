use std::fs;
use std::process::Command;

fn nc_bin() -> &'static str {
    env!("CARGO_BIN_EXE_nc")
}

fn write_temp_nc(name: &str, src: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "nc_validated_openapi_{}_{}",
        name,
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("main.nc");
    fs::write(&path, src).unwrap();
    path
}

#[test]
fn openapi_schema_emits_bounds_for_validated_types() {
    let src = r#"
mod main

pub type Port = i64 where self >= 1 && self <= 65535
pub type PositiveId = i64 where self > 0
pub type Ratio = f64 where self >= 0.0 && self <= 1.0
pub type OpenRatio = f64 where self > 0.0 && self < 1.0

#[derive(OpenApi)]
pub struct ServerConfig {
    port: Port,
    id: PositiveId,
    ratio: Ratio,
    open_ratio: OpenRatio,
}

fn main() uses [IO] {
    print(ServerConfig_openapi_schema())
}
"#;
    let path = write_temp_nc("struct_bounds", src);
    let out = Command::new(nc_bin())
        .args(["run", path.to_str().unwrap()])
        .output()
        .expect("run nc");
    assert!(
        out.status.success(),
        "nc run failed (exit {:?}):\nstdout: {}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let schema = String::from_utf8_lossy(&out.stdout);
    assert!(
        schema.contains("\"port\":{\"type\":\"integer\",\"format\":\"int64\",\"minimum\":1,\"maximum\":65535}"),
        "expected Port bounds in OpenAPI schema, got: {schema}"
    );
    assert!(
        schema.contains("\"id\":{\"type\":\"integer\",\"format\":\"int64\",\"minimum\":1}"),
        "expected PositiveId lower bound without unbounded maximum, got: {schema}"
    );
    assert!(
        schema.contains("\"ratio\":{\"type\":\"number\",\"format\":\"double\",\"minimum\":0,\"maximum\":1}"),
        "expected Ratio bounds in OpenAPI schema, got: {schema}"
    );
    assert!(
        schema.contains("\"open_ratio\":{\"type\":\"number\",\"format\":\"double\",\"exclusiveMinimum\":0,\"exclusiveMaximum\":1}"),
        "expected OpenRatio exclusive bounds in OpenAPI schema, got: {schema}"
    );
}
