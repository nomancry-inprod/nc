use std::fs;
use std::process::Command;

fn nc_bin() -> &'static str {
    env!("CARGO_BIN_EXE_nc")
}

fn write_temp_nc(name: &str, src: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "nc_validated_wasm_test_{}_{}",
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
fn validated_types_compile_to_wasm_and_wat() {
    let src = r#"mod validated_wasm_demo

pub type UserId = i64 where self > 0
pub type Port = u32 where self >= 1 && self <= 65535
pub type EvenPercent = i64 where self >= 0 && self <= 100 && self % 2 == 0
pub type Probability = f64 where self >= 0.0 && self <= 1.0

pub fn read_id(id: UserId) -> i64 {
    return id.raw()
}

pub fn make_port() -> Port {
    return Port(8080)
}

pub fn make_even() -> EvenPercent {
    return EvenPercent(42)
}

pub fn try_even(n: i64) -> res[EvenPercent, str] {
    return EvenPercent.new(n)
}

pub fn widen_port(p: Port) -> i64 {
    let u = UserId.from(p)
    return u.raw()
}

pub fn raw_id(id: UserId) -> i64 {
    return id.raw()
}

pub fn check_prob() -> f64 {
    let p: Probability = Probability(0.5)
    return p.raw()
}

pub fn try_prob(x: f64) -> res[Probability, str] {
    return Probability.new(x)
}

pub fn try_port(p: u32) -> res[Port, str] {
    return Port.new(p)
}

fn main() -> i64 {
    let uid = UserId(42)
    let p = make_port()
    return read_id(uid) + widen_port(p)
}
"#;
    let nc_path = write_temp_nc("basic", src);
    let wasm_path = nc_path.with_extension("wasm");
    let wat_path = nc_path.with_extension("wat");

    let bin_out = Command::new(nc_bin())
        .args([
            "build",
            "--target",
            "wasm32-wasi",
            "-o",
            wasm_path.to_str().unwrap(),
            nc_path.to_str().unwrap(),
        ])
        .output()
        .expect("run nc build wasm");
    assert!(
        bin_out.status.success(),
        "wasm binary compile failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&bin_out.stdout),
        String::from_utf8_lossy(&bin_out.stderr)
    );
    let wasm = fs::read(&wasm_path).expect("read wasm");
    assert!(wasm.len() > 8);
    assert_eq!(&wasm[0..8], &[0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00]);

    let wat_out = Command::new(nc_bin())
        .args([
            "build",
            "--target",
            "wasm32-browser",
            "--emit",
            "wat",
            "-o",
            wat_path.to_str().unwrap(),
            nc_path.to_str().unwrap(),
        ])
        .output()
        .expect("run nc build wat");
    assert!(
        wat_out.status.success(),
        "wat emit failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&wat_out.stdout),
        String::from_utf8_lossy(&wat_out.stderr)
    );
    let wat = fs::read_to_string(&wat_path).expect("read wat");
    assert!(wat.contains("(export \"read_id\")"), "{}", wat);
    assert!(wat.contains("(export \"make_port\")"), "{}", wat);
    assert!(wat.contains("(export \"check_prob\")"), "{}", wat);
    assert!(wat.contains("(export \"try_port\")"), "{}", wat);
    assert!(wat.contains("unreachable"), "expected runtime domain guard trap:\n{}", wat);
    assert!(wat.contains("i64.rem_s"), "expected modulo guard for EvenPercent:\n{}", wat);
    assert!(wat.contains("f64.sub"), "expected is_finite check for Probability:\n{}", wat);
    assert!(wat.contains("Port validation failed"), "expected T.new error string:\n{}", wat);

    let _ = fs::remove_dir_all(nc_path.parent().unwrap());
}

#[test]
fn validated_type_parse_reports_honest_wasm_error() {
    let src = r#"mod parse_err

pub type UserId = i64 where self > 0

pub fn parse_id(raw: str) -> res[UserId, str] {
    return UserId.parse(raw)
}
"#;
    let nc_path = write_temp_nc("parse_err", src);
    let wasm_path = nc_path.with_extension("wasm");

    let out = Command::new(nc_bin())
        .args([
            "build",
            "--target",
            "wasm32-browser",
            "-o",
            wasm_path.to_str().unwrap(),
            nc_path.to_str().unwrap(),
        ])
        .output()
        .expect("run nc build wasm");
    assert!(!out.status.success(), "expected honest error for .parse on WASM");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("parse") && stderr.contains("not yet supported"),
        "unexpected stderr: {}",
        stderr
    );

    let _ = fs::remove_dir_all(nc_path.parent().unwrap());
}
