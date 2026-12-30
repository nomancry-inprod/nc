use std::fs;
use std::process::Command;

fn nc_bin() -> &'static str {
    env!("CARGO_BIN_EXE_nc")
}

fn write_temp_nc(name: &str, src: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "nc_validated_test_{}_{}",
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
fn validated_types_parse_new_raw_widening_and_taint_discharge_run() {
    let src = r#"
mod main

pub type UserId = i64 where self > 0
pub type Port = i64 where self >= 1 && self <= 65535
pub type EvenPercent = i64 where self >= 0 && self <= 100 && self % 2 == 0
pub type Probability = f64 where self >= 0.0 && self <= 1.0

fn read_id(id: UserId) -> i64 {
    return id.raw()
}

fn main() -> i64 {
    // 1. Compile-time checked literals
    let fixed_uid = UserId(42)
    if read_id(fixed_uid) != 42 {
        return 1
    }
    let fixed_port = Port(8080)
    if fixed_port.raw() != 8080 {
        return 2
    }

    // 2. Static widening: Port (1..=65535) -> UserId (> 0)
    let widened = UserId.from(fixed_port)
    if widened.raw() != 8080 {
        return 3
    }

    // 3. Taint discharge via .parse() without trust()
    let raw_tainted: untrusted[str] = untrusted("007")
    match UserId.parse(raw_tainted) {
        Ok(uid) => {
            if read_id(uid) != 7 {
                return 4
            }
        }
        Err(_) => return 5,
    }

    // 4. Reject invalid syntax, leading whitespace, '+', '-0', and out-of-range
    match UserId.parse(untrusted(" 42")) {
        Ok(_) => return 6,
        Err(_) => {}
    }
    match UserId.parse(untrusted("+42")) {
        Ok(_) => return 7,
        Err(_) => {}
    }
    match UserId.parse(untrusted("-0")) {
        Ok(_) => return 8,
        Err(_) => {}
    }
    match UserId.parse(untrusted("0")) {
        Ok(_) => return 9,
        Err(_) => {}
    }

    // 5. Privacy-by-default: secret input must never appear in error message
    let secret_bad: untrusted[str] = untrusted("super-secret-token-xyz")
    match UserId.parse(secret_bad) {
        Ok(_) => return 10,
        Err(msg) => {
            if str_contains(msg, "super-secret-token-xyz") {
                return 11
            }
        }
    }

    // 6. Modulo validated type (.new with untrusted[i64])
    match EvenPercent.new(untrusted(50)) {
        Ok(p) => {
            if p.raw() != 50 {
                return 12
            }
        }
        Err(_) => return 13,
    }
    match EvenPercent.new(51) {
        Ok(_) => return 14,
        Err(_) => {}
    }

    // 7. Float validated type
    match Probability.parse(untrusted("0.75")) {
        Ok(pr) => {
            if pr.raw() < 0.74 || pr.raw() > 0.76 {
                return 15
            }
        }
        Err(_) => return 16,
    }
    match Probability.parse(untrusted("NaN")) {
        Ok(_) => return 17,
        Err(_) => {}
    }

    return 0
}
"#;
    let path = write_temp_nc("e2e_run", src);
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
}

#[test]
fn validated_types_reject_invalid_literals_bypass_and_unsatisfiable() {
    let cases: &[(&str, &str, &str)] = &[
        (
            "bad_literal",
            "mod main\ntype Port = i64 where self >= 1 && self <= 65535\nfn main() -> i64 { let p = Port(0)\n return p.raw() }\n",
            "E4101_VALIDATED_LITERAL",
        ),
        (
            "unsatisfiable",
            "mod main\ntype Bad = u8 where self > 200 && self < 100\nfn main() -> i64 { return 0 }\n",
            "E4102_UNSATISFIABLE_PREDICATE",
        ),
        (
            "direct_struct_bypass",
            "mod main\ntype UserId = i64 where self > 0\nfn main() -> i64 { let u = UserId { _v: -5 }\n return u.raw() }\n",
            "E4104_VALIDATED_BYPASS",
        ),
        (
            "trust_inside_parse",
            "mod main\ntype UserId = i64 where self > 0\nfn main() -> i64 { let r: untrusted[str] = untrusted(\"1\")\n let _ = UserId.parse(trust(r))\n return 0 }\n",
            "E4104_VALIDATED_BYPASS",
        ),
        (
            "nominal_mismatch",
            "mod main\ntype UserId = i64 where self > 0\ntype OrderId = i64 where self > 0\nfn take_user(u: UserId) -> i64 { return u.raw() }\nfn main() -> i64 { return take_user(OrderId(1)) }\n",
            "E202_TYPE_MISMATCH",
        ),
        (
            "invalid_widening",
            "mod main\ntype UserId = i64 where self > 0\ntype Port = i64 where self >= 1 && self <= 65535\nfn main() -> i64 { let p = Port.from(UserId(10))\n return p.raw() }\n",
            "E4105_VALIDATED_MISMATCH",
        ),
        (
            "disallowed_arith_predicate",
            "mod main\ntype Bad = i64 where self + 1 > 0\nfn main() -> i64 { return 0 }\n",
            "E4106_INVALID_PREDICATE",
        ),
        (
            "disallowed_float_eq",
            "mod main\ntype BadF = f64 where self == 1.0\nfn main() -> i64 { return 0 }\n",
            "E4106_INVALID_PREDICATE",
        ),
    ];

    for (name, src, expected_code) in cases {
        let path = write_temp_nc(name, src);
        let out = Command::new(nc_bin())
            .args(["check", path.to_str().unwrap()])
            .output()
            .expect("run nc check");
        assert!(
            !out.status.success(),
            "case '{}' unexpectedly succeeded",
            name
        );
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            combined.contains(expected_code),
            "case '{}' expected {}, got:\n{}",
            name,
            expected_code,
            combined
        );
    }
}

#[test]
fn validated_types_fmt_roundtrip() {
    let src = "mod main\n\npub type UserId = i64 where self > 0\n\nfn main() -> i64 {\n    return 0\n}\n";
    let path = write_temp_nc("fmt", src);
    let out = Command::new(nc_bin())
        .args(["fmt", "--check", path.to_str().unwrap()])
        .output()
        .expect("run nc fmt");
    assert!(
        out.status.success(),
        "nc fmt --check failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}


#[test]
fn validated_types_work_across_imported_modules() {
    let dir = std::env::temp_dir().join(format!(
        "nc_validated_multimod_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    fs::write(
        dir.join("types.nc"),
        r#"
mod types

pub type ListenPort = i64 where self >= 0 && self <= 65535

pub fn parse_port(raw: str) -> res[ListenPort, str] {
    return ListenPort.parse(untrusted(raw))
}
"#,
    )
    .unwrap();

    let main_ok = dir.join("main.nc");
    fs::write(
        &main_ok,
        r#"
mod main

import types

fn main() -> i64 {
    let p0: ListenPort = ListenPort(7436)
    if p0.raw() != 7436 {
        return 1
    }
    match parse_port("8080") {
        Ok(p) => {
            if p.raw() != 8080 {
                return 2
            }
        }
        Err(_) => return 3,
    }
    match parse_port("65536") {
        Ok(_) => return 4,
        Err(_) => {}
    }
    return 0
}
"#,
    )
    .unwrap();

    let out = Command::new(nc_bin())
        .args(["run", main_ok.to_str().unwrap()])
        .output()
        .expect("run multi-module validated type program");
    assert!(
        out.status.success(),
        "expected exit 0, got {:?}\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // Negative test: out-of-range literal on imported Validated Type must fail with E4101
    let main_bad = dir.join("bad_main.nc");
    fs::write(
        &main_bad,
        r#"
mod bad_main

import types

fn main() -> i64 {
    let p = ListenPort(70000)
    return p.raw()
}
"#,
    )
    .unwrap();
    let bad = Command::new(nc_bin())
        .args(["check", main_bad.to_str().unwrap()])
        .output()
        .expect("check invalid literal on imported validated type");
    assert!(!bad.status.success(), "expected nc check to fail on ListenPort(70000)");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&bad.stdout),
        String::from_utf8_lossy(&bad.stderr)
    );
    assert!(
        combined.contains("E4101"),
        "expected E4101 for out-of-range imported validated literal, got:\n{}",
        combined
    );

    let _ = fs::remove_dir_all(&dir);
}
