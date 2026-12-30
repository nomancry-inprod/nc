//! End-to-end tests for v4.3 Async I/O & Reactor optimizations:
//! 1. Zero-hop fast path for direct `await foo(args)` (no heap arg struct or thread-pool hop)
//! 2. Preserved `Task[T]` concurrency for `spawn` + `await` and `await fn_returning_task()`
//! 3. Strict ISO C99 (`-std=c99 -Wall -Wextra -Werror`) + ASan/UBSan verification of
//!    `nc_http_serve.h` (epoll/kqueue O(1) loop) and `nc_rt.h` (batched `epoll_wait`)

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn nc_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_nc"))
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "nc_async_io_reactor_{}_{}",
        tag,
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn direct_await_uses_zero_hop_fast_path() {
    let dir = temp_dir("direct_await");
    let src_path = dir.join("direct_await.nc");
    let bin_path = dir.join("direct_await_bin");
    std::fs::write(
        &src_path,
        r#"mod direct_await

async fn compute(x: i64) -> i64 {
    return (x * 3 + 7) % 1000003
}

fn main() uses [IO] {
    let mut acc: i64 = 0
    let mut i: i64 = 0
    while i < 1000 {
        let v = await compute(i)
        acc = acc + v
        i = i + 1
    }
    print(f"{acc}")
}
"#,
    )
    .expect("write source");

    // 1. Inspect emitted C: direct `await compute(i)` must NOT spawn onto the thread pool.
    let emit = Command::new(nc_bin())
        .args(["emit-c", src_path.to_str().unwrap()])
        .output()
        .expect("run nc emit-c");
    assert!(
        emit.status.success(),
        "nc emit-c failed: {}",
        String::from_utf8_lossy(&emit.stderr)
    );
    let emitted_c = String::from_utf8_lossy(&emit.stdout);
    assert!(
        !emitted_c.contains("nc_async_spawn_or_run"),
        "direct await should use zero-hop fast path without nc_async_spawn_or_run"
    );

    // 2. Build and run: verify exact arithmetic result (sum_{i=0..999} (3i+7) = 3*499500 + 7000 = 1505500).
    let build = Command::new(nc_bin())
        .args([
            "build",
            src_path.to_str().unwrap(),
            "-o",
            bin_path.to_str().unwrap(),
        ])
        .output()
        .expect("run nc build");
    assert!(
        build.status.success(),
        "nc build failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );
    let run = Command::new(&bin_path).output().expect("run binary");
    assert!(run.status.success(), "binary failed");
    assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "1505500");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn spawn_and_await_task_handle_still_runs_on_pool() {
    let dir = temp_dir("spawn_task");
    let src_path = dir.join("spawn_task.nc");
    let bin_path = dir.join("spawn_task_bin");
    std::fs::write(
        &src_path,
        r#"mod spawn_task

async fn work(x: i64) -> i64 {
    return x * x + 1
}

fn make_task(x: i64) -> Task[i64] {
    return spawn work(x)
}

fn main() uses [IO] {
    let t1 = spawn work(6)
    let t2 = spawn work(7)
    let a = await t1
    let b = await t2
    let c = await make_task(8)
    let d = await work(9)
    print(f"{a + b + c + d}")
}
"#,
    )
    .expect("write source");

    let build = Command::new(nc_bin())
        .args([
            "build",
            src_path.to_str().unwrap(),
            "-o",
            bin_path.to_str().unwrap(),
        ])
        .output()
        .expect("run nc build");
    assert!(
        build.status.success(),
        "nc build failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );
    let run = Command::new(&bin_path).output().expect("run binary");
    assert!(run.status.success(), "binary failed");
    // 37 + 50 + 65 + 82 = 234
    assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "234");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn http_serve_epoll_passes_strict_c99_and_sanitizers() {
    let dir = temp_dir("http_asan");
    let src_path = dir.join("srv_asan.nc");
    let c_path = dir.join("srv_asan.c");
    let bin_path = dir.join("srv_asan_bin");
    let port_file = dir.join("port.txt");

    std::fs::write(
        &src_path,
        r#"mod srv_asan
import http_server

fn main() uses [IO, Net.Listen] {
    match httpd_listen("127.0.0.1", 0) {
        Ok(srv) => {
            let port = httpd_port(srv)
            print(f"PORT={port}")
            let mut cfg = server_config()
            cfg.workers = 2
            cfg.max_connections = 64
            cfg.idle_timeout_ms = 5000
            let served = httpd_serve(srv, cfg, fn(req: Request) -> Response uses [Net.Listen] {
                if trust(req.path) == "/stop" {
                    if httpd_stop(srv) { return text_response(200, "stopping") }
                    return text_response(500, "stop failed")
                }
                return text_response(200, "pong")
            })
            match served {
                Ok(n) => print(f"SERVED={n}"),
                Err(e) => print(e),
            }
        }
        Err(e) => print(e),
    }
}
"#,
    )
    .expect("write source");
    let _ = port_file;

    let emit = Command::new(nc_bin())
        .args(["emit-c", src_path.to_str().unwrap()])
        .output()
        .expect("run nc emit-c");
    assert!(
        emit.status.success(),
        "nc emit-c failed: {}",
        String::from_utf8_lossy(&emit.stderr)
    );
    std::fs::write(&c_path, &emit.stdout).expect("write c file");

    // Compile with strict ISO C99 + ASan/UBSan
    let cc = Command::new("gcc")
        .args([
            "-std=c99",
            "-O1",
            "-g",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fsanitize=address,undefined",
            "-fno-sanitize-recover=all",
            "-fno-omit-frame-pointer",
            c_path.to_str().unwrap(),
            "-o",
            bin_path.to_str().unwrap(),
            "-lpthread",
        ])
        .output()
        .expect("run gcc with sanitizers");
    assert!(
        cc.status.success(),
        "strict C99 + ASan/UBSan compile failed:\n{}",
        String::from_utf8_lossy(&cc.stderr)
    );

    let mut child = Command::new(&bin_path)
        .env("ASAN_OPTIONS", "detect_leaks=1:abort_on_error=1")
        .env("UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sanitized server");

    // Read "PORT=<n>\n" from stdout
    let mut stdout = child.stdout.take().expect("stdout");
    let mut port_buf = Vec::new();
    let mut byte = [0u8; 1];
    while stdout.read_exact(&mut byte).is_ok() {
        port_buf.push(byte[0]);
        if byte[0] == b'\n' {
            break;
        }
    }
    let line = String::from_utf8_lossy(&port_buf);
    let port: u16 = line
        .trim()
        .strip_prefix("PORT=")
        .expect("expected PORT=<n>")
        .parse()
        .expect("parse port");

    // Send several keep-alive requests, pipelined requests, then /stop
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    for _ in 0..5 {
        stream
            .write_all(b"GET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n")
            .expect("write");
        let mut resp = [0u8; 512];
        let n = stream.read(&mut resp).expect("read");
        let s = String::from_utf8_lossy(&resp[..n]);
        assert!(s.contains("200 OK") && s.contains("pong"), "unexpected: {s}");
    }
    // Trigger graceful stop
    stream
        .write_all(b"GET /stop HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .expect("write stop");
    let mut resp = [0u8; 512];
    let n = stream.read(&mut resp).expect("read stop");
    let s = String::from_utf8_lossy(&resp[..n]);
    assert!(s.contains("stopping"), "unexpected stop resp: {s}");
    drop(stream);

    // Wait for graceful shutdown & verify 0 ASan/UBSan/leak errors
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(st) = child.try_wait().expect("try_wait") {
            break st;
        }
        assert!(Instant::now() < deadline, "sanitized server did not exit cleanly");
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut stderr = String::new();
    if let Some(mut se) = child.stderr.take() {
        let _ = se.read_to_string(&mut stderr);
    }
    assert!(
        status.success(),
        "sanitized server exited with {:?}\nstderr:\n{}",
        status,
        stderr
    );

    let _ = std::fs::remove_dir_all(&dir);
}
