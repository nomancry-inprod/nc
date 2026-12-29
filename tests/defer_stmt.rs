use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn nc_bin() -> &'static str {
    env!("CARGO_BIN_EXE_nc")
}

fn stdout_norm(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
}

fn stderr_norm(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).replace("\r\n", "\n")
}

struct TempCase {
    dir: PathBuf,
}

impl TempCase {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "nc_defer_stmt_{}_{}",
            label,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self { dir }
    }

    fn write_file(&self, name: &str, content: &str) -> PathBuf {
        let path = self.dir.join(name);
        fs::write(&path, content).expect("write .nc fixture");
        path
    }

    fn run_nc(&self, subcmd: &str, file: &Path) -> std::process::Output {
        Command::new(nc_bin())
            .args([subcmd, file.to_str().expect("utf-8 fixture path")])
            .output()
            .expect("invoke nc binary")
    }
}

impl Drop for TempCase {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn defer_check_and_contextual_keyword() {
    let case = TempCase::new("check_ctx");
    let src = r#"mod defer_check_ctx

pub fn helper(defer: i64) -> i64 {
    let mut x = defer
    x = defer + 1
    return x
}

pub fn main() uses [IO] {
    let defer = helper(41)
    defer print("done")
    print(f"{defer}")
}
"#;
    let file = case.write_file("defer_check.nc", src);
    let chk = case.run_nc("check", &file);
    assert!(
        chk.status.success(),
        "nc check failed:\nstdout:\n{}\nstderr:\n{}",
        stdout_norm(&chk),
        stderr_norm(&chk)
    );
}

#[test]
fn defer_lifo_order_and_early_return() {
    let case = TempCase::new("lifo_early_ret");
    let src = r#"mod defer_lifo_early_ret

pub fn early(flag: bool) uses [IO] {
    defer print("outer-1")
    defer print("outer-2")
    if flag {
        defer print("inner-1")
        defer print("inner-2")
        print("before-return")
        return
    }
    print("unreachable")
}

pub fn main() uses [IO] {
    defer print("1")
    defer print("2")
    print("start")
    early(true)
    print("after-early")
}
"#;
    let file = case.write_file("defer_lifo.nc", src);

    let chk = case.run_nc("check", &file);
    assert!(
        chk.status.success(),
        "nc check failed:\nstdout:\n{}\nstderr:\n{}",
        stdout_norm(&chk),
        stderr_norm(&chk)
    );

    let run = case.run_nc("run", &file);
    assert!(
        run.status.success(),
        "nc run failed:\nstdout:\n{}\nstderr:\n{}",
        stdout_norm(&run),
        stderr_norm(&run)
    );

    let expected = [
        "start",
        "before-return",
        "inner-2",
        "inner-1",
        "outer-2",
        "outer-1",
        "after-early",
        "2",
        "1",
        "",
    ]
    .join("\n");
    assert_eq!(stdout_norm(&run), expected);
}
