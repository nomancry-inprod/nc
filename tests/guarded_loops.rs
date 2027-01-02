//! A loop split behind a test must behave exactly like the plain one: same
//! results, same traps after the same output, and no write into a shared buffer.
//! Debug builds never split a loop, so they serve as the reference.

use std::path::{Path, PathBuf};
use std::process::Command;

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("nc_guarded_{name}_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn nc(args: &[&str], src: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_nc")).args(args).arg(src).output().unwrap()
}

fn emit_c(name: &str, program: &str) -> String {
    let dir = Dir::new(name);
    let src = dir.0.join("main.nc");
    std::fs::write(&src, program).unwrap();
    let out = nc(&["emit-c"], &src);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let c = String::from_utf8_lossy(&out.stdout).into_owned();
    c[c.rfind("nc_fn_").map_or(0, |_| c.find("int64_t nc_fn_").unwrap_or(0))..].to_string()
}

/// Runs with and without split loops; returns the common stdout and exit code.
fn run_both(name: &str, program: &str) -> (String, i32) {
    let dir = Dir::new(name);
    let src = dir.0.join("main.nc");
    std::fs::write(&src, program).unwrap();
    let run = |flag: &str| {
        let exe = dir.0.join(format!("p{flag}{}", std::env::consts::EXE_SUFFIX));
        let built = nc(&["build", flag, "--no-cache", "-o", exe.to_str().unwrap()], &src);
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        let out = Command::new(&exe).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n");
        (text, out.status.code().unwrap_or(-1))
    };
    let plain = run("--debug");
    let split = run("--release");
    assert_eq!(split, plain, "split loops changed the behavior of {name}");
    split
}

const HELPERS: &str = r#"mod main
fn iota(n: i64) -> vec[i64] { let mut v: vec[i64] = []
    for i in 0..n { v.push(i) }
    return v }
fn sum(v: vec[i64], n: i64) -> i64 { let mut s = 0
    let mut i = 0
    while i < n { s = s + v[i]
        i = i + 1 }
    return s }
fn sum_from(v: vec[i64], from: i64, n: i64) -> i64 { let mut s = 0
    let mut i = from
    while i < n { s = s + v[i]
        i = i + 1 }
    return s }
fn fill(v_in: vec[i64], base: i64, n: i64, k: i64) -> vec[i64] { let mut v = v_in
    for i in 0..n { v[base + i] = i * 3 + k }
    return v }
fn noisy(v: vec[i64], n: i64) -> i64 { let mut i = 0
    while i < n { print_i64(v[i])
        i = i + 1 }
    return 0 }
fn noisy_mul(n: i64, k: i64) -> i64 { let mut i = 0
    while i < n { print_i64(i * k)
        i = i + 1 }
    return 0 }
"#;

fn program(main: &str) -> String {
    format!("{HELPERS}fn main() uses [IO] {{\n{main}\n}}\n")
        .replace("fn noisy(v: vec[i64], n: i64) -> i64 {", "fn noisy(v: vec[i64], n: i64) -> i64 uses [IO] {")
        .replace("fn noisy_mul(n: i64, k: i64) -> i64 {", "fn noisy_mul(n: i64, k: i64) -> i64 uses [IO] {")
}

#[test]
fn covered_checks_leave_the_fast_loop_and_stay_in_the_other() {
    let c = emit_c("shape", &program("print_i64(sum(iota(20), 20))"));
    let sum = &c[c.find("nc_fn_sum(nc_vec_i64 v, int64_t n) {").unwrap()..];
    let sum = &sum[..sum.find("\n}").unwrap()];
    let (fast, slow) = sum.split_once("} else {").expect("the loop is emitted twice");
    assert!(fast.contains("n <= v->len") && !fast.contains("nc_vec_i64_at"), "{fast}");
    assert!(slow.contains("nc_vec_i64_at(v, i)"), "{slow}");
    // The running total can still overflow, so both copies check it.
    assert!(fast.contains("nc_i64_add(s,") && slow.contains("nc_i64_add(s,"), "{sum}");
}

#[test]
fn results_match_inside_and_at_the_edge_of_the_vector() {
    let (out, code) = run_both(
        "results",
        &program(
            "print_i64(sum(iota(100), 100))\nprint_i64(sum(iota(100), 0))\nprint_i64(sum(iota(100), -5))\n\
             print_i64(sum([], 0))\nprint_i64(sum_from(iota(50), 49, 50))\n\
             print_i64(sum(fill(iota(64), 32, 32, 7), 64))\nprint_i64(sum(fill(iota(4), 4, 0, 1), 4))",
        ),
    );
    assert_eq!((out.as_str(), code), ("4950\n0\n0\n0\n49\n2208\n6\n", 0));
}

#[test]
fn an_index_past_the_end_traps_after_the_same_output() {
    let (out, code) = run_both("past_end", &program("noisy(iota(20), 25)"));
    assert_eq!(out.lines().count(), 20);
    assert_ne!(code, 0);
}

#[test]
fn a_negative_start_or_base_still_traps() {
    assert_ne!(run_both("neg_start", &program("print_i64(sum_from(iota(30), -31, 30))")).1, 0);
    assert_ne!(run_both("neg_base", &program("print_i64(sum(fill(iota(30), -31, 20, 0), 30))")).1, 0);
    assert_ne!(run_both("far_base", &program("print_i64(sum(fill(iota(30), 11, 20, 0), 30))")).1, 0);
    let max = "print_i64(sum(fill(iota(30), 9223372036854775807, 20, 0), 30))";
    assert_ne!(run_both("max_base", &program(max)).1, 0);
}

#[test]
fn overflow_traps_in_the_same_iteration() {
    let (out, code) = run_both("overflow", &program("noisy_mul(100, 922337203685477580)"));
    assert_eq!(out.lines().count(), 11);
    assert_eq!(code, 106);
}

#[test]
fn writing_never_reaches_a_shared_buffer() {
    let (out, code) = run_both(
        "shared",
        &program(
            "let a = iota(40)\nlet b = a\nlet c = fill(a, 0, 40, 1000)\n\
             print_i64(sum(a, 40))\nprint_i64(sum(b, 40))\nprint_i64(sum(c, 40))\n\
             let mut p = iota(40)\nlet q = p\nfor i in 0..40 { p[i] = q[i] + p[i] }\n\
             print_i64(sum(p, 40))\nprint_i64(sum(q, 40))",
        ),
    );
    assert_eq!((out.as_str(), code), ("780\n780\n42340\n1560\n780\n", 0));
}

#[test]
fn a_write_that_may_not_happen_keeps_its_own_copy_check() {
    let (out, code) = run_both(
        "maybe_write",
        &program(
            "let mut p = iota(40)\nlet q = p\nlet mut s = 0\n\
             for i in 0..40 { if i % 2 == 1 { p[i] = 0 }\n s = s + p[i] }\n\
             for i in 0..40 { if i == 3 { break }\n p[i] = 9 }\n\
             print_i64(s)\nprint_i64(sum(p, 40))\nprint_i64(sum(q, 40))",
        ),
    );
    assert_eq!((out.as_str(), code), ("380\n405\n780\n", 0));
}

#[test]
fn loops_that_change_their_bound_counter_or_names_are_right() {
    let (out, code) = run_both(
        "odd_loops",
        &program(
            "let v = iota(60)\nlet mut n = 40\nlet mut i = 0\nlet mut s = 0\n\
             while i < n { if i == 10 { n = 20 }\n s = s + v[i]\n i = i + 1 }\nprint_i64(s)\n\
             i = 0\ns = 0\nwhile i < 60 { s = s + v[i]\n if i % 5 == 0 { i = i + 2 }\n i = i + 1 }\nprint_i64(s)\n\
             i = 0\ns = 0\nwhile i < 60 { s = s + v[i]\n i = i + 7 }\nprint_i64(s)\n\
             i = 0\ns = 0\nlet mut base = 0\nwhile i < 20 { s = s + v[base + i]\n base = base + 1\n i = i + 1 }\nprint_i64(s)\n\
             s = 0\nfor k in i..60 { let t = v[k] * 2\n if t > 60 { continue }\n s = s + t }\nprint_i64(s)",
        ),
    );
    let expect_step: i64 = {
        let (mut i, mut s) = (0i64, 0);
        while i < 60 {
            s += i;
            i += if i % 5 == 0 { 3 } else { 1 };
        }
        s
    };
    assert_eq!((out, code), (format!("190\n{expect_step}\n252\n380\n550\n"), 0));
}

/// Random small loops, so that combinations nobody thought of are covered too.
#[test]
fn random_loops_match_the_plain_ones() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = |n: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % n
    };
    let mut funcs = String::new();
    let mut calls = String::new();
    for f in 0..60 {
        let mut body = String::new();
        for _ in 0..1 + next(4) {
            let atom = |r: u64| ["i", "k", "s", "a[i]", "b[i]", "a[k + i]", "b[i + k]", "3"][r as usize];
            let (x, y) = (atom(next(8)), atom(next(8)));
            let op = ["+", "-", "*", "&"][next(4) as usize];
            let rhs = format!("(({x} {op} {y}) & 1023)");
            body += &match next(5) {
                0 => format!("a[i] = {rhs}\n"),
                1 => format!("b[k + i] = {rhs}\n"),
                2 => format!("if {x} > 20 {{ a[i] = {rhs} }}\n"),
                3 => format!("if s % 7 == 3 {{ s = s + {rhs} }} else {{ b[i] = {rhs} }}\n"),
                _ => format!("s = s + {rhs}\n"),
            };
        }
        let looped = if next(2) == 0 {
            format!("for i in 0..n {{ {body} }}")
        } else {
            format!("let mut i = 0\nwhile i < n {{ {body} i = i + 1 }}")
        };
        funcs += &format!(
            "fn f{f}(x: vec[i64], y: vec[i64], n: i64, k: i64) -> i64 {{ let mut a = x\nlet mut b = y\nlet mut s = 1\n\
             {looped}\nreturn s + sum(a, a.len()) * 3 + sum(b, b.len()) * 5 }}\n"
        );
        // The same vector for both, so that a missed copy shows up.
        calls += &format!("print_i64(f{f}(v, v, {}, {}))\nprint_i64(sum(v, 48))\n", 16 + next(17), next(16));
    }
    let main = format!("let v = iota(48)\n{calls}");
    let source = program(&main).replace("fn main()", &format!("{funcs}fn main()"));
    let (out, code) = run_both("random", &source);
    assert_eq!(code, 0, "{out}");
    assert_eq!(out.lines().skip(1).step_by(2).filter(|l| *l == "1128").count(), 60);
}
