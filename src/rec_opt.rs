//! Recursive Function Optimization Analyzer.
//!
//! Zero-dependency (`std`-only) AST analysis pass that classifies functions by
//! direct self-recursion shape (non-recursive, tail-recursive, self-recursive,
//! binary-recursive) and emits optimization strategy hints for text and JSON
//! reporting.

#![allow(dead_code)]

use crate::ast::{Expr, ExprKind, FStrPart, FnDecl, Module, Stmt};

/// Classification of a function's direct self-recursion shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecursionKind {
    NonRecursive,
    TailRecursive,
    SelfRecursive,
    BinaryRecursive,
}

impl RecursionKind {
    /// Stable kebab-case identifier used in text and JSON output.
    pub fn as_str(self) -> &'static str {
        match self {
            RecursionKind::NonRecursive => "non-recursive",
            RecursionKind::TailRecursive => "tail-recursive",
            RecursionKind::SelfRecursive => "self-recursive",
            RecursionKind::BinaryRecursive => "binary-recursive",
        }
    }
}

/// Optimization analysis summary for a single function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecOptHint {
    pub fn_name: String,
    pub kind: RecursionKind,
    pub self_call_count: usize,
    pub all_calls_in_tail: bool,
    pub recommended_strategy: &'static str,
}

#[derive(Default)]
struct RecStats {
    self_call_count: usize,
    non_tail_call_count: usize,
    has_binary_combine: bool,
}

impl RecStats {
    fn record_call(&mut self, in_tail: bool) {
        self.self_call_count += 1;
        if !in_tail {
            self.non_tail_call_count += 1;
        }
    }
}

fn scan_stmt_list(target: &str, stmts: &[Stmt], in_tail: bool, stats: &mut RecStats) {
    let Some((last, init)) = stmts.split_last() else {
        return;
    };
    for stmt in init {
        scan_stmt(target, stmt, false, stats);
    }
    scan_stmt(target, last, in_tail, stats);
}

fn scan_stmt(target: &str, stmt: &Stmt, in_tail: bool, stats: &mut RecStats) {
    match stmt {
        Stmt::Let { value, .. } => {
            scan_expr(target, value, false, stats);
        }
        Stmt::Assign { value, .. } => {
            scan_expr(target, value, false, stats);
        }
        Stmt::FieldAssign { value, .. } => {
            scan_expr(target, value, false, stats);
        }
        Stmt::IndexAssign { target: lhs, value, .. } => {
            scan_expr(target, lhs, false, stats);
            scan_expr(target, value, false, stats);
        }
        Stmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            scan_expr(target, cond, false, stats);
            scan_stmt_list(target, then_body, in_tail, stats);
            scan_stmt_list(target, else_body, in_tail, stats);
        }
        Stmt::While {
            cond,
            invariants,
            body,
            ..
        } => {
            scan_expr(target, cond, false, stats);
            for inv in invariants {
                scan_expr(target, inv, false, stats);
            }
            scan_stmt_list(target, body, false, stats);
        }
        Stmt::For {
            iter,
            invariants,
            body,
            ..
        } => {
            scan_expr(target, iter, false, stats);
            for inv in invariants {
                scan_expr(target, inv, false, stats);
            }
            scan_stmt_list(target, body, false, stats);
        }
        Stmt::Match {
            scrutinee, arms, ..
        } => {
            scan_expr(target, scrutinee, false, stats);
            for arm in arms {
                if let Some(guard) = &arm.guard {
                    scan_expr(target, guard, false, stats);
                }
                scan_stmt_list(target, &arm.body, in_tail, stats);
            }
        }
        Stmt::Scope { body, .. } => {
            scan_stmt_list(target, body, in_tail, stats);
        }
        Stmt::Defer { body, .. } => {
            scan_stmt(target, body, false, stats);
        }
        Stmt::Mock { handlers, body, .. } => {
            for h in handlers {
                scan_expr(target, &h.handler, false, stats);
            }
            scan_stmt_list(target, body, false, stats);
        }
        Stmt::Spawn { callee, args, .. } => {
            if callee == target {
                stats.record_call(false);
            }
            for arg in args {
                scan_expr(target, arg, false, stats);
            }
        }
        Stmt::Return { value, .. } => {
            if let Some(expr) = value {
                scan_expr(target, expr, true, stats);
            }
        }
        Stmt::Continue { .. } | Stmt::Break { .. } => {}
        Stmt::Expr { expr, .. } => {
            scan_expr(target, expr, in_tail, stats);
        }
    }
}

fn scan_expr(target: &str, expr: &Expr, in_tail: bool, stats: &mut RecStats) {
    match &expr.kind {
        ExprKind::Int(_)
        | ExprKind::UInt(_)
        | ExprKind::Float(_)
        | ExprKind::Bool(_)
        | ExprKind::Str(_)
        | ExprKind::Ident(_)
        | ExprKind::MapLit { .. }
        | ExprKind::OptNone => {}
        ExprKind::FStr(parts) => {
            for part in parts {
                if let FStrPart::Expr(e) = part {
                    scan_expr(target, e, false, stats);
                }
            }
        }
        ExprKind::Unary { expr: inner, .. }
        | ExprKind::Cast { expr: inner, .. }
        | ExprKind::Try(inner)
        | ExprKind::OptSome(inner)
        | ExprKind::ResOk(inner)
        | ExprKind::ResErr(inner)
        | ExprKind::Spawn(inner)
        | ExprKind::Await(inner) => {
            scan_expr(target, inner, false, stats);
        }
        ExprKind::Binary { left, right, .. } => {
            let before_left = stats.self_call_count;
            scan_expr(target, left, false, stats);
            let left_calls = stats.self_call_count - before_left;

            let before_right = stats.self_call_count;
            scan_expr(target, right, false, stats);
            let right_calls = stats.self_call_count - before_right;

            if left_calls > 0 && right_calls > 0 {
                stats.has_binary_combine = true;
            }
        }
        ExprKind::Call { callee, args } => {
            if callee == target {
                stats.record_call(in_tail);
            }
            for arg in args {
                scan_expr(target, arg, false, stats);
            }
        }
        ExprKind::StructLit { fields, .. } => {
            for (_, v) in fields {
                scan_expr(target, v, false, stats);
            }
        }
        ExprKind::EnumLit { payload, .. } => {
            if let Some(p) = payload {
                scan_expr(target, p, false, stats);
            }
        }
        ExprKind::FieldAccess { object, .. } => {
            scan_expr(target, object, false, stats);
        }
        ExprKind::MethodCall { receiver, args, .. } => {
            scan_expr(target, receiver, false, stats);
            for arg in args {
                scan_expr(target, arg, false, stats);
            }
        }
        ExprKind::Index { object, index } => {
            scan_expr(target, object, false, stats);
            scan_expr(target, index, false, stats);
        }
        ExprKind::VecLit { elems, .. } => {
            for e in elems {
                scan_expr(target, e, false, stats);
            }
        }
        ExprKind::Range { start, end, .. } => {
            scan_expr(target, start, false, stats);
            scan_expr(target, end, false, stats);
        }
        ExprKind::If {
            cond,
            then_expr,
            else_expr,
        } => {
            scan_expr(target, cond, false, stats);
            scan_expr(target, then_expr, in_tail, stats);
            scan_expr(target, else_expr, in_tail, stats);
        }
        ExprKind::MatchExpr { scrutinee, arms } => {
            scan_expr(target, scrutinee, false, stats);
            for arm in arms {
                if let Some(guard) = &arm.guard {
                    scan_expr(target, guard, false, stats);
                }
                scan_expr(target, &arm.expr, in_tail, stats);
            }
        }
        // Closures define a separate callable boundary; calls inside them are
        // not direct recursive calls of the enclosing function.
        ExprKind::Closure { .. } => {}
    }
}

/// Analyze a single function declaration for direct self-recursion patterns.
pub fn analyze_fn_recursion(f: &FnDecl) -> RecOptHint {
    let mut stats = RecStats::default();
    scan_stmt_list(&f.name, &f.body, true, &mut stats);

    if stats.self_call_count == 0 {
        return RecOptHint {
            fn_name: f.name.clone(),
            kind: RecursionKind::NonRecursive,
            self_call_count: 0,
            all_calls_in_tail: false,
            recommended_strategy: "none",
        };
    }

    let all_calls_in_tail = stats.non_tail_call_count == 0;
    let (kind, recommended_strategy) = if all_calls_in_tail {
        (RecursionKind::TailRecursive, "tail-call-loop")
    } else if stats.has_binary_combine || stats.non_tail_call_count >= 2 {
        (RecursionKind::BinaryRecursive, "memoize-or-iterative")
    } else {
        (
            RecursionKind::SelfRecursive,
            "consider-accumulator-or-explicit-stack",
        )
    };

    RecOptHint {
        fn_name: f.name.clone(),
        kind,
        self_call_count: stats.self_call_count,
        all_calls_in_tail,
        recommended_strategy,
    }
}

/// Analyze all functions in a module for direct self-recursion patterns.
pub fn analyze_module_recursion(module: &Module) -> Vec<RecOptHint> {
    module.functions.iter().map(analyze_fn_recursion).collect()
}

/// Render recursion optimization hints as a human-readable text report.
pub fn render_rec_hints_text(hints: &[RecOptHint]) -> String {
    if hints.is_empty() {
        return "No functions analyzed.\n".to_string();
    }
    let mut out = String::new();
    for hint in hints {
        out.push_str(&format!(
            "{}: kind={} self_calls={} all_tail={} strategy={}\n",
            hint.fn_name,
            hint.kind.as_str(),
            hint.self_call_count,
            hint.all_calls_in_tail,
            hint.recommended_strategy,
        ));
    }
    out
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Render recursion optimization hints as a JSON array string.
pub fn render_rec_hints_json(hints: &[RecOptHint]) -> String {
    let mut out = String::from("[");
    for (idx, hint) in hints.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"fn_name\":\"{}\",\"kind\":\"{}\",\"self_call_count\":{},\"all_calls_in_tail\":{},\"recommended_strategy\":\"{}\"}}",
            json_escape(&hint.fn_name),
            hint.kind.as_str(),
            hint.self_call_count,
            hint.all_calls_in_tail,
            json_escape(hint.recommended_strategy),
        ));
    }
    out.push(']');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lexer::tokenize;
    use crate::parser::parse_module;

    fn parse_src(name: &str, src: &str) -> Module {
        let toks = tokenize(name, src).expect("tokenize should succeed");
        parse_module(name, &toks).expect("parse_module should succeed")
    }

    #[test]
    fn analyzes_non_recursive_function() {
        let m = parse_src(
            "t_non_rec.nc",
            r#"mod t_non_rec
pub fn add(a: i64, b: i64) -> i64 {
    return a + b
}
"#,
        );
        let hint = analyze_fn_recursion(&m.functions[0]);
        assert_eq!(hint.fn_name, "add");
        assert_eq!(hint.kind, RecursionKind::NonRecursive);
        assert_eq!(hint.self_call_count, 0);
        assert!(!hint.all_calls_in_tail);
        assert_eq!(hint.recommended_strategy, "none");
    }

    #[test]
    fn analyzes_tail_recursive_explicit_return() {
        let m = parse_src(
            "t_tail_ret.nc",
            r#"mod t_tail_ret
pub fn fact_acc(n: i64, acc: i64) -> i64 {
    if n <= 1 {
        return acc
    }
    return fact_acc(n - 1, acc * n)
}
"#,
        );
        let hint = analyze_fn_recursion(&m.functions[0]);
        assert_eq!(hint.fn_name, "fact_acc");
        assert_eq!(hint.kind, RecursionKind::TailRecursive);
        assert_eq!(hint.self_call_count, 1);
        assert!(hint.all_calls_in_tail);
        assert_eq!(hint.recommended_strategy, "tail-call-loop");
    }

    #[test]
    fn analyzes_tail_recursive_implicit_if_expr() {
        let m = parse_src(
            "t_tail_expr.nc",
            r#"mod t_tail_expr
pub fn countdown(n: i64) -> i64 {
    if n <= 0 {
        0
    } else {
        countdown(n - 1)
    }
}
"#,
        );
        let hint = analyze_fn_recursion(&m.functions[0]);
        assert_eq!(hint.fn_name, "countdown");
        assert_eq!(hint.kind, RecursionKind::TailRecursive);
        assert_eq!(hint.self_call_count, 1);
        assert!(hint.all_calls_in_tail);
    }

    #[test]
    fn analyzes_binary_recursive_fib() {
        let m = parse_src(
            "t_fib.nc",
            r#"mod t_fib
pub fn fib(n: i64) -> i64 {
    if n <= 1 {
        return n
    }
    return fib(n - 1) + fib(n - 2)
}
"#,
        );
        let hint = analyze_fn_recursion(&m.functions[0]);
        assert_eq!(hint.fn_name, "fib");
        assert_eq!(hint.kind, RecursionKind::BinaryRecursive);
        assert_eq!(hint.self_call_count, 2);
        assert!(!hint.all_calls_in_tail);
        assert_eq!(hint.recommended_strategy, "memoize-or-iterative");
    }

    #[test]
    fn analyzes_self_recursive_non_tail() {
        let m = parse_src(
            "t_fact.nc",
            r#"mod t_fact
pub fn fact(n: i64) -> i64 {
    if n <= 1 {
        return 1
    }
    return n * fact(n - 1)
}
"#,
        );
        let hint = analyze_fn_recursion(&m.functions[0]);
        assert_eq!(hint.fn_name, "fact");
        assert_eq!(hint.kind, RecursionKind::SelfRecursive);
        assert_eq!(hint.self_call_count, 1);
        assert!(!hint.all_calls_in_tail);
        assert_eq!(
            hint.recommended_strategy,
            "consider-accumulator-or-explicit-stack"
        );
    }

    #[test]
    fn nested_self_call_in_arg_is_not_tail_recursive() {
        let m = parse_src(
            "t_nested.nc",
            r#"mod t_nested
pub fn nested(n: i64) -> i64 {
    if n <= 0 {
        return 0
    }
    return nested(nested(n - 1))
}
"#,
        );
        let hint = analyze_fn_recursion(&m.functions[0]);
        assert_eq!(hint.kind, RecursionKind::SelfRecursive);
        assert_eq!(hint.self_call_count, 2);
        assert!(!hint.all_calls_in_tail);
    }

    #[test]
    fn analyzes_module_and_renders_text_and_json() {
        let m = parse_src(
            "t_mod.nc",
            r#"mod t_mod
pub fn id(x: i64) -> i64 {
    return x
}
pub fn loop_fn(n: i64) -> i64 {
    if n <= 0 {
        return 0
    }
    return loop_fn(n - 1)
}
pub fn fib(n: i64) -> i64 {
    if n <= 1 {
        return n
    }
    return fib(n - 1) + fib(n - 2)
}
"#,
        );
        let hints = analyze_module_recursion(&m);
        assert_eq!(hints.len(), 3);
        assert_eq!(hints[0].kind, RecursionKind::NonRecursive);
        assert_eq!(hints[1].kind, RecursionKind::TailRecursive);
        assert_eq!(hints[2].kind, RecursionKind::BinaryRecursive);

        let text = render_rec_hints_text(&hints);
        assert!(text.contains("id: kind=non-recursive self_calls=0 all_tail=false strategy=none"));
        assert!(text.contains("loop_fn: kind=tail-recursive self_calls=1 all_tail=true strategy=tail-call-loop"));
        assert!(text.contains("fib: kind=binary-recursive self_calls=2 all_tail=false strategy=memoize-or-iterative"));

        let json = render_rec_hints_json(&hints);
        assert!(json.starts_with('[') && json.ends_with(']'));
        assert!(json.contains("\"fn_name\":\"fib\""));
        assert!(json.contains("\"kind\":\"binary-recursive\""));
        assert!(json.contains("\"self_call_count\":2"));
        assert!(json.contains("\"all_calls_in_tail\":false"));
        assert!(json.contains("\"recommended_strategy\":\"memoize-or-iterative\""));

        assert_eq!(render_rec_hints_text(&[]), "No functions analyzed.\n");
        assert_eq!(render_rec_hints_json(&[]), "[]");
    }
}
