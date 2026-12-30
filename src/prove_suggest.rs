//! Loop invariant suggester for `nc prove --suggest-invariants`.
//!
//! Synthesizes concrete, readable NC `invariant` clauses for `while` and `for`
//! loops by inspecting loop initialization, exit conditions, range bounds,
//! validated-type parameter bounds (via `crate::validated`), and accumulator
//! update patterns.

use std::collections::{HashMap, HashSet};

use crate::ast::{
    BinOp, Expr, ExprKind, FnDecl, Module, Stmt, Type, UnaryOp, ValidatedTypeDecl,
};
use crate::parser::expr_to_string;
use crate::validated::{analyze_validated_type, extract_const_int, AnalyzedDomain};

/// A single suggested loop invariant expression with provenance metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvariantSuggestion {
    pub fn_name: String,
    pub loop_line: usize,
    pub kind: &'static str,
    pub expr: String,
    pub confidence: &'static str,
    pub rationale: String,
}

#[derive(Debug, Clone)]
struct IntBounds {
    lo: i128,
    hi: i128,
    base_min: i128,
    base_max: i128,
    type_name: String,
}

#[derive(Debug, Clone, Default)]
struct VarInfo {
    ty: Option<Type>,
    init_int: Option<i128>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StepDir {
    Inc(i128),
    Dec(i128),
}

#[derive(Debug, Clone)]
struct BoundCmp {
    counter: String,
    op: BinOp, // Normalized so `counter <op> bound` (Lt, Le, Gt, Ge)
    bound: Expr,
}

#[derive(Debug, Clone)]
struct AccUpdate<'a> {
    name: String,
    rhs: &'a Expr,
    is_guarded_non_neg: bool,
}

/// Suggest loop invariants for all functions (and impl methods) in a module.
pub fn suggest_invariants_for_module(module: &Module) -> Vec<InvariantSuggestion> {
    let mut out = Vec::new();
    for f in &module.functions {
        out.extend(suggest_invariants_for_fn(f, &module.validated_types));
    }
    for imp in &module.impls {
        for m in &imp.methods {
            out.extend(suggest_invariants_for_fn(m, &module.validated_types));
        }
    }
    out
}

/// Suggest loop invariants for a single function using the module's validated types.
pub fn suggest_invariants_for_fn(
    f: &FnDecl,
    validated_types: &[ValidatedTypeDecl],
) -> Vec<InvariantSuggestion> {
    let vt_bounds = collect_validated_bounds(validated_types);
    let mut env: HashMap<String, VarInfo> = HashMap::new();
    for p in &f.params {
        env.insert(
            p.name.clone(),
            VarInfo {
                ty: Some(p.ty.clone()),
                init_int: None,
            },
        );
    }

    let mut out = Vec::new();
    let mut seen: HashSet<(usize, String)> = HashSet::new();
    walk_stmts(
        &f.name,
        &f.body,
        &mut env,
        &vt_bounds,
        &mut out,
        &mut seen,
    );
    out
}

/// Render invariant suggestions as human-readable text.
pub fn render_suggestions_text(suggestions: &[InvariantSuggestion]) -> String {
    if suggestions.is_empty() {
        return "No loop invariant suggestions.\n".to_string();
    }
    let mut out = String::new();
    for s in suggestions {
        out.push_str(&format!(
            "{}:{} [{} | {}] invariant {}\n  reason: {}\n",
            s.fn_name, s.loop_line, s.kind, s.confidence, s.expr, s.rationale
        ));
    }
    out
}

/// Render invariant suggestions as a JSON array (zero-dependency).
pub fn render_suggestions_json(suggestions: &[InvariantSuggestion]) -> String {
    let mut out = String::from("[");
    for (idx, s) in suggestions.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"fn_name\":\"{}\",\"loop_line\":{},\"kind\":\"{}\",\"expr\":\"{}\",\"confidence\":\"{}\",\"rationale\":\"{}\"}}",
            json_escape(&s.fn_name),
            s.loop_line,
            json_escape(s.kind),
            json_escape(&s.expr),
            json_escape(s.confidence),
            json_escape(&s.rationale),
        ));
    }
    out.push(']');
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

fn collect_validated_bounds(decls: &[ValidatedTypeDecl]) -> HashMap<String, IntBounds> {
    let mut map = HashMap::new();
    for decl in decls {
        if let Ok(AnalyzedDomain::Int(int_dom)) = analyze_validated_type(decl) {
            if let Some((lo, hi)) = int_dom.outer_intervals.global_bounds() {
                map.insert(
                    decl.name.clone(),
                    IntBounds {
                        lo,
                        hi,
                        base_min: int_dom.base.min(),
                        base_max: int_dom.base.max(),
                        type_name: decl.name.clone(),
                    },
                );
            }
        }
    }
    map
}

fn push_suggestion(
    fn_name: &str,
    loop_line: usize,
    existing: &HashSet<String>,
    seen: &mut HashSet<(usize, String)>,
    out: &mut Vec<InvariantSuggestion>,
    kind: &'static str,
    expr: String,
    confidence: &'static str,
    rationale: String,
) {
    let norm = normalize_ws(&expr);
    if existing.contains(&norm) || !seen.insert((loop_line, norm)) {
        return;
    }
    out.push(InvariantSuggestion {
        fn_name: fn_name.to_string(),
        loop_line,
        kind,
        expr,
        confidence,
        rationale,
    });
}

fn normalize_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn existing_invariant_set(invariants: &[Expr]) -> HashSet<String> {
    invariants
        .iter()
        .map(|e| normalize_ws(&expr_to_string(e)))
        .collect()
}

fn walk_stmts(
    fn_name: &str,
    stmts: &[Stmt],
    env: &mut HashMap<String, VarInfo>,
    vt_bounds: &HashMap<String, IntBounds>,
    out: &mut Vec<InvariantSuggestion>,
    seen: &mut HashSet<(usize, String)>,
) {
    for stmt in stmts {
        match stmt {
            Stmt::Let {
                name,
                ty,
                value,
                ..
            } => {
                let init_int = extract_const_int(value);
                env.insert(
                    name.clone(),
                    VarInfo {
                        ty: ty.clone(),
                        init_int,
                    },
                );
            }
            Stmt::Assign { name, value, .. } => {
                // If a variable is overwritten with a non-constant expression before a loop,
                // we still keep its declared type; update init_int only if currently constant.
                if let Some(info) = env.get_mut(name) {
                    if let Some(v) = extract_const_int(value) {
                        info.init_int = Some(v);
                    } else {
                        info.init_int = None;
                    }
                }
            }
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                let mut then_env = env.clone();
                walk_stmts(fn_name, then_body, &mut then_env, vt_bounds, out, seen);
                let mut else_env = env.clone();
                walk_stmts(fn_name, else_body, &mut else_env, vt_bounds, out, seen);
            }
            Stmt::While {
                cond,
                invariants,
                body,
                span,
            } => {
                analyze_while_loop(fn_name, span.line, cond, invariants, body, env, vt_bounds, out, seen);
                let mut body_env = env.clone();
                walk_stmts(fn_name, body, &mut body_env, vt_bounds, out, seen);
            }
            Stmt::For {
                var,
                val_var,
                iter,
                invariants,
                body,
                span,
            } => {
                analyze_for_loop(
                    fn_name,
                    span.line,
                    var,
                    iter,
                    invariants,
                    body,
                    env,
                    vt_bounds,
                    out,
                    seen,
                );
                let mut body_env = env.clone();
                body_env.insert(
                    var.clone(),
                    VarInfo {
                        ty: Some(Type::I64),
                        init_int: None,
                    },
                );
                if let Some(vv) = val_var {
                    body_env.insert(
                        vv.clone(),
                        VarInfo {
                            ty: None,
                            init_int: None,
                        },
                    );
                }
                walk_stmts(fn_name, body, &mut body_env, vt_bounds, out, seen);
            }
            Stmt::Match { arms, .. } => {
                for arm in arms {
                    let mut arm_env = env.clone();
                    let mut bindings = Vec::new();
                    arm.pattern.collect_bindings(&mut bindings);
                    for b in bindings {
                        arm_env.insert(b, VarInfo::default());
                    }
                    walk_stmts(fn_name, &arm.body, &mut arm_env, vt_bounds, out, seen);
                }
            }
            Stmt::Scope { body, .. } | Stmt::Mock { body, .. } => {
                let mut inner_env = env.clone();
                walk_stmts(fn_name, body, &mut inner_env, vt_bounds, out, seen);
            }
            Stmt::Defer { body, .. } => {
                let mut inner_env = env.clone();
                walk_stmts(
                    fn_name,
                    std::slice::from_ref(body.as_ref()),
                    &mut inner_env,
                    vt_bounds,
                    out,
                    seen,
                );
            }
            Stmt::FieldAssign { .. }
            | Stmt::IndexAssign { .. }
            | Stmt::Spawn { .. }
            | Stmt::Return { .. }
            | Stmt::Continue { .. }
            | Stmt::Break { .. }
            | Stmt::Expr { .. } => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn analyze_while_loop(
    fn_name: &str,
    loop_line: usize,
    cond: &Expr,
    invariants: &[Expr],
    body: &[Stmt],
    env: &HashMap<String, VarInfo>,
    vt_bounds: &HashMap<String, IntBounds>,
    out: &mut Vec<InvariantSuggestion>,
    seen: &mut HashSet<(usize, String)>,
) {
    let existing = existing_invariant_set(invariants);
    let mut non_neg_vars = collect_known_non_neg_vars(env, vt_bounds);
    let mut bound_cmps = Vec::new();
    collect_bound_cmps(cond, &mut bound_cmps);

    for bc in &bound_cmps {
        let step = detect_step_dir(&bc.counter, body);
        let init = env.get(&bc.counter).and_then(|info| info.init_int);
        let bound_str = expr_to_string(&bc.bound);
        let bound_const = extract_const_int(&bc.bound);
        let bound_vt = lookup_expr_validated_bounds(&bc.bound, env, vt_bounds);

        match step {
            Some(StepDir::Inc(k)) => {
                if let Some(init_val) = init {
                    if init_val >= 0 {
                        non_neg_vars.insert(bc.counter.clone());
                    }
                    push_suggestion(
                        fn_name,
                        loop_line,
                        &existing,
                        seen,
                        out,
                        "counter_lower_bound",
                        format!("{} >= {}", bc.counter, init_val),
                        "high",
                        format!(
                            "loop counter `{}` starts at {} and increments by {}",
                            bc.counter, init_val, k
                        ),
                    );
                }

                match bc.op {
                    BinOp::Lt => {
                        let expr = format!("{} <= {}", bc.counter, bound_str);
                        let conf = if k == 1 && init.zip(bound_const).map_or(true, |(a, b)| a <= b) {
                            "high"
                        } else {
                            "medium"
                        };
                        push_suggestion(
                            fn_name,
                            loop_line,
                            &existing,
                            seen,
                            out,
                            "counter_upper_bound",
                            expr,
                            conf,
                            format!(
                                "loop condition `{}` with positive step {} keeps `{}` bounded above by `{}`",
                                expr_to_string(&make_cmp_preview(&bc.counter, bc.op, &bc.bound)),
                                k,
                                bc.counter,
                                bound_str
                            ),
                        );
                        if let Some(vb) = bound_vt {
                            emit_validated_bounds_for_limit(
                                fn_name,
                                loop_line,
                                &existing,
                                seen,
                                out,
                                &bound_str,
                                vb,
                                Some((&bc.counter, true, k)),
                            );
                        }
                    }
                    BinOp::Le => {
                        let expr = if let Some(c) = bound_const {
                            format!("{} <= {}", bc.counter, c + k)
                        } else {
                            format!("{} <= {} + {}", bc.counter, bound_str, k)
                        };
                        let conf = if k == 1 { "high" } else { "medium" };
                        push_suggestion(
                            fn_name,
                            loop_line,
                            &existing,
                            seen,
                            out,
                            "counter_upper_bound",
                            expr,
                            conf,
                            format!(
                                "inclusive loop condition `{} <= {}` with step {}",
                                bc.counter, bound_str, k
                            ),
                        );
                        if let Some(vb) = bound_vt {
                            emit_validated_bounds_for_limit(
                                fn_name,
                                loop_line,
                                &existing,
                                seen,
                                out,
                                &bound_str,
                                vb,
                                Some((&bc.counter, false, k)),
                            );
                        }
                    }
                    _ => {}
                }
            }
            Some(StepDir::Dec(k)) => {
                if let Some(init_val) = init {
                    push_suggestion(
                        fn_name,
                        loop_line,
                        &existing,
                        seen,
                        out,
                        "counter_upper_bound",
                        format!("{} <= {}", bc.counter, init_val),
                        "high",
                        format!(
                            "loop counter `{}` starts at {} and decrements by {}",
                            bc.counter, init_val, k
                        ),
                    );
                }
                match bc.op {
                    BinOp::Gt => {
                        if bound_const.is_some_and(|c| c >= 0) {
                            non_neg_vars.insert(bc.counter.clone());
                        }
                        push_suggestion(
                            fn_name,
                            loop_line,
                            &existing,
                            seen,
                            out,
                            "counter_lower_bound",
                            format!("{} >= {}", bc.counter, bound_str),
                            if k == 1 { "high" } else { "medium" },
                            format!(
                                "decrementing loop condition `{} > {}` with step {}",
                                bc.counter, bound_str, k
                            ),
                        );
                    }
                    BinOp::Ge => {
                        let expr = if let Some(c) = bound_const {
                            format!("{} >= {}", bc.counter, c - k)
                        } else {
                            format!("{} >= {} - {}", bc.counter, bound_str, k)
                        };
                        push_suggestion(
                            fn_name,
                            loop_line,
                            &existing,
                            seen,
                            out,
                            "counter_lower_bound",
                            expr,
                            if k == 1 { "high" } else { "medium" },
                            format!(
                                "decrementing inclusive loop condition `{} >= {}` with step {}",
                                bc.counter, bound_str, k
                            ),
                        );
                    }
                    _ => {}
                }
                if let Some(vb) = bound_vt {
                    emit_validated_bounds_for_limit(
                        fn_name, loop_line, &existing, seen, out, &bound_str, vb, None,
                    );
                }
            }
            None => {
                // Still surface validated bounds on any variable referenced in the condition.
                if let Some(vb) = bound_vt {
                    emit_validated_bounds_for_limit(
                        fn_name, loop_line, &existing, seen, out, &bound_str, vb, None,
                    );
                }
            }
        }
    }

    suggest_accumulator_invariants(
        fn_name,
        loop_line,
        &existing,
        seen,
        out,
        body,
        env,
        &non_neg_vars,
    );
}

#[allow(clippy::too_many_arguments)]
fn analyze_for_loop(
    fn_name: &str,
    loop_line: usize,
    var: &str,
    iter: &Expr,
    invariants: &[Expr],
    body: &[Stmt],
    env: &HashMap<String, VarInfo>,
    vt_bounds: &HashMap<String, IntBounds>,
    out: &mut Vec<InvariantSuggestion>,
    seen: &mut HashSet<(usize, String)>,
) {
    let existing = existing_invariant_set(invariants);
    let mut non_neg_vars = collect_known_non_neg_vars(env, vt_bounds);

    if let ExprKind::Range {
        start,
        end,
        inclusive,
    } = &iter.kind
    {
        let start_str = expr_to_string(start);
        let end_str = expr_to_string(end);
        let start_const = extract_const_int(start);

        if start_const.is_some_and(|v| v >= 0) {
            non_neg_vars.insert(var.to_string());
        } else if let ExprKind::Ident(s) = &start.kind {
            if non_neg_vars.contains(s) {
                non_neg_vars.insert(var.to_string());
            }
        }

        push_suggestion(
            fn_name,
            loop_line,
            &existing,
            seen,
            out,
            "counter_lower_bound",
            format!("{} >= {}", var, start_str),
            "high",
            format!("`for` loop variable `{}` starts at `{}`", var, start_str),
        );

        let (upper_op, range_op) = if *inclusive {
            ("<=", "..=")
        } else {
            ("<", "..")
        };
        push_suggestion(
            fn_name,
            loop_line,
            &existing,
            seen,
            out,
            "counter_upper_bound",
            format!("{} {} {}", var, upper_op, end_str),
            "high",
            format!(
                "`for` loop iterates over `{}{}{}`",
                start_str, range_op, end_str
            ),
        );

        if let Some(vb) = lookup_expr_validated_bounds(start, env, vt_bounds) {
            emit_validated_bounds_for_limit(
                fn_name, loop_line, &existing, seen, out, &start_str, vb, None,
            );
        }
        if let Some(vb) = lookup_expr_validated_bounds(end, env, vt_bounds) {
            if vb.lo > vb.base_min {
                push_suggestion(
                    fn_name,
                    loop_line,
                    &existing,
                    seen,
                    out,
                    "validated_bound",
                    format!("{} >= {}", end_str, vb.lo),
                    "high",
                    format!(
                        "`{}` has validated type `{}` with lower bound {}",
                        end_str, vb.type_name, vb.lo
                    ),
                );
            }
            if vb.hi < vb.base_max {
                push_suggestion(
                    fn_name,
                    loop_line,
                    &existing,
                    seen,
                    out,
                    "validated_bound",
                    format!("{} <= {}", end_str, vb.hi),
                    "high",
                    format!(
                        "`{}` has validated type `{}` with upper bound {}",
                        end_str, vb.type_name, vb.hi
                    ),
                );
                push_suggestion(
                    fn_name,
                    loop_line,
                    &existing,
                    seen,
                    out,
                    "validated_bound",
                    format!("{} {} {}", var, upper_op, vb.hi),
                    "high",
                    format!(
                        "derived from `{} {} {}` and validated type `{}` (upper bound {})",
                        var, upper_op, end_str, vb.type_name, vb.hi
                    ),
                );
            }
        }
    }

    suggest_accumulator_invariants(
        fn_name,
        loop_line,
        &existing,
        seen,
        out,
        body,
        env,
        &non_neg_vars,
    );
}

#[allow(clippy::too_many_arguments)]
fn emit_validated_bounds_for_limit(
    fn_name: &str,
    loop_line: usize,
    existing: &HashSet<String>,
    seen: &mut HashSet<(usize, String)>,
    out: &mut Vec<InvariantSuggestion>,
    limit_name: &str,
    vb: &IntBounds,
    counter_upper: Option<(&str, bool /* strict_lt */, i128 /* step */)>,
) {
    if vb.lo > vb.base_min {
        push_suggestion(
            fn_name,
            loop_line,
            existing,
            seen,
            out,
            "validated_bound",
            format!("{} >= {}", limit_name, vb.lo),
            "high",
            format!(
                "`{}` has validated type `{}` with lower bound {}",
                limit_name, vb.type_name, vb.lo
            ),
        );
    }
    if vb.hi < vb.base_max {
        push_suggestion(
            fn_name,
            loop_line,
            existing,
            seen,
            out,
            "validated_bound",
            format!("{} <= {}", limit_name, vb.hi),
            "high",
            format!(
                "`{}` has validated type `{}` with upper bound {}",
                limit_name, vb.type_name, vb.hi
            ),
        );
        if let Some((counter, strict_lt, step)) = counter_upper {
            let expr = if strict_lt {
                format!("{} <= {}", counter, vb.hi)
            } else {
                format!("{} <= {}", counter, vb.hi + step)
            };
            push_suggestion(
                fn_name,
                loop_line,
                existing,
                seen,
                out,
                "validated_bound",
                expr,
                if step == 1 { "high" } else { "medium" },
                format!(
                    "derived from loop limit `{}` having validated type `{}` (upper bound {})",
                    limit_name, vb.type_name, vb.hi
                ),
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn suggest_accumulator_invariants(
    fn_name: &str,
    loop_line: usize,
    existing: &HashSet<String>,
    seen: &mut HashSet<(usize, String)>,
    out: &mut Vec<InvariantSuggestion>,
    body: &[Stmt],
    env: &HashMap<String, VarInfo>,
    non_neg_vars: &HashSet<String>,
) {
    let mut acc_updates = Vec::new();
    let mut guarded_non_neg = HashSet::new();
    collect_acc_updates(body, &mut guarded_non_neg, &mut acc_updates);

    // Group updates by variable name so we only emit once per accumulator.
    let mut by_var: HashMap<String, Vec<AccUpdate<'_>>> = HashMap::new();
    for upd in acc_updates {
        by_var.entry(upd.name.clone()).or_default().push(upd);
    }

    for (name, updates) in by_var {
        let Some(info) = env.get(&name) else {
            continue;
        };
        let Some(init_val) = info.init_int else {
            continue;
        };
        if init_val < 0 {
            continue;
        }
        // Skip variables that also get overwritten non-additively (e.g. reset to something else)
        if has_non_additive_assign(&name, body) {
            continue;
        }
        let all_provably_non_neg = updates.iter().all(|u| {
            u.is_guarded_non_neg || expr_is_non_neg(u.rhs, non_neg_vars)
        });
        let any_clearly_neg = updates.iter().any(|u| {
            extract_const_int(u.rhs).is_some_and(|v| v < 0)
        });
        if any_clearly_neg {
            continue;
        }

        if all_provably_non_neg {
            push_suggestion(
                fn_name,
                loop_line,
                existing,
                seen,
                out,
                "accumulator_non_neg",
                format!("{} >= 0", name),
                "high",
                format!(
                    "accumulator `{}` starts at {} and only adds non-negative values",
                    name, init_val
                ),
            );
            if init_val > 0 {
                push_suggestion(
                    fn_name,
                    loop_line,
                    existing,
                    seen,
                    out,
                    "accumulator_monotonic",
                    format!("{} >= {}", name, init_val),
                    "high",
                    format!(
                        "accumulator `{}` is monotonically non-decreasing from {}",
                        name, init_val
                    ),
                );
            }
        } else {
            push_suggestion(
                fn_name,
                loop_line,
                existing,
                seen,
                out,
                "accumulator_non_neg",
                format!("{} >= 0", name),
                "low",
                format!(
                    "accumulator `{}` starts at {} and grows additively; verify added terms are >= 0",
                    name, init_val
                ),
            );
        }
    }
}

fn collect_known_non_neg_vars(
    env: &HashMap<String, VarInfo>,
    vt_bounds: &HashMap<String, IntBounds>,
) -> HashSet<String> {
    let mut set = HashSet::new();
    for (name, info) in env {
        if info.init_int.is_some_and(|v| v >= 0) {
            set.insert(name.clone());
        }
        if let Some(Type::Named(tn)) = &info.ty {
            if let Some(vb) = vt_bounds.get(tn) {
                if vb.lo >= 0 {
                    set.insert(name.clone());
                }
            }
        } else if matches!(info.ty, Some(Type::U8 | Type::U32 | Type::U64)) {
            set.insert(name.clone());
        }
    }
    set
}

fn lookup_expr_validated_bounds<'a>(
    expr: &Expr,
    env: &HashMap<String, VarInfo>,
    vt_bounds: &'a HashMap<String, IntBounds>,
) -> Option<&'a IntBounds> {
    let ExprKind::Ident(name) = &expr.kind else {
        return None;
    };
    let info = env.get(name)?;
    let Type::Named(tn) = info.ty.as_ref()? else {
        return None;
    };
    vt_bounds.get(tn)
}

fn collect_bound_cmps(expr: &Expr, out: &mut Vec<BoundCmp>) {
    match &expr.kind {
        ExprKind::Binary {
            op: BinOp::And,
            left,
            right,
        } => {
            collect_bound_cmps(left, out);
            collect_bound_cmps(right, out);
        }
        ExprKind::Binary { op, left, right }
            if matches!(op, BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge) =>
        {
            match (&left.kind, &right.kind) {
                (ExprKind::Ident(name), _) => {
                    out.push(BoundCmp {
                        counter: name.clone(),
                        op: *op,
                        bound: right.as_ref().clone(),
                    });
                }
                (_, ExprKind::Ident(name)) => {
                    let flipped = match op {
                        BinOp::Lt => BinOp::Gt,
                        BinOp::Le => BinOp::Ge,
                        BinOp::Gt => BinOp::Lt,
                        BinOp::Ge => BinOp::Le,
                        _ => unreachable!(),
                    };
                    out.push(BoundCmp {
                        counter: name.clone(),
                        op: flipped,
                        bound: left.as_ref().clone(),
                    });
                }
                _ => {}
            }
        }
        _ => {}
    }
}

fn detect_step_dir(var: &str, body: &[Stmt]) -> Option<StepDir> {
    let mut found: Option<StepDir> = None;
    fn scan(var: &str, stmts: &[Stmt], found: &mut Option<StepDir>) {
        for s in stmts {
            match s {
                Stmt::Assign { name, value, .. } if name == var => {
                    if let ExprKind::Binary { op, left, right } = &value.kind {
                        let step = match op {
                            BinOp::Add => {
                                if matches!(&left.kind, ExprKind::Ident(n) if n == var) {
                                    extract_const_int(right).and_then(|k| {
                                        if k > 0 { Some(StepDir::Inc(k)) } else { None }
                                    })
                                } else if matches!(&right.kind, ExprKind::Ident(n) if n == var) {
                                    extract_const_int(left).and_then(|k| {
                                        if k > 0 { Some(StepDir::Inc(k)) } else { None }
                                    })
                                } else {
                                    None
                                }
                            }
                            BinOp::Sub => {
                                if matches!(&left.kind, ExprKind::Ident(n) if n == var) {
                                    extract_const_int(right).and_then(|k| {
                                        if k > 0 { Some(StepDir::Dec(k)) } else { None }
                                    })
                                } else {
                                    None
                                }
                            }
                            _ => None,
                        };
                        if let Some(dir) = step {
                            if found.is_none() {
                                *found = Some(dir);
                            }
                        }
                    }
                }
                Stmt::If {
                    then_body,
                    else_body,
                    ..
                } => {
                    scan(var, then_body, found);
                    scan(var, else_body, found);
                }
                Stmt::Scope { body, .. } | Stmt::Mock { body, .. } => scan(var, body, found),
                Stmt::Match { arms, .. } => {
                    for arm in arms {
                        scan(var, &arm.body, found);
                    }
                }
                _ => {}
            }
        }
    }
    scan(var, body, &mut found);
    found
}

fn collect_acc_updates<'a>(
    stmts: &'a [Stmt],
    guarded_non_neg: &mut HashSet<String>,
    out: &mut Vec<AccUpdate<'a>>,
) {
    for stmt in stmts {
        match stmt {
            Stmt::Assign { name, value, .. } => {
                if let ExprKind::Binary {
                    op: BinOp::Add,
                    left,
                    right,
                } = &value.kind
                {
                    let rhs = if matches!(&left.kind, ExprKind::Ident(n) if n == name) {
                        Some(right.as_ref())
                    } else if matches!(&right.kind, ExprKind::Ident(n) if n == name) {
                        Some(left.as_ref())
                    } else {
                        None
                    };
                    if let Some(rhs_expr) = rhs {
                        let is_guarded = matches!(
                            &rhs_expr.kind,
                            ExprKind::Ident(r) if guarded_non_neg.contains(r)
                        );
                        out.push(AccUpdate {
                            name: name.clone(),
                            rhs: rhs_expr,
                            is_guarded_non_neg: is_guarded,
                        });
                    }
                }
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                let mut then_guarded = guarded_non_neg.clone();
                collect_non_neg_guard_vars(cond, &mut then_guarded);
                collect_acc_updates(then_body, &mut then_guarded, out);
                let mut else_guarded = guarded_non_neg.clone();
                collect_acc_updates(else_body, &mut else_guarded, out);
            }
            Stmt::Scope { body, .. } | Stmt::Mock { body, .. } => {
                let mut inner = guarded_non_neg.clone();
                collect_acc_updates(body, &mut inner, out);
            }
            Stmt::Match { arms, .. } => {
                for arm in arms {
                    let mut inner = guarded_non_neg.clone();
                    collect_acc_updates(&arm.body, &mut inner, out);
                }
            }
            _ => {}
        }
    }
}

fn collect_non_neg_guard_vars(cond: &Expr, out: &mut HashSet<String>) {
    match &cond.kind {
        ExprKind::Binary {
            op: BinOp::And,
            left,
            right,
        } => {
            collect_non_neg_guard_vars(left, out);
            collect_non_neg_guard_vars(right, out);
        }
        ExprKind::Binary { op, left, right } => {
            let lhs_non_neg = matches!(op, BinOp::Ge | BinOp::Gt)
                && extract_const_int(right).is_some_and(|v| v >= 0);
            let rhs_non_neg = matches!(op, BinOp::Le | BinOp::Lt)
                && extract_const_int(left).is_some_and(|v| v >= 0);
            if lhs_non_neg {
                if let ExprKind::Ident(name) = &left.kind {
                    out.insert(name.clone());
                }
            }
            if rhs_non_neg {
                if let ExprKind::Ident(name) = &right.kind {
                    out.insert(name.clone());
                }
            }
        }
        _ => {}
    }
}

fn has_non_additive_assign(var: &str, stmts: &[Stmt]) -> bool {
    for stmt in stmts {
        match stmt {
            Stmt::Assign { name, value, .. } if name == var => {
                let is_add = matches!(
                    &value.kind,
                    ExprKind::Binary {
                        op: BinOp::Add,
                        left,
                        right,
                    } if matches!(&left.kind, ExprKind::Ident(n) if n == var)
                        || matches!(&right.kind, ExprKind::Ident(n) if n == var)
                );
                if !is_add {
                    return true;
                }
            }
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                if has_non_additive_assign(var, then_body)
                    || has_non_additive_assign(var, else_body)
                {
                    return true;
                }
            }
            Stmt::Scope { body, .. } | Stmt::Mock { body, .. } => {
                if has_non_additive_assign(var, body) {
                    return true;
                }
            }
            Stmt::Match { arms, .. } => {
                if arms.iter().any(|a| has_non_additive_assign(var, &a.body)) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn expr_is_non_neg(expr: &Expr, non_neg_vars: &HashSet<String>) -> bool {
    if let Some(v) = extract_const_int(expr) {
        return v >= 0;
    }
    match &expr.kind {
        ExprKind::Ident(name) => non_neg_vars.contains(name),
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr: inner,
        } => extract_const_int(inner).is_some_and(|v| v <= 0),
        ExprKind::Binary {
            op: BinOp::Add | BinOp::Mul,
            left,
            right,
        } => {
            if matches!((&left.kind, &right.kind), (ExprKind::Ident(a), ExprKind::Ident(b)) if a == b && matches!(expr.kind, ExprKind::Binary { op: BinOp::Mul, .. })) {
                return true;
            }
            expr_is_non_neg(left, non_neg_vars) && expr_is_non_neg(right, non_neg_vars)
        }
        _ => false,
    }
}

fn make_cmp_preview(counter: &str, op: BinOp, bound: &Expr) -> Expr {
    Expr {
        kind: ExprKind::Binary {
            op,
            left: Box::new(Expr {
                kind: ExprKind::Ident(counter.to_string()),
                span: bound.span,
            }),
            right: Box::new(bound.clone()),
        },
        span: bound.span,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lexer::tokenize;
    use crate::parser::parse_module;

    fn parse_src(src: &str) -> Module {
        let tokens = tokenize("test.nc", src).expect("tokenize failed");
        parse_module("test.nc", &tokens).expect("parse failed")
    }

    #[test]
    fn suggests_while_counter_bounds() {
        let m = parse_src(
            r#"
mod m
fn count(n: i64) -> i64 {
    let mut i = 0
    while i < n {
        i = i + 1
    }
    i
}
"#,
        );
        let sug = suggest_invariants_for_module(&m);
        assert!(sug.iter().any(|s| s.kind == "counter_lower_bound" && s.expr == "i >= 0"));
        assert!(sug.iter().any(|s| s.kind == "counter_upper_bound" && s.expr == "i <= n"));
        assert!(sug.iter().all(|s| s.fn_name == "count" && s.loop_line > 0));
    }

    #[test]
    fn suggests_while_inclusive_and_decrementing_bounds() {
        let m = parse_src(
            r#"
mod m
fn dec_loop() -> i64 {
    let mut i = 10
    while i > 0 {
        i = i - 1
    }
    let mut j = 0
    while j <= 5 {
        j = j + 1
    }
    i + j
}
"#,
        );
        let sug = suggest_invariants_for_module(&m);
        assert!(sug.iter().any(|s| s.expr == "i <= 10" && s.kind == "counter_upper_bound"));
        assert!(sug.iter().any(|s| s.expr == "i >= 0" && s.kind == "counter_lower_bound"));
        assert!(sug.iter().any(|s| s.expr == "j >= 0" && s.kind == "counter_lower_bound"));
        assert!(sug.iter().any(|s| s.expr == "j <= 6" && s.kind == "counter_upper_bound"));
    }

    #[test]
    fn suggests_for_range_bounds_exclusive_and_inclusive() {
        let m = parse_src(
            r#"
mod m
fn ranges(n: i64) -> i64 {
    let mut s = 0
    for i in 0..n {
        s = s + i
    }
    for j in 1..=10 {
        s = s + j
    }
    s
}
"#,
        );
        let sug = suggest_invariants_for_module(&m);
        assert!(sug.iter().any(|s| s.kind == "counter_lower_bound" && s.expr == "i >= 0"));
        assert!(sug.iter().any(|s| s.kind == "counter_upper_bound" && s.expr == "i < n"));
        assert!(sug.iter().any(|s| s.kind == "counter_lower_bound" && s.expr == "j >= 1"));
        assert!(sug.iter().any(|s| s.kind == "counter_upper_bound" && s.expr == "j <= 10"));
    }

    #[test]
    fn suggests_validated_type_bounds_for_while_and_for() {
        let m = parse_src(
            r#"
mod m
type SmallCount = i64 where self >= 1 && self <= 100
fn bounded(n: SmallCount) -> i64 {
    let mut i = 0
    while i < n {
        i = i + 1
    }
    let mut acc = 0
    for k in 0..n {
        acc = acc + k
    }
    i + acc
}
"#,
        );
        let sug = suggest_invariants_for_module(&m);
        assert!(sug.iter().any(|s| s.kind == "validated_bound" && s.expr == "n >= 1"));
        assert!(sug.iter().any(|s| s.kind == "validated_bound" && s.expr == "n <= 100"));
        assert!(sug.iter().any(|s| s.kind == "validated_bound" && s.expr == "i <= 100"));
        assert!(sug.iter().any(|s| s.kind == "validated_bound" && s.expr == "k < 100"));
    }

    #[test]
    fn suggests_accumulator_non_neg_and_monotonic() {
        let m = parse_src(
            r#"
mod m
fn sum_pos(xs: vec[i64], n: i64) -> i64 {
    let mut acc = 5
    for i in 0..n {
        acc = acc + i
    }
    let mut g = 0
    for x in xs {
        if x >= 0 {
            g = g + x
        }
    }
    acc + g
}
"#,
        );
        let sug = suggest_invariants_for_module(&m);
        assert!(sug.iter().any(|s| {
            s.kind == "accumulator_non_neg" && s.expr == "acc >= 0" && s.confidence == "high"
        }));
        assert!(sug.iter().any(|s| {
            s.kind == "accumulator_monotonic" && s.expr == "acc >= 5" && s.confidence == "high"
        }));
        assert!(sug.iter().any(|s| {
            s.kind == "accumulator_non_neg" && s.expr == "g >= 0" && s.confidence == "high"
        }));
    }

    #[test]
    fn recurses_into_nested_loops_and_if_branches() {
        let m = parse_src(
            r#"
mod m
fn nested(flag: bool, n: i64) -> i64 {
    let mut total = 0
    if flag {
        for i in 0..n {
            let mut j = 0
            while j < i {
                total = total + 1
                j = j + 1
            }
        }
    }
    total
}
"#,
        );
        let sug = suggest_invariants_for_module(&m);
        assert!(sug.iter().any(|s| s.expr == "i >= 0"));
        assert!(sug.iter().any(|s| s.expr == "i < n"));
        assert!(sug.iter().any(|s| s.expr == "j >= 0"));
        assert!(sug.iter().any(|s| s.expr == "j <= i"));
        assert!(sug.iter().any(|s| s.expr == "total >= 0"));
    }

    #[test]
    fn skips_already_present_invariants() {
        let m = parse_src(
            r#"
mod m
fn with_existing(n: i64) -> i64 {
    let mut i = 0
    while i < n invariant i >= 0 {
        i = i + 1
    }
    i
}
"#,
        );
        let sug = suggest_invariants_for_module(&m);
        assert!(!sug.iter().any(|s| s.expr == "i >= 0"));
        assert!(sug.iter().any(|s| s.expr == "i <= n"));
    }

    #[test]
    fn renders_text_and_json_output() {
        let empty = render_suggestions_text(&[]);
        assert!(empty.contains("No loop invariant suggestions"));
        assert_eq!(render_suggestions_json(&[]), "[]");

        let sample = vec![InvariantSuggestion {
            fn_name: "demo".to_string(),
            loop_line: 4,
            kind: "counter_lower_bound",
            expr: "i >= 0".to_string(),
            confidence: "high",
            rationale: "counter \"i\" starts at 0".to_string(),
        }];
        let txt = render_suggestions_text(&sample);
        assert!(txt.contains("demo:4"));
        assert!(txt.contains("invariant i >= 0"));

        let json = render_suggestions_json(&sample);
        assert!(json.starts_with('[') && json.ends_with(']'));
        assert!(json.contains("\"fn_name\":\"demo\""));
        assert!(json.contains("\"loop_line\":4"));
        assert!(json.contains("\"kind\":\"counter_lower_bound\""));
        assert!(json.contains("\"expr\":\"i >= 0\""));
        assert!(json.contains("\\\"i\\\""));
    }
}
