//! Zero-dependency (`std`-only) automatic test generator for Nomancry (`nc`).
//!
//! Synthesizes runnable NC `test "auto_..." { ... }` snippets directly from a
//! module's AST:
//! - Validated Type boundary inputs (`min`, `max`, `mid`) via `crate::validated::analyze_validated_type`
//! - Scalar edge inputs (`0`, `1`, `-1`, `0.0`, `1.0`, `-1.0`, `false`, `true`, `""`, `"nc"`)
//! - `post` contract verification assertions (binding `result_name` and parameter names)

#![allow(dead_code)]

use std::collections::{HashMap, HashSet};

use crate::ast::{
    BinOp, Expr, ExprKind, FnDecl, Module, PostContract, PreContract, Type, ValidatedTypeDecl,
};
use crate::diag::json_escape;
use crate::parser::expr_to_string;
use crate::validated::{
    analyze_validated_type, extract_const_float, extract_const_int, AnalyzedDomain,
    AnalyzedFloatDomain, AnalyzedIntDomain, IntBase,
};

/// A single synthesized NC test case with metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedTest {
    pub name: String,
    pub target_fn: String,
    pub category: &'static str,
    pub code: String,
}

#[derive(Debug, Clone)]
struct SampleValue {
    label: &'static str,
    nc_lit: String,
    int_val: Option<i128>,
    float_val: Option<f64>,
}

#[derive(Debug, Clone)]
struct ValidatedSamples {
    min: SampleValue,
    max: SampleValue,
    mid: SampleValue,
}

impl ValidatedSamples {
    fn as_slice(&self) -> Vec<SampleValue> {
        let mut out = Vec::with_capacity(3);
        let mut seen = HashSet::new();
        for s in [&self.min, &self.max, &self.mid] {
            if seen.insert(s.nc_lit.clone()) {
                out.push(s.clone());
            }
        }
        out
    }

    fn default_sample(&self) -> SampleValue {
        self.mid.clone()
    }
}

/// Generate runnable NC unit tests for all eligible pure / contracted functions
/// in `module`.
pub fn generate_tests_for_module(module: &Module) -> Vec<GeneratedTest> {
    let vt_samples = collect_validated_samples(&module.validated_types);
    let mut out = Vec::new();

    for f in &module.functions {
        if !is_eligible_fn(f) {
            continue;
        }
        generate_tests_for_fn(f, &vt_samples, &mut out);
    }

    out
}

/// Render generated tests as a standalone NC source file.
pub fn render_generated_tests_nc(module_name: &str, tests: &[GeneratedTest]) -> String {
    let clean_mod = if module_name.trim().is_empty() {
        "generated".to_string()
    } else {
        sanitize_ident(module_name)
    };
    let mut out = String::new();
    out.push_str(&format!(
        "// Auto-generated tests for module `{}`\n",
        clean_mod
    ));
    out.push_str(&format!("// Generated {} test case(s)\n\n", tests.len()));
    out.push_str(&format!("mod {}_tests\n", clean_mod));
    for t in tests {
        out.push('\n');
        out.push_str(&t.code);
        if !t.code.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

/// Render generated tests as a compact JSON array (zero-dependency).
pub fn render_generated_tests_json(tests: &[GeneratedTest]) -> String {
    let items: Vec<String> = tests
        .iter()
        .map(|t| {
            format!(
                "{{\"name\":\"{}\",\"target_fn\":\"{}\",\"category\":\"{}\",\"code\":\"{}\"}}",
                json_escape(&t.name),
                json_escape(&t.target_fn),
                json_escape(t.category),
                json_escape(&t.code),
            )
        })
        .collect();
    format!("[{}]", items.join(","))
}

fn is_eligible_fn(f: &FnDecl) -> bool {
    if f.is_extern || f.is_async || !f.type_params.is_empty() {
        return false;
    }
    if f.name == "main" || f.name.starts_with("test_") || f.name.starts_with("prop_") {
        return false;
    }
    // Focus on pure functions (no capability effects) or functions without `uses`.
    f.uses.is_empty()
}

fn generate_tests_for_fn(
    f: &FnDecl,
    vt_samples: &HashMap<String, ValidatedSamples>,
    out: &mut Vec<GeneratedTest>,
) {
    // Zero-parameter functions: emit a post-contract test if contracted.
    if f.params.is_empty() {
        if !f.post.is_empty() {
            for (idx, post) in f.post.iter().enumerate() {
                let name = format!("auto_{}_post_{}", sanitize_ident(&f.name), idx);
                let code = build_test_snippet(&name, f, &[], Some(post));
                out.push(GeneratedTest {
                    name,
                    target_fn: f.name.clone(),
                    category: "post_contract",
                    code,
                });
            }
        }
        return;
    }

    // Collect candidate values for every parameter. If any parameter cannot be
    // constructed from literals, skip the function rather than emitting broken NC.
    let mut param_candidates: Vec<(bool, Vec<SampleValue>)> = Vec::with_capacity(f.params.len());
    for p in &f.params {
        match param_values(&p.ty, vt_samples) {
            Some(cands) => param_candidates.push(cands),
            None => return,
        }
    }

    // Build a safe default argument vector (validated `mid` or first scalar edge).
    let defaults: Vec<SampleValue> = param_candidates
        .iter()
        .map(|(is_vt, vals)| {
            if *is_vt {
                // `mid` is the last element if present, otherwise first.
                vals.iter()
                    .find(|v| v.label == "mid")
                    .cloned()
                    .unwrap_or_else(|| vals[0].clone())
            } else {
                vals[0].clone()
            }
        })
        .collect();

    let mut emitted_args: HashSet<String> = HashSet::new();

    // 1. Validated Type boundary tests (min / max / mid).
    for (idx, p) in f.params.iter().enumerate() {
        let (is_vt, ref vals) = param_candidates[idx];
        if !is_vt {
            continue;
        }
        for v in vals {
            let mut args = defaults.clone();
            args[idx] = v.clone();
            if !args_satisfy_simple_pre(f, &args) {
                continue;
            }
            let key = args_key(&args);
            emitted_args.insert(key);
            let name = format!(
                "auto_{}_{}_{}",
                sanitize_ident(&f.name),
                sanitize_ident(&p.name),
                v.label
            );
            let code = build_test_snippet(&name, f, &args, None);
            out.push(GeneratedTest {
                name,
                target_fn: f.name.clone(),
                category: "validated_boundary",
                code,
            });
        }
    }

    // 2. Scalar edge tests (0 / 1 / -1, bools, strings) varying one param at a time.
    for (idx, p) in f.params.iter().enumerate() {
        let (is_vt, ref vals) = param_candidates[idx];
        if is_vt {
            continue;
        }
        for v in vals {
            let mut args = defaults.clone();
            args[idx] = v.clone();
            if !args_satisfy_simple_pre(f, &args) {
                continue;
            }
            let key = args_key(&args);
            if !emitted_args.insert(key) {
                continue;
            }
            let name = format!(
                "auto_{}_{}_{}",
                sanitize_ident(&f.name),
                sanitize_ident(&p.name),
                v.label
            );
            let code = build_test_snippet(&name, f, &args, None);
            out.push(GeneratedTest {
                name,
                target_fn: f.name.clone(),
                category: "scalar_edge",
                code,
            });
        }
    }

    // 3. Dedicated `post` contract checks using the representative default vector
    //    (or the first pre-satisfying combination found).
    if !f.post.is_empty() {
        let post_args = if args_satisfy_simple_pre(f, &defaults) {
            Some(defaults.clone())
        } else {
            find_first_pre_satisfying(f, &defaults, &param_candidates)
        };
        if let Some(args) = post_args {
            for (idx, post) in f.post.iter().enumerate() {
                let name = format!("auto_{}_post_{}", sanitize_ident(&f.name), idx);
                let code = build_test_snippet(&name, f, &args, Some(post));
                out.push(GeneratedTest {
                    name,
                    target_fn: f.name.clone(),
                    category: "post_contract",
                    code,
                });
            }
        }
    }
}

fn find_first_pre_satisfying(
    f: &FnDecl,
    defaults: &[SampleValue],
    param_candidates: &[(bool, Vec<SampleValue>)],
) -> Option<Vec<SampleValue>> {
    for (idx, (_, vals)) in param_candidates.iter().enumerate() {
        for v in vals {
            let mut cand = defaults.to_vec();
            cand[idx] = v.clone();
            if args_satisfy_simple_pre(f, &cand) {
                return Some(cand);
            }
        }
    }
    None
}

fn args_key(args: &[SampleValue]) -> String {
    args.iter()
        .map(|a| a.nc_lit.as_str())
        .collect::<Vec<_>>()
        .join(",")
}

fn build_test_snippet(
    test_name: &str,
    f: &FnDecl,
    args: &[SampleValue],
    single_post: Option<&PostContract>,
) -> String {
    let mut out = String::new();
    out.push_str(&format!("test \"{}\" {{\n", test_name));

    let posts: Vec<&PostContract> = match single_post {
        Some(p) => vec![p],
        None => f.post.iter().collect(),
    };

    // Bind parameters when post contracts exist so predicates referencing
    // parameter names resolve cleanly inside the generated test block.
    let call_args: String = if !posts.is_empty() && !f.params.is_empty() {
        let mut names = Vec::with_capacity(f.params.len());
        for (p, a) in f.params.iter().zip(args.iter()) {
            out.push_str(&format!("    let {} = {}\n", p.name, a.nc_lit));
            names.push(p.name.as_str());
        }
        names.join(", ")
    } else {
        args.iter()
            .map(|a| a.nc_lit.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };

    let is_unit = matches!(f.ret_ty, Type::Unit);
    if is_unit && posts.is_empty() {
        out.push_str(&format!("    {}({})\n", f.name, call_args));
        out.push_str("    assert(true)\n");
    } else if !posts.is_empty() {
        let result_var = if posts[0].result_name.is_empty() {
            "res"
        } else {
            posts[0].result_name.as_str()
        };
        out.push_str(&format!(
            "    let {} = {}({})\n",
            result_var, f.name, call_args
        ));
        for post in posts {
            let expr_str = expr_to_string(&post.expr);
            let raw_hint = if !post.raw.trim().is_empty() {
                post.raw.trim().to_string()
            } else {
                expr_str.clone()
            };
            out.push_str(&format!("    // post: {}\n", raw_hint));
            // If a subsequent post uses a different result_name, alias it cleanly.
            if !post.result_name.is_empty() && post.result_name != result_var {
                out.push_str(&format!("    let {} = {}\n", post.result_name, result_var));
            }
            out.push_str(&format!("    assert({})\n", expr_str));
        }
    } else {
        out.push_str(&format!("    let _r = {}({})\n", f.name, call_args));
        out.push_str("    assert(true)\n");
    }

    out.push_str("}\n");
    out
}

fn param_values(
    ty: &Type,
    vt_samples: &HashMap<String, ValidatedSamples>,
) -> Option<(bool, Vec<SampleValue>)> {
    match ty {
        Type::Named(name) => {
            let vs = vt_samples.get(name)?;
            Some((true, vs.as_slice()))
        }
        Type::I64 => Some((
            false,
            vec![
                int_sample("zero", 0),
                int_sample("one", 1),
                int_sample("neg_one", -1),
            ],
        )),
        Type::U8 | Type::U32 | Type::U64 => Some((
            false,
            vec![int_sample("zero", 0), int_sample("one", 1)],
        )),
        Type::F32 | Type::F64 => Some((
            false,
            vec![
                float_sample("zero", 0.0),
                float_sample("one", 1.0),
                float_sample("neg_one", -1.0),
            ],
        )),
        Type::Bool => Some((
            false,
            vec![
                SampleValue {
                    label: "false",
                    nc_lit: "false".to_string(),
                    int_val: None,
                    float_val: None,
                },
                SampleValue {
                    label: "true",
                    nc_lit: "true".to_string(),
                    int_val: None,
                    float_val: None,
                },
            ],
        )),
        Type::Str => Some((
            false,
            vec![
                SampleValue {
                    label: "empty",
                    nc_lit: "\"\"".to_string(),
                    int_val: None,
                    float_val: None,
                },
                SampleValue {
                    label: "sample",
                    nc_lit: "\"nc\"".to_string(),
                    int_val: None,
                    float_val: None,
                },
            ],
        )),
        Type::Unit => Some((
            false,
            vec![SampleValue {
                label: "unit",
                nc_lit: "()".to_string(),
                int_val: None,
                float_val: None,
            }],
        )),
        Type::Opt(_) => Some((
            false,
            vec![SampleValue {
                label: "none",
                nc_lit: "None".to_string(),
                int_val: None,
                float_val: None,
            }],
        )),
        Type::Vec(inner) => Some((
            false,
            vec![SampleValue {
                label: "empty",
                nc_lit: format!("vec[{}]()", inner.display()),
                int_val: None,
                float_val: None,
            }],
        )),
        _ => None,
    }
}

fn int_sample(label: &'static str, v: i128) -> SampleValue {
    SampleValue {
        label,
        nc_lit: format_nc_int(v),
        int_val: Some(v),
        float_val: None,
    }
}

fn float_sample(label: &'static str, v: f64) -> SampleValue {
    SampleValue {
        label,
        nc_lit: format_nc_float(v),
        int_val: None,
        float_val: Some(v),
    }
}

fn format_nc_int(v: i128) -> String {
    if v == i64::MIN as i128 {
        "(-9223372036854775807 - 1)".to_string()
    } else {
        v.to_string()
    }
}

fn format_nc_float(v: f64) -> String {
    let s = format!("{}", v);
    if s.contains('.') || s.contains('e') || s.contains('E') {
        s
    } else {
        format!("{}.0", s)
    }
}

fn collect_validated_samples(
    decls: &[ValidatedTypeDecl],
) -> HashMap<String, ValidatedSamples> {
    let mut map = HashMap::new();
    for decl in decls {
        let Ok(domain) = analyze_validated_type(decl) else {
            continue;
        };
        let samples = match domain {
            AnalyzedDomain::Int(d) => samples_from_int_domain(&d),
            AnalyzedDomain::Float(d) => samples_from_float_domain(&d),
        };
        if let Some(s) = samples {
            map.insert(decl.name.clone(), s);
        }
    }
    map
}

fn samples_from_int_domain(dom: &AnalyzedIntDomain) -> Option<ValidatedSamples> {
    let (lo, hi) = dom.outer_intervals.global_bounds()?;
    let min_v = find_valid_int_up(dom, lo, hi)?;
    let max_v = find_valid_int_down(dom, hi, min_v)?;
    let target_mid = min_v + (max_v - min_v) / 2;
    let mid_v = find_valid_int_near(dom, target_mid, min_v, max_v).unwrap_or(min_v);

    // Avoid overflowing i64 literals when sampling full `u64` max.
    let _ = IntBase::I64;
    Some(ValidatedSamples {
        min: int_sample("min", min_v),
        max: int_sample("max", max_v),
        mid: int_sample("mid", mid_v),
    })
}

fn find_valid_int_up(dom: &AnalyzedIntDomain, start: i128, limit: i128) -> Option<i128> {
    if dom.contains(start) {
        return Some(start);
    }
    let mut step: i128 = 1;
    let max_steps: i128 = 65_536;
    while step <= max_steps {
        let cand = start.checked_add(step)?;
        if cand > limit {
            break;
        }
        if dom.contains(cand) {
            return Some(cand);
        }
        step += 1;
    }
    None
}

fn find_valid_int_down(dom: &AnalyzedIntDomain, start: i128, limit: i128) -> Option<i128> {
    if dom.contains(start) {
        return Some(start);
    }
    let mut step: i128 = 1;
    let max_steps: i128 = 65_536;
    while step <= max_steps {
        let cand = start.checked_sub(step)?;
        if cand < limit {
            break;
        }
        if dom.contains(cand) {
            return Some(cand);
        }
        step += 1;
    }
    None
}

fn find_valid_int_near(
    dom: &AnalyzedIntDomain,
    target: i128,
    lo: i128,
    hi: i128,
) -> Option<i128> {
    if dom.contains(target) {
        return Some(target);
    }
    let mut d: i128 = 1;
    let max_steps: i128 = 65_536;
    while d <= max_steps {
        if let Some(up) = target.checked_add(d) {
            if up <= hi && dom.contains(up) {
                return Some(up);
            }
        }
        if let Some(dn) = target.checked_sub(d) {
            if dn >= lo && dom.contains(dn) {
                return Some(dn);
            }
        }
        d += 1;
    }
    None
}

fn samples_from_float_domain(dom: &AnalyzedFloatDomain) -> Option<ValidatedSamples> {
    let first = dom.ranges.first()?;
    let mut min_v = first.lo;
    let mut max_v = first.hi;
    let mut min_inc = first.lo_inc;
    let mut max_inc = first.hi_inc;

    for r in &dom.ranges[1..] {
        if r.lo < min_v || (r.lo == min_v && r.lo_inc) {
            min_v = r.lo;
            min_inc = r.lo_inc;
        }
        if r.hi > max_v || (r.hi == max_v && r.hi_inc) {
            max_v = r.hi;
            max_inc = r.hi_inc;
        }
    }

    let lo_sample = if min_v.is_finite() {
        if min_inc {
            min_v
        } else {
            let eps = if max_v.is_finite() && max_v > min_v {
                ((max_v - min_v) * 0.25).min(0.5)
            } else {
                0.5
            };
            min_v + eps
        }
    } else if max_v.is_finite() {
        max_v - 1.0
    } else {
        -1.0
    };

    let hi_sample = if max_v.is_finite() {
        if max_inc {
            max_v
        } else {
            let eps = if min_v.is_finite() && max_v > min_v {
                ((max_v - min_v) * 0.25).min(0.5)
            } else {
                0.5
            };
            max_v - eps
        }
    } else if min_v.is_finite() {
        min_v + 1.0
    } else {
        1.0
    };

    let mid_candidate = (lo_sample + hi_sample) * 0.5;
    let mid_sample = if dom.contains(mid_candidate) {
        mid_candidate
    } else if dom.contains(0.0) {
        0.0
    } else {
        lo_sample
    };

    let valid_min = if dom.contains(lo_sample) {
        lo_sample
    } else {
        mid_sample
    };
    let valid_max = if dom.contains(hi_sample) {
        hi_sample
    } else {
        mid_sample
    };

    Some(ValidatedSamples {
        min: float_sample("min", valid_min),
        max: float_sample("max", valid_max),
        mid: float_sample("mid", mid_sample),
    })
}

fn args_satisfy_simple_pre(f: &FnDecl, args: &[SampleValue]) -> bool {
    if f.pre.is_empty() {
        return true;
    }
    let mut env: HashMap<&str, &SampleValue> = HashMap::new();
    for (p, a) in f.params.iter().zip(args.iter()) {
        env.insert(p.name.as_str(), a);
    }
    f.pre.iter().all(|pre| eval_simple_pre(pre, &env))
}

fn eval_simple_pre(pre: &PreContract, env: &HashMap<&str, &SampleValue>) -> bool {
    eval_simple_bool_expr(&pre.expr, env).unwrap_or(true)
}

fn eval_simple_bool_expr(expr: &Expr, env: &HashMap<&str, &SampleValue>) -> Option<bool> {
    match &expr.kind {
        ExprKind::Bool(b) => Some(*b),
        ExprKind::Binary {
            op: BinOp::And,
            left,
            right,
        } => {
            let l = eval_simple_bool_expr(left, env)?;
            let r = eval_simple_bool_expr(right, env)?;
            Some(l && r)
        }
        ExprKind::Binary {
            op: BinOp::Or,
            left,
            right,
        } => {
            let l = eval_simple_bool_expr(left, env)?;
            let r = eval_simple_bool_expr(right, env)?;
            Some(l || r)
        }
        ExprKind::Binary { op, left, right } => {
            let ident = match &left.kind {
                ExprKind::Ident(s) => s.as_str(),
                _ => return None,
            };
            let sample = env.get(ident)?;
            if let (Some(lhs), Some(rhs)) = (sample.int_val, extract_const_int(right)) {
                return eval_cmp_int(*op, lhs, rhs);
            }
            if let (Some(lhs), Some(rhs)) = (sample.float_val, extract_const_float(right)) {
                return eval_cmp_float(*op, lhs, rhs);
            }
            None
        }
        _ => None,
    }
}

fn eval_cmp_int(op: BinOp, lhs: i128, rhs: i128) -> Option<bool> {
    match op {
        BinOp::Eq => Some(lhs == rhs),
        BinOp::Ne => Some(lhs != rhs),
        BinOp::Lt => Some(lhs < rhs),
        BinOp::Le => Some(lhs <= rhs),
        BinOp::Gt => Some(lhs > rhs),
        BinOp::Ge => Some(lhs >= rhs),
        _ => None,
    }
}

fn eval_cmp_float(op: BinOp, lhs: f64, rhs: f64) -> Option<bool> {
    match op {
        BinOp::Lt => Some(lhs < rhs),
        BinOp::Le => Some(lhs <= rhs),
        BinOp::Gt => Some(lhs > rhs),
        BinOp::Ge => Some(lhs >= rhs),
        _ => None,
    }
}

fn sanitize_ident(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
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
    fn generates_validated_boundary_and_post_contract_tests_for_port() {
        let m = parse_src(
            r#"
mod net
type Port = i64 where self >= 1 && self <= 65535
fn normalize_port(p: Port) -> i64 post(r) => r >= 1 && r <= 65535 {
    p
}
"#,
        );
        let tests = generate_tests_for_module(&m);
        assert!(
            tests
                .iter()
                .any(|t| t.category == "validated_boundary" && t.name.contains("_p_min") && t.code.contains("= 1")),
            "expected min boundary test for Port, got: {:?}",
            tests
        );
        assert!(
            tests
                .iter()
                .any(|t| t.category == "validated_boundary" && t.name.contains("_p_max") && t.code.contains("= 65535")),
            "expected max boundary test for Port, got: {:?}",
            tests
        );
        assert!(
            tests
                .iter()
                .any(|t| t.category == "validated_boundary" && t.name.contains("_p_mid") && t.code.contains("= 32768")),
            "expected mid boundary test for Port, got: {:?}",
            tests
        );
        assert!(
            tests
                .iter()
                .any(|t| t.category == "post_contract" && t.code.contains("assert(") && t.code.contains("r >= 1")),
            "expected post contract test for normalize_port, got: {:?}",
            tests
        );
    }

    #[test]
    fn generates_scalar_edge_tests_and_respects_simple_pre() {
        let m = parse_src(
            r#"
mod math
fn add_one(x: i64) -> i64 post(r) => r == x + 1 {
    x + 1
}
fn non_neg_double(x: i64) -> i64 pre x >= 0 post(r) => r >= 0 {
    x * 2
}
"#,
        );
        let tests = generate_tests_for_module(&m);
        assert!(tests.iter().any(|t| t.target_fn == "add_one" && t.category == "scalar_edge" && t.name.ends_with("_zero")));
        assert!(tests.iter().any(|t| t.target_fn == "add_one" && t.category == "scalar_edge" && t.name.ends_with("_one")));
        assert!(tests.iter().any(|t| t.target_fn == "add_one" && t.category == "scalar_edge" && t.name.ends_with("_neg_one")));
        assert!(!tests.iter().any(|t| t.target_fn == "non_neg_double" && t.name.ends_with("_neg_one")));
        assert!(tests.iter().any(|t| t.target_fn == "non_neg_double" && t.category == "post_contract"));
    }

    #[test]
    fn skips_extern_and_effectful_and_test_functions() {
        let m = parse_src(
            r#"
mod ffi_mod
extern "C" fn puts(s: str) -> i64
fn read_cfg(path: str) -> str uses [Fs] {
    path
}
fn test_existing() -> i64 {
    0
}
fn prop_identity(x: i64) -> bool {
    x == x
}
fn pure_id(x: i64) -> i64 {
    x
}
"#,
        );
        let tests = generate_tests_for_module(&m);
        assert!(!tests.iter().any(|t| t.target_fn == "puts"));
        assert!(!tests.iter().any(|t| t.target_fn == "read_cfg"));
        assert!(!tests.iter().any(|t| t.target_fn == "test_existing"));
        assert!(!tests.iter().any(|t| t.target_fn == "prop_identity"));
        assert!(tests.iter().any(|t| t.target_fn == "pure_id"));
    }

    #[test]
    fn renders_valid_nc_and_json_output() {
        let tests = vec![GeneratedTest {
            name: "auto_demo_x_min".to_string(),
            target_fn: "demo".to_string(),
            category: "validated_boundary",
            code: "test \"auto_demo_x_min\" {\n    let r = demo(1)\n    assert(r >= 1)\n}\n"
                .to_string(),
        }];

        let nc = render_generated_tests_nc("net", &tests);
        assert!(nc.contains("// Auto-generated tests for module `net`"));
        assert!(nc.contains("mod net_tests"));
        assert!(nc.contains("test \"auto_demo_x_min\" {"));
        assert!(nc.contains("assert(r >= 1)"));

        let json = render_generated_tests_json(&tests);
        assert!(json.starts_with('[') && json.ends_with(']'));
        assert!(json.contains("\"name\":\"auto_demo_x_min\""));
        assert!(json.contains("\"target_fn\":\"demo\""));
        assert!(json.contains("\"category\":\"validated_boundary\""));
        assert!(json.contains("\\\"auto_demo_x_min\\\""));
        assert_eq!(render_generated_tests_json(&[]), "[]");
    }
}
