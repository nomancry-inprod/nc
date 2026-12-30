#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};

use crate::ast::{FnDecl, Module};
use crate::content_hash::hash_module_ast;
use crate::diag::json_escape;
use crate::parser::expr_to_string;

const FNV_PRIME_64: u64 = 0x0000_0100_0000_01b3;
const FNV_OFFSET_64_LO: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_OFFSET_64_HI: u64 = 0x8422_2325_cbf2_9ce4;

/// A cryptographic-style semantic lock exported for AI-assisted edits scoped to a single function.
///
/// Everything outside `target_fn` is frozen via per-declaration hashes and an aggregate
/// `external_digest`, while `target_fn` itself is constrained to its declared capability ceiling
/// and required `pre`/`post` contracts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskLock {
    pub target_fn: String,
    pub external_digest: String,
    pub signature_hash: String,
    pub contracts_hash: String,
    pub declared_caps: Vec<String>,
    pub has_pre: bool,
    pub has_post: bool,
    pub fn_hashes_outside: BTreeMap<String, String>,
}

/// Violations reported when a candidate module breaks a `TaskLock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaskViolation {
    MissingTarget,
    ExternalModified(Vec<String>),
    SignatureModified,
    CapabilityEscalation(Vec<String>),
    ContractRemoved,
    ContractModified,
}

fn collect_external_hashes(module: &Module, target_fn: &str) -> (BTreeMap<String, String>, String) {
    let hashed = hash_module_ast(module);
    let mut outside = BTreeMap::new();

    for (name, digest) in &hashed.fn_hashes {
        if name != target_fn {
            outside.insert(format!("fn:{}", name), digest.clone());
        }
    }
    for (name, digest) in &hashed.struct_hashes {
        outside.insert(format!("struct:{}", name), digest.clone());
    }
    for (name, digest) in &hashed.enum_hashes {
        outside.insert(format!("enum:{}", name), digest.clone());
    }
    for (name, digest) in &hashed.validated_hashes {
        outside.insert(format!("validated:{}", name), digest.clone());
    }

    let digest = compute_map_digest(&outside);
    (outside, digest)
}

fn compute_map_digest(map: &BTreeMap<String, String>) -> String {
    let mut lo = FNV_OFFSET_64_LO;
    let mut hi = FNV_OFFSET_64_HI;

    let write_byte = |lo: &mut u64, hi: &mut u64, b: u8| {
        *lo ^= b as u64;
        *lo = lo.wrapping_mul(FNV_PRIME_64);
        *hi ^= (b ^ 0x9e) as u64;
        *hi = hi.wrapping_mul(FNV_PRIME_64);
    };

    let write_str = |lo: &mut u64, hi: &mut u64, s: &str| {
        for b in (s.len() as u64).to_le_bytes() {
            write_byte(lo, hi, b);
        }
        for &b in s.as_bytes() {
            write_byte(lo, hi, b);
        }
    };

    write_str(&mut lo, &mut hi, "task_lock_external");
    for b in (map.len() as u64).to_le_bytes() {
        write_byte(&mut lo, &mut hi, b);
    }
    for (k, v) in map {
        write_str(&mut lo, &mut hi, k);
        write_str(&mut lo, &mut hi, v);
    }

    format!("{:016x}{:016x}", hi, lo)
}

fn hash_str_pair(domain: &str, parts: &[String]) -> String {
    let mut lo = FNV_OFFSET_64_LO;
    let mut hi = FNV_OFFSET_64_HI;
    let write_byte = |lo: &mut u64, hi: &mut u64, b: u8| {
        *lo ^= b as u64;
        *lo = lo.wrapping_mul(FNV_PRIME_64);
        *hi ^= (b ^ 0x9e) as u64;
        *hi = hi.wrapping_mul(FNV_PRIME_64);
    };
    let write_str = |lo: &mut u64, hi: &mut u64, s: &str| {
        for b in (s.len() as u64).to_le_bytes() {
            write_byte(lo, hi, b);
        }
        for &b in s.as_bytes() {
            write_byte(lo, hi, b);
        }
    };
    write_str(&mut lo, &mut hi, domain);
    for b in (parts.len() as u64).to_le_bytes() {
        write_byte(&mut lo, &mut hi, b);
    }
    for p in parts {
        write_str(&mut lo, &mut hi, p);
    }
    format!("{:016x}{:016x}", hi, lo)
}

fn compute_signature_hash(f: &FnDecl) -> String {
    let mut parts = Vec::new();
    parts.push(format!("pub:{}", f.is_pub));
    parts.push(format!("tparams:{:?}", f.type_params));
    parts.push(format!("params_len:{}", f.params.len()));
    for p in &f.params {
        parts.push(format!("param:{}:{:?}", p.name, p.ty));
    }
    parts.push(format!("ret:{:?}", f.ret_ty));
    for r in &f.routes {
        parts.push(format!("route:{}:{}", r.method, r.path));
    }
    hash_str_pair("task_lock_signature", &parts)
}

fn compute_contracts_hash(f: &FnDecl) -> String {
    let mut parts = Vec::new();
    parts.push(format!("pre_len:{}", f.pre.len()));
    for c in &f.pre {
        parts.push(format!("pre:{}", expr_to_string(&c.expr)));
    }
    parts.push(format!("post_len:{}", f.post.len()));
    for c in &f.post {
        parts.push(format!("post:{:?}:{}", c.result_name, expr_to_string(&c.expr)));
    }
    hash_str_pair("task_lock_contracts", &parts)
}

pub fn export_task_lock(module: &Module, target_fn: &str) -> Result<TaskLock, String> {
    let target = module
        .functions
        .iter()
        .find(|f| f.name == target_fn)
        .ok_or_else(|| {
            format!(
                "target function '{}' not found in module '{}'",
                target_fn, module.name
            )
        })?;

    let (fn_hashes_outside, external_digest) = collect_external_hashes(module, target_fn);

    let mut declared_caps: Vec<String> = target.uses.clone();
    declared_caps.sort();
    declared_caps.dedup();

    Ok(TaskLock {
        target_fn: target_fn.to_string(),
        external_digest,
        signature_hash: compute_signature_hash(target),
        contracts_hash: compute_contracts_hash(target),
        declared_caps,
        has_pre: !target.pre.is_empty(),
        has_post: !target.post.is_empty(),
        fn_hashes_outside,
    })
}

pub fn verify_task_lock(lock: &TaskLock, candidate: &Module) -> Result<(), Vec<TaskViolation>> {
    let mut violations = Vec::new();

    let (cand_outside, _cand_digest) = collect_external_hashes(candidate, &lock.target_fn);

    let mut all_keys = BTreeSet::new();
    for k in lock.fn_hashes_outside.keys() {
        all_keys.insert(k.as_str());
    }
    for k in cand_outside.keys() {
        all_keys.insert(k.as_str());
    }

    let mut modified = Vec::new();
    for k in all_keys {
        match (lock.fn_hashes_outside.get(k), cand_outside.get(k)) {
            (Some(old_h), Some(new_h)) if old_h == new_h => {}
            _ => modified.push(k.to_string()),
        }
    }
    if !modified.is_empty() {
        violations.push(TaskViolation::ExternalModified(modified));
    }

    match candidate.functions.iter().find(|f| f.name == lock.target_fn) {
        None => violations.push(TaskViolation::MissingTarget),
        Some(target) => {
            let allowed: BTreeSet<&str> = lock.declared_caps.iter().map(String::as_str).collect();
            let mut escalated: Vec<String> = target
                .uses
                .iter()
                .filter(|cap| !allowed.contains(cap.as_str()))
                .cloned()
                .collect();
            escalated.sort();
            escalated.dedup();
            if !escalated.is_empty() {
                violations.push(TaskViolation::CapabilityEscalation(escalated));
            }

            if compute_signature_hash(target) != lock.signature_hash {
                violations.push(TaskViolation::SignatureModified);
            }

            if (lock.has_pre && target.pre.is_empty()) || (lock.has_post && target.post.is_empty())
            {
                violations.push(TaskViolation::ContractRemoved);
            } else if compute_contracts_hash(target) != lock.contracts_hash {
                violations.push(TaskViolation::ContractModified);
            }
        }
    }

    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

pub fn render_task_lock_json(lock: &TaskLock) -> String {
    let caps_json: Vec<String> = lock
        .declared_caps
        .iter()
        .map(|c| format!("\"{}\"", json_escape(c)))
        .collect();

    let outside_json: Vec<String> = lock
        .fn_hashes_outside
        .iter()
        .map(|(k, v)| format!("\"{}\":\"{}\"", json_escape(k), json_escape(v)))
        .collect();

    format!(
        "{{\"target_fn\":\"{}\",\"external_digest\":\"{}\",\"signature_hash\":\"{}\",\"contracts_hash\":\"{}\",\"declared_caps\":[{}],\"has_pre\":{},\"has_post\":{},\"fn_hashes_outside\":{{{}}}}}\n",
        json_escape(&lock.target_fn),
        json_escape(&lock.external_digest),
        json_escape(&lock.signature_hash),
        json_escape(&lock.contracts_hash),
        caps_json.join(","),
        lock.has_pre,
        lock.has_post,
        outside_json.join(","),
    )
}

pub fn render_violations_text(violations: &[TaskViolation]) -> String {
    if violations.is_empty() {
        return "OK: no task lock violations\n".to_string();
    }

    let mut out = String::new();
    for v in violations {
        match v {
            TaskViolation::MissingTarget => {
                out.push_str("VIOLATION [missing_target]: target function is missing from candidate module\n");
            }
            TaskViolation::ExternalModified(items) => {
                out.push_str(&format!(
                    "VIOLATION [external_modified]: declarations outside target changed: {}\n",
                    items.join(", ")
                ));
            }
            TaskViolation::SignatureModified => {
                out.push_str("VIOLATION [signature_modified]: target function signature (params, return type, visibility, or routes) changed\n");
            }
            TaskViolation::CapabilityEscalation(caps) => {
                out.push_str(&format!(
                    "VIOLATION [capability_escalation]: target escalated uses capabilities: {}\n",
                    caps.join(", ")
                ));
            }
            TaskViolation::ContractRemoved => {
                out.push_str("VIOLATION [contract_removed]: required pre/post contract was removed from target function\n");
            }
            TaskViolation::ContractModified => {
                out.push_str("VIOLATION [contract_modified]: target function pre/post contract expression was modified\n");
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lexer::tokenize;
    use crate::parser::parse_module;

    fn parse_src(src: &str) -> Module {
        let tokens = tokenize("test.nc", src).expect("tokenize failed");
        parse_module("test.nc", &tokens).expect("parse_module failed")
    }

    const BASE_SRC: &str = r#"
mod sandbox

struct Config {
    limit: i64,
}

fn helper(v: i64) -> i64 {
    return v + 1
}

fn compute(x: i64) -> i64 uses [fs] pre x >= 0 post(r) => r >= 0 {
    return helper(x)
}
"#;

    #[test]
    fn valid_implementation_inside_lock_passes() {
        let base = parse_src(BASE_SRC);
        let lock = export_task_lock(&base, "compute").expect("export failed");

        assert_eq!(lock.target_fn, "compute");
        assert_eq!(lock.declared_caps, vec!["fs".to_string()]);
        assert!(lock.has_pre);
        assert!(lock.has_post);
        assert!(lock.fn_hashes_outside.contains_key("fn:helper"));
        assert!(lock.fn_hashes_outside.contains_key("struct:Config"));
        assert!(!lock.fn_hashes_outside.contains_key("fn:compute"));

        let candidate_src = r#"
mod sandbox

struct Config {
    limit: i64,
}

fn helper(v: i64) -> i64 {
    return v + 1
}

fn compute(x: i64) -> i64 uses [fs] pre x >= 0 post(r) => r >= 0 {
    let doubled = x * 2
    return helper(doubled)
}
"#;
        let candidate = parse_src(candidate_src);
        assert_eq!(verify_task_lock(&lock, &candidate), Ok(()));
    }

    #[test]
    fn modifying_another_function_fails() {
        let base = parse_src(BASE_SRC);
        let lock = export_task_lock(&base, "compute").expect("export failed");

        let candidate_src = r#"
mod sandbox

struct Config {
    limit: i64,
}

fn helper(v: i64) -> i64 {
    return v + 99
}

fn compute(x: i64) -> i64 uses [fs] pre x >= 0 post(r) => r >= 0 {
    return helper(x)
}
"#;
        let candidate = parse_src(candidate_src);
        let err = verify_task_lock(&lock, &candidate).expect_err("expected violation");
        assert_eq!(
            err,
            vec![TaskViolation::ExternalModified(vec!["fn:helper".to_string()])]
        );
        let text = render_violations_text(&err);
        assert!(text.contains("external_modified"));
        assert!(text.contains("fn:helper"));
    }

    #[test]
    fn escalating_uses_fails() {
        let base = parse_src(BASE_SRC);
        let lock = export_task_lock(&base, "compute").expect("export failed");

        let candidate_src = r#"
mod sandbox

struct Config {
    limit: i64,
}

fn helper(v: i64) -> i64 {
    return v + 1
}

fn compute(x: i64) -> i64 uses [fs, net] pre x >= 0 post(r) => r >= 0 {
    return helper(x)
}
"#;
        let candidate = parse_src(candidate_src);
        let err = verify_task_lock(&lock, &candidate).expect_err("expected violation");
        assert_eq!(
            err,
            vec![TaskViolation::CapabilityEscalation(vec!["net".to_string()])]
        );
        let text = render_violations_text(&err);
        assert!(text.contains("capability_escalation"));
        assert!(text.contains("net"));
    }

    #[test]
    fn removing_post_contract_fails() {
        let base = parse_src(BASE_SRC);
        let lock = export_task_lock(&base, "compute").expect("export failed");

        let candidate_src = r#"
mod sandbox

struct Config {
    limit: i64,
}

fn helper(v: i64) -> i64 {
    return v + 1
}

fn compute(x: i64) -> i64 uses [fs] pre x >= 0 {
    return helper(x)
}
"#;
        let candidate = parse_src(candidate_src);
        let err = verify_task_lock(&lock, &candidate).expect_err("expected violation");
        assert_eq!(err, vec![TaskViolation::ContractRemoved]);
        let text = render_violations_text(&err);
        assert!(text.contains("contract_removed"));
    }

    #[test]
    fn json_output_contains_expected_fields() {
        let base = parse_src(BASE_SRC);
        let lock = export_task_lock(&base, "compute").expect("export failed");
        let json = render_task_lock_json(&lock);

        assert!(json.contains("\"target_fn\":\"compute\""));
        assert!(json.contains(&format!("\"external_digest\":\"{}\"", lock.external_digest)));
        assert!(json.contains(&format!("\"signature_hash\":\"{}\"", lock.signature_hash)));
        assert!(json.contains(&format!("\"contracts_hash\":\"{}\"", lock.contracts_hash)));
        assert!(json.contains("\"declared_caps\":[\"fs\"]"));
        assert!(json.contains("\"has_pre\":true"));
        assert!(json.contains("\"has_post\":true"));
        assert!(json.contains("\"fn:helper\":"));
        assert!(json.contains("\"struct:Config\":"));
        assert!(!json.contains("\"fn:compute\":"));
    }

    #[test]
    fn weakening_postcondition_fails() {
        let base = parse_src(BASE_SRC);
        let lock = export_task_lock(&base, "compute").expect("export failed");

        let candidate_src = r#"
mod sandbox

struct Config {
    limit: i64,
}

fn helper(v: i64) -> i64 {
    return v + 1
}

fn compute(x: i64) -> i64 uses [fs] pre x >= 0 post(r) => r >= -1 {
    return helper(x)
}
"#;
        let candidate = parse_src(candidate_src);
        let err = verify_task_lock(&lock, &candidate).expect_err("expected contract_modified");
        assert_eq!(err, vec![TaskViolation::ContractModified]);
        let text = render_violations_text(&err);
        assert!(text.contains("contract_modified"));
    }

    #[test]
    fn adding_parameter_to_signature_fails() {
        let base = parse_src(BASE_SRC);
        let lock = export_task_lock(&base, "compute").expect("export failed");

        let candidate_src = r#"
mod sandbox

struct Config {
    limit: i64,
}

fn helper(v: i64) -> i64 {
    return v + 1
}

fn compute(x: i64, extra: i64) -> i64 uses [fs] pre x >= 0 post(r) => r >= 0 {
    return helper(x) + extra
}
"#;
        let candidate = parse_src(candidate_src);
        let err = verify_task_lock(&lock, &candidate).expect_err("expected signature_modified");
        assert_eq!(err, vec![TaskViolation::SignatureModified]);
        let text = render_violations_text(&err);
        assert!(text.contains("signature_modified"));
    }
}
