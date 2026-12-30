use std::collections::{BTreeMap, BTreeSet};

use crate::ast::{FnDecl, Module};
use crate::content_hash::hash_module_ast;
use crate::diag::json_escape;
use crate::parser::expr_to_string;

/// Risk classification for a semantic change between two module revisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DiffRisk {
    Low,
    Medium,
    High,
}

impl DiffRisk {
    pub fn as_str(self) -> &'static str {
        match self {
            DiffRisk::Low => "low",
            DiffRisk::Medium => "medium",
            DiffRisk::High => "high",
        }
    }
}

/// A single structured behavioral change between two modules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemanticChange {
    pub kind: &'static str,
    pub item: String,
    pub risk: DiffRisk,
    pub detail: String,
}

/// Complete semantic diff report between two versions of a module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemanticDiffReport {
    pub changes: Vec<SemanticChange>,
    pub unchanged_count: usize,
    pub max_risk: DiffRisk,
}

fn fn_sig_string(f: &FnDecl) -> String {
    let params: Vec<String> = f
        .params
        .iter()
        .map(|p| format!("{}:{:?}", p.name, p.ty))
        .collect();
    format!(
        "pub={} tparams={:?} ({}) -> {:?} routes={:?}",
        f.is_pub, f.type_params, params.join(", "), f.ret_ty, f.routes
    )
}

fn fn_pre_list(f: &FnDecl) -> Vec<String> {
    f.pre.iter().map(|c| expr_to_string(&c.expr)).collect()
}

fn fn_post_list(f: &FnDecl) -> Vec<String> {
    f.post
        .iter()
        .map(|c| format!("{:?}:{}", c.result_name, expr_to_string(&c.expr)))
        .collect()
}

pub fn compute_semantic_diff(old: &Module, new: &Module) -> SemanticDiffReport {
    let old_h = hash_module_ast(old);
    let new_h = hash_module_ast(new);

    let old_fns: BTreeMap<&str, &FnDecl> =
        old.functions.iter().map(|f| (f.name.as_str(), f)).collect();
    let new_fns: BTreeMap<&str, &FnDecl> =
        new.functions.iter().map(|f| (f.name.as_str(), f)).collect();

    let mut changes = Vec::new();
    let mut unchanged_count = 0usize;

    // Functions
    let mut fn_names = BTreeSet::new();
    fn_names.extend(old_fns.keys().copied());
    fn_names.extend(new_fns.keys().copied());

    for name in fn_names {
        match (old_fns.get(name), new_fns.get(name)) {
            (None, Some(nf)) => {
                changes.push(SemanticChange {
                    kind: "fn_added",
                    item: format!("fn:{}", name),
                    risk: DiffRisk::Low,
                    detail: format!(
                        "added function (uses [{}])",
                        nf.uses.join(", ")
                    ),
                });
            }
            (Some(of), None) => {
                changes.push(SemanticChange {
                    kind: "fn_removed",
                    item: format!("fn:{}", name),
                    risk: if of.is_pub {
                        DiffRisk::High
                    } else {
                        DiffRisk::Medium
                    },
                    detail: if of.is_pub {
                        "public function removed".to_string()
                    } else {
                        "private function removed".to_string()
                    },
                });
            }
            (Some(of), Some(nf)) => {
                if old_h.fn_hashes.get(name) == new_h.fn_hashes.get(name) {
                    unchanged_count += 1;
                    continue;
                }

                let mut classified = false;

                // Signature
                if fn_sig_string(of) != fn_sig_string(nf) {
                    changes.push(SemanticChange {
                        kind: "signature_changed",
                        item: format!("fn:{}", name),
                        risk: DiffRisk::High,
                        detail: "parameters, return type, visibility, or routes changed"
                            .to_string(),
                    });
                    classified = true;
                }

                // Capabilities
                let old_caps: BTreeSet<&str> = of.uses.iter().map(String::as_str).collect();
                let new_caps: BTreeSet<&str> = nf.uses.iter().map(String::as_str).collect();
                let added_caps: Vec<&str> = new_caps.difference(&old_caps).copied().collect();
                let removed_caps: Vec<&str> = old_caps.difference(&new_caps).copied().collect();
                if !added_caps.is_empty() {
                    changes.push(SemanticChange {
                        kind: "capability_escalated",
                        item: format!("fn:{}", name),
                        risk: DiffRisk::High,
                        detail: format!("added capabilities: {}", added_caps.join(", ")),
                    });
                    classified = true;
                }
                if !removed_caps.is_empty() {
                    changes.push(SemanticChange {
                        kind: "capability_narrowed",
                        item: format!("fn:{}", name),
                        risk: DiffRisk::Low,
                        detail: format!("removed capabilities: {}", removed_caps.join(", ")),
                    });
                    classified = true;
                }

                // Contracts
                let old_pre = fn_pre_list(of);
                let new_pre = fn_pre_list(nf);
                let old_post = fn_post_list(of);
                let new_post = fn_post_list(nf);

                if (old_pre.len() > new_pre.len() && new_pre.is_empty())
                    || (old_post.len() > new_post.len() && new_post.is_empty())
                {
                    changes.push(SemanticChange {
                        kind: "contract_removed",
                        item: format!("fn:{}", name),
                        risk: DiffRisk::High,
                        detail: "pre/post contract removed".to_string(),
                    });
                    classified = true;
                } else if old_pre != new_pre || old_post != new_post {
                    let added_only = (old_pre.is_empty() && !new_pre.is_empty() && old_post == new_post)
                        || (old_post.is_empty() && !new_post.is_empty() && old_pre == new_pre);
                    changes.push(SemanticChange {
                        kind: if added_only {
                            "contract_added"
                        } else {
                            "contract_changed"
                        },
                        item: format!("fn:{}", name),
                        risk: if added_only {
                            DiffRisk::Low
                        } else {
                            DiffRisk::Medium
                        },
                        detail: if added_only {
                            "added pre/post contract".to_string()
                        } else {
                            "pre/post contract expression changed".to_string()
                        },
                    });
                    classified = true;
                }

                if !classified {
                    changes.push(SemanticChange {
                        kind: "body_changed",
                        item: format!("fn:{}", name),
                        risk: DiffRisk::Low,
                        detail: "implementation body changed (signature, caps, and contracts unchanged)".to_string(),
                    });
                }
            }
            (None, None) => {}
        }
    }

    // Validated types, structs, enums via content hash maps
    compare_hash_map(
        "validated",
        &old_h.validated_hashes,
        &new_h.validated_hashes,
        DiffRisk::High,
        &mut changes,
        &mut unchanged_count,
    );
    compare_hash_map(
        "struct",
        &old_h.struct_hashes,
        &new_h.struct_hashes,
        DiffRisk::Medium,
        &mut changes,
        &mut unchanged_count,
    );
    compare_hash_map(
        "enum",
        &old_h.enum_hashes,
        &new_h.enum_hashes,
        DiffRisk::Medium,
        &mut changes,
        &mut unchanged_count,
    );

    let max_risk = changes
        .iter()
        .map(|c| c.risk)
        .max()
        .unwrap_or(DiffRisk::Low);

    SemanticDiffReport {
        changes,
        unchanged_count,
        max_risk,
    }
}

fn compare_hash_map(
    prefix: &str,
    old_map: &BTreeMap<String, String>,
    new_map: &BTreeMap<String, String>,
    mod_risk: DiffRisk,
    changes: &mut Vec<SemanticChange>,
    unchanged_count: &mut usize,
) {
    let mut keys = BTreeSet::new();
    keys.extend(old_map.keys().cloned());
    keys.extend(new_map.keys().cloned());

    for k in keys {
        match (old_map.get(&k), new_map.get(&k)) {
            (Some(a), Some(b)) if a == b => *unchanged_count += 1,
            (None, Some(_)) => changes.push(SemanticChange {
                kind: "type_added",
                item: format!("{}:{}", prefix, k),
                risk: DiffRisk::Low,
                detail: format!("added {}", prefix),
            }),
            (Some(_), None) => changes.push(SemanticChange {
                kind: "type_removed",
                item: format!("{}:{}", prefix, k),
                risk: DiffRisk::High,
                detail: format!("removed {}", prefix),
            }),
            (Some(_), Some(_)) => changes.push(SemanticChange {
                kind: "type_changed",
                item: format!("{}:{}", prefix, k),
                risk: mod_risk,
                detail: format!("modified {} definition", prefix),
            }),
            (None, None) => {}
        }
    }
}

pub fn render_semantic_diff_text(report: &SemanticDiffReport) -> String {
    if report.changes.is_empty() {
        return format!(
            "semantic diff: no behavioral changes ({} unchanged)\n",
            report.unchanged_count
        );
    }
    let mut out = format!(
        "semantic diff: {} change(s), {} unchanged, max_risk={}\n",
        report.changes.len(),
        report.unchanged_count,
        report.max_risk.as_str()
    );
    for c in &report.changes {
        out.push_str(&format!(
            "  [{}] {} {}: {}\n",
            c.risk.as_str().to_uppercase(),
            c.kind,
            c.item,
            c.detail
        ));
    }
    out
}

pub fn render_semantic_diff_json(report: &SemanticDiffReport) -> String {
    let items: Vec<String> = report
        .changes
        .iter()
        .map(|c| {
            format!(
                "{{\"kind\":\"{}\",\"item\":\"{}\",\"risk\":\"{}\",\"detail\":\"{}\"}}",
                json_escape(c.kind),
                json_escape(&c.item),
                c.risk.as_str(),
                json_escape(&c.detail)
            )
        })
        .collect();
    format!(
        "{{\"max_risk\":\"{}\",\"unchanged\":{},\"changes\":[{}]}}\n",
        report.max_risk.as_str(),
        report.unchanged_count,
        items.join(",")
    )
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

    #[test]
    fn identical_code_with_comments_reports_no_changes() {
        let a = parse_src("mod m\nfn add(x: i64, y: i64) -> i64 { return x + y }\n");
        let b = parse_src("mod m\n// comment\nfn add(x: i64, y: i64) -> i64 {\n  return x + y\n}\n");
        let r = compute_semantic_diff(&a, &b);
        assert!(r.changes.is_empty());
        assert_eq!(r.unchanged_count, 1);
        assert_eq!(r.max_risk, DiffRisk::Low);
    }

    #[test]
    fn detects_body_only_and_high_risk_changes() {
        let old = parse_src(
            "mod m\nfn f(x: i64) -> i64 uses [fs] post(r) => r >= 0 { return x }\nfn g(a: i64) -> i64 { return a }\n",
        );
        let new = parse_src(
            "mod m\nfn f(x: i64, y: i64) -> i64 uses [fs, net] post(r) => r >= -1 { return x + y }\nfn g(a: i64) -> i64 { return a + 1 }\n",
        );
        let r = compute_semantic_diff(&old, &new);
        assert_eq!(r.max_risk, DiffRisk::High);
        let kinds: Vec<&str> = r.changes.iter().map(|c| c.kind).collect();
        assert!(kinds.contains(&"signature_changed"));
        assert!(kinds.contains(&"capability_escalated"));
        assert!(kinds.contains(&"contract_changed"));
        assert!(kinds.contains(&"body_changed"));

        let text = render_semantic_diff_text(&r);
        assert!(text.contains("max_risk=high"));
        let json = render_semantic_diff_json(&r);
        assert!(json.contains("\"max_risk\":\"high\""));
    }

    #[test]
    fn detects_added_removed_functions_and_narrowed_caps() {
        let old = parse_src("mod m\nfn a() -> i64 uses [fs, net] { return 1 }\npub fn old_fn() -> i64 { return 2 }\n");
        let new = parse_src("mod m\nfn a() -> i64 uses [fs] { return 1 }\nfn new_fn() -> i64 { return 3 }\n");
        let r = compute_semantic_diff(&old, &new);
        let kinds: Vec<&str> = r.changes.iter().map(|c| c.kind).collect();
        assert!(kinds.contains(&"capability_narrowed"));
        assert!(kinds.contains(&"fn_removed"));
        assert!(kinds.contains(&"fn_added"));
    }
}
