//! Per-function incremental rebuild planning (`std`-only, zero external dependencies).
//!
//! Classifies every function in a compilation unit into one of three actions:
//! - [`RebuildAction::Reuse`]: unchanged and unaffected; cached artifact can be reused.
//! - [`RebuildAction::Recodegen`]: body changed without signature impact; re-run codegen only.
//! - [`RebuildAction::RetypecheckAndCodegen`]: signature changed directly or via a dirty
//!   dependency; must re-typecheck and re-run codegen.

use std::collections::HashSet;
use std::fmt::{self, Write as _};

/// Action to take for a single function during an incremental rebuild.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RebuildAction {
    /// Function and its relevant dependencies are unchanged; reuse cached output.
    Reuse,
    /// Only the function body changed; skip typechecking and re-run codegen.
    Recodegen,
    /// Function signature (or a depended-on signature) changed; re-typecheck and recodegen.
    RetypecheckAndCodegen,
}

impl RebuildAction {
    /// Stable string tag for text and JSON rendering.
    pub fn as_str(&self) -> &'static str {
        match self {
            RebuildAction::Reuse => "reuse",
            RebuildAction::Recodegen => "recodegen",
            RebuildAction::RetypecheckAndCodegen => "retypecheck_and_codegen",
        }
    }
}

impl fmt::Display for RebuildAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Planned rebuild decision for a single function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FnPlanItem {
    pub fn_name: String,
    pub action: RebuildAction,
    pub reason: String,
}

/// Complete incremental rebuild plan across a set of functions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebuildPlan {
    pub items: Vec<FnPlanItem>,
    pub reused: usize,
    pub rebuilt: usize,
}

/// Computes a per-function rebuild plan preserving the order of `all_fns`.
///
/// Precedence when a function appears in multiple dirty sets:
/// 1. `sig_dirty` -> [`RebuildAction::RetypecheckAndCodegen`]
/// 2. `propagated_dirty` -> [`RebuildAction::RetypecheckAndCodegen`]
/// 3. `body_dirty` -> [`RebuildAction::Recodegen`]
/// 4. otherwise -> [`RebuildAction::Reuse`]
///
/// Duplicate names in `all_fns` are deduplicated (first occurrence wins).
pub fn compute_rebuild_plan(
    all_fns: &[String],
    body_dirty: &[String],
    sig_dirty: &[String],
    propagated_dirty: &[String],
) -> RebuildPlan {
    let body_set: HashSet<&str> = body_dirty.iter().map(String::as_str).collect();
    let sig_set: HashSet<&str> = sig_dirty.iter().map(String::as_str).collect();
    let prop_set: HashSet<&str> = propagated_dirty.iter().map(String::as_str).collect();

    let mut seen: HashSet<&str> = HashSet::with_capacity(all_fns.len());
    let mut items = Vec::with_capacity(all_fns.len());
    let mut reused = 0usize;
    let mut rebuilt = 0usize;

    for name in all_fns {
        let key = name.as_str();
        if !seen.insert(key) {
            continue;
        }

        let is_sig = sig_set.contains(key);
        let is_prop = prop_set.contains(key);
        let is_body = body_set.contains(key);

        let (action, reason) = if is_sig {
            let reason = if is_body {
                "signature and body changed"
            } else {
                "signature changed"
            };
            (RebuildAction::RetypecheckAndCodegen, reason)
        } else if is_prop {
            let reason = if is_body {
                "dependency signature changed and body changed"
            } else {
                "dependency signature changed"
            };
            (RebuildAction::RetypecheckAndCodegen, reason)
        } else if is_body {
            (RebuildAction::Recodegen, "body changed")
        } else {
            (RebuildAction::Reuse, "unchanged")
        };

        match action {
            RebuildAction::Reuse => reused += 1,
            RebuildAction::Recodegen | RebuildAction::RetypecheckAndCodegen => rebuilt += 1,
        }

        items.push(FnPlanItem {
            fn_name: name.clone(),
            action,
            reason: reason.to_string(),
        });
    }

    RebuildPlan {
        items,
        reused,
        rebuilt,
    }
}

/// Renders a [`RebuildPlan`] as human-readable text.
pub fn render_plan_text(plan: &RebuildPlan) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Rebuild plan: {} function(s) ({} reused, {} rebuilt)",
        plan.items.len(),
        plan.reused,
        plan.rebuilt
    );
    for item in &plan.items {
        let _ = writeln!(
            out,
            "  - {}: {} ({})",
            item.fn_name,
            item.action.as_str(),
            item.reason
        );
    }
    out
}

/// Renders a [`RebuildPlan`] as a JSON object string without external dependencies.
pub fn render_plan_json(plan: &RebuildPlan) -> String {
    let mut out = String::new();
    let _ = write!(
        out,
        "{{\"reused\":{},\"rebuilt\":{},\"items\":[",
        plan.reused, plan.rebuilt
    );
    for (idx, item) in plan.items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"fn_name\":\"");
        push_json_escaped(&mut out, &item.fn_name);
        out.push_str("\",\"action\":\"");
        push_json_escaped(&mut out, item.action.as_str());
        out.push_str("\",\"reason\":\"");
        push_json_escaped(&mut out, &item.reason);
        out.push_str("\"}");
    }
    out.push_str("]}");
    out
}

fn push_json_escaped(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn reuse_all_unchanged() {
        let plan = compute_rebuild_plan(&s(&["alpha", "beta", "gamma"]), &[], &[], &[]);
        assert_eq!(plan.reused, 3);
        assert_eq!(plan.rebuilt, 0);
        assert_eq!(plan.items.len(), 3);
        for (item, expected_name) in plan.items.iter().zip(["alpha", "beta", "gamma"]) {
            assert_eq!(item.fn_name, expected_name);
            assert_eq!(item.action, RebuildAction::Reuse);
            assert_eq!(item.reason, "unchanged");
        }
    }

    #[test]
    fn body_only_triggers_recodegen() {
        let plan = compute_rebuild_plan(&s(&["keep", "edit_me"]), &s(&["edit_me"]), &[], &[]);
        assert_eq!(plan.reused, 1);
        assert_eq!(plan.rebuilt, 1);
        assert_eq!(plan.items[0].action, RebuildAction::Reuse);
        assert_eq!(plan.items[1].fn_name, "edit_me");
        assert_eq!(plan.items[1].action, RebuildAction::Recodegen);
        assert_eq!(plan.items[1].reason, "body changed");
    }

    #[test]
    fn sig_dirty_escalates_over_body_dirty() {
        let plan = compute_rebuild_plan(
            &s(&["api", "only_sig", "caller", "clean"]),
            &s(&["api"]),
            &s(&["api", "only_sig"]),
            &s(&["caller"]),
        );
        assert_eq!(plan.reused, 1);
        assert_eq!(plan.rebuilt, 3);

        assert_eq!(plan.items[0].fn_name, "api");
        assert_eq!(plan.items[0].action, RebuildAction::RetypecheckAndCodegen);
        assert!(plan.items[0].reason.contains("signature"));

        assert_eq!(plan.items[1].fn_name, "only_sig");
        assert_eq!(plan.items[1].action, RebuildAction::RetypecheckAndCodegen);
        assert_eq!(plan.items[1].reason, "signature changed");

        assert_eq!(plan.items[2].fn_name, "caller");
        assert_eq!(plan.items[2].action, RebuildAction::RetypecheckAndCodegen);
        assert!(plan.items[2].reason.contains("dependency"));

        assert_eq!(plan.items[3].fn_name, "clean");
        assert_eq!(plan.items[3].action, RebuildAction::Reuse);
    }

    #[test]
    fn deduplicates_all_fns_and_ignores_unknown_dirty() {
        let plan = compute_rebuild_plan(
            &s(&["foo", "foo", "bar"]),
            &s(&["unknown"]),
            &s(&["foo"]),
            &s(&["ghost"]),
        );
        assert_eq!(plan.items.len(), 2);
        assert_eq!(plan.rebuilt, 1);
        assert_eq!(plan.reused, 1);
        assert_eq!(plan.items[0].fn_name, "foo");
        assert_eq!(plan.items[0].action, RebuildAction::RetypecheckAndCodegen);
        assert_eq!(plan.items[1].fn_name, "bar");
        assert_eq!(plan.items[1].action, RebuildAction::Reuse);
    }

    #[test]
    fn render_plan_text_contains_summary_and_entries() {
        let plan = compute_rebuild_plan(
            &s(&["a", "b", "c"]),
            &s(&["b"]),
            &s(&["c"]),
            &[],
        );
        let text = render_plan_text(&plan);
        assert!(text.contains("3 function(s) (1 reused, 2 rebuilt)"));
        assert!(text.contains("a: reuse (unchanged)"));
        assert!(text.contains("b: recodegen (body changed)"));
        assert!(text.contains("c: retypecheck_and_codegen (signature changed)"));
    }

    #[test]
    fn render_plan_json_is_valid_and_escapes_strings() {
        let plan = RebuildPlan {
            items: vec![
                FnPlanItem {
                    fn_name: "mod\"a\\b\n".to_string(),
                    action: RebuildAction::Recodegen,
                    reason: "body\tchanged".to_string(),
                },
                FnPlanItem {
                    fn_name: "ok".to_string(),
                    action: RebuildAction::Reuse,
                    reason: "unchanged".to_string(),
                },
            ],
            reused: 1,
            rebuilt: 1,
        };
        let json = render_plan_json(&plan);
        assert!(json.starts_with("{\"reused\":1,\"rebuilt\":1,\"items\":["));
        assert!(json.ends_with("]}"));
        assert!(json.contains("\"fn_name\":\"mod\\\"a\\\\b\\n\""));
        assert!(json.contains("\"action\":\"recodegen\""));
        assert!(json.contains("\"reason\":\"body\\tchanged\""));
        assert!(json.contains("{\"fn_name\":\"ok\",\"action\":\"reuse\",\"reason\":\"unchanged\"}"));
    }
}
