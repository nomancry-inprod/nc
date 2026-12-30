#![allow(dead_code)]
//! Red-Team Capability Fuzzing (`nc fuzz --evil`).
//!
//! Identifies functions that combine untrusted or validated-type inputs with
//! dangerous capabilities (`FS.*`, `Proc.*`, `Net.*`, `FFI`), extracts
//! off-by-one boundary probes (`min-1`, `min`, `max`, `max+1`) from
//! `validated_types`, and provides a safe adversarial payload corpus.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::ast::{Module, Type};
use crate::validated::{analyze_validated_type, AnalyzedDomain};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvilTarget {
    pub fn_name: String,
    pub untrusted_params: Vec<String>,
    pub dangerous_caps: Vec<String>,
    pub validated_boundaries: Vec<(String, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvilPayload {
    pub category: &'static str,
    pub value: &'static str,
    pub rationale: &'static str,
}

fn is_dangerous_cap(cap: &str) -> bool {
    cap.starts_with("FS.")
        || cap.starts_with("Proc.")
        || cap.starts_with("Net.")
        || cap == "FFI"
        || cap.starts_with("FFI.")
}

fn type_contains_untrusted(ty: &Type) -> bool {
    match ty {
        Type::Untrusted(_) => true,
        Type::Secret(inner)
        | Type::Canary(inner)
        | Type::Uncertain(inner)
        | Type::Opt(inner)
        | Type::Vec(inner)
        | Type::Iter(inner)
        | Type::Chan(inner)
        | Type::Task(inner)
        | Type::PtrT(inner)
        | Type::MutPtrT(inner)
        | Type::Tensor(inner, _) => type_contains_untrusted(inner),
        Type::Res(a, b) | Type::Map(a, b) => {
            type_contains_untrusted(a) || type_contains_untrusted(b)
        }
        Type::GenericInst(_, args) => args.iter().any(type_contains_untrusted),
        Type::Fn(params, ret, _) => {
            params.iter().any(type_contains_untrusted) || type_contains_untrusted(ret)
        }
        _ => false,
    }
}

fn collect_named_types(ty: &Type, out: &mut Vec<String>) {
    match ty {
        Type::Named(name) => out.push(name.clone()),
        Type::GenericInst(name, args) => {
            out.push(name.clone());
            for arg in args {
                collect_named_types(arg, out);
            }
        }
        Type::Untrusted(inner)
        | Type::Secret(inner)
        | Type::Canary(inner)
        | Type::Uncertain(inner)
        | Type::Opt(inner)
        | Type::Vec(inner)
        | Type::Iter(inner)
        | Type::Chan(inner)
        | Type::Task(inner)
        | Type::PtrT(inner)
        | Type::MutPtrT(inner)
        | Type::Tensor(inner, _) => collect_named_types(inner, out),
        Type::Res(a, b) | Type::Map(a, b) => {
            collect_named_types(a, out);
            collect_named_types(b, out);
        }
        Type::Fn(params, ret, _) => {
            for p in params {
                collect_named_types(p, out);
            }
            collect_named_types(ret, out);
        }
        _ => {}
    }
}

fn build_validated_boundaries(module: &Module) -> BTreeMap<String, Vec<(String, String)>> {
    let mut map = BTreeMap::new();
    for vt in &module.validated_types {
        let Ok(domain) = analyze_validated_type(vt) else {
            continue;
        };
        let mut bounds = Vec::new();
        match domain {
            AnalyzedDomain::Int(int_dom) => {
                if let Some((lo, hi)) = int_dom.outer_intervals.global_bounds() {
                    bounds.push((format!("{}:min-1", vt.name), (lo - 1).to_string()));
                    bounds.push((format!("{}:min", vt.name), lo.to_string()));
                    bounds.push((format!("{}:max", vt.name), hi.to_string()));
                    bounds.push((format!("{}:max+1", vt.name), (hi + 1).to_string()));
                }
            }
            AnalyzedDomain::Float(float_dom) => {
                let mut min_finite: Option<f64> = None;
                let mut max_finite: Option<f64> = None;
                for r in &float_dom.ranges {
                    if r.lo.is_finite() {
                        min_finite = Some(match min_finite {
                            Some(cur) => cur.min(r.lo),
                            None => r.lo,
                        });
                    }
                    if r.hi.is_finite() {
                        max_finite = Some(match max_finite {
                            Some(cur) => cur.max(r.hi),
                            None => r.hi,
                        });
                    }
                }
                if let Some(lo) = min_finite {
                    bounds.push((format!("{}:min-1", vt.name), (lo - 1.0).to_string()));
                    bounds.push((format!("{}:min", vt.name), lo.to_string()));
                }
                if let Some(hi) = max_finite {
                    bounds.push((format!("{}:max", vt.name), hi.to_string()));
                    bounds.push((format!("{}:max+1", vt.name), (hi + 1.0).to_string()));
                }
            }
        }
        if !bounds.is_empty() {
            map.insert(vt.name.clone(), bounds);
        }
    }
    map
}

/// Identifies functions combining `untrusted[...]` or validated-type parameters
/// with dangerous capabilities (`FS.*`, `Proc.*`, `Net.*`, `FFI`), and attaches
/// boundary values extracted from `module.validated_types`.
pub fn find_evil_targets(module: &Module) -> Vec<EvilTarget> {
    let validated_map = build_validated_boundaries(module);
    let mut targets = Vec::new();

    for func in &module.functions {
        let dangerous_caps: Vec<String> = func
            .uses
            .iter()
            .filter(|c| is_dangerous_cap(c))
            .cloned()
            .collect();

        if dangerous_caps.is_empty() {
            continue;
        }

        let mut untrusted_params = Vec::new();
        let mut validated_boundaries = Vec::new();
        let mut seen_validated = BTreeSet::new();
        let mut named_buf = Vec::new();

        for param in &func.params {
            if type_contains_untrusted(&param.ty) {
                untrusted_params.push(format!("{}: {}", param.name, param.ty.display()));
            }
            named_buf.clear();
            collect_named_types(&param.ty, &mut named_buf);
            for ty_name in &named_buf {
                if let Some(bounds) = validated_map.get(ty_name) {
                    if seen_validated.insert(ty_name.clone()) {
                        validated_boundaries.extend(bounds.iter().cloned());
                    }
                }
            }
        }

        if !untrusted_params.is_empty() || !validated_boundaries.is_empty() {
            targets.push(EvilTarget {
                fn_name: func.name.clone(),
                untrusted_params,
                dangerous_caps,
                validated_boundaries,
            });
        }
    }

    targets
}

/// Curated, safe adversarial payload corpus for capability sink fuzzing.
pub fn default_evil_corpus() -> Vec<EvilPayload> {
    vec![
        EvilPayload {
            category: "path_traversal",
            value: "../../../etc/passwd",
            rationale: "Unix relative parent-directory traversal against FS sinks",
        },
        EvilPayload {
            category: "path_traversal",
            value: "..\\..\\windows\\win.ini",
            rationale: "Windows backslash directory traversal against FS sinks",
        },
        EvilPayload {
            category: "path_traversal",
            value: "..%2f..%2fsecret",
            rationale: "Percent-encoded path separator traversal",
        },
        EvilPayload {
            category: "null_byte",
            value: "allowed.txt\0.png",
            rationale: "Embedded NUL truncates C strings at FFI/libc boundaries",
        },
        EvilPayload {
            category: "null_byte",
            value: "\0",
            rationale: "Leading NUL byte causes empty C string interpretation",
        },
        EvilPayload {
            category: "shell_meta",
            value: "; echo nc_probe",
            rationale: "Command separator injection probe for Proc sinks",
        },
        EvilPayload {
            category: "shell_meta",
            value: "$(id)",
            rationale: "POSIX command substitution probe for Proc sinks",
        },
        EvilPayload {
            category: "shell_meta",
            value: "`whoami`",
            rationale: "Backtick command substitution probe for Proc sinks",
        },
        EvilPayload {
            category: "shell_meta",
            value: "| cat /dev/null",
            rationale: "Shell pipeline injection probe",
        },
        EvilPayload {
            category: "sql_quote",
            value: "' OR '1'='1",
            rationale: "Single-quote tautology injection probe",
        },
        EvilPayload {
            category: "sql_quote",
            value: "\" OR \"\"=\"",
            rationale: "Double-quote tautology injection probe",
        },
        EvilPayload {
            category: "sql_quote",
            value: "'; --",
            rationale: "Statement terminator and comment truncation probe",
        },
        EvilPayload {
            category: "xss_tag",
            value: "<script>alert(1)</script>",
            rationale: "Classic script tag injection for HTML/Net sinks",
        },
        EvilPayload {
            category: "xss_tag",
            value: "<img src=x onerror=alert(1)>",
            rationale: "Event-handler attribute XSS probe",
        },
        EvilPayload {
            category: "crlf_injection",
            value: "ok\r\nX-Injected: 1",
            rationale: "HTTP header splitting via CRLF sequence",
        },
        EvilPayload {
            category: "crlf_injection",
            value: "line1\nSet-Cookie: a=b",
            rationale: "Bare LF header/log injection probe",
        },
        EvilPayload {
            category: "huge_int",
            value: "999999999999999999999999999999999999",
            rationale: "Arbitrary-precision integer overflow in parsers",
        },
        EvilPayload {
            category: "huge_int",
            value: "18446744073709551616",
            rationale: "u64::MAX + 1 wraparound probe",
        },
        EvilPayload {
            category: "boundary_overflow",
            value: "-1",
            rationale: "Negative sentinel against unsigned/positive bounds",
        },
        EvilPayload {
            category: "boundary_overflow",
            value: "0",
            rationale: "Zero boundary probe for non-zero/port/divisor invariants",
        },
        EvilPayload {
            category: "boundary_overflow",
            value: "65536",
            rationale: "TCP/UDP port upper-bound overflow (u16::MAX + 1)",
        },
        EvilPayload {
            category: "boundary_overflow",
            value: "-9223372036854775809",
            rationale: "i64::MIN - 1 underflow probe",
        },
    ]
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
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

pub fn render_evil_plan_text(targets: &[EvilTarget]) -> String {
    if targets.is_empty() {
        return "No red-team fuzz targets found.\n".to_string();
    }
    let corpus = default_evil_corpus();
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Red-Team Fuzz Plan: {} target(s), {} evil payload(s)",
        targets.len(),
        corpus.len()
    );
    for t in targets {
        let _ = writeln!(out, "- fn {}", t.fn_name);
        if !t.untrusted_params.is_empty() {
            let _ = writeln!(out, "  untrusted_params: {}", t.untrusted_params.join(", "));
        }
        if !t.dangerous_caps.is_empty() {
            let _ = writeln!(out, "  dangerous_caps: {}", t.dangerous_caps.join(", "));
        }
        if !t.validated_boundaries.is_empty() {
            let formatted: Vec<String> = t
                .validated_boundaries
                .iter()
                .map(|(k, v)| format!("{}={}", k, v))
                .collect();
            let _ = writeln!(out, "  validated_boundaries: {}", formatted.join(", "));
        }
    }
    let mut categories: BTreeSet<&'static str> = BTreeSet::new();
    for p in &corpus {
        categories.insert(p.category);
    }
    let cat_list: Vec<&str> = categories.into_iter().collect();
    let _ = writeln!(out, "Corpus categories: {}", cat_list.join(", "));
    out
}

pub fn render_evil_plan_json(targets: &[EvilTarget]) -> String {
    let corpus = default_evil_corpus();
    let mut out = String::new();
    let _ = write!(
        out,
        "{{\"target_count\":{},\"targets\":[",
        targets.len()
    );
    for (ti, t) in targets.iter().enumerate() {
        if ti > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"fn_name\":\"{}\",\"untrusted_params\":[",
            json_escape(&t.fn_name)
        );
        for (pi, p) in t.untrusted_params.iter().enumerate() {
            if pi > 0 {
                out.push(',');
            }
            let _ = write!(out, "\"{}\"", json_escape(p));
        }
        out.push_str("],\"dangerous_caps\":[");
        for (ci, c) in t.dangerous_caps.iter().enumerate() {
            if ci > 0 {
                out.push(',');
            }
            let _ = write!(out, "\"{}\"", json_escape(c));
        }
        out.push_str("],\"validated_boundaries\":[");
        for (bi, (label, val)) in t.validated_boundaries.iter().enumerate() {
            if bi > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "{{\"label\":\"{}\",\"value\":\"{}\"}}",
                json_escape(label),
                json_escape(val)
            );
        }
        out.push_str("]}");
    }
    let _ = write!(out, "],\"corpus_count\":{},\"corpus\":[", corpus.len());
    for (ci, p) in corpus.iter().enumerate() {
        if ci > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"category\":\"{}\",\"value\":\"{}\",\"rationale\":\"{}\"}}",
            json_escape(p.category),
            json_escape(p.value),
            json_escape(p.rationale)
        );
    }
    out.push_str("]}");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lexer::tokenize;
    use crate::parser::parse_module;

    fn parse(src: &str) -> Module {
        let tokens = tokenize("test.nc", src).expect("tokenize failed");
        parse_module("test.nc", &tokens).expect("parse failed")
    }

    #[test]
    fn detects_untrusted_str_with_fs_read_sink() {
        let src = r#"
mod demo

fn load_note(path: untrusted[str]) -> str uses [FS.Read] {
    return ""
}
"#;
        let module = parse(src);
        let targets = find_evil_targets(&module);
        assert_eq!(targets.len(), 1);
        let t = &targets[0];
        assert_eq!(t.fn_name, "load_note");
        assert_eq!(t.untrusted_params, vec!["path: untrusted[str]".to_string()]);
        assert_eq!(t.dangerous_caps, vec!["FS.Read".to_string()]);
        assert!(t.validated_boundaries.is_empty());
    }

    #[test]
    fn ignores_pure_functions_without_dangerous_caps() {
        let src = r#"
mod demo

fn pure_add(a: i64, b: i64) -> i64 uses [] {
    return a + b
}

fn pure_inspect(raw: untrusted[str]) -> i64 uses [] {
    return 0
}
"#;
        let module = parse(src);
        let targets = find_evil_targets(&module);
        assert!(targets.is_empty());
    }

    #[test]
    fn extracts_port_boundaries_for_net_sink() {
        let src = r#"
mod demo

type Port = u32 where self >= 1 && self <= 65535

fn open_listener(p: Port) -> i64 uses [Net.Listen] {
    return 0
}
"#;
        let module = parse(src);
        let targets = find_evil_targets(&module);
        assert_eq!(targets.len(), 1);
        let t = &targets[0];
        assert_eq!(t.fn_name, "open_listener");
        assert_eq!(t.dangerous_caps, vec!["Net.Listen".to_string()]);
        assert_eq!(
            t.validated_boundaries,
            vec![
                ("Port:min-1".to_string(), "0".to_string()),
                ("Port:min".to_string(), "1".to_string()),
                ("Port:max".to_string(), "65535".to_string()),
                ("Port:max+1".to_string(), "65536".to_string()),
            ]
        );
    }

    #[test]
    fn corpus_is_non_empty_and_covers_expected_categories() {
        let corpus = default_evil_corpus();
        assert!(!corpus.is_empty());
        let categories: BTreeSet<&str> = corpus.iter().map(|p| p.category).collect();
        for expected in [
            "path_traversal",
            "null_byte",
            "shell_meta",
            "sql_quote",
            "xss_tag",
            "crlf_injection",
            "huge_int",
            "boundary_overflow",
        ] {
            assert!(
                categories.contains(expected),
                "missing expected corpus category: {}",
                expected
            );
        }
        assert!(corpus.iter().all(|p| !p.value.is_empty() && !p.rationale.is_empty()));
    }

    #[test]
    fn renders_text_and_valid_escaped_json() {
        let src = r#"
mod demo

type Port = u32 where self >= 1 && self <= 65535

fn serve(path: untrusted[str], port: Port) -> i64 uses [FS.Read, Net.Listen] {
    return 0
}
"#;
        let module = parse(src);
        let targets = find_evil_targets(&module);

        let text = render_evil_plan_text(&targets);
        assert!(text.contains("serve"));
        assert!(text.contains("FS.Read"));
        assert!(text.contains("Port:max+1=65536"));

        let json = render_evil_plan_json(&targets);
        assert!(json.starts_with('{') && json.ends_with('}'));
        assert!(json.contains("\"target_count\":1"));
        assert!(json.contains("\"fn_name\":\"serve\""));
        assert!(json.contains("\"untrusted_params\":[\"path: untrusted[str]\"]"));
        assert!(json.contains("\"dangerous_caps\":[\"FS.Read\",\"Net.Listen\"]"));
        assert!(json.contains("{\"label\":\"Port:min-1\",\"value\":\"0\"}"));
        assert!(json.contains("{\"label\":\"Port:max+1\",\"value\":\"65536\"}"));
        assert!(json.contains("\\u0000"));
        assert!(json.contains("\\r\\n"));
    }

    #[test]
    fn empty_targets_render_cleanly() {
        let text = render_evil_plan_text(&[]);
        assert!(text.contains("No red-team fuzz targets"));
        let json = render_evil_plan_json(&[]);
        assert!(json.contains("\"target_count\":0"));
        assert!(json.contains("\"targets\":[]"));
    }
}
