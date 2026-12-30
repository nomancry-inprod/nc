#![allow(dead_code)]

use crate::ast::{Module, Type};

/// Upper bound on `PropertyMatrix::estimated_combinations` to avoid overflow
/// and keep generated reports bounded for functions with many parameters.
pub const MAX_ESTIMATED_COMBINATIONS: usize = 10_000;

/// A single boundary or edge input value suggested for a function parameter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeCase {
    pub param: String,
    pub ty_name: String,
    pub value_literal: String,
    pub rationale: &'static str,
}

/// Property-based edge matrix derived for a single function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropertyMatrix {
    pub fn_name: String,
    pub cases: Vec<EdgeCase>,
    pub estimated_combinations: usize,
}

/// Return representative edge-value literals and short rationales for `ty`.
///
/// Composite types:
/// - `opt[T]` yields `None` followed by `Some(<edge>)` for each edge of `T`.
/// - `vec[T]` yields `[]`.
pub fn edge_values_for_type(ty: &Type) -> Vec<(String, &'static str)> {
    match ty {
        Type::I64 => vec![
            ("0".to_string(), "zero"),
            ("1".to_string(), "unit positive"),
            ("-1".to_string(), "unit negative"),
            (i64::MAX.to_string(), "i64 max"),
            (i64::MIN.to_string(), "i64 min"),
        ],
        Type::U8 => vec![
            ("0".to_string(), "zero"),
            ("1".to_string(), "unit positive"),
            (u8::MAX.to_string(), "u8 max"),
        ],
        Type::U32 => vec![
            ("0".to_string(), "zero"),
            ("1".to_string(), "unit positive"),
            (u32::MAX.to_string(), "u32 max"),
        ],
        Type::U64 => vec![
            ("0".to_string(), "zero"),
            ("1".to_string(), "unit positive"),
            (u64::MAX.to_string(), "u64 max"),
        ],
        Type::F32 | Type::F64 => vec![
            ("0.0".to_string(), "positive zero"),
            ("-0.0".to_string(), "negative zero"),
            ("1.0".to_string(), "unit positive"),
            ("-1.0".to_string(), "unit negative"),
        ],
        Type::Bool => vec![
            ("true".to_string(), "boolean true"),
            ("false".to_string(), "boolean false"),
        ],
        Type::Str => vec![
            ("\"\"".to_string(), "empty string"),
            ("\"a\"".to_string(), "single character"),
            ("\"hello\\nworld\"".to_string(), "multiline string"),
        ],
        Type::Opt(inner) => {
            let mut out = vec![("None".to_string(), "absent optional")];
            for (val, why) in edge_values_for_type(inner) {
                out.push((format!("Some({})", val), why));
            }
            out
        }
        Type::Vec(_) => vec![("[]".to_string(), "empty vector")],
        _ => Vec::new(),
    }
}

/// Build property-based edge matrices for all non-extern functions in `module`
/// that have at least one parameter with known edge values.
pub fn build_property_matrices(module: &Module) -> Vec<PropertyMatrix> {
    let mut matrices = Vec::new();

    for f in &module.functions {
        if f.is_extern {
            continue;
        }

        let mut cases = Vec::new();
        let mut estimated_combinations = 1usize;
        let mut has_edge_param = false;

        for param in &f.params {
            let edges = edge_values_for_type(&param.ty);
            if edges.is_empty() {
                continue;
            }
            has_edge_param = true;
            estimated_combinations = estimated_combinations
                .saturating_mul(edges.len())
                .min(MAX_ESTIMATED_COMBINATIONS);

            let ty_name = param.ty.display();
            for (value_literal, rationale) in edges {
                cases.push(EdgeCase {
                    param: param.name.clone(),
                    ty_name: ty_name.clone(),
                    value_literal,
                    rationale,
                });
            }
        }

        if has_edge_param {
            matrices.push(PropertyMatrix {
                fn_name: f.name.clone(),
                cases,
                estimated_combinations,
            });
        }
    }

    matrices
}

fn push_json_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Render `matrices` as compact, valid JSON without external dependencies.
pub fn render_matrices_json(matrices: &[PropertyMatrix]) -> String {
    let mut out = String::new();
    out.push('[');
    for (i, matrix) in matrices.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"fn_name\":");
        push_json_string(&mut out, &matrix.fn_name);
        out.push_str(",\"estimated_combinations\":");
        out.push_str(&matrix.estimated_combinations.to_string());
        out.push_str(",\"cases\":[");
        for (j, case) in matrix.cases.iter().enumerate() {
            if j > 0 {
                out.push(',');
            }
            out.push_str("{\"param\":");
            push_json_string(&mut out, &case.param);
            out.push_str(",\"ty_name\":");
            push_json_string(&mut out, &case.ty_name);
            out.push_str(",\"value_literal\":");
            push_json_string(&mut out, &case.value_literal);
            out.push_str(",\"rationale\":");
            push_json_string(&mut out, case.rationale);
            out.push('}');
        }
        out.push_str("]}");
    }
    out.push(']');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::{FnDecl, Param, Span};
    use std::collections::{BTreeMap, HashMap};

    fn empty_module(functions: Vec<FnDecl>) -> Module {
        Module {
            name: "test_mod".to_string(),
            consts: Vec::new(),
            const_exports: BTreeMap::new(),
            const_pins: HashMap::new(),
            imports: Vec::new(),
            opaque_types: Vec::new(),
            validated_types: Vec::new(),
            links: Vec::new(),
            structs: Vec::new(),
            enums: Vec::new(),
            traits: Vec::new(),
            impls: Vec::new(),
            functions,
            module_order: Vec::new(),
            fn_origins: BTreeMap::new(),
            module_imports: BTreeMap::new(),
        }
    }

    fn make_fn(name: &str, is_extern: bool, params: Vec<(&str, Type)>) -> FnDecl {
        FnDecl {
            is_pub: true,
            is_extern,
            is_c_abi: false,
            is_variadic: false,
            is_no_heap: false,
            is_async: false,
            link: None,
            link_name: None,
            export_name: None,
            routes: Vec::new(),
            name: name.to_string(),
            type_params: Vec::new(),
            type_param_bounds: Vec::new(),
            required_trait_impls: Vec::new(),
            params: params
                .into_iter()
                .map(|(p, ty)| Param {
                    name: p.to_string(),
                    ty,
                    span: Span::default(),
                })
                .collect(),
            ret_ty: Type::Unit,
            uses: Vec::new(),
            pre: Vec::new(),
            post: Vec::new(),
            body: Vec::new(),
            span: Span::default(),
        }
    }

    fn literals(ty: &Type) -> Vec<String> {
        edge_values_for_type(ty).into_iter().map(|(v, _)| v).collect()
    }

    #[test]
    fn scalar_edge_values() {
        assert_eq!(
            literals(&Type::I64),
            vec!["0", "1", "-1", "9223372036854775807", "-9223372036854775808"]
        );
        assert_eq!(literals(&Type::U8), vec!["0", "1", "255"]);
        assert_eq!(literals(&Type::U32), vec!["0", "1", "4294967295"]);
        assert_eq!(literals(&Type::U64), vec!["0", "1", "18446744073709551615"]);
        assert_eq!(literals(&Type::F32), vec!["0.0", "-0.0", "1.0", "-1.0"]);
        assert_eq!(literals(&Type::F64), vec!["0.0", "-0.0", "1.0", "-1.0"]);
        assert_eq!(literals(&Type::Bool), vec!["true", "false"]);
        assert_eq!(
            literals(&Type::Str),
            vec!["\"\"", "\"a\"", "\"hello\\nworld\""]
        );
        assert!(literals(&Type::Unit).is_empty());
        assert!(literals(&Type::Named("Custom".to_string())).is_empty());
    }

    #[test]
    fn opt_and_vec_edge_values() {
        assert_eq!(
            literals(&Type::Opt(Box::new(Type::Bool))),
            vec!["None", "Some(true)", "Some(false)"]
        );
        assert_eq!(
            literals(&Type::Opt(Box::new(Type::I64))),
            vec![
                "None",
                "Some(0)",
                "Some(1)",
                "Some(-1)",
                "Some(9223372036854775807)",
                "Some(-9223372036854775808)"
            ]
        );
        assert_eq!(literals(&Type::Opt(Box::new(Type::Unit))), vec!["None"]);
        assert_eq!(literals(&Type::Vec(Box::new(Type::I64))), vec!["[]"]);
        assert_eq!(literals(&Type::Vec(Box::new(Type::Str))), vec!["[]"]);
    }

    #[test]
    fn build_matrices_skips_extern_and_empty_and_counts_combinations() {
        let module = empty_module(vec![
            make_fn("c_ext", true, vec![("x", Type::I64)]),
            make_fn("no_params", false, vec![]),
            make_fn("unit_only", false, vec![("u", Type::Unit)]),
            make_fn(
                "add_flag",
                false,
                vec![("a", Type::I64), ("flag", Type::Bool)],
            ),
        ]);

        let matrices = build_property_matrices(&module);
        assert_eq!(matrices.len(), 1);
        let m = &matrices[0];
        assert_eq!(m.fn_name, "add_flag");
        assert_eq!(m.estimated_combinations, 10); // 5 * 2
        assert_eq!(m.cases.len(), 7); // 5 + 2
        assert_eq!(m.cases[0].param, "a");
        assert_eq!(m.cases[0].ty_name, "i64");
        assert_eq!(m.cases[5].param, "flag");
        assert_eq!(m.cases[5].ty_name, "bool");
    }

    #[test]
    fn estimated_combinations_caps_without_overflow() {
        let params: Vec<(&str, Type)> = (0..30).map(|_| ("n", Type::I64)).collect();
        let module = empty_module(vec![make_fn("many_args", false, params)]);

        let matrices = build_property_matrices(&module);
        assert_eq!(matrices.len(), 1);
        assert_eq!(
            matrices[0].estimated_combinations,
            MAX_ESTIMATED_COMBINATIONS
        );
        assert_eq!(matrices[0].cases.len(), 150);
    }

    #[test]
    fn render_matrices_json_formats_and_escapes() {
        assert_eq!(render_matrices_json(&[]), "[]");

        let module = empty_module(vec![make_fn("greet", false, vec![("s", Type::Str)])]);
        let matrices = build_property_matrices(&module);
        let json = render_matrices_json(&matrices);

        assert_eq!(
            json,
            "[{\"fn_name\":\"greet\",\"estimated_combinations\":3,\"cases\":[\
{\"param\":\"s\",\"ty_name\":\"str\",\"value_literal\":\"\\\"\\\"\",\"rationale\":\"empty string\"},\
{\"param\":\"s\",\"ty_name\":\"str\",\"value_literal\":\"\\\"a\\\"\",\"rationale\":\"single character\"},\
{\"param\":\"s\",\"ty_name\":\"str\",\"value_literal\":\"\\\"hello\\\\nworld\\\"\",\"rationale\":\"multiline string\"}\
]}]"
        );
    }
}
