use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::ast::{Expr, ExprKind, FStrPart, FnDecl, Module, Stmt};

/// Function-level call dependency graph for a [`Module`].
///
/// - `callees[f]` contains every known function directly called by `f`.
/// - `callers[g]` contains every known function that directly calls `g`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FnDepGraph {
    pub callees: BTreeMap<String, BTreeSet<String>>,
    pub callers: BTreeMap<String, BTreeSet<String>>,
}

/// Builds a [`FnDepGraph`] by walking every [`FnDecl`] body in `module`
/// recursively and recording direct call targets that match known functions
/// defined in `module.functions`.
pub fn build_fn_dep_graph(module: &Module) -> FnDepGraph {
    let known: BTreeSet<&str> = module.functions.iter().map(|f| f.name.as_str()).collect();
    let mut graph = FnDepGraph::default();

    for func in &module.functions {
        graph.callees.entry(func.name.clone()).or_default();
        graph.callers.entry(func.name.clone()).or_default();
    }

    for func in &module.functions {
        walk_fn(func, &known, &mut graph);
    }

    graph
}

/// Computes the transitive reverse-caller closure of `directly_dirty`.
///
/// If function `helper` is directly dirty and `caller` calls `helper`, then
/// `caller` (and its callers, transitively) are marked dirty, while unrelated
/// functions remain clean. Cycles are handled safely.
pub fn dirty_closure(graph: &FnDepGraph, directly_dirty: &[String]) -> BTreeSet<String> {
    let mut dirty = BTreeSet::new();
    let mut queue = VecDeque::new();

    for name in directly_dirty {
        if dirty.insert(name.clone()) {
            queue.push_back(name.as_str());
        }
    }

    while let Some(current) = queue.pop_front() {
        if let Some(callers) = graph.callers.get(current) {
            for caller in callers {
                if dirty.insert(caller.clone()) {
                    queue.push_back(caller.as_str());
                }
            }
        }
    }

    dirty
}

/// Returns a deterministic topological ordering of all functions in `graph`
/// (callees before callers) with a cycle-safe fallback.
///
/// Self-edges are ignored during in-degree computation. When a cycle prevents
/// Kahn's algorithm from making progress, the remaining node with the smallest
/// unresolved in-degree (breaking ties lexicographically) is emitted next so
/// output is always total and deterministic.
pub fn topo_order(graph: &FnDepGraph) -> Vec<String> {
    let mut all_nodes = BTreeSet::new();
    for (f, callees) in &graph.callees {
        all_nodes.insert(f.clone());
        for c in callees {
            all_nodes.insert(c.clone());
        }
    }
    for (f, callers) in &graph.callers {
        all_nodes.insert(f.clone());
        for c in callers {
            all_nodes.insert(c.clone());
        }
    }

    let mut in_degree: BTreeMap<String, usize> =
        all_nodes.iter().map(|n| (n.clone(), 0usize)).collect();

    for (caller, callees) in &graph.callees {
        let count = callees.iter().filter(|callee| *callee != caller).count();
        in_degree.insert(caller.clone(), count);
    }

    let mut ready: BTreeSet<String> = in_degree
        .iter()
        .filter(|(_, &deg)| deg == 0)
        .map(|(n, _)| n.clone())
        .collect();

    let mut remaining = all_nodes;
    let mut order = Vec::with_capacity(remaining.len());

    while !remaining.is_empty() {
        let next = if let Some(first) = ready.iter().next().cloned() {
            ready.remove(&first);
            first
        } else {
            remaining
                .iter()
                .min_by_key(|n| (in_degree[n.as_str()], n.as_str()))
                .cloned()
                .expect("remaining is non-empty")
        };

        remaining.remove(&next);

        if let Some(callers) = graph.callers.get(&next) {
            for caller in callers {
                if caller != &next && remaining.contains(caller) {
                    if let Some(deg) = in_degree.get_mut(caller.as_str()) {
                        *deg = deg.saturating_sub(1);
                        if *deg == 0 {
                            ready.insert(caller.clone());
                        }
                    }
                }
            }
        }

        order.push(next);
    }

    order
}

fn record_edge(graph: &mut FnDepGraph, caller: &str, callee: &str) {
    graph
        .callees
        .entry(caller.to_string())
        .or_default()
        .insert(callee.to_string());
    graph
        .callers
        .entry(callee.to_string())
        .or_default()
        .insert(caller.to_string());
}

fn walk_fn(func: &FnDecl, known: &BTreeSet<&str>, graph: &mut FnDepGraph) {
    walk_stmts(&func.body, &func.name, known, graph);
}

fn walk_stmts(stmts: &[Stmt], caller: &str, known: &BTreeSet<&str>, graph: &mut FnDepGraph) {
    for stmt in stmts {
        walk_stmt(stmt, caller, known, graph);
    }
}

fn walk_stmt(stmt: &Stmt, caller: &str, known: &BTreeSet<&str>, graph: &mut FnDepGraph) {
    match stmt {
        Stmt::Let { value, .. }
        | Stmt::Assign { value, .. }
        | Stmt::FieldAssign { value, .. }
        | Stmt::Expr { expr: value, .. } => {
            walk_expr(value, caller, known, graph);
        }
        Stmt::IndexAssign { target, value, .. } => {
            walk_expr(target, caller, known, graph);
            walk_expr(value, caller, known, graph);
        }
        Stmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            walk_expr(cond, caller, known, graph);
            walk_stmts(then_body, caller, known, graph);
            walk_stmts(else_body, caller, known, graph);
        }
        Stmt::While {
            cond,
            invariants,
            body,
            ..
        } => {
            walk_expr(cond, caller, known, graph);
            for inv in invariants {
                walk_expr(inv, caller, known, graph);
            }
            walk_stmts(body, caller, known, graph);
        }
        Stmt::For {
            iter,
            invariants,
            body,
            ..
        } => {
            walk_expr(iter, caller, known, graph);
            for inv in invariants {
                walk_expr(inv, caller, known, graph);
            }
            walk_stmts(body, caller, known, graph);
        }
        Stmt::Match {
            scrutinee, arms, ..
        } => {
            walk_expr(scrutinee, caller, known, graph);
            for arm in arms {
                if let Some(guard) = &arm.guard {
                    walk_expr(guard, caller, known, graph);
                }
                walk_stmts(&arm.body, caller, known, graph);
            }
        }
        Stmt::Scope { body, .. } => {
            walk_stmts(body, caller, known, graph);
        }
        Stmt::Defer { body, .. } => {
            walk_stmt(body, caller, known, graph);
        }
        Stmt::Mock { handlers, body, .. } => {
            for handler in handlers {
                walk_expr(&handler.handler, caller, known, graph);
            }
            walk_stmts(body, caller, known, graph);
        }
        Stmt::Spawn { callee, args, .. } => {
            if known.contains(callee.as_str()) {
                record_edge(graph, caller, callee);
            }
            for arg in args {
                walk_expr(arg, caller, known, graph);
            }
        }
        Stmt::Return { value, .. } => {
            if let Some(expr) = value {
                walk_expr(expr, caller, known, graph);
            }
        }
        Stmt::Continue { .. } | Stmt::Break { .. } => {}
    }
}

fn walk_expr(expr: &Expr, caller: &str, known: &BTreeSet<&str>, graph: &mut FnDepGraph) {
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
                if let FStrPart::Expr(inner) = part {
                    walk_expr(inner, caller, known, graph);
                }
            }
        }
        ExprKind::Unary { expr: inner, .. }
        | ExprKind::Cast { expr: inner, .. }
        | ExprKind::OptSome(inner)
        | ExprKind::ResOk(inner)
        | ExprKind::ResErr(inner)
        | ExprKind::Try(inner)
        | ExprKind::Spawn(inner)
        | ExprKind::Await(inner) => {
            walk_expr(inner, caller, known, graph);
        }
        ExprKind::Binary { left, right, .. } => {
            walk_expr(left, caller, known, graph);
            walk_expr(right, caller, known, graph);
        }
        ExprKind::Call { callee, args } => {
            if known.contains(callee.as_str()) {
                record_edge(graph, caller, callee);
            }
            for arg in args {
                walk_expr(arg, caller, known, graph);
            }
        }
        ExprKind::StructLit { fields, .. } => {
            for (_, val) in fields {
                walk_expr(val, caller, known, graph);
            }
        }
        ExprKind::EnumLit { payload, .. } => {
            if let Some(inner) = payload {
                walk_expr(inner, caller, known, graph);
            }
        }
        ExprKind::FieldAccess { object, .. } => {
            walk_expr(object, caller, known, graph);
        }
        ExprKind::MethodCall { receiver, args, .. } => {
            walk_expr(receiver, caller, known, graph);
            for arg in args {
                walk_expr(arg, caller, known, graph);
            }
        }
        ExprKind::Index { object, index } => {
            walk_expr(object, caller, known, graph);
            walk_expr(index, caller, known, graph);
        }
        ExprKind::VecLit { elems, .. } => {
            for elem in elems {
                walk_expr(elem, caller, known, graph);
            }
        }
        ExprKind::Range { start, end, .. } => {
            walk_expr(start, caller, known, graph);
            walk_expr(end, caller, known, graph);
        }
        ExprKind::If {
            cond,
            then_expr,
            else_expr,
        } => {
            walk_expr(cond, caller, known, graph);
            walk_expr(then_expr, caller, known, graph);
            walk_expr(else_expr, caller, known, graph);
        }
        ExprKind::MatchExpr { scrutinee, arms } => {
            walk_expr(scrutinee, caller, known, graph);
            for arm in arms {
                if let Some(guard) = &arm.guard {
                    walk_expr(guard, caller, known, graph);
                }
                walk_expr(&arm.expr, caller, known, graph);
            }
        }
        ExprKind::Closure { body, .. } => {
            walk_stmts(body, caller, known, graph);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::{MatchArm, Pattern, Span, Type};
    use std::collections::HashMap;

    fn span() -> Span {
        Span::default()
    }

    fn call_expr(name: &str, args: Vec<Expr>) -> Expr {
        Expr {
            kind: ExprKind::Call {
                callee: name.to_string(),
                args,
            },
            span: span(),
        }
    }

    fn call_stmt(name: &str) -> Stmt {
        Stmt::Expr {
            expr: call_expr(name, vec![]),
            span: span(),
        }
    }

    fn make_fn(name: &str, body: Vec<Stmt>) -> FnDecl {
        FnDecl {
            is_pub: false,
            is_extern: false,
            is_c_abi: false,
            is_variadic: false,
            is_no_heap: false,
            is_async: false,
            link: None,
            link_name: None,
            export_name: None,
            routes: vec![],
            name: name.to_string(),
            type_params: vec![],
            type_param_bounds: vec![],
            required_trait_impls: vec![],
            params: vec![],
            ret_ty: Type::Unit,
            uses: vec![],
            pre: vec![],
            post: vec![],
            body,
            span: span(),
        }
    }

    fn make_module(functions: Vec<FnDecl>) -> Module {
        Module {
            name: "test".to_string(),
            consts: vec![],
            const_exports: BTreeMap::new(),
            const_pins: HashMap::new(),
            imports: vec![],
            opaque_types: vec![],
            validated_types: vec![],
            links: vec![],
            structs: vec![],
            enums: vec![],
            traits: vec![],
            impls: vec![],
            functions,
            module_order: vec![],
            fn_origins: BTreeMap::new(),
            module_imports: BTreeMap::new(),
        }
    }

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    fn pos(order: &[String], name: &str) -> usize {
        order
            .iter()
            .position(|n| n == name)
            .unwrap_or_else(|| panic!("{name} missing from topo order {order:?}"))
    }

    #[test]
    fn chain_propagation() {
        let module = make_module(vec![
            make_fn("helper", vec![]),
            make_fn("mid", vec![call_stmt("helper")]),
            make_fn("main", vec![call_stmt("mid")]),
        ]);

        let graph = build_fn_dep_graph(&module);

        assert_eq!(graph.callees["main"], set(&["mid"]));
        assert_eq!(graph.callees["mid"], set(&["helper"]));
        assert_eq!(graph.callees["helper"], set(&[]));
        assert_eq!(graph.callers["helper"], set(&["mid"]));
        assert_eq!(graph.callers["mid"], set(&["main"]));
        assert_eq!(graph.callers["main"], set(&[]));

        assert_eq!(
            dirty_closure(&graph, &["helper".to_string()]),
            set(&["helper", "mid", "main"])
        );
        assert_eq!(
            dirty_closure(&graph, &["mid".to_string()]),
            set(&["mid", "main"])
        );
        assert_eq!(dirty_closure(&graph, &["main".to_string()]), set(&["main"]));

        let order = topo_order(&graph);
        assert_eq!(order, vec!["helper", "mid", "main"]);
    }

    #[test]
    fn unrelated_function_stays_clean() {
        let module = make_module(vec![
            make_fn("helper", vec![]),
            make_fn("caller", vec![call_stmt("helper")]),
            make_fn("leaf_other", vec![]),
            make_fn("unrelated", vec![call_stmt("leaf_other")]),
            make_fn("isolated", vec![]),
        ]);

        let graph = build_fn_dep_graph(&module);
        let dirty = dirty_closure(&graph, &["helper".to_string()]);

        assert_eq!(dirty, set(&["helper", "caller"]));
        assert!(!dirty.contains("leaf_other"));
        assert!(!dirty.contains("unrelated"));
        assert!(!dirty.contains("isolated"));
    }

    #[test]
    fn diamond_graph() {
        let module = make_module(vec![
            make_fn("base", vec![]),
            make_fn("left", vec![call_stmt("base")]),
            make_fn("right", vec![call_stmt("base")]),
            make_fn("top", vec![call_stmt("left"), call_stmt("right")]),
        ]);

        let graph = build_fn_dep_graph(&module);

        assert_eq!(graph.callees["top"], set(&["left", "right"]));
        assert_eq!(graph.callers["base"], set(&["left", "right"]));

        assert_eq!(
            dirty_closure(&graph, &["base".to_string()]),
            set(&["base", "left", "right", "top"])
        );
        assert_eq!(
            dirty_closure(&graph, &["left".to_string()]),
            set(&["left", "top"])
        );

        let order = topo_order(&graph);
        assert_eq!(order.len(), 4);
        assert!(pos(&order, "base") < pos(&order, "left"));
        assert!(pos(&order, "base") < pos(&order, "right"));
        assert!(pos(&order, "left") < pos(&order, "top"));
        assert!(pos(&order, "right") < pos(&order, "top"));
    }

    #[test]
    fn cycle_safety() {
        let module = make_module(vec![
            make_fn("even", vec![call_stmt("odd")]),
            make_fn("odd", vec![call_stmt("even")]),
            make_fn("entry", vec![call_stmt("even")]),
            make_fn("self_rec", vec![call_stmt("self_rec")]),
            make_fn("standalone", vec![]),
        ]);

        let graph = build_fn_dep_graph(&module);

        let dirty = dirty_closure(&graph, &["odd".to_string()]);
        assert_eq!(dirty, set(&["odd", "even", "entry"]));
        assert!(!dirty.contains("self_rec"));
        assert!(!dirty.contains("standalone"));

        let order = topo_order(&graph);
        assert_eq!(order.len(), 5);
        assert_eq!(order.iter().cloned().collect::<BTreeSet<_>>(), set(&[
            "even",
            "odd",
            "entry",
            "self_rec",
            "standalone",
        ]));
        assert!(order.contains(&"even".to_string()));
        assert!(order.contains(&"odd".to_string()));
        assert!(order.contains(&"entry".to_string()));
        assert_eq!(order, topo_order(&graph));
    }

    #[test]
    fn nested_calls_and_unknown_targets() {
        let nested_fn = make_fn(
            "root",
            vec![
                Stmt::If {
                    cond: call_expr("cond_fn", vec![call_expr("external_unknown", vec![])]),
                    then_body: vec![Stmt::Match {
                        scrutinee: Expr {
                            kind: ExprKind::FStr(vec![FStrPart::Expr(call_expr(
                                "fmt_fn",
                                vec![],
                            ))]),
                            span: span(),
                        },
                        arms: vec![MatchArm {
                            pattern: Pattern::Wildcard,
                            guard: Some(call_expr("guard_fn", vec![])),
                            body: vec![Stmt::Expr {
                                expr: Expr {
                                    kind: ExprKind::Closure {
                                        params: vec![],
                                        ret_ty: Type::Unit,
                                        uses: vec![],
                                        body: vec![call_stmt("closure_fn")],
                                    },
                                    span: span(),
                                },
                                span: span(),
                            }],
                            span: span(),
                        }],
                        span: span(),
                    }],
                    else_body: vec![Stmt::Spawn {
                        callee: "spawned_fn".to_string(),
                        args: vec![call_expr("arg_fn", vec![])],
                        span: span(),
                    }],
                    span: span(),
                },
            ],
        );

        let module = make_module(vec![
            nested_fn,
            make_fn("cond_fn", vec![]),
            make_fn("fmt_fn", vec![]),
            make_fn("guard_fn", vec![]),
            make_fn("closure_fn", vec![]),
            make_fn("spawned_fn", vec![]),
            make_fn("arg_fn", vec![]),
        ]);

        let graph = build_fn_dep_graph(&module);

        assert_eq!(
            graph.callees["root"],
            set(&[
                "cond_fn",
                "fmt_fn",
                "guard_fn",
                "closure_fn",
                "spawned_fn",
                "arg_fn",
            ])
        );
        assert!(!graph.callers.contains_key("external_unknown"));
    }

    #[test]
    fn empty_module() {
        let module = make_module(vec![]);
        let graph = build_fn_dep_graph(&module);

        assert!(graph.callees.is_empty());
        assert!(graph.callers.is_empty());
        assert!(topo_order(&graph).is_empty());
        assert_eq!(dirty_closure(&graph, &[]), set(&[]));
    }
}
