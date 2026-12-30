//! Loop versioning: check once before a loop instead of on every iteration.
//!
//! Most checks inside a counted loop cannot be proved safe at compile time,
//! because nothing is known about the length of a vector or the size of a
//! parameter. They can be tested cheaply when the loop is about to start. For an
//! innermost loop over scalars this module works out such a test and what it
//! buys. Codegen then emits the loop twice: without the covered checks when the
//! test holds, and unchanged when it does not. A program that would trap still
//! traps in the same iteration with the same message, since the unchanged loop
//! runs in that case.
//!
//! Only loops whose every expression is a scalar are considered. Nothing in them
//! can resize, share or replace a vector, which is what lets one check at the
//! start stand for all iterations.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use crate::ast::{BinOp, Expr, ExprKind, Span, Stmt, Type};
use crate::range_opt::{analyze_loop, Interval, RangeEnv, RangePlan};

/// Magnitude tested for the integers a loop reads but never changes. A product of
/// two such values still fits in an `i64`.
pub const SMALL: i64 = 1 << 31;

/// Shorter loops cost less than the test in front of them.
const MIN_CONST_TRIPS: i64 = 16;

/// Keeps the second copy of a loop from bloating the output.
const MAX_NODES: usize = 400;

/// How an index depends on the loop counter `i`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum IndexForm {
    /// `v[i]`
    Counter,
    /// `v[base + i]`, where the loop never changes `base`
    Offset(String),
}

#[derive(Debug, Clone)]
pub struct GuardedVec {
    /// The vector, as written in the loop.
    pub expr: Expr,
    pub forms: BTreeSet<IndexForm>,
    /// Whether the loop writes to it, so that it must own its buffer first.
    pub written: bool,
}

#[derive(Debug, Clone)]
pub struct LoopGuard {
    pub counter: String,
    /// First value of the counter; must not be negative.
    pub start: Expr,
    /// The counter stays below this.
    pub bound: Expr,
    pub vecs: BTreeMap<String, GuardedVec>,
    /// Loop constants that must lie within `-SMALL..=SMALL`.
    pub small: Vec<Expr>,
    /// `base` of each `IndexForm::Offset`.
    pub offsets: BTreeMap<String, Expr>,
    /// Arithmetic that cannot overflow once the test has passed.
    pub plan: RangePlan,
}

impl LoopGuard {
    /// The form of `v[index]` when the test covers it.
    pub fn covered(&self, object: &Expr, index: &Expr) -> Option<(&str, IndexForm)> {
        let ExprKind::Ident(name) = &object.kind else {
            return None;
        };
        let (name, vec) = self.vecs.get_key_value(name)?;
        let form = index_form(index, &self.counter)?;
        vec.forms.contains(&form).then_some((name.as_str(), form))
    }
}

fn index_form(index: &Expr, counter: &str) -> Option<IndexForm> {
    match &index.kind {
        ExprKind::Ident(n) if n == counter => Some(IndexForm::Counter),
        ExprKind::Binary {
            op: BinOp::Add,
            left,
            right,
        } => match (&left.kind, &right.kind) {
            (ExprKind::Ident(a), ExprKind::Ident(b)) if b == counter && a != counter => {
                Some(IndexForm::Offset(a.clone()))
            }
            (ExprKind::Ident(a), ExprKind::Ident(b)) if a == counter && b != counter => {
                Some(IndexForm::Offset(b.clone()))
            }
            _ => None,
        },
        _ => None,
    }
}

fn is_scalar(ty: &Type) -> bool {
    matches!(
        ty,
        Type::I64 | Type::U8 | Type::U32 | Type::U64 | Type::F32 | Type::F64 | Type::Bool
    )
}

struct VecUse {
    expr: Expr,
    forms: BTreeSet<IndexForm>,
    written: bool,
    /// A covered write that runs in every iteration.
    always_written: bool,
}

struct Scan<'a> {
    type_of: &'a dyn Fn(Span) -> Option<Type>,
    counter: &'a str,
    /// Names bound inside the loop and still in scope.
    visible: Vec<String>,
    /// Every name bound inside the loop.
    bound: HashSet<String>,
    /// Scalars that belong to the code around the loop.
    outer: BTreeMap<String, Expr>,
    assigned: HashSet<String>,
    vecs: BTreeMap<String, VecUse>,
    /// The additions inside covered indices, which need no overflow check either.
    offset_adds: HashSet<Span>,
    exits_early: bool,
    nodes: usize,
}

impl Scan<'_> {
    fn scalar(&self, e: &Expr) -> Option<()> {
        is_scalar(&(self.type_of)(e.span)?).then_some(())
    }

    /// Resolves a name to the binding outside the loop. `None` rejects the loop:
    /// facts are kept by name, so one name must not mean two variables.
    fn use_outer(&self, name: &str) -> Option<bool> {
        if self.visible.iter().any(|v| v == name) {
            return Some(false);
        }
        (!self.bound.contains(name)).then_some(true)
    }

    fn expr(&mut self, e: &Expr) -> Option<()> {
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return None;
        }
        match &e.kind {
            ExprKind::Int(_) | ExprKind::UInt(_) | ExprKind::Float(_) | ExprKind::Bool(_) => Some(()),
            ExprKind::Ident(name) => {
                self.scalar(e)?;
                if self.use_outer(name)? {
                    self.outer.entry(name.clone()).or_insert_with(|| e.clone());
                }
                Some(())
            }
            ExprKind::Unary { expr, .. } => self.expr(expr),
            ExprKind::Cast { expr, target_ty } => {
                is_scalar(target_ty).then_some(())?;
                self.expr(expr)
            }
            ExprKind::Binary { left, right, .. } => {
                self.expr(left)?;
                self.expr(right)
            }
            ExprKind::If {
                cond,
                then_expr,
                else_expr,
            } => {
                self.expr(cond)?;
                self.expr(then_expr)?;
                self.expr(else_expr)
            }
            // Arguments are scalars, so the callee cannot reach a vector of this function.
            ExprKind::Call { args, .. } => {
                match (self.type_of)(e.span)? {
                    Type::Unit => {}
                    ty => is_scalar(&ty).then_some(())?,
                }
                args.iter().try_for_each(|a| self.expr(a))
            }
            ExprKind::Index { object, index } => self.index(e, object, index, false, false),
            _ => None,
        }
    }

    fn index(
        &mut self,
        whole: &Expr,
        object: &Expr,
        index: &Expr,
        written: bool,
        always: bool,
    ) -> Option<()> {
        let ExprKind::Ident(name) = &object.kind else {
            return None;
        };
        self.scalar(whole)?;
        match (self.type_of)(object.span)? {
            Type::Vec(elem) => is_scalar(&elem).then_some(())?,
            _ => return None,
        }
        // A vector bound inside the loop would not be a scalar expression.
        self.use_outer(name)?.then_some(())?;
        self.expr(index)?;
        let form = index_form(index, self.counter);
        if matches!(form, Some(IndexForm::Offset(_))) {
            self.offset_adds.insert(index.span);
        }
        let entry = self.vecs.entry(name.clone()).or_insert_with(|| VecUse {
            expr: object.clone(),
            forms: BTreeSet::new(),
            written: false,
            always_written: false,
        });
        entry.written |= written;
        entry.always_written |= written && always && form.is_some();
        entry.forms.extend(form);
        Some(())
    }

    fn block(&mut self, stmts: &[Stmt], top: bool) -> Option<()> {
        let mark = self.visible.len();
        for s in stmts {
            self.stmt(s, top)?;
        }
        self.visible.truncate(mark);
        Some(())
    }

    fn stmt(&mut self, s: &Stmt, top: bool) -> Option<()> {
        match s {
            Stmt::Let { name, value, .. } => {
                self.scalar(value)?;
                self.expr(value)?;
                if self.outer.contains_key(name)
                    || self.assigned.contains(name)
                    || self.vecs.contains_key(name)
                    || name == self.counter
                    || !self.bound.insert(name.clone())
                {
                    return None;
                }
                self.visible.push(name.clone());
                Some(())
            }
            Stmt::Assign { name, value, .. } => {
                self.scalar(value)?;
                self.expr(value)?;
                if self.use_outer(name)? {
                    self.assigned.insert(name.clone());
                }
                Some(())
            }
            Stmt::IndexAssign { target, value, .. } => {
                self.scalar(value)?;
                self.expr(value)?;
                match &target.kind {
                    ExprKind::Index { object, index } => {
                        self.index(target, object, index, true, top)
                    }
                    _ => None,
                }
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                self.expr(cond)?;
                self.block(then_body, false)?;
                self.block(else_body, false)
            }
            Stmt::Expr { expr, .. } => self.expr(expr),
            Stmt::Break { .. } | Stmt::Continue { .. } => {
                self.exits_early = true;
                Some(())
            }
            _ => None,
        }
    }
}

/// `i = i + c` with a positive constant `c`.
fn is_step(s: &Stmt, counter: &str) -> bool {
    let Stmt::Assign { name, value, .. } = s else {
        return false;
    };
    let ExprKind::Binary {
        op: BinOp::Add,
        left,
        right,
    } = &value.kind
    else {
        return false;
    };
    name == counter
        && matches!(&left.kind, ExprKind::Ident(n) if n == counter)
        && matches!(right.kind, ExprKind::Int(c) if c > 0)
}

/// Works out the test for `stmt`, or `None` when it would not pay off. `base`
/// holds what is already proved without it.
pub fn plan_loop(
    stmt: &Stmt,
    type_of: &dyn Fn(Span) -> Option<Type>,
    base: &RangePlan,
) -> Option<LoopGuard> {
    // The counter must be below `bound` wherever the body reads it: a `while` may
    // only advance it in its last statement, and `for` never lets the body do so.
    let (counter, start, bound, body) = match stmt {
        Stmt::While { cond, body, .. } => {
            let ExprKind::Binary {
                op: BinOp::Lt,
                left,
                right,
            } = &cond.kind
            else {
                return None;
            };
            let ExprKind::Ident(counter) = &left.kind else {
                return None;
            };
            let (last, rest) = body.split_last()?;
            is_step(last, counter).then_some(())?;
            (counter, left.as_ref(), right.as_ref(), rest)
        }
        Stmt::For {
            var,
            val_var: None,
            iter,
            body,
            ..
        } => {
            let ExprKind::Range {
                start,
                end,
                inclusive: false,
            } = &iter.kind
            else {
                return None;
            };
            (var, start.as_ref(), end.as_ref(), body.as_slice())
        }
        _ => return None,
    };
    for e in [start, bound] {
        matches!(type_of(e.span)?, Type::I64).then_some(())?;
    }
    match (&start.kind, &bound.kind) {
        (ExprKind::Int(a), ExprKind::Int(b)) if b.saturating_sub(*a) < MIN_CONST_TRIPS => return None,
        (_, ExprKind::Int(b)) if *b < MIN_CONST_TRIPS => return None,
        (ExprKind::Int(a), _) if *a < 0 => return None,
        (ExprKind::Int(_) | ExprKind::Ident(_), ExprKind::Int(_) | ExprKind::Ident(_)) => {}
        _ => return None,
    }

    let mut scan = Scan {
        type_of,
        counter,
        visible: Vec::new(),
        bound: HashSet::new(),
        outer: BTreeMap::new(),
        assigned: HashSet::new(),
        vecs: BTreeMap::new(),
        offset_adds: HashSet::new(),
        exits_early: false,
        nodes: 0,
    };
    scan.block(body, true)?;
    if scan.assigned.contains(counter) || scan.bound.contains(counter) {
        return None;
    }
    // In a `for`, `start` and `bound` may name something the counter shadows.
    let is_for = matches!(stmt, Stmt::For { .. });
    let outer_ends = [(start, is_for), (bound, true)];
    for (e, check_counter) in outer_ends {
        if let ExprKind::Ident(n) = &e.kind {
            if scan.bound.contains(n)
                || scan.assigned.contains(n)
                || scan.vecs.contains_key(n)
                || (check_counter && n == counter)
            {
                return None;
            }
        }
    }

    let is_const = |n: &str| n != counter && !scan.assigned.contains(n);
    let mut vecs = BTreeMap::new();
    let mut offsets = BTreeMap::new();
    for (name, v) in &scan.vecs {
        // A vector is made unique ahead of time only if the loop would do it
        // anyway. Otherwise a write may replace its buffer half way through.
        if v.written && (!v.always_written || scan.exits_early) {
            continue;
        }
        let forms: BTreeSet<IndexForm> = v
            .forms
            .iter()
            .filter(|f| match f {
                IndexForm::Counter => true,
                IndexForm::Offset(base) => {
                    is_const(base)
                        && scan
                            .outer
                            .get(base)
                            .is_some_and(|e| matches!(type_of(e.span), Some(Type::I64)))
                }
            })
            .cloned()
            .collect();
        if forms.is_empty() {
            continue;
        }
        for f in &forms {
            if let IndexForm::Offset(base) = f {
                offsets.insert(base.clone(), scan.outer[base].clone());
            }
        }
        vecs.insert(
            name.clone(),
            GuardedVec {
                expr: v.expr.clone(),
                forms,
                written: v.written,
            },
        );
    }

    let mut outer = scan.outer.clone();
    if let ExprKind::Ident(n) = &bound.kind {
        outer.insert(n.clone(), bound.clone());
    }
    let candidates: Vec<&String> = outer
        .iter()
        .filter(|(n, e)| is_const(n) && matches!(type_of(e.span), Some(Type::I64)))
        .map(|(n, _)| n)
        .collect();
    let analyze = |small: &[&String]| -> (RangePlan, usize) {
        let mut env = RangeEnv::new();
        for name in outer.keys().chain(&scan.assigned) {
            env.insert(name.clone(), Interval::TOP);
        }
        for name in small {
            env.insert((*name).clone(), Interval::new(-SMALL, SMALL));
        }
        if let ExprKind::Ident(n) = &start.kind {
            let hi = match &bound.kind {
                ExprKind::Int(b) => *b,
                ExprKind::Ident(b) => env[b].hi,
                _ => i64::MAX,
            };
            env.insert(n.clone(), Interval::new(0, hi));
        }
        let plan = analyze_loop(stmt, env);
        let gain = plan
            .elided_overflow_spans()
            .filter(|s| !base.can_elide_overflow(**s) && !scan.offset_adds.contains(s))
            .count();
        (plan, gain)
    };
    // Test no more values than needed: a loop constant that is large for good
    // reason, such as a hash, must not push the loop onto the slow path.
    let mut small = candidates;
    let (mut plan, gain) = analyze(&small);
    if gain == 0 {
        small.clear();
        plan = analyze(&small).0;
    }
    let mut i = 0;
    while i < small.len() {
        let mut fewer = small.clone();
        fewer.remove(i);
        let (p, g) = analyze(&fewer);
        if g == gain {
            small = fewer;
            plan = p;
        } else {
            i += 1;
        }
    }
    if vecs.is_empty() && gain == 0 {
        return None;
    }
    Some(LoopGuard {
        counter: counter.clone(),
        start: start.clone(),
        bound: bound.clone(),
        small: small.iter().map(|n| outer[*n].clone()).collect(),
        vecs,
        offsets,
        plan,
    })
}
