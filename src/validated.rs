//! Zero-dependency Static Interval Lattice, Modulo Solver, Float Domain Analyzer,
//! and Strict ISO C99 Check-Expression Emitter for Nomancry (`nc`) Validated Types.

use crate::ast::{BinOp, Expr, ExprKind, Type, UnaryOp, ValidatedTypeDecl};

/// Supported integer base types in NC's type system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IntBase {
    I64,
    U8,
    U32,
    U64,
}

impl IntBase {
    pub fn from_ast_type(ty: &Type) -> Option<Self> {
        match ty {
            Type::I64 => Some(IntBase::I64),
            Type::U8 => Some(IntBase::U8),
            Type::U32 => Some(IntBase::U32),
            Type::U64 => Some(IntBase::U64),
            _ => None,
        }
    }

    pub const fn min(self) -> i128 {
        match self {
            IntBase::I64 => i64::MIN as i128,
            IntBase::U8 | IntBase::U32 | IntBase::U64 => 0,
        }
    }

    pub const fn max(self) -> i128 {
        match self {
            IntBase::I64 => i64::MAX as i128,
            IntBase::U8 => u8::MAX as i128,
            IntBase::U32 => u32::MAX as i128,
            IntBase::U64 => u64::MAX as i128,
        }
    }

    pub const fn domain_interval(self) -> Interval {
        Interval {
            lo: self.min(),
            hi: self.max(),
        }
    }

    pub const fn contains(self, v: i128) -> bool {
        v >= self.min() && v <= self.max()
    }

    pub const fn name(self) -> &'static str {
        match self {
            IntBase::I64 => "i64",
            IntBase::U8 => "u8",
            IntBase::U32 => "u32",
            IntBase::U64 => "u64",
        }
    }

    pub fn format_c99_literal(self, v: i128) -> String {
        match self {
            IntBase::I64 => {
                if v == i64::MIN as i128 {
                    "(-9223372036854775807LL - 1LL)".to_string()
                } else {
                    format!("{}LL", v)
                }
            }
            IntBase::U8 | IntBase::U32 => format!("{}U", v),
            IntBase::U64 => format!("{}ULL", v),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl CmpOp {
    pub fn from_binop(op: BinOp) -> Option<Self> {
        match op {
            BinOp::Eq => Some(CmpOp::Eq),
            BinOp::Ne => Some(CmpOp::Ne),
            BinOp::Lt => Some(CmpOp::Lt),
            BinOp::Le => Some(CmpOp::Le),
            BinOp::Gt => Some(CmpOp::Gt),
            BinOp::Ge => Some(CmpOp::Ge),
            _ => None,
        }
    }

    pub const fn eval_int(self, lhs: i128, rhs: i128) -> bool {
        match self {
            CmpOp::Eq => lhs == rhs,
            CmpOp::Ne => lhs != rhs,
            CmpOp::Lt => lhs < rhs,
            CmpOp::Le => lhs <= rhs,
            CmpOp::Gt => lhs > rhs,
            CmpOp::Ge => lhs >= rhs,
        }
    }

    pub const fn negate(self) -> Self {
        match self {
            CmpOp::Eq => CmpOp::Ne,
            CmpOp::Ne => CmpOp::Eq,
            CmpOp::Lt => CmpOp::Ge,
            CmpOp::Le => CmpOp::Gt,
            CmpOp::Gt => CmpOp::Le,
            CmpOp::Ge => CmpOp::Lt,
        }
    }

    pub const fn c99_op(self) -> &'static str {
        match self {
            CmpOp::Eq => "==",
            CmpOp::Ne => "!=",
            CmpOp::Lt => "<",
            CmpOp::Le => "<=",
            CmpOp::Gt => ">",
            CmpOp::Ge => ">=",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedError {
    pub code: &'static str,
    pub message: String,
}

impl ValidatedError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

pub const MAX_MODULO_DIVISOR: i128 = 65_536;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntPredicate {
    Cmp(CmpOp, i128),
    ModCmp {
        divisor: i128,
        op: CmpOp,
        remainder: i128,
    },
    And(Box<IntPredicate>, Box<IntPredicate>),
    Or(Box<IntPredicate>, Box<IntPredicate>),
    Not(Box<IntPredicate>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Interval {
    pub lo: i128,
    pub hi: i128,
}

impl Interval {
    pub fn to_c99_expr(self, base: IntBase, var: &str) -> String {
        let lo_is_min = self.lo <= base.min();
        let hi_is_max = self.hi >= base.max();
        if lo_is_min && hi_is_max {
            return "true".to_string();
        }
        if self.lo == self.hi {
            return format!("({} == {})", var, base.format_c99_literal(self.lo));
        }
        match (lo_is_min, hi_is_max) {
            (true, false) => format!("({} <= {})", var, base.format_c99_literal(self.hi)),
            (false, true) => format!("({} >= {})", var, base.format_c99_literal(self.lo)),
            (false, false) => format!(
                "(({} >= {}) && ({} <= {}))",
                var,
                base.format_c99_literal(self.lo),
                var,
                base.format_c99_literal(self.hi)
            ),
            (true, true) => "true".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntervalSet {
    pub ranges: Vec<Interval>,
}

impl IntervalSet {
    pub fn empty() -> Self {
        Self { ranges: Vec::new() }
    }

    pub fn full(base: IntBase) -> Self {
        Self {
            ranges: vec![base.domain_interval()],
        }
    }

    pub fn single(interval: Interval) -> Self {
        Self {
            ranges: vec![interval],
        }
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    pub fn is_full(&self, base: IntBase) -> bool {
        self.ranges.len() == 1 && self.ranges[0] == base.domain_interval()
    }

    pub fn contains(&self, v: i128) -> bool {
        self.ranges
            .binary_search_by(|r| {
                if v < r.lo {
                    std::cmp::Ordering::Greater
                } else if v > r.hi {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .is_ok()
    }

    pub fn global_bounds(&self) -> Option<(i128, i128)> {
        Some((self.ranges.first()?.lo, self.ranges.last()?.hi))
    }

    pub fn to_c99_expr(&self, base: IntBase, var: &str) -> String {
        if self.ranges.is_empty() {
            return "false".to_string();
        }
        if self.is_full(base) {
            return "true".to_string();
        }
        if self.ranges.len() == 1 {
            return self.ranges[0].to_c99_expr(base, var);
        }
        let parts: Vec<String> = self
            .ranges
            .iter()
            .map(|r| r.to_c99_expr(base, var))
            .collect();
        format!("({})", parts.join(" || "))
    }

    pub fn from_cmp(base: IntBase, op: CmpOp, c: i128) -> Self {
        let min = base.min();
        let max = base.max();
        match op {
            CmpOp::Eq => {
                if c >= min && c <= max {
                    Self::single(Interval { lo: c, hi: c })
                } else {
                    Self::empty()
                }
            }
            CmpOp::Ne => {
                let mut out = Vec::with_capacity(2);
                if c > min {
                    out.push(Interval {
                        lo: min,
                        hi: (c - 1).min(max),
                    });
                }
                if c < max {
                    out.push(Interval {
                        lo: (c + 1).max(min),
                        hi: max,
                    });
                }
                Self::normalize(out)
            }
            CmpOp::Lt => {
                if c <= min {
                    Self::empty()
                } else {
                    Self::single(Interval {
                        lo: min,
                        hi: (c - 1).min(max),
                    })
                }
            }
            CmpOp::Le => {
                if c < min {
                    Self::empty()
                } else {
                    Self::single(Interval {
                        lo: min,
                        hi: c.min(max),
                    })
                }
            }
            CmpOp::Gt => {
                if c >= max {
                    Self::empty()
                } else {
                    Self::single(Interval {
                        lo: (c + 1).max(min),
                        hi: max,
                    })
                }
            }
            CmpOp::Ge => {
                if c > max {
                    Self::empty()
                } else {
                    Self::single(Interval {
                        lo: c.max(min),
                        hi: max,
                    })
                }
            }
        }
    }

    pub fn union(&self, other: &Self) -> Self {
        let mut combined = Vec::with_capacity(self.ranges.len() + other.ranges.len());
        combined.extend_from_slice(&self.ranges);
        combined.extend_from_slice(&other.ranges);
        Self::normalize(combined)
    }

    pub fn intersect(&self, other: &Self) -> Self {
        let mut out = Vec::new();
        let (mut i, mut j) = (0, 0);
        while i < self.ranges.len() && j < other.ranges.len() {
            let a = self.ranges[i];
            let b = other.ranges[j];
            let lo = a.lo.max(b.lo);
            let hi = a.hi.min(b.hi);
            if lo <= hi {
                out.push(Interval { lo, hi });
            }
            if a.hi < b.hi {
                i += 1;
            } else {
                j += 1;
            }
        }
        Self { ranges: out }
    }

    pub fn complement(&self, base: IntBase) -> Self {
        let min = base.min();
        let max = base.max();
        if self.ranges.is_empty() {
            return Self::full(base);
        }
        let mut out = Vec::new();
        let mut cursor = min;
        for r in &self.ranges {
            if r.lo > cursor {
                out.push(Interval {
                    lo: cursor,
                    hi: r.lo - 1,
                });
            }
            if r.hi == max {
                return Self { ranges: out };
            }
            cursor = r.hi + 1;
        }
        if cursor <= max {
            out.push(Interval {
                lo: cursor,
                hi: max,
            });
        }
        Self { ranges: out }
    }

    pub fn is_subset_of(&self, other: &Self) -> bool {
        let mut j = 0;
        for a in &self.ranges {
            while j < other.ranges.len() && other.ranges[j].hi < a.lo {
                j += 1;
            }
            if j >= other.ranges.len() {
                return false;
            }
            let b = other.ranges[j];
            if a.lo < b.lo || a.hi > b.hi {
                return false;
            }
        }
        true
    }

    fn normalize(mut items: Vec<Interval>) -> Self {
        if items.is_empty() {
            return Self::empty();
        }
        items.sort_by_key(|r| (r.lo, r.hi));
        let mut out: Vec<Interval> = Vec::with_capacity(items.len());
        for cur in items {
            if let Some(last) = out.last_mut() {
                if cur.lo <= last.hi || (last.hi < i128::MAX && cur.lo == last.hi + 1) {
                    if cur.hi > last.hi {
                        last.hi = cur.hi;
                    }
                    continue;
                }
            }
            out.push(cur);
        }
        Self { ranges: out }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModAtom {
    pub divisor: i128,
    pub op: CmpOp,
    pub remainder: i128,
}

impl ModAtom {
    pub const fn eval(self, v: i128) -> bool {
        self.op.eval_int(v % self.divisor, self.remainder)
    }

    pub const fn negate(self) -> Self {
        Self {
            divisor: self.divisor,
            op: self.op.negate(),
            remainder: self.remainder,
        }
    }

    pub fn to_c99_expr(self, base: IntBase, var: &str) -> String {
        format!(
            "(({} % {}) {} {})",
            var,
            base.format_c99_literal(self.divisor),
            self.op.c99_op(),
            base.format_c99_literal(self.remainder)
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conjunction {
    pub intervals: IntervalSet,
    pub mods: Vec<ModAtom>,
}

impl Conjunction {
    fn contains(&self, v: i128) -> bool {
        self.intervals.contains(v) && self.mods.iter().all(|m| m.eval(v))
    }

    fn is_satisfiable(&self) -> bool {
        if self.intervals.is_empty() {
            return false;
        }
        if self.mods.is_empty() {
            return true;
        }
        let period = lcm_divisors(&self.mods);
        for r in &self.intervals.ranges {
            if r.hi < 0 || r.lo >= 0 {
                if range_has_mod_solution(r.lo, r.hi, &self.mods, period) {
                    return true;
                }
            } else if range_has_mod_solution(r.lo, -1, &self.mods, period)
                || range_has_mod_solution(0, r.hi, &self.mods, period)
            {
                return true;
            }
        }
        false
    }

    fn to_c99_expr(&self, base: IntBase, var: &str) -> String {
        let mut parts = Vec::new();
        if !self.intervals.is_full(base) {
            parts.push(self.intervals.to_c99_expr(base, var));
        }
        for m in &self.mods {
            parts.push(m.to_c99_expr(base, var));
        }
        if parts.is_empty() {
            "true".to_string()
        } else if parts.len() == 1 {
            parts.pop().unwrap()
        } else {
            format!("({})", parts.join(" && "))
        }
    }
}

fn gcd(mut a: i128, mut b: i128) -> i128 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a.abs()
}

fn lcm_divisors(mods: &[ModAtom]) -> Option<i128> {
    let mut acc: i128 = 1;
    for m in mods {
        let g = gcd(acc, m.divisor);
        acc = (acc / g).checked_mul(m.divisor)?;
        if acc > 1_000_000 {
            return None;
        }
    }
    Some(acc)
}

fn range_has_mod_solution(lo: i128, hi: i128, mods: &[ModAtom], period: Option<i128>) -> bool {
    if lo > hi {
        return false;
    }
    let span_minus_one = hi - lo;
    let limit = match period {
        Some(p) => span_minus_one.min(p - 1),
        None => span_minus_one.min(1_000_000),
    };
    let mut offset = 0;
    while offset <= limit {
        if mods.iter().all(|m| m.eval(lo + offset)) {
            return true;
        }
        offset += 1;
    }
    false
}

#[derive(Debug, Clone)]
pub struct AnalyzedIntDomain {
    pub base: IntBase,
    pub clauses: Vec<Conjunction>,
    pub outer_intervals: IntervalSet,
    pub is_tautology: bool,
}

impl AnalyzedIntDomain {
    pub fn analyze(base: IntBase, pred: &IntPredicate) -> Result<Self, ValidatedError> {
        validate_int_pred(base, pred)?;
        let clauses: Vec<Conjunction> = lower_int_dnf(base, pred)
            .into_iter()
            .filter(|c| c.is_satisfiable())
            .collect();
        if clauses.is_empty() {
            return Err(ValidatedError::new(
                "E4102_UNSATISFIABLE_PREDICATE",
                format!(
                    "unsatisfiable predicate on `{}`: no value can satisfy this `where` clause",
                    base.name()
                ),
            ));
        }
        let mut outer = IntervalSet::empty();
        for c in &clauses {
            outer = outer.union(&c.intervals);
        }
        let neg = IntPredicate::Not(Box::new(pred.clone()));
        let is_tautology = !lower_int_dnf(base, &neg).iter().any(|c| c.is_satisfiable());
        Ok(Self {
            base,
            clauses,
            outer_intervals: outer,
            is_tautology,
        })
    }

    pub fn contains(&self, v: i128) -> bool {
        self.base.contains(v) && self.clauses.iter().any(|c| c.contains(v))
    }

    pub fn check_literal(&self, v: i128) -> Result<(), ValidatedError> {
        if self.contains(v) {
            Ok(())
        } else {
            let hint = match self.outer_intervals.global_bounds() {
                Some((lo, hi)) => format!("valid bounds within {}..={}", lo, hi),
                None => "empty domain".to_string(),
            };
            Err(ValidatedError::new(
                "E4101_VALIDATED_LITERAL",
                format!("compile-time literal `{}` violates `where` constraint ({})", v, hint),
            ))
        }
    }

    pub fn is_subset_of(&self, target: &Self) -> bool {
        let self_has_mod = self.clauses.iter().any(|c| !c.mods.is_empty());
        let target_has_mod = target.clauses.iter().any(|c| !c.mods.is_empty());
        if !self_has_mod && !target_has_mod {
            return self.outer_intervals.is_subset_of(&target.outer_intervals);
        }
        if !self.outer_intervals.is_subset_of(&target.outer_intervals) {
            return false;
        }
        let neg_target = negate_dnf(self.base, &target.clauses);
        let diff = intersect_dnf(&self.clauses, &neg_target);
        !diff.iter().any(|c| c.is_satisfiable())
    }

    pub fn to_c99_check_expr(&self, var: &str) -> String {
        if self.is_tautology {
            return format!("((void){}, true)", var);
        }
        let has_mod = self.clauses.iter().any(|c| !c.mods.is_empty());
        if !has_mod {
            return self.outer_intervals.to_c99_expr(self.base, var);
        }
        let parts: Vec<String> = self
            .clauses
            .iter()
            .map(|c| c.to_c99_expr(self.base, var))
            .collect();
        if parts.len() == 1 {
            parts.into_iter().next().unwrap()
        } else {
            format!("({})", parts.join(" || "))
        }
    }
}

fn validate_int_pred(base: IntBase, pred: &IntPredicate) -> Result<(), ValidatedError> {
    match pred {
        IntPredicate::Cmp(_, c) => {
            if !base.contains(*c) {
                return Err(ValidatedError::new(
                    "E4106_INVALID_PREDICATE",
                    format!(
                        "literal `{}` is outside the range of `{}` ({}..={})",
                        c,
                        base.name(),
                        base.min(),
                        base.max()
                    ),
                ));
            }
            Ok(())
        }
        IntPredicate::ModCmp {
            divisor,
            remainder,
            ..
        } => {
            if *divisor <= 0 || *divisor > MAX_MODULO_DIVISOR {
                return Err(ValidatedError::new(
                    "E4106_INVALID_PREDICATE",
                    format!("modulo divisor `{}` must be in 1..={}", divisor, MAX_MODULO_DIVISOR),
                ));
            }
            if remainder.abs() >= *divisor {
                return Err(ValidatedError::new(
                    "E4106_INVALID_PREDICATE",
                    format!(
                        "modulo remainder `{}` is out of bounds for divisor `{}`",
                        remainder, divisor
                    ),
                ));
            }
            Ok(())
        }
        IntPredicate::And(a, b) | IntPredicate::Or(a, b) => {
            validate_int_pred(base, a)?;
            validate_int_pred(base, b)
        }
        IntPredicate::Not(a) => validate_int_pred(base, a),
    }
}

fn lower_int_dnf(base: IntBase, pred: &IntPredicate) -> Vec<Conjunction> {
    match pred {
        IntPredicate::Cmp(op, c) => vec![Conjunction {
            intervals: IntervalSet::from_cmp(base, *op, *c),
            mods: Vec::new(),
        }],
        IntPredicate::ModCmp {
            divisor,
            op,
            remainder,
        } => vec![Conjunction {
            intervals: IntervalSet::full(base),
            mods: vec![ModAtom {
                divisor: *divisor,
                op: *op,
                remainder: *remainder,
            }],
        }],
        IntPredicate::And(a, b) => intersect_dnf(&lower_int_dnf(base, a), &lower_int_dnf(base, b)),
        IntPredicate::Or(a, b) => {
            let mut da = lower_int_dnf(base, a);
            da.extend(lower_int_dnf(base, b));
            da
        }
        IntPredicate::Not(inner) => match inner.as_ref() {
            IntPredicate::Cmp(op, c) => vec![Conjunction {
                intervals: IntervalSet::from_cmp(base, op.negate(), *c),
                mods: Vec::new(),
            }],
            IntPredicate::ModCmp {
                divisor,
                op,
                remainder,
            } => vec![Conjunction {
                intervals: IntervalSet::full(base),
                mods: vec![ModAtom {
                    divisor: *divisor,
                    op: op.negate(),
                    remainder: *remainder,
                }],
            }],
            IntPredicate::Not(x) => lower_int_dnf(base, x),
            IntPredicate::And(a, b) => lower_int_dnf(
                base,
                &IntPredicate::Or(
                    Box::new(IntPredicate::Not(a.clone())),
                    Box::new(IntPredicate::Not(b.clone())),
                ),
            ),
            IntPredicate::Or(a, b) => lower_int_dnf(
                base,
                &IntPredicate::And(
                    Box::new(IntPredicate::Not(a.clone())),
                    Box::new(IntPredicate::Not(b.clone())),
                ),
            ),
        },
    }
}

fn intersect_dnf(a: &[Conjunction], b: &[Conjunction]) -> Vec<Conjunction> {
    let mut out = Vec::new();
    for ca in a {
        for cb in b {
            let iv = ca.intervals.intersect(&cb.intervals);
            if iv.is_empty() {
                continue;
            }
            let mut mods = Vec::with_capacity(ca.mods.len() + cb.mods.len());
            mods.extend_from_slice(&ca.mods);
            mods.extend_from_slice(&cb.mods);
            out.push(Conjunction {
                intervals: iv,
                mods,
            });
        }
    }
    out
}

fn negate_dnf(base: IntBase, clauses: &[Conjunction]) -> Vec<Conjunction> {
    let mut acc = vec![Conjunction {
        intervals: IntervalSet::full(base),
        mods: Vec::new(),
    }];
    for c in clauses {
        let mut neg_c = Vec::new();
        let comp = c.intervals.complement(base);
        if !comp.is_empty() {
            neg_c.push(Conjunction {
                intervals: comp,
                mods: Vec::new(),
            });
        }
        for m in &c.mods {
            neg_c.push(Conjunction {
                intervals: IntervalSet::full(base),
                mods: vec![m.negate()],
            });
        }
        acc = intersect_dnf(&acc, &neg_c);
        if acc.is_empty() {
            break;
        }
    }
    acc
}

// ============================================================================
// Float Domain Analyzer (f32 / f64, implicitly enforces is_finite)
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
pub enum FloatPredicate {
    Cmp(CmpOp, f64),
    IsFinite,
    And(Box<FloatPredicate>, Box<FloatPredicate>),
    Or(Box<FloatPredicate>, Box<FloatPredicate>),
    Not(Box<FloatPredicate>),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FloatInterval {
    pub lo: f64,
    pub lo_inc: bool,
    pub hi: f64,
    pub hi_inc: bool,
}

impl FloatInterval {
    pub fn finite_all() -> Self {
        Self {
            lo: f64::NEG_INFINITY,
            lo_inc: false,
            hi: f64::INFINITY,
            hi_inc: false,
        }
    }

    pub fn is_empty(self) -> bool {
        self.lo > self.hi || (self.lo == self.hi && !(self.lo_inc && self.hi_inc))
    }

    pub fn contains(self, v: f64) -> bool {
        if !v.is_finite() {
            return false;
        }
        let lo_ok = if self.lo_inc { v >= self.lo } else { v > self.lo };
        let hi_ok = if self.hi_inc { v <= self.hi } else { v < self.hi };
        lo_ok && hi_ok
    }

    pub fn intersect(self, other: Self) -> Option<Self> {
        let (lo, lo_inc) = if self.lo > other.lo {
            (self.lo, self.lo_inc)
        } else if other.lo > self.lo {
            (other.lo, other.lo_inc)
        } else {
            (self.lo, self.lo_inc && other.lo_inc)
        };
        let (hi, hi_inc) = if self.hi < other.hi {
            (self.hi, self.hi_inc)
        } else if other.hi < self.hi {
            (other.hi, other.hi_inc)
        } else {
            (self.hi, self.hi_inc && other.hi_inc)
        };
        let iv = Self {
            lo,
            lo_inc,
            hi,
            hi_inc,
        };
        if iv.is_empty() { None } else { Some(iv) }
    }

    pub fn to_c99_expr(self, var: &str) -> String {
        let has_lo = self.lo.is_finite();
        let has_hi = self.hi.is_finite();
        match (has_lo, has_hi) {
            (false, false) => "true".to_string(),
            (true, false) => format!(
                "((double){} {} {:.17e})",
                var,
                if self.lo_inc { ">=" } else { ">" },
                self.lo
            ),
            (false, true) => format!(
                "((double){} {} {:.17e})",
                var,
                if self.hi_inc { "<=" } else { "<" },
                self.hi
            ),
            (true, true) => format!(
                "(((double){} {} {:.17e}) && ((double){} {} {:.17e}))",
                var,
                if self.lo_inc { ">=" } else { ">" },
                self.lo,
                var,
                if self.hi_inc { "<=" } else { "<" },
                self.hi
            ),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AnalyzedFloatDomain {
    pub ranges: Vec<FloatInterval>,
    pub is_tautology: bool,
}

impl AnalyzedFloatDomain {
    pub fn analyze(pred: &FloatPredicate) -> Result<Self, ValidatedError> {
        validate_float_pred(pred)?;
        let ranges = lower_float(pred);
        if ranges.is_empty() {
            return Err(ValidatedError::new(
                "E4102_UNSATISFIABLE_PREDICATE",
                "unsatisfiable predicate on float: no finite value can satisfy this `where` clause",
            ));
        }
        let is_tautology = lower_float(&FloatPredicate::Not(Box::new(pred.clone()))).is_empty();
        Ok(Self {
            ranges,
            is_tautology,
        })
    }

    pub fn contains(&self, v: f64) -> bool {
        v.is_finite() && self.ranges.iter().any(|r| r.contains(v))
    }

    pub fn check_literal(&self, v: f64) -> Result<(), ValidatedError> {
        if !v.is_finite() {
            return Err(ValidatedError::new(
                "E4101_VALIDATED_LITERAL",
                "compile-time float literal must be finite",
            ));
        }
        if self.contains(v) {
            Ok(())
        } else {
            Err(ValidatedError::new(
                "E4101_VALIDATED_LITERAL",
                format!("compile-time literal `{}` violates float `where` constraint", v),
            ))
        }
    }

    pub fn to_c99_check_expr(&self, var: &str) -> String {
        if self.is_tautology {
            return format!("nc_vt_isfinite((double){})", var);
        }
        let parts: Vec<String> = self.ranges.iter().map(|r| r.to_c99_expr(var)).collect();
        let inner = if parts.len() == 1 {
            parts.into_iter().next().unwrap()
        } else {
            format!("({})", parts.join(" || "))
        };
        format!("(nc_vt_isfinite((double){}) && {})", var, inner)
    }
}

fn validate_float_pred(pred: &FloatPredicate) -> Result<(), ValidatedError> {
    match pred {
        FloatPredicate::Cmp(op, c) => {
            if matches!(op, CmpOp::Eq | CmpOp::Ne) {
                return Err(ValidatedError::new(
                    "E4106_INVALID_PREDICATE",
                    "floating-point `==` and `!=` are forbidden in `where` predicates; use `<`, `<=`, `>`, `>=`",
                ));
            }
            if !c.is_finite() {
                return Err(ValidatedError::new(
                    "E4106_INVALID_PREDICATE",
                    "non-finite literal (NaN/Inf) is forbidden in `where` predicates",
                ));
            }
            Ok(())
        }
        FloatPredicate::IsFinite => Ok(()),
        FloatPredicate::And(a, b) | FloatPredicate::Or(a, b) => {
            validate_float_pred(a)?;
            validate_float_pred(b)
        }
        FloatPredicate::Not(a) => validate_float_pred(a),
    }
}

fn lower_float(pred: &FloatPredicate) -> Vec<FloatInterval> {
    match pred {
        FloatPredicate::IsFinite => vec![FloatInterval::finite_all()],
        FloatPredicate::Cmp(op, c) => {
            let iv = match op {
                CmpOp::Lt => FloatInterval {
                    lo: f64::NEG_INFINITY,
                    lo_inc: false,
                    hi: *c,
                    hi_inc: false,
                },
                CmpOp::Le => FloatInterval {
                    lo: f64::NEG_INFINITY,
                    lo_inc: false,
                    hi: *c,
                    hi_inc: true,
                },
                CmpOp::Gt => FloatInterval {
                    lo: *c,
                    lo_inc: false,
                    hi: f64::INFINITY,
                    hi_inc: false,
                },
                CmpOp::Ge => FloatInterval {
                    lo: *c,
                    lo_inc: true,
                    hi: f64::INFINITY,
                    hi_inc: false,
                },
                CmpOp::Eq | CmpOp::Ne => unreachable!(),
            };
            if iv.is_empty() { vec![] } else { vec![iv] }
        }
        FloatPredicate::And(a, b) => {
            let ra = lower_float(a);
            let rb = lower_float(b);
            let mut out = Vec::new();
            for x in &ra {
                for y in &rb {
                    if let Some(iv) = x.intersect(*y) {
                        out.push(iv);
                    }
                }
            }
            out
        }
        FloatPredicate::Or(a, b) => {
            let mut out = lower_float(a);
            out.extend(lower_float(b));
            out
        }
        FloatPredicate::Not(inner) => match inner.as_ref() {
            FloatPredicate::IsFinite => vec![],
            FloatPredicate::Cmp(op, c) => lower_float(&FloatPredicate::Cmp(op.negate(), *c)),
            FloatPredicate::Not(x) => lower_float(x),
            FloatPredicate::And(a, b) => lower_float(&FloatPredicate::Or(
                Box::new(FloatPredicate::Not(a.clone())),
                Box::new(FloatPredicate::Not(b.clone())),
            )),
            FloatPredicate::Or(a, b) => lower_float(&FloatPredicate::And(
                Box::new(FloatPredicate::Not(a.clone())),
                Box::new(FloatPredicate::Not(b.clone())),
            )),
        },
    }
}

// ============================================================================
// AST -> Validated Domain Bridge
// ============================================================================

#[derive(Debug, Clone)]
pub enum AnalyzedDomain {
    Int(AnalyzedIntDomain),
    Float(AnalyzedFloatDomain),
}

impl AnalyzedDomain {
    pub fn to_c99_check_expr(&self, var: &str) -> String {
        match self {
            AnalyzedDomain::Int(d) => d.to_c99_check_expr(var),
            AnalyzedDomain::Float(d) => d.to_c99_check_expr(var),
        }
    }

    pub fn is_subset_of(&self, target: &Self) -> bool {
        match (self, target) {
            (AnalyzedDomain::Int(s), AnalyzedDomain::Int(t)) => s.is_subset_of(t),
            _ => false,
        }
    }
}

pub fn analyze_validated_type(decl: &ValidatedTypeDecl) -> Result<AnalyzedDomain, ValidatedError> {
    if let Some(base) = IntBase::from_ast_type(&decl.base_ty) {
        let pred = ast_to_int_pred(&decl.predicate)?;
        return Ok(AnalyzedDomain::Int(AnalyzedIntDomain::analyze(base, &pred)?));
    }
    if matches!(decl.base_ty, Type::F32 | Type::F64) {
        let pred = ast_to_float_pred(&decl.predicate)?;
        return Ok(AnalyzedDomain::Float(AnalyzedFloatDomain::analyze(&pred)?));
    }
    Err(ValidatedError::new(
        "E4106_INVALID_PREDICATE",
        format!(
            "unsupported base type `{}` for validated type; supported: i64, u8, u32, u64, f32, f64",
            decl.base_ty.display()
        ),
    ))
}

pub fn extract_const_int(expr: &Expr) -> Option<i128> {
    match &expr.kind {
        ExprKind::Int(v) => Some(*v as i128),
        ExprKind::UInt(v) => Some(*v as i128),
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr: inner,
        } => match &inner.kind {
            ExprKind::Int(v) => Some(-(*v as i128)),
            ExprKind::UInt(v) => Some(-(*v as i128)),
            _ => None,
        },
        _ => None,
    }
}

pub fn extract_const_float(expr: &Expr) -> Option<f64> {
    match &expr.kind {
        ExprKind::Float(s) => s.parse::<f64>().ok(),
        ExprKind::Int(v) => Some(*v as f64),
        ExprKind::UInt(v) => Some(*v as f64),
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr: inner,
        } => extract_const_float(inner).map(|v| -v),
        _ => None,
    }
}

fn ast_to_int_pred(expr: &Expr) -> Result<IntPredicate, ValidatedError> {
    match &expr.kind {
        ExprKind::Unary {
            op: UnaryOp::Not,
            expr: inner,
        } => Ok(IntPredicate::Not(Box::new(ast_to_int_pred(inner)?))),
        ExprKind::Binary {
            op: BinOp::And,
            left,
            right,
        } => Ok(IntPredicate::And(
            Box::new(ast_to_int_pred(left)?),
            Box::new(ast_to_int_pred(right)?),
        )),
        ExprKind::Binary {
            op: BinOp::Or,
            left,
            right,
        } => Ok(IntPredicate::Or(
            Box::new(ast_to_int_pred(left)?),
            Box::new(ast_to_int_pred(right)?),
        )),
        ExprKind::Binary { op, left, right } => {
            let Some(cmp) = CmpOp::from_binop(*op) else {
                return Err(ValidatedError::new(
                    "E4106_INVALID_PREDICATE",
                    "only comparisons, `self % k`, `&&`, `||`, and `!` are allowed in integer `where` predicates",
                ));
            };
            let Some(rhs) = extract_const_int(right) else {
                return Err(ValidatedError::new(
                    "E4106_INVALID_PREDICATE",
                    "right-hand side of comparison in `where` must be a constant integer literal",
                ));
            };
            match &left.kind {
                ExprKind::Ident(s) if s == "self" => Ok(IntPredicate::Cmp(cmp, rhs)),
                ExprKind::Binary {
                    op: BinOp::Mod,
                    left: m_left,
                    right: m_right,
                } => {
                    if !matches!(&m_left.kind, ExprKind::Ident(s) if s == "self") {
                        return Err(ValidatedError::new(
                            "E4106_INVALID_PREDICATE",
                            "left-hand side of `%` in `where` must be `self`",
                        ));
                    }
                    let Some(div) = extract_const_int(m_right) else {
                        return Err(ValidatedError::new(
                            "E4106_INVALID_PREDICATE",
                            "divisor of `self % k` must be a constant integer literal",
                        ));
                    };
                    Ok(IntPredicate::ModCmp {
                        divisor: div,
                        op: cmp,
                        remainder: rhs,
                    })
                }
                _ => Err(ValidatedError::new(
                    "E4106_INVALID_PREDICATE",
                    "left-hand side of comparison in `where` must be `self` or `self % k` (general arithmetic and function calls are forbidden)",
                )),
            }
        }
        _ => Err(ValidatedError::new(
            "E4106_INVALID_PREDICATE",
            "non-decidable or disallowed expression in `where` predicate",
        )),
    }
}

fn ast_to_float_pred(expr: &Expr) -> Result<FloatPredicate, ValidatedError> {
    match &expr.kind {
        ExprKind::Unary {
            op: UnaryOp::Not,
            expr: inner,
        } => Ok(FloatPredicate::Not(Box::new(ast_to_float_pred(inner)?))),
        ExprKind::Binary {
            op: BinOp::And,
            left,
            right,
        } => Ok(FloatPredicate::And(
            Box::new(ast_to_float_pred(left)?),
            Box::new(ast_to_float_pred(right)?),
        )),
        ExprKind::Binary {
            op: BinOp::Or,
            left,
            right,
        } => Ok(FloatPredicate::Or(
            Box::new(ast_to_float_pred(left)?),
            Box::new(ast_to_float_pred(right)?),
        )),
        ExprKind::Call { callee, args } if callee == "is_finite" && args.len() == 1 => {
            if matches!(&args[0].kind, ExprKind::Ident(s) if s == "self") {
                Ok(FloatPredicate::IsFinite)
            } else {
                Err(ValidatedError::new(
                    "E4106_INVALID_PREDICATE",
                    "`is_finite(...)` in `where` must take `self`",
                ))
            }
        }
        ExprKind::Binary { op, left, right } => {
            let Some(cmp) = CmpOp::from_binop(*op) else {
                return Err(ValidatedError::new(
                    "E4106_INVALID_PREDICATE",
                    "only range comparisons (`<`, `<=`, `>`, `>=`), `is_finite(self)`, `&&`, `||`, `!` are allowed in float `where` predicates",
                ));
            };
            if !matches!(&left.kind, ExprKind::Ident(s) if s == "self") {
                return Err(ValidatedError::new(
                    "E4106_INVALID_PREDICATE",
                    "left-hand side of float `where` comparison must be `self`",
                ));
            }
            let Some(rhs) = extract_const_float(right) else {
                return Err(ValidatedError::new(
                    "E4106_INVALID_PREDICATE",
                    "right-hand side of float `where` comparison must be a constant numeric literal",
                ));
            };
            Ok(FloatPredicate::Cmp(cmp, rhs))
        }
        _ => Err(ValidatedError::new(
            "E4106_INVALID_PREDICATE",
            "non-decidable or disallowed expression in float `where` predicate",
        )),
    }
}
