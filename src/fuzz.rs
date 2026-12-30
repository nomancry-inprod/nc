use crate::ast::*;
use crate::checker::TypeInfo;
use crate::codegen_c;
use crate::diag::json_escape;
use std::collections::{BTreeSet, HashMap};
use std::env;
use std::fs;
use std::process::Command;

/// Deterministic default seed used when `--seed` is not supplied. Keeping it
/// fixed means `nc fuzz` and `nc test` property suites are reproducible
/// across machines and operating systems.
pub const DEFAULT_FUZZ_SEED: u64 = 0x9e3779b97f4a7c15;

/// Returns the effective seed (never zero) and its portable replay token.
pub fn effective_seed(seed: u64) -> u64 {
    if seed == 0 {
        DEFAULT_FUZZ_SEED
    } else {
        seed
    }
}

pub fn format_replay_token(seed: u64) -> String {
    format!("isr1_{:016x}", effective_seed(seed))
}

/// Parses `--seed` values: decimal, `0x` hex, or an `isr1_<hex>` replay token.
pub fn parse_seed_arg(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("empty --seed value".to_string());
    }
    let parsed = if let Some(hex) = s.strip_prefix("isr1_") {
        u64::from_str_radix(hex, 16).map_err(|_| format!("invalid replay token '{}'", s))?
    } else if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|_| format!("invalid hex seed '{}'", s))?
    } else {
        s.parse::<u64>()
            .map_err(|_| format!("invalid seed '{}': expected a u64, 0x hex, or isr1_ token", s))?
    };
    Ok(effective_seed(parsed))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum HarnessMode {
    /// Every pure function with a `pre`/`post` contract and fuzzable params.
    Contracts,
    /// Functions named `prop_*` or `test_prop_*` with contracts and fuzzable params.
    Properties,
}

type ValidatedMap<'a> = HashMap<String, (&'a ValidatedTypeDecl, crate::validated::AnalyzedDomain)>;

fn collect_validated_domains(module: &Module) -> ValidatedMap<'_> {
    let mut map = HashMap::new();
    for vt in &module.validated_types {
        if let Ok(dom) = crate::validated::analyze_validated_type(vt) {
            map.insert(vt.name.clone(), (vt, dom));
        }
    }
    map
}

fn format_c_int_lit(base: crate::validated::IntBase, v: i128) -> String {
    base.format_c99_literal(v)
}

/// Derives deterministic boundary + interior seed values from an integer validated domain.
pub(crate) fn validated_int_seeds(d: &crate::validated::AnalyzedIntDomain) -> Vec<i128> {
    let mut seeds = Vec::new();
    let mut push_unique = |v: i128| {
        if d.contains(v) && !seeds.contains(&v) {
            seeds.push(v);
        }
    };

    for r in &d.outer_intervals.ranges {
        // Direct endpoints & immediate neighbors
        push_unique(r.lo);
        push_unique(r.hi);
        if r.lo < r.hi {
            push_unique(r.lo.saturating_add(1));
            push_unique(r.hi.saturating_sub(1));
        }
        // If modulo atoms exclude the raw endpoints, probe inward to find the first valid values.
        let mut fwd = r.lo;
        let mut found_fwd = 0usize;
        while fwd <= r.hi && fwd.saturating_sub(r.lo) <= 64 && found_fwd < 2 {
            if d.contains(fwd) {
                push_unique(fwd);
                found_fwd += 1;
            }
            if fwd == r.hi {
                break;
            }
            fwd = fwd.saturating_add(1);
        }
        let mut bwd = r.hi;
        let mut found_bwd = 0usize;
        while bwd >= r.lo && r.hi.saturating_sub(bwd) <= 64 && found_bwd < 2 {
            if d.contains(bwd) {
                push_unique(bwd);
                found_bwd += 1;
            }
            if bwd == r.lo {
                break;
            }
            bwd = bwd.saturating_sub(1);
        }
        // Interior values (midpoint, 0 if inside)
        if r.lo <= 0 && r.hi >= 0 {
            push_unique(0);
        }
        let mid = r.lo + (r.hi - r.lo) / 2;
        let mut m = mid;
        while m <= r.hi && m.saturating_sub(mid) <= 64 {
            if d.contains(m) {
                push_unique(m);
                break;
            }
            if m == r.hi {
                break;
            }
            m = m.saturating_add(1);
        }
    }
    seeds
}

/// Derives deterministic finite boundary + interior seed values from a float validated domain.
pub(crate) fn validated_float_seeds(d: &crate::validated::AnalyzedFloatDomain) -> Vec<f64> {
    let mut seeds = Vec::new();
    let mut push_unique = |v: f64| {
        if v.is_finite() && d.contains(v) && !seeds.iter().any(|&s| s == v) {
            seeds.push(v);
        }
    };

    for r in &d.ranges {
        if r.lo.is_finite() {
            if r.lo_inc {
                push_unique(r.lo);
            } else {
                let eps = (r.lo.abs().max(1.0)) * 1e-6;
                push_unique(r.lo + eps);
            }
            push_unique(r.lo + 1.0);
        }
        if r.hi.is_finite() {
            if r.hi_inc {
                push_unique(r.hi);
            } else {
                let eps = (r.hi.abs().max(1.0)) * 1e-6;
                push_unique(r.hi - eps);
            }
            push_unique(r.hi - 1.0);
        }
        push_unique(0.0);
        if r.lo.is_finite() && r.hi.is_finite() {
            push_unique(r.lo + (r.hi - r.lo) * 0.5);
            push_unique(r.lo + (r.hi - r.lo) * 0.25);
            push_unique(r.lo + (r.hi - r.lo) * 0.75);
        }
    }
    seeds
}

fn is_fuzzable_param(ty: &Type) -> bool {
    matches!(
        ty,
        Type::I64
            | Type::U8
            | Type::U32
            | Type::U64
            | Type::F32
            | Type::F64
            | Type::Bool
            | Type::Str
    )
}

fn is_fuzzable_param_with_validated(ty: &Type, vts: &ValidatedMap<'_>) -> bool {
    if is_fuzzable_param(ty) {
        return true;
    }
    if let Type::Named(name) = ty {
        if let Some((vt, _)) = vts.get(name) {
            return is_fuzzable_param(&vt.base_ty);
        }
    }
    false
}

fn c_param_type(ty: &Type) -> &'static str {
    match ty {
        Type::I64 => "int64_t",
        Type::U8 => "uint8_t",
        Type::U32 => "uint32_t",
        Type::U64 => "uint64_t",
        Type::F32 => "float",
        Type::F64 => "double",
        Type::Bool => "bool",
        Type::Str => "nc_str",
        _ => "int64_t",
    }
}

fn c_param_type_with_validated(ty: &Type, vts: &ValidatedMap<'_>) -> String {
    if let Type::Named(name) = ty {
        if vts.contains_key(name) {
            return format!("nc_struct_{}", name);
        }
    }
    c_param_type(ty).to_string()
}

fn is_fuzzable_fn(f: &FnDecl) -> bool {
    f.name != "main"
        && f.uses.is_empty()
        && (!f.pre.is_empty() || !f.post.is_empty())
        && !f.params.is_empty()
        && f.params.iter().all(|p| is_fuzzable_param(&p.ty))
}

fn is_fuzzable_fn_with_validated(f: &FnDecl, vts: &ValidatedMap<'_>) -> bool {
    f.name != "main"
        && f.uses.is_empty()
        && (!f.pre.is_empty() || !f.post.is_empty())
        && !f.params.is_empty()
        && f.params
            .iter()
            .all(|p| is_fuzzable_param_with_validated(&p.ty, vts))
}

pub fn is_property_fn(f: &FnDecl) -> bool {
    (f.name.starts_with("prop_") || f.name.starts_with("test_prop_")) && is_fuzzable_fn(f)
}

fn is_target_fn(f: &FnDecl, mode: HarnessMode, vts: &ValidatedMap<'_>) -> bool {
    match mode {
        HarnessMode::Contracts => is_fuzzable_fn_with_validated(f, vts),
        HarnessMode::Properties => {
            (f.name.starts_with("prop_") || f.name.starts_with("test_prop_"))
                && is_fuzzable_fn_with_validated(f, vts)
        }
    }
}

/// Emits a self-contained C99 fuzz harness that tests every pure contracted function
/// with edge-case + PRNG inputs, filtering by `pre` and catching `post` failures via setjmp/longjmp.
#[allow(dead_code)]
pub fn emit_fuzz_c(module: &Module, type_info: &TypeInfo, iters: usize) -> (String, usize) {
    let (c, targets) = emit_harness_c(
        module,
        type_info,
        iters,
        DEFAULT_FUZZ_SEED,
        HarnessMode::Contracts,
    );
    (c, targets.len())
}

pub fn emit_harness_c(
    module: &Module,
    type_info: &TypeInfo,
    iters: usize,
    seed: u64,
    mode: HarnessMode,
) -> (String, Vec<String>) {
    let seed = effective_seed(seed);
    // Strip `main` from emitted module so the fuzz harness provides its own `int main(void)`
    let mut stripped = module.clone();
    stripped.functions.retain(|f| f.name != "main");

    // Intercept nc_contract_fail via setjmp/longjmp in fuzz mode
    let fuzz_hook = r#"
#include <setjmp.h>
static jmp_buf __nc_fuzz_jmp;
static const char* __nc_fuzz_fail_kind = NULL;
static const char* __nc_fuzz_fail_fn = NULL;
static const char* __nc_fuzz_fail_expr = NULL;
static int __nc_fuzz_fail_line = 0;

static void nc_fuzz_contract_fail(const char* kind, const char* fn_name, const char* expr, int line) {
    __nc_fuzz_fail_kind = kind;
    __nc_fuzz_fail_fn = fn_name;
    __nc_fuzz_fail_expr = expr;
    __nc_fuzz_fail_line = line;
    longjmp(__nc_fuzz_jmp, 1);
}
#define nc_contract_fail nc_fuzz_contract_fail
"#;

    let mut base_c = codegen_c::emit_with_hook(&stripped, type_info, fuzz_hook);

    let vts = collect_validated_domains(module);
    let targets: Vec<&FnDecl> = module
        .functions
        .iter()
        .filter(|f| is_target_fn(f, mode, &vts))
        .collect();

    let mut harness = String::new();
    harness.push_str(&format!(
        r#"
#define NC_FUZZ_SEED 0x{:016x}ULL
static uint64_t __nc_rng_state = 0x{:016x}ULL;
"#,
        seed, seed
    ));
    harness.push_str(r#"static uint64_t __nc_rng_next(void) {
    uint64_t x = __nc_rng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    __nc_rng_state = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static int64_t __nc_fuzz_i64(int iter) {
    static const int64_t edges[] = {
        0, 1, -1, 2, -2, 10, -10, 42, -42, 100, -100,
        1024, 8080, 65535, 65536, -65536, 1000000, -1000000,
        (int64_t)INT32_MAX, (int64_t)INT32_MIN, INT64_MAX, INT64_MIN
    };
    int n_edges = (int)(sizeof(edges) / sizeof(edges[0]));
    if (iter < n_edges) return edges[iter];
    int64_t r = (int64_t)(__nc_rng_next() % 200001ULL) - 100000LL;
    return r;
}

static uint8_t __nc_fuzz_u8(int iter) {
    static const uint8_t edges[] = { 0, 1, 2, 10, 42, 100, 127, 128, 255 };
    int n_edges = (int)(sizeof(edges) / sizeof(edges[0]));
    if (iter < n_edges) return edges[iter];
    return (uint8_t)(__nc_rng_next() & 0xFFULL);
}

static uint32_t __nc_fuzz_u32(int iter) {
    static const uint32_t edges[] = { 0, 1, 2, 10, 42, 100, 1024, 65535, 65536, 1000000, UINT32_MAX };
    int n_edges = (int)(sizeof(edges) / sizeof(edges[0]));
    if (iter < n_edges) return edges[iter];
    return (uint32_t)(__nc_rng_next() % 1000001ULL);
}

static uint64_t __nc_fuzz_u64(int iter) {
    static const uint64_t edges[] = { 0, 1, 2, 10, 42, 100, 1024, 65535, 65536, 1000000, (uint64_t)UINT32_MAX, UINT64_MAX };
    int n_edges = (int)(sizeof(edges) / sizeof(edges[0]));
    if (iter < n_edges) return edges[iter];
    return __nc_rng_next() % 1000001ULL;
}

static double __nc_fuzz_f64(int iter) {
    static const double edges[] = {
        0.0, -0.0, 1.0, -1.0, 0.5, -0.5, 2.0, -2.0, 10.0, -10.0,
        100.0, -100.0, 1024.0, -1024.0, 1e300, -1e300,
        (1.0 / 0.0), (-1.0 / 0.0), (0.0 / 0.0)
    };
    int n_edges = (int)(sizeof(edges) / sizeof(edges[0]));
    if (iter < n_edges) return edges[iter];
    return ((double)(int64_t)(__nc_rng_next() % 200001ULL) - 100000.0) / 100.0;
}

static float __nc_fuzz_f32(int iter) {
    return (float)__nc_fuzz_f64(iter);
}

static bool __nc_fuzz_bool(int iter) {
    if (iter == 0) return false;
    if (iter == 1) return true;
    return (__nc_rng_next() & 1ULL) != 0;
}

static nc_str __nc_fuzz_str(int iter) {
    static const nc_str corpus[] = { "", "a", "nc", "hello", "12345", "long-test-string-value" };
    int n = (int)(sizeof(corpus) / sizeof(corpus[0]));
    if (iter < n) return corpus[iter];
    return corpus[__nc_rng_next() % (uint64_t)n];
}
"#);

    // Emit boundary-seeded fuzz generators for validated types used by targets.
    let mut used_vts: BTreeSet<String> = BTreeSet::new();
    for f in &targets {
        for p in &f.params {
            if let Type::Named(name) = &p.ty {
                if vts.contains_key(name) {
                    used_vts.insert(name.clone());
                }
            }
        }
    }
    for vt_name in &used_vts {
        let Some((vt, dom)) = vts.get(vt_name) else {
            continue;
        };
        let base_c = c_param_type(&vt.base_ty);
        match dom {
            crate::validated::AnalyzedDomain::Int(d) => {
                let seeds = validated_int_seeds(d);
                if seeds.is_empty() {
                    continue;
                }
                let seed_lits: Vec<String> =
                    seeds.iter().map(|&v| format_c_int_lit(d.base, v)).collect();
                let (lo, hi) = d
                    .outer_intervals
                    .global_bounds()
                    .unwrap_or((d.base.min(), d.base.max()));
                let span_u128 = hi.saturating_sub(lo).saturating_add(1);
                let has_mod = d.clauses.iter().any(|c| !c.mods.is_empty());
                harness.push_str(&format!(
                    "\nstatic {base_c} __nc_fuzz_vt_{vt_name}(int iter) {{\n\
                     \x20   static const {base_c} seeds[] = {{ {seed_list} }};\n\
                     \x20   int n_seeds = (int)(sizeof(seeds) / sizeof(seeds[0]));\n\
                     \x20   if (iter < n_seeds) return seeds[iter];\n",
                    base_c = base_c,
                    vt_name = vt_name,
                    seed_list = seed_lits.join(", ")
                ));
                if has_mod {
                    harness.push_str("    for (int __t = 0; __t < 16; __t++) {\n");
                    if span_u128 > 0 && span_u128 <= u64::MAX as i128 {
                        harness.push_str(&format!(
                            "        {base_c} cand = ({base_c})({lo_lit} + ({base_c})(__nc_rng_next() % {span}ULL));\n",
                            base_c = base_c,
                            lo_lit = format_c_int_lit(d.base, lo),
                            span = span_u128
                        ));
                    } else {
                        harness.push_str(&format!(
                            "        {base_c} cand = seeds[__nc_rng_next() % (uint64_t)n_seeds];\n",
                            base_c = base_c
                        ));
                    }
                    harness.push_str(&format!(
                        "        if (nc_vt_check_{vt_name}(cand)) return cand;\n\
                         \x20   }}\n\
                         \x20   return seeds[__nc_rng_next() % (uint64_t)n_seeds];\n\
                         }}\n",
                        vt_name = vt_name
                    ));
                } else if span_u128 > 0 && span_u128 <= u64::MAX as i128 {
                    harness.push_str(&format!(
                        "    return ({base_c})({lo_lit} + ({base_c})(__nc_rng_next() % {span}ULL));\n\
                         }}\n",
                        base_c = base_c,
                        lo_lit = format_c_int_lit(d.base, lo),
                        span = span_u128
                    ));
                } else {
                    harness.push_str(&format!(
                        "    return seeds[__nc_rng_next() % (uint64_t)n_seeds];\n\
                         }}\n"
                    ));
                }
            }
            crate::validated::AnalyzedDomain::Float(d) => {
                let seeds = validated_float_seeds(d);
                if seeds.is_empty() {
                    continue;
                }
                let seed_lits: Vec<String> = seeds
                    .iter()
                    .map(|&v| format!("({}){:.17e}", base_c, v))
                    .collect();
                harness.push_str(&format!(
                    "\nstatic {base_c} __nc_fuzz_vt_{vt_name}(int iter) {{\n\
                     \x20   static const {base_c} seeds[] = {{ {seed_list} }};\n\
                     \x20   int n_seeds = (int)(sizeof(seeds) / sizeof(seeds[0]));\n\
                     \x20   if (iter < n_seeds) return seeds[iter];\n\
                     \x20   return seeds[__nc_rng_next() % (uint64_t)n_seeds];\n\
                     }}\n",
                    base_c = base_c,
                    vt_name = vt_name,
                    seed_list = seed_lits.join(", ")
                ));
            }
        }
    }

    for f in &targets {
        let sig_params: Vec<String> = f
            .params
            .iter()
            .enumerate()
            .map(|(idx, p)| format!("{} __p{}", c_param_type_with_validated(&p.ty, &vts), idx))
            .collect();
        let call_args: Vec<String> = (0..f.params.len()).map(|idx| format!("__p{}", idx)).collect();
        harness.push_str(&format!(
            "static int __nc_probe_{}({}, const char** out_expr, int* out_line) {{\n",
            f.name,
            sig_params.join(", ")
        ));
        harness.push_str("    if (setjmp(__nc_fuzz_jmp) == 0) {\n");
        harness.push_str(&format!(
            "        (void)nc_fn_{}({});\n",
            f.name,
            call_args.join(", ")
        ));
        harness.push_str("        return 0;\n");
        harness.push_str("    } else {\n");
        harness.push_str("        if (__nc_fuzz_fail_kind && strcmp(__nc_fuzz_fail_kind, \"pre\") == 0) {\n");
        harness.push_str("            return 1;\n");
        harness.push_str("        }\n");
        harness.push_str("        if (out_expr) *out_expr = __nc_fuzz_fail_expr ? __nc_fuzz_fail_expr : \"\";\n");
        harness.push_str("        if (out_line) *out_line = __nc_fuzz_fail_line;\n");
        harness.push_str("        return 2;\n");
        harness.push_str("    }\n");
        harness.push_str("}\n\n");
    }

    harness.push_str(r#"int main(void) {
    int total_passed = 0;
    int total_skipped_pre = 0;
    int total_failed = 0;
"#);

    for f in &targets {
        harness.push_str(&format!("    /* Fuzz target: {} */\n", f.name));
        harness.push_str(&format!(
            "    for (int __i = 0; __i < {}; __i++) {{\n",
            iters
        ));
        let mut arg_names = Vec::new();
        for (idx, p) in f.params.iter().enumerate() {
            let aname = format!("__a{}", idx);
            if let Type::Named(vt_name) = &p.ty {
                if vts.contains_key(vt_name) {
                    harness.push_str(&format!(
                        "        nc_struct_{vt_name} {aname} = {{ ._v = __nc_fuzz_vt_{vt_name}(__i + {idx}) }};\n",
                        vt_name = vt_name,
                        aname = aname,
                        idx = idx
                    ));
                    arg_names.push(aname);
                    continue;
                }
            }
            match p.ty {
                Type::I64 => harness.push_str(&format!(
                    "        int64_t {} = __nc_fuzz_i64(__i + {});\n",
                    aname, idx
                )),
                Type::U8 => harness.push_str(&format!(
                    "        uint8_t {} = __nc_fuzz_u8(__i + {});\n",
                    aname, idx
                )),
                Type::U32 => harness.push_str(&format!(
                    "        uint32_t {} = __nc_fuzz_u32(__i + {});\n",
                    aname, idx
                )),
                Type::U64 => harness.push_str(&format!(
                    "        uint64_t {} = __nc_fuzz_u64(__i + {});\n",
                    aname, idx
                )),
                Type::F32 => harness.push_str(&format!(
                    "        float {} = __nc_fuzz_f32(__i + {});\n",
                    aname, idx
                )),
                Type::F64 => harness.push_str(&format!(
                    "        double {} = __nc_fuzz_f64(__i + {});\n",
                    aname, idx
                )),
                Type::Bool => harness.push_str(&format!(
                    "        bool {} = __nc_fuzz_bool(__i + {});\n",
                    aname, idx
                )),
                Type::Str => harness.push_str(&format!(
                    "        nc_str {} = __nc_fuzz_str(__i + {});\n",
                    aname, idx
                )),
                _ => {}
            }
            arg_names.push(aname);
        }
        let arg_list = arg_names.join(", ");
        harness.push_str("        const char* __fail_expr = \"\";\n");
        harness.push_str("        int __fail_line = 0;\n");
        harness.push_str(&format!(
            "        int __probe_res = __nc_probe_{}({}, &__fail_expr, &__fail_line);\n",
            f.name, arg_list
        ));
        harness.push_str("        if (__probe_res == 0) {\n");
        harness.push_str("            total_passed++;\n");
        harness.push_str("        } else if (__probe_res == 1) {\n");
        harness.push_str("            total_skipped_pre++;\n");
        harness.push_str("        } else {\n");
        harness.push_str("            total_failed++;\n");
        harness.push_str("            int __shrink_steps = 0;\n");
        harness.push_str("            int __shrink_budget = 64;\n");

        // Allocate owned buffers for Str params so we can mutate & free after printing
        for (idx, p) in f.params.iter().enumerate() {
            if matches!(p.ty, Type::Str) {
                harness.push_str(&format!("            char* __sbuf_{} = NULL;\n", idx));
            }
        }

        // Shrink each parameter in order
        for (idx, p) in f.params.iter().enumerate() {
            let aname = format!("__a{}", idx);
            if let Type::Named(vt_name) = &p.ty {
                if vts.contains_key(vt_name) {
                    harness.push_str(&format!(
                        "        nc_struct_{vt_name} {aname} = {{ ._v = __nc_fuzz_vt_{vt_name}(__i + {idx}) }};\n",
                        vt_name = vt_name,
                        aname = aname,
                        idx = idx
                    ));
                    arg_names.push(aname);
                    continue;
                }
            }
            match p.ty {
                Type::I64 => {
                    harness.push_str(&format!(
                        "            if ({aname} != 0 && __shrink_budget > 0) {{\n\
                         \x20               int64_t __orig = {aname};\n\
                         \x20               bool __done_q = false;\n\
                         \x20               int64_t __qs[3] = {{ 0, 1, -1 }};\n\
                         \x20               for (int __qi = 0; __qi < 3 && __shrink_budget > 0; __qi++) {{\n\
                         \x20                   int64_t __c = __qs[__qi];\n\
                         \x20                   if (__c == {aname}) continue;\n\
                         \x20                   if ((__c < 0 && __orig > 0) || (__c > 0 && __orig < 0)) continue;\n\
                         \x20                   {aname} = __c;\n\
                         \x20                   __shrink_budget--;\n\
                         \x20                   if (__nc_probe_{fn}({args}, &__fail_expr, &__fail_line) == 2) {{\n\
                         \x20                       __shrink_steps++;\n\
                         \x20                       __done_q = true;\n\
                         \x20                       break;\n\
                         \x20                   }} else {{\n\
                         \x20                       {aname} = __orig;\n\
                         \x20                   }}\n\
                         \x20               }}\n\
                         \x20               if (!__done_q && {aname} != 0) {{\n\
                         \x20                   int64_t __lo = 0;\n\
                         \x20                   int64_t __hi = {aname};\n\
                         \x20                   while (__shrink_budget > 0) {{\n\
                         \x20                       int64_t __mid = __lo / 2 + __hi / 2 + ((__lo % 2 + __hi % 2) / 2);\n\
                         \x20                       if (__mid == __lo || __mid == __hi) break;\n\
                         \x20                       {aname} = __mid;\n\
                         \x20                       __shrink_budget--;\n\
                         \x20                       if (__nc_probe_{fn}({args}, &__fail_expr, &__fail_line) == 2) {{\n\
                         \x20                           __hi = __mid;\n\
                         \x20                           __shrink_steps++;\n\
                         \x20                       }} else {{\n\
                         \x20                           {aname} = __hi;\n\
                         \x20                           __lo = __mid;\n\
                         \x20                       }}\n\
                         \x20                   }}\n\
                         \x20               }}\n\
                         \x20           }}\n",
                        aname = aname,
                        fn = f.name,
                        args = arg_list
                    ));
                }
                Type::U8 | Type::U32 | Type::U64 => {
                    let cty = c_param_type(&p.ty);
                    harness.push_str(&format!(
                        "            if ({aname} != 0 && __shrink_budget > 0) {{\n\
                         \x20               uint64_t __orig = (uint64_t){aname};\n\
                         \x20               bool __done_q = false;\n\
                         \x20               uint64_t __qs[2] = {{ 0, 1 }};\n\
                         \x20               for (int __qi = 0; __qi < 2 && __shrink_budget > 0; __qi++) {{\n\
                         \x20                   uint64_t __c = __qs[__qi];\n\
                         \x20                   if (__c >= __orig) continue;\n\
                         \x20                   {aname} = ({cty})__c;\n\
                         \x20                   __shrink_budget--;\n\
                         \x20                   if (__nc_probe_{fn}({args}, &__fail_expr, &__fail_line) == 2) {{\n\
                         \x20                       __shrink_steps++;\n\
                         \x20                       __done_q = true;\n\
                         \x20                       break;\n\
                         \x20                   }} else {{\n\
                         \x20                       {aname} = ({cty})__orig;\n\
                         \x20                   }}\n\
                         \x20               }}\n\
                         \x20               if (!__done_q && {aname} != 0) {{\n\
                         \x20                   uint64_t __lo = 0;\n\
                         \x20                   uint64_t __hi = (uint64_t){aname};\n\
                         \x20                   while (__shrink_budget > 0) {{\n\
                         \x20                       uint64_t __mid = __lo + (__hi - __lo) / 2;\n\
                         \x20                       if (__mid == __lo || __mid == __hi) break;\n\
                         \x20                       {aname} = ({cty})__mid;\n\
                         \x20                       __shrink_budget--;\n\
                         \x20                       if (__nc_probe_{fn}({args}, &__fail_expr, &__fail_line) == 2) {{\n\
                         \x20                           __hi = __mid;\n\
                         \x20                           __shrink_steps++;\n\
                         \x20                       }} else {{\n\
                         \x20                           {aname} = ({cty})__hi;\n\
                         \x20                           __lo = __mid;\n\
                         \x20                       }}\n\
                         \x20                   }}\n\
                         \x20               }}\n\
                         \x20           }}\n",
                        aname = aname,
                        cty = cty,
                        fn = f.name,
                        args = arg_list
                    ));
                }
                Type::F32 | Type::F64 => {
                    let cty = c_param_type(&p.ty);
                    harness.push_str(&format!(
                        "            if (({aname} == {aname}) && {aname} != ({cty})0.0 && __shrink_budget > 0) {{\n\
                         \x20               {cty} __orig = {aname};\n\
                         \x20               bool __done_q = false;\n\
                         \x20               double __qs[3] = {{ 0.0, 1.0, -1.0 }};\n\
                         \x20               for (int __qi = 0; __qi < 3 && __shrink_budget > 0; __qi++) {{\n\
                         \x20                   {cty} __c = ({cty})__qs[__qi];\n\
                         \x20                   if (__c == {aname}) continue;\n\
                         \x20                   {aname} = __c;\n\
                         \x20                   __shrink_budget--;\n\
                         \x20                   if (__nc_probe_{fn}({args}, &__fail_expr, &__fail_line) == 2) {{\n\
                         \x20                       __shrink_steps++;\n\
                         \x20                       __done_q = true;\n\
                         \x20                       break;\n\
                         \x20                   }} else {{\n\
                         \x20                       {aname} = __orig;\n\
                         \x20                   }}\n\
                         \x20               }}\n\
                         \x20               if (!__done_q) {{\n\
                         \x20                   for (int __hi = 0; __hi < 16 && __shrink_budget > 0; __hi++) {{\n\
                         \x20                       {cty} __prev = {aname};\n\
                         \x20                       {cty} __half = ({cty})((double)__prev / 2.0);\n\
                         \x20                       if (__half == __prev) break;\n\
                         \x20                       {aname} = __half;\n\
                         \x20                       __shrink_budget--;\n\
                         \x20                       if (__nc_probe_{fn}({args}, &__fail_expr, &__fail_line) == 2) {{\n\
                         \x20                           __shrink_steps++;\n\
                         \x20                       }} else {{\n\
                         \x20                           {aname} = __prev;\n\
                         \x20                           break;\n\
                         \x20                       }}\n\
                         \x20                   }}\n\
                         \x20               }}\n\
                         \x20           }}\n",
                        aname = aname,
                        cty = cty,
                        fn = f.name,
                        args = arg_list
                    ));
                }
                Type::Bool => {
                    harness.push_str(&format!(
                        "            if ({aname} && __shrink_budget > 0) {{\n\
                         \x20               {aname} = false;\n\
                         \x20               __shrink_budget--;\n\
                         \x20               if (__nc_probe_{fn}({args}, &__fail_expr, &__fail_line) == 2) {{\n\
                         \x20                   __shrink_steps++;\n\
                         \x20               }} else {{\n\
                         \x20                   {aname} = true;\n\
                         \x20               }}\n\
                         \x20           }}\n",
                        aname = aname,
                        fn = f.name,
                        args = arg_list
                    ));
                }
                Type::Str => {
                    harness.push_str(&format!(
                        "            if ({aname}[0] != '\\0' && __shrink_budget > 0) {{\n\
                         \x20               size_t __slen = strlen({aname});\n\
                         \x20               __sbuf_{idx} = (char*)malloc(__slen + 1);\n\
                         \x20               if (__sbuf_{idx}) {{\n\
                         \x20                   memcpy(__sbuf_{idx}, {aname}, __slen + 1);\n\
                         \x20                   char* __ptrs_{idx}[128];\n\
                         \x20                   int __ptrs_n_{idx} = 0;\n\
                         \x20                   nc_str __orig_s = {aname};\n\
                         \x20                   {aname} = \"\";\n\
                         \x20                   __shrink_budget--;\n\
                         \x20                   if (__nc_probe_{fn}({args}, &__fail_expr, &__fail_line) == 2) {{\n\
                         \x20                       __shrink_steps++;\n\
                         \x20                   }} else {{\n\
                         \x20                       {aname} = __sbuf_{idx};\n\
                         \x20                       size_t __lo = 0;\n\
                         \x20                       size_t __hi = __slen;\n\
                         \x20                       while (__hi - __lo > 1 && __shrink_budget > 0) {{\n\
                         \x20                           size_t __mid = __lo + (__hi - __lo) / 2;\n\
                         \x20                           char* __cand = (char*)malloc(__mid + 1);\n\
                         \x20                           if (!__cand) break;\n\
                         \x20                           memcpy(__cand, __sbuf_{idx}, __mid);\n\
                         \x20                           __cand[__mid] = '\\0';\n\
                         \x20                           {aname} = __cand;\n\
                         \x20                           __shrink_budget--;\n\
                         \x20                           if (__nc_probe_{fn}({args}, &__fail_expr, &__fail_line) == 2) {{\n\
                         \x20                               if (__ptrs_n_{idx} < 128) __ptrs_{idx}[__ptrs_n_{idx}++] = __sbuf_{idx};\n\
                         \x20                               __sbuf_{idx} = __cand;\n\
                         \x20                               __hi = __mid;\n\
                         \x20                               __shrink_steps++;\n\
                         \x20                           }} else {{\n\
                         \x20                               if (__ptrs_n_{idx} < 128) __ptrs_{idx}[__ptrs_n_{idx}++] = __cand;\n\
                         \x20                               {aname} = __sbuf_{idx};\n\
                         \x20                               __lo = __mid;\n\
                         \x20                           }}\n\
                         \x20                       }}\n\
                         \x20                       for (size_t __k = 0; __k < __hi && __shrink_budget > 0; __k++) {{\n\
                         \x20                           if (__sbuf_{idx}[__k] != 'a') {{\n\
                         \x20                               char* __cand = (char*)malloc(__hi + 1);\n\
                         \x20                               if (!__cand) break;\n\
                         \x20                               memcpy(__cand, __sbuf_{idx}, __hi + 1);\n\
                         \x20                               __cand[__k] = 'a';\n\
                         \x20                               {aname} = __cand;\n\
                         \x20                               __shrink_budget--;\n\
                         \x20                               if (__nc_probe_{fn}({args}, &__fail_expr, &__fail_line) == 2) {{\n\
                         \x20                                   if (__ptrs_n_{idx} < 128) __ptrs_{idx}[__ptrs_n_{idx}++] = __sbuf_{idx};\n\
                         \x20                                   __sbuf_{idx} = __cand;\n\
                         \x20                                   __shrink_steps++;\n\
                         \x20                               }} else {{\n\
                         \x20                                   if (__ptrs_n_{idx} < 128) __ptrs_{idx}[__ptrs_n_{idx}++] = __cand;\n\
                         \x20                                   {aname} = __sbuf_{idx};\n\
                         \x20                               }}\n\
                         \x20                           }}\n\
                         \x20                       }}\n\
                         \x20                   }}\n\
                         \x20                   for (int __pi = 0; __pi < __ptrs_n_{idx}; __pi++) free(__ptrs_{idx}[__pi]);\n\
                         \x20                   (void)__orig_s;\n\
                         \x20               }}\n\
                         \x20           }}\n",
                        idx = idx,
                        aname = aname,
                        fn = f.name,
                        args = arg_list
                    ));
                }
                _ => {}
            }
        }

        harness.push_str(&format!(
            "            printf(\"COUNTEREXAMPLE|{}|%s|%d|\", __fail_expr, __fail_line);\n",
            f.name
        ));
        for (idx, p) in f.params.iter().enumerate() {
            let sep = if idx + 1 < f.params.len() { ", " } else { "" };
            let (eff_ty, expr_str) = if let Type::Named(vt_name) = &p.ty {
                if let Some((vt, _)) = vts.get(vt_name) {
                    (&vt.base_ty, format!("__a{}._v", idx))
                } else {
                    (&p.ty, format!("__a{}", idx))
                }
            } else {
                (&p.ty, format!("__a{}", idx))
            };
            match eff_ty {
                Type::I64 => harness.push_str(&format!(
                    "            printf(\"{}=%lld{}\", (long long){});\n",
                    p.name, sep, expr_str
                )),
                Type::U8 | Type::U32 => harness.push_str(&format!(
                    "            printf(\"{}=%u{}\", (unsigned int){});\n",
                    p.name, sep, expr_str
                )),
                Type::U64 => harness.push_str(&format!(
                    "            printf(\"{}=%llu{}\", (unsigned long long){});\n",
                    p.name, sep, expr_str
                )),
                Type::F32 | Type::F64 => harness.push_str(&format!(
                    "            printf(\"{}=%.6g{}\", (double){});\n",
                    p.name, sep, expr_str
                )),
                Type::Bool => harness.push_str(&format!(
                    "            printf(\"{}=%s{}\", {} ? \"true\" : \"false\");\n",
                    p.name, sep, expr_str
                )),
                Type::Str => harness.push_str(&format!(
                    "            printf(\"{}=\\\"%s\\\"{}\", {});\n",
                    p.name, sep, expr_str
                )),
                _ => {}
            }
        }
        harness.push_str("            printf(\"\\n\");\n");
        harness.push_str("            printf(\"FAILED_ITER|%d\\n\", __i);\n");
        harness.push_str("            printf(\"SHRINK_STEPS|%d\\n\", __shrink_steps);\n");
        for (idx, p) in f.params.iter().enumerate() {
            if matches!(p.ty, Type::Str) {
                harness.push_str(&format!("            free(__sbuf_{});\n", idx));
            }
        }
        harness.push_str("            break;\n");
        harness.push_str("        }\n");
        harness.push_str("    }\n");
    }

    harness.push_str(
        "    printf(\"SUMMARY|%d|%d|%d\\n\", total_passed, total_skipped_pre, total_failed);\n",
    );
    harness.push_str("    return total_failed > 0 ? 1 : 0;\n");
    harness.push_str("}\n");

    base_c.push_str(&harness);
    let names = targets.iter().map(|f| f.name.clone()).collect();
    (base_c, names)
}

pub struct FuzzReport {
    pub ok: bool,
    pub targets: usize,
    pub passed: usize,
    pub skipped_pre: usize,
    pub failed: usize,
    pub counterexamples: Vec<(String, String, usize, String)>, // (fn, expr, line, args)
    pub shrink_steps: Vec<usize>,
    pub failed_iters: Vec<usize>,
    pub seed: u64,
    pub replay_token: String,
}

impl FuzzReport {
    pub fn format_human(&self) -> String {
        let mut out = format!(
            "FUZZ: targets={}, passed={}, skipped_pre={}, failed={}, seed={}\n",
            self.targets, self.passed, self.skipped_pre, self.failed, self.replay_token
        );
        for (idx, (fname, expr, line, args)) in self.counterexamples.iter().enumerate() {
            let steps = self.shrink_steps.get(idx).copied().unwrap_or(0);
            let iter = self.failed_iters.get(idx).copied().unwrap_or(0);
            if steps > 0 {
                out.push_str(&format!(
                    "  [FAIL] {}({}) violated post-contract '{}' (line {}, iteration {}, shrunk in {} steps)\n",
                    fname, args, expr, line, iter, steps
                ));
            } else {
                out.push_str(&format!(
                    "  [FAIL] {}({}) violated post-contract '{}' (line {}, iteration {})\n",
                    fname, args, expr, line, iter
                ));
            }
        }
        if !self.ok {
            out.push_str(&format!(
                "  replay: nc fuzz --seed {} <file.nc>\n",
                self.replay_token
            ));
        }
        out
    }

    pub fn to_json(&self) -> String {
        let ces: Vec<String> = self
            .counterexamples
            .iter()
            .enumerate()
            .map(|(idx, (fname, expr, line, args))| {
                let steps = self.shrink_steps.get(idx).copied().unwrap_or(0);
                let iter = self.failed_iters.get(idx).copied().unwrap_or(0);
                format!(
                    "{{\"function\":\"{}\",\"args\":\"{}\",\"violated_post\":\"{}\",\"line\":{},\"iteration\":{},\"shrunk_steps\":{},\"replay_token\":\"{}\"}}",
                    json_escape(fname),
                    json_escape(args),
                    json_escape(expr),
                    line,
                    iter,
                    steps,
                    self.replay_token
                )
            })
            .collect();
        format!(
            "{{\"ok\":{},\"targets\":{},\"passed\":{},\"skipped_pre\":{},\"failed\":{},\"seed_u64\":{},\"seed\":\"{}\",\"replay_token\":\"{}\",\"counterexamples\":[{}]}}",
            self.ok,
            self.targets,
            self.passed,
            self.skipped_pre,
            self.failed,
            self.seed,
            self.replay_token,
            self.replay_token,
            ces.join(",")
        )
    }
}

/// Runs either the contract fuzz targets or the `prop_*` property targets and
/// returns the report plus the names of every target that was exercised.
pub fn run_harness(
    module: &Module,
    type_info: &TypeInfo,
    iters: usize,
    seed: u64,
    mode: HarnessMode,
) -> Result<(FuzzReport, Vec<String>), String> {
    let seed = effective_seed(seed);
    let replay_token = format_replay_token(seed);
    let (c_code, target_names) = emit_harness_c(module, type_info, iters, seed, mode);
    let target_count = target_names.len();
    let pid = std::process::id();
    let tmp_c = env::temp_dir().join(format!("nc_fuzz_{}.c", pid));
    let tmp_bin = crate::cc::exe_path(&env::temp_dir().join(format!("nc_fuzz_{}", pid)));

    fs::write(&tmp_c, &c_code).map_err(|e| format!("failed to write fuzz C file: {}", e))?;
    let compile = crate::cc::compile_c(&tmp_c, &tmp_bin, crate::cc::OptLevel::O2);
    let _ = fs::remove_file(&tmp_c);

    if let Err(err) = compile {
        let _ = fs::remove_file(&tmp_bin);
        return Err(format!("fuzz C compile error:\n{}", err));
    }

    let run = Command::new(&tmp_bin)
        .output()
        .map_err(|e| format!("failed to execute fuzz binary: {}", e))?;
    let _ = fs::remove_file(&tmp_bin);

    let stdout = String::from_utf8_lossy(&run.stdout);
    let stderr = String::from_utf8_lossy(&run.stderr);
    let mut passed = 0;
    let mut skipped_pre = 0;
    let mut failed = 0;
    let mut saw_summary = false;
    let mut counterexamples = Vec::new();
    let mut shrink_steps = Vec::new();
    let mut failed_iters = Vec::new();

    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix("COUNTEREXAMPLE|") {
            let parts: Vec<&str> = rest.splitn(4, '|').collect();
            if parts.len() == 4 {
                counterexamples.push((
                    parts[0].to_string(),
                    parts[1].to_string(),
                    parts[2].parse().unwrap_or(0),
                    parts[3].to_string(),
                ));
                shrink_steps.push(0);
                failed_iters.push(0);
            }
        } else if let Some(rest) = line.strip_prefix("FAILED_ITER|") {
            if let Some(last) = failed_iters.last_mut() {
                *last = rest.trim().parse().unwrap_or(0);
            }
        } else if let Some(rest) = line.strip_prefix("SHRINK_STEPS|") {
            if let Some(last) = shrink_steps.last_mut() {
                *last = rest.trim().parse().unwrap_or(0);
            }
        } else if let Some(rest) = line.strip_prefix("SUMMARY|") {
            let parts: Vec<&str> = rest.split('|').collect();
            if parts.len() == 3 {
                passed = parts[0].parse().unwrap_or(0);
                skipped_pre = parts[1].parse().unwrap_or(0);
                failed = parts[2].parse().unwrap_or(0);
                saw_summary = true;
            }
        }
    }

    if !run.status.success() || (target_count > 0 && !saw_summary) {
        if failed == 0 {
            failed = 1;
        }
        let reason = stderr
            .lines()
            .find(|l| !l.trim().is_empty())
            .map(|l| l.trim().to_string())
            .unwrap_or_else(|| format!("fuzz harness exited abnormally ({})", run.status));
        counterexamples.push((
            "<harness>".to_string(),
            format!("status={}", run.status),
            0,
            reason,
        ));
        shrink_steps.push(0);
        failed_iters.push(0);
    }

    let report = FuzzReport {
        ok: failed == 0,
        targets: target_count,
        passed,
        skipped_pre,
        failed,
        counterexamples,
        shrink_steps,
        failed_iters,
        seed,
        replay_token,
    };
    Ok((report, target_names))
}

#[allow(dead_code)]
pub fn run_fuzz(
    module: &Module,
    type_info: &TypeInfo,
    iters: usize,
) -> Result<FuzzReport, String> {
    run_fuzz_with_seed(module, type_info, iters, DEFAULT_FUZZ_SEED)
}

pub fn run_fuzz_with_seed(
    module: &Module,
    type_info: &TypeInfo,
    iters: usize,
    seed: u64,
) -> Result<FuzzReport, String> {
    let (report, _) = run_harness(module, type_info, iters, seed, HarnessMode::Contracts)?;
    Ok(report)
}

pub fn run_property_harness(
    module: &Module,
    type_info: &TypeInfo,
    iters: usize,
    seed: u64,
) -> Result<(FuzzReport, Vec<String>), String> {
    run_harness(module, type_info, iters, seed, HarnessMode::Properties)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_src(src: &str) -> Module {
        let tokens = crate::lexer::tokenize("fuzz_vt.nc", src).unwrap();
        crate::parser::parse_module("fuzz_vt.nc", &tokens).unwrap()
    }

    #[test]
    fn validated_int_seeds_cover_boundaries_and_interior() {
        let src = r#"
mod fv
pub type Percent = i64 where self >= 0 && self <= 100
"#;
        let m = parse_src(src);
        let dom = crate::validated::analyze_validated_type(&m.validated_types[0]).unwrap();
        let crate::validated::AnalyzedDomain::Int(d) = dom else {
            panic!("expected int domain");
        };
        let seeds = validated_int_seeds(&d);
        assert!(seeds.contains(&0), "{:?}", seeds);
        assert!(seeds.contains(&100), "{:?}", seeds);
        assert!(seeds.contains(&1), "{:?}", seeds);
        assert!(seeds.contains(&99), "{:?}", seeds);
        assert!(seeds.contains(&50), "{:?}", seeds);
        assert!(seeds.iter().all(|&v| d.contains(v)), "{:?}", seeds);
    }

    #[test]
    fn validated_int_mod_seeds_stay_valid() {
        let src = r#"
mod fv_mod
pub type EvenPct = i64 where self >= 0 && self <= 100 && self % 2 == 0
"#;
        let m = parse_src(src);
        let dom = crate::validated::analyze_validated_type(&m.validated_types[0]).unwrap();
        let crate::validated::AnalyzedDomain::Int(d) = dom else {
            panic!("expected int domain");
        };
        let seeds = validated_int_seeds(&d);
        assert!(seeds.contains(&0), "{:?}", seeds);
        assert!(seeds.contains(&100), "{:?}", seeds);
        assert!(seeds.contains(&2), "{:?}", seeds);
        assert!(seeds.contains(&98), "{:?}", seeds);
        assert!(seeds.iter().all(|&v| d.contains(v)), "{:?}", seeds);
    }

    #[test]
    fn validated_float_seeds_cover_finite_boundaries_and_interior() {
        let src = r#"
mod fv_f
pub type Unit = f64 where self >= 0.0 && self <= 1.0
"#;
        let m = parse_src(src);
        let dom = crate::validated::analyze_validated_type(&m.validated_types[0]).unwrap();
        let crate::validated::AnalyzedDomain::Float(d) = dom else {
            panic!("expected float domain");
        };
        let seeds = validated_float_seeds(&d);
        assert!(seeds.contains(&0.0), "{:?}", seeds);
        assert!(seeds.contains(&1.0), "{:?}", seeds);
        assert!(seeds.contains(&0.5), "{:?}", seeds);
        assert!(seeds.iter().all(|&v| d.contains(v)), "{:?}", seeds);
    }

    #[test]
    fn emit_harness_seeds_validated_type_boundaries() {
        let src = r#"
mod fv_emit
pub type Percent = i64 where self >= 0 && self <= 100
pub fn complement(p: Percent) -> i64
    post (r) => r >= 0 && r <= 100
{
    return 100 - p.raw()
}
"#;
        let mut m = parse_src(src);
        let _ = crate::lower::lower_module("fuzz_vt.nc", &mut m, &std::collections::BTreeMap::new(), true);
        let ti = crate::checker::check_module("fuzz_vt.nc", &m).type_info;
        let (c_code, targets) = emit_harness_c(
            &m,
            &ti,
            32,
            DEFAULT_FUZZ_SEED,
            HarnessMode::Contracts,
        );
        assert_eq!(targets, vec!["complement".to_string()]);
        assert!(c_code.contains("__nc_fuzz_vt_Percent"), "{}", c_code);
        assert!(c_code.contains("0LL, 100LL, 1LL, 99LL"), "{}", c_code);
        assert!(
            c_code.contains("nc_struct_Percent __a0 = { ._v = __nc_fuzz_vt_Percent(__i + 0) };"),
            "{}",
            c_code
        );
        assert!(c_code.contains("__a0._v"), "{}", c_code);
    }
}
