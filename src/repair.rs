use crate::diag::{json_escape, Diagnostic};
use std::collections::HashSet;
use std::path::Path;

#[derive(Debug, Clone, Copy)]
pub struct ExplainEntry {
    pub code: &'static str,
    pub title: &'static str,
    pub category: &'static str,
    pub auto_fixable: bool,
    pub security_boundary: bool,
    pub why: &'static str,
    pub bad_example: &'static str,
    pub good_example: &'static str,
    pub ai_guidance: &'static str,
}

pub const EXPLAIN_CATALOG: &[ExplainEntry] = &[
    ExplainEntry {
        code: "E102_PARSE_ERROR",
        title: "Syntax error or missing module header",
        category: "syntax",
        auto_fixable: true,
        security_boundary: false,
        why: "Every .nc file must begin with `mod <name>` and follow valid NC grammar.",
        bad_example: "pub fn main() uses [IO] {\n    print(\"hi\")\n}",
        good_example: "mod app\n\npub fn main() uses [IO] {\n    print(\"hi\")\n}",
        ai_guidance: "Ensure line 1 declares `mod <name>` and check brackets/delimiters around the reported line.",
    },
    ExplainEntry {
        code: "E201_UNKNOWN_SYMBOL",
        title: "Undefined variable, function, type, or module symbol",
        category: "resolution",
        auto_fixable: true,
        security_boundary: false,
        why: "The referenced identifier is not in scope in the current module or its imports.",
        bad_example: "mod app\npub fn main() {\n    let _ = json_parse_i64(\"42\")\n}",
        good_example: "mod app\nimport json_codec\npub fn main() {\n    let _ = json_parse_i64(\"42\")\n}",
        ai_guidance: "Add the missing `import <module>` if it is a stdlib/builtin symbol, or fix the typo in the identifier.",
    },
    ExplainEntry {
        code: "E202_TYPE_MISMATCH",
        title: "Expression type does not match expected type",
        category: "types",
        auto_fixable: false,
        security_boundary: false,
        why: "NC does not perform implicit lossy coercions between distinct types or nominal newtypes.",
        bad_example: "let x: i64 = \"42\"",
        good_example: "let x: i64 = 42",
        ai_guidance: "Match the declared type explicitly or convert via a checked parser/constructor.",
    },
    ExplainEntry {
        code: "E203_IMMUTABLE_ASSIGN",
        title: "Assignment to immutable binding",
        category: "mutability",
        auto_fixable: true,
        security_boundary: false,
        why: "Bindings declared with `let` are immutable by default; reassignment requires `let mut`.",
        bad_example: "let count = 0\ncount = count + 1",
        good_example: "let mut count = 0\ncount = count + 1",
        ai_guidance: "Change `let <name>` to `let mut <name>` at the binding declaration (`nc fix --safe` handles this automatically).",
    },
    ExplainEntry {
        code: "E204_MISSING_CAPABILITY",
        title: "Function performs effect not declared in `uses [...]`",
        category: "security",
        auto_fixable: false,
        security_boundary: true,
        why: "NC enforces static least-privilege capabilities transitively across the call graph. Callers must explicitly declare every effect.",
        bad_example: "fn load() -> res[str, str] {\n    return fs_read(\"data.txt\")\n}",
        good_example: "fn load() -> res[str, str]\n    uses [FS.Read]\n{\n    return fs_read(\"data.txt\")\n}",
        ai_guidance: "Never auto-escalate privileges blindly. Confirm whether the function should have the capability, prefer scoped targets like `FS.Read(\"./data/*\")`, or refactor to take data as a parameter.",
    },
    ExplainEntry {
        code: "E205_ARITY_MISMATCH",
        title: "Wrong number of arguments in call",
        category: "types",
        auto_fixable: false,
        security_boundary: false,
        why: "The call site supplies fewer or more arguments than the callee's parameter list expects.",
        bad_example: "fn add(a: i64, b: i64) -> i64 { return a + b }\nlet _ = add(1)",
        good_example: "fn add(a: i64, b: i64) -> i64 { return a + b }\nlet _ = add(1, 2)",
        ai_guidance: "Inspect the function signature and pass the exact number of arguments.",
    },
    ExplainEntry {
        code: "E206_UNKNOWN_CAPABILITY",
        title: "Unrecognized capability name in `uses [...]`",
        category: "security",
        auto_fixable: false,
        security_boundary: true,
        why: "The capability name in `uses [...]` does not match any valid NC capability.",
        bad_example: "pub fn main() uses [FileRead] {}",
        good_example: "pub fn main() uses [FS.Read] {}",
        ai_guidance: "Use canonical capability names (IO, FS.Read, FS.Write, Net.Http, Net.Https, Net.Listen, Env, Clock, CLI, Proc, FFI).",
    },
    ExplainEntry {
        code: "E210_POLICY_DENIED_CAPABILITY",
        title: "Capability denied by project or CLI policy",
        category: "security",
        auto_fixable: false,
        security_boundary: true,
        why: "A function declares a capability in `uses [...]` that is excluded by `[policy]` (`allow`/`deny`) in `nc.toml` or `--allow`/`--deny` flags.",
        bad_example: "// With --allow \"IO\":\npub fn main() uses [IO, Proc] {}",
        good_example: "// Refactor to stay within allowed policy, or explicitly approve the capability:\npub fn main() uses [IO] {}",
        ai_guidance: "Do not silently widen `[policy]` allowlists. Refactor the function to remove the denied capability or request explicit human approval.",
    },
    ExplainEntry {
        code: "E213_INVALID_MANIFEST",
        title: "Malformed or missing `nc.toml` manifest",
        category: "manifest",
        auto_fixable: false,
        security_boundary: false,
        why: "The project manifest is missing required `[package]` fields or contains invalid TOML.",
        bad_example: "[package]\nversion = \"1.0.0\"",
        good_example: "[package]\nname = \"my_app\"\nversion = \"1.0.0\"",
        ai_guidance: "Fix the TOML syntax and ensure `[package]` specifies both `name` and `version`.",
    },
    ExplainEntry {
        code: "E214_DEPENDENCY_CAP_EXCEEDED",
        title: "Dependency uses capabilities beyond `[dep_caps]` budget",
        category: "security",
        auto_fixable: false,
        security_boundary: true,
        why: "A third-party dependency requested an effect not permitted by the project's `[dep_caps]` allowlist.",
        bad_example: "[dep_caps]\nhelper = [\"IO\"] # but helper uses Net.Http",
        good_example: "# Audit the dependency before expanding [dep_caps], or remove the unexpected effect.",
        ai_guidance: "Do not silently expand `[dep_caps]`; audit the dependency diff with `nc cap-diff` first.",
    },
    ExplainEntry {
        code: "E215_NON_SEND_SPAWN_ARG",
        title: "Non-Send value captured or passed to `spawn`",
        category: "concurrency",
        auto_fixable: false,
        security_boundary: false,
        why: "Values crossing thread boundaries must be Send-safe; raw pointers, closures, and unowned handles cannot be spawned.",
        bad_example: "spawn(closure_val)",
        good_example: "spawn(worker_fn(owned_copy))",
        ai_guidance: "Pass owned value types or channel handles into `spawn` instead of closures or raw pointers.",
    },
    ExplainEntry {
        code: "E216_SECRET_LEAK",
        title: "`secret[T]` value leaked to output, log, or sink",
        category: "security",
        auto_fixable: false,
        security_boundary: true,
        why: "Values wrapped in `secret[T]` cannot be printed, formatted, logged, or sent to external sinks to prevent credential exposure.",
        bad_example: "pub fn show(token: secret[str]) uses [IO] {\n    print(token)\n}",
        good_example: "pub fn show(_token: secret[str]) uses [IO] {\n    print(\"[REDACTED]\")\n}",
        ai_guidance: "Never insert `declassify(...)` automatically. Redact the log or compare secrets with constant-time `ct_eq`.",
    },
    ExplainEntry {
        code: "E217_SECRET_IN_CONTROL_FLOW",
        title: "Branching or matching on `secret[T]`",
        category: "security",
        auto_fixable: false,
        security_boundary: true,
        why: "Secret-dependent branches leak timing side channels.",
        bad_example: "if secret_flag { ... }",
        good_example: "let ok = ct_eq(a, b)",
        ai_guidance: "Replace secret-dependent branching with constant-time comparison or selection.",
    },
    ExplainEntry {
        code: "E218_SECRET_INDEX",
        title: "Indexing memory using a `secret[T]` offset",
        category: "security",
        auto_fixable: false,
        security_boundary: true,
        why: "Secret-dependent array indexing leaks cache-timing side channels.",
        bad_example: "let b = table[secret_idx]",
        good_example: "// Scan table in constant time or use audited crypto primitives",
        ai_guidance: "Avoid indexing tables with secret values; use constant-time primitives.",
    },
    ExplainEntry {
        code: "E219_USE_AFTER_MOVE",
        title: "Linear resource used more than once or dropped unconsumed",
        category: "ownership",
        auto_fixable: false,
        security_boundary: true,
        why: "`linear struct` values (e.g. nonces, leases, tokens) must be consumed exactly once to prevent double-spend or resource leaks.",
        bad_example: "let n = Nonce { val: 1 }\nuse_nonce(n)\nuse_nonce(n)",
        good_example: "let n = Nonce { val: 1 }\nuse_nonce(n)",
        ai_guidance: "Consume each linear value exactly once along every control-flow path.",
    },
    ExplainEntry {
        code: "E221_CAPABILITY_SCOPE_EXCEEDED",
        title: "Call target falls outside declared capability scope",
        category: "security",
        auto_fixable: false,
        security_boundary: true,
        why: "The path, host, or FFI library target does not match the scoped capability declared in `uses [...]`.",
        bad_example: "fn f() uses [FS.Read(\"./public/*\")] { let _ = fs_read(\"/etc/passwd\") }",
        good_example: "fn f() uses [FS.Read(\"./public/*\")] { let _ = fs_read(\"./public/index.html\") }",
        ai_guidance: "Constrain the target path/host to the declared scope; never widen scopes without explicit review.",
    },
    ExplainEntry {
        code: "E223_UNTRUSTED_SINK",
        title: "`untrusted[T]` value passed directly to a privileged sink",
        category: "security",
        auto_fixable: false,
        security_boundary: true,
        why: "External inputs (HTTP params, CLI args, AI outputs) carry `untrusted[T]` taint and cannot flow into FS, Net, SQL, or Proc sinks unvalidated.",
        bad_example: "fn fetch(raw_id: untrusted[str]) uses [IO] {\n    print(raw_id)\n}",
        good_example: "type UserId = i64 where self > 0\n\nfn fetch(raw_id: untrusted[str]) -> res[i64, str] {\n    let id = UserId.parse(raw_id)?\n    return Ok(id.raw())\n}",
        ai_guidance: "Never insert `trust(...)` blindly. For numeric IDs/ports/ranges, define a Validated Type (`type T = i64 where ...`) and discharge taint via `T.parse(raw)?` or `T.new(x)?`.",
    },
    ExplainEntry {
        code: "E224_CANARY_SECRET_MIX",
        title: "Honeytoken `canary[T]` mixed with `secret[T]`",
        category: "security",
        auto_fixable: false,
        security_boundary: true,
        why: "Canary honeytokens must stay isolated from real secrets to prevent false alerts or real-secret exposure.",
        bad_example: "let mixed = combine(canary_val, secret_val)",
        good_example: "// Keep canary and secret data paths strictly separate.",
        ai_guidance: "Separate canary tracking from real secret storage and processing.",
    },
    ExplainEntry {
        code: "E260_TRAIT_BOUND_NOT_SATISFIED",
        title: "Type does not implement required trait bound",
        category: "types",
        auto_fixable: false,
        security_boundary: false,
        why: "A generic function or operator requires a trait that the concrete type does not implement.",
        bad_example: "sort_by_key(unorderable_items)",
        good_example: "#[derive(Ord, Eq)]\npub struct Item { id: i64 }",
        ai_guidance: "Implement the required `trait` or add `#[derive(...)]` on the struct.",
    },
    ExplainEntry {
        code: "E262_NO_HEAP_VIOLATION",
        title: "Heap allocation or RC operation inside `#[no_heap]` function",
        category: "memory",
        auto_fixable: false,
        security_boundary: true,
        why: "`#[no_heap]` guarantees zero heap/RC allocations across the transitive call graph for real-time or embedded code.",
        bad_example: "#[no_heap]\npub fn bad() -> vec[i64] {\n    return vec_new()\n}",
        good_example: "#[no_heap]\npub fn good(a: i64, b: i64) -> i64 {\n    return a + b\n}",
        ai_guidance: "Use stack-only scalars, fixed arrays, or non-allocating helpers inside `#[no_heap]` functions.",
    },
    ExplainEntry {
        code: "E263_SYMBOL_CONFLICT",
        title: "Duplicate symbol definition across modules or scope",
        category: "resolution",
        auto_fixable: false,
        security_boundary: false,
        why: "Two declarations share the same name with incompatible definitions.",
        bad_example: "struct User { id: i64 }\nstruct User { name: str }",
        good_example: "struct UserRecord { id: i64 }\nstruct UserProfile { name: str }",
        ai_guidance: "Rename one of the conflicting definitions or deduplicate shared types into a common module.",
    },
    ExplainEntry {
        code: "E264_OPAQUE_BY_VALUE",
        title: "`opaque type` passed or stored by value",
        category: "ffi",
        auto_fixable: false,
        security_boundary: false,
        why: "Opaque C types have unknown size at compile time and can only be manipulated behind pointers.",
        bad_example: "fn f(h: OpaqueHandle) {}",
        good_example: "fn f(h: Ptr[OpaqueHandle]) {}",
        ai_guidance: "Wrap opaque types in `Ptr[T]` or `MutPtr[T]`.",
    },
    ExplainEntry {
        code: "E265_NON_FFI_SAFE_REPR_C",
        title: "Managed NC field inside `#[repr(C)]` struct",
        category: "ffi",
        auto_fixable: false,
        security_boundary: false,
        why: "`#[repr(C)]` structs must contain only C-ABI-compatible scalars or pointers.",
        bad_example: "#[repr(C)]\nstruct Bad { name: str }",
        good_example: "#[repr(C)]\nstruct Good { len: u64, ptr: Ptr[u8] }",
        ai_guidance: "Replace RC-managed fields (`str`, `vec`, `map`) with C-ABI scalars or raw pointers.",
    },
    ExplainEntry {
        code: "E266_REGISTRY_SIGNATURE_REQUIRED",
        title: "Unsigned or tampered registry record rejected by `nc lock`",
        category: "security",
        auto_fixable: false,
        security_boundary: true,
        why: "NC requires ML-DSA-65 cryptographic signatures on registry packages by default.",
        bad_example: "nc lock # against unsigned third-party record",
        good_example: "nc publish --key <mldsa65.key> # or --allow-unsigned-dev for local dev only",
        ai_guidance: "Do not disable signature verification in production; verify package provenance.",
    },
    ExplainEntry {
        code: "E270_CONST_EVAL",
        title: "Invalid or overflowing `const` initializer",
        category: "constants",
        auto_fixable: false,
        security_boundary: false,
        why: "`const` initializers must be pure compile-time expressions that do not overflow.",
        bad_example: "const X: i64 = 1 / 0",
        good_example: "const X: i64 = 1024",
        ai_guidance: "Use a pure, non-overflowing constant expression.",
    },
    ExplainEntry {
        code: "E4101_VALIDATED_LITERAL",
        title: "Compile-time literal violates Validated Type predicate",
        category: "validated_types",
        auto_fixable: false,
        security_boundary: true,
        why: "Direct literal construction `T(lit)` is checked against the `where` domain at compile time.",
        bad_example: "type Port = i64 where self >= 1 && self <= 65535\nlet p = Port(70000)",
        good_example: "type Port = i64 where self >= 1 && self <= 65535\nlet p = Port(8080)",
        ai_guidance: "Supply a literal inside the declared domain or use runtime `Port.new(x)?`.",
    },
    ExplainEntry {
        code: "E4102_UNSATISFIABLE_PREDICATE",
        title: "Validated Type predicate has an empty domain",
        category: "validated_types",
        auto_fixable: false,
        security_boundary: false,
        why: "The interval + modulo solver proved no value of the base type can ever satisfy the `where` clause.",
        bad_example: "type Impossible = i64 where self > 10 && self < 5",
        good_example: "type Range = i64 where self >= 5 && self <= 10",
        ai_guidance: "Fix contradictory lower/upper bounds or incompatible modulo constraints.",
    },
    ExplainEntry {
        code: "E4104_VALIDATED_BYPASS",
        title: "Attempted bypass of Validated Type constructor",
        category: "validated_types",
        auto_fixable: true,
        security_boundary: true,
        why: "Validated Types cannot be constructed via raw struct literals, and `trust(...)` must not wrap arguments to `T.parse(...)` or `T.new(...)` because they discharge `untrusted[T]` directly.",
        bad_example: "let id = UserId.parse(trust(raw_id))?",
        good_example: "let id = UserId.parse(raw_id)?",
        ai_guidance: "Remove `trust(...)` and pass the raw/tainted value directly to `T.parse(...)` or `T.new(...)` (`nc fix --safe` unwraps redundant `trust(...)` automatically).",
    },
    ExplainEntry {
        code: "E4105_VALIDATED_MISMATCH",
        title: "Static widening `Target.from(src)` is not a proven subset",
        category: "validated_types",
        auto_fixable: false,
        security_boundary: true,
        why: "`Target.from(src)` is only allowed when the compiler proves `domain(src) ⊆ domain(Target)`.",
        bad_example: "type AnyPos = i64 where self > 0\ntype Port = i64 where self >= 1 && self <= 65535\nlet p = Port.from(pos_val)",
        good_example: "let p = Port.new(pos_val.raw())?",
        ai_guidance: "Use runtime re-validation `Target.new(src.raw())?` when narrowing or crossing non-subset domains.",
    },
    ExplainEntry {
        code: "E4106_INVALID_PREDICATE",
        title: "Unsupported base type or expression in Validated Type `where` clause",
        category: "validated_types",
        auto_fixable: false,
        security_boundary: false,
        why: "Validated Types currently support numeric base types (`i64`, `u8`, `u32`, `u64`, `f32`, `f64`) with pure predicates over `self`.",
        bad_example: "type Name = str where str_len(self) > 0",
        good_example: "type UserId = i64 where self > 0",
        ai_guidance: "Use a supported numeric base type and pure comparisons (`<`, `<=`, `>`, `>=`, `==`, `!=`, `%`, `&&`, `||`, `!`) over `self`.",
    },
];

pub fn lookup_explain(query: &str) -> Option<&'static ExplainEntry> {
    let q = query.trim().to_ascii_uppercase();
    if q.is_empty() {
        return None;
    }
    // Exact match first.
    if let Some(e) = EXPLAIN_CATALOG.iter().find(|e| e.code == q) {
        return Some(e);
    }
    // Prefix match (e.g. "E223" -> "E223_UNTRUSTED_SINK", "E4104" -> "E4104_VALIDATED_BYPASS").
    let prefix = format!("{}_", q);
    EXPLAIN_CATALOG.iter().find(|e| e.code.starts_with(&prefix))
}

pub fn format_explain_human(e: &ExplainEntry) -> String {
    let mut out = String::new();
    out.push_str(&format!("{} — {}\n", e.code, e.title));
    out.push_str(&format!(
        "Category: {} | Auto-fixable (`nc fix --safe`): {} | Security boundary: {}\n\n",
        e.category,
        if e.auto_fixable { "yes" } else { "no" },
        if e.security_boundary { "yes" } else { "no" }
    ));
    out.push_str("Why:\n");
    out.push_str(&format!("  {}\n\n", e.why));
    out.push_str("Triggers error:\n");
    for line in e.bad_example.lines() {
        out.push_str(&format!("  {}\n", line));
    }
    out.push_str("\nRecommended fix:\n");
    for line in e.good_example.lines() {
        out.push_str(&format!("  {}\n", line));
    }
    out.push_str(&format!("\nAI guidance:\n  {}\n", e.ai_guidance));
    out
}

pub fn format_explain_json(e: &ExplainEntry) -> String {
    format!(
        "{{\"ok\":true,\"code\":\"{}\",\"title\":\"{}\",\"category\":\"{}\",\"auto_fixable\":{},\"security_boundary\":{},\"why\":\"{}\",\"bad_example\":\"{}\",\"good_example\":\"{}\",\"ai_guidance\":\"{}\"}}",
        json_escape(e.code),
        json_escape(e.title),
        json_escape(e.category),
        e.auto_fixable,
        e.security_boundary,
        json_escape(e.why),
        json_escape(e.bad_example),
        json_escape(e.good_example),
        json_escape(e.ai_guidance),
    )
}

pub fn format_explain_list_human() -> String {
    let mut out = String::from("Available diagnostic codes (`nc explain <CODE>`):\n");
    for e in EXPLAIN_CATALOG {
        let tag = if e.auto_fixable {
            "[safe-fix]"
        } else if e.security_boundary {
            "[security]"
        } else {
            "[manual]  "
        };
        out.push_str(&format!("  {:<32} {} {}\n", e.code, tag, e.title));
    }
    out
}

pub fn format_explain_list_json() -> String {
    let items: Vec<String> = EXPLAIN_CATALOG
        .iter()
        .map(|e| {
            format!(
                "{{\"code\":\"{}\",\"title\":\"{}\",\"category\":\"{}\",\"auto_fixable\":{},\"security_boundary\":{}}}",
                json_escape(e.code),
                json_escape(e.title),
                json_escape(e.category),
                e.auto_fixable,
                e.security_boundary
            )
        })
        .collect();
    format!(
        "{{\"ok\":true,\"count\":{},\"codes\":[{}]}}",
        EXPLAIN_CATALOG.len(),
        items.join(",")
    )
}

#[derive(Debug, Clone)]
pub struct TextEdit {
    pub start: usize,
    pub end: usize,
    pub replacement: String,
    pub code: &'static str,
    pub line: usize,
    pub description: String,
}

#[derive(Debug, Clone)]
pub struct SkippedDiag {
    pub code: &'static str,
    pub line: usize,
    pub reason: &'static str,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct RepairPlan {
    pub edits: Vec<TextEdit>,
    pub skipped: Vec<SkippedDiag>,
    pub patched_source: String,
}

fn line_offsets(src: &str) -> Vec<usize> {
    let mut offsets = vec![0usize];
    for (idx, b) in src.bytes().enumerate() {
        if b == b'\n' {
            offsets.push(idx + 1);
        }
    }
    offsets
}

fn line_slice<'a>(src: &'a str, offsets: &[usize], line_1based: usize) -> Option<(usize, &'a str)> {
    if line_1based == 0 || line_1based > offsets.len() {
        return None;
    }
    let start = offsets[line_1based - 1];
    let end = if line_1based < offsets.len() {
        offsets[line_1based]
    } else {
        src.len()
    };
    Some((start, &src[start..end]))
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn plan_immutable_assign(src: &str, offsets: &[usize], d: &Diagnostic) -> Option<TextEdit> {
    let patch = d.suggested_patch.as_deref()?;
    let rest = patch.strip_prefix("declare with 'let mut ")?;
    let name = rest.split_whitespace().next()?.trim();
    if name.is_empty() {
        return None;
    }
    let needle = format!("let {}", name);
    let max_line = d.line.min(offsets.len());
    for line_no in (1..=max_line).rev() {
        let (line_start, line_str) = line_slice(src, offsets, line_no)?;
        if let Some(pos) = line_str.find(&needle) {
            let before_ok = pos == 0 || !is_ident_char(line_str.as_bytes()[pos - 1]);
            let after_idx = pos + needle.len();
            let after_ok = after_idx >= line_str.len()
                || !is_ident_char(line_str.as_bytes()[after_idx]);
            if before_ok && after_ok {
                let insert_at = line_start + pos + 4; // right after "let "
                return Some(TextEdit {
                    start: insert_at,
                    end: insert_at,
                    replacement: "mut ".to_string(),
                    code: d.code,
                    line: line_no,
                    description: format!("mark binding '{}' as mutable (`let mut {}`)", name, name),
                });
            }
        }
    }
    None
}

/// Unwraps `trust(<inner>)` inside `T.parse(trust(<inner>))` or `T.new(trust(<inner>))`.
/// This *removes* an unsafe `trust(...)` bypass rather than adding one.
fn plan_unwrap_trust_in_validated(src: &str, offsets: &[usize], d: &Diagnostic) -> Option<TextEdit> {
    if !d.message.contains("do not wrap argument in trust()") {
        return None;
    }
    let (line_start, line_str) = line_slice(src, offsets, d.line)?;
    let search_from = d.col.saturating_sub(1).min(line_str.len());
    let rel = line_str[search_from..]
        .find("trust(")
        .map(|i| search_from + i)
        .or_else(|| line_str.find("trust("))?;
    let open_paren = line_start + rel + "trust".len();
    let bytes = src.as_bytes();
    if bytes.get(open_paren) != Some(&b'(') {
        return None;
    }
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    let mut close_paren = None;
    for i in open_paren..bytes.len() {
        let b = bytes[i];
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    close_paren = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }
    let close = close_paren?;
    let inner = src[open_paren + 1..close].trim().to_string();
    if inner.is_empty() {
        return None;
    }
    Some(TextEdit {
        start: line_start + rel,
        end: close + 1,
        replacement: inner.clone(),
        code: d.code,
        line: d.line,
        description: format!("remove redundant trust(...) wrapper around '{}'", inner),
    })
}

fn plan_missing_import(src: &str, offsets: &[usize], d: &Diagnostic) -> Option<TextEdit> {
    let patch = d.suggested_patch.as_deref()?;
    let module = patch.strip_prefix("add 'import ")?.strip_suffix('\'')?;
    if module.is_empty()
        || !module
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return None;
    }
    let import_line = format!("import {}\n", module);
    if src.lines().any(|l| l.trim() == format!("import {}", module)) {
        return None;
    }
    // Insert right after the last `import ...` or `mod ...` line.
    let mut insert_line = 0usize;
    for (idx, line) in src.lines().enumerate() {
        let t = line.trim();
        if t.starts_with("mod ") || t.starts_with("import ") {
            insert_line = idx + 1;
        }
    }
    let insert_pos = if insert_line == 0 {
        0
    } else if insert_line < offsets.len() {
        offsets[insert_line]
    } else {
        src.len()
    };
    Some(TextEdit {
        start: insert_pos,
        end: insert_pos,
        replacement: import_line,
        code: d.code,
        line: insert_line + 1,
        description: format!("add missing `import {}`", module),
    })
}

fn plan_missing_mod_header(src: &str, file_path: &Path, d: &Diagnostic) -> Option<TextEdit> {
    if d.line > 2 {
        return None;
    }
    let has_mod = src
        .lines()
        .find(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with("//")
        })
        .is_some_and(|l| l.trim().starts_with("mod "));
    if has_mod {
        return None;
    }
    if !d.message.contains("mod") {
        return None;
    }
    let raw_stem = file_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("app");
    let mut stem: String = raw_stem
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
        .collect();
    if stem.is_empty() || stem.as_bytes()[0].is_ascii_digit() {
        stem.insert_str(0, "m_");
    }
    Some(TextEdit {
        start: 0,
        end: 0,
        replacement: format!("mod {}\n\n", stem),
        code: d.code,
        line: 1,
        description: format!("prepend required module header `mod {}`", stem),
    })
}

fn security_refusal_reason(code: &str) -> Option<&'static str> {
    match code {
        "E204_MISSING_CAPABILITY"
        | "E206_UNKNOWN_CAPABILITY"
        | "E221_CAPABILITY_SCOPE_EXCEEDED"
        | "E214_DEPENDENCY_CAP_EXCEEDED" => {
            Some("security_boundary: capability escalation requires explicit human review")
        }
        "E223_UNTRUSTED_SINK"
        | "E216_SECRET_LEAK"
        | "E217_SECRET_IN_CONTROL_FLOW"
        | "E218_SECRET_INDEX"
        | "E224_CANARY_SECRET_MIX" => {
            Some("security_boundary: never auto-insert trust() or declassify()")
        }
        "E219_USE_AFTER_MOVE" | "E262_NO_HEAP_VIOLATION" | "E266_REGISTRY_SIGNATURE_REQUIRED" => {
            Some("security_boundary: safety invariant requires explicit developer fix")
        }
        _ => None,
    }
}

/// Computes a safe, non-escalating repair plan for diagnostics belonging to `file_path`.
pub fn plan_repairs(src: &str, file_path: &Path, diags: &[Diagnostic]) -> RepairPlan {
    let offsets = line_offsets(src);
    let mut candidates: Vec<TextEdit> = Vec::new();
    let mut skipped: Vec<SkippedDiag> = Vec::new();
    let mut seen_edits: HashSet<(usize, usize, String)> = HashSet::new();

    for d in diags {
        if let Some(reason) = security_refusal_reason(d.code) {
            skipped.push(SkippedDiag {
                code: d.code,
                line: d.line,
                reason,
                message: d.message.clone(),
            });
            continue;
        }

        let edit = match d.code {
            "E203_IMMUTABLE_ASSIGN" => plan_immutable_assign(src, &offsets, d),
            "E4104_VALIDATED_BYPASS" => plan_unwrap_trust_in_validated(src, &offsets, d),
            "E201_UNKNOWN_SYMBOL" => plan_missing_import(src, &offsets, d),
            "E102_PARSE_ERROR" => plan_missing_mod_header(src, file_path, d),
            _ => None,
        };

        if let Some(e) = edit {
            let key = (e.start, e.end, e.replacement.clone());
            if seen_edits.insert(key) {
                candidates.push(e);
            }
        } else {
            skipped.push(SkippedDiag {
                code: d.code,
                line: d.line,
                reason: "manual_review: no deterministic safe patch available",
                message: d.message.clone(),
            });
        }
    }

    // Sort edits by start offset ascending and drop any overlapping edits conservatively.
    candidates.sort_by_key(|e| (e.start, e.end));
    let mut non_overlapping: Vec<TextEdit> = Vec::new();
    let mut last_end = 0usize;
    for e in candidates {
        if e.start >= last_end {
            last_end = e.end;
            non_overlapping.push(e);
        }
    }

    // Apply edits from back to front so byte offsets stay valid.
    let mut patched = src.to_string();
    for e in non_overlapping.iter().rev() {
        patched.replace_range(e.start..e.end, &e.replacement);
    }

    RepairPlan {
        edits: non_overlapping,
        skipped,
        patched_source: patched,
    }
}

pub fn format_unified_diff(file_label: &str, before: &str, after: &str) -> String {
    if before == after {
        return String::new();
    }
    let old_lines: Vec<&str> = before.lines().collect();
    let new_lines: Vec<&str> = after.lines().collect();
    let mut out = String::new();
    let clean_label = file_label.trim_start_matches('/');
    out.push_str(&format!("--- a/{}\n", clean_label));
    out.push_str(&format!("+++ b/{}\n", clean_label));
    let max_len = old_lines.len().max(new_lines.len());
    let mut i = 0usize;
    while i < max_len {
        let ol = old_lines.get(i).copied();
        let nl = new_lines.get(i).copied();
        if ol == nl {
            i += 1;
            continue;
        }
        let start = i;
        while i < max_len && old_lines.get(i).copied() != new_lines.get(i).copied() {
            i += 1;
        }
        out.push_str(&format!(
            "@@ -{},{} +{},{} @@\n",
            start + 1,
            i.min(old_lines.len()).saturating_sub(start),
            start + 1,
            i.min(new_lines.len()).saturating_sub(start),
        ));
        for idx in start..i {
            if let Some(l) = old_lines.get(idx) {
                out.push_str(&format!("-{}\n", l));
            }
        }
        for idx in start..i {
            if let Some(l) = new_lines.get(idx) {
                out.push_str(&format!("+{}\n", l));
            }
        }
    }
    out
}

pub fn format_repair_json(
    mode: &str,
    file: &str,
    plan: &RepairPlan,
    before_errors: usize,
    after_errors: usize,
    verified: bool,
    written: bool,
    diff: &str,
) -> String {
    let applied_json: Vec<String> = plan
        .edits
        .iter()
        .map(|e| {
            format!(
                "{{\"code\":\"{}\",\"line\":{},\"description\":\"{}\"}}",
                json_escape(e.code),
                e.line,
                json_escape(&e.description)
            )
        })
        .collect();
    let skipped_json: Vec<String> = plan
        .skipped
        .iter()
        .map(|s| {
            format!(
                "{{\"code\":\"{}\",\"line\":{},\"reason\":\"{}\",\"message\":\"{}\"}}",
                json_escape(s.code),
                s.line,
                json_escape(s.reason),
                json_escape(&s.message)
            )
        })
        .collect();
    format!(
        "{{\"ok\":{},\"mode\":\"{}\",\"file\":\"{}\",\"before_errors\":{},\"after_errors\":{},\"verified\":{},\"written\":{},\"applied\":[{}],\"skipped\":[{}],\"diff\":\"{}\"}}",
        after_errors == 0,
        json_escape(mode),
        json_escape(file),
        before_errors,
        after_errors,
        verified,
        written,
        applied_json.join(","),
        skipped_json.join(","),
        json_escape(diff)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explain_lookup_supports_short_and_full_codes() {
        let e1 = lookup_explain("E223").expect("E223 should resolve");
        assert_eq!(e1.code, "E223_UNTRUSTED_SINK");
        assert!(e1.security_boundary);
        assert!(!e1.auto_fixable);

        let e2 = lookup_explain("e4104").expect("lowercase e4104 should resolve");
        assert_eq!(e2.code, "E4104_VALIDATED_BYPASS");
        assert!(e2.auto_fixable);

        let e3 = lookup_explain("E203_IMMUTABLE_ASSIGN").expect("full code should resolve");
        assert_eq!(e3.code, "E203_IMMUTABLE_ASSIGN");
        assert!(lookup_explain("E9999").is_none());
    }

    #[test]
    fn plan_repairs_fixes_mut_and_unwraps_trust_but_refuses_capability_escalation() {
        let src = "mod t\ntype UserId = i64 where self > 0\npub fn f(raw: untrusted[str]) -> res[UserId, str] {\n    let x = 1\n    x = 2\n    return UserId.parse(trust(raw))\n}\n";
        let diags = vec![
            Diagnostic::new("E203_IMMUTABLE_ASSIGN", "t.nc", 5, 5, "cannot assign to immutable 'x'")
                .with_patch("declare with 'let mut x = ...'"),
            Diagnostic::new(
                "E4104_VALIDATED_BYPASS",
                "t.nc",
                6,
                25,
                "do not wrap argument in trust() when calling UserId.parse()",
            ),
            Diagnostic::new(
                "E204_MISSING_CAPABILITY",
                "t.nc",
                4,
                5,
                "missing capability FS.Read",
            ),
        ];
        let plan = plan_repairs(src, Path::new("t.nc"), &diags);
        assert_eq!(plan.edits.len(), 2);
        assert_eq!(plan.skipped.len(), 1);
        assert_eq!(plan.skipped[0].code, "E204_MISSING_CAPABILITY");
        assert!(plan.skipped[0].reason.starts_with("security_boundary:"));
        assert!(plan.patched_source.contains("let mut x = 1"));
        assert!(plan.patched_source.contains("UserId.parse(raw)"));
        assert!(!plan.patched_source.contains("trust(raw)"));
    }
}
