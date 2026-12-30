#![allow(dead_code)]

//! Scoped Capability Handlers (Koka / Effekt-inspired safe mock/test shims).
//!
//! Enforces zero privilege escalation: a handler binding may only override a
//! capability that the target function/scope already declares in its `uses`
//! list, duplicates are rejected, and each `HandlerKind` must match its
//! capability family.

use std::collections::HashSet;
use std::fmt;

use crate::ast::FnDecl;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HandlerKind {
    FakeClock,
    MemoryFs,
    StubNet,
    CaptureLog,
}

impl HandlerKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            HandlerKind::FakeClock => "FakeClock",
            HandlerKind::MemoryFs => "MemoryFs",
            HandlerKind::StubNet => "StubNet",
            HandlerKind::CaptureLog => "CaptureLog",
        }
    }

    pub fn expected_family(&self) -> &'static str {
        match self {
            HandlerKind::FakeClock => "Clock",
            HandlerKind::MemoryFs => "FS.*",
            HandlerKind::StubNet => "Net.*",
            HandlerKind::CaptureLog => "IO / Log",
        }
    }

    pub fn matches_capability(&self, capability: &str) -> bool {
        match self {
            HandlerKind::FakeClock => capability == "Clock" || capability.starts_with("Clock."),
            HandlerKind::MemoryFs => capability == "FS" || capability.starts_with("FS."),
            HandlerKind::StubNet => capability == "Net" || capability.starts_with("Net."),
            HandlerKind::CaptureLog => {
                capability == "IO"
                    || capability == "Log"
                    || capability.starts_with("IO.")
                    || capability.starts_with("Log.")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapHandlerBinding {
    pub capability: String,
    pub handler_name: String,
    pub kind: HandlerKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandlerValidationError {
    pub capability: String,
    pub reason: String,
}

impl fmt::Display for HandlerValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "capability handler error for '{}': {}",
            self.capability, self.reason
        )
    }
}

impl std::error::Error for HandlerValidationError {}

/// Validates that `bindings` may be installed inside a scope declaring
/// `declared_caps`.
///
/// Rules enforced:
/// 1. Zero privilege escalation: every bound capability must already appear in
///    `declared_caps`.
/// 2. No duplicate bindings for the same capability.
/// 3. Handler kind must match the capability family (`Clock` -> `FakeClock`,
///    `FS.*` -> `MemoryFs`, `Net.*` -> `StubNet`, `IO`/`Log` -> `CaptureLog`).
/// 4. Handler name must be non-empty.
pub fn validate_handler_scope(
    declared_caps: &[String],
    bindings: &[CapHandlerBinding],
) -> Result<(), Vec<HandlerValidationError>> {
    let declared: HashSet<&str> = declared_caps.iter().map(|s| s.as_str()).collect();
    let mut seen: HashSet<&str> = HashSet::new();
    let mut errors: Vec<HandlerValidationError> = Vec::new();

    for binding in bindings {
        let cap = binding.capability.as_str();

        if binding.handler_name.trim().is_empty() {
            errors.push(HandlerValidationError {
                capability: binding.capability.clone(),
                reason: "handler name must not be empty".to_string(),
            });
        }

        if !seen.insert(cap) {
            errors.push(HandlerValidationError {
                capability: binding.capability.clone(),
                reason: format!("duplicate handler binding for capability '{}'", cap),
            });
        }

        if !declared.contains(cap) {
            errors.push(HandlerValidationError {
                capability: binding.capability.clone(),
                reason: format!(
                    "privilege escalation: capability '{}' is not declared in scope",
                    cap
                ),
            });
        }

        if !binding.kind.matches_capability(cap) {
            errors.push(HandlerValidationError {
                capability: binding.capability.clone(),
                reason: format!(
                    "handler kind '{}' does not match capability '{}' (expected {})",
                    binding.kind.as_str(),
                    cap,
                    binding.kind.expected_family()
                ),
            });
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Checks whether `f`'s declared capability list (`f.uses`) permits installing
/// all handler `bindings`.
pub fn check_fn_allows_handlers(
    f: &FnDecl,
    bindings: &[CapHandlerBinding],
) -> Result<(), Vec<HandlerValidationError>> {
    validate_handler_scope(&f.uses, bindings)
}

/// Emits self-contained ISO C99 structs and inline helper functions for each
/// distinct `HandlerKind` present in `bindings`.
pub fn emit_handler_shim_c(bindings: &[CapHandlerBinding]) -> String {
    let mut out = String::new();
    out.push_str("#ifndef NC_CAP_HANDLERS_SHIM_H\n");
    out.push_str("#define NC_CAP_HANDLERS_SHIM_H\n\n");
    out.push_str("#include <stddef.h>\n");
    out.push_str("#include <stdint.h>\n");
    out.push_str("#include <string.h>\n\n");

    let mut emitted_clock = false;
    let mut emitted_fs = false;
    let mut emitted_net = false;
    let mut emitted_log = false;

    for binding in bindings {
        match binding.kind {
            HandlerKind::FakeClock if !emitted_clock => {
                emitted_clock = true;
                out.push_str(
                    "/* Deterministic fake clock shim */\n\
typedef struct nc_fake_clock {\n\
    uint64_t now_ms;\n\
} nc_fake_clock_t;\n\
\n\
static inline void nc_fake_clock_set(nc_fake_clock_t *clk, uint64_t ms) {\n\
    if (clk) {\n\
        clk->now_ms = ms;\n\
    }\n\
}\n\
\n\
static inline void nc_fake_clock_advance(nc_fake_clock_t *clk, uint64_t delta_ms) {\n\
    if (clk) {\n\
        clk->now_ms += delta_ms;\n\
    }\n\
}\n\
\n\
static inline uint64_t nc_fake_clock_now_ms(const nc_fake_clock_t *clk) {\n\
    return clk ? clk->now_ms : 0u;\n\
}\n\n",
                );
            }
            HandlerKind::MemoryFs if !emitted_fs => {
                emitted_fs = true;
                out.push_str(
                    "/* Bounded in-memory filesystem shim */\n\
#ifndef NC_MEMORY_FS_MAX_FILES\n\
#define NC_MEMORY_FS_MAX_FILES 32\n\
#endif\n\
#ifndef NC_MEMORY_FS_MAX_PATH\n\
#define NC_MEMORY_FS_MAX_PATH 128\n\
#endif\n\
#ifndef NC_MEMORY_FS_MAX_DATA\n\
#define NC_MEMORY_FS_MAX_DATA 1024\n\
#endif\n\
\n\
typedef struct nc_memory_fs_entry {\n\
    char path[NC_MEMORY_FS_MAX_PATH];\n\
    unsigned char data[NC_MEMORY_FS_MAX_DATA];\n\
    size_t len;\n\
    int used;\n\
} nc_memory_fs_entry_t;\n\
\n\
typedef struct nc_memory_fs {\n\
    nc_memory_fs_entry_t files[NC_MEMORY_FS_MAX_FILES];\n\
    size_t count;\n\
} nc_memory_fs_t;\n\
\n\
static inline void nc_memory_fs_init(nc_memory_fs_t *fs) {\n\
    if (fs) {\n\
        memset(fs, 0, sizeof(*fs));\n\
    }\n\
}\n\
\n\
static inline int nc_memory_fs_write(nc_memory_fs_t *fs, const char *path, const unsigned char *data, size_t len) {\n\
    size_t path_len;\n\
    size_t i;\n\
    if (!fs || !path || (!data && len > 0) || len > NC_MEMORY_FS_MAX_DATA) {\n\
        return -1;\n\
    }\n\
    path_len = strlen(path);\n\
    if (path_len == 0 || path_len >= NC_MEMORY_FS_MAX_PATH) {\n\
        return -1;\n\
    }\n\
    for (i = 0; i < NC_MEMORY_FS_MAX_FILES; ++i) {\n\
        if (fs->files[i].used && strcmp(fs->files[i].path, path) == 0) {\n\
            if (len > 0) {\n\
                memcpy(fs->files[i].data, data, len);\n\
            }\n\
            fs->files[i].len = len;\n\
            return 0;\n\
        }\n\
    }\n\
    for (i = 0; i < NC_MEMORY_FS_MAX_FILES; ++i) {\n\
        if (!fs->files[i].used) {\n\
            memcpy(fs->files[i].path, path, path_len + 1);\n\
            if (len > 0) {\n\
                memcpy(fs->files[i].data, data, len);\n\
            }\n\
            fs->files[i].len = len;\n\
            fs->files[i].used = 1;\n\
            fs->count++;\n\
            return 0;\n\
        }\n\
    }\n\
    return -1;\n\
}\n\
\n\
static inline const unsigned char *nc_memory_fs_read(const nc_memory_fs_t *fs, const char *path, size_t *out_len) {\n\
    size_t i;\n\
    if (!fs || !path) {\n\
        return NULL;\n\
    }\n\
    for (i = 0; i < NC_MEMORY_FS_MAX_FILES; ++i) {\n\
        if (fs->files[i].used && strcmp(fs->files[i].path, path) == 0) {\n\
            if (out_len) {\n\
                *out_len = fs->files[i].len;\n\
            }\n\
            return fs->files[i].data;\n\
        }\n\
    }\n\
    return NULL;\n\
}\n\n",
                );
            }
            HandlerKind::StubNet if !emitted_net => {
                emitted_net = true;
                out.push_str(
                    "/* Bounded stub network shim */\n\
#ifndef NC_STUB_NET_MAX_ROUTES\n\
#define NC_STUB_NET_MAX_ROUTES 32\n\
#endif\n\
#ifndef NC_STUB_NET_MAX_URL\n\
#define NC_STUB_NET_MAX_URL 128\n\
#endif\n\
#ifndef NC_STUB_NET_MAX_BODY\n\
#define NC_STUB_NET_MAX_BODY 512\n\
#endif\n\
\n\
typedef struct nc_stub_net_route {\n\
    char url[NC_STUB_NET_MAX_URL];\n\
    int status_code;\n\
    char body[NC_STUB_NET_MAX_BODY];\n\
    size_t body_len;\n\
    int used;\n\
} nc_stub_net_route_t;\n\
\n\
typedef struct nc_stub_net {\n\
    nc_stub_net_route_t routes[NC_STUB_NET_MAX_ROUTES];\n\
    size_t count;\n\
    size_t calls;\n\
} nc_stub_net_t;\n\
\n\
static inline void nc_stub_net_init(nc_stub_net_t *net) {\n\
    if (net) {\n\
        memset(net, 0, sizeof(*net));\n\
    }\n\
}\n\
\n\
static inline int nc_stub_net_register(nc_stub_net_t *net, const char *url, int status_code, const char *body) {\n\
    size_t url_len;\n\
    size_t body_len;\n\
    size_t i;\n\
    if (!net || !url || !body) {\n\
        return -1;\n\
    }\n\
    url_len = strlen(url);\n\
    body_len = strlen(body);\n\
    if (url_len == 0 || url_len >= NC_STUB_NET_MAX_URL || body_len >= NC_STUB_NET_MAX_BODY) {\n\
        return -1;\n\
    }\n\
    for (i = 0; i < NC_STUB_NET_MAX_ROUTES; ++i) {\n\
        if (net->routes[i].used && strcmp(net->routes[i].url, url) == 0) {\n\
            net->routes[i].status_code = status_code;\n\
            memcpy(net->routes[i].body, body, body_len + 1);\n\
            net->routes[i].body_len = body_len;\n\
            return 0;\n\
        }\n\
    }\n\
    for (i = 0; i < NC_STUB_NET_MAX_ROUTES; ++i) {\n\
        if (!net->routes[i].used) {\n\
            memcpy(net->routes[i].url, url, url_len + 1);\n\
            net->routes[i].status_code = status_code;\n\
            memcpy(net->routes[i].body, body, body_len + 1);\n\
            net->routes[i].body_len = body_len;\n\
            net->routes[i].used = 1;\n\
            net->count++;\n\
            return 0;\n\
        }\n\
    }\n\
    return -1;\n\
}\n\
\n\
static inline int nc_stub_net_request(nc_stub_net_t *net, const char *url, const char **out_body) {\n\
    size_t i;\n\
    if (!net || !url) {\n\
        return -1;\n\
    }\n\
    net->calls++;\n\
    for (i = 0; i < NC_STUB_NET_MAX_ROUTES; ++i) {\n\
        if (net->routes[i].used && strcmp(net->routes[i].url, url) == 0) {\n\
            if (out_body) {\n\
                *out_body = net->routes[i].body;\n\
            }\n\
            return net->routes[i].status_code;\n\
        }\n\
    }\n\
    if (out_body) {\n\
        *out_body = NULL;\n\
    }\n\
    return 404;\n\
}\n\n",
                );
            }
            HandlerKind::CaptureLog if !emitted_log => {
                emitted_log = true;
                out.push_str(
                    "/* Bounded log capture buffer shim */\n\
#ifndef NC_CAPTURE_LOG_MAX_ENTRIES\n\
#define NC_CAPTURE_LOG_MAX_ENTRIES 64\n\
#endif\n\
#ifndef NC_CAPTURE_LOG_MAX_LEN\n\
#define NC_CAPTURE_LOG_MAX_LEN 256\n\
#endif\n\
\n\
typedef struct nc_capture_log {\n\
    char entries[NC_CAPTURE_LOG_MAX_ENTRIES][NC_CAPTURE_LOG_MAX_LEN];\n\
    size_t count;\n\
    size_t dropped;\n\
} nc_capture_log_t;\n\
\n\
static inline void nc_capture_log_init(nc_capture_log_t *log) {\n\
    if (log) {\n\
        log->count = 0;\n\
        log->dropped = 0;\n\
    }\n\
}\n\
\n\
static inline int nc_capture_log_write(nc_capture_log_t *log, const char *msg) {\n\
    size_t len;\n\
    if (!log || !msg) {\n\
        return -1;\n\
    }\n\
    if (log->count >= NC_CAPTURE_LOG_MAX_ENTRIES) {\n\
        log->dropped++;\n\
        return -1;\n\
    }\n\
    len = strlen(msg);\n\
    if (len >= NC_CAPTURE_LOG_MAX_LEN) {\n\
        len = NC_CAPTURE_LOG_MAX_LEN - 1;\n\
    }\n\
    memcpy(log->entries[log->count], msg, len);\n\
    log->entries[log->count][len] = '\\0';\n\
    log->count++;\n\
    return 0;\n\
}\n\
\n\
static inline const char *nc_capture_log_get(const nc_capture_log_t *log, size_t idx) {\n\
    if (!log || idx >= log->count) {\n\
        return NULL;\n\
    }\n\
    return log->entries[idx];\n\
}\n\
\n\
static inline void nc_capture_log_clear(nc_capture_log_t *log) {\n\
    if (log) {\n\
        log->count = 0;\n\
        log->dropped = 0;\n\
    }\n\
}\n\n",
                );
            }
            _ => {}
        }
    }

    if !bindings.is_empty() {
        out.push_str("/* Bound capability handlers */\n");
        for binding in bindings {
            let cap = binding.capability.replace("*/", "* /");
            let name = binding.handler_name.replace("*/", "* /");
            out.push_str(&format!(
                "/* capability: {} -> handler: {} (kind: {}) */\n",
                cap,
                name,
                binding.kind.as_str()
            ));
        }
        out.push('\n');
    }

    out.push_str("#endif /* NC_CAP_HANDLERS_SHIM_H */\n");
    out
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
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Renders `bindings` as a JSON array of objects containing `capability`,
/// `handler_name`, and `kind`.
pub fn render_handlers_json(bindings: &[CapHandlerBinding]) -> String {
    let mut out = String::from("[");
    for (idx, binding) in bindings.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"capability\":\"{}\",\"handler_name\":\"{}\",\"kind\":\"{}\"}}",
            json_escape(&binding.capability),
            json_escape(&binding.handler_name),
            json_escape(binding.kind.as_str()),
        ));
    }
    out.push(']');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::{Span, Type};

    fn binding(capability: &str, handler_name: &str, kind: HandlerKind) -> CapHandlerBinding {
        CapHandlerBinding {
            capability: capability.to_string(),
            handler_name: handler_name.to_string(),
            kind,
        }
    }

    fn make_fn(name: &str, uses: Vec<&str>) -> FnDecl {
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
            routes: Vec::new(),
            name: name.to_string(),
            type_params: Vec::new(),
            type_param_bounds: Vec::new(),
            required_trait_impls: Vec::new(),
            params: Vec::new(),
            ret_ty: Type::Unit,
            uses: uses.into_iter().map(|s| s.to_string()).collect(),
            pre: Vec::new(),
            post: Vec::new(),
            body: Vec::new(),
            span: Span::default(),
        }
    }

    #[test]
    fn valid_scope_accepts_all_matching_families() {
        let declared = vec![
            "Clock".to_string(),
            "FS.Read".to_string(),
            "Net.Http".to_string(),
            "IO".to_string(),
            "Log".to_string(),
        ];
        let bindings = vec![
            binding("Clock", "fake_clock", HandlerKind::FakeClock),
            binding("FS.Read", "mem_fs", HandlerKind::MemoryFs),
            binding("Net.Http", "stub_http", HandlerKind::StubNet),
            binding("IO", "cap_io", HandlerKind::CaptureLog),
            binding("Log", "cap_log", HandlerKind::CaptureLog),
        ];

        assert!(validate_handler_scope(&declared, &bindings).is_ok());
    }

    #[test]
    fn empty_bindings_valid_for_pure_scope() {
        let declared: Vec<String> = Vec::new();
        let bindings: Vec<CapHandlerBinding> = Vec::new();
        assert!(validate_handler_scope(&declared, &bindings).is_ok());
    }

    #[test]
    fn rejects_privilege_escalation_into_pure_function() {
        let f = make_fn("pure_compute", vec![]);
        let bindings = vec![binding("Net.Http", "stub_http", HandlerKind::StubNet)];

        let errs = check_fn_allows_handlers(&f, &bindings).expect_err("must reject escalation");
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0].capability, "Net.Http");
        assert!(errs[0].reason.contains("privilege escalation"));
    }

    #[test]
    fn rejects_privilege_escalation_undeclared_proc_or_net() {
        let f = make_fn("read_only", vec!["FS.Read"]);
        let bindings = vec![
            binding("FS.Read", "mem_fs", HandlerKind::MemoryFs),
            binding("Net.Http", "stub_http", HandlerKind::StubNet),
            binding("Proc", "proc_shim", HandlerKind::CaptureLog),
        ];

        let errs = check_fn_allows_handlers(&f, &bindings).expect_err("must reject undeclared caps");
        assert!(errs
            .iter()
            .any(|e| e.capability == "Net.Http" && e.reason.contains("privilege escalation")));
        assert!(errs
            .iter()
            .any(|e| e.capability == "Proc" && e.reason.contains("privilege escalation")));
    }

    #[test]
    fn rejects_duplicate_bindings() {
        let declared = vec!["Clock".to_string()];
        let bindings = vec![
            binding("Clock", "clock_a", HandlerKind::FakeClock),
            binding("Clock", "clock_b", HandlerKind::FakeClock),
        ];

        let errs = validate_handler_scope(&declared, &bindings).expect_err("must reject duplicate");
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0].capability, "Clock");
        assert!(errs[0].reason.contains("duplicate"));
    }

    #[test]
    fn rejects_kind_mismatch() {
        let declared = vec![
            "Clock".to_string(),
            "FS.Write".to_string(),
            "Net.Tcp".to_string(),
            "Log".to_string(),
        ];
        let bindings = vec![
            binding("Clock", "wrong1", HandlerKind::MemoryFs),
            binding("FS.Write", "wrong2", HandlerKind::StubNet),
            binding("Net.Tcp", "wrong3", HandlerKind::CaptureLog),
            binding("Log", "wrong4", HandlerKind::FakeClock),
        ];

        let errs = validate_handler_scope(&declared, &bindings).expect_err("must reject mismatches");
        assert_eq!(errs.len(), 4);
        assert!(errs.iter().all(|e| e.reason.contains("does not match")));
    }

    #[test]
    fn emits_c99_shims_for_selected_kinds_without_duplication() {
        let bindings = vec![
            binding("Clock", "clk_a", HandlerKind::FakeClock),
            binding("IO", "io_log", HandlerKind::CaptureLog),
            binding("Log", "app_log", HandlerKind::CaptureLog),
        ];

        let c = emit_handler_shim_c(&bindings);
        assert!(c.contains("#ifndef NC_CAP_HANDLERS_SHIM_H"));
        assert!(c.contains("nc_fake_clock_t"));
        assert!(c.contains("nc_fake_clock_set"));
        assert!(c.contains("nc_fake_clock_advance"));
        assert!(c.contains("nc_fake_clock_now_ms"));
        assert!(c.contains("nc_capture_log_t"));
        assert!(c.contains("nc_capture_log_write"));
        assert!(c.contains("nc_capture_log_get"));
        assert_eq!(c.matches("typedef struct nc_capture_log").count(), 1);
        assert!(!c.contains("nc_memory_fs_t"));
        assert!(!c.contains("nc_stub_net_t"));
        assert!(c.contains("capability: Clock -> handler: clk_a (kind: FakeClock)"));
    }

    #[test]
    fn emits_memory_fs_and_stub_net_shims() {
        let bindings = vec![
            binding("FS.Read", "mem_fs", HandlerKind::MemoryFs),
            binding("Net.Http", "stub_net", HandlerKind::StubNet),
        ];

        let c = emit_handler_shim_c(&bindings);
        assert!(c.contains("nc_memory_fs_t"));
        assert!(c.contains("nc_memory_fs_write"));
        assert!(c.contains("nc_memory_fs_read"));
        assert!(c.contains("nc_stub_net_t"));
        assert!(c.contains("nc_stub_net_register"));
        assert!(c.contains("nc_stub_net_request"));
    }

    #[test]
    fn renders_handlers_json_with_escaping() {
        let bindings = vec![
            binding("Clock", "fake_clock", HandlerKind::FakeClock),
            binding("IO", "log\"cap", HandlerKind::CaptureLog),
        ];

        let json = render_handlers_json(&bindings);
        assert_eq!(
            json,
            "[{\"capability\":\"Clock\",\"handler_name\":\"fake_clock\",\"kind\":\"FakeClock\"},{\"capability\":\"IO\",\"handler_name\":\"log\\\"cap\",\"kind\":\"CaptureLog\"}]"
        );
    }
}
