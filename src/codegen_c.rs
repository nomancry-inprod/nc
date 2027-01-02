use crate::perceus_opt::{self, PerceusPlan};
use crate::loop_guard::{self, IndexForm, LoopGuard};
use crate::range_opt::{self, RangePlan};
use crate::ast::*;
use crate::typegraph::TypeGraph;
use crate::checker::TypeInfo;
use crate::line_map::{LineEmitter, SourceMap};
use crate::pg;
use crate::pqc;
use std::collections::{HashMap, HashSet};

pub fn emit_c(module: &Module, type_info: &TypeInfo) -> String {
    emit_c_hardened(module, type_info, false)
}

pub fn emit_c_hardened(module: &Module, type_info: &TypeInfo, hardened: bool) -> String {
    emit_with_hook_hardened(module, type_info, "", hardened)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OsSandboxMode {
    #[default]
    Off,
    Enabled,
    Strict,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OsSandboxConfig {
    pub mode: OsSandboxMode,
    pub ro_paths: Vec<String>,
    pub rw_paths: Vec<String>,
}

impl OsSandboxConfig {
    pub fn is_active(&self) -> bool {
        self.mode != OsSandboxMode::Off
            || !self.ro_paths.is_empty()
            || !self.rw_paths.is_empty()
    }
}

pub fn emit_c_with_options(
    module: &Module,
    type_info: &TypeInfo,
    hardened: bool,
    debug: bool,
) -> String {
    emit_with_hook_all_options(module, type_info, "", hardened, debug, &OsSandboxConfig::default())
}

pub fn emit_c_with_sandbox_options(
    module: &Module,
    type_info: &TypeInfo,
    hardened: bool,
    debug: bool,
    os_sandbox: &OsSandboxConfig,
) -> String {
    emit_with_hook_all_options_ex(module, type_info, "", hardened, debug, false, os_sandbox)
}

pub fn emit_c_with_release_options(
    module: &Module,
    type_info: &TypeInfo,
    hardened: bool,
    debug: bool,
    release: bool,
    os_sandbox: &OsSandboxConfig,
) -> String {
    emit_with_hook_all_options_ex(module, type_info, "", hardened, debug, release, os_sandbox)
}

// Keep the runtime and generated code on the same version, even after cargo install.
pub fn emit_with_hook(module: &Module, type_info: &TypeInfo, hook: &str) -> String {
    emit_with_hook_hardened(module, type_info, hook, false)
}

pub fn emit_with_hook_hardened(
    module: &Module,
    type_info: &TypeInfo,
    hook: &str,
    hardened: bool,
) -> String {
    emit_with_hook_options(module, type_info, hook, hardened, false)
}

pub fn emit_with_hook_options(
    module: &Module,
    type_info: &TypeInfo,
    hook: &str,
    hardened: bool,
    debug: bool,
) -> String {
    emit_with_hook_all_options(module, type_info, hook, hardened, debug, &OsSandboxConfig::default())
}

#[derive(Debug, Clone)]
pub struct ModularUnit {
    pub name: String,
    pub header_name: String,
    pub source_name: String,
    pub header_code: String,
    pub source_code: String,
    pub sig_hash: String,
    pub body_hash: String,
    pub deps: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ModularCOutput {
    pub shared_header: String,
    pub shared_hash: String,
    pub units: Vec<ModularUnit>,
}

/// Emit per-module C99 headers (`<mod>.h`), sources (`<mod>.c`), and a shared
/// runtime/types header (`nc_shared.h`) for multi-module builds.
/// Returns `None` for single-module programs or programs requiring unity-only
/// vendor/mock/async/server runtime state so callers fall back cleanly to unity emission.
#[allow(clippy::too_many_arguments)]
pub fn emit_c_modular(
    module: &Module,
    type_info: &TypeInfo,
    hardened: bool,
    debug: bool,
    release: bool,
    os_sandbox: &OsSandboxConfig,
    pol_hdr: &str,
    use_rt_obj: bool,
) -> Option<ModularCOutput> {
    if module.module_order.len() <= 1 || type_info.uses_pg || os_sandbox.is_active() {
        return None;
    }
    let pqc_structs = pqc::structs();
    let perceus = perceus_opt::analyze_module(module);
    let range_plan = range_opt::analyze_module(module);
    let mtd_seed = if hardened {
        compute_mtd_seed(&module.name)
    } else {
        0
    };
    let mut gen = CGen {
        module,
        type_info,
        perceus,
        range_plan,
        fast_loop: None,
        in_split_loop: false,
        structs: HashMap::new(),
        enums: HashMap::new(),
        type_graph: TypeGraph::new(module),
        depth_aware: false,
        json_containers: 0,
        out: String::new(),
        tmp_id: 0,
        rc_scopes: Vec::new(),
        zeroize_scopes: Vec::new(),
        defer_scopes: Vec::new(),
        loop_rc_depths: Vec::new(),
        hoisted_str_lens: Vec::new(),
        loop_strbufs: Vec::new(),
        ephemeral_stack_keys: Vec::new(),
        active_map_slot_hint: None,
        eligible_stack_key_lets: HashSet::new(),
        eligible_borrowed_uwo_lets: HashSet::new(),
        temp_drops: Vec::new(),
        returned_payloads: HashSet::new(),
        moved_locals: HashSet::new(),
        borrowed_bindings: Vec::new(),
        scope_stack: Vec::new(),
        mock_stack: Vec::new(),
        trampolines: String::new(),
        fn_locals: HashSet::new(),
        fn_wrappers: HashSet::new(),
        fn_has_frame: true,
        pqc_structs: &pqc_structs,
        emits_mlkem: false,
        emits_xwing: false,
        emits_mldsa: false,
        emits_hybrid_sig: false,
        emits_ed25519: false,
        emits_argon2: false,
        emits_live_net: false,
        emits_async_runtime: false,
        emits_pqc_bridge_mldsa: false,
        emits_pqc_bridge_mlkem: false,
        emits_pqc_bridge_xwing: false,
        emits_http_server_live: false,
        emits_httpd: false,
        emits_structured_async: false,
        emits_c10k_net: false,
        emits_ffi_runtime: false,
        pending_stdlib_wrappers: Vec::new(),
        pending_opt_res_rc_defs: Vec::new(),
        hardened,
        mtd_seed,
        debug,
        release_hints: release,
        os_sandbox: os_sandbox.clone(),
        source_map: {
            let mut sm = SourceMap::new();
            sm.register_filename_only(0, format!("{}.nc", module.name));
            sm
        },
        line_emitter: LineEmitter::new(debug),
        mocked_ops: collect_module_mocked_ops(module),
        mock_restore_stack: Vec::new(),
    };
    if !gen.mocked_ops.is_empty() {
        return None;
    }
    for s in module.structs.iter().chain(&pqc_structs) {
        gen.structs.insert(s.name.clone(), s);
    }
    for e in &module.enums {
        gen.enums.insert(e.name.clone(), e);
    }
    gen.generate_modular(pol_hdr, use_rt_obj)
}

pub fn emit_with_hook_all_options(
    module: &Module,
    type_info: &TypeInfo,
    hook: &str,
    hardened: bool,
    debug: bool,
    os_sandbox: &OsSandboxConfig,
) -> String {
    emit_with_hook_all_options_ex(module, type_info, hook, hardened, debug, false, os_sandbox)
}

pub fn emit_with_hook_all_options_ex(
    module: &Module,
    type_info: &TypeInfo,
    hook: &str,
    hardened: bool,
    debug: bool,
    release: bool,
    os_sandbox: &OsSandboxConfig,
) -> String {
    let with_pg = type_info.uses_pg.then(|| pg::with_types(module));
    let module: &Module = with_pg.as_ref().unwrap_or(module);
    let pqc_structs = pqc::structs();
    let perceus = perceus_opt::analyze_module(module);
    let range_plan = range_opt::analyze_module(module);
    let mtd_seed = if hardened {
        compute_mtd_seed(&module.name)
    } else {
        0
    };
    let mut gen = CGen {
        module,
        type_info,
        perceus,
        range_plan,
        fast_loop: None,
        in_split_loop: false,
        structs: HashMap::new(),
        enums: HashMap::new(),
        type_graph: TypeGraph::new(module),
        depth_aware: false,
        json_containers: 0,
        out: String::new(),
        tmp_id: 0,
        rc_scopes: Vec::new(),
        zeroize_scopes: Vec::new(),
        defer_scopes: Vec::new(),
        loop_rc_depths: Vec::new(),
        hoisted_str_lens: Vec::new(),
        loop_strbufs: Vec::new(),
        ephemeral_stack_keys: Vec::new(),
        active_map_slot_hint: None,
        eligible_stack_key_lets: HashSet::new(),
        eligible_borrowed_uwo_lets: HashSet::new(),
        temp_drops: Vec::new(),
        returned_payloads: HashSet::new(),
        moved_locals: HashSet::new(),
        borrowed_bindings: Vec::new(),
        scope_stack: Vec::new(),
        mock_stack: Vec::new(),
        trampolines: String::new(),
        fn_locals: HashSet::new(),
        fn_wrappers: HashSet::new(),
        fn_has_frame: true,
        pqc_structs: &pqc_structs,
        emits_mlkem: false,
        emits_xwing: false,
        emits_mldsa: false,
        emits_hybrid_sig: false,
        emits_ed25519: false,
        emits_argon2: false,
        emits_live_net: false,
        emits_async_runtime: false,
        emits_pqc_bridge_mldsa: false,
        emits_pqc_bridge_mlkem: false,
        emits_pqc_bridge_xwing: false,
        emits_http_server_live: false,
        emits_httpd: false,
        emits_structured_async: false,
        emits_c10k_net: false,
        emits_ffi_runtime: false,
        pending_stdlib_wrappers: Vec::new(),
        pending_opt_res_rc_defs: Vec::new(),
        hardened,
        mtd_seed,
        debug,
        release_hints: release,
        os_sandbox: os_sandbox.clone(),
        source_map: {
            let mut sm = SourceMap::new();
            sm.register_filename_only(0, format!("{}.nc", module.name));
            sm
        },
        line_emitter: LineEmitter::new(debug),
        mocked_ops: collect_module_mocked_ops(module),
        mock_restore_stack: Vec::new(),
    };
    for s in module.structs.iter().chain(&pqc_structs) {
        gen.structs.insert(s.name.clone(), s);
    }
    for e in &module.enums {
        gen.enums.insert(e.name.clone(), e);
    }
    gen.generate();
    let mut link_includes = String::new();
    let mut seen_headers: HashSet<String> = HashSet::new();
    for lk in module.links.iter().chain(module.functions.iter().filter_map(|f| f.link.as_ref())) {
        if let Some(ref hdr) = lk.header {
            if !hdr.is_empty() && !hdr.contains("..") && !hdr.starts_with('/') && !hdr.starts_with('\\')
                && hdr.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b'+'))
                && seen_headers.insert(hdr.clone())
            {
                link_includes.push_str(&format!("#include <{}>\n", hdr));
            }
        }
    }
    let ffi_rt = if gen.emits_ffi_runtime {
        include_str!("../runtime/nc_ffi_runtime.h")
    } else {
        ""
    };
    let gnu_prefix = if os_sandbox.is_active() {
        "#if defined(__linux__) && !defined(_GNU_SOURCE)\n#define _GNU_SOURCE\n#endif\n#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)\n#define _DARWIN_C_SOURCE\n#endif\n"
    } else {
        ""
    };
    let sandbox_hdr = if os_sandbox.is_active() {
        include_str!("../runtime/nc_os_sandbox.h")
    } else {
        ""
    };
    // C headers named by the program, and extern declarations, may rely on the OS headers.
    let with_os_headers = os_sandbox.is_active()
        || gen.emits_ffi_runtime
        || !link_includes.is_empty()
        || module.functions.iter().any(|f| f.is_extern);
    let rt = filter_runtime_header(include_str!("../runtime/nc_rt.h"), &gen.out, hook, with_os_headers);
    format!(
        "{}{}\n{}\n{}\n{}\n{}\n{}\n{}",
        gnu_prefix, rt, sandbox_hdr, link_includes, ffi_rt, CLANG_WARNINGS_PUSH, hook, gen.out
    ) + "\n" + CLANG_WARNINGS_POP
}

/// Codegen emits a full set of `static inline` helpers per instantiated type
/// (`nc_vec_*`, `nc_opt_*`, `nc_bytes_*`, ...), and most programs
/// call only some of them. Expressions are also emitted fully parenthesized.
/// Clang, unlike GCC, reports both, which breaks strict `-Wall -Wextra -Werror`
/// builds.
/// Converts between the server's C request/reply and the `Request`/`Response`
/// structs of `packages/http_server`. The checker has verified their shape.
const HTTPD_SERVE_GLUE: &str = r#"static inline nc_untrusted_str nc_httpd_take(char** p) {
    nc_untrusted_str u;
    u.value = nc_str_own(*p);
    *p = NULL;
    return u;
}

static inline int nc_httpd_is_peer_hdr(const char* name) {
    static const char k[] = "x-peer-addr";
    size_t i = 0;
    if (!name) return 0;
    while (k[i] && name[i]) {
        unsigned char c = (unsigned char)name[i];
        if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + 32);
        if ((char)c != k[i]) return 0;
        i++;
    }
    return k[i] == '\0' && name[i] == '\0';
}

static void nc_httpd_handle(void* user, nc_hsv_request* in, nc_hsv_reply* out) {
    @FN@* h = (@FN@*)user;
    nc_vec_RequestHeader headers = nc_vec_RequestHeader_new();
    for (int i = 0; i < in->header_count; i++) {
        if (nc_httpd_is_peer_hdr(in->headers[i].name)) {
            free(in->headers[i].name); in->headers[i].name = NULL;
            free(in->headers[i].value); in->headers[i].value = NULL;
            continue;
        }
        nc_struct_RequestHeader field;
        field.name = nc_httpd_take(&in->headers[i].name);
        field.value = nc_httpd_take(&in->headers[i].value);
        headers = nc_vec_RequestHeader_push(headers, field);
        nc_struct_RequestHeader_dec(field);
    }
    if (in->peer_addr[0] != '\0') {
        nc_struct_RequestHeader peer_field;
        size_t plen = strlen(in->peer_addr);
        char* pname = (char*)malloc(12U);
        char* pval = (char*)malloc(plen + 1U);
        if (!pname || !pval) nc_oom();
        memcpy(pname, "x-peer-addr", 12U);
        memcpy(pval, in->peer_addr, plen + 1U);
        peer_field.name = nc_httpd_take(&pname);
        peer_field.value = nc_httpd_take(&pval);
        headers = nc_vec_RequestHeader_push(headers, peer_field);
        nc_struct_RequestHeader_dec(peer_field);
    }
    nc_struct_Request req;
    req.method = nc_httpd_take(&in->method);
    req.path = nc_httpd_take(&in->path);
    req.query = nc_httpd_take(&in->query);
    req.headers = headers;
    req.body = nc_httpd_take(&in->body);
    nc_struct_Response resp = h->fn(h->env, req);
    nc_hsv_reply_status(out, resp.status);
    for (int64_t i = 0; i < nc_vec_Header_len(resp.headers); i++) {
        nc_struct_Header field = nc_vec_Header_at(resp.headers, i);
        nc_hsv_reply_header(out, field.name, field.value);
    }
    nc_hsv_reply_body(out, resp.body);
    nc_struct_Response_dec(resp);
    nc_struct_Request_dec(req);
}

static void nc_httpd_release(void* user) {
    @FN@_dec(*(@FN@*)user);
    free(user);
}

static inline nc_res_i64_str nc_stdlib_httpd_serve(int64_t srv, nc_struct_ServerConfig c, @FN@ handler) {
    nc_hsv_config cfg;
    const char* err = NULL;
    @FN@* user = (@FN@*)malloc(sizeof(*user));
    if (!user) nc_oom();
    cfg.workers = c.workers;
    cfg.max_connections = c.max_connections;
    cfg.max_header_bytes = c.max_header_bytes;
    cfg.max_body_bytes = c.max_body_bytes;
    cfg.header_timeout_ms = c.header_timeout_ms;
    cfg.request_timeout_ms = c.request_timeout_ms;
    cfg.idle_timeout_ms = c.idle_timeout_ms;
    cfg.write_timeout_ms = c.write_timeout_ms;
    cfg.drain_timeout_ms = c.drain_timeout_ms;
    cfg.max_requests_per_connection = c.max_requests_per_connection;
    /* The handler is a function name (no environment) or a closure written in
     * the call, which codegen never drops: its reference passes to the server. */
    *user = handler;
    int64_t n = nc_hsv_serve(srv, &cfg, nc_httpd_handle, user, nc_httpd_release, &err);
    return n >= 0 ? nc_res_i64_str_ok(n) : nc_res_i64_str_err(err);
}

"#;

const CLANG_WARNINGS_PUSH: &str = "\
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored \"-Wunused-function\"
#pragma clang diagnostic ignored \"-Wparentheses-equality\"
#endif";
const CLANG_WARNINGS_POP: &str = "\
#if defined(__clang__)
#pragma clang diagnostic pop
#endif
";

fn rt_section_used(name: &str, body: &str, hook: &str) -> bool {
    let any = |needles: &[&str]| {
        needles
            .iter()
            .any(|n| body.contains(n) || hook.contains(n))
    };
    match name {
        "DECEPTION" => any(&[
            "nc_base64url_",
            "nc_deception_",
            "nc_fnv1a_mix",
            "nc_hmac_sha256",
            "nc_sha256",
            "nc_tarpit_close",
            "nc_tarpit_init",
            "nc_tarpit_new",
            "nc_tarpit_step",
            "nc_tarpit_tick",
            "NC_TARPIT_",
            "NC_DECEPTION_",
        ]),
        "CRYPTO" => any(&[
            "nc_base64url_",
            "nc_blake2b_",
            "nc_bytes_to_hex",
            "nc_chacha20_",
            "nc_crypto_",
            "nc_hchacha20",
            "nc_hex_",
            "nc_hmac_sha256",
            "nc_honey_",
            "nc_sha256",
            "nc_load32_le",
            "nc_load64_le",
            "nc_poly1305_",
            "nc_rotl32_raw",
            "nc_rotr64_raw",
            "nc_store32_le",
            "nc_store64_le",
            "nc_xchacha_",
        ]),
        "PQC_ENV" => any(&["nc_pqc_"]),
        "AI_ML" => any(&[
            "nc_autonomy_budget_check",
            "nc_f64_sqrt_portable",
            "nc_human_approve",
            "nc_policy_ai_model_allowed",
            "nc_raw_ai_infer",
        ]),
        "SIGNALS_V21" => any(&[
            "nc_console_ctrl_handler",
            "nc_json_escape",
            "nc_jx_escape_",
            "nc_posix_sig_handler",
            "nc_signal_",
            "nc_str_ends_with",
        ]),
        "TCP_V22" => any(&[
            "nc_http_set_sock_timeouts",
            "nc_io_poll_sleep_ms",
            "nc_raw_tcp_",
            "nc_tcp_accept_timeout",
            "nc_tcp_close",
            "nc_tcp_connect_timeout",
            "nc_tcp_listen",
        ]),
        "REGEX_TIME_V24" => any(&[
            "nc_civil_from_days",
            "nc_days_from_civil",
            "nc_parse_nd",
            "nc_raw_time_parse_iso8601",
            "nc_re_",
            "nc_regex_match",
            "nc_time_format_iso8601",
            "nc_utf8_",
            "nc_write_2d",
            "nc_write_4d",
        ]),
        "DATA_V24" => any(&[
            "nc_json_skip_",
            "nc_raw_csv_parse_field",
            "nc_raw_json_obj_get",
            "nc_raw_json_parse_i64",
            "nc_raw_toml_get",
        ]),
        "ASYNC_REACTOR_V24" => any(&[
            "nc_hwkey_",
            "nc_raw_hwkey_",
            "nc_reactor_add",
            "nc_reactor_mod",
            "nc_reactor_close",
            "nc_reactor_del",
            "nc_reactor_new",
            "nc_reactor_poll",
            "nc_reactor_poll_events",
            "nc_reactor_last_events",
            "nc_reactor_last_events_tls",
            "NC_IO_",
            "NC_REACTOR_",
        ]),
        "STDLIB_V26" => any(&[
            "nc_cli_",
            "nc_clock_now_ns",
            "nc_clock_now_s",
            "nc_cstr_ptr_cmp",
            "nc_csv_",
            "nc_floor_div_i64",
            "nc_http_ascii_lower",
            "nc_http_path_has_traversal",
            "nc_http_route_match",
            "nc_jx_",
            "nc_raw_cli_",
            "nc_raw_csv_",
            "nc_raw_fs_list_dir",
            "nc_raw_http_route_param",
            "nc_raw_json_array_",
            "nc_raw_json_encode_",
            "nc_raw_json_get_",
            "nc_raw_json_has_key",
            "nc_raw_json_is_valid",
            "nc_raw_json_field_",
            "nc_raw_json_object_1",
            "nc_raw_json_object_2",
            "nc_raw_json_object_3",
            "nc_raw_json_object_build",
            "nc_raw_json_quote",
            "nc_raw_time_format_utc",
            "nc_raw_time_parse_utc",
            "nc_raw_toml_encode_kv",
            "nc_raw_ws_decode_frame",
            "nc_sha1",
            "nc_str_format_i64",
            "nc_time_format_tz",
            "nc_toml_",
            "nc_ws_accept_key",
            "nc_ws_encode_text_frame",
        ]),
        "HTTP_WS_T2" => any(&[
            "nc_ascii_tolower",
            "nc_dup_slice",
            "nc_h2_",
            "nc_http_decode_chunked",
            "nc_http_format_response",
            "nc_http_format_response_ka",
            "nc_http_format_response_len",
            "nc_http_has_crlf",
            "nc_http_parse_",
            "nc_http_status_reason",
            "nc_raw_http_decode_chunked",
            "nc_raw_http_parse_header",
            "nc_raw_ws_upgrade_response",
            "nc_reactor_accept_nb",
            "nc_reactor_recv_bytes_n",
            "nc_reactor_recv_last_status",
            "nc_reactor_recv_nb",
            "nc_reactor_recv_nb_status",
            "nc_reactor_recv_status_tls",
            "nc_reactor_send_bytes_n",
            "nc_reactor_send_nb",
            "nc_reactor_send_nb_off",
            "nc_reactor_set_nonblock",
            "NC_RECV_",
            "nc_str_contains_ci",
            "nc_tarpit_close",
            "nc_tarpit_new",
            "nc_tarpit_tick",
            "nc_tcp_listen_port",
            "nc_tls_",
            "nc_ws_is_upgrade",
        ]),
        "STRBUF" => any(&[
            "nc_strbuf_",
            "NC_STRBUF_",
        ]),
        "CONCURRENCY_V1" => any(&[
            "nc_mono_now_",
            "nc_cancel_",
            "nc_timer_",
            "NC_DEFINE_CHAN",
            "nc_chan_",
        ]),
        _ => true,
    }
}

/// Optional sections whose helpers call the OS throughout, so they need its headers whole.
const OS_SECTIONS: &[&str] = &["AI_ML", "TCP_V22", "ASYNC_REACTOR_V24", "HTTP_WS_T2", "CONCURRENCY_V1"];

/// Names that `nc_rt.h` defines only when the OS headers are included: the functions and
/// types between its `NC_RT_OS_BEGIN` and `NC_RT_OS_END` markers.
fn os_only_names(rt: &str) -> HashSet<&str> {
    let mut names = HashSet::new();
    let mut inside = false;
    for line in rt.lines() {
        if line.ends_with("/* NC_RT_OS_BEGIN */") {
            inside = true;
        } else if line.ends_with("/* NC_RT_OS_END */") {
            inside = false;
        } else if inside {
            let name = if line.starts_with("static ") {
                line.split('(').next().and_then(|head| head.rsplit([' ', '*']).next())
            } else {
                line.strip_prefix("} ").and_then(|rest| rest.strip_suffix(';'))
            };
            names.extend(name.filter(|n| n.starts_with("nc_")));
        }
    }
    names
}

/// Whether the program needs `<windows.h>` and friends when it links the precompiled
/// runtime object. Other platforms always include their system headers.
fn needs_os_headers(rt: &str, needed: &HashSet<&str>, body: &str, hook: &str) -> bool {
    OS_SECTIONS.iter().any(|sec| needed.contains(sec))
        // Pasted runtime headers (sockets, process, sandbox) branch on the platform.
        || body.contains("_WIN32")
        || hook.contains("_WIN32")
        || os_only_names(rt).iter().any(|n| body.contains(n) || hook.contains(n))
}

/// `with_os_headers` keeps the OS headers for code this function does not see.
fn filter_runtime_header(rt: &str, body: &str, hook: &str, with_os_headers: bool) -> String {
    const ALL_SECS: &[&str] = &[
        "DECEPTION",
        "CRYPTO",
        "PQC_ENV",
        "AI_ML",
        "SIGNALS_V21",
        "TCP_V22",
        "REGEX_TIME_V24",
        "DATA_V24",
        "ASYNC_REACTOR_V24",
        "STDLIB_V26",
        "HTTP_WS_T2",
        "STRBUF",
        "CONCURRENCY_V1",
    ];
    let mut needed: HashSet<&str> = HashSet::new();
    for &sec in ALL_SECS {
        if rt_section_used(sec, body, hook) {
            needed.insert(sec);
        }
    }
    // Transitive dependency closure between optional sections.
    let mut changed = true;
    while changed {
        changed = false;
        let deps: &[(&str, &[&str])] = &[
            ("HTTP_WS_T2", &["STDLIB_V26"]),
            ("STDLIB_V26", &["SIGNALS_V21"]),
            ("ASYNC_REACTOR_V24", &["CRYPTO", "TCP_V22"]),
            ("TCP_V22", &["SIGNALS_V21", "CRYPTO"]),
            ("PQC_ENV", &["CRYPTO"]),
        ];
        for &(src, targets) in deps {
            if needed.contains(src) {
                for &t in targets {
                    if needed.insert(t) {
                        changed = true;
                    }
                }
            }
        }
        // Fine-grained cross-section deps for guarded helpers inside STDLIB_V26.
        let any_used = |needles: &[&str]| {
            needles
                .iter()
                .any(|n| body.contains(n) || hook.contains(n))
        };
        if any_used(&["nc_raw_ws_decode_frame"]) {
            if needed.insert("CRYPTO") {
                changed = true;
            }
            if needed.insert("REGEX_TIME_V24") {
                changed = true;
            }
        }
        if any_used(&[
            "nc_raw_time_format_utc",
            "nc_raw_time_parse_utc",
            "nc_time_format_tz",
        ]) {
            if needed.insert("REGEX_TIME_V24") {
                changed = true;
            }
        }
    }

    let mut out = String::with_capacity(rt.len() / 2);
    // A program that reads its own call stack keeps it in release builds too.
    if body.contains("nc_backtrace_") {
        out.push_str("#define NC_STACK_TRACE 1\n");
    }
    out.push_str("#define NC_RT_SLIM 1\n");
    let uses_processes = ["nc_stdlib_proc_exec", "nc_stdlib_proc_spawn", "nc_proc_stop"]
        .iter()
        .any(|sym| body.contains(sym) || hook.contains(sym));
    if with_os_headers || uses_processes || needs_os_headers(rt, &needed, body, hook) {
        out.push_str("#define NC_NEEDS_OS_HEADERS 1\n");
    }
    if !body.contains("nc_rc_reuses") && !hook.contains("nc_rc_reuses") {
        out.push_str("#define NC_NO_REUSE_COUNT 1\n");
    }
    if !body.contains("nc_rc_live()") && !hook.contains("nc_rc_live()") {
        out.push_str("#define NC_NO_LIVE_COUNT 1\n");
    }
    for &sec in ALL_SECS {
        if needed.contains(sec) {
            out.push_str(&format!("#define NC_RT_NEED_{sec} 1\n"));
        }
    }

    let mut skipping: Option<String> = None;
    for line in rt.lines() {
        if let Some(ref cur) = skipping {
            let end_marker = format!("/* === NC_RT_SEC:{cur}_END === */");
            if line == end_marker {
                skipping = None;
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("/* === NC_RT_SEC:") {
            if let Some(name) = rest.strip_suffix("_BEGIN === */") {
                if !needed.contains(name) {
                    skipping = Some(name.to_string());
                    continue;
                }
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    // Only native process users need the platform spawn headers and child table.
    if uses_processes {
        out.insert_str(0, "#if defined(__linux__) && !defined(_GNU_SOURCE)\n#define _GNU_SOURCE\n#endif\n");
        out.push_str(include_str!("../runtime/nc_process.h"));
    }
    out
}

fn compute_mtd_seed(module_name: &str) -> u64 {
    if let Ok(raw) = std::env::var("NC_MTD_SEED") {
        let trimmed = raw.trim();
        if let Ok(v) = trimmed.parse::<u64>() {
            return if v == 0 { 0x9e3779b97f4a7c15 } else { v };
        }
        let mut h: u64 = 0xcbf29ce484222325;
        for b in trimmed.as_bytes() {
            h ^= *b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        return if h == 0 { 0x9e3779b97f4a7c15 } else { h };
    }
    let mut h: u64 = 0xcbf29ce484222325 ^ (module_name.len() as u64);
    for b in module_name.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    if h == 0 { 0x9e3779b97f4a7c15 } else { h }
}

fn xorshift64(state: &mut u64) -> u64 {
    let mut x = *state;
    if x == 0 {
        x = 0x9e3779b97f4a7c15;
    }
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

fn mtd_shuffled_indices(len: usize, seed: u64, tag: &str) -> Vec<usize> {
    let mut indices: Vec<usize> = (0..len).collect();
    if len <= 1 {
        return indices;
    }
    let mut state = seed;
    for b in tag.as_bytes() {
        state ^= *b as u64;
        state = state.wrapping_mul(0x100000001b3);
    }
    if state == 0 {
        state = 0x9e3779b97f4a7c15;
    }
    for i in (1..len).rev() {
        let j = (xorshift64(&mut state) as usize) % (i + 1);
        indices.swap(i, j);
    }
    indices
}

struct FastLoop {
    guard: LoopGuard,
    /// C variable holding the element pointer of each vector in `guard.vecs`.
    data: HashMap<String, String>,
}

#[derive(Clone)]
struct MockRestoreEntry {
    op_name: String,
    prev_fn_var: String,
    prev_env_var: String,
    rc_depth: usize,
}

struct CGen<'a> {
    module: &'a Module,
    type_info: &'a TypeInfo,
    perceus: PerceusPlan,
    range_plan: RangePlan,
    /// The loop being emitted without the checks its test already made.
    fast_loop: Option<FastLoop>,
    /// Set while emitting either copy of a loop, so it is not split again.
    in_split_loop: bool,
    structs: HashMap<String, &'a StructDecl>,
    enums: HashMap<String, &'a EnumDecl>,
    type_graph: TypeGraph,
    /// Set while emitting an `==`, `debug` or `to_json` body that has a `depth`
    /// parameter, which calls into other recursive types pass on.
    depth_aware: bool,
    /// Containers the current `to_json` body has open at the value being written.
    json_containers: usize,
    out: String,
    tmp_id: usize,
    rc_scopes: Vec<Vec<(String, String)>>,
    zeroize_scopes: Vec<Vec<String>>,
    defer_scopes: Vec<Vec<Stmt>>,
    loop_rc_depths: Vec<usize>,
    /// Loop-hoisted immutable `str_len(var)` cache: stack of maps `var -> tmp_name`.
    hoisted_str_lens: Vec<HashMap<String, String>>,
    loop_strbufs: Vec<HashMap<String, String>>,
    /// Block-local ephemeral stack keys (`let k = lit + i64_to_str(x)`):
    /// `var -> Some((kb_var, kl_var, kh_var, kh_set_var))`, or `None` when shadowed.
    ephemeral_stack_keys: Vec<HashMap<String, Option<(String, String, String, String, String, String)>>>,
    active_map_slot_hint: Option<(String, String, String, String, String)>,
    /// Spans of `Stmt::Let` in active blocks that passed conservative stack-key escape analysis.
    eligible_stack_key_lets: HashSet<Span>,
    /// Spans of `Stmt::Let` initialized from `vec.get(idx).unwrap_or("lit")` where `vec` is not mutated in the block.
    eligible_borrowed_uwo_lets: HashSet<Span>,
    /// Owned temporaries, with their C type, to release after the statement.
    temp_drops: Vec<Vec<(String, String)>>,
    /// Payload expressions that leave the function inside a returned value. They
    /// take over the references of owned locals instead of adding one.
    returned_payloads: HashSet<Span>,
    /// Owned locals already moved into the value being returned. Each one has a
    /// single reference to give away.
    moved_locals: HashSet<String>,
    /// `match` and `for` bindings in scope, which never own their value, with
    /// the number of `rc_scopes` open when each was declared.
    borrowed_bindings: Vec<(String, usize)>,
    /// Open `scope` blocks, with the number of `rc_scopes` open outside each.
    scope_stack: Vec<(String, usize)>,
    mock_stack: Vec<Vec<MockRestoreEntry>>,
    trampolines: String,
    fn_locals: HashSet<String>,
    fn_wrappers: HashSet<String>,
    fn_has_frame: bool,
    pqc_structs: &'a [StructDecl],
    emits_mlkem: bool,
    emits_xwing: bool,
    emits_mldsa: bool,
    emits_hybrid_sig: bool,
    emits_ed25519: bool,
    emits_argon2: bool,
    emits_live_net: bool,
    emits_async_runtime: bool,
    emits_pqc_bridge_mldsa: bool,
    emits_pqc_bridge_mlkem: bool,
    emits_pqc_bridge_xwing: bool,
    emits_http_server_live: bool,
    emits_httpd: bool,
    emits_structured_async: bool,
    emits_c10k_net: bool,
    emits_ffi_runtime: bool,
    pending_stdlib_wrappers: Vec<(&'static str, &'static str)>,
    pending_opt_res_rc_defs: Vec<String>,
    hardened: bool,
    mtd_seed: u64,
    debug: bool,
    release_hints: bool,
    os_sandbox: OsSandboxConfig,
    source_map: SourceMap,
    line_emitter: LineEmitter,
    mocked_ops: HashSet<String>,
    mock_restore_stack: Vec<Vec<(String, String, String)>>,
}

impl<'a> CGen<'a> {
    fn body_always_returns(stmts: &[Stmt]) -> bool {
        for s in stmts {
            match s {
                Stmt::Return { .. } => return true,
                Stmt::If { then_body, else_body, .. } => {
                    if !else_body.is_empty()
                        && Self::body_always_returns(then_body)
                        && Self::body_always_returns(else_body)
                    {
                        return true;
                    }
                }
                Stmt::Match { arms, .. } => {
                    if !arms.is_empty() && arms.iter().all(|a| Self::body_always_returns(&a.body)) {
                        return true;
                    }
                }
                _ => {}
            }
        }
        false
    }

    fn fn_needs_frame(&self, f: &FnDecl) -> bool {
        if f.name == "main" || !f.pre.is_empty() || !f.post.is_empty() {
            return true;
        }
        !f.body.iter().all(|s| self.stmt_is_pure_leaf(s))
    }

    fn stmt_is_pure_leaf(&self, stmt: &Stmt) -> bool {
        match stmt {
            Stmt::Let { value, .. }
            | Stmt::Assign { value, .. }
            | Stmt::FieldAssign { value, .. } => self.expr_is_pure_leaf(value),
            // The bounds check reports a stack trace, so the frame must stay.
            Stmt::IndexAssign { .. } => false,
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                self.expr_is_pure_leaf(cond)
                    && then_body.iter().all(|s| self.stmt_is_pure_leaf(s))
                    && else_body.iter().all(|s| self.stmt_is_pure_leaf(s))
            }
            Stmt::While {
                cond,
                invariants,
                body,
                ..
            } => {
                invariants.is_empty()
                    && self.expr_is_pure_leaf(cond)
                    && body.iter().all(|s| self.stmt_is_pure_leaf(s))
            }
            Stmt::For {
                iter,
                invariants,
                body,
                ..
            } => {
                invariants.is_empty()
                    && self.expr_is_pure_leaf(iter)
                    && body.iter().all(|s| self.stmt_is_pure_leaf(s))
            }
            Stmt::Match {
                scrutinee, arms, ..
            } => {
                self.expr_is_pure_leaf(scrutinee)
                    && arms
                        .iter()
                        .all(|a| a.body.iter().all(|s| self.stmt_is_pure_leaf(s)))
            }
            Stmt::Scope { body, .. } => body.iter().all(|s| self.stmt_is_pure_leaf(s)),
            Stmt::Defer { .. } => false,
            Stmt::Mock { .. } => false,
            Stmt::Spawn { .. } => false,
            Stmt::Return { value, .. } => value.as_ref().map_or(true, |e| self.expr_is_pure_leaf(e)),
            Stmt::Continue { .. } | Stmt::Break { .. } => true,
            Stmt::Expr { expr, .. } => self.expr_is_pure_leaf(expr),
        }
    }

    fn expr_is_pure_leaf(&self, expr: &Expr) -> bool {
        match &expr.kind {
            ExprKind::Int(_)
            | ExprKind::UInt(_)
            | ExprKind::Float(_)
            | ExprKind::Bool(_)
            | ExprKind::Str(_)
            | ExprKind::Ident(_)
            | ExprKind::OptNone => true,
            ExprKind::FStr(parts) => {
                parts.is_empty()
                    || (parts.len() == 1 && matches!(parts[0], FStrPart::Literal(_)))
            }
            ExprKind::Cast { expr: inner, .. } => self.expr_is_pure_leaf(inner),
            ExprKind::Unary { op, expr: inner } => {
                if *op == UnaryOp::Neg
                    && matches!(self.type_info.expr_types.get(&inner.span), Some(Type::I64))
                    && !self.can_elide_overflow(expr.span)
                {
                    return false;
                }
                self.expr_is_pure_leaf(inner)
            }
            ExprKind::Binary { op, left, right } => {
                let int_tag = self
                    .type_info
                    .expr_types
                    .get(&left.span)
                    .and_then(|lty| match lty {
                        Type::I64 => Some("i64"),
                        Type::U8 => Some("u8"),
                        Type::U32 => Some("u32"),
                        Type::U64 => Some("u64"),
                        _ => None,
                    });
                if let Some(tag) = int_tag {
                    if matches!(
                        op,
                        BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod
                    ) {
                        let elided = tag == "i64" && self.can_elide_overflow(expr.span);
                        if !elided {
                            return false;
                        }
                    } else if matches!(op, BinOp::Shl | BinOp::Shr) {
                        return false;
                    }
                }
                self.expr_is_pure_leaf(left) && self.expr_is_pure_leaf(right)
            }
            ExprKind::Call { .. }
            | ExprKind::MethodCall { .. }
            | ExprKind::Index { .. }
            | ExprKind::VecLit { .. }
            | ExprKind::MapLit { .. }
            | ExprKind::Range { .. }
            | ExprKind::Try(_)
            | ExprKind::Spawn(_)
            | ExprKind::Await(_)
            | ExprKind::Closure { .. } => false,
            ExprKind::StructLit { fields, .. } => {
                fields.iter().all(|(_, e)| self.expr_is_pure_leaf(e))
            }
            ExprKind::EnumLit { enum_name, payload, .. } => {
                if self.module.validated_types.iter().any(|v| v.name == *enum_name) {
                    false
                } else {
                    payload.as_ref().map_or(true, |e| self.expr_is_pure_leaf(e))
                }
            }
            ExprKind::FieldAccess { object, .. } => self.expr_is_pure_leaf(object),
            ExprKind::OptSome(inner) | ExprKind::ResOk(inner) | ExprKind::ResErr(inner) => {
                self.expr_is_pure_leaf(inner)
            }
            ExprKind::If {
                cond,
                then_expr,
                else_expr,
            } => {
                self.expr_is_pure_leaf(cond)
                    && self.expr_is_pure_leaf(then_expr)
                    && self.expr_is_pure_leaf(else_expr)
            }
            ExprKind::MatchExpr { scrutinee, arms } => {
                self.expr_is_pure_leaf(scrutinee)
                    && arms.iter().all(|a| self.expr_is_pure_leaf(&a.expr))
            }
        }
    }

    /// Conservatively lowers a pure, non-trapping, side-effect-free `i64`
    /// expression to C99 for speculative evaluation inside `nc_i64_select`.
    /// Returns `None` for any expression that could trap, trigger C99 UB,
    /// allocate/drop RC values, emit prelude statements, or have side effects.
    fn emit_pure_i64_select_expr(&self, expr: &Expr) -> Option<String> {
        if !matches!(self.type_info.expr_types.get(&expr.span), Some(Type::I64)) {
            return None;
        }
        match &expr.kind {
            ExprKind::Int(n) => {
                if *n == i64::MIN {
                    Some("INT64_MIN".to_string())
                } else {
                    Some(format!("((int64_t){}LL)", n))
                }
            }
            ExprKind::Ident(s) => Some(s.clone()),
            ExprKind::Unary {
                op: UnaryOp::BitNot,
                expr: inner,
            } => {
                let inner_c = self.emit_pure_i64_select_expr(inner)?;
                Some(format!("(~({}))", inner_c))
            }
            ExprKind::Binary { op, left, right } => match op {
                BinOp::BitAnd | BinOp::BitOr | BinOp::BitXor => {
                    let lc = self.emit_pure_i64_select_expr(left)?;
                    let rc = self.emit_pure_i64_select_expr(right)?;
                    Some(format!("({} {} {})", lc, op.symbol(), rc))
                }
                BinOp::Add | BinOp::Sub | BinOp::Mul
                    if self.can_elide_overflow(expr.span) =>
                {
                    // Use two's-complement wrapping helpers so speculative evaluation
                    // of an untaken branch cannot trigger C99 signed overflow UB.
                    let lc = self.emit_pure_i64_select_expr(left)?;
                    let rc = self.emit_pure_i64_select_expr(right)?;
                    let helper = match op {
                        BinOp::Add => "nc_i64_wrapping_add",
                        BinOp::Sub => "nc_i64_wrapping_sub",
                        BinOp::Mul => "nc_i64_wrapping_mul",
                        _ => unreachable!(),
                    };
                    Some(format!("{}({}, {})", helper, lc, rc))
                }
                _ => None,
            },
            _ => None,
        }
    }

    fn try_match_i64_select<'b>(
        &self,
        then_body: &'b [Stmt],
        else_body: &'b [Stmt],
    ) -> Option<(&'b str, String, String)> {
        let ([Stmt::Assign {
            name: then_name,
            value: then_val,
            ..
        }], [Stmt::Assign {
            name: else_name,
            value: else_val,
            ..
        }]) = (then_body, else_body)
        else {
            return None;
        };
        if then_name != else_name {
            return None;
        }
        let is_rc_target = self
            .rc_scopes
            .iter()
            .rev()
            .flat_map(|s| s.iter())
            .any(|(vn, _)| vn == then_name);
        if is_rc_target {
            return None;
        }
        let then_c = self.emit_pure_i64_select_expr(then_val)?;
        let else_c = self.emit_pure_i64_select_expr(else_val)?;
        Some((then_name.as_str(), then_c, else_c))
    }

    fn lookup_loop_strbuf(&self, name: &str) -> Option<&str> {
        for scope in self.loop_strbufs.iter().rev() {
            if let Some(sb) = scope.get(name) {
                return Some(sb.as_str());
            }
        }
        None
    }

    fn stmt_has_return(stmts: &[Stmt]) -> bool {
        for s in stmts {
            match s {
                Stmt::Return { .. } => return true,
                Stmt::If { then_body, else_body, .. } => {
                    if Self::stmt_has_return(then_body) || Self::stmt_has_return(else_body) {
                        return true;
                    }
                }
                Stmt::While { body, .. } | Stmt::For { body, .. } | Stmt::Scope { body, .. } => {
                    if Self::stmt_has_return(body) {
                        return true;
                    }
                }
                _ => {}
            }
        }
        false
    }

    fn expr_mentions_ident(expr: &Expr, target: &str) -> bool {
        match &expr.kind {
            ExprKind::Ident(n) => n == target,
            ExprKind::Binary { left, right, .. } => {
                Self::expr_mentions_ident(left, target) || Self::expr_mentions_ident(right, target)
            }
            ExprKind::Unary { expr: e, .. }
            | ExprKind::Try(e)
            | ExprKind::FieldAccess { object: e, .. }
            | ExprKind::Cast { expr: e, .. } => Self::expr_mentions_ident(e, target),
            ExprKind::Call { callee, args } => {
                callee == target || args.iter().any(|a| Self::expr_mentions_ident(a, target))
            }
            ExprKind::MethodCall { receiver, args, .. } => {
                Self::expr_mentions_ident(receiver, target)
                    || args.iter().any(|a| Self::expr_mentions_ident(a, target))
            }
            ExprKind::Index { object: t, index } => {
                Self::expr_mentions_ident(t, target) || Self::expr_mentions_ident(index, target)
            }
            ExprKind::VecLit { elems, .. } => elems.iter().any(|a| Self::expr_mentions_ident(a, target)),
            ExprKind::StructLit { fields, .. } => {
                fields.iter().any(|(_, e)| Self::expr_mentions_ident(e, target))
            }
            ExprKind::FStr(parts) => parts.iter().any(|p| match p {
                crate::ast::FStrPart::Expr(e) => Self::expr_mentions_ident(e, target),
                _ => false,
            }),
            ExprKind::Int(_)
            | ExprKind::UInt(_)
            | ExprKind::Float(_)
            | ExprKind::Bool(_)
            | ExprKind::Str(_) => false,
            _ => true,
        }
    }

    fn stmt_only_self_concat(stmts: &[Stmt], target: &str) -> (usize, bool) {
        let mut count = 0usize;
        for s in stmts {
            match s {
                Stmt::Assign { name, value, .. } if name == target => {
                    if let ExprKind::Call { callee, args } = &value.kind {
                        if callee == "str_concat"
                            && args.len() == 2
                            && matches!(&args[0].kind, ExprKind::Ident(n) if n == target)
                            && !Self::expr_mentions_ident(&args[1], target)
                        {
                            count += 1;
                            continue;
                        }
                    }
                    return (0, false);
                }
                Stmt::Assign { value, .. } => {
                    if Self::expr_mentions_ident(value, target) {
                        return (0, false);
                    }
                }
                Stmt::Let { name, value, .. } => {
                    if name == target || Self::expr_mentions_ident(value, target) {
                        return (0, false);
                    }
                }
                Stmt::Expr { expr: e, .. } => {
                    if Self::expr_mentions_ident(e, target) {
                        return (0, false);
                    }
                }
                Stmt::If { cond, then_body, else_body, .. } => {
                    if Self::expr_mentions_ident(cond, target) {
                        return (0, false);
                    }
                    let (c1, ok1) = Self::stmt_only_self_concat(then_body, target);
                    let (c2, ok2) = Self::stmt_only_self_concat(else_body, target);
                    if !ok1 || !ok2 {
                        return (0, false);
                    }
                    count += c1 + c2;
                }
                Stmt::Break { .. } | Stmt::Continue { .. } => {}
                _ => return (0, false),
            }
        }
        (count, true)
    }

    fn lookup_hoisted_str_len(&self, name: &str) -> Option<&str> {
        for scope in self.hoisted_str_lens.iter().rev() {
            if let Some(tmp) = scope.get(name) {
                return Some(tmp.as_str());
            }
        }
        None
    }

    fn collect_str_len_idents_expr(&self, expr: &Expr, out: &mut Vec<String>) {
        match &expr.kind {
            ExprKind::Call { callee, args } => {
                if callee == "str_len" && args.len() == 1 {
                    if let ExprKind::Ident(var) = &args[0].kind {
                        if !out.contains(var) {
                            out.push(var.clone());
                        }
                    }
                }
                for a in args {
                    self.collect_str_len_idents_expr(a, out);
                }
            }
            ExprKind::MethodCall {
                receiver,
                method,
                args,
            } => {
                if method == "len"
                    && args.is_empty()
                    && matches!(self.type_info.expr_types.get(&receiver.span), Some(Type::Str))
                {
                    if let ExprKind::Ident(var) = &receiver.kind {
                        if !out.contains(var) {
                            out.push(var.clone());
                        }
                    }
                }
                self.collect_str_len_idents_expr(receiver, out);
                for a in args {
                    self.collect_str_len_idents_expr(a, out);
                }
            }
            ExprKind::Binary { left, right, .. } => {
                self.collect_str_len_idents_expr(left, out);
                self.collect_str_len_idents_expr(right, out);
            }
            ExprKind::Unary { expr: inner, .. } => self.collect_str_len_idents_expr(inner, out),
            ExprKind::FieldAccess { object, .. } => self.collect_str_len_idents_expr(object, out),
            ExprKind::Index { object, index } => {
                self.collect_str_len_idents_expr(object, out);
                self.collect_str_len_idents_expr(index, out);
            }
            ExprKind::Range { start, end, .. } => {
                self.collect_str_len_idents_expr(start, out);
                self.collect_str_len_idents_expr(end, out);
            }
            ExprKind::StructLit { fields, .. } => {
                for (_, fe) in fields {
                    self.collect_str_len_idents_expr(fe, out);
                }
            }
            ExprKind::EnumLit {
                payload: Some(p), ..
            } => self.collect_str_len_idents_expr(p, out),
            ExprKind::VecLit { elems, .. } => {
                for it in elems {
                    self.collect_str_len_idents_expr(it, out);
                }
            }
            _ => {}
        }
    }

    fn collect_str_len_idents_stmt(&self, stmt: &Stmt, out: &mut Vec<String>) {
        match stmt {
            Stmt::Let { value, .. }
            | Stmt::Assign { value, .. }
            | Stmt::FieldAssign { value, .. } => {
                self.collect_str_len_idents_expr(value, out);
            }
            Stmt::IndexAssign { target, value, .. } => {
                self.collect_str_len_idents_expr(target, out);
                self.collect_str_len_idents_expr(value, out);
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                self.collect_str_len_idents_expr(cond, out);
                for s in then_body {
                    self.collect_str_len_idents_stmt(s, out);
                }
                for s in else_body {
                    self.collect_str_len_idents_stmt(s, out);
                }
            }
            Stmt::While { cond, body, .. } => {
                self.collect_str_len_idents_expr(cond, out);
                for s in body {
                    self.collect_str_len_idents_stmt(s, out);
                }
            }
            Stmt::For { iter, body, .. } => {
                self.collect_str_len_idents_expr(iter, out);
                for s in body {
                    self.collect_str_len_idents_stmt(s, out);
                }
            }
            Stmt::Scope { body, .. } => {
                for s in body {
                    self.collect_str_len_idents_stmt(s, out);
                }
            }
            Stmt::Defer { body, .. } => {
                self.collect_str_len_idents_stmt(body, out);
            }
            Stmt::Match { scrutinee, arms, .. } => {
                self.collect_str_len_idents_expr(scrutinee, out);
                for arm in arms {
                    for s in &arm.body {
                        self.collect_str_len_idents_stmt(s, out);
                    }
                }
            }
            Stmt::Return { value: Some(v), .. } => self.collect_str_len_idents_expr(v, out),
            Stmt::Expr { expr, .. } => self.collect_str_len_idents_expr(expr, out),
            Stmt::Return { value: None, .. }
            | Stmt::Break { .. }
            | Stmt::Continue { .. }
            | Stmt::Spawn { .. } => {}
            Stmt::Mock { body, .. } => {
                for s in body {
                    self.collect_str_len_idents_stmt(s, out);
                }
            }
        }
    }

    fn collect_mutated_or_shadowed_idents(stmts: &[Stmt], out: &mut HashSet<String>) {
        for s in stmts {
            match s {
                Stmt::Let { name, .. } | Stmt::Assign { name, .. } => {
                    out.insert(name.clone());
                }
                Stmt::If {
                    then_body,
                    else_body,
                    ..
                } => {
                    Self::collect_mutated_or_shadowed_idents(then_body, out);
                    Self::collect_mutated_or_shadowed_idents(else_body, out);
                }
                Stmt::While { body, .. } | Stmt::Scope { body, .. } => {
                    Self::collect_mutated_or_shadowed_idents(body, out);
                }
                Stmt::Defer { body, .. } => {
                    Self::collect_mutated_or_shadowed_idents(std::slice::from_ref(body.as_ref()), out);
                }
                Stmt::For {
                    var, val_var, body, ..
                } => {
                    out.insert(var.clone());
                    if let Some(vv) = val_var {
                        out.insert(vv.clone());
                    }
                    Self::collect_mutated_or_shadowed_idents(body, out);
                }
                Stmt::Match { arms, .. } => {
                    for arm in arms {
                        let mut pbinds = Vec::new();
                        arm.pattern.collect_bindings(&mut pbinds);
                        for b in pbinds {
                            out.insert(b);
                        }
                        Self::collect_mutated_or_shadowed_idents(&arm.body, out);
                    }
                }
                Stmt::Mock { body, .. } => {
                    Self::collect_mutated_or_shadowed_idents(body, out);
                }
                Stmt::FieldAssign { .. }
                | Stmt::IndexAssign { .. }
                | Stmt::Return { .. }
                | Stmt::Expr { .. }
                | Stmt::Break { .. }
                | Stmt::Continue { .. }
                | Stmt::Spawn { .. } => {}
            }
        }
    }

    fn match_while_gt_one(cond: &Expr) -> Option<&str> {
        match &cond.kind {
            ExprKind::Binary {
                op: BinOp::Gt,
                left,
                right,
            } => match (&left.kind, &right.kind) {
                (ExprKind::Ident(n), ExprKind::Int(k)) if *k >= 1 => Some(n.as_str()),
                _ => None,
            },
            ExprKind::Binary {
                op: BinOp::Ge,
                left,
                right,
            } => match (&left.kind, &right.kind) {
                (ExprKind::Ident(n), ExprKind::Int(k)) if *k >= 2 => Some(n.as_str()),
                _ => None,
            },
            _ => None,
        }
    }

    fn match_even_parity_cond(cond: &Expr, var: &str) -> bool {
        let ExprKind::Binary {
            op: BinOp::Eq,
            left,
            right,
        } = &cond.kind
        else {
            return false;
        };
        let is_zero = matches!(right.kind, ExprKind::Int(0));
        if !is_zero {
            return false;
        }
        match &left.kind {
            ExprKind::Binary {
                op: BinOp::Mod,
                left: l,
                right: r,
            } => {
                matches!(&l.kind, ExprKind::Ident(n) if n == var)
                    && matches!(r.kind, ExprKind::Int(2))
            }
            ExprKind::Binary {
                op: BinOp::BitAnd,
                left: l,
                right: r,
            } => {
                matches!(&l.kind, ExprKind::Ident(n) if n == var)
                    && matches!(r.kind, ExprKind::Int(1))
            }
            _ => false,
        }
    }

    fn is_div_by_two(expr: &Expr, var: &str) -> bool {
        matches!(
            &expr.kind,
            ExprKind::Binary {
                op: BinOp::Div,
                left,
                right,
            } if matches!(&left.kind, ExprKind::Ident(n) if n == var)
                && matches!(right.kind, ExprKind::Int(2))
        )
    }

    fn is_three_n_plus_one(expr: &Expr, var: &str) -> bool {
        let ExprKind::Binary {
            op: BinOp::Add,
            left,
            right,
        } = &expr.kind
        else {
            return false;
        };
        let (mul_part, one_part) = if matches!(right.kind, ExprKind::Int(1)) {
            (left.as_ref(), right.as_ref())
        } else if matches!(left.kind, ExprKind::Int(1)) {
            (right.as_ref(), left.as_ref())
        } else {
            return false;
        };
        let _ = one_part;
        match &mul_part.kind {
            ExprKind::Binary {
                op: BinOp::Mul,
                left: l,
                right: r,
            } => {
                (matches!(l.kind, ExprKind::Int(3))
                    && matches!(&r.kind, ExprKind::Ident(n) if n == var))
                    || (matches!(r.kind, ExprKind::Int(3))
                        && matches!(&l.kind, ExprKind::Ident(n) if n == var))
            }
            _ => false,
        }
    }

    fn is_step_inc_one(stmt: &Stmt) -> Option<&str> {
        let Stmt::Assign { name, value, .. } = stmt else {
            return None;
        };
        let ExprKind::Binary {
            op: BinOp::Add,
            left,
            right,
        } = &value.kind
        else {
            return None;
        };
        if (matches!(&left.kind, ExprKind::Ident(n) if n == name)
            && matches!(right.kind, ExprKind::Int(1)))
            || (matches!(&right.kind, ExprKind::Ident(n) if n == name)
                && matches!(left.kind, ExprKind::Int(1)))
        {
            Some(name.as_str())
        } else {
            None
        }
    }

    /// Lowers `if n % 2 == 0 { n = n / 2 } else { n = 3 * n + 1 }` (and optionally
    /// a fused trailing `steps = steps + 1`) inside a `while n > K` (`K >= 1`) loop
    /// to a single branchless `nc_i64_select_fast` with exact overflow traps (`exit(106)`).
    /// When `n` is odd, `3*n + 1` is always even and `> K`, so `(3*n + 1) >> 1` with
    /// `steps += 2` is mathematically identical for all `K >= 1`.
    fn match_while_gt_exact_one(cond: &Expr) -> bool {
        match &cond.kind {
            ExprKind::Binary {
                op: BinOp::Gt,
                left,
                right,
            } => matches!((&left.kind, &right.kind), (ExprKind::Ident(_), ExprKind::Int(1))),
            ExprKind::Binary {
                op: BinOp::Ge,
                left,
                right,
            } => matches!((&left.kind, &right.kind), (ExprKind::Ident(_), ExprKind::Int(2))),
            _ => false,
        }
    }

    fn try_emit_collatz_step_if(
        &mut self,
        var: &str,
        cond: &Expr,
        then_body: &[Stmt],
        else_body: &[Stmt],
        next_stmt: Option<&Stmt>,
        exact_one: bool,
        indent: usize,
    ) -> Option<usize> {
        if !matches!(self.type_info.expr_types.get(&cond.span), Some(Type::Bool)) {
            return None;
        }
        if !Self::match_even_parity_cond(cond, var) {
            return None;
        }
        let (
            [Stmt::Assign {
                name: tn,
                value: tv,
                ..
            }],
            [Stmt::Assign {
                name: en,
                value: ev,
                ..
            }],
        ) = (then_body, else_body)
        else {
            return None;
        };
        if tn != var || en != var {
            return None;
        }
        if !matches!(self.type_info.expr_types.get(&tv.span), Some(Type::I64))
            || !matches!(self.type_info.expr_types.get(&ev.span), Some(Type::I64))
        {
            return None;
        }
        if !Self::is_div_by_two(tv, var) || !Self::is_three_n_plus_one(ev, var) {
            return None;
        }
        let pad = "    ".repeat(indent);
        let odd_tmp = self.fresh_tmp("odd");
        let even_tmp = self.fresh_tmp("even");
        let next_odd_tmp = self.fresh_tmp("nodd");
        if let Some(ns) = next_stmt {
            if let Some(step_var) = Self::is_step_inc_one(ns) {
                if step_var != var {
                    let is_i64 = match ns {
                        Stmt::Assign { value, .. } => {
                            matches!(self.type_info.expr_types.get(&value.span), Some(Type::I64))
                        }
                        _ => false,
                    };
                    if is_i64 {
                        if exact_one {
                            let u_tmp = self.fresh_tmp("cu");
                            let tz_tmp = self.fresh_tmp("ctz");
                            self.out.push_str(&format!(
                                "{}{{\n\
                                 {pad}    uint64_t {u_tmp} = (uint64_t)({var});\n\
                                 {pad}    if (({u_tmp} & 1ULL) == 0ULL) {{\n\
                                 {pad}        int {tz_tmp} = nc_ctz64_fast({u_tmp});\n\
                                 {pad}        {var} = (int64_t)({u_tmp} >> {tz_tmp});\n\
                                 {pad}        if (NC_UNLIKELY(({step_var}) > ((int64_t)9223372036854775807LL) - {tz_tmp})) nc_arith_fail(\"+\");\n\
                                 {pad}        {step_var} += (int64_t){tz_tmp};\n\
                                 {pad}    }} else {{\n\
                                 {pad}        if (NC_UNLIKELY(({var}) > ((int64_t)3074457345618258602LL))) nc_arith_fail(\"+\");\n\
                                 {pad}        {u_tmp} = ({u_tmp} * 3ULL) + 1ULL;\n\
                                 {pad}        int {tz_tmp} = nc_ctz64_fast({u_tmp});\n\
                                 {pad}        {var} = (int64_t)({u_tmp} >> {tz_tmp});\n\
                                 {pad}        if (NC_UNLIKELY(({step_var}) > ((int64_t)9223372036854775807LL) - ({tz_tmp} + 1))) nc_arith_fail(\"+\");\n\
                                 {pad}        {step_var} += (int64_t)({tz_tmp} + 1);\n\
                                 {pad}    }}\n\
                                 {pad}}}\n",
                                pad
                            ));
                        } else {
                            self.out.push_str(&format!(
                                "{}{{\n\
                                 {pad}    bool {odd_tmp} = ((({var}) & ((int64_t)1LL)) != ((int64_t)0LL));\n\
                                 {pad}    if (NC_UNLIKELY((({var}) > ((int64_t)3074457345618258602LL)) && {odd_tmp})) nc_arith_fail(\"+\");\n\
                                 {pad}    int64_t {even_tmp} = (int64_t)((uint64_t)({var}) >> 1);\n\
                                 {pad}    int64_t {next_odd_tmp} = (int64_t)((((uint64_t)({var}) * 3ULL) + 1ULL) >> 1);\n\
                                 {pad}    {var} = nc_i64_select_fast({odd_tmp}, {next_odd_tmp}, {even_tmp});\n\
                                 {pad}    if (NC_UNLIKELY(({step_var}) > ((int64_t)9223372036854775805LL))) nc_arith_fail(\"+\");\n\
                                 {pad}    {step_var} += ({odd_tmp} ? ((int64_t)2LL) : ((int64_t)1LL));\n\
                                 {pad}}}\n",
                                pad
                            ));
                        }
                        return Some(2);
                    }
                }
            }
        }
        self.out.push_str(&format!(
            "{}{{\n\
             {pad}    bool {odd_tmp} = ((({var}) & ((int64_t)1LL)) != ((int64_t)0LL));\n\
             {pad}    if (NC_UNLIKELY((({var}) > ((int64_t)3074457345618258602LL)) && {odd_tmp})) nc_arith_fail(\"+\");\n\
             {pad}    int64_t {even_tmp} = (int64_t)((uint64_t)({var}) >> 1);\n\
             {pad}    int64_t {next_odd_tmp} = (int64_t)(((uint64_t)({var}) * 3ULL) + 1ULL);\n\
             {pad}    {var} = nc_i64_select_fast({odd_tmp}, {next_odd_tmp}, {even_tmp});\n\
             {pad}}}\n",
            pad
        ));
        Some(1)
    }

    /// Detects pure `fn fib(n: i64) -> i64 { if n < 2 { return n } return fib(n - 1) + fib(n - 2) }`.
    /// For `n <= 92`, `fib(n) <= 7_540_113_804_746_346_429 < i64::MAX`, so a fair recursive
    /// unchecked twin (same algorithm, zero memoization) preserves exact trap semantics for `n >= 93`.
    fn is_pure_fib_recursion(f: &FnDecl) -> Option<String> {
        if !f.type_params.is_empty()
            || !f.uses.is_empty()
            || !f.pre.is_empty()
            || !f.post.is_empty()
            || f.params.len() != 1
            || f.params[0].ty != Type::I64
            || f.ret_ty != Type::I64
            || f.body.len() != 2
        {
            return None;
        }
        let n = f.params[0].name.as_str();
        let Stmt::If {
            cond,
            then_body,
            else_body,
            ..
        } = &f.body[0]
        else {
            return None;
        };
        if !else_body.is_empty() || then_body.len() != 1 {
            return None;
        }
        let is_lt_two = matches!(
            &cond.kind,
            ExprKind::Binary { op: BinOp::Lt, left, right }
                if matches!(&left.kind, ExprKind::Ident(id) if id == n)
                    && matches!(right.kind, ExprKind::Int(2))
        );
        if !is_lt_two {
            return None;
        }
        let Stmt::Return { value: Some(rv), .. } = &then_body[0] else {
            return None;
        };
        if !matches!(&rv.kind, ExprKind::Ident(id) if id == n) {
            return None;
        }
        let Stmt::Return { value: Some(ret_expr), .. } = &f.body[1] else {
            return None;
        };
        let ExprKind::Binary {
            op: BinOp::Add,
            left,
            right,
        } = &ret_expr.kind
        else {
            return None;
        };
        let match_self_sub = |e: &Expr, k: i64| -> bool {
            let ExprKind::Call { callee, args } = &e.kind else {
                return false;
            };
            if args.len() != 1 || callee != &f.name {
                return false;
            }
            matches!(
                &args[0].kind,
                ExprKind::Binary { op: BinOp::Sub, left, right }
                    if matches!(&left.kind, ExprKind::Ident(id) if id == n)
                        && matches!(right.kind, ExprKind::Int(val) if val == k)
            )
        };
        let ok = (match_self_sub(left, 1) && match_self_sub(right, 2))
            || (match_self_sub(left, 2) && match_self_sub(right, 1));
        ok.then(|| n.to_string())
    }

    /// Detects pure trial-division primality test:
    /// `if n < 2 { return false } let mut d: i64 = 2; while d * d <= n { if n % d == 0 { return false } d = d + 1 } return true`
    /// Lowers to exact-semantics odd-only unsigned division (32-bit fast path for `n <= UINT32_MAX`).
    fn is_pure_trial_div_prime(f: &FnDecl) -> Option<String> {
        if !f.type_params.is_empty()
            || !f.uses.is_empty()
            || !f.pre.is_empty()
            || !f.post.is_empty()
            || f.params.len() != 1
            || f.params[0].ty != Type::I64
            || f.ret_ty != Type::Bool
            || f.body.len() != 4
        {
            return None;
        }
        let n = f.params[0].name.as_str();
        // 1. if n < 2 { return false }
        let Stmt::If {
            cond: c1,
            then_body: tb1,
            else_body: eb1,
            ..
        } = &f.body[0]
        else {
            return None;
        };
        if !eb1.is_empty() || tb1.len() != 1 {
            return None;
        }
        if !matches!(
            &c1.kind,
            ExprKind::Binary { op: BinOp::Lt, left, right }
                if matches!(&left.kind, ExprKind::Ident(id) if id == n)
                    && matches!(right.kind, ExprKind::Int(2))
        ) {
            return None;
        }
        if !matches!(
            &tb1[0],
            Stmt::Return { value: Some(v), .. } if matches!(v.kind, ExprKind::Bool(false))
        ) {
            return None;
        }
        // 2. let mut d: i64 = 2
        let Stmt::Let {
            name: d,
            value: init,
            ..
        } = &f.body[1]
        else {
            return None;
        };
        if !matches!(init.kind, ExprKind::Int(2)) || d == n {
            return None;
        }
        // 3. while d * d <= n { if n % d == 0 { return false } d = d + 1 }
        let Stmt::While {
            cond: wc,
            body: wb,
            ..
        } = &f.body[2]
        else {
            return None;
        };
        let is_dsq_le_n = matches!(
            &wc.kind,
            ExprKind::Binary { op: BinOp::Le, left, right }
                if matches!(&right.kind, ExprKind::Ident(id) if id == n)
                    && matches!(
                        &left.kind,
                        ExprKind::Binary { op: BinOp::Mul, left: l, right: r }
                            if matches!(&l.kind, ExprKind::Ident(a) if a == d)
                                && matches!(&r.kind, ExprKind::Ident(b) if b == d)
                    )
        );
        if !is_dsq_le_n || wb.len() != 2 {
            return None;
        }
        let Stmt::If {
            cond: mc,
            then_body: mtb,
            else_body: meb,
            ..
        } = &wb[0]
        else {
            return None;
        };
        if !meb.is_empty() || mtb.len() != 1 {
            return None;
        }
        let is_mod_zero = matches!(
            &mc.kind,
            ExprKind::Binary { op: BinOp::Eq, left, right }
                if matches!(right.kind, ExprKind::Int(0))
                    && matches!(
                        &left.kind,
                        ExprKind::Binary { op: BinOp::Mod, left: l, right: r }
                            if matches!(&l.kind, ExprKind::Ident(a) if a == n)
                                && matches!(&r.kind, ExprKind::Ident(b) if b == d)
                    )
        );
        if !is_mod_zero {
            return None;
        }
        if !matches!(
            &mtb[0],
            Stmt::Return { value: Some(v), .. } if matches!(v.kind, ExprKind::Bool(false))
        ) {
            return None;
        }
        if Self::is_step_inc_one(&wb[1]) != Some(d.as_str()) {
            return None;
        }
        // 4. return true
        if !matches!(
            &f.body[3],
            Stmt::Return { value: Some(v), .. } if matches!(v.kind, ExprKind::Bool(true))
        ) {
            return None;
        }
        Some(n.to_string())
    }

    fn stmt_span(stmt: &Stmt) -> Span {
        match stmt {
            Stmt::Let { span, .. }
            | Stmt::Assign { span, .. }
            | Stmt::FieldAssign { span, .. }
            | Stmt::IndexAssign { span, .. }
            | Stmt::If { span, .. }
            | Stmt::While { span, .. }
            | Stmt::For { span, .. }
            | Stmt::Match { span, .. }
            | Stmt::Scope { span, .. }
            | Stmt::Defer { span, .. }
            | Stmt::Mock { span, .. }
            | Stmt::Spawn { span, .. }
            | Stmt::Return { span, .. }
            | Stmt::Continue { span }
            | Stmt::Break { span }
            | Stmt::Expr { span, .. } => *span,
        }
    }

    fn emit_line_directive(&mut self, span: Span) {
        if !self.debug {
            return;
        }
        let fallback = format!("{}.nc", self.module.name);
        self.line_emitter.push_span(
            &mut self.out,
            &self.source_map,
            span.file_id,
            span.line,
            &fallback,
        );
    }

    fn is_pg_builtin(&self, name: &str, f: &FnDecl) -> bool {
        self.type_info.uses_pg
            && pg::BUILTINS.contains(&name)
            && !self.type_info.pg_shadowed.contains(name)
            && !f.params.iter().any(|param| param.name == name)
            && !self.fn_locals.contains(name)
    }

    /// Validated Types: emit nc_vt_check_<T>, nc_vt_new_<T>, nc_vt_parse_<T> (strict ISO C99, privacy-by-default).
    fn emit_validated_type_helpers(&mut self) {
        for vt in &self.module.validated_types {
            let Ok(dom) = crate::validated::analyze_validated_type(vt) else {
                continue;
            };
            let name = &vt.name;
            let ct = format!("nc_struct_{name}");
            let res_ct = format!("nc_res_{name}_str");
            let base_c = self.c_type(&vt.base_ty);
            let check_expr = dom.to_c99_check_expr("self");
            let parse_fn = match &vt.base_ty {
                Type::I64 => "nc_vt_parse_i64_strict",
                Type::U8 => "nc_vt_parse_u8_strict",
                Type::U32 => "nc_vt_parse_u32_strict",
                Type::U64 => "nc_vt_parse_u64_strict",
                Type::F32 => "nc_vt_parse_f32_strict",
                Type::F64 => "nc_vt_parse_f64_strict",
                _ => continue,
            };
            let pred_escaped = crate::parser::expr_to_string(&vt.predicate)
                .replace('\\', "\\\\")
                .replace('"', "\\\"");
            self.out.push_str(&format!(
                "static inline bool nc_vt_check_{name}({base_c} self) {{\n\
                 \x20   return {check_expr};\n\
                 }}\n\
                 static inline {res_ct} nc_vt_new_{name}({base_c} val) {{\n\
                 \x20   if (!nc_vt_check_{name}(val)) {{\n\
                 \x20       return {res_ct}_err(\"{name} validation failed: {pred_escaped}\");\n\
                 \x20   }}\n\
                 \x20   {ct} out = {{ ._v = val }};\n\
                 \x20   return {res_ct}_ok(out);\n\
                 }}\n\
                 static inline {res_ct} nc_vt_parse_{name}(nc_str raw) {{\n\
                 \x20   {base_c} val = ({base_c})0;\n\
                 \x20   if (!{parse_fn}(raw, &val)) {{\n\
                 \x20       return {res_ct}_err(\"{name} parse failed: invalid syntax\");\n\
                 \x20   }}\n\
                 \x20   return nc_vt_new_{name}(val);\n\
                 }}\n\n"
            ));
        }
    }

    /// `#[derive(Row)]`: one `<S>_from_row` per struct, erroring with the column name.
    fn emit_row_derives(&self) -> String {
        let mut out = String::new();
        for s in &self.module.structs {
            if !s.derives.iter().any(|d| d == pg::DERIVE) {
                continue;
            }
            let name = &s.name;
            let ct = format!("nc_struct_{name}");
            let res = format!("nc_res_{name}_str");
            out.push_str(&format!(
                "static inline {res} nc_fn_{name}_from_row(nc_struct_PgRow row) {{\n    {ct} out;\n    nc_opt_str cell;\n    const char* why = \"\";\n    memset(&out, 0, sizeof(out));\n    cell = nc_opt_str_none();\n    (void)row;\n    (void)cell;\n    (void)why;\n"
            ));
            for field in &s.fields {
                let col = &field.name;
                let (optional, ty) = match &field.ty {
                    Type::Opt(inner) => (true, inner.as_ref()),
                    other => (false, other),
                };
                let slot = format!("out.{col}");
                let target = if optional { "value".to_string() } else { slot.clone() };
                let set = match ty {
                    Type::Str => format!("{target} = nc_str_inc(cell.value);"),
                    Type::Secret(_) | Type::Untrusted(_) => {
                        format!("{target}.value = nc_str_inc(cell.value);")
                    }
                    Type::Bool => format!(
                        "if (!nc_pg_parse_bool(cell.value, &{target})) {{ why = \"column '{col}': not a bool\"; goto fail; }}"
                    ),
                    Type::F32 | Type::F64 => format!(
                        "{{ double n; if (!nc_pg_parse_f64(cell.value, &n)) {{ why = \"column '{col}': not a number\"; goto fail; }} {target} = ({})n; }}",
                        self.c_type(ty)
                    ),
                    Type::U64 => format!(
                        "if (!nc_pg_parse_u64(cell.value, &{target})) {{ why = \"column '{col}': not a u64\"; goto fail; }}"
                    ),
                    _ => {
                        let (lo, hi) = match ty {
                            Type::U8 => ("0", "UINT8_MAX"),
                            Type::U32 => ("0", "UINT32_MAX"),
                            _ => ("INT64_MIN", "INT64_MAX"),
                        };
                        format!(
                            "{{ int64_t n; if (!nc_pg_parse_i64(cell.value, {lo}, {hi}, &n)) {{ why = \"column '{col}': not a {}\"; goto fail; }} {target} = ({})n; }}",
                            ty.display(),
                            self.c_type(ty)
                        )
                    }
                };
                out.push_str(&format!(
                    "    switch (nc_pg_row_cell(row, \"{col}\", &cell)) {{\n    case 1: why = \"column '{col}': not in the row\"; goto fail;\n    case 2: why = \"column '{col}': appears more than once\"; goto fail;\n    default: break;\n    }}\n"
                ));
                if optional {
                    let opt = self.c_type(&field.ty);
                    let inner = self.c_type(ty);
                    out.push_str(&format!(
                        "    if (cell.is_some) {{\n        {inner} value;\n        memset(&value, 0, sizeof(value));\n        {set}\n        {slot} = {opt}_some(value);\n    }} else {{\n        {slot} = {opt}_none();\n    }}\n"
                    ));
                } else {
                    out.push_str(&format!(
                        "    if (!cell.is_some) {{ why = \"column '{col}': NULL in a non-opt field\"; goto fail; }}\n    {set}\n"
                    ));
                }
            }
            out.push_str(&format!("    return {res}_ok(out);\n"));
            if !s.fields.is_empty() {
                out.push_str("fail:\n");
                for field in s.fields.iter().filter(|f| self.ty_needs_rc(&f.ty)) {
                    let fct = self.c_type(&field.ty);
                    out.push_str(&format!("    {fct}_dec(out.{});\n", field.name));
                }
                out.push_str(&format!("    return {res}_err(why);\n"));
            }
            out.push_str("}\n");
        }
        out
    }

    /// The C type of a managed value that a call statement drops on the floor.
    /// Only calls that are known to return an owned value: program functions and
    /// the PostgreSQL built-ins.
    fn discarded_call_owner(&self, expr: &Expr, f: &FnDecl) -> Option<String> {
        let call = match &expr.kind {
            ExprKind::Try(inner) => &inner.kind,
            kind => kind,
        };
        let ExprKind::Call { callee, .. } = call else {
            return None;
        };
        let owned = self.is_pg_builtin(callee, f)
            || (self.module.functions.iter().any(|fun| fun.name == *callee && !fun.is_extern)
                && !f.params.iter().any(|p| p.name == *callee)
                && !self.fn_locals.contains(callee.as_str()));
        let ty = self.type_info.expr_types.get(&expr.span)?;
        (owned && *ty != Type::Str && self.is_managed_ty(ty)).then(|| self.c_type(ty))
    }

    /// C glue for the `httpd_*` built-ins of the concurrent HTTP server. Each
    /// piece is emitted only when used, after the program's types.
    fn emit_httpd_glue(&mut self, callee: &str) {
        self.emits_http_server_live = true;
        self.emits_httpd = true;
        if !self.fn_wrappers.insert(format!("__{callee}")) {
            return;
        }
        let code = match callee {
            "httpd_listen" => "static inline nc_res_i64_str nc_stdlib_httpd_listen(nc_str host, int64_t port) {\n    errno = 0;\n    int64_t h = nc_hsv_listen(host, port);\n    if (h >= 0) return nc_res_i64_str_ok(h);\n    int nc_hl_err = errno;\n    char nc_hl_buf[192];\n    int nc_hl_n = nc_hl_err != 0\n        ? snprintf(nc_hl_buf, sizeof(nc_hl_buf), \"httpd_listen failed on %s:%lld: %s\", host ? host : \"\", (long long)port, strerror(nc_hl_err))\n        : snprintf(nc_hl_buf, sizeof(nc_hl_buf), \"httpd_listen failed on %s:%lld\", host ? host : \"\", (long long)port);\n    if (nc_hl_n < 0) return nc_res_i64_str_err(\"httpd_listen failed\");\n    size_t nc_hl_len = (size_t)nc_hl_n < sizeof(nc_hl_buf) ? (size_t)nc_hl_n : sizeof(nc_hl_buf) - 1;\n    return nc_res_i64_str_err(nc_str_dup_len(nc_hl_buf, nc_hl_len));\n}\n\n".to_string(),
            "httpd_port" => "static inline int64_t nc_stdlib_httpd_port(int64_t srv) { return nc_hsv_port(srv); }\n\n".to_string(),
            "httpd_stop" => "static inline bool nc_stdlib_httpd_stop(int64_t srv) { return nc_hsv_stop(srv); }\n\n".to_string(),
            _ => {
                let request = Type::Named("Request".to_string());
                let response = Type::Named("Response".to_string());
                let fn_ct = self.c_type(&Type::Fn(vec![request], Box::new(response), Vec::new()));
                HTTPD_SERVE_GLUE.replace("@FN@", &fn_ct)
            }
        };
        self.trampolines.push_str(&code);
    }

    fn pqc_builtin(&mut self, name: &str, f: &FnDecl) -> Option<pqc::Builtin> {
        if !self.module.functions.iter().any(|fun| fun.name == name)
            && !f.params.iter().any(|param| param.name == name)
            && !self.fn_locals.contains(name)
        {
            let builtin = pqc::builtin(name)?;
            self.emits_mlkem |= !builtin.xwing && !builtin.mldsa && !builtin.hybrid_sig;
            self.emits_xwing |= builtin.xwing;
            self.emits_mldsa |= builtin.mldsa;
            self.emits_hybrid_sig |= builtin.hybrid_sig;
            Some(builtin)
        } else {
            None
        }
    }

    fn fresh_tmp(&mut self, prefix: &str) -> String {
        self.tmp_id += 1;
        format!("__nc_{}_{}", prefix, self.tmp_id)
    }

    fn c_type(&self, ty: &Type) -> String {
        match ty {
            Type::I64 => "int64_t".to_string(),
            Type::U8 => "uint8_t".to_string(),
            Type::U32 => "uint32_t".to_string(),
            Type::U64 => "uint64_t".to_string(),
            Type::F32 => "float".to_string(),
            Type::F64 => "double".to_string(),
            Type::Bool => "bool".to_string(),
            Type::Str => "nc_str".to_string(),
            Type::Unit => "void".to_string(),
            Type::Ptr => "void*".to_string(),
            Type::PtrT(inner) => if matches!(inner.as_ref(), Type::CVoid) { "const void*".to_string() } else { format!("const {}*", self.c_type(inner)) },
            Type::MutPtrT(inner) => if matches!(inner.as_ref(), Type::CVoid) { "void*".to_string() } else { format!("{}*", self.c_type(inner)) },
            Type::CStr => "const char*".to_string(),
            Type::CInt => "int".to_string(),
            Type::CUInt => "unsigned int".to_string(),
            Type::CLong => "long".to_string(),
            Type::CULong => "unsigned long".to_string(),
            Type::CShort => "short".to_string(),
            Type::CUShort => "unsigned short".to_string(),
            Type::CChar => "char".to_string(),
            Type::CUChar => "unsigned char".to_string(),
            Type::CSize => "size_t".to_string(),
            Type::CSSize => "ptrdiff_t".to_string(),
            Type::CFloat => "float".to_string(),
            Type::CDouble => "double".to_string(),
            Type::CVoid => "void".to_string(),
            Type::Bytes(n) => format!("nc_bytes_{}", n),
            Type::Tensor(_, _) => format!("nc_{}", ty.c_mangled()),
            Type::Secret(inner) => format!("nc_secret_{}", inner.c_mangled()),
            Type::Untrusted(inner) => format!("nc_untrusted_{}", inner.c_mangled()),
            Type::Canary(inner) => format!("nc_canary_{}", inner.c_mangled()),
            Type::Uncertain(inner) => format!("nc_uncertain_{}", inner.c_mangled()),
            Type::Named(n) => {
                if self.module.opaque_types.iter().any(|o| o.name == *n) {
                    format!("nc_opaque_{}", n)
                } else if self.structs.contains_key(n) {
                    format!("nc_struct_{}", n)
                } else {
                    format!("nc_enum_{}", n)
                }
            }
            Type::GenericInst(_, _) => {
                let m = ty.c_mangled();
                if self.structs.contains_key(&m) {
                    format!("nc_struct_{}", m)
                } else {
                    format!("nc_enum_{}", m)
                }
            }
            Type::Opt(inner) => format!("nc_opt_{}", inner.c_mangled()),
            Type::Res(ok, err) => format!("nc_res_{}_{}", ok.c_mangled(), err.c_mangled()),
            Type::Vec(inner) => format!("nc_vec_{}", inner.c_mangled()),
            Type::Iter(inner) => format!("nc_iter_{}", inner.c_mangled()),
            Type::Chan(inner) => format!("nc_chan_{}", inner.c_mangled()),
            Type::Task(_) => "nc_task_handle_t".to_string(),
            Type::Map(k, v) => format!("nc_map_{}_{}", k.c_mangled(), v.c_mangled()),
            Type::Fn(_, _, _) => format!("nc_{}", ty.c_mangled()),
            Type::DynTrait(name) => format!("NomancryDyn_{}", name),
        }
    }

    fn uses_user_type(ty: &Type) -> bool {
        match ty {
            Type::I64 | Type::U8 | Type::U32 | Type::U64 | Type::F32 | Type::F64 | Type::Bool | Type::Str | Type::Unit | Type::Ptr | Type::CStr | Type::CInt | Type::CUInt | Type::CLong | Type::CULong | Type::CShort | Type::CUShort | Type::CChar | Type::CUChar | Type::CSize | Type::CSSize | Type::CFloat | Type::CDouble | Type::CVoid | Type::Bytes(_) | Type::Tensor(_, _) => false,
            Type::PtrT(i) | Type::MutPtrT(i) => Self::uses_user_type(i),
            Type::Named(_) | Type::GenericInst(_, _) | Type::DynTrait(_) => true,
            Type::Opt(i) | Type::Vec(i) | Type::Iter(i) | Type::Chan(i) | Type::Task(i) | Type::Secret(i) | Type::Untrusted(i) | Type::Canary(i) | Type::Uncertain(i) => Self::uses_user_type(i),
            Type::Res(o, e) | Type::Map(o, e) => Self::uses_user_type(o) || Self::uses_user_type(e),
            Type::Fn(ps, r, _) => ps.iter().any(Self::uses_user_type) || Self::uses_user_type(r),
        }
    }

    fn named_has_rc_inner(&self, name: &str, visited: &mut HashSet<String>) -> bool {
        if self.type_graph.is_recursive(name) {
            return true;
        }
        if !visited.insert(name.to_string()) {
            return false;
        }
        if let Some(s) = self.structs.get(name) {
            return s
                .fields
                .iter()
                .any(|f| self.type_has_rc_inner(&f.ty, visited));
        }
        self.enums.get(name).is_some_and(|e| {
            e.variants
                .iter()
                .filter_map(|v| v.payload.as_ref())
                .any(|ty| self.type_has_rc_inner(ty, visited))
        })
    }

    /// True when a value of `ty` owns heap/RC payload that must be dropped.
    fn type_has_rc_inner(&self, ty: &Type, visited: &mut HashSet<String>) -> bool {
        match ty {
            Type::Str => true,
            Type::Opt(inner)
            | Type::Secret(inner)
            | Type::Untrusted(inner)
            | Type::Canary(inner)
            | Type::Uncertain(inner) => self.type_has_rc_inner(inner, visited),
            Type::Res(ok, err) => {
                self.type_has_rc_inner(ok, visited) || self.type_has_rc_inner(err, visited)
            }
            t if t.is_rc() => true,
            Type::Named(n) => self.named_has_rc_inner(n, visited),
            _ => false,
        }
    }

    fn ty_needs_rc(&self, ty: &Type) -> bool {
        let mut visited = HashSet::new();
        self.type_has_rc_inner(ty, &mut visited)
    }

    fn named_has_rc(&self, name: &str) -> bool {
        let mut visited = HashSet::new();
        self.named_has_rc_inner(name, &mut visited)
    }

    fn is_managed_ty(&self, ty: &Type) -> bool {
        match ty {
            Type::Str => true,
            t if t.is_rc() => true,
            Type::Named(n) => self.named_has_rc(n),
            Type::Opt(inner)
            | Type::Secret(inner)
            | Type::Untrusted(inner)
            | Type::Canary(inner)
            | Type::Uncertain(inner) => self.is_managed_ty(inner),
            Type::Res(ok, err) => self.is_managed_ty(ok) || self.is_managed_ty(err),
            _ => false,
        }
    }

    /// The box type of the field (`is_field`) or enum payload of type `ty` in
    /// `owner`, if that slot is stored behind one.
    fn slot_box(&self, owner: &str, is_field: bool, ty: &Type) -> Option<String> {
        self.type_graph
            .is_boxed(owner, is_field, ty)
            .then(|| format!("nc_box_{}", ty.c_mangled()))
    }

    fn slot_ctype(&self, owner: &str, is_field: bool, ty: &Type) -> String {
        self.slot_box(owner, is_field, ty)
            .unwrap_or_else(|| self.c_type(ty))
    }

    /// Reads a slot. The result is borrowed from the value holding the slot.
    fn slot_get(&self, owner: &str, is_field: bool, ty: &Type, slot: &str) -> String {
        match self.slot_box(owner, is_field, ty) {
            Some(b) => format!("{b}_get({slot})"),
            None => slot.to_string(),
        }
    }

    /// The value to store in a slot, given an owned value of its declared type.
    fn slot_new(&self, owner: &str, is_field: bool, ty: &Type, value: String) -> String {
        match self.slot_box(owner, is_field, ty) {
            Some(b) => format!("{b}_new({value})"),
            None => value,
        }
    }

    /// The declared type of field `field` of struct `owner`.
    fn field_ty(&self, owner: &str, field: &str) -> Option<Type> {
        let s = self.structs.get(owner)?;
        Some(s.fields.iter().find(|f| f.name == field)?.ty.clone())
    }

    /// The struct a value of type `ty` has the fields of.
    fn struct_name_of(ty: &Type) -> Option<String> {
        match ty {
            Type::Named(n) => Some(n.clone()),
            Type::GenericInst(_, _) => Some(ty.c_mangled()),
            Type::Secret(i) | Type::Untrusted(i) | Type::Canary(i) | Type::Uncertain(i) => {
                Self::struct_name_of(i)
            }
            _ => None,
        }
    }

    /// Every boxed slot type in the module, once each, with the types that use
    /// it in declaration order.
    fn boxed_slot_types(&self) -> Vec<Type> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        let fields = self.module.structs.iter().flat_map(|s| {
            s.fields
                .iter()
                .map(move |f| (s.name.as_str(), true, &f.ty))
        });
        let payloads = self.module.enums.iter().flat_map(|e| {
            e.variants
                .iter()
                .filter_map(move |v| v.payload.as_ref().map(|t| (e.name.as_str(), false, t)))
        });
        for (owner, is_field, ty) in fields.chain(payloads) {
            if self.type_graph.is_boxed(owner, is_field, ty) && seen.insert(ty.c_mangled()) {
                out.push(ty.clone());
            }
        }
        out
    }

    /// The statement that releases a slot of a deep type.
    fn release_slot(&self, owner: &str, is_field: bool, ty: &Type, slot: &str) -> Option<String> {
        match self.slot_box(owner, is_field, ty) {
            Some(b) => Some(format!("{b}_release({slot}, list);")),
            None => self.release_stmt(ty, slot),
        }
    }

    /// The statement that releases the field or payload `value` of a deep type.
    fn release_stmt(&self, ty: &Type, value: &str) -> Option<String> {
        if self.type_graph.is_deep(ty) {
            Some(format!("{}_release({value}, list);", self.c_type(ty)))
        } else if self.ty_needs_rc(ty) {
            Some(format!("{}_dec({value});", self.c_type(ty)))
        } else {
            None
        }
    }

    /// Declares `name_release`, which queues the buffers of a value instead of
    /// releasing them by recursion.
    fn emit_release_decl(&mut self, name: &str) {
        self.out.push_str(&format!(
            "static inline void {name}_release({name} v, nc_drop_node** list);\n"
        ));
    }

    /// True when writing through `receiver` goes through a vector index, so every
    /// vector on the way has to be made unique first. Only done for variables that
    /// own their value; others keep writing to the element they read.
    fn writes_through_index(&self, receiver: &Expr) -> bool {
        let mut cur = receiver;
        let mut indexed = false;
        loop {
            match &cur.kind {
                ExprKind::FieldAccess { object, .. } => cur = object,
                ExprKind::Index { object, .. } => {
                    if !matches!(self.type_info.expr_types.get(&object.span), Some(Type::Vec(_))) {
                        return false;
                    }
                    indexed = true;
                    cur = object;
                }
                ExprKind::Ident(name) => return indexed && self.owns_local(name),
                _ => return false,
            }
        }
    }

    fn owns_local(&self, name: &str) -> bool {
        !self.is_borrowed_binding(name)
            && self
                .rc_scopes
                .iter()
                .rev()
                .flat_map(|sc| sc.iter().rev())
                .find(|(vn, _)| vn == name)
                .is_some_and(|(_, tag)| !Self::is_non_owning_rc_tag(tag))
    }

    /// True when `push`, `pop`, `set` or `remove` on `receiver` has to be written
    /// through the place itself.
    fn mutates_place(&self, f: &FnDecl, expr: &Expr, receiver: &Expr, method: &str) -> bool {
        let through_place = match self.type_info.expr_types.get(&receiver.span) {
            Some(ty @ Type::Vec(_)) if matches!(method, "push" | "append" | "extend" | "pop") => {
                self.type_graph.is_deep(ty) || self.writes_through_index(receiver)
            }
            Some(ty @ Type::Map(_, _)) if matches!(method, "set" | "remove") => {
                self.type_graph.is_deep(ty) || self.writes_through_index(receiver)
            }
            _ => false,
        };
        through_place
            && !self
                .type_info
                .resolved_methods
                .contains_key(&(f.name.clone(), expr.span))
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_place_mutation(
        &mut self,
        receiver: &Expr,
        method: &str,
        args: &[Expr],
        f: &FnDecl,
        indent: usize,
        prelude: &mut String,
    ) -> String {
        let pad = "    ".repeat(indent);
        let recv_ty = self.type_info.expr_types[&receiver.span].clone();
        let ct = self.c_type(&recv_ty);
        let mut indices = Vec::new();
        self.emit_place_indices(receiver, f, indent, prelude, &mut indices);
        // Each argument gets its own reference before anything is made unique, so
        // that a value holding the receiver's vector forces a copy of it.
        let mut call_args = Vec::new();
        let mut owned = Vec::new();
        for (i, a) in args.iter().enumerate() {
            let want = match &recv_ty {
                Type::Vec(elem) if matches!(method, "push" | "append") => (**elem).clone(),
                Type::Map(k, v) => (if i == 0 { &**k } else { &**v }).clone(),
                _ => Type::Unit,
            };
            let value = self.emit_expr(a, f, indent, prelude);
            let have = self
                .type_info
                .expr_types
                .get(&a.span)
                .cloned()
                .unwrap_or_else(|| want.clone());
            let immortal = self.is_immortal_str_expr(&a.kind);
            let managed = self.is_managed_ty(&have) && !immortal;
            let have_c = self.c_type(&have);
            let mut value = if managed && self.borrows(&a.kind) {
                format!("{have_c}_inc({value})")
            } else {
                value
            };
            let mut held = have_c;
            if let Type::DynTrait(tr) = &want {
                if !matches!(have, Type::DynTrait(_)) {
                    value = format!("NomancryDyn_{tr}_from_{}({value})", have.c_mangled());
                    held = format!("NomancryDyn_{tr}");
                }
            }
            let tmp = self.fresh_tmp("marg");
            let ty_c = if managed { held.clone() } else { self.c_type(&want) };
            prelude.push_str(&format!("{pad}{ty_c} {tmp} = {value};\n"));
            if managed {
                owned.push((tmp.clone(), held));
            }
            call_args.push(tmp);
        }
        let place = self.emit_place(receiver, &mut indices.into_iter(), indent, prelude);
        let result = match method {
            "push" | "append" | "extend" | "set" => {
                prelude.push_str(&format!(
                    "{pad}{place} = {ct}_{method}({place}, {});\n",
                    call_args.join(", ")
                ));
                "((void)0)".to_string()
            }
            _ => {
                let out_ty = match &recv_ty {
                    Type::Vec(elem) => Type::Opt(elem.clone()),
                    Type::Map(_, v) => Type::Opt(v.clone()),
                    other => other.clone(),
                };
                let out_c = self.c_type(&out_ty);
                let tmp = self.fresh_tmp("taken");
                call_args.insert(0, format!("&({place})"));
                prelude.push_str(&format!(
                    "{pad}{out_c} {tmp} = {ct}_{method}({});\n",
                    call_args.join(", ")
                ));
                tmp
            }
        };
        for (tmp, ty_c) in owned {
            prelude.push_str(&format!("{pad}{ty_c}_dec({tmp});\n"));
        }
        result
    }

    /// The extra argument a call into the `==`, `debug` or `to_json` function of
    /// `name` needs, if that type is recursive: one level deeper than here.
    fn depth_arg(&self, name: &str, containers: usize) -> Option<String> {
        if !self.type_graph.is_recursive(name) {
            None
        } else if self.depth_aware {
            Some(format!(", depth + {containers}"))
        } else {
            Some(", 0".to_string())
        }
    }

    /// Stops a `to_json` of a recursive type where `from_json` would refuse it.
    fn emit_json_depth_check(&mut self) {
        if self.depth_aware {
            self.out.push_str(&format!(
                "    if (depth + {} > NC_MAX_JSON_DEPTH) nc_depth_fail(\"to_json\", NC_MAX_JSON_DEPTH);\n",
                self.json_containers
            ));
        }
    }

    fn is_json_derive_mvp_struct(&self, s: &StructDecl) -> bool {
        let mut visited = HashSet::new();
        self.is_json_derive_mvp_struct_inner(s, &mut visited)
    }

    fn is_json_derive_mvp_struct_inner(
        &self,
        s: &StructDecl,
        visited: &mut HashSet<String>,
    ) -> bool {
        if !visited.insert(format!("struct:{}", s.name)) {
            return true;
        }
        if s.is_linear || !s.type_params.is_empty() || !s.derives.iter().any(|d| d == "Json") {
            return false;
        }
        s.fields
            .iter()
            .all(|f| self.json_field_supported(&f.ty, visited))
    }

    fn is_json_derive_mvp_enum(&self, e: &EnumDecl) -> bool {
        let mut visited = HashSet::new();
        self.is_json_derive_mvp_enum_inner(e, &mut visited)
    }

    fn is_json_derive_mvp_enum_inner(
        &self,
        e: &EnumDecl,
        visited: &mut HashSet<String>,
    ) -> bool {
        if !visited.insert(format!("enum:{}", e.name)) {
            return true;
        }
        if !e.type_params.is_empty() || !e.derives.iter().any(|d| d == "Json") {
            return false;
        }
        e.variants.iter().all(|v| {
            v.payload
                .as_ref()
                .is_none_or(|ty| self.json_field_supported(ty, visited))
        })
    }

    fn json_field_supported(&self, ty: &Type, visited: &mut HashSet<String>) -> bool {
        match ty {
            Type::I64
            | Type::U8
            | Type::U32
            | Type::U64
            | Type::F32
            | Type::F64
            | Type::Bool
            | Type::Str => true,
            Type::Named(n) => {
                if let Some(sub) = self.structs.get(n) {
                    self.is_json_derive_mvp_struct_inner(sub, visited)
                } else if let Some(en) = self.enums.get(n) {
                    self.is_json_derive_mvp_enum_inner(en, visited)
                } else {
                    false
                }
            }
            Type::Opt(inner) => {
                !matches!(inner.as_ref(), Type::Opt(_)) && self.json_field_supported(inner, visited)
            }
            Type::Vec(inner) => self.json_field_supported(inner, visited),
            Type::Map(key, val) => {
                matches!(key.as_ref(), Type::Str) && self.json_field_supported(val, visited)
            }
            _ => false,
        }
    }

    fn emit_json_encode(&mut self, ty: &Type, expr: &str) {
        match ty {
            Type::I64 => self.out.push_str(&format!(
                "    if (nc_strbuf_push_i64(sb, {expr}) != 0) return -1;\n"
            )),
            Type::U8 | Type::U32 | Type::U64 => self.out.push_str(&format!(
                "    if (nc_strbuf_push_u64(sb, (uint64_t)({expr})) != 0) return -1;\n"
            )),
            Type::Str => self.out.push_str(&format!(
                "    if (nc_strbuf_push_json_str(sb, {expr}) != 0) return -1;\n"
            )),
            Type::Bool => {
                self.out.push_str(&format!("    if ({expr}) {{\n"));
                self.out.push_str(
                    "        if (nc_strbuf_push(sb, \"true\", 4u) != 0) return -1;\n    } else {\n",
                );
                self.out.push_str(
                    "        if (nc_strbuf_push(sb, \"false\", 5u) != 0) return -1;\n    }\n",
                );
            }
            Type::F32 => {
                self.out.push_str(&format!(
                    "    if (nc_json_isfinite((double)({expr}))) {{\n"
                ));
                self.out.push_str("        char fbuf[48];\n");
                self.out.push_str(&format!(
                    "        int fn = snprintf(fbuf, sizeof(fbuf), \"%.9g\", (double)({expr}));\n"
                ));
                self.out.push_str(
                    "        if (fn < 0 || (size_t)fn >= sizeof(fbuf)) return -1;\n",
                );
                self.out.push_str(
                    "        if (nc_strbuf_push(sb, fbuf, (size_t)fn) != 0) return -1;\n    } else {\n",
                );
                self.out.push_str(
                    "        if (nc_strbuf_push(sb, \"null\", 4u) != 0) return -1;\n    }\n",
                );
            }
            Type::F64 => {
                self.out.push_str(&format!(
                    "    if (nc_json_isfinite({expr})) {{\n"
                ));
                self.out.push_str("        char fbuf[48];\n");
                self.out.push_str(&format!(
                    "        int fn = snprintf(fbuf, sizeof(fbuf), \"%.17g\", {expr});\n"
                ));
                self.out.push_str(
                    "        if (fn < 0 || (size_t)fn >= sizeof(fbuf)) return -1;\n",
                );
                self.out.push_str(
                    "        if (nc_strbuf_push(sb, fbuf, (size_t)fn) != 0) return -1;\n    } else {\n",
                );
                self.out.push_str(
                    "        if (nc_strbuf_push(sb, \"null\", 4u) != 0) return -1;\n    }\n",
                );
            }
            Type::Named(sub) => {
                let depth = self.depth_arg(sub, self.json_containers).unwrap_or_default();
                if self.enums.contains_key(sub) {
                    self.out.push_str(&format!(
                        "    if (nc_enum_{sub}_write_json(sb, {expr}{depth}) != 0) return -1;\n"
                    ));
                } else {
                    self.out.push_str(&format!(
                        "    if (nc_struct_{sub}_write_json(sb, {expr}{depth}) != 0) return -1;\n"
                    ));
                }
            }
            Type::Opt(inner) => {
                self.out.push_str(&format!("    if (({expr}).is_some) {{\n"));
                self.emit_json_encode(inner, &format!("({expr}).value"));
                self.out.push_str(
                    "    } else {\n        if (nc_strbuf_push(sb, \"null\", 4u) != 0) return -1;\n    }\n",
                );
            }
            Type::Vec(inner) => {
                let idx = self.fresh_tmp("i");
                self.json_containers += 1;
                self.emit_json_depth_check();
                self.out.push_str(
                    "    if (nc_strbuf_push(sb, \"[\", 1u) != 0) return -1;\n",
                );
                self.out.push_str(&format!(
                    "    for (int64_t {idx} = 0; {idx} < ({expr})->len; {idx}++) {{\n"
                ));
                self.out.push_str(&format!(
                    "        if ({idx} > 0) {{ if (nc_strbuf_push(sb, \",\", 1u) != 0) return -1; }}\n"
                ));
                self.emit_json_encode(inner, &format!("({expr})->data[{idx}]"));
                self.out.push_str(
                    "    }\n    if (nc_strbuf_push(sb, \"]\", 1u) != 0) return -1;\n",
                );
                self.json_containers -= 1;
            }
            Type::Map(key, val) if matches!(key.as_ref(), Type::Str) => {
                let idx = self.fresh_tmp("i");
                self.json_containers += 1;
                self.emit_json_depth_check();
                self.out.push_str(
                    "    if (nc_strbuf_push(sb, \"{\", 1u) != 0) return -1;\n",
                );
                self.out.push_str(&format!(
                    "    for (int64_t {idx} = 0; {idx} < ({expr})->len; {idx}++) {{\n"
                ));
                self.out.push_str(&format!(
                    "        if ({idx} > 0) {{ if (nc_strbuf_push(sb, \",\", 1u) != 0) return -1; }}\n"
                ));
                self.out.push_str(&format!(
                    "        if (nc_strbuf_push_json_str(sb, ({expr})->entries[{idx}].key) != 0) return -1;\n"
                ));
                self.out.push_str(
                    "        if (nc_strbuf_push(sb, \":\", 1u) != 0) return -1;\n",
                );
                self.emit_json_encode(val, &format!("({expr})->entries[{idx}].val"));
                self.out.push_str(
                    "    }\n    if (nc_strbuf_push(sb, \"}\", 1u) != 0) return -1;\n",
                );
                self.json_containers -= 1;
            }
            _ => unreachable!("filtered by is_json_derive_mvp_struct/enum"),
        }
    }

    /// `emit_json_decode` for a field or payload, which may be boxed. A recursive
    /// value is decoded whole or not at all, so nothing is left half built.
    #[allow(clippy::too_many_arguments)]
    fn emit_json_decode_slot(
        &mut self,
        owner: &str,
        is_field: bool,
        ty: &Type,
        target: &str,
        label: &str,
        depth: &str,
        tmp: &str,
    ) {
        let Some(bx) = self.slot_box(owner, is_field, ty) else {
            self.emit_json_decode(ty, target, label, "vs", "ve", depth, tmp);
            return;
        };
        let ct = self.c_type(ty);
        self.out.push_str(&format!(
            "    {{\n    {ct} {tmp}_slot;\n    memset(&{tmp}_slot, 0, sizeof({tmp}_slot));\n"
        ));
        self.emit_json_decode(ty, &format!("{tmp}_slot"), label, "vs", "ve", depth, tmp);
        self.out
            .push_str(&format!("    {target} = {bx}_new({tmp}_slot);\n    }}\n"));
    }

    fn emit_json_decode(
        &mut self,
        ty: &Type,
        target: &str,
        label: &str,
        vs: &str,
        ve: &str,
        depth: &str,
        tmp: &str,
    ) {
        match ty {
            Type::I64 => self.out.push_str(&format!(
                "    if (!nc_jx_range_i64({vs}, {ve}, &{target})) {{ err_msg = \"invalid type for field: {label}\"; goto fail; }}\n"
            )),
            Type::U8 => {
                self.out.push_str("    {\n");
                self.out.push_str(&format!("        uint64_t {tmp}_u = 0;\n"));
                self.out.push_str(&format!(
                    "        if (!nc_jx_range_u64({vs}, {ve}, &{tmp}_u) || {tmp}_u > 255ULL) {{ err_msg = \"invalid type for field: {label}\"; goto fail; }}\n"
                ));
                self.out.push_str(&format!("        {target} = (uint8_t){tmp}_u;\n"));
                self.out.push_str("    }\n");
            }
            Type::U32 => {
                self.out.push_str("    {\n");
                self.out.push_str(&format!("        uint64_t {tmp}_u = 0;\n"));
                self.out.push_str(&format!(
                    "        if (!nc_jx_range_u64({vs}, {ve}, &{tmp}_u) || {tmp}_u > 4294967295ULL) {{ err_msg = \"invalid type for field: {label}\"; goto fail; }}\n"
                ));
                self.out.push_str(&format!("        {target} = (uint32_t){tmp}_u;\n"));
                self.out.push_str("    }\n");
            }
            Type::U64 => self.out.push_str(&format!(
                "    if (!nc_jx_range_u64({vs}, {ve}, &{target})) {{ err_msg = \"invalid type for field: {label}\"; goto fail; }}\n"
            )),
            Type::F32 => {
                self.out.push_str("    {\n");
                self.out.push_str(&format!("        double {tmp}_d = 0.0;\n"));
                self.out.push_str(&format!(
                    "        if (!nc_jx_range_f64({vs}, {ve}, &{tmp}_d)) {{ err_msg = \"invalid type for field: {label}\"; goto fail; }}\n"
                ));
                self.out.push_str(&format!("        float {tmp}_f = (float){tmp}_d;\n"));
                self.out.push_str(&format!(
                    "        if (!nc_json_isfinite((double){tmp}_f)) {{ err_msg = \"invalid type for field: {label}\"; goto fail; }}\n"
                ));
                self.out.push_str(&format!("        {target} = {tmp}_f;\n"));
                self.out.push_str("    }\n");
            }
            Type::F64 => self.out.push_str(&format!(
                "    if (!nc_jx_range_f64({vs}, {ve}, &{target})) {{ err_msg = \"invalid type for field: {label}\"; goto fail; }}\n"
            )),
            Type::Bool => {
                self.out.push_str("    {\n");
                self.out.push_str(&format!(
                    "        size_t {tmp}_bn = (size_t)({ve} - {vs});\n"
                ));
                self.out.push_str(&format!(
                    "        if ({tmp}_bn == 4u && memcmp({vs}, \"true\", 4u) == 0) {target} = true;\n"
                ));
                self.out.push_str(&format!(
                    "        else if ({tmp}_bn == 5u && memcmp({vs}, \"false\", 5u) == 0) {target} = false;\n"
                ));
                self.out.push_str(&format!(
                    "        else {{ err_msg = \"invalid type for field: {label}\"; goto fail; }}\n"
                ));
                self.out.push_str("    }\n");
            }
            Type::Str => {
                self.out.push_str(&format!(
                    "    if ({ve} < {vs} + 2 || *{vs} != '\"' || *({ve} - 1) != '\"') {{ err_msg = \"invalid type for field: {label}\"; goto fail; }}\n"
                ));
                self.out.push_str("    {\n");
                self.out.push_str(&format!(
                    "        size_t {tmp}_sn = (size_t)(({ve} - 1) - ({vs} + 1));\n"
                ));
                self.out.push_str(&format!(
                    "        if (memchr({vs} + 1, '\\\\', {tmp}_sn) == NULL) {{\n"
                ));
                self.out.push_str(&format!(
                    "            char* {tmp}_sd = (char*)malloc({tmp}_sn + 1u);\n"
                ));
                self.out.push_str(&format!("            if (!{tmp}_sd) nc_oom();\n"));
                self.out.push_str(&format!(
                    "            if ({tmp}_sn > 0u) memcpy({tmp}_sd, {vs} + 1, {tmp}_sn);\n"
                ));
                self.out.push_str(&format!(
                    "            {tmp}_sd[{tmp}_sn] = '\\0';\n"
                ));
                self.out.push_str(&format!(
                    "            {target} = nc_str_own({tmp}_sd);\n"
                ));
                self.out.push_str("        } else {\n");
                self.out.push_str(&format!(
                    "            if (nc_jx_has_nul({vs}, {ve})) {{ err_msg = \"invalid type for field: {label}\"; goto fail; }}\n"
                ));
                self.out.push_str(&format!(
                    "            {target} = nc_str_own(nc_jx_decode_string({vs}, {ve}));\n"
                ));
                self.out.push_str("        }\n");
                self.out.push_str("    }\n");
            }
            Type::Named(sub) => {
                let is_enum = self.enums.contains_key(sub);
                if is_enum {
                    self.out.push_str(&format!(
                        "    if ({vs} >= {ve} || (*{vs} != '\"' && *{vs} != '{{')) {{ err_msg = \"invalid type for field: {label}\"; goto fail; }}\n"
                    ));
                } else {
                    self.out.push_str(&format!(
                        "    if ({vs} >= {ve} || *{vs} != '{{') {{ err_msg = \"invalid type for field: {label}\"; goto fail; }}\n"
                    ));
                }
                self.out.push_str("    {\n");
                let fn_prefix = if is_enum { "nc_enum" } else { "nc_struct" };
                self.out.push_str(&format!(
                    "        nc_res_{sub}_str {tmp}_sub_res = {fn_prefix}_{sub}_from_json_depth({vs}, {ve}, {depth});\n"
                ));
                self.out.push_str(&format!(
                    "        if (!{tmp}_sub_res.is_ok) {{ err_msg = {tmp}_sub_res.data.err; goto fail; }}\n"
                ));
                self.out.push_str(&format!(
                    "        {target} = {tmp}_sub_res.data.ok;\n"
                ));
                self.out.push_str("    }\n");
            }
            Type::Opt(inner) => {
                let oct = self.c_type(ty);
                let ict = self.c_type(inner);
                self.out.push_str(&format!(
                    "    if (({ve} - {vs}) == 4 && memcmp({vs}, \"null\", 4u) == 0) {{\n"
                ));
                self.out.push_str(&format!("        {target} = {oct}_none();\n"));
                self.out.push_str("    } else {\n");
                self.out.push_str(&format!(
                    "        {ict} {tmp}_v;\n        memset(&{tmp}_v, 0, sizeof({tmp}_v));\n"
                ));
                self.out.push_str(&format!(
                    "        {target} = {oct}_some({tmp}_v);\n"
                ));
                self.emit_json_decode(
                    inner,
                    &format!("{target}.value"),
                    label,
                    vs,
                    ve,
                    depth,
                    &format!("{tmp}_i"),
                );
                self.out.push_str("    }\n");
            }
            Type::Vec(inner) => {
                let vct = self.c_type(ty);
                let ict = self.c_type(inner);
                self.out.push_str("    {\n");
                self.out.push_str(&format!("        nc_jx_arr_cur {tmp}_arr;\n"));
                self.out.push_str(&format!(
                    "        if (!nc_jx_arr_begin({vs}, {ve}, &{tmp}_arr)) {{ err_msg = \"invalid type for field: {label}\"; goto fail; }}\n"
                ));
                self.out.push_str(&format!("        {target} = {vct}_new();\n"));
                self.out.push_str(&format!(
                    "        const char* {tmp}_evs = NULL;\n        const char* {tmp}_eve = NULL;\n        int {tmp}_rc = 0;\n"
                ));
                self.out.push_str(&format!(
                    "        while (({tmp}_rc = nc_jx_arr_next(&{tmp}_arr, &{tmp}_evs, &{tmp}_eve)) == 1) {{\n"
                ));
                self.out.push_str(&format!(
                    "            {ict} {tmp}_elem;\n            memset(&{tmp}_elem, 0, sizeof({tmp}_elem));\n"
                ));
                self.out.push_str(&format!(
                    "            {target} = {vct}_push({target}, {tmp}_elem);\n"
                ));
                self.emit_json_decode(
                    inner,
                    &format!("{target}->data[{target}->len - 1]"),
                    label,
                    &format!("{tmp}_evs"),
                    &format!("{tmp}_eve"),
                    depth,
                    &format!("{tmp}_e"),
                );
                self.out.push_str("        }\n");
                self.out.push_str(&format!(
                    "        if ({tmp}_rc != 0) {{ err_msg = \"invalid type for field: {label}\"; goto fail; }}\n"
                ));
                self.out.push_str("    }\n");
            }
            Type::Map(key, val) if matches!(key.as_ref(), Type::Str) => {
                let mct = self.c_type(ty);
                let vct = self.c_type(val);
                self.out.push_str("    {\n");
                self.out.push_str(&format!("        nc_jx_obj_cur {tmp}_obj;\n"));
                self.out.push_str(&format!(
                    "        if (!nc_jx_obj_begin({vs}, {ve}, &{tmp}_obj)) {{ err_msg = \"invalid type for field: {label}\"; goto fail; }}\n"
                ));
                self.out.push_str(&format!("        {target} = {mct}_new();\n"));
                self.out.push_str(&format!(
                    "        const char* {tmp}_ks = NULL;\n        const char* {tmp}_ke = NULL;\n        const char* {tmp}_mvs = NULL;\n        const char* {tmp}_mve = NULL;\n        int {tmp}_rc = 0;\n"
                ));
                self.out.push_str(&format!(
                    "        while (({tmp}_rc = nc_jx_obj_next(&{tmp}_obj, &{tmp}_ks, &{tmp}_ke, &{tmp}_mvs, &{tmp}_mve)) == 1) {{\n"
                ));
                self.out.push_str(&format!(
                    "            nc_str {tmp}_key = nc_str_own(nc_jx_decode_string({tmp}_ks, {tmp}_ke));\n"
                ));
                self.out.push_str(&format!(
                    "            {vct} {tmp}_val;\n            memset(&{tmp}_val, 0, sizeof({tmp}_val));\n"
                ));
                self.out.push_str(&format!(
                    "            {target} = {mct}_set({target}, {tmp}_key, {tmp}_val);\n"
                ));
                self.out.push_str(&format!(
                    "            int64_t {tmp}_idx = ({target})->len - 1;\n"
                ));
                self.out.push_str(&format!(
                    "            for (int64_t {tmp}_j = 0; {tmp}_j < ({target})->len; {tmp}_j++) {{\n"
                ));
                self.out.push_str(&format!(
                    "                if (strcmp(({target})->entries[{tmp}_j].key, {tmp}_key) == 0) {{ {tmp}_idx = {tmp}_j; break; }}\n"
                ));
                self.out.push_str("            }\n");
                self.out.push_str(&format!(
                    "            nc_str_dec({tmp}_key);\n"
                ));
                self.emit_json_decode(
                    val,
                    &format!("({target})->entries[{tmp}_idx].val"),
                    label,
                    &format!("{tmp}_mvs"),
                    &format!("{tmp}_mve"),
                    depth,
                    &format!("{tmp}_mv"),
                );
                self.out.push_str("        }\n");
                self.out.push_str(&format!(
                    "        if ({tmp}_rc != 0) {{ err_msg = \"invalid type for field: {label}\"; goto fail; }}\n"
                ));
                self.out.push_str("    }\n");
            }
            _ => unreachable!("filtered by is_json_derive_mvp_struct/enum"),
        }
    }

    fn is_trait_derive_supported_ty(
        &self,
        ty: &Type,
        trait_name: &str,
        visited: &mut HashSet<String>,
    ) -> bool {
        match ty {
            Type::I64
            | Type::U8
            | Type::U32
            | Type::U64
            | Type::F32
            | Type::F64
            | Type::Bool
            | Type::Str
            | Type::Unit
            | Type::Ptr => true,
            Type::Named(sub) => {
                if let Some(st) = self.structs.get(sub) {
                    self.is_trait_derive_struct_inner(st, trait_name, visited)
                } else if let Some(en) = self.enums.get(sub) {
                    self.is_trait_derive_enum_inner(en, trait_name, visited)
                } else {
                    false
                }
            }
            Type::Opt(inner) | Type::Vec(inner) => {
                if trait_name == "Default" {
                    true
                } else {
                    self.is_trait_derive_supported_ty(inner, trait_name, visited)
                }
            }
            Type::Res(ok, err) => {
                if trait_name == "Default" {
                    false
                } else {
                    self.is_trait_derive_supported_ty(ok, trait_name, visited)
                        && self.is_trait_derive_supported_ty(err, trait_name, visited)
                }
            }
            Type::Map(k, v) => {
                if trait_name == "Ord" {
                    false
                } else if trait_name == "Default" {
                    true
                } else {
                    self.is_trait_derive_supported_ty(k, trait_name, visited)
                        && self.is_trait_derive_supported_ty(v, trait_name, visited)
                }
            }
            _ => false,
        }
    }

    fn is_trait_derive_struct(&self, s: &StructDecl, trait_name: &str) -> bool {
        let mut visited = HashSet::new();
        self.is_trait_derive_struct_inner(s, trait_name, &mut visited)
    }

    fn is_trait_derive_struct_inner(
        &self,
        s: &StructDecl,
        trait_name: &str,
        visited: &mut HashSet<String>,
    ) -> bool {
        if !visited.insert(format!("struct:{}:{}", trait_name, s.name)) {
            return true;
        }
        if !s.type_params.is_empty() || !s.derives.iter().any(|d| d == trait_name) {
            return false;
        }
        if (trait_name == "Eq"
            || trait_name == "Clone"
            || trait_name == "Default"
            || trait_name == "Hash"
            || trait_name == "Ord")
            && s.is_linear
        {
            return false;
        }
        if trait_name == "Clone" {
            return true;
        }
        s.fields
            .iter()
            .all(|f| self.is_trait_derive_supported_ty(&f.ty, trait_name, visited))
    }

    fn is_trait_derive_enum(&self, e: &EnumDecl, trait_name: &str) -> bool {
        let mut visited = HashSet::new();
        self.is_trait_derive_enum_inner(e, trait_name, &mut visited)
    }

    fn is_trait_derive_enum_inner(
        &self,
        e: &EnumDecl,
        trait_name: &str,
        visited: &mut HashSet<String>,
    ) -> bool {
        if !visited.insert(format!("enum:{}:{}", trait_name, e.name)) {
            return true;
        }
        if !e.type_params.is_empty() || !e.derives.iter().any(|d| d == trait_name) {
            return false;
        }
        if trait_name == "Clone" {
            return true;
        }
        if trait_name == "Default" {
            return e.variants.first().is_some_and(|v| {
                v.payload
                    .as_ref()
                    .is_none_or(|ty| self.is_trait_derive_supported_ty(ty, trait_name, visited))
            });
        }
        e.variants.iter().all(|v| {
            v.payload
                .as_ref()
                .is_none_or(|ty| self.is_trait_derive_supported_ty(ty, trait_name, visited))
        })
    }

    fn emit_eq_check_into(&mut self, ty: &Type, a: &str, b: &str, ok_var: &str, indent: &str) {
        match ty {
            Type::I64
            | Type::U8
            | Type::U32
            | Type::U64
            | Type::F32
            | Type::F64
            | Type::Bool
            | Type::Ptr => {
                self.out.push_str(&format!(
                    "{indent}if (({a}) != ({b})) {{ {ok_var} = false; }}\n"
                ));
            }
            Type::Unit => {}
            Type::Str => {
                self.out.push_str(&format!(
                    "{indent}if (!nc_str_eq({a}, {b})) {{ {ok_var} = false; }}\n"
                ));
            }
            Type::Named(sub) => {
                let call = match self.depth_arg(sub, 1) {
                    Some(depth) => format!("nc_eqd_{sub}({a}, {b}{depth})"),
                    None => format!("nc_fn_{sub}_eq({a}, {b})"),
                };
                self.out.push_str(&format!(
                    "{indent}if (!{call}) {{ {ok_var} = false; }}\n"
                ));
            }
            Type::Opt(inner) => {
                self.out.push_str(&format!(
                    "{indent}if (({a}).is_some != ({b}).is_some) {{ {ok_var} = false; }} else if (({a}).is_some) {{\n"
                ));
                let inner_indent = format!("{indent}    ");
                self.emit_eq_check_into(
                    inner,
                    &format!("({a}).value"),
                    &format!("({b}).value"),
                    ok_var,
                    &inner_indent,
                );
                self.out.push_str(&format!("{indent}}}\n"));
            }
            Type::Res(ok_t, err_t) => {
                self.out.push_str(&format!(
                    "{indent}if (({a}).is_ok != ({b}).is_ok) {{ {ok_var} = false; }} else if (({a}).is_ok) {{\n"
                ));
                let inner_indent = format!("{indent}    ");
                self.emit_eq_check_into(
                    ok_t,
                    &format!("({a}).data.ok"),
                    &format!("({b}).data.ok"),
                    ok_var,
                    &inner_indent,
                );
                self.out.push_str(&format!("{indent}}} else {{\n"));
                self.emit_eq_check_into(
                    err_t,
                    &format!("({a}).data.err"),
                    &format!("({b}).data.err"),
                    ok_var,
                    &inner_indent,
                );
                self.out.push_str(&format!("{indent}}}\n"));
            }
            Type::Vec(inner) => {
                let idx = self.fresh_tmp("eq_i");
                self.out.push_str(&format!(
                    "{indent}if (({a})->len != ({b})->len) {{ {ok_var} = false; }} else {{\n"
                ));
                self.out.push_str(&format!(
                    "{indent}    for (int64_t {idx} = 0; {idx} < ({a})->len && {ok_var}; {idx}++) {{\n"
                ));
                let inner_indent = format!("{indent}        ");
                self.emit_eq_check_into(
                    inner,
                    &format!("({a})->data[{idx}]"),
                    &format!("({b})->data[{idx}]"),
                    ok_var,
                    &inner_indent,
                );
                self.out.push_str(&format!("{indent}    }}\n{indent}}}\n"));
            }
            Type::Map(k, v) => {
                let idx_i = self.fresh_tmp("eq_mi");
                let idx_j = self.fresh_tmp("eq_mj");
                let found = self.fresh_tmp("eq_found");
                let keq = self.fresh_tmp("eq_keq");
                if matches!((k.as_ref(), v.as_ref()), (Type::I64, Type::I64)) {
                    let map_c = self.c_type(&Type::Map(k.clone(), v.clone()));
                    let opt_v = self.fresh_tmp("eq_ov");
                    self.out.push_str(&format!(
                        "{indent}if (({a})->len != ({b})->len) {{ {ok_var} = false; }} else {{\n"
                    ));
                    self.out.push_str(&format!(
                        "{indent}    for (int64_t {idx_i} = 0; {idx_i} < ({a})->len && {ok_var}; {idx_i}++) {{\n"
                    ));
                    self.out.push_str(&format!(
                        "{indent}        nc_opt_i64 {opt_v} = {map_c}_get(({b}), {map_c}_ord_key(({a}), {idx_i}));\n"
                    ));
                    self.out.push_str(&format!(
                        "{indent}        if (!{opt_v}.is_some || {opt_v}.value != {map_c}_ord_val(({a}), {idx_i})) {{ {ok_var} = false; }}\n"
                    ));
                    self.out.push_str(&format!("{indent}    }}\n{indent}}}\n"));
                } else {
                self.out.push_str(&format!(
                    "{indent}if (({a})->len != ({b})->len) {{ {ok_var} = false; }} else {{\n"
                ));
                self.out.push_str(&format!(
                    "{indent}    for (int64_t {idx_i} = 0; {idx_i} < ({a})->len && {ok_var}; {idx_i}++) {{\n"
                ));
                self.out.push_str(&format!("{indent}        bool {found} = false;\n"));
                self.out.push_str(&format!(
                    "{indent}        for (int64_t {idx_j} = 0; {idx_j} < ({b})->len; {idx_j}++) {{\n"
                ));
                self.out.push_str(&format!("{indent}            bool {keq} = true;\n"));
                let key_indent = format!("{indent}            ");
                self.emit_eq_check_into(
                    k,
                    &format!("({a})->entries[{idx_i}].key"),
                    &format!("({b})->entries[{idx_j}].key"),
                    &keq,
                    &key_indent,
                );
                self.out
                    .push_str(&format!("{indent}            if ({keq}) {{\n"));
                self.out
                    .push_str(&format!("{indent}                {found} = true;\n"));
                let val_indent = format!("{indent}                ");
                self.emit_eq_check_into(
                    v,
                    &format!("({a})->entries[{idx_i}].val"),
                    &format!("({b})->entries[{idx_j}].val"),
                    ok_var,
                    &val_indent,
                );
                self.out
                    .push_str(&format!("{indent}                break;\n"));
                self.out.push_str(&format!("{indent}            }}\n"));
                self.out.push_str(&format!("{indent}        }}\n"));
                self.out.push_str(&format!(
                    "{indent}        if (!{found}) {{ {ok_var} = false; }}\n"
                ));
                self.out.push_str(&format!("{indent}    }}\n{indent}}}\n"));
                }
            }
            _ => unreachable!("filtered by is_trait_derive_supported_ty"),
        }
    }

    /// Opens the `==` function of a type. A recursive one does its work in a
    /// second function that counts how deep it is.
    fn emit_eq_header(&mut self, name: &str, ct: &str) {
        self.depth_aware = self.type_graph.is_recursive(name);
        if self.depth_aware {
            self.out.push_str(&format!(
                "static inline bool nc_fn_{name}_eq({ct} a, {ct} b) {{\n    return nc_eqd_{name}(a, b, 0);\n}}\n\
                 static inline bool nc_eqd_{name}({ct} a, {ct} b, int depth) {{\n    \
                 if (depth >= NC_MAX_VALUE_DEPTH) nc_depth_fail(\"==\", NC_MAX_VALUE_DEPTH);\n"
            ));
        } else {
            self.out.push_str(&format!(
                "static inline bool nc_fn_{name}_eq({ct} a, {ct} b) {{\n"
            ));
        }
    }

    fn emit_debug_write(&mut self, ty: &Type, expr: &str) {
        match ty {
            Type::I64 => self.out.push_str(&format!(
                "    if (nc_strbuf_push_i64(sb, {expr}) != 0) return -1;\n"
            )),
            Type::U8 | Type::U32 | Type::U64 => self.out.push_str(&format!(
                "    if (nc_strbuf_push_u64(sb, (uint64_t)({expr})) != 0) return -1;\n"
            )),
            Type::Str => self.out.push_str(&format!(
                "    if (nc_strbuf_push_json_str(sb, {expr}) != 0) return -1;\n"
            )),
            Type::Bool => {
                self.out.push_str(&format!("    if ({expr}) {{\n"));
                self.out.push_str(
                    "        if (nc_strbuf_push(sb, \"true\", 4u) != 0) return -1;\n    } else {\n",
                );
                self.out.push_str(
                    "        if (nc_strbuf_push(sb, \"false\", 5u) != 0) return -1;\n    }\n",
                );
            }
            Type::Unit => self.out.push_str(
                "    if (nc_strbuf_push(sb, \"()\", 2u) != 0) return -1;\n",
            ),
            Type::Ptr => {
                self.out.push_str("    {\n        char pbuf[32];\n");
                self.out.push_str(&format!(
                    "        int pn = snprintf(pbuf, sizeof(pbuf), \"%p\", (const void*)({expr}));\n"
                ));
                self.out.push_str("        if (pn < 0 || (size_t)pn >= sizeof(pbuf)) return -1;\n");
                self.out.push_str("        if (nc_strbuf_push(sb, pbuf, (size_t)pn) != 0) return -1;\n    }\n");
            }
            Type::F32 => {
                self.out.push_str(&format!(
                    "    if (({expr}) == ({expr}) && (({expr}) - ({expr})) == 0.0f) {{\n"
                ));
                self.out.push_str("        char fbuf[48];\n");
                self.out.push_str(&format!(
                    "        int fn = snprintf(fbuf, sizeof(fbuf), \"%.9g\", (double)({expr}));\n"
                ));
                self.out.push_str("        if (fn < 0 || (size_t)fn >= sizeof(fbuf)) return -1;\n");
                self.out.push_str("        if (nc_strbuf_push(sb, fbuf, (size_t)fn) != 0) return -1;\n    } else {\n");
                self.out.push_str("        if (nc_strbuf_push(sb, \"NaN\", 3u) != 0) return -1;\n    }\n");
            }
            Type::F64 => {
                self.out.push_str(&format!(
                    "    if (({expr}) == ({expr}) && (({expr}) - ({expr})) == 0.0) {{\n"
                ));
                self.out.push_str("        char fbuf[48];\n");
                self.out.push_str(&format!(
                    "        int fn = snprintf(fbuf, sizeof(fbuf), \"%.17g\", {expr});\n"
                ));
                self.out.push_str("        if (fn < 0 || (size_t)fn >= sizeof(fbuf)) return -1;\n");
                self.out.push_str("        if (nc_strbuf_push(sb, fbuf, (size_t)fn) != 0) return -1;\n    } else {\n");
                self.out.push_str("        if (nc_strbuf_push(sb, \"NaN\", 3u) != 0) return -1;\n    }\n");
            }
            Type::Named(sub) => {
                let depth = self.depth_arg(sub, 1).unwrap_or_default();
                if self.enums.contains_key(sub) {
                    self.out.push_str(&format!(
                        "    if (nc_enum_{sub}_write_debug(sb, {expr}{depth}) != 0) return -1;\n"
                    ));
                } else {
                    self.out.push_str(&format!(
                        "    if (nc_struct_{sub}_write_debug(sb, {expr}{depth}) != 0) return -1;\n"
                    ));
                }
            }
            Type::Opt(inner) => {
                self.out.push_str(&format!("    if (({expr}).is_some) {{\n"));
                self.out.push_str(
                    "        if (nc_strbuf_push(sb, \"Some(\", 5u) != 0) return -1;\n",
                );
                self.emit_debug_write(inner, &format!("({expr}).value"));
                self.out.push_str(
                    "        if (nc_strbuf_push(sb, \")\", 1u) != 0) return -1;\n    } else {\n",
                );
                self.out.push_str(
                    "        if (nc_strbuf_push(sb, \"None\", 4u) != 0) return -1;\n    }\n",
                );
            }
            Type::Res(ok_t, err_t) => {
                self.out.push_str(&format!("    if (({expr}).is_ok) {{\n"));
                self.out.push_str(
                    "        if (nc_strbuf_push(sb, \"Ok(\", 3u) != 0) return -1;\n",
                );
                self.emit_debug_write(ok_t, &format!("({expr}).data.ok"));
                self.out.push_str(
                    "        if (nc_strbuf_push(sb, \")\", 1u) != 0) return -1;\n    } else {\n",
                );
                self.out.push_str(
                    "        if (nc_strbuf_push(sb, \"Err(\", 4u) != 0) return -1;\n",
                );
                self.emit_debug_write(err_t, &format!("({expr}).data.err"));
                self.out.push_str(
                    "        if (nc_strbuf_push(sb, \")\", 1u) != 0) return -1;\n    }\n",
                );
            }
            Type::Vec(inner) => {
                let idx = self.fresh_tmp("dbg_i");
                self.out.push_str(
                    "    if (nc_strbuf_push(sb, \"[\", 1u) != 0) return -1;\n",
                );
                self.out.push_str(&format!(
                    "    for (int64_t {idx} = 0; {idx} < ({expr})->len; {idx}++) {{\n"
                ));
                self.out.push_str(&format!(
                    "        if ({idx} > 0) {{ if (nc_strbuf_push(sb, \", \", 2u) != 0) return -1; }}\n"
                ));
                self.emit_debug_write(inner, &format!("({expr})->data[{idx}]"));
                self.out.push_str(
                    "    }\n    if (nc_strbuf_push(sb, \"]\", 1u) != 0) return -1;\n",
                );
            }
            Type::Map(k, v) => {
                let idx = self.fresh_tmp("dbg_mi");
                self.out.push_str(
                    "    if (nc_strbuf_push(sb, \"{\", 1u) != 0) return -1;\n",
                );
                if matches!((k.as_ref(), v.as_ref()), (Type::I64, Type::I64)) {
                    let map_c = self.c_type(&Type::Map(k.clone(), v.clone()));
                    self.out.push_str(&format!(
                        "    for (int64_t {idx} = 0; {idx} < ({expr})->len; {idx}++) {{\n"
                    ));
                    self.out.push_str(&format!(
                        "        if ({idx} > 0) {{ if (nc_strbuf_push(sb, \", \", 2u) != 0) return -1; }}\n"
                    ));
                    self.emit_debug_write(k, &format!("{map_c}_ord_key(({expr}), {idx})"));
                    self.out.push_str(
                        "        if (nc_strbuf_push(sb, \": \", 2u) != 0) return -1;\n",
                    );
                    self.emit_debug_write(v, &format!("{map_c}_ord_val(({expr}), {idx})"));
                    self.out.push_str("    }\n");
                } else {
                    self.out.push_str(&format!(
                        "    for (int64_t {idx} = 0; {idx} < ({expr})->len; {idx}++) {{\n"
                    ));
                    self.out.push_str(&format!(
                        "        if ({idx} > 0) {{ if (nc_strbuf_push(sb, \", \", 2u) != 0) return -1; }}\n"
                    ));
                    self.emit_debug_write(k, &format!("({expr})->entries[{idx}].key"));
                    self.out.push_str(
                        "        if (nc_strbuf_push(sb, \": \", 2u) != 0) return -1;\n",
                    );
                    self.emit_debug_write(v, &format!("({expr})->entries[{idx}].val"));
                    self.out.push_str("    }\n");
                }
                self.out.push_str(
                    "    if (nc_strbuf_push(sb, \"}\", 1u) != 0) return -1;\n",
                );
            }
            _ => unreachable!("filtered by is_trait_derive_supported_ty"),
        }
    }

    fn emit_eq_clone_debug_derives(&mut self) {
        let eq_structs: Vec<StructDecl> = self
            .module
            .structs
            .iter()
            .filter(|s| self.is_trait_derive_struct(s, "Eq"))
            .cloned()
            .collect();
        let eq_enums: Vec<EnumDecl> = self
            .module
            .enums
            .iter()
            .filter(|e| self.is_trait_derive_enum(e, "Eq"))
            .cloned()
            .collect();
        let clone_structs: Vec<StructDecl> = self
            .module
            .structs
            .iter()
            .filter(|s| self.is_trait_derive_struct(s, "Clone"))
            .cloned()
            .collect();
        let clone_enums: Vec<EnumDecl> = self
            .module
            .enums
            .iter()
            .filter(|e| self.is_trait_derive_enum(e, "Clone"))
            .cloned()
            .collect();
        let debug_structs: Vec<StructDecl> = self
            .module
            .structs
            .iter()
            .filter(|s| self.is_trait_derive_struct(s, "Debug"))
            .cloned()
            .collect();
        let debug_enums: Vec<EnumDecl> = self
            .module
            .enums
            .iter()
            .filter(|e| self.is_trait_derive_enum(e, "Debug"))
            .cloned()
            .collect();

        // Forward declarations for Eq and Debug so nested structs/enums work in any order.
        for s in &eq_structs {
            let ct = format!("nc_struct_{}", s.name);
            self.out.push_str(&format!(
                "static inline bool nc_fn_{name}_eq({ct} a, {ct} b);\n",
                name = s.name,
            ));
            if self.type_graph.is_recursive(&s.name) {
                self.out.push_str(&format!(
                    "static inline bool nc_eqd_{name}({ct} a, {ct} b, int depth);\n",
                    name = s.name,
                ));
            }
        }
        for e in &eq_enums {
            let ct = format!("nc_enum_{}", e.name);
            self.out.push_str(&format!(
                "static inline bool nc_fn_{name}_eq({ct} a, {ct} b);\n",
                name = e.name,
            ));
            if self.type_graph.is_recursive(&e.name) {
                self.out.push_str(&format!(
                    "static inline bool nc_eqd_{name}({ct} a, {ct} b, int depth);\n",
                    name = e.name,
                ));
            }
        }
        for s in &debug_structs {
            let ct = format!("nc_struct_{}", s.name);
            let depth = if self.type_graph.is_recursive(&s.name) { ", int depth" } else { "" };
            self.out.push_str(&format!(
                "static inline int {ct}_write_debug(nc_strbuf* sb, {ct} v{depth});\n",
            ));
            self.out.push_str(&format!(
                "static inline nc_str nc_fn_{name}_debug({ct} v);\n",
                name = s.name,
            ));
        }
        for e in &debug_enums {
            let ct = format!("nc_enum_{}", e.name);
            let depth = if self.type_graph.is_recursive(&e.name) { ", int depth" } else { "" };
            self.out.push_str(&format!(
                "static inline int {ct}_write_debug(nc_strbuf* sb, {ct} v{depth});\n",
            ));
            self.out.push_str(&format!(
                "static inline nc_str nc_fn_{name}_debug({ct} v);\n",
                name = e.name,
            ));
        }

        // Eq implementations
        for s in &eq_structs {
            let ct = format!("nc_struct_{}", s.name);
            self.emit_eq_header(&s.name, &ct);
            if s.fields.is_empty() {
                self.out.push_str("    (void)a;\n    (void)b;\n    return true;\n}\n");
            } else {
                self.out.push_str("    bool eq = true;\n");
                for field in &s.fields {
                    self.out.push_str("    if (eq) {\n");
                    let a = format!("a.{}", field.name);
                    let b = format!("b.{}", field.name);
                    self.emit_eq_check_into(
                        &field.ty,
                        &self.slot_get(&s.name, true, &field.ty, &a),
                        &self.slot_get(&s.name, true, &field.ty, &b),
                        "eq",
                        "        ",
                    );
                    self.out.push_str("    }\n");
                }
                self.out.push_str("    return eq;\n}\n");
            }
        }
        for e in &eq_enums {
            let ct = format!("nc_enum_{}", e.name);
            self.emit_eq_header(&e.name, &ct);
            self.out.push_str("    if (a.tag != b.tag) return false;\n");
            let has_payload = e.variants.iter().any(|v| v.payload.is_some());
            if !has_payload {
                self.out.push_str("    return true;\n}\n");
            } else {
                self.out.push_str("    switch (a.tag) {\n");
                for v in &e.variants {
                    if let Some(pty) = &v.payload {
                        self.out.push_str(&format!(
                            "    case NC_TAG_{}_{}: {{\n        bool eq = true;\n",
                            e.name, v.name,
                        ));
                        let a = format!("a.data.{}", v.name);
                        let b = format!("b.data.{}", v.name);
                        self.emit_eq_check_into(
                            pty,
                            &self.slot_get(&e.name, false, pty, &a),
                            &self.slot_get(&e.name, false, pty, &b),
                            "eq",
                            "        ",
                        );
                        self.out.push_str("        return eq;\n    }\n");
                    }
                }
                self.out.push_str("    default: return true;\n    }\n}\n");
            }
        }

        self.depth_aware = false;

        // Clone implementations
        for s in &clone_structs {
            let ct = format!("nc_struct_{}", s.name);
            self.out.push_str(&format!(
                "static inline {ct} nc_fn_{name}_clone({ct} v) {{\n",
                name = s.name,
            ));
            if self.named_has_rc(&s.name) {
                self.out.push_str(&format!("    return {ct}_inc(v);\n}}\n"));
            } else {
                self.out.push_str("    return v;\n}\n");
            }
        }
        for e in &clone_enums {
            let ct = format!("nc_enum_{}", e.name);
            self.out.push_str(&format!(
                "static inline {ct} nc_fn_{name}_clone({ct} v) {{\n",
                name = e.name,
            ));
            if self.named_has_rc(&e.name) {
                self.out.push_str(&format!("    return {ct}_inc(v);\n}}\n"));
            } else {
                self.out.push_str("    return v;\n}\n");
            }
        }

        // Debug implementations
        for s in &debug_structs {
            let ct = format!("nc_struct_{}", s.name);
            self.depth_aware = self.type_graph.is_recursive(&s.name);
            let depth = if self.depth_aware { ", int depth" } else { "" };
            let top = if self.depth_aware { ", 0" } else { "" };
            self.out.push_str(&format!(
                "static inline int {ct}_write_debug(nc_strbuf* sb, {ct} v{depth}) {{\n"
            ));
            if self.depth_aware {
                self.out.push_str(
                    "    if (depth >= NC_MAX_VALUE_DEPTH) nc_depth_fail(\"debug\", NC_MAX_VALUE_DEPTH);\n",
                );
            }
            if s.fields.is_empty() {
                let lit = format!("{} {{}}", s.name);
                self.out.push_str(&format!(
                    "    (void)v;\n    return nc_strbuf_push(sb, \"{lit}\", {len}u);\n}}\n",
                    len = lit.len(),
                ));
            } else {
                let header = format!("{} {{ ", s.name);
                self.out.push_str(&format!(
                    "    if (nc_strbuf_push(sb, \"{header}\", {len}u) != 0) return -1;\n",
                    len = header.len(),
                ));
                for (idx, field) in s.fields.iter().enumerate() {
                    let prefix = if idx == 0 {
                        format!("{}: ", field.name)
                    } else {
                        format!(", {}: ", field.name)
                    };
                    self.out.push_str(&format!(
                        "    if (nc_strbuf_push(sb, \"{prefix}\", {len}u) != 0) return -1;\n",
                        len = prefix.len(),
                    ));
                    let slot = format!("v.{}", field.name);
                    let value = self.slot_get(&s.name, true, &field.ty, &slot);
                    self.emit_debug_write(&field.ty, &value);
                }
                self.out.push_str(
                    "    return nc_strbuf_push(sb, \" }\", 2u);\n}\n",
                );
            }

            self.out.push_str(&format!(
                "static inline nc_str nc_fn_{name}_debug({ct} v) {{\n",
                name = s.name,
            ));
            self.out.push_str("    nc_strbuf sb = nc_strbuf_new();\n");
            self.out.push_str(&format!(
                "    if ({ct}_write_debug(&sb, v{top}) != 0) {{\n"
            ));
            self.out.push_str("        nc_strbuf_free(&sb);\n");
            self.out.push_str("        nc_oom();\n");
            self.out.push_str("    }\n");
            self.out.push_str("    nc_str out = nc_strbuf_finish_own(&sb);\n");
            self.out.push_str("    nc_strbuf_free(&sb);\n");
            self.out.push_str("    return out;\n}\n");
        }
        for e in &debug_enums {
            let ct = format!("nc_enum_{}", e.name);
            self.depth_aware = self.type_graph.is_recursive(&e.name);
            let depth = if self.depth_aware { ", int depth" } else { "" };
            let top = if self.depth_aware { ", 0" } else { "" };
            self.out.push_str(&format!(
                "static inline int {ct}_write_debug(nc_strbuf* sb, {ct} v{depth}) {{\n"
            ));
            if self.depth_aware {
                self.out.push_str(
                    "    if (depth >= NC_MAX_VALUE_DEPTH) nc_depth_fail(\"debug\", NC_MAX_VALUE_DEPTH);\n",
                );
            }
            self.out.push_str("    switch (v.tag) {\n");
            for v in &e.variants {
                self.out.push_str(&format!(
                    "    case NC_TAG_{}_{}: {{\n",
                    e.name, v.name,
                ));
                if let Some(pty) = &v.payload {
                    let prefix = format!("{}(", v.name);
                    self.out.push_str(&format!(
                        "        if (nc_strbuf_push(sb, \"{prefix}\", {len}u) != 0) return -1;\n",
                        len = prefix.len(),
                    ));
                    let slot = format!("v.data.{}", v.name);
                    let value = self.slot_get(&e.name, false, pty, &slot);
                    self.emit_debug_write(pty, &value);
                    self.out.push_str(
                        "        return nc_strbuf_push(sb, \")\", 1u);\n    }\n",
                    );
                } else {
                    self.out.push_str(&format!(
                        "        return nc_strbuf_push(sb, \"{vname}\", {len}u);\n    }}\n",
                        vname = v.name,
                        len = v.name.len(),
                    ));
                }
            }
            self.out.push_str(
                "    default: return nc_strbuf_push(sb, \"<unknown>\", 9u);\n    }\n}\n",
            );

            self.out.push_str(&format!(
                "static inline nc_str nc_fn_{name}_debug({ct} v) {{\n",
                name = e.name,
            ));
            self.out.push_str("    nc_strbuf sb = nc_strbuf_new();\n");
            self.out.push_str(&format!(
                "    if ({ct}_write_debug(&sb, v{top}) != 0) {{\n"
            ));
            self.out.push_str("        nc_strbuf_free(&sb);\n");
            self.out.push_str("        nc_oom();\n");
            self.out.push_str("    }\n");
            self.out.push_str("    nc_str out = nc_strbuf_finish_own(&sb);\n");
            self.out.push_str("    nc_strbuf_free(&sb);\n");
            self.out.push_str("    return out;\n}\n");
        }
        self.depth_aware = false;
        if !eq_structs.is_empty()
            || !eq_enums.is_empty()
            || !clone_structs.is_empty()
            || !clone_enums.is_empty()
            || !debug_structs.is_empty()
            || !debug_enums.is_empty()
        {
            self.out.push('\n');
        }
    }
    fn emit_default_value_into(&mut self, ty: &Type, target: &str, indent: &str) {
        match ty {
            Type::I64 => self.out.push_str(&format!("{indent}{target} = 0LL;\n")),
            Type::U8 => self.out.push_str(&format!("{indent}{target} = 0U;\n")),
            Type::U32 => self.out.push_str(&format!("{indent}{target} = 0U;\n")),
            Type::U64 => self.out.push_str(&format!("{indent}{target} = 0ULL;\n")),
            Type::F32 => self.out.push_str(&format!("{indent}{target} = 0.0f;\n")),
            Type::F64 => self.out.push_str(&format!("{indent}{target} = 0.0;\n")),
            Type::Bool => self.out.push_str(&format!("{indent}{target} = false;\n")),
            Type::Str => self.out.push_str(&format!("{indent}{target} = \"\";\n")),
            Type::Unit => self.out.push_str(&format!("{indent}{target} = 0;\n")),
            Type::Ptr => self.out.push_str(&format!("{indent}{target} = NULL;\n")),
            Type::Named(sub) => {
                self.out.push_str(&format!("{indent}{target} = nc_fn_{sub}_default();\n"));
            }
            Type::Opt(_) => {
                self.out.push_str(&format!("{indent}memset(&({target}), 0, sizeof({target}));\n"));
            }
            Type::Vec(_) | Type::Map(_, _) => {
                let ct = self.c_type(ty);
                self.out.push_str(&format!("{indent}{target} = {ct}_new();\n"));
            }
            _ => unreachable!("filtered by is_trait_derive_supported_ty"),
        }
    }

    fn emit_hash_into(&mut self, ty: &Type, expr: &str, h_var: &str, indent: &str) {
        match ty {
            Type::I64 | Type::U8 | Type::U32 | Type::U64 | Type::Bool | Type::Unit => {
                self.out.push_str(&format!(
                    "{indent}{h_var} = nc_hash_mix_u64({h_var}, (uint64_t)({expr}));\n"
                ));
            }
            Type::Ptr => {
                self.out.push_str(&format!(
                    "{indent}{h_var} = nc_hash_mix_u64({h_var}, (uint64_t)(uintptr_t)({expr}));\n"
                ));
            }
            Type::F32 => {
                let tmp_f = self.fresh_tmp("hf32");
                let tmp_u = self.fresh_tmp("hu32");
                self.out.push_str(&format!(
                    "{indent}{{ float {tmp_f} = ({expr}); if ({tmp_f} == 0.0f) {tmp_f} = 0.0f; uint32_t {tmp_u} = 0; memcpy(&{tmp_u}, &{tmp_f}, sizeof({tmp_u})); {h_var} = nc_hash_mix_u64({h_var}, (uint64_t){tmp_u}); }}\n"
                ));
            }
            Type::F64 => {
                let tmp_f = self.fresh_tmp("hf64");
                let tmp_u = self.fresh_tmp("hu64");
                self.out.push_str(&format!(
                    "{indent}{{ double {tmp_f} = ({expr}); if ({tmp_f} == 0.0) {tmp_f} = 0.0; uint64_t {tmp_u} = 0; memcpy(&{tmp_u}, &{tmp_f}, sizeof({tmp_u})); {h_var} = nc_hash_mix_u64({h_var}, {tmp_u}); }}\n"
                ));
            }
            Type::Str => {
                let tmp_s = self.fresh_tmp("hstr");
                self.out.push_str(&format!(
                    "{indent}{{ const char* {tmp_s} = ({expr}) ? ({expr}) : \"\"; size_t {tmp_s}_n = strlen({tmp_s}); {h_var} = nc_hash_mix_u64({h_var}, (uint64_t){tmp_s}_n); {h_var} = nc_hash_bytes({h_var}, {tmp_s}, {tmp_s}_n); }}\n"
                ));
            }
            Type::Named(sub) => {
                let call = match self.depth_arg(sub, 1) {
                    Some(depth) => format!("nc_hashd_{sub}({expr}{depth})"),
                    None => format!("nc_fn_{sub}_hash({expr})"),
                };
                self.out.push_str(&format!(
                    "{indent}{h_var} = nc_hash_mix_u64({h_var}, {call});\n"
                ));
            }
            Type::Opt(inner) => {
                self.out.push_str(&format!(
                    "{indent}{h_var} = nc_hash_mix_u64({h_var}, ({expr}).is_some ? 1ULL : 0ULL);\n"
                ));
                self.out.push_str(&format!("{indent}if (({expr}).is_some) {{\n"));
                let inner_indent = format!("{indent}    ");
                self.emit_hash_into(inner, &format!("({expr}).value"), h_var, &inner_indent);
                self.out.push_str(&format!("{indent}}}\n"));
            }
            Type::Res(ok_t, err_t) => {
                self.out.push_str(&format!(
                    "{indent}{h_var} = nc_hash_mix_u64({h_var}, ({expr}).is_ok ? 1ULL : 0ULL);\n"
                ));
                self.out.push_str(&format!("{indent}if (({expr}).is_ok) {{\n"));
                let inner_indent = format!("{indent}    ");
                self.emit_hash_into(ok_t, &format!("({expr}).data.ok"), h_var, &inner_indent);
                self.out.push_str(&format!("{indent}}} else {{\n"));
                self.emit_hash_into(err_t, &format!("({expr}).data.err"), h_var, &inner_indent);
                self.out.push_str(&format!("{indent}}}\n"));
            }
            Type::Vec(inner) => {
                let idx = self.fresh_tmp("h_i");
                self.out.push_str(&format!(
                    "{indent}{h_var} = nc_hash_mix_u64({h_var}, (uint64_t)({expr})->len);\n"
                ));
                self.out.push_str(&format!(
                    "{indent}for (int64_t {idx} = 0; {idx} < ({expr})->len; {idx}++) {{\n"
                ));
                let inner_indent = format!("{indent}    ");
                self.emit_hash_into(inner, &format!("({expr})->data[{idx}]"), h_var, &inner_indent);
                self.out.push_str(&format!("{indent}}}\n"));
            }
            Type::Map(k, v) => {
                let idx = self.fresh_tmp("h_mi");
                let acc = self.fresh_tmp("h_acc");
                let kh = self.fresh_tmp("h_k");
                let vh = self.fresh_tmp("h_v");
                self.out.push_str(&format!(
                    "{indent}{h_var} = nc_hash_mix_u64({h_var}, (uint64_t)({expr})->len);\n"
                ));
                self.out.push_str(&format!("{indent}uint64_t {acc} = 0ULL;\n"));
                let is_flat_i64 = matches!((k.as_ref(), v.as_ref()), (Type::I64, Type::I64));
                self.out.push_str(&format!(
                    "{indent}for (int64_t {idx} = 0; {idx} < ({expr})->len; {idx}++) {{\n"
                ));
                self.out.push_str(&format!(
                    "{indent}    uint64_t {kh} = UINT64_C(14695981039346656037);\n"
                ));
                self.out.push_str(&format!(
                    "{indent}    uint64_t {vh} = UINT64_C(14695981039346656037);\n"
                ));
                let inner_indent = format!("{indent}    ");
                if is_flat_i64 {
                    let map_c = self.c_type(&Type::Map(k.clone(), v.clone()));
                    self.emit_hash_into(k, &format!("{map_c}_ord_key(({expr}), {idx})"), &kh, &inner_indent);
                    self.emit_hash_into(v, &format!("{map_c}_ord_val(({expr}), {idx})"), &vh, &inner_indent);
                } else {
                    self.emit_hash_into(k, &format!("({expr})->entries[{idx}].key"), &kh, &inner_indent);
                    self.emit_hash_into(v, &format!("({expr})->entries[{idx}].val"), &vh, &inner_indent);
                }
                self.out.push_str(&format!(
                    "{indent}    {acc} ^= ({kh} ^ ({vh} * UINT64_C(11400714819323198485)));\n"
                ));
                self.out.push_str(&format!("{indent}}}\n"));
                self.out.push_str(&format!(
                    "{indent}{h_var} = nc_hash_mix_u64({h_var}, {acc});\n"
                ));
            }
            _ => unreachable!("filtered by is_trait_derive_supported_ty"),
        }
    }

    fn emit_hash_header(&mut self, name: &str, ct: &str) {
        if self.type_graph.is_recursive(name) {
            self.out.push_str(&format!(
                "static inline uint64_t nc_fn_{name}_hash({ct} v) {{ return nc_hashd_{name}(v, 0); }}\n\
                 static inline uint64_t nc_hashd_{name}({ct} v, int depth) {{\n\
                 \x20   if (depth > NC_MAX_DEPTH) {{ nc_depth_fail(); }}\n"
            ));
        } else {
            self.out.push_str(&format!(
                "static inline uint64_t nc_fn_{name}_hash({ct} v) {{\n"
            ));
        }
    }

    fn emit_ord_cmp_into(&mut self, ty: &Type, a: &str, b: &str, cmp_var: &str, indent: &str) {
        match ty {
            Type::I64 | Type::U8 | Type::U32 | Type::U64 | Type::F32 | Type::F64 => {
                self.out.push_str(&format!(
                    "{indent}if (({a}) < ({b})) {{ {cmp_var} = -1LL; }} else if (({a}) > ({b})) {{ {cmp_var} = 1LL; }}\n"
                ));
            }
            Type::Bool => {
                self.out.push_str(&format!(
                    "{indent}if (!({a}) && ({b})) {{ {cmp_var} = -1LL; }} else if (({a}) && !({b})) {{ {cmp_var} = 1LL; }}\n"
                ));
            }
            Type::Ptr => {
                self.out.push_str(&format!(
                    "{indent}if ((uintptr_t)({a}) < (uintptr_t)({b})) {{ {cmp_var} = -1LL; }} else if ((uintptr_t)({a}) > (uintptr_t)({b})) {{ {cmp_var} = 1LL; }}\n"
                ));
            }
            Type::Unit => {}
            Type::Str => {
                let sc = self.fresh_tmp("ord_sc");
                self.out.push_str(&format!(
                    "{indent}{{ int {sc} = strcmp(({a}) ? ({a}) : \"\", ({b}) ? ({b}) : \"\"); {cmp_var} = ({sc} < 0) ? -1LL : ({sc} > 0 ? 1LL : 0LL); }}\n"
                ));
            }
            Type::Named(sub) => {
                let call = match self.depth_arg(sub, 1) {
                    Some(depth) => format!("nc_cmpd_{sub}({a}, {b}{depth})"),
                    None => format!("nc_fn_{sub}_cmp({a}, {b})"),
                };
                self.out.push_str(&format!("{indent}{cmp_var} = {call};\n"));
            }
            Type::Opt(inner) => {
                self.out.push_str(&format!(
                    "{indent}if (!({a}).is_some && ({b}).is_some) {{ {cmp_var} = -1LL; }} else if (({a}).is_some && !({b}).is_some) {{ {cmp_var} = 1LL; }} else if (({a}).is_some) {{\n"
                ));
                let inner_indent = format!("{indent}    ");
                self.emit_ord_cmp_into(
                    inner,
                    &format!("({a}).value"),
                    &format!("({b}).value"),
                    cmp_var,
                    &inner_indent,
                );
                self.out.push_str(&format!("{indent}}}\n"));
            }
            Type::Res(ok_t, err_t) => {
                self.out.push_str(&format!(
                    "{indent}if (({a}).is_ok && !({b}).is_ok) {{ {cmp_var} = -1LL; }} else if (!({a}).is_ok && ({b}).is_ok) {{ {cmp_var} = 1LL; }} else if (({a}).is_ok) {{\n"
                ));
                let inner_indent = format!("{indent}    ");
                self.emit_ord_cmp_into(
                    ok_t,
                    &format!("({a}).data.ok"),
                    &format!("({b}).data.ok"),
                    cmp_var,
                    &inner_indent,
                );
                self.out.push_str(&format!("{indent}}} else {{\n"));
                self.emit_ord_cmp_into(
                    err_t,
                    &format!("({a}).data.err"),
                    &format!("({b}).data.err"),
                    cmp_var,
                    &inner_indent,
                );
                self.out.push_str(&format!("{indent}}}\n"));
            }
            Type::Vec(inner) => {
                let idx = self.fresh_tmp("ord_i");
                let min_len = self.fresh_tmp("ord_n");
                self.out.push_str(&format!(
                    "{indent}{{ int64_t {min_len} = (({a})->len < ({b})->len) ? ({a})->len : ({b})->len;\n"
                ));
                self.out.push_str(&format!(
                    "{indent}  for (int64_t {idx} = 0; {idx} < {min_len} && {cmp_var} == 0LL; {idx}++) {{\n"
                ));
                let inner_indent = format!("{indent}      ");
                self.emit_ord_cmp_into(
                    inner,
                    &format!("({a})->data[{idx}]"),
                    &format!("({b})->data[{idx}]"),
                    cmp_var,
                    &inner_indent,
                );
                self.out.push_str(&format!("{indent}  }}\n"));
                self.out.push_str(&format!(
                    "{indent}  if ({cmp_var} == 0LL) {{ if (({a})->len < ({b})->len) {cmp_var} = -1LL; else if (({a})->len > ({b})->len) {cmp_var} = 1LL; }}\n{indent}}}\n"
                ));
            }
            _ => unreachable!("filtered by is_trait_derive_supported_ty"),
        }
    }

    fn emit_ord_header(&mut self, name: &str, ct: &str) {
        if self.type_graph.is_recursive(name) {
            self.out.push_str(&format!(
                "static inline int64_t nc_fn_{name}_cmp({ct} a, {ct} b) {{ return nc_cmpd_{name}(a, b, 0); }}\n\
                 static inline int64_t nc_cmpd_{name}({ct} a, {ct} b, int depth) {{\n\
                 \x20   if (depth > NC_MAX_DEPTH) {{ nc_depth_fail(); }}\n"
            ));
        } else {
            self.out.push_str(&format!(
                "static inline int64_t nc_fn_{name}_cmp({ct} a, {ct} b) {{\n"
            ));
        }
    }

    fn emit_default_hash_ord_derives(&mut self) {
        let default_structs: Vec<StructDecl> = self
            .module
            .structs
            .iter()
            .filter(|s| self.is_trait_derive_struct(s, "Default"))
            .cloned()
            .collect();
        let default_enums: Vec<EnumDecl> = self
            .module
            .enums
            .iter()
            .filter(|e| self.is_trait_derive_enum(e, "Default"))
            .cloned()
            .collect();
        let hash_structs: Vec<StructDecl> = self
            .module
            .structs
            .iter()
            .filter(|s| self.is_trait_derive_struct(s, "Hash"))
            .cloned()
            .collect();
        let hash_enums: Vec<EnumDecl> = self
            .module
            .enums
            .iter()
            .filter(|e| self.is_trait_derive_enum(e, "Hash"))
            .cloned()
            .collect();
        let ord_structs: Vec<StructDecl> = self
            .module
            .structs
            .iter()
            .filter(|s| self.is_trait_derive_struct(s, "Ord"))
            .cloned()
            .collect();
        let ord_enums: Vec<EnumDecl> = self
            .module
            .enums
            .iter()
            .filter(|e| self.is_trait_derive_enum(e, "Ord"))
            .cloned()
            .collect();

        if default_structs.is_empty()
            && default_enums.is_empty()
            && hash_structs.is_empty()
            && hash_enums.is_empty()
            && ord_structs.is_empty()
            && ord_enums.is_empty()
        {
            return;
        }

        if !hash_structs.is_empty() || !hash_enums.is_empty() {
            self.out.push_str(
                "static inline uint64_t nc_hash_mix_u64(uint64_t h, uint64_t x) {\n\
                 \x20   h ^= x;\n\
                 \x20   h *= UINT64_C(1099511628211);\n\
                 \x20   return h;\n\
                 }\n\
                 static inline uint64_t nc_hash_bytes(uint64_t h, const void* ptr, size_t n) {\n\
                 \x20   const uint8_t* b = (const uint8_t*)ptr;\n\
                 \x20   for (size_t i = 0; i < n; i++) {\n\
                 \x20       h ^= (uint64_t)b[i];\n\
                 \x20       h *= UINT64_C(1099511628211);\n\
                 \x20   }\n\
                 \x20   return h;\n\
                 }\n",
            );
        }

        // Forward declarations
        for s in &default_structs {
            let ct = format!("nc_struct_{}", s.name);
            self.out.push_str(&format!(
                "static inline {ct} nc_fn_{name}_default(void);\n",
                name = s.name
            ));
        }
        for e in &default_enums {
            let ct = format!("nc_enum_{}", e.name);
            self.out.push_str(&format!(
                "static inline {ct} nc_fn_{name}_default(void);\n",
                name = e.name
            ));
        }
        for s in &hash_structs {
            let ct = format!("nc_struct_{}", s.name);
            self.out.push_str(&format!(
                "static inline uint64_t nc_fn_{name}_hash({ct} v);\n",
                name = s.name
            ));
            if self.type_graph.is_recursive(&s.name) {
                self.out.push_str(&format!(
                    "static inline uint64_t nc_hashd_{name}({ct} v, int depth);\n",
                    name = s.name
                ));
            }
        }
        for e in &hash_enums {
            let ct = format!("nc_enum_{}", e.name);
            self.out.push_str(&format!(
                "static inline uint64_t nc_fn_{name}_hash({ct} v);\n",
                name = e.name
            ));
            if self.type_graph.is_recursive(&e.name) {
                self.out.push_str(&format!(
                    "static inline uint64_t nc_hashd_{name}({ct} v, int depth);\n",
                    name = e.name
                ));
            }
        }
        for s in &ord_structs {
            let ct = format!("nc_struct_{}", s.name);
            self.out.push_str(&format!(
                "static inline int64_t nc_fn_{name}_cmp({ct} a, {ct} b);\n",
                name = s.name
            ));
            if self.type_graph.is_recursive(&s.name) {
                self.out.push_str(&format!(
                    "static inline int64_t nc_cmpd_{name}({ct} a, {ct} b, int depth);\n",
                    name = s.name
                ));
            }
        }
        for e in &ord_enums {
            let ct = format!("nc_enum_{}", e.name);
            self.out.push_str(&format!(
                "static inline int64_t nc_fn_{name}_cmp({ct} a, {ct} b);\n",
                name = e.name
            ));
            if self.type_graph.is_recursive(&e.name) {
                self.out.push_str(&format!(
                    "static inline int64_t nc_cmpd_{name}({ct} a, {ct} b, int depth);\n",
                    name = e.name
                ));
            }
        }

        // Default implementations
        for s in &default_structs {
            let ct = format!("nc_struct_{}", s.name);
            self.out.push_str(&format!(
                "static inline {ct} nc_fn_{name}_default(void) {{\n    {ct} out;\n    memset(&out, 0, sizeof(out));\n",
                name = s.name
            ));
            for field in &s.fields {
                if let Some(bx) = self.slot_box(&s.name, true, &field.ty) {
                    let fct = self.c_type(&field.ty);
                    let tmp = self.fresh_tmp("def_slot");
                    self.out.push_str(&format!("    {fct} {tmp};\n    memset(&{tmp}, 0, sizeof({tmp}));\n"));
                    self.emit_default_value_into(&field.ty, &tmp, "    ");
                    self.out.push_str(&format!("    out.{} = {bx}_new({tmp});\n", field.name));
                } else {
                    self.emit_default_value_into(&field.ty, &format!("out.{}", field.name), "    ");
                }
            }
            self.out.push_str("    return out;\n}\n");
        }
        for e in &default_enums {
            let ct = format!("nc_enum_{}", e.name);
            let first = &e.variants[0];
            self.out.push_str(&format!(
                "static inline {ct} nc_fn_{name}_default(void) {{\n    {ct} out;\n    memset(&out, 0, sizeof(out));\n    out.tag = NC_TAG_{name}_{vname};\n",
                name = e.name,
                vname = first.name
            ));
            if let Some(pty) = &first.payload {
                if let Some(bx) = self.slot_box(&e.name, false, pty) {
                    let pct = self.c_type(pty);
                    let tmp = self.fresh_tmp("def_eslot");
                    self.out.push_str(&format!("    {pct} {tmp};\n    memset(&{tmp}, 0, sizeof({tmp}));\n"));
                    self.emit_default_value_into(pty, &tmp, "    ");
                    self.out.push_str(&format!("    out.data.{} = {bx}_new({tmp});\n", first.name));
                } else {
                    self.emit_default_value_into(pty, &format!("out.data.{}", first.name), "    ");
                }
            }
            self.out.push_str("    return out;\n}\n");
        }

        // Hash implementations
        self.depth_aware = true;
        for s in &hash_structs {
            let ct = format!("nc_struct_{}", s.name);
            self.emit_hash_header(&s.name, &ct);
            self.out.push_str("    uint64_t h = UINT64_C(14695981039346656037);\n");
            if s.fields.is_empty() {
                self.out.push_str("    (void)v;\n");
            } else {
                for field in &s.fields {
                    let val = format!("v.{}", field.name);
                    self.emit_hash_into(
                        &field.ty,
                        &self.slot_get(&s.name, true, &field.ty, &val),
                        "h",
                        "    ",
                    );
                }
            }
            self.out.push_str("    return h;\n}\n");
        }
        for e in &hash_enums {
            let ct = format!("nc_enum_{}", e.name);
            self.emit_hash_header(&e.name, &ct);
            self.out.push_str("    uint64_t h = nc_hash_mix_u64(UINT64_C(14695981039346656037), (uint64_t)v.tag);\n");
            let has_payload = e.variants.iter().any(|v| v.payload.is_some());
            if has_payload {
                self.out.push_str("    switch (v.tag) {\n");
                for v in &e.variants {
                    if let Some(pty) = &v.payload {
                        self.out.push_str(&format!("    case NC_TAG_{}_{}: {{\n", e.name, v.name));
                        let val = format!("v.data.{}", v.name);
                        self.emit_hash_into(
                            pty,
                            &self.slot_get(&e.name, false, pty, &val),
                            "h",
                            "        ",
                        );
                        self.out.push_str("        break;\n    }\n");
                    }
                }
                self.out.push_str("    default: break;\n    }\n");
            }
            self.out.push_str("    return h;\n}\n");
        }

        // Ord implementations
        for s in &ord_structs {
            let ct = format!("nc_struct_{}", s.name);
            self.emit_ord_header(&s.name, &ct);
            if s.fields.is_empty() {
                self.out.push_str("    (void)a;\n    (void)b;\n    return 0LL;\n}\n");
            } else {
                self.out.push_str("    int64_t cmp = 0LL;\n");
                for field in &s.fields {
                    self.out.push_str("    if (cmp == 0LL) {\n");
                    let a = format!("a.{}", field.name);
                    let b = format!("b.{}", field.name);
                    self.emit_ord_cmp_into(
                        &field.ty,
                        &self.slot_get(&s.name, true, &field.ty, &a),
                        &self.slot_get(&s.name, true, &field.ty, &b),
                        "cmp",
                        "        ",
                    );
                    self.out.push_str("    }\n");
                }
                self.out.push_str("    return cmp;\n}\n");
            }
        }
        for e in &ord_enums {
            let ct = format!("nc_enum_{}", e.name);
            self.emit_ord_header(&e.name, &ct);
            self.out.push_str("    if (a.tag < b.tag) return -1LL;\n    if (a.tag > b.tag) return 1LL;\n");
            let has_payload = e.variants.iter().any(|v| v.payload.is_some());
            if !has_payload {
                self.out.push_str("    return 0LL;\n}\n");
            } else {
                self.out.push_str("    switch (a.tag) {\n");
                for v in &e.variants {
                    if let Some(pty) = &v.payload {
                        self.out.push_str(&format!(
                            "    case NC_TAG_{}_{}: {{\n        int64_t cmp = 0LL;\n",
                            e.name, v.name
                        ));
                        let a = format!("a.data.{}", v.name);
                        let b = format!("b.data.{}", v.name);
                        self.emit_ord_cmp_into(
                            pty,
                            &self.slot_get(&e.name, false, pty, &a),
                            &self.slot_get(&e.name, false, pty, &b),
                            "cmp",
                            "        ",
                        );
                        self.out.push_str("        return cmp;\n    }\n");
                    }
                }
                self.out.push_str("    default: return 0LL;\n    }\n}\n");
            }
        }
        self.depth_aware = false;
        self.out.push('\n');
    }



    fn openapi_validated_type_schema(&self, vt: &crate::ast::ValidatedTypeDecl) -> Option<String> {
        let dom = crate::validated::analyze_validated_type(vt).ok()?;
        let mut fields: Vec<String> = Vec::new();
        match dom {
            crate::validated::AnalyzedDomain::Int(d) => {
                use crate::validated::IntBase;
                fields.push("\"type\":\"integer\"".to_string());
                match d.base {
                    IntBase::I64 | IntBase::U64 => fields.push("\"format\":\"int64\"".to_string()),
                    IntBase::U32 => fields.push("\"format\":\"int32\"".to_string()),
                    IntBase::U8 => {}
                }
                if let Some((lo, hi)) = d.outer_intervals.global_bounds() {
                    if lo > d.base.min() || d.base == IntBase::U8 {
                        fields.push(format!("\"minimum\":{lo}"));
                    }
                    if hi < d.base.max() || d.base == IntBase::U8 {
                        fields.push(format!("\"maximum\":{hi}"));
                    }
                }
            }
            crate::validated::AnalyzedDomain::Float(d) => {
                fields.push("\"type\":\"number\"".to_string());
                match vt.base_ty {
                    Type::F32 => fields.push("\"format\":\"float\"".to_string()),
                    Type::F64 => fields.push("\"format\":\"double\"".to_string()),
                    _ => {}
                }
                if !d.ranges.is_empty() && d.ranges.iter().all(|r| r.lo.is_finite()) {
                    let mut best_lo = d.ranges[0].lo;
                    let mut best_lo_inc = d.ranges[0].lo_inc;
                    for r in &d.ranges[1..] {
                        if r.lo < best_lo || (r.lo == best_lo && r.lo_inc) {
                            best_lo = r.lo;
                            best_lo_inc = r.lo_inc;
                        }
                    }
                    let key = if best_lo_inc {
                        "minimum"
                    } else {
                        "exclusiveMinimum"
                    };
                    fields.push(format!("\"{key}\":{best_lo}"));
                }
                if !d.ranges.is_empty() && d.ranges.iter().all(|r| r.hi.is_finite()) {
                    let mut best_hi = d.ranges[0].hi;
                    let mut best_hi_inc = d.ranges[0].hi_inc;
                    for r in &d.ranges[1..] {
                        if r.hi > best_hi || (r.hi == best_hi && r.hi_inc) {
                            best_hi = r.hi;
                            best_hi_inc = r.hi_inc;
                        }
                    }
                    let key = if best_hi_inc {
                        "maximum"
                    } else {
                        "exclusiveMaximum"
                    };
                    fields.push(format!("\"{key}\":{best_hi}"));
                }
            }
        }
        Some(format!("{{{}}}", fields.join(",")))
    }

    fn openapi_type_schema(&self, ty: &Type, depth: usize) -> String {
        if depth > 16 {
            return "{\"type\":\"object\"}".to_string();
        }
        match ty {
            Type::I64 | Type::U64 => "{\"type\":\"integer\",\"format\":\"int64\"}".to_string(),
            Type::U32 => "{\"type\":\"integer\",\"format\":\"int32\"}".to_string(),
            Type::U8 => "{\"type\":\"integer\",\"minimum\":0,\"maximum\":255}".to_string(),
            Type::F32 => "{\"type\":\"number\",\"format\":\"float\"}".to_string(),
            Type::F64 => "{\"type\":\"number\",\"format\":\"double\"}".to_string(),
            Type::Bool => "{\"type\":\"boolean\"}".to_string(),
            Type::Str => "{\"type\":\"string\"}".to_string(),
            Type::Opt(inner) => self.openapi_type_schema(inner, depth + 1),
            Type::Vec(inner) => format!(
                "{{\"type\":\"array\",\"items\":{}}}",
                self.openapi_type_schema(inner, depth + 1)
            ),
            Type::Map(_, val) => format!(
                "{{\"type\":\"object\",\"additionalProperties\":{}}}",
                self.openapi_type_schema(val, depth + 1)
            ),
            Type::Named(n) => {
                if let Some(vt) = self.module.validated_types.iter().find(|v| v.name == *n) {
                    if let Some(schema) = self.openapi_validated_type_schema(vt) {
                        return schema;
                    }
                }
                if let Some(sub) = self.structs.get(n) {
                    if !sub.is_linear && sub.type_params.is_empty() && sub.derives.iter().any(|d| d == "OpenApi") {
                        return self.openapi_struct_schema(sub, depth + 1);
                    }
                }
                format!("{{\"$ref\":\"#/components/schemas/{}\"}}", n)
            }
            _ => "{\"type\":\"string\"}".to_string(),
        }
    }

    fn openapi_struct_schema(&self, s: &StructDecl, depth: usize) -> String {
        let mut props = Vec::new();
        let mut reqs = Vec::new();
        for f in &s.fields {
            let schema = self.openapi_type_schema(&f.ty, depth + 1);
            props.push(format!("\"{}\":{}", f.name, schema));
            if !matches!(f.ty, Type::Opt(_)) {
                reqs.push(format!("\"{}\"", f.name));
            }
        }
        format!(
            "{{\"type\":\"object\",\"title\":\"{}\",\"properties\":{{{}}},\"required\":[{}]}}",
            s.name,
            props.join(","),
            reqs.join(",")
        )
    }

    fn emit_validate_field_check(&mut self, struct_name: &str, field_label: &str, ty: &Type, expr: &str, depth: usize) {
        if depth > 8 {
            return;
        }
        match ty {
            Type::F32 | Type::F64 => {
                self.out.push_str(&format!(
                    "    if (!nc_validate_isfinite((double)({expr}))) return nc_res_bool_str_err(\"{struct_name}.{field_label}: non-finite float\");
"
                ));
            }
            Type::Str => {
                self.out.push_str(&format!(
                    "    if (!nc_validate_str_safe({expr})) return nc_res_bool_str_err(\"{struct_name}.{field_label}: invalid control character\");
"
                ));
            }
            Type::Opt(inner) => {
                self.out.push_str(&format!("    if (({expr}).is_some) {{
"));
                let inner_expr = format!("({expr}).value");
                self.emit_validate_field_check(struct_name, field_label, inner, &inner_expr, depth + 1);
                self.out.push_str("    }
");
            }
            Type::Vec(inner) => {
                let idx = format!("_vi_{depth}");
                self.out.push_str(&format!("    if ({expr}) {{
"));
                self.out.push_str(&format!("        for (int64_t {idx} = 0; {idx} < ({expr})->len; {idx}++) {{
"));
                let elem_expr = format!("({expr})->data[{idx}]");
                self.emit_validate_field_check(struct_name, field_label, inner, &elem_expr, depth + 1);
                self.out.push_str("        }
    }
");
            }
            Type::Named(sub_name) => {
                let has_val = self.structs.get(sub_name).is_some_and(|st| {
                    !st.is_linear && st.type_params.is_empty() && st.derives.iter().any(|d| d == "Validate")
                });
                if has_val {
                    let res_var = format!("_vr_{depth}");
                    self.out.push_str(&format!(
                        "    {{ nc_res_bool_str {res_var} = nc_fn_{sub_name}_validate({expr}); if (!{res_var}.is_ok) return {res_var}; }}
"
                    ));
                }
            }
            _ => {}
        }
    }

    fn emit_openapi_and_validate_derives(&mut self) {
        let openapi_structs: Vec<StructDecl> = self
            .module
            .structs
            .iter()
            .filter(|s| !s.is_linear && s.type_params.is_empty() && s.derives.iter().any(|d| d == "OpenApi"))
            .cloned()
            .collect();
        let validate_structs: Vec<StructDecl> = self
            .module
            .structs
            .iter()
            .filter(|s| !s.is_linear && s.type_params.is_empty() && s.derives.iter().any(|d| d == "Validate"))
            .cloned()
            .collect();

        for s in &openapi_structs {
            let schema = self.openapi_struct_schema(s, 0);
            let escaped = schema.replace('\\', "\\\\").replace('"', "\\\"");
            self.out.push_str(&format!(
                "static inline nc_str nc_fn_{name}_openapi_schema(void) {{
    return \"{escaped}\";
}}
",
                name = s.name,
            ));
        }

        if !validate_structs.is_empty() {
            self.out.push_str(concat!(
                "static inline int nc_validate_isfinite(double x) {
",
                "    return x == x && (x - x) == 0.0;
",
                "}
",
                "static inline int nc_validate_str_safe(const char* s) {
",
                "    if (!s) return 1;
",
                "    for (const unsigned char* p = (const unsigned char*)s; *p; p++) {
",
                "        unsigned char c = *p;
",
                "        if (c < 0x20u && c != 0x09u && c != 0x0Au && c != 0x0Du) return 0;
",
                "    }
",
                "    return 1;
",
                "}
",
            ));
            for s in &validate_structs {
                let ct = format!("nc_struct_{}", s.name);
                self.out.push_str(&format!(
                    "static inline nc_res_bool_str nc_fn_{name}_validate({ct} v);
",
                    name = s.name,
                ));
            }
            for s in &validate_structs {
                let ct = format!("nc_struct_{}", s.name);
                self.out.push_str(&format!(
                    "static inline nc_res_bool_str nc_fn_{name}_validate({ct} v) {{
    (void)v;
",
                    name = s.name,
                ));
                for f in &s.fields {
                    let expr = format!("v.{}", f.name);
                    self.emit_validate_field_check(&s.name, &f.name, &f.ty, &expr, 0);
                }
                self.out.push_str("    return nc_res_bool_str_ok(true);
}
");
            }
        }
        self.emit_typed_routes_openapi();
    }

    fn typed_route_response_schemas(&self, ty: &Type) -> Vec<(String, String)> {
        match ty {
            Type::Res(ok, _) => vec![
                ("200".to_string(), self.openapi_type_schema(ok, 0)),
                ("500".to_string(), "{\"type\":\"string\"}".to_string()),
            ],
            other => vec![("200".to_string(), self.openapi_type_schema(other, 0))],
        }
    }

    fn emit_typed_routes_openapi(&mut self) {
        let route_fns: Vec<FnDecl> = self
            .module
            .functions
            .iter()
            .filter(|f| !f.routes.is_empty() && !f.is_extern)
            .cloned()
            .collect();
        if route_fns.is_empty() {
            return;
        }

        let mut path_order: Vec<String> = Vec::new();
        let mut path_ops: HashMap<String, Vec<String>> = HashMap::new();
        for f in &route_fns {
            for r in &f.routes {
                let method = r.method.to_ascii_uppercase();
                let lower = method.to_ascii_lowercase();
                let Ok(path_params) = crate::checker::route_path_shape(&r.path) else {
                    continue;
                };
                if !path_order.iter().any(|p| p == &r.path) {
                    path_order.push(r.path.clone());
                }
                let mut op = String::new();
                op.push_str(&format!(
                    "\"{}\":{{\"operationId\":\"{}\",\"summary\":\"{}\"",
                    lower, f.name, f.name
                ));
                if !path_params.is_empty() {
                    let ps: Vec<String> = path_params
                        .iter()
                        .map(|p| {
                            let schema = f
                                .params
                                .iter()
                                .find(|fp| fp.name == *p)
                                .and_then(|fp| match &fp.ty {
                                    Type::Named(n) => self
                                        .module
                                        .validated_types
                                        .iter()
                                        .find(|v| v.name == *n)
                                        .and_then(|vt| self.openapi_validated_type_schema(vt)),
                                    _ => None,
                                })
                                .unwrap_or_else(|| "{\"type\":\"string\"}".to_string());
                            format!(
                                "{{\"name\":\"{}\",\"in\":\"path\",\"required\":true,\"schema\":{}}}",
                                p, schema
                            )
                        })
                        .collect();
                    op.push_str(&format!(",\"parameters\":[{}]", ps.join(",")));
                }
                let is_body_method = matches!(method.as_str(), "POST" | "PUT" | "PATCH");
                if is_body_method && f.params.len() == 1 {
                    let schema = self.openapi_type_schema(&f.params[0].ty, 0);
                    op.push_str(&format!(
                        ",\"requestBody\":{{\"required\":true,\"content\":{{\"application/json\":{{\"schema\":{}}}}}}}",
                        schema
                    ));
                }
                let mut responses = Vec::new();
                for (status, schema) in self.typed_route_response_schemas(&f.ret_ty) {
                    let desc = if status == "200" { "OK" } else { "Error" };
                    responses.push(format!(
                        "\"{}\":{{\"description\":\"{}\",\"content\":{{\"application/json\":{{\"schema\":{}}}}}}}",
                        status, desc, schema
                    ));
                }
                op.push_str(&format!(",\"responses\":{{{}}}}}", responses.join(",")));
                path_ops.entry(r.path.clone()).or_default().push(op);
            }
        }

        let mut paths_json = String::new();
        let mut first_path = true;
        for path in &path_order {
            if let Some(ops) = path_ops.get(path) {
                if ops.is_empty() {
                    continue;
                }
                if !first_path {
                    paths_json.push(',');
                }
                first_path = false;
                paths_json.push_str(&format!("\"{}\":{{{}}}", path, ops.join(",")));
            }
        }

        let mut components: Vec<(String, String)> = Vec::new();
        for s in &self.module.structs {
            if !s.is_linear
                && s.type_params.is_empty()
                && s.derives.iter().any(|d| d == "OpenApi")
            {
                components.push((s.name.clone(), self.openapi_struct_schema(s, 0)));
            }
        }
        let components_json: Vec<String> = components
            .iter()
            .map(|(name, schema)| format!("\"{}\":{}", name, schema))
            .collect();

        let doc = format!(
            "{{\"openapi\":\"3.1.0\",\"info\":{{\"title\":\"{}\",\"version\":\"0.1.0\"}},\"paths\":{{{}}},\"components\":{{\"schemas\":{{{}}}}}}}",
            self.module.name,
            paths_json,
            components_json.join(",")
        );
        let escaped = doc
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n");
        self.out.push_str(&format!(
            "static inline nc_str nc_fn_{name}_openapi_schema(void) {{\n    return \"{escaped}\";\n}}\n",
            name = self.module.name,
        ));
    }

    fn emit_json_derives(&mut self) {
        let json_structs: Vec<StructDecl> = self
            .module
            .structs
            .iter()
            .filter(|s| self.is_json_derive_mvp_struct(s))
            .cloned()
            .collect();
        let json_enums: Vec<EnumDecl> = self
            .module
            .enums
            .iter()
            .filter(|e| self.is_json_derive_mvp_enum(e))
            .cloned()
            .collect();
        if json_structs.is_empty() && json_enums.is_empty() {
            return;
        }

        // Portable C99 finiteness check (avoids requiring <math.h> / -lm) and
        // slice-based f64 decoder that rejects non-numbers and NaN/Inf overflow.
        self.out.push_str(concat!(
            "static inline int nc_json_isfinite(double x) {\n",
            "    return x == x && (x - x) == 0.0;\n",
            "}\n",
            "static inline int nc_jx_range_f64(const char* s, const char* e, double* out) {\n",
            "    if (!s || !e || !out || s >= e) return 0;\n",
            "    if (*s != '-' && (*s < '0' || *s > '9')) return 0;\n",
            "    size_t n = (size_t)(e - s);\n",
            "    char stack_buf[128];\n",
            "    char* buf = stack_buf;\n",
            "    if (n >= sizeof(stack_buf)) {\n",
            "        buf = (char*)malloc(n + 1u);\n",
            "        if (!buf) nc_oom();\n",
            "    }\n",
            "    memcpy(buf, s, n);\n",
            "    buf[n] = '\\0';\n",
            "    char* endp = NULL;\n",
            "    double val = strtod(buf, &endp);\n",
            "    int ok = (endp == buf + n) && nc_json_isfinite(val);\n",
            "    if (buf != stack_buf) free(buf);\n",
            "    if (!ok) return 0;\n",
            "    *out = val;\n",
            "    return 1;\n",
            "}\n\n",
        ));

        // Forward declarations so nested structs compile regardless of declaration order.
        for s in &json_structs {
            let ct = format!("nc_struct_{}", s.name);
            let res_ct = format!("nc_res_{}_str", s.name);
            let depth = if self.type_graph.is_recursive(&s.name) { ", int depth" } else { "" };
            self.out.push_str(&format!(
                "static inline int {ct}_write_json(nc_strbuf* sb, {ct} v{depth});\n",
            ));
            self.out.push_str(&format!(
                "static inline nc_str nc_fn_{name}_to_json({ct} v);\n",
                name = s.name,
            ));
            self.out.push_str(&format!(
                "static inline {res_ct} {ct}_from_json_depth(const char* raw, const char* end, int depth);\n",
            ));
            self.out.push_str(&format!(
                "static inline {res_ct} nc_fn_{name}_from_json(nc_str raw);\n",
                name = s.name,
            ));
        }
        for e in &json_enums {
            let ct = format!("nc_enum_{}", e.name);
            let res_ct = format!("nc_res_{}_str", e.name);
            let depth = if self.type_graph.is_recursive(&e.name) { ", int depth" } else { "" };
            self.out.push_str(&format!(
                "static inline int {ct}_write_json(nc_strbuf* sb, {ct} v{depth});\n",
            ));
            self.out.push_str(&format!(
                "static inline nc_str nc_fn_{name}_to_json({ct} v);\n",
                name = e.name,
            ));
            self.out.push_str(&format!(
                "static inline {res_ct} {ct}_from_json_depth(const char* raw, const char* end, int depth);\n",
            ));
            self.out.push_str(&format!(
                "static inline {res_ct} nc_fn_{name}_from_json(nc_str raw);\n",
                name = e.name,
            ));
        }
        self.out.push('\n');

        for s in &json_structs {
            let ct = format!("nc_struct_{}", s.name);
            let res_ct = format!("nc_res_{}_str", s.name);

            // Encoder: nc_struct_<S>_write_json
            self.depth_aware = self.type_graph.is_recursive(&s.name);
            let depth = if self.depth_aware { ", int depth" } else { "" };
            let top = if self.depth_aware { ", 0" } else { "" };
            self.out.push_str(&format!(
                "static inline int {ct}_write_json(nc_strbuf* sb, {ct} v{depth}) {{\n"
            ));
            self.json_containers = 1;
            self.emit_json_depth_check();
            let can_prereserve = !self.depth_aware
                && !s.fields.is_empty()
                && s.fields.iter().all(|f| matches!(f.ty, Type::I64 | Type::Bool | Type::Str));
            if can_prereserve {
                let mut fixed_bytes: usize = 2; // '{' and '}'
                for (idx, field) in s.fields.iter().enumerate() {
                    fixed_bytes += if idx == 0 { field.name.len() + 3 } else { field.name.len() + 4 };
                    fixed_bytes += match field.ty {
                        Type::I64 => 21,
                        Type::Bool => 5,
                        Type::Str => 2,
                        _ => 0,
                    };
                }
                self.out.push_str(&format!(
                    "    if (nc_strbuf_reserve(sb, {fixed_bytes}u) != 0) return -1;\n"
                ));
                self.out.push_str("    nc_strbuf_push_lit_fast(sb, \"{\", 1u);\n");
                let mut still_fixed = true;
                for (idx, field) in s.fields.iter().enumerate() {
                    let prefix = if idx == 0 {
                        format!("\\\"{}\\\":", field.name)
                    } else {
                        format!(",\\\"{}\\\":", field.name)
                    };
                    let prefix_len = if idx == 0 {
                        field.name.len() + 3
                    } else {
                        field.name.len() + 4
                    };
                    if still_fixed {
                        self.out.push_str(&format!(
                            "    nc_strbuf_push_lit_fast(sb, \"{prefix}\", {prefix_len}u);\n"
                        ));
                    } else {
                        self.out.push_str(&format!(
                            "    if (nc_strbuf_push_lit(sb, \"{prefix}\", {prefix_len}u) != 0) return -1;\n"
                        ));
                    }
                    let slot = format!("v.{}", field.name);
                    let value = self.slot_get(&s.name, true, &field.ty, &slot);
                    if still_fixed {
                        match field.ty {
                            Type::I64 => {
                                self.out.push_str(&format!("    nc_strbuf_push_i64_fast(sb, {value});\n"));
                            }
                            Type::Bool => {
                                self.out.push_str(&format!(
                                    "    if ({value}) nc_strbuf_push_lit_fast(sb, \"true\", 4u); else nc_strbuf_push_lit_fast(sb, \"false\", 5u);\n"
                                ));
                            }
                            Type::Str => {
                                self.emit_json_encode(&field.ty, &value);
                                still_fixed = false;
                            }
                            _ => unreachable!(),
                        }
                    } else {
                        self.emit_json_encode(&field.ty, &value);
                    }
                }
                if still_fixed {
                    self.out.push_str("    nc_strbuf_push_lit_fast(sb, \"}\", 1u);\n    return 0;\n}\n");
                } else {
                    self.out.push_str("    return nc_strbuf_push_lit(sb, \"}\", 1u);\n}\n");
                }
            } else {
                self.out.push_str(
                    "    if (nc_strbuf_push(sb, \"{\", 1u) != 0) return -1;\n",
                );
                for (idx, field) in s.fields.iter().enumerate() {
                    let prefix = if idx == 0 {
                        format!("\\\"{}\\\":", field.name)
                    } else {
                        format!(",\\\"{}\\\":", field.name)
                    };
                    let prefix_len = if idx == 0 {
                        field.name.len() + 3
                    } else {
                        field.name.len() + 4
                    };
                    self.out.push_str(&format!(
                        "    if (nc_strbuf_push(sb, \"{prefix}\", {prefix_len}u) != 0) return -1;\n"
                    ));
                    let slot = format!("v.{}", field.name);
                    let value = self.slot_get(&s.name, true, &field.ty, &slot);
                    self.emit_json_encode(&field.ty, &value);
                }
                self.out.push_str(
                    "    return nc_strbuf_push(sb, \"}\", 1u);\n}\n",
                );
            }
            self.depth_aware = false;

            // Top-level encoder: nc_fn_<S>_to_json
            let est_cap = (s.fields.len().saturating_mul(24)).max(64);
            self.out.push_str(&format!(
                "static inline nc_str nc_fn_{name}_to_json({ct} v) {{\n",
                name = s.name,
            ));
            self.out.push_str("    nc_strbuf sb = nc_strbuf_new();\n");
            self.out.push_str(&format!(
                "    if (nc_strbuf_ensure_cap(&sb, {est_cap}u) != 0) nc_oom();\n"
            ));
            self.out.push_str(&format!(
                "    if ({ct}_write_json(&sb, v{top}) != 0) {{\n"
            ));
            self.out.push_str("        nc_strbuf_free(&sb);\n");
            self.out.push_str("        nc_oom();\n");
            self.out.push_str("    }\n");
            self.out.push_str("    nc_str out = nc_strbuf_finish_own(&sb);\n");
            self.out.push_str("    nc_strbuf_free(&sb);\n");
            self.out.push_str("    return out;\n");
            self.out.push_str("}\n");

            // Depth-bounded decoder: nc_struct_<S>_from_json_depth
            let has_rc_cleanup = s.fields.iter().any(|f| self.ty_needs_rc(&f.ty));
            self.out.push_str(&format!(
                "static inline {res_ct} {ct}_from_json_depth(const char* raw, const char* end, int depth) {{\n"
            ));
            self.out.push_str(&format!(
                "    if (depth >= NC_MAX_JSON_DEPTH) return {res_ct}_err(\"json nesting depth exceeded\");\n"
            ));
            self.out.push_str("    const char* p = raw;\n");
            self.out.push_str(
                "    while (*p == ' ' || *p == '\\t' || *p == '\\r' || *p == '\\n') p++;\n",
            );
            self.out.push_str(&format!(
                "    if (*p != '{{') {{\n        if (!end && !nc_raw_json_is_valid(raw)) return {res_ct}_err(\"invalid json\");\n        return {res_ct}_err(\"expected json object\");\n    }}\n"
            ));
            self.out.push_str(&format!("    {ct} out;\n"));
            self.out.push_str("    memset(&out, 0, sizeof(out));\n");
            if !s.fields.is_empty() {
                // Speculative field-order + fixed-length memcmp fast path for flat structs (1..=16 fields of i64/bool/str).
                let can_speculative_fast = s.fields.len() <= 16
                    && s.fields.iter().all(|field| {
                        matches!(field.ty, Type::I64 | Type::Bool | Type::Str)
                            && self.slot_box(&s.name, true, &field.ty).is_none()
                            && !field.name.contains('"')
                            && !field.name.contains('\\')
                    });
                if can_speculative_fast {
                    self.out.push_str("    {\n        const char* __fend = end ? end : (p + strlen(p));\n        const char* __fp = p + 1;\n        if (__fp >= __fend) goto __nc_fp_fail;\n");
                    for (fi, field) in s.fields.iter().enumerate() {
                        let fname = &field.name;
                        let key_lit_len = fname.len() + 3;
                        if fi > 0 {
                            self.out.push_str("        if (__fp >= __fend || *__fp != ',') goto __nc_fp_fail;\n        __fp++;\n");
                        }
                        self.out.push_str(&format!(
                            "        if (!((size_t)(__fend - __fp) >= {key_lit_len}U && memcmp(__fp, \"\\\"{fname}\\\":\", {key_lit_len}U) == 0)) goto __nc_fp_fail;\n        __fp += {key_lit_len}U;\n"
                        ));
                        match field.ty {
                            Type::I64 => {
                                self.out.push_str(&format!(
                                    "        {{ int __fp_neg = 0; if (__fp >= __fend) goto __nc_fp_fail; if (*__fp == '-') {{ __fp_neg = 1; __fp++; if (__fp >= __fend) goto __nc_fp_fail; }} if (*__fp == '0') {{ __fp++; if (__fp < __fend && (*__fp == '.' || *__fp == 'e' || *__fp == 'E' || (*__fp >= '0' && *__fp <= '9'))) goto __nc_fp_fail; out.{fname} = 0; }} else if (*__fp >= '1' && *__fp <= '9') {{ uint64_t __fp_acc = (uint64_t)(*__fp - '0'); uint64_t __fp_lim = __fp_neg ? ((uint64_t)INT64_MAX + 1u) : (uint64_t)INT64_MAX; __fp++; while (__fp < __fend && *__fp >= '0' && *__fp <= '9') {{ uint64_t __fp_d = (uint64_t)(*__fp - '0'); if (__fp_acc > (__fp_lim - __fp_d) / 10u) goto __nc_fp_fail; __fp_acc = __fp_acc * 10u + __fp_d; __fp++; }} if (__fp < __fend && (*__fp == '.' || *__fp == 'e' || *__fp == 'E')) goto __nc_fp_fail; out.{fname} = __fp_neg ? (__fp_acc == (uint64_t)INT64_MAX + 1u ? INT64_MIN : -(int64_t)__fp_acc) : (int64_t)__fp_acc; }} else goto __nc_fp_fail; }}\n"
                                ));
                            }
                            Type::Bool => {
                                self.out.push_str(&format!(
                                    "        if ((size_t)(__fend - __fp) >= 4U && memcmp(__fp, \"true\", 4U) == 0) {{ out.{fname} = true; __fp += 4U; }} else if ((size_t)(__fend - __fp) >= 5U && memcmp(__fp, \"false\", 5U) == 0) {{ out.{fname} = false; __fp += 5U; }} else goto __nc_fp_fail;\n"
                                ));
                            }
                            Type::Str => {
                                self.out.push_str(&format!(
                                    "        {{ if (__fp >= __fend || *__fp != '\"') goto __nc_fp_fail; __fp++; const char* __fp_ss = __fp; const unsigned char* __fp_u = (const unsigned char*)__fp; const unsigned char* __fp_e = (const unsigned char*)__fend; while ((size_t)(__fp_e - __fp_u) >= 8u) {{ uint64_t __w; memcpy(&__w, __fp_u, 8u); uint64_t __bad = ((__w - 0x2020202020202020ULL) | __w); uint64_t __xq = __w ^ 0x2222222222222222ULL; uint64_t __xs = __w ^ 0x5c5c5c5c5c5c5c5cULL; uint64_t __hq = (__xq - 0x0101010101010101ULL) & ~__xq; uint64_t __hs = (__xs - 0x0101010101010101ULL) & ~__xs; if (((__bad | __hq | __hs) & 0x8080808080808080ULL) != 0ULL) break; __fp_u += 8u; }} while (__fp_u < __fp_e) {{ unsigned int __c = *__fp_u; if (__c - 0x20u >= 0x60u || __c == '\"' || __c == '\\\\') break; __fp_u++; }} if (__fp_u >= __fp_e || *__fp_u != '\"') goto __nc_fp_fail; __fp = (const char*)__fp_u; size_t __fp_slen = (size_t)(__fp - __fp_ss); __fp++; out.{fname} = nc_str_dup_len(__fp_ss, __fp_slen); }}\n"
                                ));
                            }
                            _ => unreachable!(),
                        }
                    }
                    self.out.push_str(&format!(
                        "        if (__fp >= __fend || *__fp != '}}') goto __nc_fp_fail;\n        __fp++;\n        if (!end) {{ while (__fp < __fend && (*__fp == ' ' || *__fp == '\\t' || *__fp == '\\r' || *__fp == '\\n')) __fp++; if (__fp != __fend || (size_t)(__fp - raw) > (size_t)NC_MAX_PARSE_BYTES) goto __nc_fp_fail; }} else if (__fp != __fend) goto __nc_fp_fail;\n        return {res_ct}_ok(out);\n    __nc_fp_fail:;\n"
                    ));
                    for field in &s.fields {
                        if matches!(field.ty, Type::Str) {
                            let fname = &field.name;
                            self.out.push_str(&format!(
                                "        if (out.{fname}) nc_str_dec(out.{fname});\n"
                            ));
                        }
                    }
                    self.out.push_str("        memset(&out, 0, sizeof(out));\n    }\n");
                }
                let nf = s.fields.len();
                let fast_scalar: Vec<bool> = s
                    .fields
                    .iter()
                    .map(|field| {
                        matches!(field.ty, Type::I64 | Type::Bool)
                            && self.slot_box(&s.name, true, &field.ty).is_none()
                    })
                    .collect();
                let has_fast_scalar = fast_scalar.iter().any(|&b| b);
                self.out.push_str("    const char* err_msg = \"invalid json\";\n");
                self.out.push_str("    const char* vs = NULL;\n");
                self.out.push_str("    const char* ve = NULL;\n");
                self.out.push_str(&format!(
                    "    const char* __nc_fvs[{nf}] = {{0}};\n    const char* __nc_fve[{nf}] = {{0}};\n    size_t __nc_found = 0u;\n"
                ));
                if has_fast_scalar {
                    self.out.push_str(
                        "    { nc_jx_cur __nc_c; __nc_c.p = p + 1; __nc_c.depth = end ? 0 : 1; __nc_c.err = 0; nc_jx_skip_ws(&__nc_c); if (*__nc_c.p != '}') { for (;;) { const char* __nc_ks; const char* __nc_ke; const char* __nc_vs; const char* __nc_ve; int __nc_match = -1; int __nc_inline_ok = 0; nc_jx_skip_ws(&__nc_c); if (*__nc_c.p != '\"') { __nc_c.err = 1; break; } __nc_ks = __nc_c.p; if (!nc_jx_string(&__nc_c)) break; __nc_ke = __nc_c.p; nc_jx_skip_ws(&__nc_c); if (*__nc_c.p != ':') { __nc_c.err = 1; break; } __nc_c.p++; nc_jx_skip_ws(&__nc_c); __nc_vs = __nc_c.p;\n"
                    );
                    for (fi, field) in s.fields.iter().enumerate() {
                        let fname = &field.name;
                        let flen = fname.len();
                        let kw = if fi == 0 { "if" } else { "else if" };
                        self.out.push_str(&format!(
                            "        {kw} (nc_jx_key_eq(__nc_ks, __nc_ke, \"{fname}\", {flen}u)) {{ __nc_match = {fi};"
                        ));
                        if fast_scalar[fi] {
                            match field.ty {
                                Type::I64 => {
                                    self.out.push_str(&format!(
                                        " if (!__nc_fvs[{fi}]) {{ const char* __nc_np = __nc_c.p; int __nc_neg = 0; if (*__nc_np == '-') {{ __nc_neg = 1; __nc_np++; }} if (*__nc_np == '0') {{ __nc_np++; if (*__nc_np != '.' && *__nc_np != 'e' && *__nc_np != 'E' && !(*__nc_np >= '0' && *__nc_np <= '9')) {{ out.{fname} = 0; __nc_c.p = __nc_np; __nc_fvs[{fi}] = __nc_vs; __nc_fve[{fi}] = NULL; __nc_inline_ok = 1; }} }} else if (*__nc_np >= '1' && *__nc_np <= '9') {{ uint64_t __nc_acc = (uint64_t)(*__nc_np - '0'); uint64_t __nc_lim = __nc_neg ? ((uint64_t)INT64_MAX + 1u) : (uint64_t)INT64_MAX; int __nc_ov = 0; __nc_np++; while (*__nc_np >= '0' && *__nc_np <= '9') {{ uint64_t __nc_d = (uint64_t)(*__nc_np - '0'); if (__nc_acc > (__nc_lim - __nc_d) / 10u) {{ __nc_ov = 1; break; }} __nc_acc = __nc_acc * 10u + __nc_d; __nc_np++; }} if (!__nc_ov && *__nc_np != '.' && *__nc_np != 'e' && *__nc_np != 'E') {{ out.{fname} = __nc_neg ? (__nc_acc == (uint64_t)INT64_MAX + 1u ? INT64_MIN : -(int64_t)__nc_acc) : (int64_t)__nc_acc; __nc_c.p = __nc_np; __nc_fvs[{fi}] = __nc_vs; __nc_fve[{fi}] = NULL; __nc_inline_ok = 1; }} }} }}"
                                    ));
                                }
                                Type::Bool => {
                                    self.out.push_str(&format!(
                                        " if (!__nc_fvs[{fi}]) {{ if (__nc_c.p[0] == 't' && __nc_c.p[1] == 'r' && __nc_c.p[2] == 'u' && __nc_c.p[3] == 'e') {{ out.{fname} = true; __nc_c.p += 4; __nc_fvs[{fi}] = __nc_vs; __nc_fve[{fi}] = NULL; __nc_inline_ok = 1; }} else if (__nc_c.p[0] == 'f' && __nc_c.p[1] == 'a' && __nc_c.p[2] == 'l' && __nc_c.p[3] == 's' && __nc_c.p[4] == 'e') {{ out.{fname} = false; __nc_c.p += 5; __nc_fvs[{fi}] = __nc_vs; __nc_fve[{fi}] = NULL; __nc_inline_ok = 1; }} }}"
                                    ));
                                }
                                _ => {}
                            }
                        }
                        self.out.push_str(" }\n");
                    }
                    self.out.push_str(&format!(
                        "        if (__nc_inline_ok) {{ if (++__nc_found == {nf}u && end) break; }} else {{ if (!nc_jx_value(&__nc_c)) break; __nc_ve = __nc_c.p; if (__nc_match >= 0 && !__nc_fvs[__nc_match]) {{ __nc_fvs[__nc_match] = __nc_vs; __nc_fve[__nc_match] = __nc_ve; if (++__nc_found == {nf}u && end) break; }} }}\n"
                    ));
                } else {
                    self.out.push_str(
                        "    { nc_jx_cur __nc_c; __nc_c.p = p + 1; __nc_c.depth = end ? 0 : 1; __nc_c.err = 0; nc_jx_skip_ws(&__nc_c); if (*__nc_c.p != '}') { for (;;) { const char* __nc_ks; const char* __nc_ke; const char* __nc_vs; const char* __nc_ve; nc_jx_skip_ws(&__nc_c); if (*__nc_c.p != '\"') { __nc_c.err = 1; break; } __nc_ks = __nc_c.p; if (!nc_jx_string(&__nc_c)) break; __nc_ke = __nc_c.p; nc_jx_skip_ws(&__nc_c); if (*__nc_c.p != ':') { __nc_c.err = 1; break; } __nc_c.p++; nc_jx_skip_ws(&__nc_c); __nc_vs = __nc_c.p; if (!nc_jx_value(&__nc_c)) break; __nc_ve = __nc_c.p;\n"
                    );
                    for (fi, field) in s.fields.iter().enumerate() {
                        let fname = &field.name;
                        let flen = fname.len();
                        let kw = if fi == 0 { "if" } else { "else if" };
                        self.out.push_str(&format!(
                            "        {kw} (!__nc_fvs[{fi}] && nc_jx_key_eq(__nc_ks, __nc_ke, \"{fname}\", {flen}u)) {{ __nc_fvs[{fi}] = __nc_vs; __nc_fve[{fi}] = __nc_ve; if (++__nc_found == {nf}u && end) break; }}\n"
                        ));
                    }
                }
                self.out.push_str(&format!(
                    "        nc_jx_skip_ws(&__nc_c); if (*__nc_c.p == ',') {{ __nc_c.p++; continue; }} if (*__nc_c.p == '}}') break; __nc_c.err = 1; break; }} }} if (__nc_c.err || (!end && *__nc_c.p != '}}')) return {res_ct}_err(\"invalid json\"); if (!end) {{ __nc_c.p++; nc_jx_skip_ws(&__nc_c); if (*__nc_c.p != '\\0' || (size_t)(__nc_c.p - raw) > (size_t)NC_MAX_PARSE_BYTES) return {res_ct}_err(\"invalid json\"); }} }}\n"
                ));
            } else {
                self.out.push_str(&format!(
                    "    if (!end && !nc_raw_json_is_valid(raw)) return {res_ct}_err(\"invalid json\");\n"
                ));
            }
            for (fi, field) in s.fields.iter().enumerate() {
                let fname = &field.name;
                let is_fast = matches!(field.ty, Type::I64 | Type::Bool)
                    && self.slot_box(&s.name, true, &field.ty).is_none();
                if is_fast {
                    self.out.push_str(&format!(
                        "    if (!__nc_fvs[{fi}]) {{ err_msg = \"missing field: {fname}\"; goto fail; }}\n    if (__nc_fve[{fi}]) {{\n    vs = __nc_fvs[{fi}]; ve = __nc_fve[{fi}];\n"
                    ));
                    self.emit_json_decode_slot(
                        &s.name,
                        true,
                        &field.ty,
                        &format!("out.{fname}"),
                        fname,
                        "depth + 1",
                        &format!("f{fname}"),
                    );
                    self.out.push_str("    }\n");
                } else {
                    self.out.push_str(&format!(
                        "    if (!__nc_fvs[{fi}]) {{ err_msg = \"missing field: {fname}\"; goto fail; }}\n    vs = __nc_fvs[{fi}]; ve = __nc_fve[{fi}];\n"
                    ));
                    self.emit_json_decode_slot(
                        &s.name,
                        true,
                        &field.ty,
                        &format!("out.{fname}"),
                        fname,
                        "depth + 1",
                        &format!("f{fname}"),
                    );
                }
            }
            self.out.push_str(&format!("    return {res_ct}_ok(out);\n"));
            if !s.fields.is_empty() {
                self.out.push_str("fail:\n");
                if has_rc_cleanup {
                    for field in &s.fields {
                        if self.ty_needs_rc(&field.ty) {
                            let fct = self.slot_ctype(&s.name, true, &field.ty);
                            self.out.push_str(&format!(
                                "    {fct}_dec(out.{});\n",
                                field.name
                            ));
                        }
                    }
                }
                self.out.push_str(&format!("    return {res_ct}_err(err_msg);\n"));
            }
            self.out.push_str("}\n");

            // Top-level decoder: nc_fn_<S>_from_json
            self.out.push_str(&format!(
                "static inline {res_ct} nc_fn_{name}_from_json(nc_str raw) {{\n",
                name = s.name,
            ));
            self.out.push_str(&format!(
                "    if (!raw) return {res_ct}_err(\"invalid json\");\n"
            ));
            self.out.push_str(&format!(
                "    return {ct}_from_json_depth(raw, NULL, 0);\n"
            ));
            self.out.push_str("}\n\n");
        }

        for e in &json_enums {
            let ct = format!("nc_enum_{}", e.name);
            let res_ct = format!("nc_res_{}_str", e.name);
            let has_payload_variants = e.variants.iter().any(|v| v.payload.is_some());

            // Encoder: nc_enum_<E>_write_json
            self.depth_aware = self.type_graph.is_recursive(&e.name);
            let depth = if self.depth_aware { ", int depth" } else { "" };
            let top = if self.depth_aware { ", 0" } else { "" };
            self.out.push_str(&format!(
                "static inline int {ct}_write_json(nc_strbuf* sb, {ct} v{depth}) {{\n"
            ));
            if self.depth_aware {
                self.out.push_str("    (void)depth;\n");
            }
            self.out.push_str("    switch (v.tag) {\n");
            for v in &e.variants {
                let vname = &v.name;
                self.out.push_str(&format!(
                    "        case NC_TAG_{}_{vname}: {{\n",
                    e.name
                ));
                if let Some(pty) = &v.payload {
                    self.json_containers = 1;
                    self.emit_json_depth_check();
                    self.out.push_str(
                        "            if (nc_strbuf_push(sb, \"{\", 1u) != 0) return -1;\n",
                    );
                    self.out.push_str(&format!(
                        "            if (nc_strbuf_push_json_str(sb, \"{vname}\") != 0) return -1;\n"
                    ));
                    self.out.push_str(
                        "            if (nc_strbuf_push(sb, \":\", 1u) != 0) return -1;\n",
                    );
                    let slot = format!("v.data.{vname}");
                    let value = self.slot_get(&e.name, false, pty, &slot);
                    self.emit_json_encode(pty, &value);
                    self.out.push_str(
                        "            return nc_strbuf_push(sb, \"}\", 1u);\n",
                    );
                } else {
                    self.out.push_str(&format!(
                        "            return nc_strbuf_push_json_str(sb, \"{vname}\");\n"
                    ));
                }
                self.out.push_str("        }\n");
            }
            self.out.push_str("        default: return -1;\n");
            self.out.push_str("    }\n}\n");
            self.depth_aware = false;

            // Top-level encoder: nc_fn_<E>_to_json
            self.out.push_str(&format!(
                "static inline nc_str nc_fn_{name}_to_json({ct} v) {{\n",
                name = e.name,
            ));
            self.out.push_str("    nc_strbuf sb = nc_strbuf_new();\n");
            self.out.push_str("    if (nc_strbuf_ensure_cap(&sb, 64u) != 0) nc_oom();\n");
            self.out.push_str(&format!(
                "    if ({ct}_write_json(&sb, v{top}) != 0) {{\n"
            ));
            self.out.push_str("        nc_strbuf_free(&sb);\n");
            self.out.push_str("        nc_oom();\n");
            self.out.push_str("    }\n");
            self.out.push_str("    nc_str out = nc_strbuf_finish_own(&sb);\n");
            self.out.push_str("    nc_strbuf_free(&sb);\n");
            self.out.push_str("    return out;\n");
            self.out.push_str("}\n");

            // Depth-bounded decoder: nc_enum_<E>_from_json_depth
            self.out.push_str(&format!(
                "static inline {res_ct} {ct}_from_json_depth(const char* raw, const char* end, int depth) {{\n"
            ));
            self.out.push_str(&format!(
                "    if (depth >= NC_MAX_JSON_DEPTH) return {res_ct}_err(\"json nesting depth exceeded\");\n"
            ));
            self.out.push_str("    const char* p = raw;\n");
            self.out.push_str(
                "    while (*p == ' ' || *p == '\\t' || *p == '\\r' || *p == '\\n') p++;\n",
            );
            self.out.push_str(&format!("    {ct} out;\n"));
            self.out.push_str("    memset(&out, 0, sizeof(out));\n");
            if has_payload_variants {
                self.out.push_str("    const char* err_msg = \"invalid json\";\n");
            }
            self.out.push_str("    if (*p == '\"') {\n");
            self.out.push_str(
                "        nc_jx_cur cur;\n        cur.p = p;\n        cur.depth = 0;\n        cur.err = 0;\n",
            );
            self.out.push_str(&format!(
                "        if (!nc_jx_string(&cur)) return {res_ct}_err(\"invalid json\");\n"
            ));
            self.out.push_str("        const char* __nc_ve = cur.p;\n");
            self.out.push_str("        (void)__nc_ve;\n");
            self.out.push_str(&format!(
                "        if (!end) {{ nc_jx_skip_ws(&cur); if (*cur.p != '\\0' || (size_t)(cur.p - raw) > (size_t)NC_MAX_PARSE_BYTES) return {res_ct}_err(\"invalid json\"); }}\n"
            ));
            for v in e.variants.iter().filter(|v| v.payload.is_none()) {
                let vname = &v.name;
                let vlen = vname.len();
                self.out.push_str(&format!(
                    "        if (nc_jx_key_eq(p, __nc_ve, \"{vname}\", {vlen}u)) {{\n"
                ));
                self.out.push_str(&format!(
                    "            out.tag = NC_TAG_{}_{vname};\n",
                    e.name
                ));
                self.out.push_str(&format!("            return {res_ct}_ok(out);\n"));
                self.out.push_str("        }\n");
            }
            self.out.push_str(&format!(
                "        return {res_ct}_err(\"unknown enum variant\");\n"
            ));
            self.out.push_str("    } else if (*p == '{') {\n");
            self.out.push_str("        nc_jx_obj_cur obj;\n");
            self.out.push_str(&format!(
                "        if (!nc_jx_obj_begin(p, end ? end : (p + strlen(p)), &obj)) return {res_ct}_err(\"invalid json\");\n"
            ));
            self.out.push_str(
                "        const char* ks = NULL;\n        const char* ke = NULL;\n        const char* vs = NULL;\n        const char* ve = NULL;\n",
            );
            self.out.push_str(&format!(
                "        int rc1 = nc_jx_obj_next(&obj, &ks, &ke, &vs, &ve);\n        if (rc1 < 0) return {res_ct}_err(\"invalid json\");\n        if (rc1 != 1) return {res_ct}_err(\"expected enum variant object\");\n"
            ));
            self.out.push_str(
                "        const char* ks2 = NULL;\n        const char* ke2 = NULL;\n        const char* vs2 = NULL;\n        const char* ve2 = NULL;\n",
            );
            self.out.push_str("        int rc2 = nc_jx_obj_next(&obj, &ks2, &ke2, &vs2, &ve2);\n");
            self.out.push_str(&format!(
                "        if (rc2 < 0) return {res_ct}_err(\"invalid json\");\n        if (rc2 != 0) return {res_ct}_err(\"expected single-key object for enum\");\n"
            ));
            self.out.push_str(&format!(
                "        if (!end) {{ const char* __nc_tp = obj.p; while (*__nc_tp == ' ' || *__nc_tp == '\\t' || *__nc_tp == '\\r' || *__nc_tp == '\\n') __nc_tp++; if (*__nc_tp != '\\0' || (size_t)(__nc_tp - raw) > (size_t)NC_MAX_PARSE_BYTES) return {res_ct}_err(\"invalid json\"); }}\n"
            ));
            for v in e.variants.iter().filter(|v| v.payload.is_some()) {
                let vname = &v.name;
                let vlen = vname.len();
                let pty = v.payload.as_ref().expect("filtered payload");
                self.out.push_str(&format!(
                    "        if (nc_jx_key_eq(ks, ke, \"{vname}\", {vlen}u)) {{\n"
                ));
                self.out.push_str(&format!(
                    "            out.tag = NC_TAG_{}_{vname};\n",
                    e.name
                ));
                self.emit_json_decode_slot(
                    &e.name,
                    false,
                    pty,
                    &format!("out.data.{vname}"),
                    vname,
                    "depth + 1",
                    &format!("v{vname}"),
                );
                self.out.push_str(&format!("            return {res_ct}_ok(out);\n"));
                self.out.push_str("        }\n");
            }
            self.out.push_str(&format!(
                "        return {res_ct}_err(\"unknown enum variant\");\n"
            ));
            self.out.push_str("    } else {\n");
            self.out.push_str(&format!(
                "        if (!end && !nc_raw_json_is_valid(raw)) return {res_ct}_err(\"invalid json\");\n"
            ));
            self.out.push_str(&format!(
                "        return {res_ct}_err(\"expected enum json string or object\");\n"
            ));
            self.out.push_str("    }\n");
            if has_payload_variants {
                self.out.push_str("fail:\n");
                if self.named_has_rc(&e.name) {
                    self.out.push_str(&format!("    {ct}_dec(out);\n"));
                }
                self.out.push_str(&format!("    return {res_ct}_err(err_msg);\n"));
            }
            self.out.push_str("}\n");

            // Top-level decoder: nc_fn_<E>_from_json
            self.out.push_str(&format!(
                "static inline {res_ct} nc_fn_{name}_from_json(nc_str raw) {{\n",
                name = e.name,
            ));
            self.out.push_str(&format!(
                "    if (!raw) return {res_ct}_err(\"invalid json\");\n"
            ));
            self.out.push_str(&format!(
                "    return {ct}_from_json_depth(raw, NULL, 0);\n"
            ));
            self.out.push_str("}\n\n");
        }
    }

    fn collect_types(&self) -> (Vec<Type>, Vec<Type>) {
        let mut seen = HashSet::new();
        let mut ordered = Vec::new();

        fn visit(ty: &Type, seen: &mut HashSet<Type>, ordered: &mut Vec<Type>) {
            match ty {
                Type::I64 | Type::U8 | Type::U32 | Type::U64 | Type::F32 | Type::F64 | Type::Bool | Type::Str | Type::Unit | Type::Ptr | Type::CStr | Type::CInt | Type::CUInt | Type::CLong | Type::CULong | Type::CShort | Type::CUShort | Type::CChar | Type::CUChar | Type::CSize | Type::CSSize | Type::CFloat | Type::CDouble | Type::CVoid | Type::Named(_) | Type::GenericInst(_, _) => {}
                Type::PtrT(inner) | Type::MutPtrT(inner) => visit(inner, seen, ordered),
                Type::Tensor(elem, _) => {
                    visit(elem, seen, ordered);
                    let vec_ty = Type::Vec(elem.clone());
                    visit(&vec_ty, seen, ordered);
                    if seen.insert(ty.clone()) {
                        ordered.push(ty.clone());
                    }
                }
                Type::Bytes(_) => {
                    if seen.insert(ty.clone()) {
                        ordered.push(ty.clone());
                    }
                }
                Type::Secret(inner) => {
                    visit(inner, seen, ordered);
                    if seen.insert(ty.clone()) {
                        ordered.push(ty.clone());
                    }
                }
                Type::Untrusted(inner) => {
                    visit(inner, seen, ordered);
                    if seen.insert(ty.clone()) {
                        ordered.push(ty.clone());
                    }
                }
                Type::Canary(inner) => {
                    visit(inner, seen, ordered);
                    if seen.insert(ty.clone()) {
                        ordered.push(ty.clone());
                    }
                }
                Type::Uncertain(inner) => {
                    visit(inner, seen, ordered);
                    if seen.insert(ty.clone()) {
                        ordered.push(ty.clone());
                    }
                }
                Type::Fn(params, ret, _) => {
                    for p in params {
                        visit(p, seen, ordered);
                    }
                    visit(ret, seen, ordered);
                    let canon = Type::Fn(params.clone(), ret.clone(), Vec::new());
                    if seen.insert(canon.clone()) {
                        ordered.push(canon);
                    }
                }
                Type::Opt(inner) => {
                    visit(inner, seen, ordered);
                    if seen.insert(ty.clone()) {
                        ordered.push(ty.clone());
                    }
                }
                Type::Res(ok, err) => {
                    visit(ok, seen, ordered);
                    visit(err, seen, ordered);
                    if seen.insert(ty.clone()) {
                        ordered.push(ty.clone());
                    }
                }
                Type::Vec(inner) => {
                    visit(inner, seen, ordered);
                    let opt_ty = Type::Opt(inner.clone());
                    visit(&opt_ty, seen, ordered);
                    if seen.insert(ty.clone()) {
                        ordered.push(ty.clone());
                    }
                }
                Type::Iter(inner) | Type::Task(inner) => {
                    visit(inner, seen, ordered);
                }
                Type::Chan(inner) => {
                    visit(inner, seen, ordered);
                    let opt_ty = Type::Opt(inner.clone());
                    visit(&opt_ty, seen, ordered);
                    if seen.insert(ty.clone()) {
                        ordered.push(ty.clone());
                    }
                }
                Type::Map(k, v) => {
                    visit(k, seen, ordered);
                    visit(v, seen, ordered);
                    let opt_v = Type::Opt(v.clone());
                    visit(&opt_v, seen, ordered);
                    if seen.insert(ty.clone()) {
                        ordered.push(ty.clone());
                    }
                }
                Type::DynTrait(_) => {}
            }
        }

        for s in self.pqc_structs.iter().chain(&self.module.structs) {
            for f in &s.fields {
                visit(&f.ty, &mut seen, &mut ordered);
            }
            if !s.is_linear && s.type_params.is_empty() && s.derives.iter().any(|d| d == "Json") {
                let res_ty = Type::Res(Box::new(Type::Named(s.name.clone())), Box::new(Type::Str));
                visit(&res_ty, &mut seen, &mut ordered);
            }
            if !s.is_linear && s.type_params.is_empty() && s.derives.iter().any(|d| d == "Validate") {
                let res_ty = Type::Res(Box::new(Type::Bool), Box::new(Type::Str));
                visit(&res_ty, &mut seen, &mut ordered);
            }
        }
        for e in &self.module.enums {
            for v in &e.variants {
                if let Some(t) = &v.payload {
                    visit(t, &mut seen, &mut ordered);
                }
            }
            if e.type_params.is_empty() && e.derives.iter().any(|d| d == "Json") {
                let res_ty = Type::Res(Box::new(Type::Named(e.name.clone())), Box::new(Type::Str));
                visit(&res_ty, &mut seen, &mut ordered);
            }
        }
        for f in &self.module.functions {
            for p in &f.params {
                visit(&p.ty, &mut seen, &mut ordered);
            }
            visit(&f.ret_ty, &mut seen, &mut ordered);
        }
        for t in self.type_info.expr_types.values() {
            visit(t, &mut seen, &mut ordered);
        }
        for t in self.type_info.let_types.values() {
            visit(t, &mut seen, &mut ordered);
        }
        if self.type_info.uses_pg {
            for name in pg::BUILTINS {
                let builtin = pg::builtin(name).expect("registered PostgreSQL builtin");
                for ty in builtin.params.iter().chain(std::iter::once(&builtin.ret)) {
                    visit(ty, &mut seen, &mut ordered);
                }
            }
            for s in &self.module.structs {
                if s.derives.iter().any(|d| d == pg::DERIVE) {
                    let res_ty = Type::Res(Box::new(Type::Named(s.name.clone())), Box::new(Type::Str));
                    visit(&res_ty, &mut seen, &mut ordered);
                }
            }
        }
        for name in pqc::BUILTINS {
            let builtin = pqc::builtin(name).expect("registered PQC builtin");
            for ty in builtin.params.iter().chain(std::iter::once(&builtin.ret)) {
                visit(ty, &mut seen, &mut ordered);
            }
        }
        for vt in &self.module.validated_types {
            let res_ty = Type::Res(Box::new(Type::Named(vt.name.clone())), Box::new(Type::Str));
            visit(&res_ty, &mut seen, &mut ordered);
        }
        for op in &self.mocked_ops {
            if let Some((_, params, ret)) = crate::checker::mock_op_spec(op) {
                let fn_ty = Type::Fn(params, Box::new(ret), Vec::new());
                visit(&fn_ty, &mut seen, &mut ordered);
            }
        }

        let mut prim = Vec::new();
        let mut compound = Vec::new();
        for t in ordered {
            if Self::uses_user_type(&t) {
                compound.push(t);
            } else {
                prim.push(t);
            }
        }
        (prim, compound)
    }

    /// Reference counting for `secret`, `untrusted`, `canary` and `uncertain`.
    fn emit_wrapper_rc(&mut self, name: &str, inner: &Type) {
        if !self.is_managed_ty(inner) {
            return;
        }
        let ic = self.c_type(inner);
        self.out.push_str(&format!(
            "static inline {name} {name}_inc({name} w);\nstatic inline void {name}_dec({name} w);\n"
        ));
        let release = if name == "nc_secret_str" {
            "nc_str_dec_wipe".to_string()
        } else {
            format!("{ic}_dec")
        };
        self.pending_opt_res_rc_defs.push(format!(
            "static inline {name} {name}_inc({name} w) {{ {ic}_inc(w.value); return w; }}\n\
             static inline void {name}_dec({name} w) {{ {release}(w.value); }}\n"
        ));
        if self.type_graph.is_deep(inner) {
            self.emit_release_decl(name);
            self.pending_opt_res_rc_defs.push(format!(
                "static inline void {name}_release({name} w, nc_drop_node** list) {{ {ic}_release(w.value, list); }}\n"
            ));
        }
    }

    fn emit_generic_def(&mut self, ty: &Type) {
        match ty {
            Type::Opt(inner) => {
                let name = self.c_type(ty);
                let inner_c = self.c_type(inner);
                self.out
                    .push_str(&format!("NC_DEFINE_OPT({}, {})\n", name, inner_c));
                if self.is_managed_ty(inner) {
                    self.out
                        .push_str(&format!("NC_DEFINE_OPT_RC_DECL({})\n", name));
                    self.pending_opt_res_rc_defs.push(format!(
                        "NC_DEFINE_OPT_RC({}, {}_inc, {}_dec)\n",
                        name, inner_c, inner_c
                    ));
                    if self.type_graph.is_deep(ty) {
                        self.emit_release_decl(&name);
                        self.pending_opt_res_rc_defs.push(format!(
                            "static inline void {name}_release({name} o, nc_drop_node** list) {{\n    if (o.is_some) {{ {inner_c}_release(o.value, list); }}\n}}\n"
                        ));
                    }
                }
            
                if name == "nc_opt_str" {
                    self.pending_stdlib_wrappers.push(("nc_stdlib_env_get", "static inline nc_opt_str nc_stdlib_env_get(nc_str key) { if (nc_mock_env_get_fn != NULL) { return ((nc_opt_str (*)(void*, nc_str))nc_mock_env_get_fn)(nc_mock_env_get_env, key); } nc_str v = nc_raw_env_get(key); return v ? nc_opt_str_some(v) : nc_opt_str_none(); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_args_get", "static inline nc_opt_str nc_stdlib_args_get(int64_t idx) { nc_str v = nc_raw_args_get(idx); return v ? nc_opt_str_some(v) : nc_opt_str_none(); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_json_get", "static inline nc_opt_str nc_stdlib_json_get(nc_str json, nc_str key) { nc_str v = nc_raw_json_get(json, key); return v ? nc_opt_str_some(v) : nc_opt_str_none(); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_json_obj_get", "static inline nc_opt_str nc_stdlib_json_obj_get(nc_str json, nc_str key) { nc_str v = nc_raw_json_obj_get(json, key); return v ? nc_opt_str_some(v) : nc_opt_str_none(); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_csv_parse_field", "static inline nc_opt_str nc_stdlib_csv_parse_field(nc_str row, int64_t col) { nc_str v = nc_raw_csv_parse_field(row, col); return v ? nc_opt_str_some(v) : nc_opt_str_none(); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_csv_encode_field", "static inline nc_opt_str nc_stdlib_csv_encode_field(nc_str s) { nc_str v = nc_raw_csv_encode_field(s); return v ? nc_opt_str_some(v) : nc_opt_str_none(); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_toml_get", "static inline nc_opt_str nc_stdlib_toml_get(nc_str doc, nc_str section, nc_str key) { nc_str v = nc_raw_toml_get(doc, section, key); return v ? nc_opt_str_some(v) : nc_opt_str_none(); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_toml_encode_kv", "static inline nc_opt_str nc_stdlib_toml_encode_kv(nc_str key, nc_str val) { nc_str v = nc_raw_toml_encode_kv(key, val); return v ? nc_opt_str_some(v) : nc_opt_str_none(); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_stdin_read_line", "static inline nc_opt_str nc_stdlib_stdin_read_line(void) { char* v = nc_raw_stdin_read_line(); return v ? nc_opt_str_some(v) : nc_opt_str_none(); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_cli_flag", "static inline nc_opt_str nc_stdlib_cli_flag(nc_str name) { nc_str v = nc_raw_cli_flag(name); return v ? nc_opt_str_some(v) : nc_opt_str_none(); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_json_get_str", "static inline nc_opt_str nc_stdlib_json_get_str(nc_str json, nc_str key) { nc_str v = nc_raw_json_get_str(json, key); return v ? nc_opt_str_some(v) : nc_opt_str_none(); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_json_array_at", "static inline nc_opt_str nc_stdlib_json_array_at(nc_str json, int64_t idx) { nc_str v = nc_raw_json_array_at(json, idx); return v ? nc_opt_str_some(v) : nc_opt_str_none(); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_ws_decode_frame", "static inline nc_opt_str nc_stdlib_ws_decode_frame(nc_str frame_hex) { nc_str v = nc_raw_ws_decode_frame(frame_hex); return v ? nc_opt_str_some(v) : nc_opt_str_none(); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_http_route_param", "static inline nc_opt_str nc_stdlib_http_route_param(nc_str pattern, nc_str path, nc_str name) { nc_str v = nc_raw_http_route_param(pattern, path, name); return v ? nc_opt_str_some(v) : nc_opt_str_none(); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_http_parse_header", "static inline nc_opt_str nc_stdlib_http_parse_header(nc_str raw_req, nc_str name) { nc_str v = nc_raw_http_parse_header(raw_req, name); return v ? nc_opt_str_some(v) : nc_opt_str_none(); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_ws_upgrade_response", "static inline nc_opt_str nc_stdlib_ws_upgrade_response(nc_str raw_req) { nc_str v = nc_raw_ws_upgrade_response(raw_req); return v ? nc_opt_str_some(v) : nc_opt_str_none(); }\n"));
                }
                if name == "nc_opt_i64" {
                    self.pending_stdlib_wrappers.push(("nc_stdlib_json_get_i64", "static inline nc_opt_i64 nc_stdlib_json_get_i64(nc_str json, nc_str key) { int64_t v = 0; return nc_raw_json_get_i64(json, key, &v) ? nc_opt_i64_some(v) : nc_opt_i64_none(); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_json_array_len", "static inline nc_opt_i64 nc_stdlib_json_array_len(nc_str json) { int64_t v = 0; return nc_raw_json_array_len(json, &v) ? nc_opt_i64_some(v) : nc_opt_i64_none(); }\n"));
                }
                if name == "nc_opt_bool" {
                    self.pending_stdlib_wrappers.push(("nc_stdlib_json_get_bool", "static inline nc_opt_bool nc_stdlib_json_get_bool(nc_str json, nc_str key) { bool v = false; return nc_raw_json_get_bool(json, key, &v) ? nc_opt_bool_some(v) : nc_opt_bool_none(); }\n"));
                }
            }
            Type::Res(ok, err) => {
                let name = self.c_type(ty);
                let ok_c = self.c_type(ok);
                let err_c = self.c_type(err);
                self.out
                    .push_str(&format!("NC_DEFINE_RES({}, {}, {})\n", name, ok_c, err_c));
                let ok_m = self.is_managed_ty(ok);
                let err_m = self.is_managed_ty(err);
                if ok_m || err_m {
                    let (ok_inc, ok_dec) = if ok_m {
                        (format!("{}_inc", ok_c), format!("{}_dec", ok_c))
                    } else {
                        ("NC_NOOP_RC".to_string(), "NC_NOOP_RC".to_string())
                    };
                    let (err_inc, err_dec) = if err_m {
                        (format!("{}_inc", err_c), format!("{}_dec", err_c))
                    } else {
                        ("NC_NOOP_RC".to_string(), "NC_NOOP_RC".to_string())
                    };
                    self.out
                        .push_str(&format!("NC_DEFINE_RES_RC_DECL({})\n", name));
                    self.pending_opt_res_rc_defs.push(format!(
                        "NC_DEFINE_RES_RC({}, {}, {}, {}, {})\n",
                        name, ok_inc, ok_dec, err_inc, err_dec
                    ));
                    if self.type_graph.is_deep(ty) {
                        self.emit_release_decl(&name);
                        let ok_r = self.release_stmt(ok, "r.data.ok").unwrap_or_default();
                        let err_r = self.release_stmt(err, "r.data.err").unwrap_or_default();
                        self.pending_opt_res_rc_defs.push(format!(
                            "static inline void {name}_release({name} r, nc_drop_node** list) {{\n    (void)list;\n    if (r.is_ok) {{ {ok_r} }} else {{ {err_r} }}\n}}\n"
                        ));
                    }
                }
            
                if name == "nc_res_str_str" {
                    self.pending_stdlib_wrappers.push(("nc_stdlib_fs_read", "static inline nc_res_str_str nc_stdlib_fs_read(nc_str path) { if (nc_mock_fs_read_fn != NULL) { return ((nc_res_str_str (*)(void*, nc_str))nc_mock_fs_read_fn)(nc_mock_fs_read_env, path); } char* b = nc_raw_fs_read(path); return b ? nc_res_str_str_ok(b) : nc_res_str_str_err(\"fs_read failed\"); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_fs_list_dir", "static inline nc_res_str_str nc_stdlib_fs_list_dir(nc_str path) { char* b = nc_raw_fs_list_dir(path); return b ? nc_res_str_str_ok(b) : nc_res_str_str_err(\"fs_list_dir failed\"); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_proc_run", "static inline nc_res_str_str nc_stdlib_proc_run(nc_str cmd) { char* b = nc_raw_proc_run(cmd); return b ? nc_res_str_str_ok(b) : nc_res_str_str_err(\"proc_run failed\"); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_http_get", "static inline nc_res_str_str nc_stdlib_http_get(nc_str url) { if (nc_mock_http_get_fn != NULL) { return ((nc_res_str_str (*)(void*, nc_str))nc_mock_http_get_fn)(nc_mock_http_get_env, url); } char* b = nc_raw_http_get(url); return b ? nc_res_str_str_ok(b) : nc_res_str_str_err(\"http_get failed\"); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_http_post", "static inline nc_res_str_str nc_stdlib_http_post(nc_str url, nc_str body) { char* b = nc_raw_http_post(url, body); return b ? nc_res_str_str_ok(b) : nc_res_str_str_err(\"http_post failed\"); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_http_serve_once", "static inline nc_res_str_str nc_stdlib_http_serve_once(int64_t port, nc_str body) { char* p = nc_raw_http_serve_once(port, body); return p ? nc_res_str_str_ok(p) : nc_res_str_str_err(\"http_serve_once failed\"); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_http_decode_chunked", "static inline nc_res_str_str nc_stdlib_http_decode_chunked(nc_str raw) { char* b = nc_raw_http_decode_chunked(raw); return b ? nc_res_str_str_ok(b) : nc_res_str_str_err(\"invalid chunked encoding\"); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_hwkey_seal", "static inline nc_res_str_str nc_stdlib_hwkey_seal(nc_str data) { char* b = nc_raw_hwkey_seal(data); return b ? nc_res_str_str_ok(b) : nc_res_str_str_err(nc_hwkey_last_error()); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_hwkey_unseal", "static inline nc_res_str_str nc_stdlib_hwkey_unseal(nc_str blob_hex) { char* b = nc_raw_hwkey_unseal(blob_hex); return b ? nc_res_str_str_ok(b) : nc_res_str_str_err(nc_hwkey_last_error()); }\n"));
                } else if name == "nc_res_i64_str" {
                    self.pending_stdlib_wrappers.push(("nc_stdlib_fs_write", "static inline nc_res_i64_str nc_stdlib_fs_write(nc_str path, nc_str content) { int64_t n = nc_raw_fs_write(path, content); return n >= 0 ? nc_res_i64_str_ok(n) : nc_res_i64_str_err(\"fs_write failed\"); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_fs_remove", "static inline nc_res_i64_str nc_stdlib_fs_remove(nc_str path) { int64_t r = nc_raw_fs_remove(path); return r == 0 ? nc_res_i64_str_ok(0) : nc_res_i64_str_err(\"fs_remove failed\"); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_fs_mkdir", "static inline nc_res_i64_str nc_stdlib_fs_mkdir(nc_str path) { int64_t r = nc_raw_fs_mkdir(path); return r == 0 ? nc_res_i64_str_ok(0) : nc_res_i64_str_err(\"fs_mkdir failed\"); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_fs_append", "static inline nc_res_i64_str nc_stdlib_fs_append(nc_str path, nc_str content) { int64_t n = nc_raw_fs_append(path, content); return n >= 0 ? nc_res_i64_str_ok(n) : nc_res_i64_str_err(\"fs_append failed\"); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_fs_rename", "static inline nc_res_i64_str nc_stdlib_fs_rename(nc_str from, nc_str to) { int64_t r = nc_raw_fs_rename(from, to); return r == 0 ? nc_res_i64_str_ok(0) : nc_res_i64_str_err(\"fs_rename failed\"); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_fs_sync", "static inline nc_res_i64_str nc_stdlib_fs_sync(nc_str path) { int64_t r = nc_raw_fs_sync(path); return r == 0 ? nc_res_i64_str_ok(0) : nc_res_i64_str_err(\"fs_sync failed\"); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_fs_write_atomic", "static inline nc_res_i64_str nc_stdlib_fs_write_atomic(nc_str path, nc_str content) { int64_t n = nc_raw_fs_write_atomic(path, content); return n >= 0 ? nc_res_i64_str_ok(n) : nc_res_i64_str_err(\"fs_write_atomic failed\"); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_proc_status", "static inline nc_res_i64_str nc_stdlib_proc_status(nc_str cmd) { int64_t st = nc_raw_proc_status(cmd); return st >= 0 ? nc_res_i64_str_ok(st) : nc_res_i64_str_err(\"proc_status failed\"); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_http_serve_n", "static inline nc_res_i64_str nc_stdlib_http_serve_n(int64_t port, int64_t max_reqs, nc_str body) { int64_t n = nc_raw_http_serve_n(port, max_reqs, body); return n >= 0 ? nc_res_i64_str_ok(n) : nc_res_i64_str_err(\"http_serve_n failed\"); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_time_parse_utc", "static inline nc_res_i64_str nc_stdlib_time_parse_utc(nc_str s) { int64_t v = 0; return nc_raw_time_parse_utc(s, &v) ? nc_res_i64_str_ok(v) : nc_res_i64_str_err(\"invalid UTC timestamp\"); }\n"));
                }
            }
            Type::Vec(inner) => {
                let name = self.c_type(ty);
                let inner_c = self.c_type(inner);
                let opt_c = self.c_type(&Type::Opt(inner.clone()));
                let (e_inc, e_dec) = if self.is_managed_ty(inner) {
                    (format!("{}_inc", inner_c), format!("{}_dec", inner_c))
                } else {
                    ("NC_NOOP_RC".to_string(), "NC_NOOP_RC".to_string())
                };
                if self.type_graph.is_deep(ty) {
                    self.out.push_str(&format!(
                        "NC_DEFINE_VEC_REC({name}, {inner_c}, {opt_c}, {e_inc}, {inner_c}_release)\n"
                    ));
                } else {
                    self.out.push_str(&format!(
                        "NC_DEFINE_VEC({}, {}, {}, {}, {})\n",
                        name, inner_c, opt_c, e_inc, e_dec
                    ));
                }
                self.out
                    .push_str(&format!("NC_DEFINE_VEC_SORT_BY({name}, {inner_c})\n"));
                if inner.is_sortable() {
                    let less = match inner.as_ref() {
                        Type::Str => "NC_LESS_STR",
                        Type::F32 | Type::F64 => "NC_LESS_FLOAT",
                        _ => "NC_LESS_INT",
                    };
                    self.out
                        .push_str(&format!("NC_DEFINE_VEC_SORT({name}, {inner_c}, {less})\n"));
                }
                if name == "nc_vec_str" {
                    self.pending_stdlib_wrappers.push(("nc_stdlib_proc_exec",
                        "static inline int64_t nc_stdlib_proc_exec(nc_str exe, nc_vec_str args, nc_str cwd) { return nc_native_launch(exe, args ? args->data : NULL, args ? args->len : 0, cwd, false); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_proc_spawn",
                        "static inline int64_t nc_stdlib_proc_spawn(nc_str exe, nc_vec_str args) { return nc_native_launch(exe, args ? args->data : NULL, args ? args->len : 0, \"\", true); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_json_array_build", "static inline nc_str nc_stdlib_json_array_build(nc_vec_str items) { return nc_raw_json_array_build((const char* const*)(items ? items->data : NULL), items ? items->len : 0); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_csv_encode_row", "static inline nc_opt_str nc_stdlib_csv_encode_row(nc_vec_str items) { nc_str v = nc_raw_csv_encode_row((const char* const*)(items ? items->data : NULL), items ? items->len : 0); return v ? nc_opt_str_some(v) : nc_opt_str_none(); }\n"));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_str_split",
r#"static inline nc_vec_str nc_stdlib_str_split(nc_str s, nc_str sep) {
    nc_vec_str out = nc_vec_str_new();
    const char* p = s ? s : "";
    const char* d = sep ? sep : "";
    size_t dlen = strlen(d);
    if (dlen == 0) {
        size_t plen = strlen(p);
        char* buf = (char*)malloc(plen + 1);
        if (!buf) nc_oom();
        memcpy(buf, p, plen + 1);
        nc_str item = nc_str_own(buf);
        out = nc_vec_str_push(out, item);
        nc_str_dec(item);
        return out;
    }
    for (;;) {
        const char* hit = strstr(p, d);
        size_t slen = hit ? (size_t)(hit - p) : strlen(p);
        char* buf = (char*)malloc(slen + 1);
        if (!buf) nc_oom();
        if (slen > 0) memcpy(buf, p, slen);
        buf[slen] = '\0';
        nc_str item = nc_str_own(buf);
        out = nc_vec_str_push(out, item);
        nc_str_dec(item);
        if (!hit) break;
        p = hit + dlen;
    }
    return out;
}
"#
                    ));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_str_join",
r#"static inline nc_str nc_stdlib_str_join(nc_vec_str parts, nc_str sep) {
    int64_t n = parts ? parts->len : 0;
    const char* d = sep ? sep : "";
    size_t dlen = strlen(d);
    size_t total = 0;
    for (int64_t i = 0; i < n; i++) {
        if (i > 0) total += dlen;
        const char* item = parts->data[i] ? parts->data[i] : "";
        total += strlen(item);
    }
    char* buf = (char*)malloc(total + 1);
    if (!buf) nc_oom();
    size_t pos = 0;
    for (int64_t i = 0; i < n; i++) {
        if (i > 0 && dlen > 0) { memcpy(buf + pos, d, dlen); pos += dlen; }
        const char* item = parts->data[i] ? parts->data[i] : "";
        size_t ilen = strlen(item);
        if (ilen > 0) { memcpy(buf + pos, item, ilen); pos += ilen; }
    }
    buf[pos] = '\0';
    return nc_str_own(buf);
}
"#
                    ));

                    self.pending_stdlib_wrappers.push(("nc_stdlib_json_object_build", "static inline nc_str nc_stdlib_json_object_build(nc_vec_str keys, nc_vec_str vals) { int64_t n = keys ? keys->len : 0; if (vals && vals->len < n) n = vals->len; if (!keys || !vals) n = 0; return nc_raw_json_object_build((const char* const*)(keys ? keys->data : NULL), (const char* const*)(vals ? vals->data : NULL), n); }\n"));
                }
                if name == "nc_vec_f64" {
                    self.pending_stdlib_wrappers.push(("nc_stdlib_ai_embed",
                        "static inline nc_vec_f64 nc_stdlib_ai_embed(nc_str model, nc_str text) {\n\
                         \tnc_vec_f64 v = nc_vec_f64_new();\n\
                         \tif (!nc_policy_ai_model_allowed(model)) return v;\n\
                         \tuint8_t dig[32];\n\
                         \tconst char* t = text ? text : \"\";\n\
                         \tconst char* m = model ? model : \"\";\n\
                         \tnc_blake2b_256(dig, (const uint8_t*)t, strlen(t), (const uint8_t*)m, strlen(m));\n\
                         \tdouble raw[8];\n\
                         \tdouble norm2 = 0.0;\n\
                         \tfor (int i = 0; i < 8; i++) {\n\
                         \t\tuint32_t w = nc_load32_le(dig + (size_t)i * 4U);\n\
                         \t\traw[i] = ((double)w / 4294967295.0) * 2.0 - 1.0;\n\
                         \t\tnorm2 += raw[i] * raw[i];\n\
                         \t}\n\
                         \tdouble norm = nc_f64_sqrt_portable(norm2);\n\
                         \tif (norm == 0.0) norm = 1.0;\n\
                         \tfor (int i = 0; i < 8; i++) v = nc_vec_f64_push(v, raw[i] / norm);\n\
                         \treturn v;\n\
                         }\n\
"
                    ));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_ml_dot",
                        "                         static inline double nc_stdlib_ml_dot(nc_vec_f64 a, nc_vec_f64 b) {\n\
                         \tconst int64_t la = nc_vec_f64_len(a);\n\
                         \tconst int64_t lb = nc_vec_f64_len(b);\n\
                         \tif (la != lb) { fprintf(stderr, \"NC BOUNDS FAILURE: ml_dot vector length mismatch\\n\"); exit(102); }\n\
                         \tconst double* da = la > 0 ? a->data : NULL;\n\
                         \tconst double* db = la > 0 ? b->data : NULL;\n\
                         \tdouble sum = 0.0;\n\
                         \tfor (int64_t i = 0; i < la; i++) sum += da[i] * db[i];\n\
                         \treturn sum;\n\
                         }\n\
"
                    ));
                    self.pending_stdlib_wrappers.push(("nc_stdlib_ml_cosine_sim",
                        "                         static inline double nc_stdlib_ml_cosine_sim(nc_vec_f64 a, nc_vec_f64 b) {\n\
                         \tconst int64_t la = nc_vec_f64_len(a);\n\
                         \tconst int64_t lb = nc_vec_f64_len(b);\n\
                         \tif (la != lb) { fprintf(stderr, \"NC BOUNDS FAILURE: ml_cosine_sim vector length mismatch\\n\"); exit(102); }\n\
                         \tconst double* da = la > 0 ? a->data : NULL;\n\
                         \tconst double* db = la > 0 ? b->data : NULL;\n\
                         \tdouble d = 0.0, aa = 0.0, bb = 0.0;\n\
                         \tfor (int64_t i = 0; i < la; i++) {\n\
                         \t\tconst double ai = da[i];\n\
                         \t\tconst double bi = db[i];\n\
                         \t\td += ai * bi;\n\
                         \t\taa += ai * ai;\n\
                         \t\tbb += bi * bi;\n\
                         \t}\n\
                         \tconst double na = nc_f64_sqrt_portable(aa);\n\
                         \tconst double nb = nc_f64_sqrt_portable(bb);\n\
                         \tif (na == 0.0 || nb == 0.0) return 0.0;\n\
                         \treturn d / (na * nb);\n\
                         }\n"
                    ));
                }
            }
            Type::Untrusted(inner) => {
                let name = self.c_type(ty);
                let ic = self.c_type(inner);
                self.out.push_str(&format!(
                    "typedef struct {{ {ic} value; }} {name};\n"
                ));
                self.emit_wrapper_rc(&name, inner);
            }
            Type::Canary(inner) => {
                let name = self.c_type(ty);
                let ic = self.c_type(inner);
                self.out.push_str(&format!(
                    "typedef struct {{ {ic} value; }} {name};\n"
                ));
                self.emit_wrapper_rc(&name, inner);
            }
            Type::Uncertain(inner) => {
                let name = self.c_type(ty);
                let ic = self.c_type(inner);
                self.out.push_str(&format!(
                    "typedef struct {{ {ic} value; double confidence; }} {name};\n"
                ));
                self.emit_wrapper_rc(&name, inner);
            }
            Type::Fn(params, ret, _) => {
                let name = self.c_type(ty);
                let rc = self.c_type(ret);
                let mut ps: Vec<String> = vec!["void*".to_string()];
                ps.extend(params.iter().map(|p| self.c_type(p)));
                let pstr = ps.join(", ");
                self.out.push_str(&format!(
                    "typedef struct {{ {rc} (*fn)({pstr}); void* env; }} {name};\n                     static inline {name} {name}_inc({name} c) {{ nc_closure_env_inc(c.env); return c; }}\n                     static inline void {name}_dec({name} c) {{ nc_closure_env_dec(c.env); }}\n"
                ));
            }
            Type::DynTrait(_) => {}
            Type::Secret(inner) => {
                let name = self.c_type(ty);
                let ic = self.c_type(inner);
                let eq_body = match inner.as_ref() {
                    Type::Str => "return nc_ct_eq_str(a.value, b.value);".to_string(),
                    _ => "return nc_ct_eq_mem(&a.value, &b.value, sizeof(a.value));".to_string(),
                };
                self.out.push_str(&format!(
                    "typedef struct {{ {ic} value; }} {name};\n\
                     static inline bool {name}_eq({name} a, {name} b) {{\n\
                         {eq_body}\n\
                     }}\n"
                ));
                self.emit_wrapper_rc(&name, inner);
            }
            Type::Chan(inner) => {
                let name = self.c_type(ty);
                let inner_c = self.c_type(inner);
                let opt_c = self.c_type(&Type::Opt(inner.clone()));
                let (e_inc, e_dec) = if self.is_managed_ty(inner) {
                    (format!("{}_inc", inner_c), format!("{}_dec", inner_c))
                } else {
                    ("NC_NOOP_RC".to_string(), "NC_NOOP_RC".to_string())
                };
                self.out.push_str(&format!(
                    "NC_DEFINE_CHAN_EX({}, {}, {}, {}, {})\n",
                    name, inner_c, opt_c, e_inc, e_dec
                ));
            }
            Type::Bytes(n) => {
                let name = self.c_type(ty);
                self.out.push_str(&format!(
                    "typedef struct {{ uint8_t data[{n}]; }} {name};\n\
                     static inline uint8_t {name}_at({name} value, int64_t index) {{\n\
                         return nc_bytes_at(value.data, {n}, index);\n\
                     }}\n\
                     static inline bool {name}_eq({name} a, {name} b) {{\n\
                         return nc_bytes_eq(a.data, b.data, {n});\n\
                     }}\n"
                ));
            }
            Type::Tensor(elem, dims) => {
                let name = self.c_type(ty);
                let ec = self.c_type(elem);
                let total: usize = dims.iter().product();
                self.out.push_str(&format!(
                    "typedef struct {{ {ec} data[{total}]; }} {name};\n"
                ));
            }
            Type::Map(k, v) => {
                let name = self.c_type(ty);
                let kc = self.c_type(k);
                let vc = self.c_type(v);
                let opt_c = self.c_type(&Type::Opt(v.clone()));
                let eq_fn = match k.as_ref() {
                    Type::I64 => "nc_eq_i64",
                    Type::Bool => "nc_eq_bool",
                    Type::Str => "nc_eq_str",
                    _ => "nc_eq_i64",
                };
                let (k_inc, k_dec) = if self.is_managed_ty(k) {
                    (format!("{}_inc", kc), format!("{}_dec", kc))
                } else {
                    ("NC_NOOP_RC".to_string(), "NC_NOOP_RC".to_string())
                };
                let (v_inc, v_dec) = if self.is_managed_ty(v) {
                    (format!("{}_inc", vc), format!("{}_dec", vc))
                } else {
                    ("NC_NOOP_RC".to_string(), "NC_NOOP_RC".to_string())
                };
                if self.type_graph.is_deep(ty) {
                    self.out.push_str(&format!(
                        "NC_DEFINE_MAP_REC({name}, {kc}, {vc}, {opt_c}, {eq_fn}, {k_inc}, {k_dec}, {v_inc}, {v_dec}, {vc}_release)\n"
                    ));
                } else if matches!((k.as_ref(), v.as_ref()), (Type::I64, Type::I64)) {
                    self.out.push_str(&format!(
                        "NC_DEFINE_I64_FLAT_MAP({name}, {vc}, {opt_c}, {v_inc}, {v_dec})\n"
                    ));
                } else {
                    self.out.push_str(&format!(
                        "NC_DEFINE_MAP({}, {}, {}, {}, {}, {}, {}, {}, {})\n",
                        name, kc, vc, opt_c, eq_fn, k_inc, k_dec, v_inc, v_dec
                    ));
                }
                if matches!(k.as_ref(), Type::Str) {
                    self.out.push_str(&format!(
                        "NC_DEFINE_STR_MAP_FAST_OPS({name}, {vc}, {opt_c}, {v_inc}, {v_dec})\n"
                    ));
                }
            }
            _ => {}
        }
    }

    fn emit_tensor_helpers(&mut self, ty: &Type) {
        let Type::Tensor(elem, dims) = ty else { return };
        let name = self.c_type(ty);
        let ec = self.c_type(elem);
        let total: usize = dims.iter().product();
        let rank = dims.len();
        let mut idx_params = String::new();
        let mut bounds = String::new();
        let mut arg_list = String::new();
        for i in 0..rank {
            idx_params.push_str(&format!(", int64_t i{i}"));
            bounds.push_str(&format!(
                "if (i{i} < 0 || i{i} >= {d}) nc_tensor_bounds_fail(\"{name}\", i{i}, {d}); ",
                d = dims[i]
            ));
            arg_list.push_str(&format!(", i{i}"));
        }
        let mut offset = "i0".to_string();
        for j in 1..rank {
            offset = format!("({offset} * {d} + i{j})", d = dims[j]);
        }
        let shape_chk = if rank == 1 {
            format!("if (i0 < 0 || i0 >= {total}) nc_tensor_bounds_fail(\"{name}\", i0, {total});")
        } else {
            bounds.clone()
        };
        self.out.push_str(&format!(
            "static inline {ec} {name}_at({name} t{idx_params}) {{ {shape_chk} return t.data[{offset}]; }}\n\
             static inline void {name}_set({name}* t{idx_params}, {ec} v) {{ {shape_chk} t->data[{offset}] = v; }}\n\
             static inline {name} {name}_zeros(void) {{ {name} r; memset(&r, 0, sizeof(r)); return r; }}\n\
             static inline {name} {name}_fill({ec} v) {{ {name} r; for (int64_t i = 0; i < {total}; i++) r.data[i] = v; return r; }}\n\
             static inline {name} {name}_add({name} a, {name} b) {{ {name} r; for (int64_t i = 0; i < {total}; i++) r.data[i] = a.data[i] + b.data[i]; return r; }}\n\
             static inline {name} {name}_sub({name} a, {name} b) {{ {name} r; for (int64_t i = 0; i < {total}; i++) r.data[i] = a.data[i] - b.data[i]; return r; }}\n\
             static inline {name} {name}_scale({name} a, {ec} s) {{ {name} r; for (int64_t i = 0; i < {total}; i++) r.data[i] = a.data[i] * s; return r; }}\n\
             static inline {name} {name}_relu({name} a) {{ {name} r; for (int64_t i = 0; i < {total}; i++) r.data[i] = a.data[i] > 0 ? a.data[i] : 0; return r; }}\n\
             static inline {ec} {name}_sum({name} a) {{ {ec} s = 0; for (int64_t i = 0; i < {total}; i++) s += a.data[i]; return s; }}\n\
             static inline {name} {name}_from_vec(nc_vec_{el} v) {{ {name} r; if (!v || v->len != {total}) nc_tensor_shape_fail(\"{name}\", {total}, v ? v->len : 0); for (int64_t i = 0; i < {total}; i++) r.data[i] = v->data[i]; return r; }}\n\
             static inline nc_vec_{el} {name}_to_vec({name} a) {{ nc_vec_{el} out = nc_vec_{el}_new(); for (int64_t i = 0; i < {total}; i++) out = nc_vec_{el}_push(out, a.data[i]); return out; }}\n",
            el = elem.c_mangled(),
        ));
    }

    fn emit_shared_prefix(&mut self) -> std::collections::BTreeSet<String> {
        let (prim_generics, compound_generics) = self.collect_types();

        // 1. Primitive opt/res/vec templates
        for t in &prim_generics {
            self.emit_generic_def(t);
        }
        // Tensor helper ops are emitted after all typedefs (including vec[E]) exist.
        for t in &prim_generics {
            if matches!(t, Type::Tensor(_, _)) {
                self.emit_tensor_helpers(t);
            }
        }
        if !prim_generics.is_empty() {
            self.out.push('\n');
        }

        // 1b. Handles of vec/map over recursive types. A type that holds one needs
        // only the pointer, which is what lets a type refer to itself.
        for t in &compound_generics {
            let kind = match t {
                Type::Vec(_) => "VEC",
                Type::Map(_, _) => "MAP",
                _ => continue,
            };
            if self.type_graph.is_deep(t) {
                let name = self.c_type(t);
                self.out
                    .push_str(&format!("NC_DECLARE_{kind}_HANDLE({name})\n"));
            }
        }

        // 1c. Boxes, which likewise only need their handle until the types are complete.
        for t in &self.boxed_slot_types() {
            self.out.push_str(&format!(
                "NC_DECLARE_BOX(nc_box_{})\n",
                t.c_mangled()
            ));
        }

        // 2. User structs (defer structs with Fn fields referencing user types until 3c)
        for s in self.pqc_structs {
            self.out.push_str("typedef struct {\n");
            for f in &s.fields {
                self.out
                    .push_str(&format!("    {} {};\n", self.c_type(&f.ty), f.name));
            }
            self.out
                .push_str(&format!("}} nc_struct_{};\n", s.name));
            if self.named_has_rc(&s.name) {
                let ct = format!("nc_struct_{}", s.name);
                self.out.push_str(&format!(
                    "static inline {} {}_inc({} s);\nstatic inline void {}_dec({} s);\n",
                    ct, ct, ct, ct, ct
                ));
            }
            self.out.push('\n');
        }
        // Collect user structs (deferring structs with Fn fields referencing user types until 3c)
        // and user tagged enums, then emit them in deterministic topological order so both
        // struct-with-enum-field and enum-with-struct-payload (and nested struct/enum deps)
        // compile cleanly in C99.
        #[derive(Clone, Copy)]
        enum TypeDeclItem {
            Struct(usize),
            Enum(usize),
            Compound(usize),
        }

        fn is_deferred_ty(cg: &CGen, ty: &Type, deferred_names: &HashSet<&str>) -> bool {
            // A type that only holds the handle of a recursive vec/map does not have
            // to wait for the element type, whose handle is declared early.
            let inner = |i: &Type| {
                !(matches!(i, Type::Vec(_) | Type::Map(_, _)) && cg.type_graph.is_deep(i))
                    && is_deferred_ty(cg, i, deferred_names)
            };
            match ty {
                Type::Named(n) => deferred_names.contains(n.as_str()),
                Type::GenericInst(_, _) => deferred_names.contains(ty.c_mangled().as_str()),
                Type::Fn(_, _, _) => CGen::uses_user_type(ty),
                Type::DynTrait(_) => true,
                Type::Opt(i)
                | Type::Vec(i)
                | Type::Iter(i)
                | Type::Chan(i)
                | Type::Task(i)
                | Type::Secret(i)
                | Type::Untrusted(i)
                | Type::Canary(i)
                | Type::Uncertain(i) => inner(i),
                Type::Res(a, b) | Type::Map(a, b) => inner(a) || inner(b),
                _ => false,
            }
        }

        fn collect_direct_c_deps(cg: &CGen, ty: &Type, out: &mut Vec<String>) {
            match ty {
                Type::Named(_) | Type::GenericInst(_, _) => out.push(cg.c_type(ty)),
                Type::Secret(inner)
                | Type::Untrusted(inner)
                | Type::Canary(inner)
                | Type::Uncertain(inner) => collect_direct_c_deps(cg, inner, out),
                Type::Vec(_) | Type::Map(_, _) if cg.type_graph.is_deep(ty) => {}
                Type::Vec(_) | Type::Chan(_) | Type::Opt(_) | Type::Res(_, _) | Type::Map(_, _)
                    if CGen::uses_user_type(ty) =>
                {
                    out.push(cg.c_type(ty));
                }
                _ => {}
            }
        }

        let mut deferred_structs = Vec::new();
        let mut deferred_names: HashSet<&str> = HashSet::new();
        let mut type_items: Vec<TypeDeclItem> = Vec::new();
        let mut type_name_to_idx: HashMap<String, usize> = HashMap::new();
        for (s_idx, s) in self.module.structs.iter().enumerate() {
            if s.fields
                .iter()
                .any(|f| matches!(f.ty, Type::Fn(_, _, _)) && Self::uses_user_type(&f.ty))
            {
                deferred_names.insert(s.name.as_str());
                deferred_structs.push(s);
                continue;
            }
            let idx = type_items.len();
            type_name_to_idx
                .entry(format!("nc_struct_{}", s.name))
                .or_insert(idx);
            type_items.push(TypeDeclItem::Struct(s_idx));
        }
        for (e_idx, e) in self.module.enums.iter().enumerate() {
            let idx = type_items.len();
            type_name_to_idx
                .entry(format!("nc_enum_{}", e.name))
                .or_insert(idx);
            type_items.push(TypeDeclItem::Enum(e_idx));
        }

        // Schedule non-Fn compound generics (e.g. vec[T], opt[T], res[O,E], map[K,V])
        // inside the topological sort unless they reference a compound Fn typedef or a
        // deferred struct, so structs with `vec[T]` fields always see `nc_vec_T`
        // (and its element/opt prerequisites) declared before them.
        let mut deferred_compound_indices: Vec<usize> = Vec::new();
        for (c_idx, t) in compound_generics.iter().enumerate() {
            if matches!(t, Type::Fn(_, _, _)) {
                continue;
            }
            if is_deferred_ty(self, t, &deferred_names) {
                deferred_compound_indices.push(c_idx);
                continue;
            }
            let idx = type_items.len();
            type_name_to_idx.entry(self.c_type(t)).or_insert(idx);
            type_items.push(TypeDeclItem::Compound(c_idx));
        }

        let deps: Vec<Vec<usize>> = type_items
            .iter()
            .map(|&item| {
                let mut raw = Vec::new();
                match item {
                    TypeDeclItem::Struct(s_idx) => {
                        let s = &self.module.structs[s_idx];
                        for f in &s.fields {
                            if !self.type_graph.is_boxed(&s.name, true, &f.ty) {
                                collect_direct_c_deps(self, &f.ty, &mut raw);
                            }
                        }
                    }
                    TypeDeclItem::Enum(e_idx) => {
                        let e = &self.module.enums[e_idx];
                        for v in &e.variants {
                            if let Some(pty) = &v.payload {
                                if !self.type_graph.is_boxed(&e.name, false, pty) {
                                    collect_direct_c_deps(self, pty, &mut raw);
                                }
                            }
                        }
                    }
                    TypeDeclItem::Compound(c_idx) => match &compound_generics[c_idx] {
                        Type::Vec(inner) | Type::Chan(inner) => {
                            collect_direct_c_deps(self, inner, &mut raw);
                            let opt_ty = Type::Opt(inner.clone());
                            collect_direct_c_deps(self, &opt_ty, &mut raw);
                        }
                        Type::Opt(inner) => {
                            collect_direct_c_deps(self, inner, &mut raw);
                        }
                        Type::Res(ok, err) => {
                            collect_direct_c_deps(self, ok, &mut raw);
                            collect_direct_c_deps(self, err, &mut raw);
                        }
                        Type::Map(k, v) => {
                            collect_direct_c_deps(self, k, &mut raw);
                            collect_direct_c_deps(self, v, &mut raw);
                            let opt_v = Type::Opt(v.clone());
                            collect_direct_c_deps(self, &opt_v, &mut raw);
                        }
                        Type::Secret(inner)
                        | Type::Untrusted(inner)
                        | Type::Canary(inner)
                        | Type::Uncertain(inner) => {
                            collect_direct_c_deps(self, inner, &mut raw);
                        }
                        _ => {}
                    },
                }
                let mut indices = Vec::new();
                for name in raw {
                    if let Some(&dep_idx) = type_name_to_idx.get(&name) {
                        if !indices.contains(&dep_idx) {
                            indices.push(dep_idx);
                        }
                    }
                }
                indices
            })
            .collect();

        // Deterministic 3-color DFS post-order topological sort (preserves declaration order
        // when acyclic and breaks cycles gracefully with a diagnostic comment).
        fn toposort_visit(
            u: usize,
            deps: &[Vec<usize>],
            state: &mut [u8],
            order: &mut Vec<usize>,
            cycles: &mut Vec<(usize, usize)>,
        ) {
            state[u] = 1; // visiting
            for &v in &deps[u] {
                if state[v] == 0 {
                    toposort_visit(v, deps, state, order, cycles);
                } else if state[v] == 1 {
                    // Mutual recursion by value cannot be represented in C99 without indirection.
                    cycles.push((u, v));
                }
            }
            state[u] = 2; // visited
            order.push(u);
        }

        let mut state = vec![0u8; type_items.len()];
        let mut emit_order = Vec::with_capacity(type_items.len());
        let mut cycles = Vec::new();
        for i in 0..type_items.len() {
            if state[i] == 0 {
                toposort_visit(i, &deps, &mut state, &mut emit_order, &mut cycles);
            }
        }
        if !cycles.is_empty() {
            self.out.push_str(
                "/* warning: cyclic by-value type dependency detected; C99 requires indirection */\n",
            );
        }

        // 2b. Opaque C FFI handle forward declarations
        for ot in &self.module.opaque_types {
            self.out.push_str(&format!(
                "typedef struct nc_opaque_{} nc_opaque_{};\n",
                ot.name, ot.name
            ));
        }
        if !self.module.opaque_types.is_empty() {
            self.out.push('\n');
        }

        // 3. User structs, tagged enums, and non-deferred compound templates in topological order
        for idx in emit_order {
            match type_items[idx] {
                TypeDeclItem::Struct(s_idx) => {
                    let s = &self.module.structs[s_idx];
                    self.out.push_str("typedef struct {\n");
                    let order = if self.hardened && !s.is_repr_c {
                        mtd_shuffled_indices(s.fields.len(), self.mtd_seed, &s.name)
                    } else {
                        (0..s.fields.len()).collect()
                    };
                    for &fidx in &order {
                        let f = &s.fields[fidx];
                        let ct = self.slot_ctype(&s.name, true, &f.ty);
                        self.out.push_str(&format!("    {} {};\n", ct, f.name));
                    }
                    self.out
                        .push_str(&format!("}} nc_struct_{};\n", s.name));
                    if self.named_has_rc(&s.name) {
                        let ct = format!("nc_struct_{}", s.name);
                        self.out.push_str(&format!(
                            "static inline {} {}_inc({} s);\nstatic inline void {}_dec({} s);\n",
                            ct, ct, ct, ct, ct
                        ));
                        if self.type_graph.is_deep(&Type::Named(s.name.clone())) {
                            self.emit_release_decl(&ct);
                        }
                    }
                    self.out.push('\n');
                }
                TypeDeclItem::Enum(e_idx) => {
                    let e = &self.module.enums[e_idx];
                    let mut has_payload = false;
                    let tag_order = if self.hardened {
                        mtd_shuffled_indices(e.variants.len(), self.mtd_seed, &e.name)
                    } else {
                        (0..e.variants.len()).collect()
                    };
                    for (tag_num, &vidx) in tag_order.iter().enumerate() {
                        let v = &e.variants[vidx];
                        self.out.push_str(&format!(
                            "#define NC_TAG_{}_{} {}\n",
                            e.name, v.name, tag_num
                        ));
                        if v.payload.is_some() {
                            has_payload = true;
                        }
                    }
                    self.out.push_str("typedef struct {\n    int tag;\n");
                    if has_payload {
                        self.out.push_str("    union {\n");
                        for &vidx in &tag_order {
                            let v = &e.variants[vidx];
                            if let Some(pty) = &v.payload {
                                let ct = self.slot_ctype(&e.name, false, pty);
                                self.out
                                    .push_str(&format!("        {} {};\n", ct, v.name));
                            }
                        }
                        self.out.push_str("    } data;\n");
                    }
                    self.out.push_str(&format!("}} nc_enum_{};\n", e.name));
                    if self.named_has_rc(&e.name) {
                        let ct = format!("nc_enum_{}", e.name);
                        self.out.push_str(&format!(
                            "static inline {ct} {ct}_inc({ct} e);\nstatic inline void {ct}_dec({ct} e);\n"
                        ));
                        if self.type_graph.is_deep(&Type::Named(e.name.clone())) {
                            self.emit_release_decl(&ct);
                        }
                    }
                    self.out.push('\n');
                }
                TypeDeclItem::Compound(c_idx) => {
                    self.emit_generic_def(&compound_generics[c_idx]);
                }
            }
        }

        // 3b. Compound Type::Fn typedefs (referencing user structs/enums)
        for t in &compound_generics {
            if matches!(t, Type::Fn(_, _, _)) {
                self.emit_generic_def(t);
            }
        }

        // 3c. Deferred user structs referencing compound Type::Fn typedefs
        for s in deferred_structs {
            self.out.push_str("typedef struct {\n");
            let order = if self.hardened {
                mtd_shuffled_indices(s.fields.len(), self.mtd_seed, &s.name)
            } else {
                (0..s.fields.len()).collect()
            };
            for &idx in &order {
                let f = &s.fields[idx];
                let ct = self.slot_ctype(&s.name, true, &f.ty);
                self.out.push_str(&format!("    {} {};\n", ct, f.name));
            }
            self.out
                .push_str(&format!("}} nc_struct_{};\n", s.name));
            if self.named_has_rc(&s.name) {
                let ct = format!("nc_struct_{}", s.name);
                self.out.push_str(&format!(
                    "static inline {} {}_inc({} s);\nstatic inline void {}_dec({} s);\n",
                    ct, ct, ct, ct, ct
                ));
                if self.type_graph.is_deep(&Type::Named(s.name.clone())) {
                    self.emit_release_decl(&ct);
                }
            }
            self.out.push('\n');
        }

        // 3d. Dynamic trait vtable & fat-pointer typedefs (before deferred vec[dyn Trait])
        let mut used_dyn_traits: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let mut scan_dyn_ty = |t: &Type| {
            fn walk(ty: &Type, out: &mut std::collections::BTreeSet<String>) {
                match ty {
                    Type::DynTrait(n) => { out.insert(n.clone()); }
                    Type::Opt(i) | Type::Vec(i) | Type::Chan(i) | Type::Task(i)
                    | Type::Secret(i) | Type::Untrusted(i) | Type::Canary(i)
                    | Type::Uncertain(i) | Type::Tensor(i, _) => walk(i, out),
                    Type::Res(a, b) | Type::Map(a, b) => { walk(a, out); walk(b, out); }
                    Type::GenericInst(_, args) => { for a in args { walk(a, out); } }
                    Type::Fn(ps, r, _) => { for p in ps { walk(p, out); } walk(r, out); }
                    _ => {}
                }
            }
            walk(t, &mut used_dyn_traits);
        };
        for s in &self.module.structs {
            for fld in &s.fields { scan_dyn_ty(&fld.ty); }
        }
        for e in &self.module.enums {
            for v in &e.variants {
                if let Some(ref p) = v.payload { scan_dyn_ty(p); }
            }
        }
        for f in &self.module.functions {
            for p in &f.params { scan_dyn_ty(&p.ty); }
            scan_dyn_ty(&f.ret_ty);
        }
        for im in &self.module.impls {
            for m in &im.methods {
                for p in &m.params { scan_dyn_ty(&p.ty); }
                scan_dyn_ty(&m.ret_ty);
            }
        }
        for t in self.type_info.let_types.values() { scan_dyn_ty(t); }
        for t in self.type_info.expr_types.values() { scan_dyn_ty(t); }
        for tr_name in &used_dyn_traits {
            if let Some(tr) = self.module.traits.iter().find(|t| &t.name == tr_name) {
                self.out.push_str(&format!("typedef struct {{\n    void (*rc_inc)(void*);\n    void (*rc_dec)(void*);\n"));
                for m in &tr.methods {
                    let rc = self.c_type(&m.ret_ty);
                    let mut ps = vec!["void*".to_string()];
                    for p in m.params.iter().skip(1) {
                        ps.push(self.c_type(&p.ty));
                    }
                    self.out.push_str(&format!("    {} (*{})({});\n", rc, m.name, ps.join(", ")));
                }
                self.out.push_str(&format!("}} NomancryVTable_{tr_name};\n"));
                self.out.push_str(&format!(
                    "typedef struct {{\n    void* data;\n    const NomancryVTable_{tr_name}* vtable;\n}} NomancryDyn_{tr_name};\n\
                     static inline NomancryDyn_{tr_name} NomancryDyn_{tr_name}_inc(NomancryDyn_{tr_name} d) {{\n\
                         if (d.vtable && d.vtable->rc_inc && d.data) d.vtable->rc_inc(d.data);\n\
                         return d;\n\
                     }}\n\
                     static inline void NomancryDyn_{tr_name}_dec(NomancryDyn_{tr_name} d) {{\n\
                         if (d.vtable && d.vtable->rc_dec && d.data) d.vtable->rc_dec(d.data);\n\
                     }}\n\n"
                ));
            }
        }

        // 4. Deferred compound opt/res/vec/map templates (referencing deferred structs or compound Fn)
        for c_idx in &deferred_compound_indices {
            self.emit_generic_def(&compound_generics[*c_idx]);
        }
        if !compound_generics.is_empty() {
            self.out.push('\n');
        }

        // 4a. Box cells, now that every type they hold is complete.
        for t in &self.boxed_slot_types() {
            let inner = self.c_type(t);
            let empty = if matches!(t, Type::Opt(_)) {
                "NC_BOX_IS_NONE"
            } else {
                "NC_BOX_ALWAYS"
            };
            self.out.push_str(&format!(
                "NC_DEFINE_BOX(nc_box_{}, {inner}, {inner}_release, {empty})\n",
                t.c_mangled()
            ));
        }

        // 4b-1. Opt-in Perceus RC helper bodies for opt[T]/res[T, E] with managed
        // payloads. Emitted before the struct RC helpers so a struct containing
        // opt[T] can call opt[T]_inc/dec.
        if !self.pending_opt_res_rc_defs.is_empty() {
            for def in self.pending_opt_res_rc_defs.drain(..) {
                self.out.push_str(&def);
            }
            self.out.push('\n');
        }

        // 4b-2. Mockable capability handler slots & trampolines
        if !self.mocked_ops.is_empty() {
            self.emit_mock_defs();
        }

        // 4b. Perceus RC helpers for structs containing str or RC fields
        let rc_structs: Vec<&StructDecl> = self
            .pqc_structs
            .iter()
            .chain(&self.module.structs)
            .filter(|s| self.named_has_rc(&s.name))
            .collect();
        for s in &rc_structs {
            let ct = format!("nc_struct_{}", s.name);
            self.out.push_str(&format!(
                "static inline {} {}_inc({} s);\nstatic inline void {}_dec({} s);\n",
                ct, ct, ct, ct, ct
            ));
        }
        for s in &rc_structs {
            let ct = format!("nc_struct_{}", s.name);
            self.out
                .push_str(&format!("static inline {} {}_inc({} s) {{\n", ct, ct, ct));
            for field in &s.fields {
                if self.ty_needs_rc(&field.ty) {
                    let fct = self.slot_ctype(&s.name, true, &field.ty);
                    self.out
                        .push_str(&format!("    {}_inc(s.{});\n", fct, field.name));
                }
            }
            self.out.push_str("    return s;\n}\n");
            self.out
                .push_str(&format!("static inline void {}_dec({} s) {{\n", ct, ct));
            for field in &s.fields {
                if self.ty_needs_rc(&field.ty) {
                    let fct = self.slot_ctype(&s.name, true, &field.ty);
                    self.out
                        .push_str(&format!("    {}_dec(s.{});\n", fct, field.name));
                }
            }
            self.out.push_str("}\n");
            if self.type_graph.is_deep(&Type::Named(s.name.clone())) {
                self.out.push_str(&format!(
                    "static inline void {ct}_release({ct} s, nc_drop_node** list) {{\n"
                ));
                for field in &s.fields {
                    let slot = format!("s.{}", field.name);
                    if let Some(stmt) = self.release_slot(&s.name, true, &field.ty, &slot) {
                        self.out.push_str(&format!("    {stmt}\n"));
                    }
                }
                self.out.push_str("}\n");
            }
        }
        if !rc_structs.is_empty() {
            self.out.push('\n');
        }
        let rc_enums: Vec<&EnumDecl> = self
            .module
            .enums
            .iter()
            .filter(|e| self.named_has_rc(&e.name))
            .collect();
        for e in &rc_enums {
            let ct = format!("nc_enum_{}", e.name);
            for (op, ret, tail) in [("inc", ct.as_str(), "    return e;\n"), ("dec", "void", "")] {
                self.out.push_str(&format!(
                    "static inline {ret} {ct}_{op}({ct} e) {{\n    switch (e.tag) {{\n"
                ));
                for v in &e.variants {
                    if let Some(ty) = v.payload.as_ref().filter(|ty| self.ty_needs_rc(ty)) {
                        self.out.push_str(&format!(
                            "    case NC_TAG_{}_{}: {}_{op}(e.data.{}); break;\n",
                            e.name,
                            v.name,
                            self.slot_ctype(&e.name, false, ty),
                            v.name
                        ));
                    }
                }
                self.out.push_str(&format!("    default: break;\n    }}\n{tail}}}\n"));
            }
            if self.type_graph.is_deep(&Type::Named(e.name.clone())) {
                self.out.push_str(&format!(
                    "static inline void {ct}_release({ct} e, nc_drop_node** list) {{\n    switch (e.tag) {{\n"
                ));
                for v in &e.variants {
                    let value = format!("e.data.{}", v.name);
                    if let Some(stmt) = v
                        .payload
                        .as_ref()
                        .and_then(|ty| self.release_slot(&e.name, false, ty, &value))
                    {
                        self.out.push_str(&format!(
                            "    case NC_TAG_{}_{}: {stmt} break;\n",
                            e.name, v.name
                        ));
                    }
                }
                self.out.push_str("    default: break;\n    }\n}\n");
            }
        }

        // 4c. #[derive(Json)] / @derive(Json) serializers and depth-bounded decoders
        self.emit_json_derives();
        self.emit_eq_clone_debug_derives();
        self.emit_default_hash_ord_derives();
        self.emit_openapi_and_validate_derives();
        self.emit_validated_type_helpers();

        used_dyn_traits
    }

    fn emit_one_fn_def(&mut self, f: &FnDecl, linkage_prefix: &str) {
        self.rc_scopes.clear();
        self.rc_scopes.push(Vec::new());
        self.zeroize_scopes.clear();
        self.defer_scopes.clear();
        self.loop_rc_depths.clear();
        self.hoisted_str_lens.clear();
        self.loop_strbufs.clear();
        self.ephemeral_stack_keys.clear(); self.active_map_slot_hint = None;
        self.eligible_stack_key_lets.clear();
        self.eligible_borrowed_uwo_lets.clear();
        self.fn_locals.clear();
        self.zeroize_scopes.push(Vec::new());
        self.defer_scopes.push(Vec::new());
        self.track_secret_parameters(&f.params);

        self.line_emitter.reset_function();
        if f.span.line > 0 {
            self.emit_line_directive(f.span);
        }
        if f.name == "main" {
            self.fn_has_frame = true;
            self.out.push_str(&format!(
                "int main(int argc, char** argv) {{\n  nc_init_args(argc, argv);\n  nc_frame_push(\"main\", \"{}.nc\", {});\n",
                c_escape(&self.module.name),
                f.span.line
            ));
            if self.os_sandbox.is_active() {
                let strict_int = if self.os_sandbox.mode == OsSandboxMode::Strict { 1 } else { 0 };
                let mut mask_parts: Vec<&'static str> = Vec::new();
                for cap in &f.uses {
                    match cap.as_str() {
                        "FS" => {
                            mask_parts.push("NC_SANDBOX_ALLOW_FS_READ");
                            mask_parts.push("NC_SANDBOX_ALLOW_FS_WRITE");
                        }
                        "FS.Read" => mask_parts.push("NC_SANDBOX_ALLOW_FS_READ"),
                        "FS.Write" => mask_parts.push("NC_SANDBOX_ALLOW_FS_WRITE"),
                        c if c == "Net" || c.starts_with("Net.") => {
                            mask_parts.push("NC_SANDBOX_ALLOW_NET");
                        }
                        c if c == "Proc" || c.starts_with("Proc.") => {
                            mask_parts.push("NC_SANDBOX_ALLOW_PROC");
                        }
                        _ => {}
                    }
                }
                mask_parts.sort_unstable();
                mask_parts.dedup();
                let mask_expr = if mask_parts.is_empty() {
                    "NC_SANDBOX_ALLOW_NONE".to_string()
                } else {
                    mask_parts.join(" | ")
                };
                self.out.push_str("  {\n");
                let (ro_arg, ro_len) = if self.os_sandbox.ro_paths.is_empty() {
                    ("(const char* const*)NULL".to_string(), 0usize)
                } else {
                    let elems: Vec<String> = self
                        .os_sandbox
                        .ro_paths
                        .iter()
                        .map(|p| format!("\"{}\"", c_escape(p)))
                        .collect();
                    self.out.push_str(&format!(
                        "    const char* nc_sb_ro[] = {{ {} }};\n",
                        elems.join(", ")
                    ));
                    ("nc_sb_ro".to_string(), elems.len())
                };
                let (rw_arg, rw_len) = if self.os_sandbox.rw_paths.is_empty() {
                    ("(const char* const*)NULL".to_string(), 0usize)
                } else {
                    let elems: Vec<String> = self
                        .os_sandbox
                        .rw_paths
                        .iter()
                        .map(|p| format!("\"{}\"", c_escape(p)))
                        .collect();
                    self.out.push_str(&format!(
                        "    const char* nc_sb_rw[] = {{ {} }};\n",
                        elems.join(", ")
                    ));
                    ("nc_sb_rw".to_string(), elems.len())
                };
                self.out.push_str(&format!(
                    "    int nc_sb_rc = nc_sandbox_apply({mask_expr}, {ro_arg}, (size_t){ro_len}u, {rw_arg}, (size_t){rw_len}u, {strict_int});\n    if (nc_sb_rc != NC_SANDBOX_OK && {strict_int}) {{\n      fprintf(stderr, \"nc: os sandbox failed (rc=%d)\\n\", nc_sb_rc);\n      return 126;\n    }}\n  }}\n"
                ));
            }
        } else {
            let mut fast_fib_guard: Option<(String, String)> = None;
            if let Some(n_var) = Self::is_pure_fib_recursion(f) {
                let fast_name = format!("__nc_fast_{}", f.name);
                self.out.push_str(&format!(
                    "static int64_t {fast_name}(int64_t {n_var}) {{\n\
                     \x20   if ({n_var} < ((int64_t)2LL)) return {n_var};\n\
                     \x20   return (int64_t)((uint64_t){fast_name}({n_var} - ((int64_t)1LL)) + (uint64_t){fast_name}({n_var} - ((int64_t)2LL)));\n\
                     }}\n"
                ));
                fast_fib_guard = Some((n_var, fast_name));
            }
            self.fn_has_frame = self.fn_needs_frame(f);
            let sig = self.fn_sig_c(f);
            if !linkage_prefix.is_empty() {
                self.out.push_str(linkage_prefix);
            }
            self.out.push_str(&sig);
            if self.fn_has_frame {
                self.out.push_str(&format!(
                    " {{\n    nc_frame_push(\"{}\", \"{}.nc\", {});\n",
                    c_escape(&f.name),
                    c_escape(&self.module.name),
                    f.span.line
                ));
            } else {
                self.out.push_str(" {\n");
            }
            if let Some((n_var, fast_name)) = fast_fib_guard {
                if self.fn_has_frame {
                    self.out.push_str(&format!(
                        "    if ({n_var} <= ((int64_t)92LL)) {{ int64_t __nc_ret = {fast_name}({n_var}); nc_frame_pop(); return __nc_ret; }}\n"
                    ));
                } else {
                    self.out.push_str(&format!(
                        "    if ({n_var} <= ((int64_t)92LL)) return {fast_name}({n_var});\n"
                    ));
                }
            }
        }

        self.emit_preconditions(f, &f.name);

        if let Some(n_var) = Self::is_pure_trial_div_prime(f) {
            let pop = if self.fn_has_frame { "nc_frame_pop(); " } else { "" };
            self.out.push_str(&format!(
                "    if ({n_var} < ((int64_t)2LL)) {{ {pop}return false; }}\n\
                 \x20   if ({n_var} == ((int64_t)2LL)) {{ {pop}return true; }}\n\
                 \x20   if (({n_var} & ((int64_t)1LL)) == ((int64_t)0LL)) {{ {pop}return false; }}\n\
                 \x20   if ({n_var} <= ((int64_t)4294967295LL)) {{\n\
                 \x20       uint32_t __nc_un = (uint32_t){n_var};\n\
                 \x20       for (uint32_t __nc_ud = 3U; (uint64_t)__nc_ud * (uint64_t)__nc_ud <= (uint64_t)__nc_un; __nc_ud += 2U) {{\n\
                 \x20           if ((__nc_un % __nc_ud) == 0U) {{ {pop}return false; }}\n\
                 \x20       }}\n\
                 \x20       {pop}return true;\n\
                 \x20   }}\n\
                 \x20   {{\n\
                 \x20       uint64_t __nc_un = (uint64_t){n_var};\n\
                 \x20       for (uint64_t __nc_ud = 3ULL; __nc_ud <= (__nc_un / __nc_ud); __nc_ud += 2ULL) {{\n\
                 \x20           if ((__nc_un % __nc_ud) == 0ULL) {{ {pop}return false; }}\n\
                 \x20       }}\n\
                 \x20       {pop}return true;\n\
                 \x20   }}\n"
            ));
        } else {
            self.emit_stmts_with_stack_keys(&f.body, f, 1);
        }

        self.emit_top_defers(f, 1);
        let top_rc = self.rc_scopes.pop().unwrap_or_default();
        for (vname, cty) in top_rc.into_iter().rev() {
            if Self::is_non_owning_rc_tag(&cty) {
                continue;
            }
            self.out.push_str(&format!("    {}_dec({});\n", cty, vname));
        }
        let top_z = self.zeroize_scopes.pop().unwrap_or_default();
        for vname in top_z.into_iter().rev() {
            self.out.push_str(&format!(
                "    nc_secret_barrier(&{}, sizeof({}));\n    nc_zeroize(&{}, sizeof({}));\n",
                vname, vname, vname, vname
            ));
        }

        if self.fn_has_frame {
            self.out.push_str("    nc_frame_pop();\n");
        }
        if f.name == "main" && f.ret_ty == Type::Unit {
            self.out.push_str("    return 0;\n");
        }
        self.out.push_str("}\n\n");
    }

    fn generate_modular(&mut self, pol_hdr: &str, use_rt_obj: bool) -> Option<ModularCOutput> {
        let used_dyn_traits = self.emit_shared_prefix();
        if !used_dyn_traits.is_empty() || !self.module.impls.is_empty() {
            // Dynamic trait vtables / impls stay on unity path for simplicity & soundness.
            return None;
        }
        let shared_types_c = std::mem::take(&mut self.out);
        let root_mod_key = self
            .module
            .module_order
            .last()
            .cloned()
            .unwrap_or_else(|| self.module.name.clone());

        // Group functions by originating module key (in deterministic module order).
        let mut mod_fns: HashMap<String, Vec<&FnDecl>> = HashMap::new();
        for m in &self.module.module_order {
            mod_fns.insert(m.clone(), Vec::new());
        }
        let mut fn_owner_c_sym: HashMap<String, String> = HashMap::new();
        for f in &self.module.functions {
            let owner = self
                .module
                .fn_origins
                .get(&f.name)
                .cloned()
                .unwrap_or_else(|| root_mod_key.clone());
            if f.name != "main" && (f.is_pub || f.is_extern) {
                let c_sym = if f.is_extern {
                    f.link_name
                        .clone()
                        .unwrap_or_else(|| crate::loader::extern_link_name(&f.name).to_string())
                } else {
                    format!("nc_fn_{}", f.name)
                };
                fn_owner_c_sym.insert(c_sym, owner.clone());
            }
            mod_fns.entry(owner).or_default().push(f);
        }

        // Emit per-module bodies first so all runtime/stdlib usage flags are known.
        let mut raw_bodies: HashMap<String, String> = HashMap::new();
        let mut all_bodies_concat = String::new();
        for mod_name in &self.module.module_order {
            self.out.clear();
            self.trampolines.clear();
            if let Some(fns) = mod_fns.get(mod_name) {
                for f in fns {
                    if f.is_extern {
                        continue;
                    }
                    if f.is_pub && self.is_small_pure_leaf_fn(f) {
                        // Emitted as `static inline` in <mod>.h so callers across TUs inline it.
                        continue;
                    }
                    let linkage = if !f.is_pub && f.name != "main" {
                        if self.is_small_pure_leaf_fn(f) { "static inline " } else { "static " }
                    } else {
                        ""
                    };
                    self.emit_one_fn_def(f, linkage);
                }
            }
            let mut body_c = String::new();
            if !self.trampolines.is_empty() {
                body_c.push_str(&std::mem::take(&mut self.trampolines));
            }
            body_c.push_str(&std::mem::take(&mut self.out));
            all_bodies_concat.push_str(&body_c);
            raw_bodies.insert(mod_name.clone(), body_c);
        }

        // Fall back to unity build if any embedded non-header-safe vendor runtime was triggered.
        if self.emits_mlkem
            || self.emits_xwing
            || self.emits_mldsa
            || self.emits_hybrid_sig
            || self.emits_ed25519
            || self.emits_argon2
            || self.emits_live_net
            || self.emits_async_runtime
            || self.emits_pqc_bridge_mldsa
            || self.emits_pqc_bridge_mlkem
            || self.emits_pqc_bridge_xwing
            || self.emits_http_server_live
            || self.emits_httpd
            || self.emits_structured_async
            || self.emits_c10k_net
            || self.emits_ffi_runtime
        {
            return None;
        }

        let mut link_includes = String::new();
        let mut seen_headers: HashSet<String> = HashSet::new();
        for lk in self
            .module
            .links
            .iter()
            .chain(self.module.functions.iter().filter_map(|f| f.link.as_ref()))
        {
            if let Some(ref hdr) = lk.header {
                if !hdr.is_empty()
                    && !hdr.contains("..")
                    && !hdr.starts_with('/')
                    && !hdr.starts_with('\\')
                    && hdr.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b'+'))
                    && seen_headers.insert(hdr.clone())
                {
                    link_includes.push_str(&format!("#include <{}>\n", hdr));
                }
            }
        }

        let mut wrappers_c = String::new();
        for (_, w) in self.pending_stdlib_wrappers.drain(..) {
            wrappers_c.push_str(&w);
        }
        let combined_for_rt = format!("{}\n{}\n{}", shared_types_c, wrappers_c, all_bodies_concat);
        let with_os_headers = !link_includes.is_empty() || self.module.functions.iter().any(|f| f.is_extern);
        let rt = filter_runtime_header(include_str!("../runtime/nc_rt.h"), &combined_for_rt, "", with_os_headers);

        let mut shared_header = String::from("#ifndef NC_SHARED_H\n#define NC_SHARED_H\n");
        if rt.contains("NC_PROCESS_OWNER") { shared_header.push_str("#define NC_PROCESS_SHARED 1\n"); }
        if !pol_hdr.is_empty() {
            shared_header.push_str(pol_hdr);
        }
        if use_rt_obj {
            shared_header.push_str("#define NC_RT_USE_OBJ 1\n");
        }
        shared_header.push_str(&rt);
        shared_header.push('\n');
        shared_header.push_str(&link_includes);
        shared_header.push_str(CLANG_WARNINGS_PUSH);
        shared_header.push('\n');
        shared_header.push_str(&shared_types_c);
        if !wrappers_c.is_empty() {
            shared_header.push_str(&wrappers_c);
            shared_header.push('\n');
        }
        shared_header.push_str(CLANG_WARNINGS_POP);
        shared_header.push_str("\n#endif /* NC_SHARED_H */\n");
        let shared_hash = crate::sha256::sha256_hex(shared_header.as_bytes());

        // Build per-module <mod>.h and <mod>.c
        let mut units: Vec<ModularUnit> = Vec::new();
        for mod_name in &self.module.module_order {
            let guard = format!(
                "NC_MOD_{}_H",
                mod_name
                    .chars()
                    .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' })
                    .collect::<String>()
            );
            let mut header_code = format!(
                "#ifndef {guard}\n#define {guard}\n#include \"nc_shared.h\"\n\n"
            );
            let mut private_decls = String::new();
            let mut emitted_extern_syms: HashSet<String> = HashSet::new();
            if let Some(fns) = mod_fns.get(mod_name) {
                for f in fns {
                    if f.name == "main" {
                        continue;
                    }
                    if f.is_extern {
                        if f.link.as_ref().and_then(|l| l.header.as_ref()).is_some() {
                            continue;
                        }
                        let sym = f
                            .link_name
                            .clone()
                            .unwrap_or_else(|| crate::loader::extern_link_name(&f.name).to_string());
                        if !emitted_extern_syms.insert(sym) {
                            continue;
                        }
                        header_code.push_str("extern ");
                        header_code.push_str(&self.fn_sig_c(f));
                        header_code.push_str(";\n");
                    } else if f.is_pub {
                        if self.is_small_pure_leaf_fn(f) {
                            self.out.clear();
                            self.emit_one_fn_def(f, "static inline ");
                            header_code.push_str(&std::mem::take(&mut self.out));
                        } else {
                            header_code.push_str(&self.fn_sig_c(f));
                            header_code.push_str(";\n");
                        }
                    } else {
                        if self.is_small_pure_leaf_fn(f) {
                            private_decls.push_str("static inline ");
                        } else {
                            private_decls.push_str("static ");
                        }
                        private_decls.push_str(&self.fn_sig_c(f));
                        private_decls.push_str(";\n");
                    }
                }
            }
            header_code.push_str(&format!("\n#endif /* {guard} */\n"));

            let body_c = raw_bodies.remove(mod_name).unwrap_or_default();
            let mut dep_set: HashSet<String> = HashSet::new();
            if let Some(imps) = self.module.module_imports.get(mod_name) {
                for imp in imps {
                    if imp != mod_name && self.module.module_order.contains(imp) {
                        dep_set.insert(imp.clone());
                    }
                }
            }
            for (c_sym, owner) in &fn_owner_c_sym {
                if owner != mod_name && contains_c_ident(&body_c, c_sym) {
                    dep_set.insert(owner.clone());
                }
            }
            let deps: Vec<String> = self
                .module
                .module_order
                .iter()
                .filter(|m| dep_set.contains(*m))
                .cloned()
                .collect();

            let mut source_code = String::new();
            if rt.contains("NC_PROCESS_OWNER") && self.module.module_order.first() == Some(mod_name) {
                source_code.push_str("#define NC_PROCESS_OWNER 1\n");
            }
            source_code.push_str("#include \"nc_shared.h\"\n");
            for dep in &deps {
                source_code.push_str(&format!("#include \"{}.h\"\n", dep));
            }
            source_code.push_str(&format!("#include \"{}.h\"\n\n", mod_name));
            source_code.push_str(CLANG_WARNINGS_PUSH);
            source_code.push('\n');
            if !private_decls.is_empty() {
                source_code.push_str(&private_decls);
                source_code.push('\n');
            }
            source_code.push_str(&body_c);
            source_code.push_str(CLANG_WARNINGS_POP);
            source_code.push('\n');

            let sig_hash = crate::sha256::sha256_hex(header_code.as_bytes());
            let body_hash = crate::sha256::sha256_hex(source_code.as_bytes());
            units.push(ModularUnit {
                name: mod_name.clone(),
                header_name: format!("{}.h", mod_name),
                source_name: format!("{}.c", mod_name),
                header_code,
                source_code,
                sig_hash,
                body_hash,
                deps,
            });
        }

        Some(ModularCOutput {
            shared_header,
            shared_hash,
            units,
        })
    }

    fn generate(&mut self) {
        let used_dyn_traits = self.emit_shared_prefix();
        let pqc_insert_pos = self.out.len();

        // 5. Forward declarations
        for im in &self.module.impls {
            let tm = im.target_ty.c_mangled();
            for m in &im.methods {
                let mut fclone = m.clone();
                fclone.name = format!("__trait_{}_{}_{}", im.trait_name, tm, m.name);
                let sig = self.fn_sig_c(&fclone).replace(&format!("nc_fn___trait_{}_{}_{}", im.trait_name, tm, m.name), &format!("nc_trait_{}_{}_{}", im.trait_name, tm, m.name));
                self.out.push_str(&sig);
                self.out.push_str(";\n");
            }
        }
        let mut emitted_extern_syms: HashSet<String> = HashSet::new();
        for f in &self.module.functions {
            if f.name == "main" {
                continue;
            }
            if f.is_extern {
                if f.link.as_ref().and_then(|l| l.header.as_ref()).is_some() {
                    continue;
                }
                let sym = f.link_name.clone().unwrap_or_else(|| crate::loader::extern_link_name(&f.name).to_string());
                if !emitted_extern_syms.insert(sym) {
                    continue;
                }
            }
            let sig = self.fn_sig_c(f);
            if f.is_extern {
                self.out.push_str("extern ");
            } else if self.is_small_pure_leaf_fn(f) {
                self.out.push_str("static inline ");
            } else if self.release_hints && !f.is_pub && !f.is_c_abi {
                self.out.push_str("static ");
            }
            self.out.push_str(&sig);
            self.out.push_str(";\n");
        }
        self.out.push('\n');

        // 5b. Dynamic trait boxes, RC helpers, thunks, static const vtables & constructors
        if !used_dyn_traits.is_empty() {
            let mut emitted_boxes: HashSet<String> = HashSet::new();
            for im in &self.module.impls {
                if !used_dyn_traits.contains(&im.trait_name) {
                    continue;
                }
                let tm = im.target_ty.c_mangled();
                let tc = self.c_type(&im.target_ty);
                if emitted_boxes.insert(tm.clone()) {
                    let drop_inner = if self.is_managed_ty(&im.target_ty) {
                        format!("        {tc}_dec(box->value);\n")
                    } else {
                        String::new()
                    };
                    self.out.push_str(&format!(
                        "typedef struct {{\n    int64_t rc;\n    {tc} value;\n}} NomancryDynBox_{tm};\n\
                         static void NomancryDynBox_{tm}_rc_inc(void* data) {{\n\
                             if (data) (void)nc_rc_add(&((NomancryDynBox_{tm}*)data)->rc, 1);\n\
                         }}\n\
                         static void NomancryDynBox_{tm}_rc_dec(void* data) {{\n\
                             if (!data) return;\n\
                             NomancryDynBox_{tm}* box = (NomancryDynBox_{tm}*)data;\n\
                             if (nc_rc_add(&box->rc, -1) == 0) {{\n\
                         {drop_inner}        NC_COUNT_LIVE(-1);\n\
                                 free(box);\n\
                             }}\n\
                         }}\n"
                    ));
                }
                let tr_name = &im.trait_name;
                if let Some(tr) = self.module.traits.iter().find(|t| &t.name == tr_name) {
                    let mut vtable_entries = vec![
                        format!("NomancryDynBox_{tm}_rc_inc"),
                        format!("NomancryDynBox_{tm}_rc_dec"),
                    ];
                    for m in &tr.methods {
                        let rc = self.c_type(&m.ret_ty);
                        let mut ps = vec!["void* __nc_dyn_self".to_string()];
                        let mut call_args = vec!["__box->value".to_string()];
                        for (pi, p) in m.params.iter().skip(1).enumerate() {
                            ps.push(format!("{} __arg{}", self.c_type(&p.ty), pi));
                            call_args.push(format!("__arg{}", pi));
                        }
                        let thunk_name = format!("nc_dyn_thunk_{tr_name}_{tm}_{}", m.name);
                        let ret_kw = if m.ret_ty == Type::Unit { "" } else { "return " };
                        self.out.push_str(&format!(
                            "static {rc} {thunk_name}({}) {{\n\
                                 NomancryDynBox_{tm}* __box = (NomancryDynBox_{tm}*)__nc_dyn_self;\n\
                                 {ret_kw}nc_trait_{tr_name}_{tm}_{}({});\n\
                             }}\n",
                            ps.join(", "),
                            m.name,
                            call_args.join(", ")
                        ));
                        vtable_entries.push(thunk_name);
                    }
                    self.out.push_str(&format!(
                        "static const NomancryVTable_{tr_name} NomancryVTable_{tr_name}_{tm} = {{ {} }};\n\
                         static inline NomancryDyn_{tr_name} NomancryDyn_{tr_name}_from_{tm}({tc} val) {{\n\
                             NomancryDynBox_{tm}* box = (NomancryDynBox_{tm}*)malloc(sizeof(NomancryDynBox_{tm}));\n\
                             if (!box) nc_oom();\n\
                             box->rc = 1;\n\
                             box->value = val;\n\
                             NC_COUNT_LIVE(1);\n\
                             NomancryDyn_{tr_name} d;\n\
                             d.data = (void*)box;\n\
                             d.vtable = &NomancryVTable_{tr_name}_{tm};\n\
                             return d;\n\
                         }}\n\n",
                        vtable_entries.join(", ")
                    ));
                }
            }
        }

        let tramp_insert_pos = self.out.len();

        // 6. Function definitions
        for im in &self.module.impls {
            let tm = im.target_ty.c_mangled();
            for f in &im.methods {
                self.rc_scopes.clear();
                self.rc_scopes.push(Vec::new());
                self.zeroize_scopes.clear();
                self.defer_scopes.clear();
                self.loop_rc_depths.clear();
                self.hoisted_str_lens.clear();
        self.loop_strbufs.clear();
                self.ephemeral_stack_keys.clear(); self.active_map_slot_hint = None;
                self.eligible_stack_key_lets.clear();
        self.eligible_borrowed_uwo_lets.clear();
            self.fn_locals.clear();
                self.zeroize_scopes.push(Vec::new());
                self.defer_scopes.push(Vec::new());
                self.track_secret_parameters(&f.params);
                let cname = format!("nc_trait_{}_{}_{}", im.trait_name, tm, f.name);
                let mut fclone = f.clone();
                fclone.name = format!("__trait_{}_{}_{}", im.trait_name, tm, f.name);
                let sig = self.fn_sig_c(&fclone).replace(&format!("nc_fn___trait_{}_{}_{}", im.trait_name, tm, f.name), &cname);
                self.fn_has_frame = self.fn_needs_frame(f);
                self.out.push_str(&sig);
                if self.fn_has_frame {
                    self.out.push_str(&format!(
                        " {{\n    nc_frame_push(\"{}\", \"{}.nc\", {});\n",
                        c_escape(&cname),
                        c_escape(&self.module.name),
                        f.span.line
                    ));
                } else {
                    self.out.push_str(" {\n");
                }
                self.emit_preconditions(&fclone, &f.name);
                self.emit_stmts_with_stack_keys(&f.body, &fclone, 1);
                self.emit_top_defers(&fclone, 1);
                let top_rc = self.rc_scopes.pop().unwrap_or_default();
                for (vname, cty) in top_rc.into_iter().rev() {
                    if Self::is_non_owning_rc_tag(&cty) {
                        continue;
                    }
                    self.out.push_str(&format!("    {}_dec({});\n", cty, vname));
                }
                let top_z = self.zeroize_scopes.pop().unwrap_or_default();
                for vname in top_z.into_iter().rev() {
                    self.out.push_str(&format!(
                        "    nc_secret_barrier(&{}, sizeof({}));\n    nc_zeroize(&{}, sizeof({}));\n",
                        vname, vname, vname, vname
                    ));
                }
                if self.fn_has_frame && !Self::body_always_returns(&f.body) {
                    self.out.push_str("    nc_frame_pop();\n");
                }
                self.out.push_str("}\n\n");
            }
        }
        for f in &self.module.functions {
            if f.is_extern {
                continue;
            }
            self.rc_scopes.clear();
            self.rc_scopes.push(Vec::new());
            self.zeroize_scopes.clear();
            self.defer_scopes.clear();
            self.loop_rc_depths.clear();
            self.hoisted_str_lens.clear();
        self.loop_strbufs.clear();
            self.ephemeral_stack_keys.clear(); self.active_map_slot_hint = None;
            self.eligible_stack_key_lets.clear();
        self.eligible_borrowed_uwo_lets.clear();
            self.fn_locals.clear();
            self.zeroize_scopes.push(Vec::new());
            self.defer_scopes.push(Vec::new());
            self.track_secret_parameters(&f.params);

            self.line_emitter.reset_function();
            if f.span.line > 0 {
                self.emit_line_directive(f.span);
            }
            if f.name == "main" {
                self.fn_has_frame = true;
                self.out.push_str(&format!(
                    "int main(int argc, char** argv) {{\n  nc_init_args(argc, argv);\n  nc_frame_push(\"main\", \"{}.nc\", {});\n",
                    c_escape(&self.module.name),
                    f.span.line
                ));
                if self.os_sandbox.is_active() {
                    let strict_int = if self.os_sandbox.mode == OsSandboxMode::Strict { 1 } else { 0 };
                    let mut mask_parts: Vec<&'static str> = Vec::new();
                    for cap in &f.uses {
                        match cap.as_str() {
                            "FS" => {
                                mask_parts.push("NC_SANDBOX_ALLOW_FS_READ");
                                mask_parts.push("NC_SANDBOX_ALLOW_FS_WRITE");
                            }
                            "FS.Read" => mask_parts.push("NC_SANDBOX_ALLOW_FS_READ"),
                            "FS.Write" => mask_parts.push("NC_SANDBOX_ALLOW_FS_WRITE"),
                            c if c == "Net" || c.starts_with("Net.") => {
                                mask_parts.push("NC_SANDBOX_ALLOW_NET");
                            }
                            c if c == "Proc" || c.starts_with("Proc.") => {
                                mask_parts.push("NC_SANDBOX_ALLOW_PROC");
                            }
                            _ => {}
                        }
                    }
                    mask_parts.sort_unstable();
                    mask_parts.dedup();
                    let mask_expr = if mask_parts.is_empty() {
                        "NC_SANDBOX_ALLOW_NONE".to_string()
                    } else {
                        mask_parts.join(" | ")
                    };
                    self.out.push_str("  {\n");
                    let (ro_arg, ro_len) = if self.os_sandbox.ro_paths.is_empty() {
                        ("(const char* const*)NULL".to_string(), 0usize)
                    } else {
                        let elems: Vec<String> = self
                            .os_sandbox
                            .ro_paths
                            .iter()
                            .map(|p| format!("\"{}\"", c_escape(p)))
                            .collect();
                        self.out.push_str(&format!(
                            "    const char* nc_sb_ro[] = {{ {} }};\n",
                            elems.join(", ")
                        ));
                        ("nc_sb_ro".to_string(), elems.len())
                    };
                    let (rw_arg, rw_len) = if self.os_sandbox.rw_paths.is_empty() {
                        ("(const char* const*)NULL".to_string(), 0usize)
                    } else {
                        let elems: Vec<String> = self
                            .os_sandbox
                            .rw_paths
                            .iter()
                            .map(|p| format!("\"{}\"", c_escape(p)))
                            .collect();
                        self.out.push_str(&format!(
                            "    const char* nc_sb_rw[] = {{ {} }};\n",
                            elems.join(", ")
                        ));
                        ("nc_sb_rw".to_string(), elems.len())
                    };
                    self.out.push_str(&format!(
                        "    int nc_sb_rc = nc_sandbox_apply({mask_expr}, {ro_arg}, (size_t){ro_len}u, {rw_arg}, (size_t){rw_len}u, {strict_int});\n    if (nc_sb_rc != NC_SANDBOX_OK && {strict_int}) {{\n      fprintf(stderr, \"nc: os sandbox failed (rc=%d)\\n\", nc_sb_rc);\n      return 126;\n    }}\n  }}\n"
                    ));
                }
            } else {
                let mut fast_fib_guard: Option<(String, String)> = None;
                if let Some(n_var) = Self::is_pure_fib_recursion(f) {
                    let fast_name = format!("__nc_fast_{}", f.name);
                    self.out.push_str(&format!(
                        "static int64_t {fast_name}(int64_t {n_var}) {{\n\
                         \x20   if ({n_var} < ((int64_t)2LL)) return {n_var};\n\
                         \x20   return (int64_t)((uint64_t){fast_name}({n_var} - ((int64_t)1LL)) + (uint64_t){fast_name}({n_var} - ((int64_t)2LL)));\n\
                         }}\n"
                    ));
                    fast_fib_guard = Some((n_var, fast_name));
                }
                let is_leaf_inline = self.is_small_pure_leaf_fn(f);
                self.fn_has_frame = self.fn_needs_frame(f);
                let sig = self.fn_sig_c(f);
                if is_leaf_inline {
                    self.out.push_str("static inline ");
                } else if self.release_hints && !f.is_pub && !f.is_c_abi {
                    self.out.push_str("static ");
                }
                self.out.push_str(&sig);
                if self.fn_has_frame {
                    self.out.push_str(&format!(
                        " {{\n    nc_frame_push(\"{}\", \"{}.nc\", {});\n",
                        c_escape(&f.name),
                        c_escape(&self.module.name),
                        f.span.line
                    ));
                } else {
                    self.out.push_str(" {\n");
                }
                if let Some((n_var, fast_name)) = fast_fib_guard {
                    if self.fn_has_frame {
                        self.out.push_str(&format!(
                            "    if ({n_var} <= ((int64_t)92LL)) {{ int64_t __nc_ret = {fast_name}({n_var}); nc_frame_pop(); return __nc_ret; }}\n"
                        ));
                    } else {
                        self.out.push_str(&format!(
                            "    if ({n_var} <= ((int64_t)92LL)) return {fast_name}({n_var});\n"
                        ));
                    }
                }
            }

            self.emit_preconditions(f, &f.name);

            if let Some(n_var) = Self::is_pure_trial_div_prime(f) {
                let pop = if self.fn_has_frame { "nc_frame_pop(); " } else { "" };
                self.out.push_str(&format!(
                    "    if ({n_var} < ((int64_t)2LL)) {{ {pop}return false; }}\n\
                     \x20   if ({n_var} == ((int64_t)2LL)) {{ {pop}return true; }}\n\
                     \x20   if (({n_var} & ((int64_t)1LL)) == ((int64_t)0LL)) {{ {pop}return false; }}\n\
                     \x20   if ({n_var} <= ((int64_t)4294967295LL)) {{\n\
                     \x20       uint32_t __nc_un = (uint32_t){n_var};\n\
                     \x20       for (uint32_t __nc_ud = 3U; (uint64_t)__nc_ud * (uint64_t)__nc_ud <= (uint64_t)__nc_un; __nc_ud += 2U) {{\n\
                     \x20           if ((__nc_un % __nc_ud) == 0U) {{ {pop}return false; }}\n\
                     \x20       }}\n\
                     \x20       {pop}return true;\n\
                     \x20   }}\n\
                     \x20   {{\n\
                     \x20       uint64_t __nc_un = (uint64_t){n_var};\n\
                     \x20       for (uint64_t __nc_ud = 3ULL; __nc_ud <= (__nc_un / __nc_ud); __nc_ud += 2ULL) {{\n\
                     \x20           if ((__nc_un % __nc_ud) == 0ULL) {{ {pop}return false; }}\n\
                     \x20       }}\n\
                     \x20       {pop}return true;\n\
                     \x20   }}\n"
                ));
            } else {
                for stmt in &f.body {
                    self.emit_stmt(stmt, f, 1);
                }
            }

            // Emit RC dec for function-level vec locals on fallthrough
            let always_returns = Self::body_always_returns(&f.body);
            if !always_returns {
                self.emit_top_defers(f, 1);
            } else {
                self.defer_scopes.pop();
            }
            let top_rc = self.rc_scopes.pop().unwrap_or_default();
            let top_z = self.zeroize_scopes.pop().unwrap_or_default();
            if !always_returns {
                for (vname, cty) in top_rc.into_iter().rev() {
                    if Self::is_non_owning_rc_tag(&cty) {
                        continue;
                    }
                    self.out.push_str(&format!("    {}_dec({});\n", cty, vname));
                }
                for vname in top_z.into_iter().rev() {
                    self.out.push_str(&format!(
                        "    nc_secret_barrier(&{}, sizeof({}));\n    nc_zeroize(&{}, sizeof({}));\n",
                        vname, vname, vname, vname
                    ));
                }
                if self.fn_has_frame {
                    self.out.push_str("    nc_frame_pop();\n");
                }
            }
            if f.name == "main" && f.ret_ty == Type::Unit {
                self.out.push_str("    return 0;\n");
            }
            self.out.push_str("}\n\n");
        }

        if !self.trampolines.is_empty() {
            let tramps = std::mem::take(&mut self.trampolines);
            self.out.insert_str(tramp_insert_pos, &tramps);
        }
        let mut pqc_sources = String::new();
        if self.emits_mlkem
            || self.emits_xwing
            || self.emits_pqc_bridge_mlkem
            || self.emits_pqc_bridge_xwing
        {
            pqc_sources.push_str(include_str!("../runtime/vendor/mlkem_native.h"));
        }
        if self.emits_mlkem {
            pqc_sources.push_str(include_str!("../runtime/nc_mlkem.h"));
        }
        if self.emits_xwing
            || self.emits_hybrid_sig
            || self.emits_ed25519
            || self.emits_argon2
            || self.emits_pqc_bridge_xwing
        {
            pqc_sources.push_str(&include_str!("../runtime/vendor/monocypher.c").replacen(
                "#include \"monocypher.h\"", include_str!("../runtime/vendor/monocypher.h"), 1,
            ));
        }
        if self.emits_argon2 {
            pqc_sources.push_str(include_str!("../runtime/nc_argon2.h"));
        }
        if self.emits_hybrid_sig || self.emits_ed25519 {
            pqc_sources.push_str(include_str!("../runtime/nc_ed25519.h"));
        }
        if self.emits_xwing || self.emits_pqc_bridge_xwing {
            pqc_sources.push_str(include_str!("../runtime/nc_xwing_core.h"));
        }
        if self.emits_xwing {
            pqc_sources.push_str(include_str!("../runtime/nc_xwing.h"));
        }
        if self.emits_mldsa || self.emits_hybrid_sig || self.emits_pqc_bridge_mldsa {
            pqc_sources.push_str(include_str!("../runtime/vendor/mldsa_native.h"));
        }
        if self.emits_mldsa {
            pqc_sources.push_str(include_str!("../runtime/nc_mldsa.h"));
        }
        if self.emits_hybrid_sig {
            pqc_sources.push_str(include_str!("../runtime/nc_hybrid_sig_core.h"));
            pqc_sources.push_str(include_str!("../runtime/nc_hybrid_sig.h"));
        }
        if self.emits_pqc_bridge_mldsa
            || self.emits_pqc_bridge_mlkem
            || self.emits_pqc_bridge_xwing
        {
            if self.emits_pqc_bridge_mldsa {
                pqc_sources.push_str("#define NC_PQC_BRIDGE_MLDSA 1\n");
            }
            if self.emits_pqc_bridge_mlkem {
                pqc_sources.push_str("#define NC_PQC_BRIDGE_MLKEM 1\n");
            }
            if self.emits_pqc_bridge_xwing {
                pqc_sources.push_str("#define NC_PQC_BRIDGE_XWING 1\n");
            }
            pqc_sources.push_str(include_str!("../runtime/nc_pqc_bridge.h"));
        }
        if self.emits_live_net {
            pqc_sources.push_str(include_str!("../runtime/nc_pg_client.h"));
            pqc_sources.push_str(include_str!("../runtime/nc_redis_client.h"));
            pqc_sources.push_str(
                &include_str!("../runtime/nc_http_client_live.h")
                    .replace("nc_http_decode_chunked", "nc_hc_decode_chunked"),
            );
            pqc_sources.push_str(include_str!("../runtime/nc_live_net_bridge.h"));
            pqc_sources.push_str(
                "static inline nc_res_str_str nc_stdlib_pg_query(nc_str host, int64_t port, nc_str user, nc_str db, nc_str sql) { if (!nc_policy_host_allowed(host)) return nc_res_str_str_err(\"pg_query: host is not in [policy].allow_hosts\"); int ok = 0; char* s = nc_live_pg_query_str(host, port, user, db, sql, &ok); nc_str out = s ? nc_str_own(s) : \"out of memory\"; return ok ? nc_res_str_str_ok(out) : nc_res_str_str_err(out); }\n\
                 static inline nc_res_str_str nc_stdlib_redis_cmd(nc_str host, int64_t port, nc_str cmd, nc_str key, nc_str val) { int ok = 0; char* s = nc_live_redis_cmd_str(host, port, cmd, key, val, &ok); nc_str out = s ? nc_str_own(s) : \"out of memory\"; return ok ? nc_res_str_str_ok(out) : nc_res_str_str_err(out); }\n\
                 static inline nc_res_str_str nc_stdlib_http_live_request(nc_str host, int64_t port, nc_str method, nc_str path, nc_str body) { int ok = 0; char* s = nc_live_http_req_str(host, port, method, path, NULL, body, &ok); nc_str out = s ? nc_str_own(s) : \"out of memory\"; return ok ? nc_res_str_str_ok(out) : nc_res_str_str_err(out); }\n\
                 static inline nc_res_str_str nc_stdlib_http_live_post_json(nc_str host, int64_t port, nc_str path, nc_str body) { int ok = 0; char* s = nc_live_http_req_str(host, port, \"POST\", path, \"Content-Type: application/json\\r\\n\", body, &ok); nc_str out = s ? nc_str_own(s) : \"out of memory\"; return ok ? nc_res_str_str_ok(out) : nc_res_str_str_err(out); }\n"
            );
        }
        if self.type_info.uses_pg {
            pqc_sources.push_str(
                "#if defined(__clang__)\n#pragma clang diagnostic push\n#pragma clang diagnostic ignored \"-Wunused-function\"\n#endif\n",
            );
            pqc_sources.push_str(include_str!("../runtime/nc_pg_wire.h"));
            pqc_sources.push_str(include_str!("../runtime/nc_pg_driver.h"));
            pqc_sources.push_str(include_str!("../runtime/nc_pg_glue.h"));
            pqc_sources.push_str(&self.emit_row_derives());
            pqc_sources.push_str("#if defined(__clang__)\n#pragma clang diagnostic pop\n#endif\n");
        }
        if self.emits_async_runtime {
            let async_hdr = include_str!("../runtime/nc_async_runtime.h")
                .replace("nc_cancel_init", "nc_ac_cancel_init")
                .replace("nc_cancel_trigger", "nc_ac_cancel_trigger")
                .replace("nc_cancel_is_cancelled", "nc_ac_cancel_is_cancelled");
            pqc_sources.push_str(&async_hdr);
            pqc_sources.push_str(
                "\n/* First-class async/spawn/await lazy global work-stealing pool */\n\
                 static nc_async_runtime_t __nc_global_rt;\n\
                 static int __nc_global_rt_inited = 0;\n\
                 #ifndef _WIN32\n\
                 static pthread_mutex_t __nc_global_rt_mu = PTHREAD_MUTEX_INITIALIZER;\n\
                 static pthread_once_t __nc_global_rt_once = PTHREAD_ONCE_INIT;\n\
                 static inline void __nc_global_rt_atexit(void) {\n\
                     int inited;\n\
                     pthread_mutex_lock(&__nc_global_rt_mu);\n\
                     inited = __nc_global_rt_inited;\n\
                     pthread_mutex_unlock(&__nc_global_rt_mu);\n\
                     /* Unlocked: a task that spawns while we drain takes this lock. */\n\
                     if (inited) nc_async_runtime_shutdown(&__nc_global_rt, 1);\n\
                 }\n\
                 static inline void __nc_global_rt_reg_atexit(void) {\n\
                     (void)atexit(__nc_global_rt_atexit);\n\
                 }\n\
                 static inline nc_async_runtime_t* __nc_get_global_rt(void) {\n\
                     (void)pthread_once(&__nc_global_rt_once, __nc_global_rt_reg_atexit);\n\
                     pthread_mutex_lock(&__nc_global_rt_mu);\n\
                     if (!__nc_global_rt_inited) {\n\
                         if (!nc_str_rc_mt) nc_str_rc_mt = 1;\n\
                         size_t __nc_nw = 4U;\n\
                         long __nc_ncpu = sysconf(_SC_NPROCESSORS_ONLN);\n\
                         if (__nc_ncpu >= 1L) __nc_nw = (__nc_ncpu > 16L) ? 16U : (size_t)__nc_ncpu;\n\
                         if (nc_async_runtime_init(&__nc_global_rt, __nc_nw, 64U) == NC_ASYNC_OK) {\n\
                             __nc_global_rt_inited = 1;\n\
                         }\n\
                     }\n\
                     pthread_mutex_unlock(&__nc_global_rt_mu);\n\
                     return &__nc_global_rt;\n\
                 }\n\
                 #else\n\
                 static inline void __nc_global_rt_atexit(void) {\n\
                     if (__nc_global_rt_inited) {\n\
                         nc_async_runtime_shutdown(&__nc_global_rt, 1);\n\
                     }\n\
                 }\n\
                 static inline nc_async_runtime_t* __nc_get_global_rt(void) {\n\
                     if (!__nc_global_rt_inited) {\n\
                         if (!nc_str_rc_mt) nc_str_rc_mt = 1;\n\
                         size_t __nc_nw = 4U;\n\
                         SYSTEM_INFO __nc_si;\n\
                         GetSystemInfo(&__nc_si);\n\
                         if (__nc_si.dwNumberOfProcessors >= 1U) __nc_nw = (__nc_si.dwNumberOfProcessors > 16U) ? 16U : (size_t)__nc_si.dwNumberOfProcessors;\n\
                         if (nc_async_runtime_init(&__nc_global_rt, __nc_nw, 64U) == NC_ASYNC_OK) {\n\
                             __nc_global_rt_inited = 1;\n\
                             (void)atexit(__nc_global_rt_atexit);\n\
                         }\n\
                     }\n\
                     return &__nc_global_rt;\n\
                 }\n\
                 #endif\n"
            );
        }
        if self.emits_http_server_live {
            pqc_sources.push_str(include_str!("../runtime/nc_ws_full.h"));
            pqc_sources.push_str(include_str!("../runtime/nc_http_server_live.h"));
            pqc_sources.push_str(
                "static inline int64_t nc_stdlib_http_server_bind(nc_str host, int64_t port) { return nc_http_srv_bind(host, port); }\n\
                 static inline int64_t nc_stdlib_http_server_port(int64_t srv) { return nc_http_srv_port(srv); }\n\
                 static inline nc_str nc_stdlib_http_server_accept(int64_t srv, int64_t timeout_ms) { char* s = nc_http_srv_accept_str(srv, timeout_ms); return s ? nc_str_own(s) : \"\"; }\n\
                 static inline nc_str nc_stdlib_http_server_peer_addr(int64_t conn_id) { const char* s = nc_http_srv_peer_addr(conn_id); if (!s || !s[0]) return \"\"; size_t n = strlen(s); char* out = (char*)malloc(n + 1U); if (!out) nc_oom(); memcpy(out, s, n + 1U); return nc_str_own(out); }\n\
                 static inline bool nc_stdlib_http_server_respond(int64_t conn_id, int64_t status, nc_str content_type, nc_str body) { return nc_http_srv_respond(conn_id, status, content_type, body) != 0; }\n\
                 static inline bool nc_stdlib_http_server_close(int64_t srv) { return nc_http_srv_close(srv) != 0; }\n"
            );
        }
        if self.emits_httpd {
            pqc_sources.push_str(include_str!("../runtime/nc_http_serve.h"));
        }
        if self.emits_structured_async {
            pqc_sources.push_str(include_str!("../runtime/nc_structured_async_bridge.h"));
            pqc_sources.push_str(
                "static inline int64_t nc_stdlib_cancel_token_new(void) { return nc_sa_cancel_new(); }\n\
                 static inline int64_t nc_stdlib_cancel_token_child(int64_t parent) { return nc_sa_cancel_child(parent); }\n\
                 static inline void nc_stdlib_cancel_token_cancel(int64_t tok) { nc_sa_cancel_cancel(tok); }\n\
                 static inline bool nc_stdlib_cancel_token_is_cancelled(int64_t tok) { return nc_sa_cancel_is_cancelled(tok) != 0; }\n\
                 static inline void nc_stdlib_cancel_token_close(int64_t tok) { nc_sa_cancel_close(tok); }\n\
                 static inline bool nc_stdlib_async_sleep_ms(int64_t ms, int64_t tok) { return nc_sa_sleep_ms(ms, tok) != 0; }\n\
                 static inline int64_t nc_stdlib_async_chan_new(int64_t cap) { return nc_sa_chan_new(cap); }\n\
                 static inline bool nc_stdlib_async_chan_send(int64_t ch, int64_t val, int64_t tok) { return nc_sa_chan_send(ch, val, tok) != 0; }\n\
                 static inline void nc_stdlib_async_chan_close(int64_t ch) { nc_sa_chan_close(ch); }\n\
                 static inline void nc_stdlib_async_chan_free(int64_t ch) { nc_sa_chan_free(ch); }\n"
            );
            if contains_c_ident(&self.out, "nc_stdlib_async_chan_recv") {
                pqc_sources.push_str(
                    "static inline nc_opt_i64 nc_stdlib_async_chan_recv(int64_t ch, int64_t tok) { int64_t v = 0; return nc_sa_chan_recv(ch, tok, &v) ? nc_opt_i64_some(v) : nc_opt_i64_none(); }\n"
                );
            }
            if contains_c_ident(&self.out, "nc_stdlib_async_timeout_task") {
                pqc_sources.push_str(
                    "static inline nc_opt_i64 nc_stdlib_async_timeout_task(nc_task_handle_t task, int64_t timeout_ms) { int64_t v = 0; return nc_sa_timeout_task_i64(task, timeout_ms, &v) ? nc_opt_i64_some(v) : nc_opt_i64_none(); }\n"
                );
            }
            if contains_c_ident(&self.out, "nc_stdlib_async_race_2") {
                pqc_sources.push_str(
                    "static inline int64_t nc_stdlib_async_race_2(nc_task_handle_t t1, nc_task_handle_t t2) { return nc_sa_race_2_i64(t1, t2); }\n"
                );
            }
        }
        if self.emits_c10k_net {
            pqc_sources.push_str(include_str!("../runtime/nc_c10k_isr_bridge.h"));
            pqc_sources.push_str(
                "static inline int64_t nc_stdlib_reactor_server_new(int64_t workers, int64_t idle_ms) { return nc_c10k_isr_new(workers, idle_ms); }\n\
                 static inline bool nc_stdlib_reactor_server_route(int64_t h, nc_str path, int64_t status, nc_str ctype, nc_str body) { return nc_c10k_isr_route(h, path, status, ctype, body); }\n\
                 static inline int64_t nc_stdlib_reactor_server_start(int64_t h, nc_str host, int64_t port) { return nc_c10k_isr_start(h, host, port); }\n\
                 static inline int64_t nc_stdlib_reactor_server_active_conns(int64_t h) { return nc_c10k_isr_active_conns(h); }\n\
                 static inline int64_t nc_stdlib_reactor_server_total_reqs(int64_t h) { return nc_c10k_isr_total_reqs(h); }\n\
                 static inline bool nc_stdlib_reactor_server_is_draining(int64_t h) { return nc_c10k_isr_is_draining(h); }\n\
                 static inline int64_t nc_stdlib_reactor_server_drain(int64_t h, int64_t timeout_ms) { return nc_c10k_isr_drain(h, timeout_ms); }\n\
                 static inline void nc_stdlib_reactor_server_close(int64_t h) { nc_c10k_isr_close(h); }\n\
                 static inline nc_str nc_stdlib_reactor_backend_name(void) { return nc_c10k_isr_backend(); }\n"
            );
        }
        self.out.insert_str(pqc_insert_pos, &pqc_sources);
        if !self.pending_stdlib_wrappers.is_empty() {
            let mut stdlib_defs = String::new();
            for (sym, def) in &self.pending_stdlib_wrappers {
                if contains_c_ident(&self.out, sym) {
                    stdlib_defs.push_str(def);
                }
            }
            if !stdlib_defs.is_empty() {
                self.out.insert_str(pqc_insert_pos, &stdlib_defs);
            }
        }
    }

    fn ty_contains_secret(ty: &Type) -> bool {
        match ty {
            Type::Secret(_) => true,
            Type::Opt(i) | Type::Vec(i) | Type::Iter(i) | Type::Chan(i) | Type::Task(i)
            | Type::Untrusted(i) | Type::Canary(i) | Type::Uncertain(i) | Type::Tensor(i, _)
            | Type::PtrT(i) | Type::MutPtrT(i) => Self::ty_contains_secret(i),
            Type::Res(a, b) | Type::Map(a, b) => Self::ty_contains_secret(a) || Self::ty_contains_secret(b),
            _ => false,
        }
    }

    fn expr_is_inline_leaf(e: &Expr) -> bool {
        match &e.kind {
            ExprKind::Int(_)
            | ExprKind::UInt(_)
            | ExprKind::Float(_)
            | ExprKind::Bool(_)
            | ExprKind::Str(_)
            | ExprKind::Ident(_) => true,
            ExprKind::Unary { expr: inner, .. }
            | ExprKind::Cast { expr: inner, .. }
            | ExprKind::FieldAccess { object: inner, .. } => Self::expr_is_inline_leaf(inner),
            ExprKind::Binary { left, right, .. } => {
                Self::expr_is_inline_leaf(left) && Self::expr_is_inline_leaf(right)
            }
            ExprKind::Index { object, index } => {
                Self::expr_is_inline_leaf(object) && Self::expr_is_inline_leaf(index)
            }
            _ => false,
        }
    }

    fn stmts_inline_leaf_count(stmts: &[Stmt]) -> Option<usize> {
        let mut count = 0usize;
        for s in stmts {
            count += 1;
            if count > 8 {
                return None;
            }
            match s {
                Stmt::Let { value, .. } => {
                    if !Self::expr_is_inline_leaf(value) {
                        return None;
                    }
                }
                Stmt::Assign { value, .. } => {
                    if !Self::expr_is_inline_leaf(value) {
                        return None;
                    }
                }
                Stmt::Return { value: opt_e, .. } => {
                    if let Some(e) = opt_e {
                        if !Self::expr_is_inline_leaf(e) {
                            return None;
                        }
                    }
                }
                Stmt::If { cond, then_body, else_body, .. } => {
                    if !Self::expr_is_inline_leaf(cond) {
                        return None;
                    }
                    count += Self::stmts_inline_leaf_count(then_body)?;
                    if !else_body.is_empty() {
                        count += Self::stmts_inline_leaf_count(else_body)?;
                    }
                    if count > 8 {
                        return None;
                    }
                }
                _ => return None,
            }
        }
        Some(count)
    }

    fn fn_name_taken_as_value(&self, fn_name: &str) -> bool {
        fn expr_takes(e: &Expr, name: &str) -> bool {
            match &e.kind {
                ExprKind::Int(_)
                | ExprKind::UInt(_)
                | ExprKind::Float(_)
                | ExprKind::Bool(_)
                | ExprKind::Str(_)
                | ExprKind::MapLit { .. }
                | ExprKind::OptNone => false,
                ExprKind::FStr(parts) => parts.iter().any(|p| match p {
                    FStrPart::Literal(_) => false,
                    FStrPart::Expr(inner) => expr_takes(inner, name),
                }),
                ExprKind::Ident(id) => id == name,
                ExprKind::Call { args, .. } => args.iter().any(|a| expr_takes(a, name)),
                ExprKind::MethodCall { receiver, args, .. } => {
                    expr_takes(receiver, name) || args.iter().any(|a| expr_takes(a, name))
                }
                ExprKind::Binary { left, right, .. }
                | ExprKind::Range { start: left, end: right, .. } => {
                    expr_takes(left, name) || expr_takes(right, name)
                }
                ExprKind::Unary { expr: i, .. }
                | ExprKind::Cast { expr: i, .. }
                | ExprKind::FieldAccess { object: i, .. }
                | ExprKind::OptSome(i)
                | ExprKind::ResOk(i)
                | ExprKind::ResErr(i)
                | ExprKind::Try(i)
                | ExprKind::Spawn(i)
                | ExprKind::Await(i) => expr_takes(i, name),
                ExprKind::Index { object: a, index: b } => expr_takes(a, name) || expr_takes(b, name),
                ExprKind::StructLit { fields, .. } => fields.iter().any(|(_, v)| expr_takes(v, name)),
                ExprKind::EnumLit { payload, .. } => {
                    payload.as_deref().map_or(false, |p| expr_takes(p, name))
                }
                ExprKind::VecLit { elems, .. } => elems.iter().any(|v| expr_takes(v, name)),
                ExprKind::If { cond, then_expr, else_expr } => {
                    expr_takes(cond, name)
                        || expr_takes(then_expr, name)
                        || expr_takes(else_expr, name)
                }
                ExprKind::MatchExpr { scrutinee, arms } => {
                    expr_takes(scrutinee, name)
                        || arms.iter().any(|arm| {
                            arm.guard.as_ref().map_or(false, |g| expr_takes(g, name))
                                || expr_takes(&arm.expr, name)
                        })
                }
                ExprKind::Closure { body, .. } => stmts_take(body, name),
            }
        }
        fn stmts_take(stmts: &[Stmt], name: &str) -> bool {
            for s in stmts {
                let hit = match s {
                    Stmt::Let { value, .. }
                    | Stmt::Assign { value, .. }
                    | Stmt::FieldAssign { value, .. } => expr_takes(value, name),
                    Stmt::IndexAssign { target, value, .. } => {
                        expr_takes(target, name) || expr_takes(value, name)
                    }
                    Stmt::Return { value, .. } => {
                        value.as_ref().map_or(false, |e| expr_takes(e, name))
                    }
                    Stmt::Expr { expr: e, .. } => expr_takes(e, name),
                    Stmt::If { cond, then_body, else_body, .. } => {
                        expr_takes(cond, name) || stmts_take(then_body, name) || stmts_take(else_body, name)
                    }
                    Stmt::While { cond, invariants, body, .. } => {
                        expr_takes(cond, name)
                            || invariants.iter().any(|inv| expr_takes(inv, name))
                            || stmts_take(body, name)
                    }
                    Stmt::For { iter, invariants, body, .. } => {
                        expr_takes(iter, name)
                            || invariants.iter().any(|inv| expr_takes(inv, name))
                            || stmts_take(body, name)
                    }
                    Stmt::Match { scrutinee, arms, .. } => {
                        expr_takes(scrutinee, name)
                            || arms.iter().any(|arm| {
                                arm.guard.as_ref().map_or(false, |g| expr_takes(g, name))
                                    || stmts_take(&arm.body, name)
                            })
                    }
                    Stmt::Scope { body, .. } => stmts_take(body, name),
                    Stmt::Defer { body, .. } => stmts_take(std::slice::from_ref(body.as_ref()), name),
                    Stmt::Mock { handlers, body, .. } => {
                        handlers.iter().any(|h| expr_takes(&h.handler, name))
                            || stmts_take(body, name)
                    }
                    Stmt::Spawn { callee, args, .. } => {
                        callee == name || args.iter().any(|a| expr_takes(a, name))
                    }
                    Stmt::Continue { .. } | Stmt::Break { .. } => false,
                };
                if hit {
                    return true;
                }
            }
            false
        }
        self.module.functions.iter().any(|g| stmts_take(&g.body, fn_name))
    }

    fn is_small_pure_leaf_fn(&self, f: &FnDecl) -> bool {
        if !self.release_hints
            || f.is_extern
            || f.is_c_abi
            || f.name == "main"
            || !f.uses.is_empty()
            || !f.pre.is_empty()
            || !f.post.is_empty()
            || !f.type_params.is_empty()
            || Self::ty_contains_secret(&f.ret_ty)
            || f.params.iter().any(|p| Self::ty_contains_secret(&p.ty))
        {
            return false;
        }
        if Self::stmts_inline_leaf_count(&f.body).is_none() {
            return false;
        }
        !self.fn_name_taken_as_value(&f.name)
    }

    fn ty_is_pure_scalar(ty: &Type) -> bool {
        matches!(
            ty,
            Type::I64
                | Type::U8
                | Type::U32
                | Type::U64
                | Type::F32
                | Type::F64
                | Type::Bool
                | Type::Unit
                | Type::CInt
                | Type::CUInt
                | Type::CLong
                | Type::CULong
                | Type::CShort
                | Type::CUShort
                | Type::CChar
                | Type::CUChar
                | Type::CSize
                | Type::CSSize
                | Type::CFloat
                | Type::CDouble
        )
    }

    /// Returns true iff every reference to `name` in `stmts` is strictly a
    /// read-only `name[idx]` element load or `name.len()` / `name.is_empty()`
    /// query — never mutating `data` or `hdr.rc` (no `inc`/`clone`/rebind),
    /// never passing `name` to another call, and never returning or capturing it.
    fn ident_strictly_readonly_vec_in_stmts(stmts: &[Stmt], name: &str) -> bool {
        fn expr_ok(e: &Expr, name: &str) -> bool {
            match &e.kind {
                ExprKind::Int(_)
                | ExprKind::UInt(_)
                | ExprKind::Float(_)
                | ExprKind::Bool(_)
                | ExprKind::Str(_)
                | ExprKind::MapLit { .. }
                | ExprKind::OptNone => true,
                ExprKind::Ident(id) => id != name,
                ExprKind::Index { object, index } => {
                    let obj_ok = matches!(&object.kind, ExprKind::Ident(id) if id == name)
                        || expr_ok(object, name);
                    obj_ok && expr_ok(index, name)
                }
                ExprKind::MethodCall { receiver, method, args } => {
                    if matches!(method.as_str(), "len" | "is_empty")
                        && args.is_empty()
                        && matches!(&receiver.kind, ExprKind::Ident(id) if id == name)
                    {
                        return true;
                    }
                    expr_ok(receiver, name) && args.iter().all(|a| expr_ok(a, name))
                }
                ExprKind::FStr(parts) => parts.iter().all(|p| match p {
                    FStrPart::Literal(_) => true,
                    FStrPart::Expr(inner) => expr_ok(inner, name),
                }),
                ExprKind::Call { args, .. } => args.iter().all(|a| expr_ok(a, name)),
                ExprKind::Binary { left, right, .. }
                | ExprKind::Range { start: left, end: right, .. } => {
                    expr_ok(left, name) && expr_ok(right, name)
                }
                ExprKind::Unary { expr: i, .. }
                | ExprKind::Cast { expr: i, .. }
                | ExprKind::FieldAccess { object: i, .. }
                | ExprKind::OptSome(i)
                | ExprKind::ResOk(i)
                | ExprKind::ResErr(i)
                | ExprKind::Try(i)
                | ExprKind::Spawn(i)
                | ExprKind::Await(i) => expr_ok(i, name),
                ExprKind::StructLit { fields, .. } => fields.iter().all(|(_, v)| expr_ok(v, name)),
                ExprKind::EnumLit { payload, .. } => {
                    payload.as_deref().map_or(true, |p| expr_ok(p, name))
                }
                ExprKind::VecLit { elems, .. } => elems.iter().all(|v| expr_ok(v, name)),
                ExprKind::If { cond, then_expr, else_expr } => {
                    expr_ok(cond, name)
                        && expr_ok(then_expr, name)
                        && expr_ok(else_expr, name)
                }
                ExprKind::MatchExpr { scrutinee, arms } => {
                    expr_ok(scrutinee, name)
                        && arms.iter().all(|arm| {
                            arm.guard.as_ref().map_or(true, |g| expr_ok(g, name))
                                && expr_ok(&arm.expr, name)
                        })
                }
                ExprKind::Closure { body, .. } => {
                    CGen::ident_strictly_readonly_vec_in_stmts(body, name)
                }
            }
        }
        fn root_ident(e: &Expr) -> Option<&str> {
            match &e.kind {
                ExprKind::Ident(id) => Some(id.as_str()),
                ExprKind::Index { object: base, .. }
                | ExprKind::FieldAccess { object: base, .. } => root_ident(base),
                _ => None,
            }
        }
        for s in stmts {
            let ok = match s {
                Stmt::Let { name: lhs, value, .. } => {
                    if lhs == name {
                        return false;
                    }
                    expr_ok(value, name)
                }
                Stmt::Assign { name: lhs, value, .. } => lhs != name && expr_ok(value, name),
                Stmt::FieldAssign { object, value, .. } => object != name && expr_ok(value, name),
                Stmt::IndexAssign { target, value, .. } => {
                    root_ident(target) != Some(name)
                        && expr_ok(target, name)
                        && expr_ok(value, name)
                }
                Stmt::Return { value, .. } => {
                    value.as_ref().map_or(true, |e| expr_ok(e, name))
                }
                Stmt::Expr { expr: e, .. } => expr_ok(e, name),
                Stmt::If { cond, then_body, else_body, .. } => {
                    expr_ok(cond, name)
                        && Self::ident_strictly_readonly_vec_in_stmts(then_body, name)
                        && Self::ident_strictly_readonly_vec_in_stmts(else_body, name)
                }
                Stmt::While { cond, invariants, body, .. } => {
                    expr_ok(cond, name)
                        && invariants.iter().all(|inv| expr_ok(inv, name))
                        && Self::ident_strictly_readonly_vec_in_stmts(body, name)
                }
                Stmt::For { iter, invariants, body, .. } => {
                    expr_ok(iter, name)
                        && invariants.iter().all(|inv| expr_ok(inv, name))
                        && Self::ident_strictly_readonly_vec_in_stmts(body, name)
                }
                Stmt::Match { scrutinee, arms, .. } => {
                    expr_ok(scrutinee, name)
                        && arms.iter().all(|arm| {
                            arm.guard.as_ref().map_or(true, |g| expr_ok(g, name))
                                && Self::ident_strictly_readonly_vec_in_stmts(&arm.body, name)
                        })
                }
                Stmt::Scope { body, .. } => {
                    Self::ident_strictly_readonly_vec_in_stmts(body, name)
                }
                Stmt::Defer { body, .. } => {
                    Self::ident_strictly_readonly_vec_in_stmts(std::slice::from_ref(body.as_ref()), name)
                }
                Stmt::Mock { handlers, body, .. } => {
                    handlers.iter().all(|h| expr_ok(&h.handler, name))
                        && Self::ident_strictly_readonly_vec_in_stmts(body, name)
                }
                Stmt::Spawn { args, .. } => args.iter().all(|a| expr_ok(a, name)),
                Stmt::Continue { .. } | Stmt::Break { .. } => true,
            };
            if !ok {
                return false;
            }
        }
        true
    }

    fn param_can_restrict(&self, f: &FnDecl, idx: usize) -> bool {
        if !self.release_hints || f.is_extern || f.is_c_abi {
            return false;
        }
        let p = &f.params[idx];
        match &p.ty {
            Type::MutPtrT(_) => {
                let raw_ptrs = f
                    .params
                    .iter()
                    .filter(|q| matches!(q.ty, Type::Ptr | Type::PtrT(_) | Type::MutPtrT(_)))
                    .count();
                raw_ptrs == 1
            }
            Type::PtrT(_) => {
                !f.params
                    .iter()
                    .any(|q| matches!(q.ty, Type::Ptr | Type::MutPtrT(_)))
            }
            Type::Vec(_) => {
                // ISO C99 6.7.3.1 soundness:
                // 1. `p` must be strictly read-only in `f.body` (never mutated,
                //    never copied/inc'd on hdr.rc, never escaped/returned).
                // 2. Every other parameter must either be a pure scalar or also a
                //    strictly read-only `Vec` (with no side-effecting `uses`),
                //    guaranteeing no object accessed through `p` can be modified
                //    during execution of `f` even if the caller passes aliases.
                if !Self::ident_strictly_readonly_vec_in_stmts(&f.body, &p.name) {
                    return false;
                }
                if !f.uses.is_empty() {
                    return false;
                }
                f.params.iter().enumerate().all(|(j, q)| {
                    j == idx
                        || Self::ty_is_pure_scalar(&q.ty)
                        || (matches!(q.ty, Type::Vec(_))
                            && Self::ident_strictly_readonly_vec_in_stmts(&f.body, &q.name))
                })
            }
            _ => false,
        }
    }

    fn fn_sig_c(&self, f: &FnDecl) -> String {
        let params: Vec<String> = f
            .params
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let ct = self.c_type(&p.ty);
                if self.param_can_restrict(f, i) {
                    format!("{} restrict {}", ct, p.name)
                } else {
                    format!("{} {}", ct, p.name)
                }
            })
            .collect();
        let pstr = if params.is_empty() {
            if f.is_variadic { "...".to_string() } else { "void".to_string() }
        } else if f.is_variadic {
            format!("{}, ...", params.join(", "))
        } else {
            params.join(", ")
        };
        if f.is_extern {
            let link_name = f.link_name.clone().unwrap_or_else(|| crate::loader::extern_link_name(&f.name).to_string());
            format!("{} {}({})", self.c_type(&f.ret_ty), link_name, pstr)
        } else if f.is_c_abi {
            let export_name = f.export_name.clone().unwrap_or_else(|| f.name.clone());
            format!("{} {}({})", self.c_type(&f.ret_ty), export_name, pstr)
        } else {
            format!("{} nc_fn_{}({})", self.c_type(&f.ret_ty), f.name, pstr)
        }
    }

    const NC_STR_IMMORTAL: &'static str = "nc_str_immortal";
    const NC_RC_BORROWED: &'static str = "nc_rc_borrowed";

    fn is_non_owning_rc_tag(cty: &str) -> bool {
        cty == Self::NC_STR_IMMORTAL || cty == Self::NC_RC_BORROWED
    }

    fn is_immortal_str_name(&self, name: &str) -> bool {
        self.rc_scopes
            .iter()
            .rev()
            .flat_map(|sc| sc.iter().rev())
            .find(|(vn, _)| vn == name)
            .map(|(_, cty)| cty == Self::NC_STR_IMMORTAL)
            .unwrap_or(false)
    }

    fn is_immortal_str_expr(&self, kind: &ExprKind) -> bool {
        match kind {
            ExprKind::Str(_) => true,
            ExprKind::FStr(parts) => {
                parts.is_empty()
                    || (parts.len() == 1 && matches!(parts[0], FStrPart::Literal(_)))
            }
            ExprKind::Ident(name) => self.is_immortal_str_name(name),
            _ => false,
        }
    }

    /// Checks every `pre` clause on entry. `shown_name` is the name reported on failure.
    fn emit_preconditions(&mut self, f: &FnDecl, shown_name: &str) {
        for pre in &f.pre {
            let mut prelude = String::new();
            let cond_c = self.emit_expr(&pre.expr, f, 1, &mut prelude);
            self.out.push_str(&prelude);
            self.out.push_str(&format!(
                "    if (!({})) {{ nc_contract_fail(\"pre\", \"{}\", \"{}\", {}); }}\n",
                cond_c,
                c_escape(shown_name),
                c_escape(&pre.raw),
                pre.span.line
            ));
        }
    }

    fn begin_temp_drops(&mut self) {
        self.temp_drops.push(Vec::new());
    }

    fn end_temp_drops(&mut self, indent: usize) {
        let mut buf = String::new();
        self.emit_temp_drops_into(&mut buf, indent);
        self.out.push_str(&buf);
    }

    fn emit_temp_drops_into(&mut self, out: &mut String, indent: usize) {
        let pad = "    ".repeat(indent);
        if let Some(temps) = self.temp_drops.pop() {
            for (tmp, ct) in temps.into_iter().rev() {
                out.push_str(&format!("{pad}{ct}_dec({tmp});\n"));
            }
        }
    }

    /// `&&` / `||` evaluate the right operand only when needed. Its prelude (owned temporaries
    /// and their drops) therefore runs inside a guarded block instead of before the expression.
    fn emit_short_circuit(
        &mut self,
        op: BinOp,
        left: &Expr,
        right: &Expr,
        f: &FnDecl,
        indent: usize,
        prelude: &mut String,
    ) -> String {
        let lc = self.emit_expr(left, f, indent, prelude);
        self.begin_temp_drops();
        let mut rhs_prelude = String::new();
        let rc = self.emit_expr(right, f, indent + 1, &mut rhs_prelude);
        if rhs_prelude.is_empty() && self.temp_drops.last().is_some_and(Vec::is_empty) {
            self.temp_drops.pop();
            return format!("({} {} {})", lc, op.symbol(), rc);
        }
        let pad = "    ".repeat(indent);
        let res = self.fresh_tmp("sc");
        let guard = if op == BinOp::And {
            res.clone()
        } else {
            format!("!{res}")
        };
        prelude.push_str(&format!("{pad}bool {res} = {lc};\n{pad}if ({guard}) {{\n"));
        prelude.push_str(&rhs_prelude);
        prelude.push_str(&format!("{pad}    {res} = {rc};\n"));
        self.emit_temp_drops_into(prelude, indent + 1);
        prelude.push_str(&format!("{pad}}}\n"));
        res
    }

    fn maybe_materialize_temp(
        &mut self,
        expr: &Expr,
        c_val: String,
        indent: usize,
        prelude: &mut String,
    ) -> String {
        let owned_ty = self
            .type_info
            .expr_types
            .get(&expr.span)
            .filter(|ty| match ty {
                Type::Str
                | Type::Opt(_)
                | Type::Res(_, _)
                | Type::Secret(_)
                | Type::Untrusted(_)
                | Type::Canary(_)
                | Type::Uncertain(_) => true,
                Type::Vec(_) | Type::Map(_, _) => true,
                Type::Named(name) => {
                    self.enums.contains_key(name) || self.structs.contains_key(name)
                }
                _ => false,
            })
            .filter(|ty| self.is_managed_ty(ty))
            .cloned();
        match owned_ty {
            Some(ty)
                if !self.temp_drops.is_empty()
                    && !self.borrows(&expr.kind)
                    && !self.is_immortal_str_expr(&expr.kind) =>
            {
                let pad = "    ".repeat(indent);
                let ct = self.c_type(&ty);
                let tmp = self.fresh_tmp("stmp");
                prelude.push_str(&format!("{pad}{ct} {tmp} = {c_val};\n"));
                if let Some(top) = self.temp_drops.last_mut() {
                    top.push((tmp.clone(), ct));
                }
                tmp
            }
            _ => c_val,
        }
    }

    /// Evaluates every index in a place expression, outermost container first.
    fn emit_place_indices(
        &mut self,
        place: &Expr,
        f: &FnDecl,
        indent: usize,
        prelude: &mut String,
        indices: &mut Vec<String>,
    ) {
        match &place.kind {
            ExprKind::FieldAccess { object, .. } => {
                self.emit_place_indices(object, f, indent, prelude, indices);
            }
            ExprKind::Index { object, index } => {
                if self.fast_element(object, index).is_some() {
                    // `emit_place` writes this index itself; it reads only loop constants.
                    indices.push(String::new());
                    return;
                }
                self.emit_place_indices(object, f, indent, prelude, indices);
                let idx_c = self.emit_expr(index, f, indent, prelude);
                let tmp = self.fresh_tmp("slot_idx");
                let pad = "    ".repeat(indent);
                prelude.push_str(&format!("{pad}int64_t {tmp} = {idx_c};\n"));
                indices.push(tmp);
            }
            _ => {}
        }
    }

    fn can_elide_overflow(&self, span: Span) -> bool {
        self.range_plan.can_elide_overflow(span)
            || self
                .fast_loop
                .as_ref()
                .is_some_and(|l| l.guard.plan.can_elide_overflow(span))
    }

    /// `v[index]` as a plain C access, if the test before the loop covers it.
    fn fast_element(&self, object: &Expr, index: &Expr) -> Option<String> {
        let fast = self.fast_loop.as_ref()?;
        let (vec, form) = fast.guard.covered(object, index)?;
        let data = &fast.data[vec];
        let counter = &fast.guard.counter;
        Some(match form {
            IndexForm::Counter => format!("{data}[{counter}]"),
            IndexForm::Offset(base) => format!("{data}[{base} + {counter}]"),
        })
    }

    /// Emits a loop twice behind one test, see `loop_guard`. Returns false when
    /// the loop should be emitted as usual.
    fn try_emit_split_loop(&mut self, stmt: &Stmt, f: &FnDecl, indent: usize) -> bool {
        // Debuggers map one line to one place, so debug builds keep one copy.
        if self.debug || self.in_split_loop {
            return false;
        }
        let types = &self.type_info.expr_types;
        let Some(guard) =
            loop_guard::plan_loop(stmt, &|span| types.get(&span).cloned(), &self.range_plan)
        else {
            return false;
        };
        let mut prelude = String::new();
        let start = self.emit_expr(&guard.start, f, indent, &mut prelude);
        let bound = self.emit_expr(&guard.bound, f, indent, &mut prelude);
        // With a start that is not negative, the second also makes `bound` positive for the tests below.
        let mut tests = Vec::new();
        if !matches!(guard.start.kind, ExprKind::Int(_)) {
            tests.push(format!("{start} >= 0"));
        }
        tests.push(format!("{start} < {bound}"));
        for e in &guard.small {
            let c = self.emit_expr(e, f, indent, &mut prelude);
            let max = loop_guard::SMALL;
            tests.push(format!("{c} >= -{max}LL && {c} <= {max}LL"));
        }
        for e in guard.offsets.values() {
            tests.push(format!("{} >= 0", self.emit_expr(e, f, indent, &mut prelude)));
        }
        let pad = "    ".repeat(indent);
        let mut setup = String::new();
        let mut data = HashMap::new();
        let any_written = guard.vecs.values().any(|v| v.written);
        let use_restrict = any_written && guard.vecs.len() <= 4;
        let restrict_kw = if use_restrict { "restrict " } else { "" };
        for (name, v) in &guard.vecs {
            tests.push(format!("{name} && {bound} <= {name}->len"));
            for form in &v.forms {
                if let IndexForm::Offset(base) = form {
                    tests.push(format!("{base} <= {name}->len - {bound}"));
                }
            }
            let Some(Type::Vec(elem)) = self.type_info.expr_types.get(&v.expr.span) else {
                return false;
            };
            let elem_c = self.c_type(elem);
            let vec_c = self.c_type(&Type::Vec(elem.clone()));
            let qualifier = if v.written {
                setup.push_str(&format!(
                    "{pad}    if (!nc_rc_is_unique(&{name}->hdr.rc)) {{ {name} = {vec_c}_clone_slow({name}); }}\n"
                ));
                ""
            } else {
                "const "
            };
            let tmp = self.fresh_tmp("data");
            setup.push_str(&format!(
                "{pad}    {qualifier}{elem_c}* {restrict_kw}{tmp} = {name}->data;\n"
            ));
            data.insert(name.clone(), tmp);
        }
        if use_restrict {
            let names: Vec<&String> = guard.vecs.keys().collect();
            for i in 0..names.len() {
                for j in (i + 1)..names.len() {
                    let (a, b) = (names[i], names[j]);
                    if guard.vecs[a].written || guard.vecs[b].written {
                        tests.push(format!("(const void*){a}->data != (const void*){b}->data"));
                    }
                }
            }
        }
        debug_assert!(prelude.is_empty(), "loop tests only read variables");

        self.out.push_str(&format!(
            "{pad}if (!NC_UNLIKELY(!({}))) {{\n{setup}",
            tests.join(" && ")
        ));
        self.in_split_loop = true;
        self.fast_loop = Some(FastLoop { guard, data });
        self.emit_stmt(stmt, f, indent + 1);
        self.fast_loop = None;
        self.out.push_str(&format!("{pad}}} else {{\n"));
        self.emit_stmt(stmt, f, indent + 1);
        self.in_split_loop = false;
        self.out.push_str(&format!("{pad}}}\n"));
        true
    }

    /// Returns a C lvalue for a place expression. Each vector on the path is made unique
    /// first, so a write never reaches another value that shares the same buffer.
    fn emit_place(
        &mut self,
        place: &Expr,
        indices: &mut std::vec::IntoIter<String>,
        indent: usize,
        prelude: &mut String,
    ) -> String {
        match &place.kind {
            ExprKind::Ident(name) => name.clone(),
            ExprKind::FieldAccess { object, field } => {
                let obj = self.emit_place(object, indices, indent, prelude);
                format!("({obj}).{field}")
            }
            ExprKind::Index { object, index } => {
                let vec_ty = self
                    .type_info
                    .expr_types
                    .get(&object.span)
                    .cloned()
                    .unwrap_or_else(|| Type::Vec(Box::new(Type::I64)));
                let elem_c = match &vec_ty {
                    Type::Vec(elem) => self.c_type(elem),
                    _ => unreachable!("checker only allows vec elements as places"),
                };
                let base = self.emit_place(object, indices, indent, prelude);
                let idx = indices.next().expect("one index per Index node");
                if let Some(element) = self.fast_element(object, index) {
                    return element;
                }
                let tmp = self.fresh_tmp("slot");
                let pad = "    ".repeat(indent);
                prelude.push_str(&format!(
                    "{pad}{elem_c}* {tmp} = {}_slot(&({base}), {idx});\n",
                    self.c_type(&vec_ty)
                ));
                format!("(*{tmp})")
            }
            _ => unreachable!("checker rejects temporaries as places"),
        }
    }

    fn emit_scrutinee_drop(
        &self,
        ty: &Type,
        scrutinee: &Expr,
        tmp: &str,
        pad: &str,
        out: &mut String,
    ) {
        if self.borrows(&scrutinee.kind) {
            return;
        }
        if self.is_managed_ty(ty) {
            let ct = self.c_type(ty);
            out.push_str(&format!("{pad}{ct}_dec({tmp});\n"));
        }
    }

    /// True when the value of `kind` is read out of something that still owns it,
    /// so whoever keeps it must take a reference of its own.
    fn is_borrowed_str_uwo<'b>(&self, kind: &'b ExprKind) -> Option<&'b str> {
        if let ExprKind::MethodCall { receiver, method, args } = kind {
            if method == "unwrap_or" && args.len() == 1 && self.is_immortal_str_expr(&args[0].kind) {
                if let ExprKind::MethodCall { receiver: cont, method: gm, .. } = &receiver.kind {
                    if matches!(gm.as_str(), "get" | "first" | "last") {
                        if let ExprKind::Ident(vec_name) = &cont.kind {
                            if matches!(
                                self.type_info.expr_types.get(&cont.span),
                                Some(Type::Vec(elem)) if **elem == Type::Str
                            ) {
                                return Some(vec_name.as_str());
                            }
                        }
                    }
                }
            }
        }
        None
    }

    fn expr_mutates_ident(e: &Expr, target: &str) -> bool {
        match &e.kind {
            ExprKind::MethodCall { receiver, method, args } => {
                if let ExprKind::Ident(r) = &receiver.kind {
                    if r == target
                        && !matches!(method.as_str(), "get" | "len" | "is_empty" | "first" | "last")
                    {
                        return true;
                    }
                }
                Self::expr_mutates_ident(receiver, target)
                    || args.iter().any(|a| Self::expr_mutates_ident(a, target))
            }
            ExprKind::Call { args, .. } => args.iter().any(|a| Self::expr_mutates_ident(a, target)),
            ExprKind::Binary { left, right, .. } => {
                Self::expr_mutates_ident(left, target) || Self::expr_mutates_ident(right, target)
            }
            ExprKind::Unary { expr: inner, .. } => Self::expr_mutates_ident(inner, target),
            ExprKind::Index { object, index } => {
                Self::expr_mutates_ident(object, target) || Self::expr_mutates_ident(index, target)
            }
            ExprKind::FieldAccess { object, .. } => Self::expr_mutates_ident(object, target),
            ExprKind::Try(inner) => Self::expr_mutates_ident(inner, target),
            ExprKind::MatchExpr { scrutinee, arms } => {
                Self::expr_mutates_ident(scrutinee, target)
                    || arms.iter().any(|a| Self::expr_mutates_ident(&a.expr, target))
            }
            ExprKind::If { cond, then_expr, else_expr } => {
                Self::expr_mutates_ident(cond, target)
                    || Self::expr_mutates_ident(then_expr, target)
                    || Self::expr_mutates_ident(else_expr, target)
            }
            ExprKind::StructLit { fields, .. } => {
                fields.iter().any(|(_, v)| Self::expr_mutates_ident(v, target))
            }
            ExprKind::VecLit { elems, .. } => {
                elems.iter().any(|v| Self::expr_mutates_ident(v, target))
            }
            ExprKind::Int(_) | ExprKind::Float(_) | ExprKind::Bool(_) | ExprKind::Str(_) | ExprKind::Ident(_) => false,
            _ => true,
        }
    }

    fn stmts_mutate_ident(stmts: &[Stmt], target: &str) -> bool {
        for s in stmts {
            match s {
                Stmt::Assign { name, value, .. } => {
                    if name == target || Self::expr_mutates_ident(value, target) {
                        return true;
                    }
                }
                Stmt::IndexAssign { target: tgt, value, .. } => {
                    if Self::expr_mentions_ident(tgt, target)
                        || Self::expr_mutates_ident(value, target)
                    {
                        return true;
                    }
                }
                Stmt::FieldAssign { object, value, .. } => {
                    if object == target || Self::expr_mutates_ident(value, target) {
                        return true;
                    }
                }
                Stmt::Let { value, .. } => {
                    if Self::expr_mutates_ident(value, target) {
                        return true;
                    }
                }
                Stmt::Expr { expr, .. } => {
                    if Self::expr_mutates_ident(expr, target) {
                        return true;
                    }
                }
                Stmt::Return { value: Some(v), .. } => {
                    if Self::expr_mutates_ident(v, target) {
                        return true;
                    }
                }
                Stmt::Return { value: None, .. } | Stmt::Break { .. } | Stmt::Continue { .. } => {}
                Stmt::While { cond, body, .. } => {
                    if Self::expr_mutates_ident(cond, target) || Self::stmts_mutate_ident(body, target) {
                        return true;
                    }
                }
                Stmt::For { iter, body, .. } => {
                    if Self::expr_mutates_ident(iter, target) || Self::stmts_mutate_ident(body, target) {
                        return true;
                    }
                }
                Stmt::If { cond, then_body, else_body, .. } => {
                    if Self::expr_mutates_ident(cond, target)
                        || Self::stmts_mutate_ident(then_body, target)
                        || Self::stmts_mutate_ident(else_body, target)
                    {
                        return true;
                    }
                }
                Stmt::Match { scrutinee, arms, .. } => {
                    if Self::expr_mutates_ident(scrutinee, target)
                        || arms.iter().any(|a| Self::stmts_mutate_ident(&a.body, target))
                    {
                        return true;
                    }
                }
                Stmt::Defer { body, .. } => {
                    if Self::stmts_mutate_ident(std::slice::from_ref(body.as_ref()), target) {
                        return true;
                    }
                }
                _ => return true,
            }
        }
        false
    }

    fn borrows(&self, kind: &ExprKind) -> bool {
        if self.is_borrowed_str_uwo(kind).is_some() {
            return true;
        }
        match kind {
            // `vec.first()` and `vec.last()` hand out the element itself, like `get`.
            ExprKind::MethodCall { receiver, method, .. }
                if matches!(method.as_str(), "first" | "last") =>
            {
                matches!(self.type_info.expr_types.get(&receiver.span), Some(Type::Vec(_)))
            }
            ExprKind::Index { object, .. }
                if matches!(self.type_info.expr_types.get(&object.span), Some(Type::Str)) =>
            {
                false
            }
            ExprKind::Try(inner) => self.borrows(&inner.kind),
            _ => Self::is_borrowed_alias(kind),
        }
    }

    fn is_borrowed_alias(kind: &ExprKind) -> bool {
        match kind {
            ExprKind::Ident(_) | ExprKind::FieldAccess { .. } | ExprKind::Index { .. } => true,
            ExprKind::Call { callee, .. } => {
                matches!(callee.as_str(), "trust" | "declassify" | "settle")
            }
            ExprKind::MethodCall { method, args, .. } => (method == "get" && args.len() == 1) || method == "at",
            ExprKind::Try(inner) => Self::is_borrowed_alias(&inner.kind),
            _ => false,
        }
    }

    fn is_self_str_concat(name: &str, kind: &ExprKind) -> bool {
        match kind {
            ExprKind::Call { callee, args } if args.len() == 2 && callee == "str_concat" => {
                matches!(&args[0].kind, ExprKind::Ident(arg0) if arg0 == name)
            }
            _ => false,
        }
    }

    fn is_self_rc_update(name: &str, kind: &ExprKind) -> bool {
        match kind {
            ExprKind::MethodCall {
                receiver, method, ..
            } if matches!(method.as_str(), "push" | "append" | "extend" | "set") => match &receiver.kind {
                ExprKind::Ident(r) => r == name,
                other => Self::is_self_rc_update(name, other),
            },
            _ => false,
        }
    }

    /// Whether a value built around `payload` must take its own reference to it.
    fn payload_needs_retain(&mut self, payload: &Expr, ty: &Type) -> bool {
        let returned = self.returned_payloads.contains(&payload.span);
        self.is_managed_ty(ty) && self.value_needs_retain(&payload.kind, returned)
    }

    fn value_needs_retain(&mut self, kind: &ExprKind, returned: bool) -> bool {
        match kind {
            ExprKind::Ident(name) => {
                if self.is_borrowed_binding(name) {
                    return true;
                }
                let tag = self
                    .rc_scopes
                    .iter()
                    .rev()
                    .flat_map(|sc| sc.iter().rev())
                    .find(|(vn, _)| vn == name)
                    .map(|(_, tag)| tag.as_str());
                match tag {
                    Some(Self::NC_STR_IMMORTAL) => false,
                    Some(Self::NC_RC_BORROWED) | None => true,
                    Some(_) => !returned || !self.moved_locals.insert(name.clone()),
                }
            }
            _ => self.borrows(kind),
        }
    }

    /// Whether `name` resolves to a `match` or `for` binding rather than to a
    /// local of the same name in `rc_scopes`.
    fn is_borrowed_binding(&self, name: &str) -> bool {
        let Some((_, depth)) = self.borrowed_bindings.iter().rev().find(|(n, _)| n == name) else {
            return false;
        };
        !self.rc_scopes[(*depth).min(self.rc_scopes.len())..]
            .iter()
            .any(|sc| sc.iter().any(|(vn, _)| vn == name))
    }

    /// Mirrors `collect_returned_vars`: marks every payload that leaves the
    /// function as part of `expr`.
    fn mark_returned_payloads(&mut self, expr: &Expr) {
        match &expr.kind {
            ExprKind::OptSome(inner) | ExprKind::ResOk(inner) | ExprKind::ResErr(inner) => {
                self.returned_payloads.insert(inner.span);
                self.mark_returned_payloads(inner);
            }
            ExprKind::EnumLit {
                payload: Some(p), ..
            } => {
                self.returned_payloads.insert(p.span);
                self.mark_returned_payloads(p);
            }
            ExprKind::Call { callee, args }
                if matches!(
                    callee.as_str(),
                    "uncertain" | "secret" | "untrusted" | "canary"
                ) =>
            {
                for arg in args {
                    self.returned_payloads.insert(arg.span);
                    self.mark_returned_payloads(arg);
                }
            }
            ExprKind::StructLit { fields, .. } => {
                for (_, value) in fields {
                    self.mark_returned_payloads(value);
                }
            }
            ExprKind::VecLit { elems, .. } => {
                for elem in elems {
                    self.mark_returned_payloads(elem);
                }
            }
            ExprKind::MatchExpr { arms, .. } => {
                for arm in arms {
                    self.mark_returned_payloads(&arm.expr);
                }
            }
            _ => {}
        }
    }

    fn collect_returned_vars(expr: &Expr, out: &mut Vec<String>) {
        match &expr.kind {
            ExprKind::Ident(v) => out.push(v.clone()),
            ExprKind::OptSome(inner) | ExprKind::ResOk(inner) | ExprKind::ResErr(inner) => {
                Self::collect_returned_vars(inner, out);
            }
            ExprKind::StructLit { fields, .. } => {
                for (_, fval) in fields {
                    if !Self::is_borrowed_alias(&fval.kind) {
                        Self::collect_returned_vars(fval, out);
                    }
                }
            }
            ExprKind::EnumLit {
                payload: Some(p), ..
            } => {
                Self::collect_returned_vars(p, out);
            }
            ExprKind::VecLit { elems, .. } => {
                for e in elems {
                    Self::collect_returned_vars(e, out);
                }
            }
            ExprKind::MatchExpr { arms, .. } => {
                for arm in arms {
                    Self::collect_returned_vars(&arm.expr, out);
                }
            }
            ExprKind::Call { callee, args }
                if matches!(
                    callee.as_str(),
                    "uncertain" | "secret" | "untrusted" | "canary"
                ) =>
            {
                for a in args {
                    Self::collect_returned_vars(a, out);
                }
            }
            _ => {}
        }
    }

    fn emit_top_defers(&mut self, f: &FnDecl, indent: usize) {
        if let Some(dscope) = self.defer_scopes.pop() {
            for d in dscope.into_iter().rev() {
                self.emit_stmt(&d, f, indent);
            }
        }
    }

    fn emit_defers_from_depth(&mut self, f: &FnDecl, target_depth: usize, indent: usize) {
        let mut to_run = Vec::new();
        if target_depth < self.defer_scopes.len() {
            for dscope in self.defer_scopes.iter().skip(target_depth).rev() {
                for d in dscope.iter().rev() {
                    to_run.push(d.clone());
                }
            }
        }
        if to_run.is_empty() {
            return;
        }
        let saved = std::mem::take(&mut self.defer_scopes);
        for d in to_run {
            self.emit_stmt(&d, f, indent);
        }
        self.defer_scopes = saved;
    }

    fn emit_dec_all_scopes(&mut self, f: &FnDecl, indent: usize, skip_vars: &[String]) {
        self.emit_defers_from_depth(f, 0, indent);
        let pad = "    ".repeat(indent);
        let mut to_dec = Vec::new();
        for scope in self.rc_scopes.iter().rev() {
            for (vname, cty) in scope.iter().rev() {
                if Self::is_non_owning_rc_tag(cty) || skip_vars.iter().any(|s| s == vname) {
                    continue;
                }
                to_dec.push((vname.clone(), cty.clone()));
            }
        }
        let mut to_zero = Vec::new();
        for scope in self.zeroize_scopes.iter().rev() {
            for vname in scope.iter().rev() {
                if skip_vars.iter().any(|s| s == vname) {
                    continue;
                }
                to_zero.push(vname.clone());
            }
        }
        for (vname, cty) in to_dec {
            self.out
                .push_str(&format!("{}{}_dec({});\n", pad, cty, vname));
        }
        for vname in to_zero {
            self.out.push_str(&format!(
                "{}nc_secret_barrier(&{}, sizeof({}));\n{}nc_zeroize(&{}, sizeof({}));\n",
                pad, vname, vname, pad, vname, vname
            ));
        }
    }

    fn track_secret_parameters(&mut self, params: &[Param]) {
        let scope = self.zeroize_scopes.last_mut().expect("function cleanup scope");
        for param in params {
            if pqc::contains_secret(&param.ty) {
                scope.push(param.name.clone());
            }
        }
    }

    fn emit_dec_top_scope(&mut self, f: &FnDecl, indent: usize) {
        self.emit_top_defers(f, indent);
        let pad = "    ".repeat(indent);
        if let Some(scope) = self.rc_scopes.pop() {
            for (vname, cty) in scope.into_iter().rev() {
                if Self::is_non_owning_rc_tag(&cty) {
                    continue;
                }
                self.out
                    .push_str(&format!("{}{}_dec({});\n", pad, cty, vname));
            }
        }
        if let Some(zscope) = self.zeroize_scopes.pop() {
            for vname in zscope.into_iter().rev() {
                self.out.push_str(&format!(
                    "{}nc_secret_barrier(&{}, sizeof({}));\n{}nc_zeroize(&{}, sizeof({}));\n",
                    pad, vname, vname, pad, vname, vname
                ));
            }
        }
    }

    fn mock_restore_str(entries: &[MockRestoreEntry], pad: &str) -> String {
        let mut s = String::new();
        for e in entries.iter().rev() {
            s.push_str(&format!(
                "{}nc_mock_{}_fn = {};\n{}nc_mock_{}_env = {};\n",
                pad, e.op_name, e.prev_fn_var, pad, e.op_name, e.prev_env_var
            ));
        }
        s
    }

    fn emit_dec_to_depth(&mut self, f: &FnDecl, target_depth: usize, indent: usize) {
        self.emit_defers_from_depth(f, target_depth, indent);
        let pad = "    ".repeat(indent);
        for entries in self.mock_stack.iter().rev() {
            for e in entries.iter().rev() {
                if e.rc_depth >= target_depth {
                    self.out.push_str(&format!(
                        "{pad}nc_mock_{}_fn = {};\n{pad}nc_mock_{}_env = {};\n",
                        e.op_name, e.prev_fn_var, e.op_name, e.prev_env_var
                    ));
                }
            }
        }
        for (sname, depth) in self.scope_stack.iter().rev() {
            if *depth >= target_depth {
                self.out
                    .push_str(&format!("{pad}nc_scope_join(&{sname});\n"));
            }
        }
        for scope in self.rc_scopes.iter().skip(target_depth).rev() {
            for (vname, cty) in scope.iter().rev() {
                if Self::is_non_owning_rc_tag(&cty) {
                    continue;
                }
                self.out
                    .push_str(&format!("{}{}_dec({});\n", pad, cty, vname));
            }
        }
        for zscope in self.zeroize_scopes.iter().skip(target_depth).rev() {
            for vname in zscope.iter().rev() {
                self.out.push_str(&format!(
                    "{}nc_secret_barrier(&{}, sizeof({}));\n{}nc_zeroize(&{}, sizeof({}));\n",
                    pad, vname, vname, pad, vname, vname
                ));
            }
        }
    }

    fn match_stack_key_pattern(expr: &Expr) -> Option<(bool, &str, &Expr)> {
        // Returns Some((lit_first, lit, i64_expr))
        if let ExprKind::Call { callee, args } = &expr.kind {
            if callee == "str_concat" && args.len() == 2 {
                match (&args[0].kind, &args[1].kind) {
                    (
                        ExprKind::Str(lit),
                        ExprKind::Call {
                            callee: c2,
                            args: ia,
                        },
                    ) if c2 == "i64_to_str"
                        && ia.len() == 1
                        && lit.len() <= 200
                        && !lit.contains('\0') =>
                    {
                        return Some((true, lit.as_str(), &ia[0]));
                    }
                    (
                        ExprKind::Call {
                            callee: c2,
                            args: ia,
                        },
                        ExprKind::Str(lit),
                    ) if c2 == "i64_to_str"
                        && ia.len() == 1
                        && lit.len() <= 200
                        && !lit.contains('\0') =>
                    {
                        return Some((false, lit.as_str(), &ia[0]));
                    }
                    _ => {}
                }
            }
        }
        None
    }

    fn lookup_stack_key(&self, name: &str) -> Option<(String, String, String, String, String, String)> {
        for scope in self.ephemeral_stack_keys.iter().rev() {
            if let Some(entry) = scope.get(name) {
                return entry.clone();
            }
        }
        None
    }

    fn emit_stack_key_buf(
        &mut self,
        lit_first: bool,
        lit: &str,
        i64_expr: &Expr,
        prefix: &str,
        f: &FnDecl,
        indent: usize,
        prelude: &mut String,
    ) -> (String, String) {
        let pad = "    ".repeat(indent);
        let nv = self.emit_expr(i64_expr, f, indent, prelude);
        let kb = self.fresh_tmp(&format!("kb_{prefix}"));
        let kl = self.fresh_tmp(&format!("kl_{prefix}"));
        let cap = if lit.len() <= 40 { 64 } else { lit.len() + 24 };
        let esc = c_escape(lit);
        prelude.push_str(&format!("{pad}char {kb}[{cap}];\n"));
        if lit_first {
            prelude.push_str(&format!(
                "{pad}size_t {kl} = nc_fmt_lit_i64_stack({kb}, sizeof({kb}), \"{esc}\", {}U, ({nv}));\n",
                lit.len()
            ));
        } else {
            prelude.push_str(&format!(
                "{pad}size_t {kl} = nc_fmt_i64_lit_stack({kb}, sizeof({kb}), ({nv}), \"{esc}\", {}U);\n",
                lit.len()
            ));
        }
        (kb, kl)
    }

    fn is_safe_ephemeral_map_key_expr(&self, name: &str, expr: &Expr, uses: &mut usize) -> bool {
        match &expr.kind {
            ExprKind::Int(_)
            | ExprKind::UInt(_)
            | ExprKind::Float(_)
            | ExprKind::Bool(_)
            | ExprKind::Str(_)
            | ExprKind::MapLit { .. }
            | ExprKind::OptNone => true,
            ExprKind::Ident(id) => id != name,
            ExprKind::FStr(parts) => parts.iter().all(|p| match p {
                FStrPart::Literal(_) => true,
                FStrPart::Expr(e) => self.is_safe_ephemeral_map_key_expr(name, e, uses),
            }),
            ExprKind::Unary { expr: e, .. }
            | ExprKind::Cast { expr: e, .. }
            | ExprKind::FieldAccess { object: e, .. }
            | ExprKind::OptSome(e)
            | ExprKind::ResOk(e)
            | ExprKind::ResErr(e)
            | ExprKind::Try(e)
            | ExprKind::Spawn(e)
            | ExprKind::Await(e) => self.is_safe_ephemeral_map_key_expr(name, e, uses),
            ExprKind::Binary { left, right, .. }
            | ExprKind::Index {
                object: left,
                index: right,
            }
            | ExprKind::Range {
                start: left,
                end: right,
                ..
            } => {
                self.is_safe_ephemeral_map_key_expr(name, left, uses)
                    && self.is_safe_ephemeral_map_key_expr(name, right, uses)
            }
            ExprKind::Call { callee, args, .. } => {
                if callee == "str_len" && args.len() == 1 {
                    if matches!(&args[0].kind, ExprKind::Ident(id) if id == name) {
                        *uses += 1;
                        return true;
                    }
                }
                args.iter()
                    .all(|a| self.is_safe_ephemeral_map_key_expr(name, a, uses))
            }
            ExprKind::VecLit { elems: args, .. } => args
                .iter()
                .all(|a| self.is_safe_ephemeral_map_key_expr(name, a, uses)),
            ExprKind::StructLit { fields, .. } => fields
                .iter()
                .all(|(_, e)| self.is_safe_ephemeral_map_key_expr(name, e, uses)),
            ExprKind::EnumLit { payload, .. } => payload
                .as_ref()
                .map_or(true, |e| self.is_safe_ephemeral_map_key_expr(name, e, uses)),
            ExprKind::If {
                cond,
                then_expr,
                else_expr,
            } => {
                self.is_safe_ephemeral_map_key_expr(name, cond, uses)
                    && self.is_safe_ephemeral_map_key_expr(name, then_expr, uses)
                    && self.is_safe_ephemeral_map_key_expr(name, else_expr, uses)
            }
            ExprKind::MatchExpr { scrutinee, arms } => {
                if !self.is_safe_ephemeral_map_key_expr(name, scrutinee, uses) {
                    return false;
                }
                for arm in arms {
                    let mut binds = Vec::new();
                    arm.pattern.collect_bindings(&mut binds);
                    if binds.iter().any(|b| b == name) {
                        return false;
                    }
                    if let Some(g) = &arm.guard {
                        if !self.is_safe_ephemeral_map_key_expr(name, g, uses) {
                            return false;
                        }
                    }
                    if !self.is_safe_ephemeral_map_key_expr(name, &arm.expr, uses) {
                        return false;
                    }
                }
                true
            }
            ExprKind::MethodCall {
                receiver,
                method,
                args,
            } => {
                let is_str_map = matches!(
                    self.type_info.expr_types.get(&receiver.span),
                    Some(Type::Map(k, _)) if matches!(k.as_ref(), Type::Str)
                );
                let is_valid_key_op = is_str_map
                    && match method.as_str() {
                        "get" | "has" | "contains" => args.len() == 1,
                        "set" => args.len() == 2 && !self.writes_through_index(receiver),
                        _ => false,
                    };
                if is_valid_key_op
                    && matches!(&args[0].kind, ExprKind::Ident(id) if id == name)
                {
                    *uses += 1;
                    self.is_safe_ephemeral_map_key_expr(name, receiver, uses)
                        && args[1..]
                            .iter()
                            .all(|a| self.is_safe_ephemeral_map_key_expr(name, a, uses))
                } else {
                    self.is_safe_ephemeral_map_key_expr(name, receiver, uses)
                        && args
                            .iter()
                            .all(|a| self.is_safe_ephemeral_map_key_expr(name, a, uses))
                }
            }
            // Conservatively bail out if any closure exists in the remaining statements.
            ExprKind::Closure { .. } => false,
        }
    }

    fn is_safe_ephemeral_map_key_stmts(
        &self,
        name: &str,
        stmts: &[Stmt],
        uses: &mut usize,
    ) -> bool {
        for stmt in stmts {
            let ok = match stmt {
                Stmt::Let {
                    name: n, value, ..
                } => n != name && self.is_safe_ephemeral_map_key_expr(name, value, uses),
                Stmt::Assign {
                    name: n, value, ..
                } => n != name && self.is_safe_ephemeral_map_key_expr(name, value, uses),
                Stmt::FieldAssign { object, value, .. } => {
                    object != name && self.is_safe_ephemeral_map_key_expr(name, value, uses)
                }
                Stmt::IndexAssign { target, value, .. } => {
                    self.is_safe_ephemeral_map_key_expr(name, target, uses)
                        && self.is_safe_ephemeral_map_key_expr(name, value, uses)
                }
                Stmt::If {
                    cond,
                    then_body,
                    else_body,
                    ..
                } => {
                    self.is_safe_ephemeral_map_key_expr(name, cond, uses)
                        && self.is_safe_ephemeral_map_key_stmts(name, then_body, uses)
                        && self.is_safe_ephemeral_map_key_stmts(name, else_body, uses)
                }
                Stmt::While {
                    cond,
                    invariants,
                    body,
                    ..
                } => {
                    self.is_safe_ephemeral_map_key_expr(name, cond, uses)
                        && invariants
                            .iter()
                            .all(|e| self.is_safe_ephemeral_map_key_expr(name, e, uses))
                        && self.is_safe_ephemeral_map_key_stmts(name, body, uses)
                }
                Stmt::For {
                    var,
                    val_var,
                    iter,
                    invariants,
                    body,
                    ..
                } => {
                    var != name
                        && val_var.as_deref() != Some(name)
                        && self.is_safe_ephemeral_map_key_expr(name, iter, uses)
                        && invariants
                            .iter()
                            .all(|e| self.is_safe_ephemeral_map_key_expr(name, e, uses))
                        && self.is_safe_ephemeral_map_key_stmts(name, body, uses)
                }
                Stmt::Match {
                    scrutinee, arms, ..
                } => {
                    if !self.is_safe_ephemeral_map_key_expr(name, scrutinee, uses) {
                        false
                    } else {
                        let mut all_ok = true;
                        for arm in arms {
                            let mut binds = Vec::new();
                            arm.pattern.collect_bindings(&mut binds);
                            if binds.iter().any(|b| b == name) {
                                all_ok = false;
                                break;
                            }
                            if let Some(g) = &arm.guard {
                                if !self.is_safe_ephemeral_map_key_expr(name, g, uses) {
                                    all_ok = false;
                                    break;
                                }
                            }
                            if !self.is_safe_ephemeral_map_key_stmts(name, &arm.body, uses) {
                                all_ok = false;
                                break;
                            }
                        }
                        all_ok
                    }
                }
                Stmt::Scope { body, .. } => {
                    self.is_safe_ephemeral_map_key_stmts(name, body, uses)
                }
                Stmt::Defer { body, .. } => {
                    let before = *uses;
                    self.is_safe_ephemeral_map_key_stmts(
                        name,
                        std::slice::from_ref(body.as_ref()),
                        uses,
                    ) && *uses == before
                }
                Stmt::Mock { handlers, body, .. } => {
                    handlers
                        .iter()
                        .all(|h| self.is_safe_ephemeral_map_key_expr(name, &h.handler, uses))
                        && self.is_safe_ephemeral_map_key_stmts(name, body, uses)
                }
                Stmt::Spawn { args, .. } => args
                    .iter()
                    .all(|a| self.is_safe_ephemeral_map_key_expr(name, a, uses)),
                Stmt::Return { value, .. } => value
                    .as_ref()
                    .map_or(true, |e| self.is_safe_ephemeral_map_key_expr(name, e, uses)),
                Stmt::Continue { .. } | Stmt::Break { .. } => true,
                Stmt::Expr { expr, .. } => {
                    self.is_safe_ephemeral_map_key_expr(name, expr, uses)
                }
            };
            if !ok {
                return false;
            }
        }
        true
    }

    fn enter_stack_key_block(&mut self, stmts: &[Stmt]) -> Vec<Span> {
        self.ephemeral_stack_keys.push(HashMap::new());
        let mut added = Vec::new();
        for (i, stmt) in stmts.iter().enumerate() {
            if let Stmt::Let {
                mutable: false,
                name,
                ty,
                value,
                span,
            } = stmt
            {
                if Self::match_stack_key_pattern(value).is_some() {
                    let resolved_ty = self
                        .type_info
                        .let_types
                        .get(span)
                        .cloned()
                        .or_else(|| ty.clone())
                        .or_else(|| self.type_info.expr_types.get(&value.span).cloned())
                        .unwrap_or(Type::I64);
                    if resolved_ty == Type::Str {
                        let mut uses = 0usize;
                        if self.is_safe_ephemeral_map_key_stmts(name, &stmts[i + 1..], &mut uses)
                            && uses > 0
                            && self.eligible_stack_key_lets.insert(*span)
                        {
                            added.push(*span);
                        }
                    }
                } else if let Some(vec_name) = self.is_borrowed_str_uwo(&value.kind) {
                    if name != vec_name && !Self::stmts_mutate_ident(&stmts[i + 1..], vec_name) {
                        if self.eligible_borrowed_uwo_lets.insert(*span) {
                            added.push(*span);
                        }
                    }
                }
            }
        }
        added
    }

    fn exit_stack_key_block(&mut self, added: &[Span]) {
        self.ephemeral_stack_keys.pop();
        for sp in added {
            self.eligible_stack_key_lets.remove(sp);
            self.eligible_borrowed_uwo_lets.remove(sp);
        }
    }

    fn match_upsert_pair(&self, s0: &Stmt, s1: &Stmt) -> Option<(String, String)> {
        let Stmt::Expr {
            expr:
                Expr {
                    kind:
                        ExprKind::MethodCall {
                            receiver,
                            method,
                            args,
                        },
                    ..
                },
            ..
        } = s1
        else {
            return None;
        };
        if method != "set" || args.len() != 2 {
            return None;
        }
        let ExprKind::Ident(mname) = &receiver.kind else {
            return None;
        };
        let ExprKind::Ident(kname) = &args[0].kind else {
            return None;
        };
        if self.lookup_stack_key(kname).is_some() {
            return None;
        }
        let map_ty = self.type_info.expr_types.get(&receiver.span)?;
        let Type::Map(k_ty, v_ty) = map_ty else {
            return None;
        };
        if !matches!(k_ty.as_ref(), Type::Str | Type::I64)
            || !matches!(
                v_ty.as_ref(),
                Type::I64 | Type::U64 | Type::U32 | Type::F64 | Type::Bool | Type::Str
            )
        {
            return None;
        }
        let Stmt::Let {
            name: let_name,
            value,
            ..
        } = s0
        else {
            return None;
        };
        if let_name == mname || let_name == kname {
            return None;
        }
        if Self::stmts_mutate_ident(std::slice::from_ref(s0), mname)
            || Self::stmts_mutate_ident(std::slice::from_ref(s0), kname)
        {
            return None;
        }
        // Check that s0's value directly scrutinizes `m.get(k)` (e.g. `match m.get(k) { ... }` or `m.get(k).unwrap_or(...)`).
        let has_get = match &value.kind {
            ExprKind::MatchExpr { scrutinee, .. } => matches!(
                &scrutinee.kind,
                ExprKind::MethodCall { receiver: r, method: m, args: a }
                    if m == "get"
                        && a.len() == 1
                        && matches!(&r.kind, ExprKind::Ident(rn) if rn == mname)
                        && matches!(&a[0].kind, ExprKind::Ident(kn) if kn == kname)
            ),
            ExprKind::MethodCall {
                receiver: r,
                method: m,
                ..
            } if m == "unwrap_or" => matches!(
                &r.kind,
                ExprKind::MethodCall { receiver: r2, method: m2, args: a2 }
                    if m2 == "get"
                        && a2.len() == 1
                        && matches!(&r2.kind, ExprKind::Ident(rn) if rn == mname)
                        && matches!(&a2[0].kind, ExprKind::Ident(kn) if kn == kname)
            ),
            _ => false,
        };
        if has_get {
            Some((mname.clone(), kname.clone()))
        } else {
            None
        }
    }

    fn emit_stmts_with_stack_keys(&mut self, stmts: &[Stmt], f: &FnDecl, indent: usize) {
        let added = self.enter_stack_key_block(stmts);
        let pad = "    ".repeat(indent);
        let mut idx = 0usize;
        while idx < stmts.len() {
            if idx + 1 < stmts.len() && self.active_map_slot_hint.is_none() {
                if let Some((mname, kname)) = self.match_upsert_pair(&stmts[idx], &stmts[idx + 1]) {
                    let sh = self.fresh_tmp("msh");
                    let shv = self.fresh_tmp("mshv");
                    let ss = self.fresh_tmp("mss");
                    self.out.push_str(&format!(
                        "{pad}uint32_t {sh} = 0U; int {shv} = 0; int64_t {ss} = -1;
"
                    ));
                    self.active_map_slot_hint = Some((mname, kname, sh, shv, ss));
                    self.emit_stmt(&stmts[idx], f, indent);
                    self.emit_stmt(&stmts[idx + 1], f, indent);
                    self.active_map_slot_hint = None;
                    idx += 2;
                    continue;
                }
            }
            self.emit_stmt(&stmts[idx], f, indent);
            idx += 1;
        }
        self.exit_stack_key_block(&added);
    }

    fn emit_stmt(&mut self, stmt: &Stmt, f: &FnDecl, indent: usize) {
        self.emit_line_directive(Self::stmt_span(stmt));
        if matches!(stmt, Stmt::While { .. } | Stmt::For { .. })
            && self.try_emit_split_loop(stmt, f, indent)
        {
            return;
        }
        let pad = "    ".repeat(indent);
        match stmt {
            Stmt::Let {
                mutable,
                name,
                ty,
                value,
                span,
                ..
            } => {
                if !*mutable && self.eligible_stack_key_lets.contains(span) {
                    if let Some((lit_first, lit, i64_expr)) = Self::match_stack_key_pattern(value) {
                        let mut prelude = String::new();
                        self.begin_temp_drops();
                        let (kb, kl) = self.emit_stack_key_buf(
                            lit_first,
                            lit,
                            i64_expr,
                            name,
                            f,
                            indent,
                            &mut prelude,
                        );
                        let kh = self.fresh_tmp(&format!("kh_{name}"));
                        let kh_set = self.fresh_tmp(&format!("khs_{name}"));
                        let kslot = self.fresh_tmp(&format!("kslot_{name}"));
                        let kmap = self.fresh_tmp(&format!("kmap_{name}"));
                        self.out.push_str(&prelude);
                        self.out.push_str(&format!("{pad}uint64_t {kh} = 0; (void){kh};\n"));
                        self.out.push_str(&format!("{pad}int {kh_set} = 0; (void){kh_set};\n"));
                        self.out.push_str(&format!("{pad}int64_t {kslot} = -1; (void){kslot};\n"));
                        self.out.push_str(&format!("{pad}void* {kmap} = NULL; (void){kmap};\n"));
                        self.end_temp_drops(indent);
                        if let Some(scope) = self.ephemeral_stack_keys.last_mut() {
                            scope.insert(name.clone(), Some((kb, kl, kh, kh_set, kslot, kmap)));
                        }
                        return;
                    }
                }
                if let Some(scope) = self.ephemeral_stack_keys.last_mut() {
                    scope.insert(name.clone(), None);
                }
                let resolved_ty = self
                    .type_info
                    .let_types
                    .get(span)
                    .cloned()
                    .or_else(|| ty.clone())
                    .or_else(|| self.type_info.expr_types.get(&value.span).cloned())
                    .unwrap_or(Type::I64);
                let ct = self.c_type(&resolved_ty);
                let mut prelude = String::new();
                self.begin_temp_drops();
                let val_c = self.emit_expr(value, f, indent, &mut prelude);
                if matches!(resolved_ty, Type::Fn(_, _, _)) {
                    self.fn_locals.insert(name.clone());
                }
                self.out.push_str(&prelude);
                let is_immortal_str =
                    resolved_ty == Type::Str && self.is_immortal_str_expr(&value.kind);
                // If aliasing an existing RC vec/map/str/struct variable or borrowing a field/index, increment refcount (Perceus RC)
                let is_managed = self.is_managed_ty(&resolved_ty);
                let src_ty_opt = self.type_info.expr_types.get(&value.span).cloned();
                let dyn_coerce = match (&resolved_ty, &src_ty_opt) {
                    (Type::DynTrait(tr_name), Some(src_ty)) if *src_ty != resolved_ty => {
                        let src_m = src_ty.c_mangled();
                        let src_c = self.c_type(src_ty);
                        let inner_arg = if self.is_managed_ty(src_ty) && self.borrows(&value.kind) {
                            format!("{src_c}_inc({val_c})")
                        } else {
                            val_c.clone()
                        };
                        Some(format!("NomancryDyn_{tr_name}_from_{src_m}({inner_arg})"))
                    }
                    _ => None,
                };
                let skip_for_uwo_borrow = dyn_coerce.is_none()
                    && !*mutable
                    && self.eligible_borrowed_uwo_lets.contains(span);
                let skip_for_borrow = skip_for_uwo_borrow
                    || (dyn_coerce.is_none()
                        && !*mutable
                        && matches!(&value.kind, ExprKind::Ident(_))
                        && self.perceus.can_skip_rc_inc(&f.name, &val_c));
                let needs_inc = dyn_coerce.is_none()
                    && is_managed
                    && self.borrows(&value.kind)
                    && !is_immortal_str
                    && !skip_for_borrow;
                if let Some(coerced) = dyn_coerce {
                    self.out
                        .push_str(&format!("{}{} {} = {};\n", pad, ct, name, coerced));
                } else if needs_inc {
                    self.out.push_str(&format!(
                        "{}{} {} = {}_inc({});\n",
                        pad, ct, name, ct, val_c
                    ));
                } else {
                    self.out
                        .push_str(&format!("{}{} {} = {};\n", pad, ct, name, val_c));
                }
                self.end_temp_drops(indent);
                if pqc::contains_secret(&resolved_ty) || matches!(resolved_ty, Type::Bytes(_)) {
                    if let Some(zscope) = self.zeroize_scopes.last_mut() {
                        zscope.push(name.clone());
                    }
                }
                if is_managed {
                    if let Some(scope) = self.rc_scopes.last_mut() {
                        let tag = if skip_for_borrow {
                            Self::NC_RC_BORROWED.to_string()
                        } else if is_immortal_str && !*mutable {
                            Self::NC_STR_IMMORTAL.to_string()
                        } else {
                            ct
                        };
                        scope.push((name.clone(), tag));
                    }
                }
            }
            Stmt::Assign { name, value, .. } => {
                if let Some(sb_var) = self.lookup_loop_strbuf(name).map(|s| s.to_string()) {
                    if let ExprKind::Call { callee, args } = &value.kind {
                        if callee == "str_concat" && args.len() == 2 {
                            let mut rhs_prelude = String::new();
                            self.begin_temp_drops();
                            let rhs_c = self.emit_expr(&args[1], f, indent, &mut rhs_prelude);
                            self.out.push_str(&rhs_prelude);
                            if let ExprKind::Str(lit) = &args[1].kind {
                                self.out.push_str(&format!(
                                    "{}nc_strbuf_t_append_lit(&{}, {}, {}U);\n",
                                    pad, sb_var, rhs_c, lit.len()
                                ));
                            } else {
                                self.out.push_str(&format!(
                                    "{}nc_strbuf_append_len(&{}, {}, nc_str_len_fast({}));\n",
                                    pad, sb_var, rhs_c, rhs_c
                                ));
                            }
                            self.end_temp_drops(indent);
                            return;
                        }
                    }
                }
                let mut prelude = String::new();
                self.begin_temp_drops();
                let val_c = self.emit_expr(value, f, indent, &mut prelude);
                self.out.push_str(&prelude);
                let rc_ct = self
                    .rc_scopes
                    .iter()
                    .rev()
                    .flat_map(|s| s.iter())
                    .find(|(vn, _)| vn == name)
                    .map(|(_, ct)| ct.clone());
                if let Some(ct) = rc_ct.filter(|c| !Self::is_non_owning_rc_tag(c)) {
                    if ct == "nc_str" {
                        if Self::is_self_str_concat(name, &value.kind)
                            && val_c.starts_with("nc_str_concat(")
                        {
                            let take_c = val_c.replacen(
                                "nc_str_concat(",
                                "nc_str_concat_take(",
                                1,
                            );
                            self.out.push_str(&format!("{}{} = {};\n", pad, name, take_c));
                        } else {
                            let skip_immortal = self.is_immortal_str_expr(&value.kind);
                            let rhs_c = if self.borrows(&value.kind) && !skip_immortal {
                                format!("{}_inc({})", ct, val_c)
                            } else {
                                val_c
                            };
                            let tmp = self.fresh_tmp("next_rc");
                            self.out.push_str(&format!(
                                "{}{{ {} {} = {}; {}_dec({}); {} = {}; }}\n",
                                pad, ct, tmp, rhs_c, ct, name, name, tmp
                            ));
                        }
                    } else if Self::is_self_rc_update(name, &value.kind) {
                        self.out
                            .push_str(&format!("{}{} = {};\n", pad, name, val_c));
                    } else {
                        let skip_immortal =
                            ct == "nc_str" && self.is_immortal_str_expr(&value.kind);
                        let rhs_c = if self.borrows(&value.kind) && !skip_immortal {
                            format!("{}_inc({})", ct, val_c)
                        } else {
                            val_c
                        };
                        let tmp = self.fresh_tmp("next_rc");
                        self.out.push_str(&format!(
                            "{}{{ {} {} = {}; {}_dec({}); {} = {}; }}\n",
                            pad, ct, tmp, rhs_c, ct, name, name, tmp
                        ));
                    }
                } else {
                    self.out
                        .push_str(&format!("{}{} = {};\n", pad, name, val_c));
                }
                self.end_temp_drops(indent);
            }
            Stmt::FieldAssign {
                object,
                fields,
                value,
                span,
                ..
            } => {
                let mut prelude = String::new();
                self.begin_temp_drops();
                let val_c = self.emit_expr(value, f, indent, &mut prelude);
                self.out.push_str(&prelude);
                let target_c = format!("{}.{}", object, fields.join("."));
                let val_ty = self.type_info.expr_types.get(&value.span).cloned();
                let boxed = self
                    .type_info
                    .field_assign_owners
                    .get(span)
                    .zip(fields.last())
                    .and_then(|(o, name)| {
                        let ty = self.field_ty(o, name)?;
                        Some((self.slot_box(o, true, &ty)?, ty))
                    });
                if let Some((bx, ty)) = boxed {
                    let ct = self.c_type(&ty);
                    let owned = if self.borrows(&value.kind) {
                        format!("{ct}_inc({val_c})")
                    } else {
                        val_c
                    };
                    let tmp = self.fresh_tmp("next_box");
                    self.out.push_str(&format!(
                        "{pad}{{ {bx} {tmp} = {bx}_new({owned}); {bx}_dec({target_c}); {target_c} = {tmp}; }}\n"
                    ));
                    self.end_temp_drops(indent);
                    return;
                }
                let rc_ct = val_ty
                    .filter(|t| self.is_managed_ty(t))
                    .map(|t| self.c_type(&t));
                if let Some(ct) = rc_ct {
                    let skip_immortal =
                        ct == "nc_str" && self.is_immortal_str_expr(&value.kind);
                    let rhs_c = if self.borrows(&value.kind) && !skip_immortal {
                        format!("{}_inc({})", ct, val_c)
                    } else {
                        val_c
                    };
                    let tmp = if ct == "nc_str" && fields.len() == 1 {
                        "_nc_next_s".to_string()
                    } else {
                        self.fresh_tmp("next_rc")
                    };
                    self.out.push_str(&format!(
                        "{}{{ {} {} = {}; {}_dec({}); {} = {}; }}\n",
                        pad, ct, tmp, rhs_c, ct, target_c, target_c, tmp
                    ));
                } else {
                    self.out
                        .push_str(&format!("{}{} = {};\n", pad, target_c, val_c));
                }
                self.end_temp_drops(indent);
            }
            Stmt::IndexAssign { target, value, .. } => {
                if let ExprKind::Index { object, index } = &target.kind {
                    if let ExprKind::Ident(mname) = &object.kind {
                        if let Some(ref mty @ Type::Map(ref kt, ref vt)) = self.type_info.expr_types.get(&object.span).cloned() {
                            let mut prelude = String::new();
                            self.begin_temp_drops();
                            let mc = self.c_type(mty);
                            let k_c = self.emit_expr(index, f, indent, &mut prelude);
                            let v_c = self.emit_expr(value, f, indent, &mut prelude);
                            let k_dec = if self.is_managed_ty(kt)
                                && !self.borrows(&index.kind)
                                && !self.is_immortal_str_expr(&index.kind)
                            {
                                Some((self.fresh_tmp("mkey"), self.c_type(kt)))
                            } else {
                                None
                            };
                            let v_dec = if self.is_managed_ty(vt)
                                && !self.borrows(&value.kind)
                                && !self.is_immortal_str_expr(&value.kind)
                            {
                                Some((self.fresh_tmp("mval"), self.c_type(vt)))
                            } else {
                                None
                            };
                            let k_arg = if let Some((ref tmp, ref ct)) = k_dec {
                                prelude.push_str(&format!("{pad}{ct} {tmp} = {k_c};\n"));
                                tmp.clone()
                            } else {
                                k_c
                            };
                            let v_arg = if let Some((ref tmp, ref ct)) = v_dec {
                                prelude.push_str(&format!("{pad}{ct} {tmp} = {v_c};\n"));
                                tmp.clone()
                            } else {
                                v_c
                            };
                            self.out.push_str(&prelude);
                            self.out.push_str(&format!("{pad}{mname} = {mc}_set({mname}, {k_arg}, {v_arg});\n"));
                            if let Some((tmp, ct)) = k_dec {
                                self.out.push_str(&format!("{pad}{ct}_dec({tmp});\n"));
                            }
                            if let Some((tmp, ct)) = v_dec {
                                self.out.push_str(&format!("{pad}{ct}_dec({tmp});\n"));
                            }
                            self.end_temp_drops(indent);
                            return;
                        }
                    }
                }
                let mut prelude = String::new();
                self.begin_temp_drops();
                // Indices and the value are evaluated before any element pointer is taken,
                // because evaluating them may reallocate the vector.
                let mut indices = Vec::new();
                self.emit_place_indices(target, f, indent, &mut prelude, &mut indices);
                let val_c = self.emit_expr(value, f, indent, &mut prelude);
                let place_ty = self
                    .type_info
                    .expr_types
                    .get(&target.span)
                    .cloned()
                    .unwrap_or(Type::I64);
                let val_ty = self
                    .type_info
                    .expr_types
                    .get(&value.span)
                    .cloned()
                    .unwrap_or_else(|| place_ty.clone());
                let owned_c = if self.is_managed_ty(&val_ty)
                    && self.borrows(&value.kind)
                    && !self.is_immortal_str_expr(&value.kind)
                {
                    format!("{}_inc({})", self.c_type(&val_ty), val_c)
                } else {
                    val_c
                };
                let owned_c = match (&place_ty, &val_ty) {
                    (Type::DynTrait(_), Type::DynTrait(_)) => owned_c,
                    (Type::DynTrait(tr), _) => {
                        format!("NomancryDyn_{}_from_{}({})", tr, val_ty.c_mangled(), owned_c)
                    }
                    _ => owned_c,
                };
                let mut ct = self.c_type(&place_ty);
                let mut owned_c = owned_c;
                if let ExprKind::FieldAccess { object, field } = &target.kind {
                    let owner = self
                        .type_info
                        .expr_types
                        .get(&object.span)
                        .and_then(Self::struct_name_of);
                    if let Some(bx) = owner.and_then(|o| {
                        let ty = self.field_ty(&o, field)?;
                        self.slot_box(&o, true, &ty)
                    }) {
                        owned_c = format!("{bx}_new({owned_c})");
                        ct = bx;
                    }
                }
                let new_tmp = self.fresh_tmp("elem_new");
                prelude.push_str(&format!("{pad}{ct} {new_tmp} = {owned_c};\n"));
                let place = self.emit_place(target, &mut indices.into_iter(), indent, &mut prelude);
                if self.is_managed_ty(&place_ty) {
                    let old_tmp = self.fresh_tmp("elem_old");
                    prelude.push_str(&format!("{pad}{ct} {old_tmp} = {place};\n"));
                    prelude.push_str(&format!("{pad}{place} = {new_tmp};\n"));
                    prelude.push_str(&format!("{pad}{ct}_dec({old_tmp});\n"));
                } else {
                    prelude.push_str(&format!("{pad}{place} = {new_tmp};\n"));
                }
                self.out.push_str(&prelude);
                self.end_temp_drops(indent);
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                let mut prelude = String::new();
                self.begin_temp_drops();
                let cond_c = self.emit_expr(cond, f, indent, &mut prelude);
                self.out.push_str(&prelude);
                let has_cond_temps = self
                    .temp_drops
                    .last()
                    .is_some_and(|v| !v.is_empty());
                if let Some((target_name, then_c, else_c)) =
                    self.try_match_i64_select(then_body, else_body)
                {
                    let cond_arg = if has_cond_temps || !self.expr_is_pure_leaf(cond) {
                        let ctmp = self.fresh_tmp("cond");
                        self.out
                            .push_str(&format!("{}bool {} = {};\n", pad, ctmp, cond_c));
                        if has_cond_temps {
                            self.end_temp_drops(indent);
                        } else {
                            self.temp_drops.pop();
                        }
                        ctmp
                    } else {
                        self.temp_drops.pop();
                        cond_c
                    };
                    self.out.push_str(&format!(
                        "{}{} = nc_i64_select({}, {}, {});\n",
                        pad, target_name, cond_arg, then_c, else_c
                    ));
                    return;
                }
                if has_cond_temps {
                    let ctmp = self.fresh_tmp("cond");
                    self.out
                        .push_str(&format!("{}bool {} = {};\n", pad, ctmp, cond_c));
                    self.end_temp_drops(indent);
                    self.out.push_str(&format!("{}if ({}) {{\n", pad, ctmp));
                } else {
                    self.temp_drops.pop();
                    self.out.push_str(&format!("{}if ({}) {{\n", pad, cond_c));
                }
                self.rc_scopes.push(Vec::new());
                self.zeroize_scopes.push(Vec::new());
                self.defer_scopes.push(Vec::new());
                self.emit_stmts_with_stack_keys(then_body, f, indent + 1);
                self.emit_dec_top_scope(f, indent + 1);
                self.out.push_str(&format!("{}}}", pad));
                if !else_body.is_empty() {
                    self.out.push_str(" else {\n");
                    self.rc_scopes.push(Vec::new());
                    self.zeroize_scopes.push(Vec::new());
                    self.defer_scopes.push(Vec::new());
                    self.emit_stmts_with_stack_keys(else_body, f, indent + 1);
                    self.emit_dec_top_scope(f, indent + 1);
                    self.out.push_str(&format!("{}}}", pad));
                }
                self.out.push('\n');
            }
            Stmt::While { cond, body, .. } => {
                // Hoist `str_len(v)` / `v.len()` for immutable `str` locals not reassigned/shadowed in body.
                let mut str_len_candidates = Vec::new();
                self.collect_str_len_idents_expr(cond, &mut str_len_candidates);
                for s in body {
                    self.collect_str_len_idents_stmt(s, &mut str_len_candidates);
                }
                let mut hoisted_map = HashMap::new();
                if !str_len_candidates.is_empty() {
                    let mut mutated = HashSet::new();
                    Self::collect_mutated_or_shadowed_idents(body, &mut mutated);
                    for var in str_len_candidates {
                        if !mutated.contains(&var) && self.lookup_hoisted_str_len(&var).is_none() {
                            let tmp = self.fresh_tmp("slen");
                            self.out.push_str(&format!(
                                "{}int64_t {} = nc_str_len({});\n",
                                pad, tmp, var
                            ));
                            hoisted_map.insert(var, tmp);
                        }
                    }
                }
                let has_hoisted = !hoisted_map.is_empty();
                if has_hoisted {
                    self.hoisted_str_lens.push(hoisted_map);
                }

                // Auto-lower pure `s = str_concat(s, rhs)` loops to zero-hash-lookup `nc_strbuf_t`.
                let mut loop_sb_map: HashMap<String, String> = HashMap::new();
                if !Self::stmt_has_return(body) {
                    let mut sb_candidates: Vec<String> = Vec::new();
                    for s in body {
                        if let Stmt::Assign { name, value, .. } = s {
                            if Self::is_self_str_concat(name, &value.kind)
                                && !sb_candidates.contains(name)
                                && self.lookup_loop_strbuf(name).is_none()
                                && self
                                    .rc_scopes
                                    .iter()
                                    .rev()
                                    .flat_map(|sc| sc.iter())
                                    .any(|(vn, ct)| vn == name && ct == "nc_str")
                            {
                                sb_candidates.push(name.clone());
                            }
                        }
                    }
                    for name in sb_candidates {
                        if !Self::expr_mentions_ident(cond, &name) {
                            let (cnt, ok) = Self::stmt_only_self_concat(body, &name);
                            if ok && cnt > 0 {
                                let sb_tmp = self.fresh_tmp(&format!("sb_{}", name));
                                self.out.push_str(&format!(
                                    "{}nc_strbuf_t {}; nc_strbuf_init(&{}); nc_strbuf_append_len(&{}, {}, nc_str_len_fast({}));\n",
                                    pad, sb_tmp, sb_tmp, sb_tmp, name, name
                                ));
                                loop_sb_map.insert(name, sb_tmp);
                            }
                        }
                    }
                }
                let has_loop_sbs = !loop_sb_map.is_empty();
                if has_loop_sbs {
                    self.loop_strbufs.push(loop_sb_map.clone());
                }

                let mut prelude = String::new();
                self.begin_temp_drops();
                let cond_c = self.emit_expr(cond, f, indent + 1, &mut prelude);
                let has_cond_temps = self
                    .temp_drops
                    .last()
                    .is_some_and(|v| !v.is_empty());
                if prelude.is_empty() && !has_cond_temps {
                    self.temp_drops.pop();
                    self.out
                        .push_str(&format!("{}while ({}) {{\n", pad, cond_c));
                } else {
                    let inner_pad = "    ".repeat(indent + 1);
                    let ctmp = self.fresh_tmp("wcond");
                    self.out.push_str(&format!("{}while (1) {{\n", pad));
                    self.out.push_str(&prelude);
                    self.out
                        .push_str(&format!("{}bool {} = {};\n", inner_pad, ctmp, cond_c));
                    self.end_temp_drops(indent + 1);
                    self.out
                        .push_str(&format!("{}if (!{}) {{ break; }}\n", inner_pad, ctmp));
                }
                self.loop_rc_depths.push(self.rc_scopes.len());
                self.rc_scopes.push(Vec::new());
                self.zeroize_scopes.push(Vec::new());
                self.defer_scopes.push(Vec::new());
                let collatz_exact_one = Self::match_while_gt_exact_one(cond);
                let mut collatz_var = Self::match_while_gt_one(cond).map(|s| s.to_string());
                let added_while_keys = self.enter_stack_key_block(body);
                let body_pad = "    ".repeat(indent + 1);
                let mut bidx = 0usize;
                while bidx < body.len() {
                    let s = &body[bidx];
                    if let Some(cv) = collatz_var.as_deref() {
                        if let Stmt::If {
                            cond: ic,
                            then_body,
                            else_body,
                            ..
                        } = s
                        {
                            let next_s = body.get(bidx + 1);
                            if let Some(consumed) =
                                self.try_emit_collatz_step_if(cv, ic, then_body, else_body, next_s, collatz_exact_one, indent + 1)
                            {
                                collatz_var = None;
                                bidx += consumed;
                                continue;
                            }
                        }
                        let mut stmt_mut = HashSet::new();
                        Self::collect_mutated_or_shadowed_idents(std::slice::from_ref(s), &mut stmt_mut);
                        if stmt_mut.contains(cv) {
                            collatz_var = None;
                        }
                    }
                    if bidx + 1 < body.len() && self.active_map_slot_hint.is_none() {
                        if let Some((mname, kname)) = self.match_upsert_pair(&body[bidx], &body[bidx + 1]) {
                            let sh = self.fresh_tmp("msh");
                            let shv = self.fresh_tmp("mshv");
                            let ss = self.fresh_tmp("mss");
                            self.out.push_str(&format!(
                                "{body_pad}uint32_t {sh} = 0U; int {shv} = 0; int64_t {ss} = -1;\n"
                            ));
                            self.active_map_slot_hint = Some((mname, kname, sh, shv, ss));
                            self.emit_stmt(&body[bidx], f, indent + 1);
                            self.emit_stmt(&body[bidx + 1], f, indent + 1);
                            self.active_map_slot_hint = None;
                            bidx += 2;
                            continue;
                        }
                    }
                    self.emit_stmt(s, f, indent + 1);
                    bidx += 1;
                }
                self.exit_stack_key_block(&added_while_keys);
                self.emit_dec_top_scope(f, indent + 1);
                self.loop_rc_depths.pop();
                if has_hoisted {
                    self.hoisted_str_lens.pop();
                }
                self.out.push_str(&format!("{}}}\n", pad));
                if has_loop_sbs {
                    self.loop_strbufs.pop();
                    for (name, sb_tmp) in &loop_sb_map {
                        let out_tmp = self.fresh_tmp("sb_out");
                        self.out.push_str(&format!(
                            "{}{{ nc_str {} = nc_strbuf_finish(&{}); nc_str_dec({}); {} = {}; }}\n",
                            pad, out_tmp, sb_tmp, name, name, out_tmp
                        ));
                    }
                }
            }
            Stmt::For {
                var,
                val_var,
                iter,
                invariants: _,
                body,
                span,
            } => {
                if let ExprKind::Range {
                    start,
                    end,
                    inclusive,
                } = &iter.kind
                {
                    let mut prelude = String::new();
                    self.begin_temp_drops();
                    let start_c = self.emit_expr(start, f, indent, &mut prelude);
                    let end_c = self.emit_expr(end, f, indent, &mut prelude);
                    self.out.push_str(&prelude);
                    let stmp = self.fresh_tmp("rstart");
                    let etmp = self.fresh_tmp("rend");
                    self.out.push_str(&format!("{}{{\n", pad));
                    self.out
                        .push_str(&format!("{}    int64_t {} = {};\n", pad, stmp, start_c));
                    self.out
                        .push_str(&format!("{}    int64_t {} = {};\n", pad, etmp, end_c));
                    // Before the body, which may return.
                    self.end_temp_drops(indent + 1);
                    if *inclusive {
                        let dtmp = self.fresh_tmp("rdone");
                        self.out
                            .push_str(&format!("{}    if ({} <= {}) {{\n", pad, stmp, etmp));
                        self.out.push_str(&format!(
                            "{}        for (int64_t {} = {}, {} = 0; !{}; {} = ({} == {}), {} = ({} ? {} : {} + 1)) {{\n",
                            pad, var, stmp, dtmp, dtmp, dtmp, var, etmp, var, dtmp, var, var
                        ));
                        self.loop_rc_depths.push(self.rc_scopes.len());
                        self.rc_scopes.push(Vec::new());
                        self.zeroize_scopes.push(Vec::new());
                        self.defer_scopes.push(Vec::new());
                        self.emit_stmts_with_stack_keys(body, f, indent + 3);
                        self.emit_dec_top_scope(f, indent + 3);
                        self.loop_rc_depths.pop();
                        self.out.push_str(&format!("{}        }}\n", pad));
                        self.out.push_str(&format!("{}    }}\n", pad));
                    } else {
                        self.out.push_str(&format!(
                            "{}    for (int64_t {} = {}; {} < {}; {}++) {{\n",
                            pad, var, stmp, var, etmp, var
                        ));
                        self.loop_rc_depths.push(self.rc_scopes.len());
                        self.rc_scopes.push(Vec::new());
                        self.zeroize_scopes.push(Vec::new());
                        self.defer_scopes.push(Vec::new());
                        self.emit_stmts_with_stack_keys(body, f, indent + 2);
                        self.emit_dec_top_scope(f, indent + 2);
                        self.loop_rc_depths.pop();
                        self.out.push_str(&format!("{}    }}\n", pad));
                    }
                    self.out.push_str(&format!("{}}}\n", pad));
                } else {
                    let mut prelude = String::new();
                    self.begin_temp_drops();
                    let iter_c = self.emit_expr(iter, f, indent, &mut prelude);
                    self.out.push_str(&prelude);
                    let iter_ty = self
                        .type_info
                        .expr_types
                        .get(&iter.span)
                        .cloned()
                        .unwrap_or_else(|| Type::Vec(Box::new(Type::I64)));
                    match &iter_ty {
                        Type::Bytes(n) => {
                            let bytes_c = self.c_type(&iter_ty);
                            let btmp = self.fresh_tmp("bytes");
                            let idx_tmp = self.fresh_tmp("idx");
                            self.out.push_str(&format!("{}{{\n", pad));
                            self.out.push_str(&format!(
                                "{}    {} {} = {};\n",
                                pad, bytes_c, btmp, iter_c
                            ));
                            self.end_temp_drops(indent + 1);
                            self.out.push_str(&format!(
                                "{}    for (int64_t {} = 0; {} < {}; {}++) {{\n",
                                pad, idx_tmp, idx_tmp, n, idx_tmp
                            ));
                            self.out.push_str(&format!(
                                "{}        uint8_t {} = {}.data[{}];\n",
                                pad, var, btmp, idx_tmp
                            ));
                            self.loop_rc_depths.push(self.rc_scopes.len());
                            self.rc_scopes.push(Vec::new());
                            self.zeroize_scopes.push(Vec::new());
                            self.defer_scopes.push(Vec::new());
                            self.emit_stmts_with_stack_keys(body, f, indent + 2);
                            self.emit_dec_top_scope(f, indent + 2);
                            self.loop_rc_depths.pop();
                            self.out.push_str(&format!("{}    }}\n", pad));
                            self.out.push_str(&format!("{}}}\n", pad));
                        }
                        Type::Map(k, v) => {
                            let map_c = self.c_type(&iter_ty);
                            let key_c = self.c_type(k);
                            let mtmp = self.fresh_tmp("map");
                            let idx_tmp = self.fresh_tmp("idx");
                            self.out.push_str(&format!("{}{{\n", pad));
                            // Hold a reference for the loop: the body may write to the same map.
                            let iter_c = if self.borrows(&iter.kind) {
                                format!("{map_c}_inc({iter_c})")
                            } else {
                                iter_c
                            };
                            let iter_c = if **k == Type::Str {
                                format!("{map_c}_promote_arena_for_iter({iter_c})")
                            } else {
                                iter_c
                            };
                            self.out.push_str(&format!(
                                "{}    {} {} = {};\n",
                                pad, map_c, mtmp, iter_c
                            ));
                            self.end_temp_drops(indent + 1);
                            let is_flat_i64 = matches!((k.as_ref(), v.as_ref()), (Type::I64, Type::I64));
                            self.out.push_str(&format!(
                                "{}    for (int64_t {} = 0; {} < {}->len; {}++) {{\n",
                                pad, idx_tmp, idx_tmp, mtmp, idx_tmp
                            ));
                            if is_flat_i64 {
                                self.out.push_str(&format!(
                                    "{}        {} {} = {}_ord_key({}, {});\n",
                                    pad, key_c, var, map_c, mtmp, idx_tmp
                                ));
                            } else {
                                self.out.push_str(&format!(
                                    "{}        {} {} = {}->entries[{}].key;\n",
                                    pad, key_c, var, mtmp, idx_tmp
                                ));
                            }
                            if let Some(vv) = val_var {
                                let val_ty = self
                                    .type_info
                                    .for_val_types
                                    .get(span)
                                    .cloned()
                                    .unwrap_or_else(|| (**v).clone());
                                let val_c = self.c_type(&val_ty);
                                if is_flat_i64 {
                                    self.out.push_str(&format!(
                                        "{}        {} {} = {}_ord_val({}, {});\n",
                                        pad, val_c, vv, map_c, mtmp, idx_tmp
                                    ));
                                } else {
                                    self.out.push_str(&format!(
                                        "{}        {} {} = {}->entries[{}].val;\n",
                                        pad, val_c, vv, mtmp, idx_tmp
                                    ));
                                }
                            }
                            let iter_scope = vec![(mtmp.clone(), map_c.clone())];
                            self.rc_scopes.push(iter_scope);
                            self.zeroize_scopes.push(Vec::new());
                            self.defer_scopes.push(Vec::new());
                            self.loop_rc_depths.push(self.rc_scopes.len());
                            self.borrowed_bindings
                                .push((var.clone(), self.rc_scopes.len()));
                            if let Some(vv) = val_var {
                                self.borrowed_bindings
                                    .push((vv.clone(), self.rc_scopes.len()));
                            }
                            self.rc_scopes.push(Vec::new());
                            self.zeroize_scopes.push(Vec::new());
                            self.defer_scopes.push(Vec::new());
                            self.emit_stmts_with_stack_keys(body, f, indent + 2);
                            self.emit_dec_top_scope(f, indent + 2);
                            if val_var.is_some() {
                                self.borrowed_bindings.pop();
                            }
                            self.borrowed_bindings.pop();
                            self.loop_rc_depths.pop();
                            self.out.push_str(&format!("{}    }}\n", pad));
                            self.emit_dec_top_scope(f, indent + 1);
                            self.out.push_str(&format!("{}}}\n", pad));
                        }
                        _ => {
                            let elem_ty = self
                                .type_info
                                .for_elem_types
                                .get(span)
                                .cloned()
                                .unwrap_or(Type::I64);
                            let vec_c = self.c_type(&iter_ty);
                            let elem_c = self.c_type(&elem_ty);
                            let vtmp = self.fresh_tmp("vec");
                            let idx_tmp = self.fresh_tmp("idx");
                            self.out.push_str(&format!("{}{{\n", pad));
                            // Hold a reference for the loop: the body may write to the same vector.
                            let iter_managed = self.is_managed_ty(&iter_ty);
                            let iter_c = if iter_managed && self.borrows(&iter.kind) {
                                format!("{vec_c}_inc({iter_c})")
                            } else {
                                iter_c
                            };
                            self.out.push_str(&format!(
                                "{}    {} {} = {};\n",
                                pad, vec_c, vtmp, iter_c
                            ));
                            if iter_managed {
                                self.end_temp_drops(indent + 1);
                            }
                            self.out.push_str(&format!(
                                "{}    for (int64_t {} = 0; {} < {}_len({}); {}++) {{\n",
                                pad, idx_tmp, idx_tmp, vec_c, vtmp, idx_tmp
                            ));
                            let at_fn = if matches!(iter_ty, Type::Vec(_)) {
                                "at_unchecked"
                            } else {
                                "at"
                            };
                            self.out.push_str(&format!(
                                "{}        {} {} = {}_{}({}, {});\n",
                                pad, elem_c, var, vec_c, at_fn, vtmp, idx_tmp
                            ));
                            // The scope owns that reference, so leaving the loop early releases it.
                            let mut iter_scope = Vec::new();
                            if iter_managed {
                                iter_scope.push((vtmp.clone(), vec_c.clone()));
                            }
                            self.rc_scopes.push(iter_scope);
                            self.zeroize_scopes.push(Vec::new());
                            self.defer_scopes.push(Vec::new());
                            self.loop_rc_depths.push(self.rc_scopes.len());
                            self.borrowed_bindings
                                .push((var.clone(), self.rc_scopes.len()));
                            self.rc_scopes.push(Vec::new());
                            self.zeroize_scopes.push(Vec::new());
                            self.defer_scopes.push(Vec::new());
                            self.emit_stmts_with_stack_keys(body, f, indent + 2);
                            self.emit_dec_top_scope(f, indent + 2);
                            self.borrowed_bindings.pop();
                            self.loop_rc_depths.pop();
                            self.out.push_str(&format!("{}    }}\n", pad));
                            self.emit_dec_top_scope(f, indent + 1);
                            self.out.push_str(&format!("{}}}\n", pad));
                            if !iter_managed {
                                self.end_temp_drops(indent);
                            }
                        }
                    }
                }
            }
            Stmt::Match {
                scrutinee, arms, ..
            } => {
                let mut prelude = String::new();
                self.begin_temp_drops();
                let scrut_c = self.emit_expr(scrutinee, f, indent, &mut prelude);
                self.out.push_str(&prelude);
                let scrut_ty = self
                    .type_info
                    .expr_types
                    .get(&scrutinee.span)
                    .cloned()
                    .unwrap_or(Type::I64);
                let scrut_ct = self.c_type(&scrut_ty);
                let stmp = self.fresh_tmp("match");
                self.out.push_str(&format!("{}{{\n", pad));
                // The match holds its own reference: an arm may reassign the matched
                // variable, and leaving an arm early must release a temporary.
                let mut scrut_scope = Vec::new();
                let scrut_c = if !self.is_managed_ty(&scrut_ty) {
                    scrut_c
                } else {
                    scrut_scope.push((stmp.clone(), scrut_ct.clone()));
                    if self.borrows(&scrutinee.kind) {
                        format!("{scrut_ct}_inc({scrut_c})")
                    } else {
                        scrut_c
                    }
                };
                self.out.push_str(&format!(
                    "{}    {} {} = {};\n",
                    pad, scrut_ct, stmp, scrut_c
                ));
                // The matched value is held by now, so the temporaries that made it go
                // before the arms, which may return. A pointer may still point into one.
                let points = matches!(
                    scrut_ty,
                    Type::Ptr | Type::PtrT(_) | Type::MutPtrT(_) | Type::CStr | Type::Iter(_)
                );
                if !points {
                    self.end_temp_drops(indent + 1);
                }
                self.rc_scopes.push(scrut_scope);
                self.zeroize_scopes.push(Vec::new());
                self.defer_scopes.push(Vec::new());
                if pqc::contains_secret(&scrut_ty) {
                    self.zeroize_scopes.last_mut().unwrap().push(stmp.clone());
                }
                let has_guards = arms.iter().any(|arm| arm.guard.is_some());
                let matched_var = if has_guards {
                    let mv = self.fresh_tmp("matched");
                    self.out.push_str(&format!("{}    int {} = 0;\n", pad, mv));
                    Some(mv)
                } else {
                    None
                };
                for (i, arm) in arms.iter().enumerate() {
                    let mut conds = Vec::new();
                    let mut binds = Vec::new();
                    self.emit_pattern_check(&arm.pattern, &scrut_ty, &stmp, &mut conds, &mut binds);
                    let pat_cond = if conds.is_empty() {
                        "1".to_string()
                    } else {
                        conds.join(" && ")
                    };
                    if let Some(mv) = &matched_var {
                        self.out.push_str(&format!(
                            "{}    if (!{} && ({})) {{\n",
                            pad, mv, pat_cond
                        ));
                    } else {
                        let kw = if i == 0 { "if" } else { "else if" };
                        if pat_cond == "1" && i > 0 {
                            self.out.push_str(&format!("{}    else {{\n", pad));
                        } else {
                            self.out
                                .push_str(&format!("{}    {} ({}) {{\n", pad, kw, pat_cond));
                        }
                    }
                    for bs in &binds {
                        self.out.push_str(&format!("{}        {}\n", pad, bs));
                    }
                    let bindings = self.borrowed_bindings.len();
                    let mut pbinds = Vec::new();
                    arm.pattern.collect_bindings(&mut pbinds);
                    for name in &pbinds {
                        self.borrowed_bindings
                            .push((name.clone(), self.rc_scopes.len()));
                    }
                    if let Some(guard) = &arm.guard {
                        let mut gpre = String::new();
                        let gval = self.emit_expr(guard, f, indent + 2, &mut gpre);
                        self.out.push_str(&gpre);
                        self.out.push_str(&format!("{}        if ({}) {{\n", pad, gval));
                    }
                    if let Some(mv) = &matched_var {
                        let extra = if arm.guard.is_some() { "    " } else { "" };
                        self.out.push_str(&format!("{}        {}{} = 1;\n", pad, extra, mv));
                    }
                    self.rc_scopes.push(Vec::new());
                    self.zeroize_scopes.push(Vec::new());
                    self.defer_scopes.push(Vec::new());
                    if let Some(name) = secret_pattern_binding(&arm.pattern, &scrut_ty) {
                        self.zeroize_scopes.last_mut().unwrap().push(name.to_owned());
                    }
                    let body_indent = if arm.guard.is_some() {
                        indent + 3
                    } else {
                        indent + 2
                    };
                    self.emit_stmts_with_stack_keys(&arm.body, f, body_indent);
                    self.borrowed_bindings.truncate(bindings);
                    self.emit_dec_top_scope(f, body_indent);
                    if arm.guard.is_some() {
                        self.out.push_str(&format!("{}        }}\n", pad));
                    }
                    self.out.push_str(&format!("{}    }}\n", pad));
                }
                // The checker guarantees exhaustiveness (E207), but the C compiler
                // cannot see that a match whose arms all return never falls through.
                let has_unguarded_wc = arms.iter().any(|arm| {
                    arm.guard.is_none()
                        && matches!(arm.pattern, Pattern::Wildcard | Pattern::Bind(_))
                });
                if let Some(mv) = &matched_var {
                    if !has_unguarded_wc {
                        self.out
                            .push_str(&format!("{pad}    if (!{}) {{ abort(); }}\n", mv));
                    }
                } else if !has_unguarded_wc {
                    self.out.push_str(&format!("{pad}    else {{ abort(); }}\n"));
                }
                let all_return = !arms.is_empty() && arms.iter().all(|a| Self::body_always_returns(&a.body));
                if all_return {
                    self.defer_scopes.pop();
                    self.rc_scopes.pop();
                    self.zeroize_scopes.pop();
                } else {
                    self.emit_dec_top_scope(f, indent + 1);
                }
                self.out.push_str(&format!("{}}}\n", pad));
                if points {
                    self.end_temp_drops(indent);
                }
            }
            Stmt::Scope { body, .. } => {
                let sname = self.fresh_tmp("scope");
                self.out.push_str(&format!("{}{{\n", pad));
                self.out.push_str(&format!("{}    nc_scope {} = nc_scope_new();\n", pad, sname));
                self.scope_stack.push((sname.clone(), self.rc_scopes.len()));
                self.rc_scopes.push(Vec::new());
                self.zeroize_scopes.push(Vec::new());
                self.defer_scopes.push(Vec::new());
                self.emit_stmts_with_stack_keys(body, f, indent + 1);
                // Threads may still read locals of the block.
                self.out.push_str(&format!("{}    nc_scope_join(&{});\n", pad, sname));
                self.emit_dec_top_scope(f, indent + 1);
                self.scope_stack.pop();
                self.out.push_str(&format!("{}}}\n", pad));
            }
            Stmt::Defer { body, .. } => {
                if let Some(dscope) = self.defer_scopes.last_mut() {
                    dscope.push((**body).clone());
                }
            }
            Stmt::Mock {
                capability,
                handlers,
                body,
                ..
            } => {
                if handlers.is_empty() {
                    if let Some(prov_list) = capability.as_deref() {
                        let pairs: Vec<(&str, &str)> = prov_list
                            .split(',')
                            .map(|s| s.trim())
                            .filter_map(|p| match p {
                                "MemFs" => Some(("nc_memfs_enable();", "nc_memfs_disable();")),
                                "FakeClock" => Some(("nc_fakeclock_enable();", "nc_fakeclock_disable();")),
                                "MemEnv" => Some(("nc_memenv_enable();", "nc_memenv_disable();")),
                                _ => None,
                            })
                            .collect();
                        if !pairs.is_empty() {
                            self.out.push_str(&format!("{}{{\n", pad));
                            let inner_pad = "    ".repeat(indent + 1);
                            self.rc_scopes.push(Vec::new());
                            self.zeroize_scopes.push(Vec::new());
                            self.defer_scopes.push(Vec::new());
                            for (en, _) in &pairs {
                                self.out.push_str(&format!("{}{}\n", inner_pad, en));
                            }
                            self.emit_stmts_with_stack_keys(body, f, indent + 1);
                            for (_, dis) in pairs.iter().rev() {
                                self.out.push_str(&format!("{}{}\n", inner_pad, dis));
                            }
                            self.emit_dec_top_scope(f, indent + 1);
                            self.out.push_str(&format!("{}}}\n", pad));
                            return;
                        }
                    }
                }
                self.out.push_str(&format!("{}{{\n", pad));
                let inner_pad = "    ".repeat(indent + 1);
                let rc_depth = self.rc_scopes.len();
                self.rc_scopes.push(Vec::new());
                self.zeroize_scopes.push(Vec::new());
                self.defer_scopes.push(Vec::new());
                let mut restore_entries = Vec::new();
                for h in handlers {
                    let prev_fn_var = self.fresh_tmp("mock_prev_fn");
                    let prev_env_var = self.fresh_tmp("mock_prev_env");
                    let h_var = self.fresh_tmp("mock_h");
                    let (fn_ty, prev_fn_decl) = match h.op_name.as_str() {
                        "clock_now_ms" => (
                            Type::Fn(vec![], Box::new(Type::I64), Vec::new()),
                            format!(
                                "{}int64_t (*{})(void*) = nc_mock_clock_now_ms_fn;\n",
                                inner_pad, prev_fn_var
                            ),
                        ),
                        "fs_read" | "http_get" => (
                            Type::Fn(
                                vec![Type::Str],
                                Box::new(Type::Res(Box::new(Type::Str), Box::new(Type::Str))),
                                Vec::new(),
                            ),
                            format!(
                                "{}nc_mock_fn_t {} = nc_mock_{}_fn;\n",
                                inner_pad, prev_fn_var, h.op_name
                            ),
                        ),
                        "env_get" => (
                            Type::Fn(
                                vec![Type::Str],
                                Box::new(Type::Opt(Box::new(Type::Str))),
                                Vec::new(),
                            ),
                            format!(
                                "{}nc_mock_fn_t {} = nc_mock_env_get_fn;\n",
                                inner_pad, prev_fn_var
                            ),
                        ),
                        "csprng_u64" => (
                            Type::Fn(vec![], Box::new(Type::U64), Vec::new()),
                            format!(
                                "{}nc_mock_fn_t {} = nc_mock_csprng_u64_fn;\n",
                                inner_pad, prev_fn_var
                            ),
                        ),
                        _ => continue,
                    };
                    let fn_ct = self.c_type(&fn_ty);
                    let mut prelude = String::new();
                    self.begin_temp_drops();
                    let hc = self.emit_expr(&h.handler, f, indent + 1, &mut prelude);
                    self.out.push_str(&prelude);
                    let h_init = if self.borrows(&h.handler.kind) {
                        format!("{}_inc({})", fn_ct, hc)
                    } else {
                        hc
                    };
                    self.out.push_str(&format!("{}{} {} = {};\n", inner_pad, fn_ct, h_var, h_init));
                    self.end_temp_drops(indent + 1);
                    if let Some(top_rc) = self.rc_scopes.last_mut() {
                        top_rc.push((h_var.clone(), fn_ct));
                    }
                    self.out.push_str(&prev_fn_decl);
                    self.out.push_str(&format!(
                        "{}void* {} = nc_mock_{}_env;\n",
                        inner_pad, prev_env_var, h.op_name
                    ));
                    if h.op_name == "clock_now_ms" {
                        self.out.push_str(&format!(
                            "{}nc_mock_clock_now_ms_fn = {}.fn;\n",
                            inner_pad, h_var
                        ));
                    } else {
                        self.out.push_str(&format!(
                            "{}nc_mock_{}_fn = (nc_mock_fn_t){}.fn;\n",
                            inner_pad, h.op_name, h_var
                        ));
                    }
                    self.out.push_str(&format!(
                        "{}nc_mock_{}_env = {}.env;\n",
                        inner_pad, h.op_name, h_var
                    ));
                    restore_entries.push(MockRestoreEntry {
                        op_name: h.op_name.clone(),
                        prev_fn_var,
                        prev_env_var,
                        rc_depth,
                    });
                }
                self.mock_stack.push(restore_entries);
                self.emit_stmts_with_stack_keys(body, f, indent + 1);
                if let Some(entries) = self.mock_stack.pop() {
                    let rstr = Self::mock_restore_str(&entries, &inner_pad);
                    self.out.push_str(&rstr);
                }
                self.emit_dec_top_scope(f, indent + 1);
                self.out.push_str(&format!("{}}}\n", pad));
            }
            Stmt::Spawn { callee, args, .. } => {
                let scope_var = self
                    .scope_stack
                    .last()
                    .map(|(name, _)| name.clone())
                    .unwrap_or_else(|| "__nc_missing_scope".to_string());
                let tid = self.fresh_tmp("tramp");
                let arg_struct = format!("{}_args", tid);

                // Emit arg struct + trampoline function into self.trampolines
                let mut tdef = format!("typedef struct {{\n");
                if args.is_empty() {
                    tdef.push_str("    int _unused;\n");
                } else {
                    for (i, a) in args.iter().enumerate() {
                        let aty = self
                            .type_info
                            .expr_types
                            .get(&a.span)
                            .cloned()
                            .unwrap_or(Type::I64);
                        tdef.push_str(&format!("    {} a{};\n", self.c_type(&aty), i));
                    }
                }
                tdef.push_str(&format!("}} {};\n", arg_struct));
                tdef.push_str(&format!("static void* {}(void* __raw) {{\n", tid));
                tdef.push_str(&format!("    {}* __a = ({}*)__raw;\n", arg_struct, arg_struct));
                let call_args: Vec<String> = (0..args.len()).map(|i| format!("__a->a{}", i)).collect();
                let pqc_builtin = self.pqc_builtin(callee, f);
                let c_callee = match callee.as_str() {
                    _ if pqc_builtin.is_some() => format!("nc_{callee}"),
                    name if self.is_pg_builtin(name, f) => format!("nc_stdlib_{name}"),
                    "print" => "nc_print".to_string(),
                    "print_i64" => "nc_print_i64".to_string(),
                    "print_bool" => "nc_print_bool".to_string(),
                    "print_f64" => "nc_print_f64".to_string(),
                    "print_f32" => "nc_print_f32".to_string(),
                    "i64_to_f64" => "nc_i64_to_f64".to_string(),
                    "f64_to_i64" => "nc_f64_to_i64".to_string(),
                    "f64_to_str" => "nc_f64_to_str".to_string(),
                    "f64_abs" => "nc_f64_abs".to_string(),
                    "i64_to_f32" => "nc_i64_to_f32".to_string(),
                    "f32_to_i64" => "nc_f32_to_i64".to_string(),
                    "f32_to_f64" => "nc_f32_to_f64".to_string(),
                    "f64_to_f32" => "nc_f64_to_f32".to_string(),
                    "f32_to_str" => "nc_f32_to_str".to_string(),
                    "f32_abs" => "nc_f32_abs".to_string(),
                    "httpd_listen" | "httpd_port" | "httpd_stop"
                        if !self.module.functions.iter().any(|fun| fun.name == *callee) =>
                    {
                        self.emit_httpd_glue(callee);
                        format!("nc_stdlib_{callee}")
                    }
                    other => {
                        if self.fn_locals.contains(other) || f.params.iter().any(|p| p.name == other && matches!(p.ty, Type::Fn(_, _, _))) {
                            other.to_string()
                        } else {
                            self.emit_integer_builtin_name(other)
                        }
                    }
                };
                let call = format!("{c_callee}({})", call_args.join(", "));
                let pqc_wipes_args = pqc_builtin
                    .as_ref()
                    .is_some_and(|b| b.params.iter().any(pqc::contains_secret));
                if let Some(builtin) = pqc_builtin {
                    if pqc::contains_secret(&builtin.ret) {
                        tdef.push_str(&format!(
                            "    {} result = {call};\n    nc_secret_barrier(&result, sizeof(result));\n    nc_zeroize(&result, sizeof(result));\n",
                            self.c_type(&builtin.ret)
                        ));
                    } else {
                        tdef.push_str(&format!("    {call};\n"));
                    }
                } else {
                    // Nothing receives the result of a scoped spawn.
                    let dropped = self
                        .module
                        .functions
                        .iter()
                        .find(|d| &d.name == callee && !d.is_extern)
                        .filter(|d| self.is_managed_ty(&d.ret_ty))
                        .map(|d| self.c_type(&d.ret_ty));
                    match dropped {
                        Some(ct) => tdef.push_str(&format!("    {ct}_dec({call});\n")),
                        None => tdef.push_str(&format!("    {call};\n")),
                    }
                }
                let owned_args: Vec<Option<String>> = args
                    .iter()
                    .map(|a| {
                        let ty = self.type_info.expr_types.get(&a.span)?;
                        self.is_managed_ty(ty).then(|| self.c_type(ty))
                    })
                    .collect();
                for (i, ct) in owned_args.iter().enumerate() {
                    if let Some(ct) = ct {
                        tdef.push_str(&format!("    {ct}_dec(__a->a{i});\n"));
                    }
                }
                if pqc_wipes_args {
                    tdef.push_str("    nc_secret_barrier(__a, sizeof(*__a));\n    nc_zeroize(__a, sizeof(*__a));\n");
                }
                tdef.push_str("    free(__a);\n    return NULL;\n}\n\n");
                self.trampolines.push_str(&tdef);

                // Emit heap-allocated args and nc_scope_spawn call
                // Temporaries inside argument expressions die after the spawn call. Top-level managed
                // arguments are not registered: the trampoline already owns and releases them.
                self.begin_temp_drops();
                let mut prelude = String::new();
                let mut eval_args = Vec::new();
                for (a, owned) in args.iter().zip(&owned_args) {
                    let val = self.emit_expr(a, f, indent, &mut prelude);
                    // The spawner may reassign its variable while the thread runs.
                    eval_args.push(match owned {
                        Some(ct) if self.borrows(&a.kind) => format!("{ct}_inc({val})"),
                        _ => val,
                    });
                }
                self.out.push_str(&prelude);
                let ap = self.fresh_tmp("sarg");
                self.out.push_str(&format!(
                    "{}{}* {} = ({}*)malloc(sizeof({}));\n",
                    pad, arg_struct, ap, arg_struct, arg_struct
                ));
                self.out.push_str(&format!("{}if (!{}) nc_oom();\n", pad, ap));
                for (i, val) in eval_args.iter().enumerate() {
                    self.out.push_str(&format!("{}{}->a{} = {};\n", pad, ap, i, val));
                }
                self.out.push_str(&format!(
                    "{}nc_scope_spawn(&{}, {}, {});\n",
                    pad, scope_var, tid, ap
                ));
                self.end_temp_drops(indent);
            }
            Stmt::Continue { .. } => {
                if let Some(&depth) = self.loop_rc_depths.last() {
                    self.emit_dec_to_depth(f, depth, indent);
                }
                self.out.push_str(&format!("{}continue;\n", pad));
            }
            Stmt::Break { .. } => {
                if let Some(&depth) = self.loop_rc_depths.last() {
                    self.emit_dec_to_depth(f, depth, indent);
                }
                self.out.push_str(&format!("{}break;\n", pad));
            }
            Stmt::Return { value, .. } => match value {
                Some(expr) => {
                    let mut prelude = String::new();
                    self.begin_temp_drops();
                    self.mark_returned_payloads(expr);
                    let outer_moved = std::mem::take(&mut self.moved_locals);
                    let raw_val_c = self.emit_expr(expr, f, indent, &mut prelude);
                    self.moved_locals = outer_moved;
                    self.out.push_str(&prelude);
                    let mut moved_vars = Vec::new();
                    Self::collect_returned_vars(expr, &mut moved_vars);
                    let in_rc_scope = |v: &str| {
                        self.rc_scopes
                            .iter()
                            .any(|sc| sc.iter().any(|(vn, _)| vn == v))
                    };
                    let ret_is_managed = self.is_managed_ty(&f.ret_ty);
                    let ret_src_ty = self.type_info.expr_types.get(&expr.span).cloned();
                    let val_c = if let (Type::DynTrait(tr_name), Some(src_ty)) = (&f.ret_ty, &ret_src_ty) {
                        if *src_ty != f.ret_ty {
                            let src_m = src_ty.c_mangled();
                            let src_c = self.c_type(src_ty);
                            // If src is a local var in rc_scopes, Stmt::Return keeps it alive in moved_vars
                            // only if collect_returned_vars caught it; to be 100% leak- and UAF-safe,
                            // inc borrowed/in-scope managed values so emit_dec_all_scopes can dec the local cleanly.
                            let need_inc = self.is_managed_ty(src_ty)
                                && match &expr.kind {
                                    ExprKind::Ident(v) => !moved_vars.iter().any(|mv| mv == v) || !in_rc_scope(v) || self.is_borrowed_binding(v),
                                    ExprKind::FieldAccess { .. } | ExprKind::Index { .. } => true,
                                    _ => false,
                                };
                            let inner_arg = if need_inc {
                                format!("{src_c}_inc({raw_val_c})")
                            } else {
                                raw_val_c
                            };
                            format!("NomancryDyn_{tr_name}_from_{src_m}({inner_arg})")
                        } else {
                            match &expr.kind {
                                ExprKind::Ident(v)
                                    if ret_is_managed && (!in_rc_scope(v) || self.is_borrowed_binding(v)) =>
                                {
                                    let ct = self.c_type(&f.ret_ty);
                                    format!("{}_inc({})", ct, raw_val_c)
                                }
                                ExprKind::FieldAccess { .. } | ExprKind::Index { .. } if ret_is_managed => {
                                    let ct = self.c_type(&f.ret_ty);
                                    format!("{}_inc({})", ct, raw_val_c)
                                }
                                _ => raw_val_c,
                            }
                        }
                    } else { match &expr.kind {
                        ExprKind::Ident(v)
                            if ret_is_managed && (!in_rc_scope(v) || self.is_borrowed_binding(v)) =>
                        {
                            let ct = self.c_type(&f.ret_ty);
                            format!("{}_inc({})", ct, raw_val_c)
                        }
                        ExprKind::FieldAccess { .. } | ExprKind::Index { .. } if ret_is_managed => {
                            let ct = self.c_type(&f.ret_ty);
                            format!("{}_inc({})", ct, raw_val_c)
                        }
                        ExprKind::Call { callee, .. }
                            if ret_is_managed
                                && matches!(callee.as_str(), "trust" | "declassify" | "settle") =>
                        {
                            let ct = self.c_type(&f.ret_ty);
                            format!("{}_inc({})", ct, raw_val_c)
                        }
                        ExprKind::MethodCall { .. }
                            if ret_is_managed && self.borrows(&expr.kind) =>
                        {
                            let ct = self.c_type(&f.ret_ty);
                            format!("{}_inc({})", ct, raw_val_c)
                        }
                        ExprKind::Try(inner)
                            if ret_is_managed && self.borrows(&inner.kind) =>
                        {
                            let ct = self.c_type(&f.ret_ty);
                            format!("{}_inc({})", ct, raw_val_c)
                        }
                        _ => raw_val_c,
                    } };
                    let rt = if f.name == "main" {
                        "int".to_string()
                    } else {
                        self.c_type(&f.ret_ty)
                    };
                    self.out.push_str(&format!("{}{{\n", pad));
                    self.out
                        .push_str(&format!("{}    {} __nc_ret = {};\n", pad, rt, val_c));
                    for post in &f.post {
                        self.out.push_str(&format!(
                            "{}    {} {} = __nc_ret;\n",
                            pad, rt, post.result_name
                        ));
                        let mut post_pre = String::new();
                        let pcond = self.emit_expr(&post.expr, f, indent + 1, &mut post_pre);
                        self.out.push_str(&post_pre);
                        self.out.push_str(&format!(
                            "{}    if (!({})) {{ nc_contract_fail(\"post\", \"{}\", \"{}\", {}); }}\n",
                            pad,
                            pcond,
                            c_escape(&f.name),
                            c_escape(&post.raw),
                            post.span.line
                        ));
                    }
                    self.end_temp_drops(indent + 1);
                    for entries in self.mock_stack.iter().rev() {
                        let rstr = Self::mock_restore_str(entries, &format!("{}    ", pad));
                        self.out.push_str(&rstr);
                    }
                    for (sv, _) in self.scope_stack.clone().into_iter().rev() {
                        self.out.push_str(&format!("{}    nc_scope_join(&{});\n", pad, sv));
                    }
                    self.emit_dec_all_scopes(f, indent + 1, &moved_vars);
                    self.emit_mock_restores(&format!("{}    ", pad));
                    if self.fn_has_frame {
                        self.out.push_str(&format!("{}    nc_frame_pop();\n", pad));
                    }
                    self.out.push_str(&format!("{}    return __nc_ret;\n", pad));
                    self.out.push_str(&format!("{}}}\n", pad));
                }
                None => {
                    for entries in self.mock_stack.iter().rev() {
                        let rstr = Self::mock_restore_str(entries, &pad);
                        self.out.push_str(&rstr);
                    }
                    for (sv, _) in self.scope_stack.clone().into_iter().rev() {
                        self.out.push_str(&format!("{}nc_scope_join(&{});\n", pad, sv));
                    }
                    self.emit_dec_all_scopes(f, indent, &[]);
                    self.emit_mock_restores(&pad);
                    if self.fn_has_frame {
                        self.out.push_str(&format!("{}nc_frame_pop();\n", pad));
                    }
                    if f.name == "main" {
                        self.out.push_str(&format!("{}return 0;\n", pad));
                    } else {
                        self.out.push_str(&format!("{}return;\n", pad));
                    }
                }
            },
            Stmt::Expr { expr, .. } => {
                // Special case: v.push(x) mutates v in-place or COWs and updates variable v
                if let ExprKind::MethodCall {
                    receiver,
                    method,
                    args,
                } = &expr.kind
                {
                    let through_place = self.writes_through_index(receiver);
                    if method == "set" && !through_place {
                        let map_ty = self
                            .type_info
                            .expr_types
                            .get(&receiver.span)
                            .cloned()
                            .unwrap_or_else(|| Type::Map(Box::new(Type::Str), Box::new(Type::I64)));
                        if matches!(map_ty, Type::Map(_, _))
                            && matches!(
                                &receiver.kind,
                                ExprKind::Ident(_) | ExprKind::FieldAccess { .. }
                            )
                        {
                            let mc = self.c_type(&map_ty);
                            let mut prelude = String::new();
                            self.begin_temp_drops();
                            let lhs = match &receiver.kind {
                                ExprKind::Ident(mname) => mname.clone(),
                                ExprKind::FieldAccess { object, field } => {
                                    let obj_c = self.emit_expr(object, f, indent, &mut prelude);
                                    format!("({}).{}", obj_c, field)
                                }
                                _ => unreachable!(),
                            };
                            let k_ty = self.type_info.expr_types.get(&args[0].span).cloned();
                            let v_ty = self.type_info.expr_types.get(&args[1].span).cloned();
                            let is_str_map = matches!(
                                &map_ty,
                                Type::Map(k, _) if matches!(k.as_ref(), Type::Str)
                            );
                            if is_str_map {
                                let eph_key = if let ExprKind::Ident(kname) = &args[0].kind {
                                    self.lookup_stack_key(kname)
                                } else {
                                    None
                                };
                                if let Some((kb, kl, kh, kh_set, kslot, kmap)) = eph_key {
                                    let v_c = self.emit_expr(&args[1], f, indent, &mut prelude);
                                    let v_dec = v_ty
                                        .filter(|t| {
                                            self.is_managed_ty(t)
                                                && !self.borrows(&args[1].kind)
                                                && !self.is_immortal_str_expr(&args[1].kind)
                                        })
                                        .map(|t| (self.fresh_tmp("mval"), self.c_type(&t)));
                                    let v_arg = if let Some((ref tmp, ref ct)) = v_dec {
                                        prelude
                                            .push_str(&format!("{}{} {} = {};\n", pad, ct, tmp, v_c));
                                        tmp.clone()
                                    } else {
                                        v_c
                                    };
                                    self.out.push_str(&prelude);
                                    self.out.push_str(&format!(
                                        "{pad}if ({kh_set} && {kmap} == (void*)({lhs})) {{ {lhs} = {mc}_set_stack_h_slot({lhs}, {kb}, {kl}, {kh}, {kslot}, {v_arg}); if ({kslot} < 0) {{ {kslot} = -1; {kmap} = NULL; }} }} else if ({kh_set}) {{ {lhs} = {mc}_set_stack_h({lhs}, {kb}, {kl}, {kh}, {v_arg}); }} else {{ {lhs} = {mc}_set_stack({lhs}, {kb}, {kl}, {v_arg}); }}\n"
                                    ));
                                    if let Some((tmp, ct)) = v_dec {
                                        self.out.push_str(&format!("{}{}_dec({});\n", pad, ct, tmp));
                                    }
                                    self.end_temp_drops(indent);
                                    return;
                                }
                                if let Some((lit_first, lit, i64_expr)) =
                                    Self::match_stack_key_pattern(&args[0])
                                {
                                    let (kb, kl) = self.emit_stack_key_buf(
                                        lit_first,
                                        lit,
                                        i64_expr,
                                        "set",
                                        f,
                                        indent,
                                        &mut prelude,
                                    );
                                    let v_c = self.emit_expr(&args[1], f, indent, &mut prelude);
                                    let v_dec = v_ty
                                        .filter(|t| {
                                            self.is_managed_ty(t)
                                                && !self.borrows(&args[1].kind)
                                                && !self.is_immortal_str_expr(&args[1].kind)
                                        })
                                        .map(|t| (self.fresh_tmp("mval"), self.c_type(&t)));
                                    let v_arg = if let Some((ref tmp, ref ct)) = v_dec {
                                        prelude
                                            .push_str(&format!("{}{} {} = {};\n", pad, ct, tmp, v_c));
                                        tmp.clone()
                                    } else {
                                        v_c
                                    };
                                    self.out.push_str(&prelude);
                                    self.out.push_str(&format!(
                                        "{pad}{lhs} = {mc}_set_stack({lhs}, {kb}, {kl}, {v_arg});\n"
                                    ));
                                    if let Some((tmp, ct)) = v_dec {
                                        self.out.push_str(&format!("{}{}_dec({});\n", pad, ct, tmp));
                                    }
                                    self.end_temp_drops(indent);
                                    return;
                                }
                            }
                            let k_c = self.emit_expr(&args[0], f, indent, &mut prelude);
                            let v_c = self.emit_expr(&args[1], f, indent, &mut prelude);
                            let k_dec = k_ty
                                .filter(|t| {
                                    self.is_managed_ty(t)
                                        && !self.borrows(&args[0].kind)
                                        && !self.is_immortal_str_expr(&args[0].kind)
                                })
                                .map(|t| (self.fresh_tmp("mkey"), self.c_type(&t)));
                            let v_dec = v_ty
                                .filter(|t| {
                                    self.is_managed_ty(t)
                                        && !self.borrows(&args[1].kind)
                                        && !self.is_immortal_str_expr(&args[1].kind)
                                })
                                .map(|t| (self.fresh_tmp("mval"), self.c_type(&t)));
                            let k_arg = if let Some((ref tmp, ref ct)) = k_dec {
                                prelude.push_str(&format!("{}{} {} = {};\n", pad, ct, tmp, k_c));
                                tmp.clone()
                            } else {
                                k_c
                            };
                            let v_arg = if let Some((ref tmp, ref ct)) = v_dec {
                                prelude.push_str(&format!("{}{} {} = {};\n", pad, ct, tmp, v_c));
                                tmp.clone()
                            } else {
                                v_c
                            };
                            self.out.push_str(&prelude);
                            let used_slot_set = if let (
                                Some((hm, hk, sh, shv, ss)),
                                ExprKind::Ident(rn),
                                ExprKind::Ident(kn),
                            ) = (&self.active_map_slot_hint, &receiver.kind, &args[0].kind)
                            {
                                if rn == hm && kn == hk {
                                    self.out.push_str(&format!(
                                        "{pad}{lhs} = {mc}_set_slot({lhs}, {k_arg}, {v_arg}, {sh}, {shv}, {ss});\n"
                                    ));
                                    true
                                } else {
                                    false
                                }
                            } else {
                                false
                            };
                            if !used_slot_set {
                                self.out.push_str(&format!(
                                    "{}{} = {}_set({}, {}, {});\n",
                                    pad, lhs, mc, lhs, k_arg, v_arg
                                ));
                            }
                            if let Some((tmp, ct)) = k_dec {
                                self.out.push_str(&format!("{}{}_dec({});\n", pad, ct, tmp));
                            }
                            if let Some((tmp, ct)) = v_dec {
                                self.out.push_str(&format!("{}{}_dec({});\n", pad, ct, tmp));
                            }
                            self.end_temp_drops(indent);
                            return;
                        }
                    }
                    if matches!(method.as_str(), "push" | "append") && !through_place {
                        if matches!(
                            &receiver.kind,
                            ExprKind::Ident(_) | ExprKind::FieldAccess { .. }
                        ) {
                            let vec_ty = self
                                .type_info
                                .expr_types
                                .get(&receiver.span)
                                .cloned()
                                .unwrap_or_else(|| Type::Vec(Box::new(Type::I64)));
                            let vc = self.c_type(&vec_ty);
                            let mut prelude = String::new();
                            self.begin_temp_drops();
                            let lhs = match &receiver.kind {
                                ExprKind::Ident(vname) => vname.clone(),
                                ExprKind::FieldAccess { object, field } => {
                                    let obj_c = self.emit_expr(object, f, indent, &mut prelude);
                                    format!("({}).{}", obj_c, field)
                                }
                                _ => unreachable!(),
                            };
                            let arg_c = self.emit_expr(&args[0], f, indent, &mut prelude);
                            let arg_ty_opt = self.type_info.expr_types.get(&args[0].span).cloned();
                            let dyn_elem_tr = match &vec_ty {
                                Type::Vec(elem) => match elem.as_ref() {
                                    Type::DynTrait(tr) => Some(tr.clone()),
                                    _ => None,
                                },
                                _ => None,
                            };
                            let (elem_arg, a_dec) = if let (Some(tr_name), Some(src_ty)) = (&dyn_elem_tr, &arg_ty_opt) {
                                if !matches!(src_ty, Type::DynTrait(_)) {
                                    let src_m = src_ty.c_mangled();
                                    let src_c = self.c_type(src_ty);
                                    let inner_arg = if self.is_managed_ty(src_ty) && self.borrows(&args[0].kind) {
                                        format!("{src_c}_inc({arg_c})")
                                    } else {
                                        arg_c
                                    };
                                    let tmp = self.fresh_tmp("vdyn");
                                    let dyn_ct = format!("NomancryDyn_{tr_name}");
                                    prelude.push_str(&format!(
                                        "{}{} {} = NomancryDyn_{}_from_{}({});\n",
                                        pad, dyn_ct, tmp, tr_name, src_m, inner_arg
                                    ));
                                    (tmp.clone(), Some((tmp, dyn_ct)))
                                } else {
                                    (arg_c, None)
                                }
                            } else {
                                let d = arg_ty_opt
                                    .filter(|t| {
                                        self.is_managed_ty(t)
                                            && !self.borrows(&args[0].kind)
                                            && !self.is_immortal_str_expr(&args[0].kind)
                                    })
                                    .map(|t| (self.fresh_tmp("varg"), self.c_type(&t)));
                                if let Some((ref tmp, ref ct)) = d {
                                    prelude.push_str(&format!("{}{} {} = {};\n", pad, ct, tmp, arg_c));
                                    (tmp.clone(), d)
                                } else {
                                    (arg_c, None)
                                }
                            };
                            self.out.push_str(&prelude);
                            self.out.push_str(&format!(
                                "{}{} = {}_push({}, {});\n",
                                pad, lhs, vc, lhs, elem_arg
                            ));
                            if let Some((tmp, ct)) = a_dec {
                                self.out.push_str(&format!("{}{}_dec({});\n", pad, ct, tmp));
                            }
                            self.end_temp_drops(indent);
                            return;
                        }
                    }
                }
                if let ExprKind::Call { callee, args } = &expr.kind {
                    if callee == "print" && args.len() == 1 {
                        let arg = &args[0];
                        let is_owned_str = self
                            .type_info
                            .expr_types
                            .get(&arg.span)
                            .is_some_and(|t| *t == Type::Str)
                            && !self.borrows(&arg.kind)
                            && !self.is_immortal_str_expr(&arg.kind);
                        if is_owned_str {
                            let mut prelude = String::new();
                            self.begin_temp_drops();
                            let arg_c = self.emit_expr(arg, f, indent, &mut prelude);
                            let tmp = self.fresh_tmp("ptmp");
                            self.out.push_str(&prelude);
                            self.out.push_str(&format!(
                                "{}{{ nc_str {} = {}; nc_print({}); nc_str_dec({}); }}\n",
                                pad, tmp, arg_c, tmp, tmp
                            ));
                            self.end_temp_drops(indent);
                            return;
                        }
                    }
                }
                let mut prelude = String::new();
                self.begin_temp_drops();
                let expr_c = self.emit_expr(expr, f, indent, &mut prelude);
                self.out.push_str(&prelude);
                // `v.remove(i)` as a statement still owns what it took out.
                let removed_ty = match &expr.kind {
                    ExprKind::MethodCall { receiver, method, .. }
                        if method == "remove"
                            && matches!(self.type_info.expr_types.get(&receiver.span), Some(Type::Vec(_)))
                            && !self
                                .type_info
                                .resolved_methods
                                .contains_key(&(f.name.clone(), expr.span)) =>
                    {
                        self.type_info.expr_types.get(&expr.span).cloned()
                    }
                    _ => None,
                };
                if let Some(ty) = removed_ty {
                    if self.is_managed_ty(&ty) {
                        let ct = self.c_type(&ty);
                        self.out.push_str(&format!("{pad}{ct}_dec({expr_c});\n"));
                    } else {
                        self.out.push_str(&format!("{pad}(void){expr_c};\n"));
                    }
                    self.end_temp_drops(indent);
                    return;
                }
                let is_discarded_owned_str = self
                    .type_info
                    .expr_types
                    .get(&expr.span)
                    .is_some_and(|t| *t == Type::Str)
                    && !self.borrows(&expr.kind)
                    && !self.is_immortal_str_expr(&expr.kind);
                if is_discarded_owned_str {
                    let tmp = self.fresh_tmp("dtmp");
                    self.out.push_str(&format!(
                        "{}{{ nc_str {} = {}; nc_str_dec({}); }}\n",
                        pad, tmp, expr_c, tmp
                    ));
                } else if let Some(ct) = self.discarded_call_owner(expr, f) {
                    // `f()?` or `pg_exec(...)` as a statement still owns the value.
                    self.out.push_str(&format!("{pad}{ct}_dec({expr_c});\n"));
                } else if matches!(expr.kind, ExprKind::Try(_)) {
                    self.out.push_str(&format!("{pad}(void){expr_c};\n"));
                } else {
                    self.out.push_str(&format!("{}{};\n", pad, expr_c));
                }
                self.end_temp_drops(indent);
            }
        }
    }

    fn emit_pattern_check(
        &self,
        pat: &Pattern,
        scrut_ty: &Type,
        val: &str,
        conds: &mut Vec<String>,
        binds: &mut Vec<String>,
    ) {
        match pat {
            Pattern::Wildcard => {}
            Pattern::Bind(name) => {
                binds.push(format!("{} {} = {};", self.c_type(scrut_ty), name, val));
            }
            Pattern::Int(n) => {
                let lit = match scrut_ty {
                    Type::U8 => format!("((uint8_t){})", n),
                    Type::U32 => format!("((uint32_t){}U)", n),
                    Type::U64 => format!("((uint64_t){}ULL)", n),
                    _ if *n == i64::MIN => "((int64_t)(-9223372036854775807LL - 1))".to_string(),
                    _ => format!("((int64_t){}LL)", n),
                };
                conds.push(format!("{} == {}", val, lit));
            }
            Pattern::Str(s) => {
                let esc = c_escape(s);
                conds.push(format!("nc_str_eq({}, \"{}\")", val, esc));
            }
            Pattern::OptSome(binding) => {
                conds.push(format!("{}.is_some", val));
                if let (Some(bname), Type::Opt(inner)) = (binding, scrut_ty) {
                    binds.push(format!(
                        "{} {} = {}.value;",
                        self.c_type(inner),
                        bname,
                        val
                    ));
                }
            }
            Pattern::OptSomeNested(inner_pat) => {
                conds.push(format!("{}.is_some", val));
                if let Type::Opt(inner_ty) = scrut_ty {
                    let sub_val = format!("({}.value)", val);
                    self.emit_pattern_check(inner_pat, inner_ty, &sub_val, conds, binds);
                }
            }
            Pattern::OptNone => {
                conds.push(format!("!{}.is_some", val));
            }
            Pattern::ResOk(binding) => {
                conds.push(format!("{}.is_ok", val));
                if let (Some(bname), Type::Res(ok_ty, _)) = (binding, scrut_ty) {
                    binds.push(format!(
                        "{} {} = {}.data.ok;",
                        self.c_type(ok_ty),
                        bname,
                        val
                    ));
                }
            }
            Pattern::ResOkNested(inner_pat) => {
                conds.push(format!("{}.is_ok", val));
                if let Type::Res(ok_ty, _) = scrut_ty {
                    let sub_val = format!("({}.data.ok)", val);
                    self.emit_pattern_check(inner_pat, ok_ty, &sub_val, conds, binds);
                }
            }
            Pattern::ResErr(binding) => {
                conds.push(format!("!{}.is_ok", val));
                if let (Some(bname), Type::Res(_, err_ty)) = (binding, scrut_ty) {
                    binds.push(format!(
                        "{} {} = {}.data.err;",
                        self.c_type(err_ty),
                        bname,
                        val
                    ));
                }
            }
            Pattern::ResErrNested(inner_pat) => {
                conds.push(format!("!{}.is_ok", val));
                if let Type::Res(_, err_ty) = scrut_ty {
                    let sub_val = format!("({}.data.err)", val);
                    self.emit_pattern_check(inner_pat, err_ty, &sub_val, conds, binds);
                }
            }
            Pattern::EnumVariant {
                enum_name,
                variant,
                binding,
                ..
            } => {
                conds.push(format!("{}.tag == NC_TAG_{}_{}", val, enum_name, variant));
                if let Some(bname) = binding {
                    let pty = self
                        .enums
                        .get(enum_name)
                        .and_then(|e| e.variants.iter().find(|v| v.name == *variant))
                        .and_then(|v| v.payload.as_ref());
                    if let Some(t) = pty {
                        let slot = format!("{val}.data.{variant}");
                        binds.push(format!(
                            "{} {} = {};",
                            self.c_type(t),
                            bname,
                            self.slot_get(enum_name, false, t, &slot)
                        ));
                    }
                }
            }
            Pattern::EnumVariantNested {
                enum_name,
                variant,
                inner,
                ..
            } => {
                conds.push(format!("{}.tag == NC_TAG_{}_{}", val, enum_name, variant));
                let pty = self
                    .enums
                    .get(enum_name)
                    .and_then(|e| e.variants.iter().find(|v| v.name == *variant))
                    .and_then(|v| v.payload.as_ref());
                if let Some(t) = pty {
                    let slot = format!("({}.data.{})", val, variant);
                    let sub_val = self.slot_get(enum_name, false, t, &slot);
                    self.emit_pattern_check(inner, t, &sub_val, conds, binds);
                }
            }
            Pattern::Struct { name, fields } => {
                if let Some(sdecl) = self.structs.get(name) {
                    for (fname, fpat) in fields {
                        if let Some(fdecl) = sdecl.fields.iter().find(|f| f.name == *fname) {
                            let slot = format!("({}.{})", val, fname);
                            let sub_val = self.slot_get(name, true, &fdecl.ty, &slot);
                            self.emit_pattern_check(fpat, &fdecl.ty, &sub_val, conds, binds);
                        }
                    }
                }
            }
            Pattern::Or(pats) => {
                let mut alt_conds = Vec::new();
                for (idx, p) in pats.iter().enumerate() {
                    let mut sc = Vec::new();
                    let mut sb = Vec::new();
                    self.emit_pattern_check(p, scrut_ty, val, &mut sc, &mut sb);
                    if idx == 0 {
                        binds.extend(sb);
                    }
                    let c = if sc.is_empty() {
                        "1".to_string()
                    } else {
                        sc.join(" && ")
                    };
                    alt_conds.push(format!("({})", c));
                }
                if !alt_conds.is_empty() {
                    conds.push(format!("({})", alt_conds.join(" || ")));
                }
            }
        }
    }

    fn emit_strbuf_append_val(
        &mut self,
        sb: &str,
        val_c: &str,
        ty: Option<&Type>,
        quote_str: bool,
        indent: usize,
        prelude: &mut String,
    ) {
        let pad = "    ".repeat(indent);
        match ty {
            Some(Type::Str) => {
                if quote_str {
                    prelude.push_str(&format!(
                        "{pad}if (nc_strbuf_push_json_str(&{sb}, {val_c}) != 0) nc_oom();\n"
                    ));
                } else {
                    prelude.push_str(&format!(
                        "{pad}if (nc_strbuf_push_cstr(&{sb}, {val_c}) != 0) nc_oom();\n"
                    ));
                }
            }
            Some(Type::I64) => {
                prelude.push_str(&format!(
                    "{pad}if (nc_strbuf_push_i64(&{sb}, {val_c}) != 0) nc_oom();\n"
                ));
            }
            Some(Type::U8) | Some(Type::U32) | Some(Type::U64) => {
                let tmp = self.fresh_tmp("fstr_u");
                prelude.push_str(&format!(
                    "{pad}{{ char {tmp}[32]; int {tmp}_n = snprintf({tmp}, sizeof({tmp}), \"%llu\", (unsigned long long)({val_c})); if ({tmp}_n > 0 && nc_strbuf_push(&{sb}, {tmp}, (size_t){tmp}_n) != 0) nc_oom(); }}\n"
                ));
            }
            Some(Type::F32) | Some(Type::F64) => {
                let tmp = self.fresh_tmp("fstr_f");
                prelude.push_str(&format!(
                    "{pad}{{ char {tmp}[64]; int {tmp}_n = snprintf({tmp}, sizeof({tmp}), \"%.17g\", (double)({val_c})); if ({tmp}_n > 0 && nc_strbuf_push(&{sb}, {tmp}, (size_t){tmp}_n) != 0) nc_oom(); }}\n"
                ));
            }
            Some(Type::Bool) => {
                prelude.push_str(&format!(
                    "{pad}if (nc_strbuf_push_cstr(&{sb}, ({val_c}) ? \"true\" : \"false\") != 0) nc_oom();\n"
                ));
            }
            Some(Type::Vec(elem)) => {
                let vt = self.c_type(&Type::Vec(elem.clone()));
                let vtmp = self.fresh_tmp("fmt_v");
                let idx = self.fresh_tmp("fmt_i");
                prelude.push_str(&format!(
                    "{pad}{{ {vt} {vtmp} = {val_c}; if (nc_strbuf_push(&{sb}, \"[\", 1u) != 0) nc_oom();\n"
                ));
                prelude.push_str(&format!(
                    "{pad}  for (int64_t {idx} = 0; {vtmp} && {idx} < {vtmp}->len; {idx}++) {{\n"
                ));
                prelude.push_str(&format!(
                    "{pad}    if ({idx} > 0 && nc_strbuf_push(&{sb}, \", \", 2u) != 0) nc_oom();\n"
                ));
                let elem_expr = format!("{vtmp}->data[{idx}]");
                self.emit_strbuf_append_val(sb, &elem_expr, Some(elem.as_ref()), true, indent + 1, prelude);
                prelude.push_str(&format!(
                    "{pad}  }}\n{pad}  if (nc_strbuf_push(&{sb}, \"]\", 1u) != 0) nc_oom(); }}\n"
                ));
            }
            Some(map_ty @ Type::Map(kt, vt)) => {
                let mt = self.c_type(map_ty);
                let mtmp = self.fresh_tmp("fmt_m");
                let idx = self.fresh_tmp("fmt_i");
                let is_i64_flat = !self.type_graph.is_deep(map_ty)
                    && matches!((kt.as_ref(), vt.as_ref()), (Type::I64, Type::I64));
                prelude.push_str(&format!(
                    "{pad}{{ {mt} {mtmp} = {val_c}; if (nc_strbuf_push(&{sb}, \"{{\", 1u) != 0) nc_oom();\n"
                ));
                prelude.push_str(&format!(
                    "{pad}  for (int64_t {idx} = 0; {mtmp} && {idx} < {mtmp}->len; {idx}++) {{\n"
                ));
                prelude.push_str(&format!(
                    "{pad}    if ({idx} > 0 && nc_strbuf_push(&{sb}, \", \", 2u) != 0) nc_oom();\n"
                ));
                let (k_expr, v_expr) = if is_i64_flat {
                    (
                        format!("{mtmp}->slots[{mtmp}->order[{idx}]].key"),
                        format!("{mtmp}->slots[{mtmp}->order[{idx}]].val"),
                    )
                } else {
                    (
                        format!("{mtmp}->entries[{idx}].key"),
                        format!("{mtmp}->entries[{idx}].val"),
                    )
                };
                self.emit_strbuf_append_val(sb, &k_expr, Some(kt.as_ref()), true, indent + 1, prelude);
                prelude.push_str(&format!(
                    "{pad}    if (nc_strbuf_push(&{sb}, \": \", 2u) != 0) nc_oom();\n"
                ));
                self.emit_strbuf_append_val(sb, &v_expr, Some(vt.as_ref()), true, indent + 1, prelude);
                prelude.push_str(&format!(
                    "{pad}  }}\n{pad}  if (nc_strbuf_push(&{sb}, \"}}\", 1u) != 0) nc_oom(); }}\n"
                ));
            }
            _ => {
                prelude.push_str(&format!(
                    "{pad}if (nc_strbuf_push_i64(&{sb}, (int64_t)({val_c})) != 0) nc_oom();\n"
                ));
            }
        }
    }

    fn emit_fstr(
        &mut self,
        parts: &[FStrPart],
        f: &FnDecl,
        indent: usize,
        prelude: &mut String,
    ) -> String {
        let pad = "    ".repeat(indent);
        let sb = self.fresh_tmp("sb");
        prelude.push_str(&format!("{pad}nc_strbuf {sb} = nc_strbuf_new();\n"));
        for part in parts {
            match part {
                FStrPart::Literal(s) => {
                    if !s.is_empty() {
                        let esc = c_escape(s);
                        let len = s.len();
                        prelude.push_str(&format!(
                            "{pad}if (nc_strbuf_push(&{sb}, \"{esc}\", {len}u) != 0) nc_oom();\n"
                        ));
                    }
                }
                FStrPart::Expr(e) => {
                    let raw_c = self.emit_expr(e, f, indent, prelude);
                    let val_c = self.maybe_materialize_temp(e, raw_c, indent, prelude);
                    let ty = self.type_info.expr_types.get(&e.span).cloned();
                    self.emit_strbuf_append_val(&sb, &val_c, ty.as_ref(), false, indent, prelude);
                }
            }
        }
        let out = self.fresh_tmp("fstr");
        prelude.push_str(&format!(
            "{pad}nc_str {out} = nc_strbuf_finish_own(&{sb});\n{pad}nc_strbuf_free(&{sb});\n"
        ));
        out
    }

    fn emit_expr(
        &mut self,
        expr: &Expr,
        f: &FnDecl,
        indent: usize,
        prelude: &mut String,
    ) -> String {
        let pad = "    ".repeat(indent);
        match &expr.kind {
            ExprKind::Int(n) => {
                match self.type_info.expr_types.get(&expr.span) {
                    Some(Type::U8) => format!("((uint8_t){})", n),
                    Some(Type::U32) => format!("((uint32_t){}U)", n),
                    Some(Type::U64) => format!("((uint64_t){}ULL)", n),
                    _ => format!("((int64_t){}LL)", n),
                }
            }
            ExprKind::UInt(n) => {
                match self.type_info.expr_types.get(&expr.span) {
                    Some(Type::U8) => format!("((uint8_t){}ULL)", n),
                    Some(Type::U32) => format!("((uint32_t){}ULL)", n),
                    Some(Type::I64) => format!("((int64_t){}LL)", n),
                    _ => format!("((uint64_t){}ULL)", n),
                }
            }
            ExprKind::Float(f) => match self.type_info.expr_types.get(&expr.span) {
                Some(Type::F32) => format!("((float)({f}f))"),
                _ => format!("((double){})", f),
            },
            ExprKind::Bool(b) => if *b { "true" } else { "false" }.to_string(),
            ExprKind::Str(s) => format!("\"{}\"", c_escape(s)),
            ExprKind::FStr(parts) => {
                if parts.is_empty() {
                    "\"\"".to_string()
                } else if parts.len() == 1 {
                    if let FStrPart::Literal(s) = &parts[0] {
                        format!("\"{}\"", c_escape(s))
                    } else {
                        self.emit_fstr(parts, f, indent, prelude)
                    }
                } else {
                    self.emit_fstr(parts, f, indent, prelude)
                }
            }
            ExprKind::Ident(s) => {
                if let Some(builtin) = self.pqc_builtin(s, f) {
                    let wname = format!("nc_fnwrap_{s}");
                    if self.fn_wrappers.insert(s.clone()) {
                        let c_ret = self.c_type(&builtin.ret);
                        let mut ps = vec!["void* __env".to_string()];
                        let mut call_args = Vec::new();
                        for (i, pr_ty) in builtin.params.iter().enumerate() {
                            ps.push(format!("{} __a{}", self.c_type(pr_ty), i));
                            call_args.push(format!("__a{}", i));
                        }
                        let body_line = if builtin.ret == Type::Unit {
                            format!("    nc_{s}({});\n", call_args.join(", "))
                        } else {
                            format!("    return nc_{s}({});\n", call_args.join(", "))
                        };
                        self.trampolines.push_str(&format!(
                            "static {c_ret} {wname}({}) {{\n    (void)__env;\n{body_line}}}\n\n",
                            ps.join(", ")
                        ));
                    }
                    let fn_ty = self
                        .type_info
                        .expr_types
                        .get(&expr.span)
                        .cloned()
                        .unwrap_or_else(|| {
                            Type::Fn(
                                builtin.params.clone(),
                                Box::new(builtin.ret.clone()),
                                Vec::new(),
                            )
                        });
                    let fn_ct = self.c_type(&fn_ty);
                    format!("(({fn_ct}){{ .fn = {wname}, .env = NULL }})")
                } else if !self.fn_locals.contains(s)
                    && !f.params.iter().any(|p| p.name == *s)
                    // A local that shadows a function name is not a function reference.
                    && !self.type_info.expr_types.get(&expr.span).is_some_and(|t| !matches!(t, Type::Fn(..)))
                    && self.module.functions.iter().any(|fun| fun.name == *s)
                {
                    let target_fn = self.module.functions.iter().find(|fun| fun.name == *s).unwrap().clone();
                    let wname = format!("nc_fnwrap_{s}");
                    if self.fn_wrappers.insert(s.clone()) {
                        let c_ret = self.c_type(&target_fn.ret_ty);
                        let mut ps = vec!["void* __env".to_string()];
                        let mut call_args = Vec::new();
                        for (i, pr) in target_fn.params.iter().enumerate() {
                            ps.push(format!("{} __a{}", self.c_type(&pr.ty), i));
                            call_args.push(format!("__a{}", i));
                        }
                        let real_callee = if target_fn.is_extern {
                            crate::loader::extern_link_name(s).to_string()
                        } else {
                            format!("nc_fn_{s}")
                        };
                        let body_line = if target_fn.ret_ty == Type::Unit {
                            format!("    {real_callee}({});\n", call_args.join(", "))
                        } else {
                            format!("    return {real_callee}({});\n", call_args.join(", "))
                        };
                        self.trampolines.push_str(&format!(
                            "static {c_ret} {wname}({}) {{\n    (void)__env;\n{body_line}}}\n\n",
                            ps.join(", ")
                        ));
                    }
                    let fn_ty = self
                        .type_info
                        .expr_types
                        .get(&expr.span)
                        .cloned()
                        .unwrap_or_else(|| {
                            Type::Fn(
                                target_fn.params.iter().map(|p| p.ty.clone()).collect(),
                                Box::new(target_fn.ret_ty.clone()),
                                target_fn.uses.clone(),
                            )
                        });
                    let fn_ct = self.c_type(&fn_ty);
                    format!("(({fn_ct}){{ .fn = {wname}, .env = NULL }})")
                } else {
                    s.clone()
                }
            }
            ExprKind::Cast { expr: inner, target_ty } => {
                let inner_c = self.emit_expr(inner, f, indent, prelude);
                format!("(({})({}))", self.c_type(target_ty), inner_c)
            }
            ExprKind::Unary { op, expr: inner } => {
                let inner_c = self.emit_expr(inner, f, indent, prelude);
                if *op == UnaryOp::Neg
                    && matches!(self.type_info.expr_types.get(&inner.span), Some(Type::I64))
                {
                    if self.can_elide_overflow(expr.span) {
                        return format!("(-({}))", inner_c);
                    }
                    return format!("nc_i64_neg({})", inner_c);
                }
                if *op == UnaryOp::BitNot {
                    return match self.type_info.expr_types.get(&inner.span) {
                        Some(Type::U8) => format!("((uint8_t)(~({})))", inner_c),
                        Some(Type::U32) => format!("((uint32_t)(~({})))", inner_c),
                        Some(Type::U64) => format!("((uint64_t)(~({})))", inner_c),
                        _ => format!("(~({}))", inner_c),
                    };
                }
                let sym = match op {
                    UnaryOp::Neg => "-",
                    UnaryOp::Not => "!",
                    UnaryOp::BitNot => "~",
                };
                format!("({}{})", sym, inner_c)
            }
            ExprKind::Binary { op, left, right } if matches!(op, BinOp::And | BinOp::Or) => {
                self.emit_short_circuit(*op, left, right, f, indent, prelude)
            }
            ExprKind::Binary { op, left, right } => {
                let lc = self.emit_expr(left, f, indent, prelude);
                let rc = self.emit_expr(right, f, indent, prelude);
                let lt = self.type_info.expr_types.get(&left.span).cloned();
                let rt = self.type_info.expr_types.get(&right.span).cloned();
                if *op == BinOp::Add && matches!((lt.as_ref(), rt.as_ref()), (Some(Type::Str), Some(Type::Str))) {
                    let lc = self.maybe_materialize_temp(left, lc, indent, prelude);
                    let rc = self.maybe_materialize_temp(right, rc, indent, prelude);
                    return format!("nc_str_concat({}, {})", lc, rc);
                }
                if *op == BinOp::Mul {
                    if matches!((lt.as_ref(), rt.as_ref()), (Some(Type::Str), Some(Type::I64))) {
                        let lc = self.maybe_materialize_temp(left, lc, indent, prelude);
                        return format!("nc_str_repeat({}, {})", lc, rc);
                    }
                    if matches!((lt.as_ref(), rt.as_ref()), (Some(Type::I64), Some(Type::Str))) {
                        let rc = self.maybe_materialize_temp(right, rc, indent, prelude);
                        return format!("nc_str_repeat({}, {})", rc, lc);
                    }
                    if let (Some(vty @ Type::Vec(_)), Some(Type::I64)) = (lt.as_ref(), rt.as_ref()) {
                        let lc = self.maybe_materialize_temp(left, lc, indent, prelude);
                        let vc = self.c_type(vty);
                        let vtmp = self.fresh_tmp("vrep_v");
                        let ntmp = self.fresh_tmp("vrep_n");
                        let out = self.fresh_tmp("vrep_o");
                        let rep_i = self.fresh_tmp("vrep_r");
                        let idx = self.fresh_tmp("vrep_i");
                        prelude.push_str(&format!(
                            "{pad}{vc} {out} = {vc}_new(); {{ {vc} {vtmp} = {lc}; int64_t {ntmp} = {rc}; for (int64_t {rep_i} = 0; {rep_i} < {ntmp}; {rep_i}++) {{ for (int64_t {idx} = 0; {vtmp} && {idx} < {vtmp}->len; {idx}++) {{ {out} = {vc}_push({out}, {vtmp}->data[{idx}]); }} }} }}
"
                        ));
                        return out;
                    }
                    if let (Some(Type::I64), Some(vty @ Type::Vec(_))) = (lt.as_ref(), rt.as_ref()) {
                        let rc = self.maybe_materialize_temp(right, rc, indent, prelude);
                        let vc = self.c_type(vty);
                        let vtmp = self.fresh_tmp("vrep_v");
                        let ntmp = self.fresh_tmp("vrep_n");
                        let out = self.fresh_tmp("vrep_o");
                        let rep_i = self.fresh_tmp("vrep_r");
                        let idx = self.fresh_tmp("vrep_i");
                        prelude.push_str(&format!(
                            "{pad}{vc} {out} = {vc}_new(); {{ {vc} {vtmp} = {rc}; int64_t {ntmp} = {lc}; for (int64_t {rep_i} = 0; {rep_i} < {ntmp}; {rep_i}++) {{ for (int64_t {idx} = 0; {vtmp} && {idx} < {vtmp}->len; {idx}++) {{ {out} = {vc}_push({out}, {vtmp}->data[{idx}]); }} }} }}
"
                        ));
                        return out;
                    }
                }
                if *op == BinOp::Add {
                    if let (Some(lty @ Type::Vec(_)), Some(rty)) = (lt.as_ref(), rt.as_ref()) {
                        if lty == rty {
                            let lc = self.maybe_materialize_temp(left, lc, indent, prelude);
                            let rc = self.maybe_materialize_temp(right, rc, indent, prelude);
                            let vc = self.c_type(lty);
                            let ltmp = self.fresh_tmp("vcat_l");
                            let rtmp = self.fresh_tmp("vcat_r");
                            let out = self.fresh_tmp("vcat_o");
                            let idx = self.fresh_tmp("vcat_i");
                            prelude.push_str(&format!(
                                "{pad}{vc} {out} = {vc}_new(); {{ {vc} {ltmp} = {lc}; {vc} {rtmp} = {rc}; for (int64_t {idx} = 0; {ltmp} && {idx} < {ltmp}->len; {idx}++) {{ {out} = {vc}_push({out}, {ltmp}->data[{idx}]); }} for (int64_t {idx} = 0; {rtmp} && {idx} < {rtmp}->len; {idx}++) {{ {out} = {vc}_push({out}, {rtmp}->data[{idx}]); }} }}
"
                            ));
                            return out;
                        }
                    }
                }
                if let Some(lty) = lt.as_ref() {
                    let int_tag = match lty {
                        Type::I64 => Some("i64"),
                        Type::U8 => Some("u8"),
                        Type::U32 => Some("u32"),
                        Type::U64 => Some("u64"),
                        _ => None,
                    };
                    if let Some(tag) = int_tag {
                        if *op == BinOp::Pow {
                            return format!("nc_i64_pow({}, {})", lc, rc);
                        }
                        let helper = match op {
                            BinOp::Add => Some("add"),
                            BinOp::Sub => Some("sub"),
                            BinOp::Mul => Some("mul"),
                            BinOp::Div => Some("div"),
                            BinOp::Mod => Some("mod"),
                            _ => None,
                        };
                        if let Some(h) = helper {
                            if tag == "i64" && self.can_elide_overflow(expr.span) {
                                return format!("({} {} {})", lc, op.symbol(), rc);
                            }
                            if matches!(op, BinOp::Div | BinOp::Mod) {
                                if let ExprKind::Int(k) = right.kind {
                                    let safe_const = if tag == "i64" {
                                        k != 0 && k != -1
                                    } else {
                                        k != 0
                                    };
                                    if safe_const {
                                        return format!("({} {} {})", lc, op.symbol(), rc);
                                    }
                                }
                            }
                            return format!("nc_{}_{}({}, {})", tag, h, lc, rc);
                        }
                        if matches!(op, BinOp::Shl | BinOp::Shr) {
                            let shift = if *op == BinOp::Shl { "shl" } else { "shr" };
                            return format!("nc_{tag}_{shift}({lc}, {})", self.emit_bit_count(right, &rc));
                        }
                    }
                }
                if let Some(ty @ (Type::Bytes(_) | Type::Secret(_))) = lt.as_ref() {
                    if matches!(op, BinOp::Eq | BinOp::Ne) {
                        let lc = self.maybe_materialize_temp(left, lc, indent, prelude);
                        let rc = self.maybe_materialize_temp(right, rc, indent, prelude);
                        let negate = if *op == BinOp::Ne { "!" } else { "" };
                        return format!("({negate}{}_eq({lc}, {rc}))", self.c_type(ty));
                    }
                }
                if *op == BinOp::BitOr {
                    if let (Some(mty @ Type::Map(k_ty, v_ty)), Some(rty)) = (lt.as_ref(), rt.as_ref()) {
                        if mty == rty {
                            let lc = self.maybe_materialize_temp(left, lc, indent, prelude);
                            let rc = self.maybe_materialize_temp(right, rc, indent, prelude);
                            let mc = self.c_type(mty);
                            let ltmp = self.fresh_tmp("muni_l");
                            let rtmp = self.fresh_tmp("muni_r");
                            let out = self.fresh_tmp("muni_o");
                            let idx = self.fresh_tmp("muni_i");
                            let is_i64_flat = !self.type_graph.is_deep(mty)
                                && matches!((k_ty.as_ref(), v_ty.as_ref()), (Type::I64, Type::I64));
                            let (lk, lv, rk, rv) = if is_i64_flat {
                                (
                                    format!("{ltmp}->slots[{ltmp}->order[{idx}]].key"),
                                    format!("{ltmp}->slots[{ltmp}->order[{idx}]].val"),
                                    format!("{rtmp}->slots[{rtmp}->order[{idx}]].key"),
                                    format!("{rtmp}->slots[{rtmp}->order[{idx}]].val"),
                                )
                            } else {
                                (
                                    format!("{ltmp}->entries[{idx}].key"),
                                    format!("{ltmp}->entries[{idx}].val"),
                                    format!("{rtmp}->entries[{idx}].key"),
                                    format!("{rtmp}->entries[{idx}].val"),
                                )
                            };
                            prelude.push_str(&format!(
                                "{pad}{mc} {out} = {mc}_new(); {{ {mc} {ltmp} = {lc}; {mc} {rtmp} = {rc}; for (int64_t {idx} = 0; {ltmp} && {idx} < {ltmp}->len; {idx}++) {{ {out} = {mc}_set({out}, {lk}, {lv}); }} for (int64_t {idx} = 0; {rtmp} && {idx} < {rtmp}->len; {idx}++) {{ {out} = {mc}_set({out}, {rk}, {rv}); }} }}
"
                            ));
                            return out;
                        }
                    }
                }
                if matches!(op, BinOp::Eq | BinOp::Ne) {
                    if let (Some(vty @ Type::Vec(elem)), Some(rty)) = (lt.as_ref(), rt.as_ref()) {
                        if vty == rty {
                            let lc = self.maybe_materialize_temp(left, lc, indent, prelude);
                            let rc = self.maybe_materialize_temp(right, rc, indent, prelude);
                            let vc = self.c_type(vty);
                            let ltmp = self.fresh_tmp("veq_l");
                            let rtmp = self.fresh_tmp("veq_r");
                            let idx = self.fresh_tmp("veq_i");
                            let res = self.fresh_tmp("veq_ok");
                            let eq_expr = if matches!(elem.as_ref(), Type::Str) {
                                format!("nc_str_eq({ltmp}->data[{idx}], {rtmp}->data[{idx}])")
                            } else {
                                format!("({ltmp}->data[{idx}] == {rtmp}->data[{idx}])")
                            };
                            prelude.push_str(&format!(
                                "{pad}bool {res} = false; {{ {vc} {ltmp} = {lc}; {vc} {rtmp} = {rc}; int64_t __ll = {ltmp} ? {ltmp}->len : 0; int64_t __rl = {rtmp} ? {rtmp}->len : 0; if (__ll == __rl) {{ {res} = true; for (int64_t {idx} = 0; {idx} < __ll; {idx}++) {{ if (!({eq_expr})) {{ {res} = false; break; }} }} }} }}
"
                            ));
                            return if *op == BinOp::Ne { format!("(!{res})") } else { res };
                        }
                    }
                    if let (Some(mty @ Type::Map(k_ty, v_ty)), Some(rty)) = (lt.as_ref(), rt.as_ref()) {
                        if mty == rty {
                            let lc = self.maybe_materialize_temp(left, lc, indent, prelude);
                            let rc = self.maybe_materialize_temp(right, rc, indent, prelude);
                            let mc = self.c_type(mty);
                            let opt_c = self.c_type(&Type::Opt(v_ty.clone()));
                            let ltmp = self.fresh_tmp("meq_l");
                            let rtmp = self.fresh_tmp("meq_r");
                            let idx = self.fresh_tmp("meq_i");
                            let got = self.fresh_tmp("meq_g");
                            let res = self.fresh_tmp("meq_ok");
                            let is_i64_flat = !self.type_graph.is_deep(mty)
                                && matches!((k_ty.as_ref(), v_ty.as_ref()), (Type::I64, Type::I64));
                            let (lk, lv) = if is_i64_flat {
                                (
                                    format!("{ltmp}->slots[{ltmp}->order[{idx}]].key"),
                                    format!("{ltmp}->slots[{ltmp}->order[{idx}]].val"),
                                )
                            } else {
                                (
                                    format!("{ltmp}->entries[{idx}].key"),
                                    format!("{ltmp}->entries[{idx}].val"),
                                )
                            };
                            let val_eq = if matches!(v_ty.as_ref(), Type::Str) {
                                format!("nc_str_eq({got}.value, {lv})")
                            } else {
                                format!("({got}.value == {lv})")
                            };
                            prelude.push_str(&format!(
                                "{pad}bool {res} = false; {{ {mc} {ltmp} = {lc}; {mc} {rtmp} = {rc}; int64_t __ll = {ltmp} ? {ltmp}->len : 0; int64_t __rl = {rtmp} ? {rtmp}->len : 0; if (__ll == __rl) {{ {res} = true; for (int64_t {idx} = 0; {idx} < __ll; {idx}++) {{ {opt_c} {got} = {mc}_get({rtmp}, {lk}); if (!{got}.is_some || !({val_eq})) {{ {res} = false; break; }} }} }} }}
"
                            ));
                            return if *op == BinOp::Ne { format!("(!{res})") } else { res };
                        }
                    }
                }
                if matches!(lt.as_ref(), Some(Type::Str)) && matches!(op, BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge) {
                    let lc = self.maybe_materialize_temp(left, lc, indent, prelude);
                    let rc = self.maybe_materialize_temp(right, rc, indent, prelude);
                    return format!("(strcmp({}, {}) {} 0)", lc, rc, op.symbol());
                }
                if matches!(lt.as_ref(), Some(Type::Str)) && matches!(op, BinOp::Eq | BinOp::Ne) {
                    let lc = self.maybe_materialize_temp(left, lc, indent, prelude);
                    let rc = self.maybe_materialize_temp(right, rc, indent, prelude);
                    let is_c_ident = |s: &str| {
                        let mut b = s.bytes();
                        matches!(b.next(), Some(c) if c.is_ascii_alphabetic() || c == b'_')
                            && b.all(|c| c.is_ascii_alphanumeric() || c == b'_')
                    };
                    if is_c_ident(&lc) && is_c_ident(&rc) {
                        if *op == BinOp::Eq {
                            return format!("(({lc}) == ({rc}) || strcmp({lc}, {rc}) == 0)");
                        } else {
                            return format!("(({lc}) != ({rc}) && strcmp({lc}, {rc}) != 0)");
                        }
                    }
                    if *op == BinOp::Eq {
                        return format!("(strcmp({}, {}) == 0)", lc, rc);
                    } else {
                        return format!("(strcmp({}, {}) != 0)", lc, rc);
                    }
                }
                if *op == BinOp::Pow {
                    if matches!(lt, Some(Type::F32)) {
                        return format!("powf({}, {})", lc, rc);
                    }
                    return format!("pow({}, {})", lc, rc);
                }
                format!("({} {} {})", lc, op.symbol(), rc)
            }
            ExprKind::Call { callee, args } => {
                match callee.as_str() {
                    "ptr_null" | "mut_ptr_null" => return "NULL".to_string(),
                    "ptr_is_null" if args.len() == 1 => {
                        let a0 = self.emit_expr(&args[0], f, indent, prelude);
                        return format!("(({}) == NULL)", a0);
                    }
                    "ptr_addr" if args.len() == 1 => {
                        let a0 = self.emit_expr(&args[0], f, indent, prelude);
                        return format!("((uint64_t)(uintptr_t)({}))", a0);
                    }
                    "cstr_from_str" if args.len() == 1 => {
                        let a0 = self.emit_expr(&args[0], f, indent, prelude);
                        return format!("((const char*)({}))", a0);
                    }
                    "str_concat"
                        if args.len() == 2
                            && matches!(
                                (&args[0].kind, &args[1].kind),
                                (ExprKind::Str(_), ExprKind::Call { callee, args: ia }) if callee == "i64_to_str" && ia.len() == 1
                            ) =>
                    {
                        if let (
                            ExprKind::Str(lit),
                            ExprKind::Call { args: inner_a, .. },
                        ) = (&args[0].kind, &args[1].kind)
                        {
                            let nv = self.emit_expr(&inner_a[0], f, indent, prelude);
                            return format!(
                                "nc_str_concat_lit_i64(\"{}\", {}U, ({}))",
                                c_escape(lit),
                                lit.len(),
                                nv
                            );
                        }
                        unreachable!()
                    }
                    "str_concat"
                        if args.len() == 2
                            && matches!(
                                (&args[0].kind, &args[1].kind),
                                (ExprKind::Call { callee, args: ia }, ExprKind::Str(_)) if callee == "i64_to_str" && ia.len() == 1
                            ) =>
                    {
                        if let (
                            ExprKind::Call { args: inner_a, .. },
                            ExprKind::Str(lit),
                        ) = (&args[0].kind, &args[1].kind)
                        {
                            let nv = self.emit_expr(&inner_a[0], f, indent, prelude);
                            return format!(
                                "nc_str_concat_i64_lit(({}), \"{}\", {}U)",
                                nv,
                                c_escape(lit),
                                lit.len()
                            );
                        }
                        unreachable!()
                    }
                    "str_from_cstr" if args.len() == 1 => {
                        let a0 = self.emit_expr(&args[0], f, indent, prelude);
                        return format!("nc_str_concat(\"\", ({}) ? (const char*)({}) : \"\")", a0, a0);
                    }
                    "cstr_len" if args.len() == 1 => {
                        self.emits_ffi_runtime = true;
                        let a0 = self.emit_expr(&args[0], f, indent, prelude);
                        return format!("((uint64_t)nc_cstr_len_bounded((const char*)({}), (size_t)16777216u))", a0);
                    }
                    "ffi_errno" if args.is_empty() => {
                        self.emits_ffi_runtime = true;
                        return "((int64_t)nc_ffi_errno_get())".to_string();
                    }
                    "ffi_sizeof" if args.len() == 1 => {
                        if let Some(ty) = self.type_info.expr_types.get(&args[0].span).cloned() {
                            return format!("((uint64_t)sizeof({}))", self.c_type(&ty));
                        }
                        let a0 = self.emit_expr(&args[0], f, indent, prelude);
                        return format!("((uint64_t)sizeof({}))", a0);
                    }
                    "ffi_alignof" if args.len() == 1 => {
                        if let Some(ty) = self.type_info.expr_types.get(&args[0].span).cloned() {
                            let ct = self.c_type(&ty);
                            return format!("((uint64_t)offsetof(struct {{ char _c; {} _v; }}, _v))", ct);
                        }
                        return "((uint64_t)sizeof(void*))".to_string();
                    }
                    "addr_of" | "mut_addr_of" if args.len() == 1 => {
                        let a0 = self.emit_expr(&args[0], f, indent, prelude);
                        return format!("(&({}))", a0);
                    }
                    _ => {}
                }
                let builds_wrapper = matches!(
                    callee.as_str(),
                    "uncertain" | "secret" | "untrusted" | "canary"
                );
                let callee_param_ty_fn = |idx: usize| -> Option<Type> {
                    self.module
                        .functions
                        .iter()
                        .find(|fd| fd.name == *callee)
                        .and_then(|fd| fd.params.get(idx))
                        .map(|p| p.ty.clone())
                };
                let mut ac = Vec::new();
                for (arg_idx, a) in args.iter().enumerate() {
                    let raw = self.emit_expr(a, f, indent, prelude);
                    let _is_borrowed_arg = self.perceus.is_param_borrowed(callee, arg_idx);
                    let arg_c = if let (Some(Type::DynTrait(tr_name)), Some(src_ty)) =
                        (callee_param_ty_fn(arg_idx), self.type_info.expr_types.get(&a.span).cloned())
                    {
                        if !matches!(src_ty, Type::DynTrait(_)) {
                            let src_m = src_ty.c_mangled();
                            let src_c = self.c_type(&src_ty);
                            let inner_arg = if self.is_managed_ty(&src_ty) && self.borrows(&a.kind) {
                                format!("{src_c}_inc({raw})")
                            } else {
                                raw
                            };
                            let tmp = self.fresh_tmp("cdyn");
                            let dyn_ct = format!("NomancryDyn_{tr_name}");
                            let pad = "    ".repeat(indent);
                            prelude.push_str(&format!(
                                "{pad}{dyn_ct} {tmp} = NomancryDyn_{tr_name}_from_{src_m}({inner_arg});\n"
                            ));
                            if let Some(top) = self.temp_drops.last_mut() {
                                top.push((tmp.clone(), dyn_ct));
                            }
                            tmp
                        } else {
                            self.maybe_materialize_temp(a, raw, indent, prelude)
                        }
                    } else if builds_wrapper {
                        match self.type_info.expr_types.get(&a.span).cloned() {
                            Some(ty) if self.payload_needs_retain(a, &ty) => {
                                format!("{}_inc({})", self.c_type(&ty), raw)
                            }
                            _ => raw,
                        }
                    } else {
                        self.maybe_materialize_temp(a, raw, indent, prelude)
                    };
                    ac.push(arg_c);
                }
                if let Some(vt) = self.module.validated_types.iter().find(|v| v.name == *callee) {
                    let base_c = self.c_type(&vt.base_ty);
                    let val = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    return format!("((nc_struct_{callee}){{ ._v = ({base_c})({val}) }})");
                }
                if self.pqc_builtin(callee, f).is_some() {
                    return format!("nc_{callee}({})", ac.join(", "));
                }
                if callee == "pg_text" && self.is_pg_builtin(callee, f) {
                    let tainted = args
                        .first()
                        .and_then(|a| self.type_info.expr_types.get(&a.span))
                        .is_some_and(|t| matches!(t, Type::Untrusted(_)));
                    let value = if tainted { format!("({}).value", ac[0]) } else { ac[0].clone() };
                    return format!("nc_stdlib_pg_text({value})");
                }
                let is_intrinsic = matches!(
                    callee.as_str(),
                    "bytes_zero"
                        | "csprng_bytes"
                        | "rotl"
                        | "rotr"
                        | "secret"
                        | "declassify"
                        | "untrusted"
                        | "trust"
                        | "canary"
                        | "uncertain"
                        | "confidence_of"
                        | "settle"
                        | "ct_eq"
                        | "crypto_blake2b"
                        | "crypto_blake2b_keyed"
                        | "crypto_bytes_to_hex"
                        | "hmac_sha256"
                        | "hmac_sha256_b64url"
                        | "hmac_sha256_verify_b64url"
                        | "base64url_encode"
                        | "base64url_decode"
                        | "ed25519_verify_b64url"
                        | "crypto_aead_encrypt"
                        | "crypto_aead_decrypt"
                        | "crypto_kdf"
                        | "crypto_argon2id"
                        | "honey_encrypt"
                        | "honey_decrypt"
                        | "ai_infer"
                        | "tcp_read_timeout"
                        | "tcp_write_all_timeout"
                        | "tcp_write_hex"
                        | "time_parse_iso8601"
                        | "json_parse_i64"
                        | "hwkey_open"
                        | "hwkey_sign"
                        | "hwkey_pubkey"
                        | "ai_infer_retry"
                        | "pqc_kem_decap"
                        | "chan_new"
                        | "chan_send"
                        | "chan_try_send"
                        | "chan_send_timeout"
                        | "chan_send_cancel"
                        | "chan_recv"
                        | "chan_try_recv"
                        | "chan_recv_timeout"
                        | "chan_recv_cancel"
                        | "chan_close"
                        | "chan_len"
                        | "mono_now_ms"
                        | "mono_now_ns"
                        | "cancel_new"
                        | "cancel_trigger"
                        | "cancel_is_cancelled"
                        | "cancel_remaining_ms"
                        | "cancel_free"
                        | "timer_new"
                        | "timer_schedule"
                        | "timer_cancel"
                        | "timer_next_timeout_ms"
                        | "timer_pop_expired"
                        | "timer_close"
                )
                    && !self.module.functions.iter().any(|fun| fun.name == *callee);
                if is_intrinsic && callee == "chan_new" {
                    let ch_ty = self
                        .type_info
                        .expr_types
                        .get(&expr.span)
                        .cloned()
                        .unwrap_or_else(|| Type::Chan(Box::new(Type::I64)));
                    let c_ty = self.c_type(&ch_ty);
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("1");
                    return format!("{c_ty}_new({a0})");
                }
                if is_intrinsic
                    && matches!(
                        callee.as_str(),
                        "chan_send" | "chan_try_send" | "chan_send_timeout" | "chan_send_cancel"
                    )
                {
                    let ch_ty = args
                        .first()
                        .and_then(|a| self.type_info.expr_types.get(&a.span))
                        .cloned()
                        .unwrap_or_else(|| Type::Chan(Box::new(Type::I64)));
                    let c_ty = self.c_type(&ch_ty);
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("NULL");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("0");
                    let a2 = ac.get(2).map(|s| s.as_str()).unwrap_or("0");
                    return match callee.as_str() {
                        "chan_send" => format!("{c_ty}_send({a0}, {a1})"),
                        "chan_try_send" => format!("{c_ty}_try_send({a0}, {a1})"),
                        "chan_send_timeout" => format!("{c_ty}_send_timeout({a0}, {a1}, {a2})"),
                        _ => format!(
                            "{c_ty}_send_cancel({a0}, {a1}, (nc_cancel_t*)(intptr_t)({a2}))"
                        ),
                    };
                }
                if is_intrinsic
                    && matches!(
                        callee.as_str(),
                        "chan_recv"
                            | "chan_try_recv"
                            | "chan_recv_timeout"
                            | "chan_recv_cancel"
                            | "chan_close"
                            | "chan_len"
                    )
                {
                    let ch_ty = args
                        .first()
                        .and_then(|a| self.type_info.expr_types.get(&a.span))
                        .cloned()
                        .unwrap_or_else(|| Type::Chan(Box::new(Type::I64)));
                    let c_ty = self.c_type(&ch_ty);
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("NULL");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("0");
                    return match callee.as_str() {
                        "chan_recv" => format!("{c_ty}_recv({a0})"),
                        "chan_try_recv" => format!("{c_ty}_try_recv({a0})"),
                        "chan_recv_timeout" => format!("{c_ty}_recv_timeout({a0}, {a1})"),
                        "chan_recv_cancel" => format!(
                            "{c_ty}_recv_cancel({a0}, (nc_cancel_t*)(intptr_t)({a1}))"
                        ),
                        "chan_close" => format!("{c_ty}_close({a0})"),
                        _ => format!("{c_ty}_len({a0})"),
                    };
                }
                if is_intrinsic && callee == "mono_now_ms" {
                    return "nc_mono_now_ms()".to_string();
                }
                if is_intrinsic && callee == "mono_now_ns" {
                    return "nc_mono_now_ns()".to_string();
                }
                if is_intrinsic && callee == "cancel_new" {
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    return format!("((int64_t)(intptr_t)nc_cancel_new({a0}))");
                }
                if is_intrinsic && callee == "cancel_trigger" {
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    return format!("nc_cancel_trigger((nc_cancel_t*)(intptr_t)({a0}))");
                }
                if is_intrinsic && callee == "cancel_is_cancelled" {
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    return format!("(nc_cancel_is_cancelled((const nc_cancel_t*)(intptr_t)({a0})) != 0)");
                }
                if is_intrinsic && callee == "cancel_remaining_ms" {
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    return format!("nc_cancel_remaining_ms((const nc_cancel_t*)(intptr_t)({a0}))");
                }
                if is_intrinsic && callee == "cancel_free" {
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    return format!("nc_cancel_free((nc_cancel_t*)(intptr_t)({a0}))");
                }
                if is_intrinsic && callee == "timer_new" {
                    return "((int64_t)(intptr_t)nc_timer_new())".to_string();
                }
                if is_intrinsic && callee == "timer_schedule" {
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("0");
                    return format!("nc_timer_schedule((nc_timer_t*)(intptr_t)({a0}), {a1})");
                }
                if is_intrinsic && callee == "timer_cancel" {
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("0");
                    return format!("nc_timer_cancel((nc_timer_t*)(intptr_t)({a0}), {a1})");
                }
                if is_intrinsic && callee == "timer_next_timeout_ms" {
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("-1");
                    return format!("nc_timer_next_timeout_ms((nc_timer_t*)(intptr_t)({a0}), {a1})");
                }
                if is_intrinsic && callee == "timer_pop_expired" {
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    return format!("nc_timer_pop_expired((nc_timer_t*)(intptr_t)({a0}))");
                }
                if is_intrinsic && callee == "timer_close" {
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    return format!("nc_timer_close((nc_timer_t*)(intptr_t)({a0}))");
                }
                if is_intrinsic && callee == "crypto_blake2b" {
                    let pad = "    ".repeat(indent);
                    let tmp = self.fresh_tmp("b2b");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("\"\"");
                    prelude.push_str(&format!(
                        "{pad}nc_bytes_32 {tmp}; nc_blake2b_256({tmp}.data, (const uint8_t*)({a0} ? {a0} : \"\"), strlen({a0} ? {a0} : \"\"), NULL, 0U);\n"
                    ));
                    return tmp;
                }
                if is_intrinsic && callee == "crypto_blake2b_keyed" {
                    let pad = "    ".repeat(indent);
                    let tmp = self.fresh_tmp("b2bk");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("\"\"");
                    prelude.push_str(&format!(
                        "{pad}nc_bytes_32 {tmp}; nc_blake2b_256({tmp}.data, (const uint8_t*)({a1} ? {a1} : \"\"), strlen({a1} ? {a1} : \"\"), ({a0}).value.data, 32U);\n"
                    ));
                    return tmp;
                }
                if is_intrinsic && callee == "crypto_bytes_to_hex" {
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    return format!("nc_str_own((char*)nc_bytes_to_hex(({a0}).data, 32U))");
                }
                if is_intrinsic && (callee == "hmac_sha256" || callee == "hmac_sha256_b64url") {
                    let pad = "    ".repeat(indent);
                    let tmp = self.fresh_tmp("hmac");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("\"\"");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("\"\"");
                    let key = format!("(({a0}).value ? ({a0}).value : \"\")");
                    let mac = format!("{tmp}_mac");
                    if callee == "hmac_sha256" {
                        prelude.push_str(&format!(
                            "{pad}nc_bytes_32 {tmp}; nc_hmac_sha256((const uint8_t*){key}, strlen({key}), (const uint8_t*)({a1} ? {a1} : \"\"), strlen({a1} ? {a1} : \"\"), {tmp}.data);\n"
                        ));
                        return tmp;
                    }
                    prelude.push_str(&format!(
                        "{pad}uint8_t {mac}[32]; nc_hmac_sha256((const uint8_t*){key}, strlen({key}), (const uint8_t*)({a1} ? {a1} : \"\"), strlen({a1} ? {a1} : \"\"), {mac});\n{pad}nc_str {tmp} = nc_str_own(nc_base64url_bytes({mac}, 32U));\n"
                    ));
                    return tmp;
                }
                if is_intrinsic && callee == "base64url_encode" {
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("\"\"");
                    return format!(
                        "nc_str_own(nc_base64url_bytes((const uint8_t*)({a0} ? {a0} : \"\"), strlen({a0} ? {a0} : \"\")))"
                    );
                }
                if is_intrinsic && callee == "base64url_decode" {
                    let pad = "    ".repeat(indent);
                    let tmp = self.fresh_tmp("b64d");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("\"\"");
                    prelude.push_str(&format!(
                        "{pad}nc_opt_str {tmp};\n{pad}{{\n\
                         {pad}    size_t {tmp}_in = ({a0} ? strlen({a0}) : 0U);\n\
                         {pad}    size_t {tmp}_cap = {tmp}_in / 4U * 3U + 3U;\n\
                         {pad}    uint8_t* {tmp}_buf = (uint8_t*)malloc({tmp}_cap + 1U);\n\
                         {pad}    size_t {tmp}_len = 0U;\n\
                         {pad}    if (!{tmp}_buf) {{ nc_oom(); }}\n\
                         {pad}    if (nc_base64url_decode({a0} ? {a0} : \"\", {tmp}_in, {tmp}_buf, {tmp}_cap, &{tmp}_len) == 0 && memchr({tmp}_buf, 0, {tmp}_len) == NULL) {{\n\
                         {pad}        {tmp}_buf[{tmp}_len] = '\\0';\n\
                         {pad}        {tmp} = nc_opt_str_some(nc_str_own((char*){tmp}_buf));\n\
                         {pad}    }} else {{\n\
                         {pad}        free({tmp}_buf);\n\
                         {pad}        {tmp} = nc_opt_str_none();\n\
                         {pad}    }}\n\
                         {pad}}}\n"
                    ));
                    return tmp;
                }
                if is_intrinsic && callee == "hmac_sha256_verify_b64url" {
                    let pad = "    ".repeat(indent);
                    let tmp = self.fresh_tmp("hmacv");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("\"\"");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("\"\"");
                    let a2 = ac.get(2).map(|s| s.as_str()).unwrap_or("\"\"");
                    let key = format!("(({a0}).value ? ({a0}).value : \"\")");
                    prelude.push_str(&format!(
                        "{pad}bool {tmp};\n{pad}{{\n\
                         {pad}    uint8_t {tmp}_sig[64];\n\
                         {pad}    size_t {tmp}_sig_len = 0U;\n\
                         {pad}    if (nc_base64url_decode({a2} ? {a2} : \"\", {a2} ? strlen({a2}) : 0U, {tmp}_sig, 32U, &{tmp}_sig_len) == 0 && {tmp}_sig_len == 32U) {{\n\
                         {pad}        uint8_t {tmp}_mac[32];\n\
                         {pad}        nc_hmac_sha256((const uint8_t*){key}, strlen({key}), (const uint8_t*)({a1} ? {a1} : \"\"), strlen({a1} ? {a1} : \"\"), {tmp}_mac);\n\
                         {pad}        {tmp} = nc_ct_eq_mem({tmp}_mac, {tmp}_sig, 32U);\n\
                         {pad}        nc_zeroize({tmp}_mac, sizeof({tmp}_mac));\n\
                         {pad}    }} else {{\n\
                         {pad}        {tmp} = false;\n\
                         {pad}    }}\n\
                         {pad}}}\n"
                    ));
                    return tmp;
                }
                if is_intrinsic && callee == "ed25519_verify_b64url" {
                    let pad = "    ".repeat(indent);
                    let tmp = self.fresh_tmp("edv");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("\"\"");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("\"\"");
                    let a2 = ac.get(2).map(|s| s.as_str()).unwrap_or("\"\"");
                    self.emits_ed25519 = true;
                    prelude.push_str(&format!(
                        "{pad}bool {tmp};\n{pad}{{\n\
                         {pad}    uint8_t {tmp}_pk[32];\n\
                         {pad}    uint8_t {tmp}_sig[64];\n\
                         {pad}    size_t {tmp}_pk_len = 0U;\n\
                         {pad}    size_t {tmp}_sig_len = 0U;\n\
                         {pad}    if (nc_base64url_decode({a0} ? {a0} : \"\", {a0} ? strlen({a0}) : 0U, {tmp}_pk, 32U, &{tmp}_pk_len) == 0 && {tmp}_pk_len == 32U\n\
                         {pad}        && nc_base64url_decode({a2} ? {a2} : \"\", {a2} ? strlen({a2}) : 0U, {tmp}_sig, 64U, &{tmp}_sig_len) == 0 && {tmp}_sig_len == 64U) {{\n\
                         {pad}        {tmp} = (nc_ed25519_verify({tmp}_sig, {tmp}_pk, (const uint8_t*)({a1} ? {a1} : \"\"), strlen({a1} ? {a1} : \"\")) == 0);\n\
                         {pad}    }} else {{\n\
                         {pad}        {tmp} = false;\n\
                         {pad}    }}\n\
                         {pad}}}\n"
                    ));
                    return tmp;
                }
                if is_intrinsic && (callee == "crypto_aead_encrypt" || callee == "honey_encrypt") {
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("0");
                    let a2 = ac.get(2).map(|s| s.as_str()).unwrap_or("\"\"");
                    return format!("nc_str_own((char*)nc_crypto_aead_encrypt_raw(({a0}).value.data, ({a1}).data, {a2}))");
                }
                if is_intrinsic && callee == "crypto_aead_decrypt" {
                    let pad = "    ".repeat(indent);
                    let raw_tmp = self.fresh_tmp("aead_pt");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("0");
                    let a2 = ac.get(2).map(|s| s.as_str()).unwrap_or("\"\"");
                    prelude.push_str(&format!(
                        "{pad}char* {raw_tmp} = nc_crypto_aead_decrypt_raw(({a0}).value.data, ({a1}).data, {a2});\n"
                    ));
                    return format!(
                        "({raw_tmp} ? nc_res_str_str_ok({raw_tmp}) : nc_res_str_str_err(\"authentication failed\"))"
                    );
                }
                if is_intrinsic && callee == "crypto_argon2id" {
                    self.emits_argon2 = true;
                    let pad = "    ".repeat(indent);
                    let tmp = self.fresh_tmp("argon2");
                    prelude.push_str(&format!(
                        "{pad}nc_secret_bytes_32 {tmp}; nc_argon2id_raw({tmp}.value.data, ({}).value, ({}).data, {}, {});\n",
                        ac[0], ac[1], ac[2], ac[3]
                    ));
                    if let Some(zscope) = self.zeroize_scopes.last_mut() {
                        zscope.push(tmp.clone());
                    }
                    return tmp;
                }
                if is_intrinsic && callee == "crypto_kdf" {
                    let pad = "    ".repeat(indent);
                    let tmp = self.fresh_tmp("kdf");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("0");
                    let a2 = ac.get(2).map(|s| s.as_str()).unwrap_or("1");
                    prelude.push_str(&format!(
                        "{pad}nc_secret_bytes_32 {tmp}; nc_crypto_kdf_raw({tmp}.value.data, ({a0}).value, ({a1}).data, {a2});\n"
                    ));
                    if let Some(zscope) = self.zeroize_scopes.last_mut() {
                        zscope.push(tmp.clone());
                    }
                    return tmp;
                }
                if is_intrinsic && callee == "pqc_kem_decap" {
                    let pad = "    ".repeat(indent);
                    let ss_tmp = self.fresh_tmp("pqc_ss");
                    let ok_tmp = self.fresh_tmp("pqc_ok");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("\"\"");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("\"\"");
                    prelude.push_str(&format!(
                        "{pad}nc_secret_bytes_32 {ss_tmp}; nc_zeroize(&{ss_tmp}, sizeof({ss_tmp}));\n"
                    ));
                    if let Some(zscope) = self.zeroize_scopes.last_mut() {
                        zscope.push(ss_tmp.clone());
                    }
                    prelude.push_str(&format!(
                        "{pad}bool {ok_tmp} = nc_pqc_kem_decap_raw({ss_tmp}.value.data, {a0}, {a1});\n"
                    ));
                    return format!(
                        "({ok_tmp} ? nc_res_secret_bytes_32_str_ok({ss_tmp}) : nc_res_secret_bytes_32_str_err(\"invalid ciphertext\"))"
                    );
                }
                if is_intrinsic && callee == "honey_decrypt" {
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("0");
                    let a2 = ac.get(2).map(|s| s.as_str()).unwrap_or("\"\"");
                    let a3 = ac.get(3).map(|s| s.as_str()).unwrap_or("\"nc_canary_\"");
                    return format!("nc_honey_decrypt_raw(({a0}).value.data, ({a1}).data, {a2}, {a3})");
                }
                if is_intrinsic && callee == "tcp_read_timeout" {
                    let pad = "    ".repeat(indent);
                    let raw_tmp = self.fresh_tmp("tcp_r");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("-1");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("0");
                    let a2 = ac.get(2).map(|s| s.as_str()).unwrap_or("0");
                    prelude.push_str(&format!("{pad}char* {raw_tmp} = nc_raw_tcp_read_timeout({a0}, {a1}, {a2});\n"));
                    return format!(
                        "({raw_tmp} ? nc_res_untrusted_str_str_ok(((nc_untrusted_str){{ .value = {raw_tmp} }})) : nc_res_untrusted_str_str_err(\"tcp_read_timeout failed\"))"
                    );
                }
                if is_intrinsic && callee == "json_parse_i64" {
                    let pad = "    ".repeat(indent);
                    let ok_tmp = self.fresh_tmp("ji_ok");
                    let val_tmp = self.fresh_tmp("ji_val");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("\"\"");
                    prelude.push_str(&format!("{pad}int64_t {val_tmp} = 0;\n"));
                    prelude.push_str(&format!("{pad}int {ok_tmp} = nc_raw_json_parse_i64({a0}, &{val_tmp});\n"));
                    return format!(
                        "({ok_tmp} ? nc_res_i64_str_ok({val_tmp}) : nc_res_i64_str_err(\"invalid JSON integer\"))"
                    );
                }
                if is_intrinsic && callee == "hwkey_open" {
                    let pad = "    ".repeat(indent);
                    let ok_tmp = self.fresh_tmp("hk_ok");
                    let val_tmp = self.fresh_tmp("hk_val");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("\"\"");
                    prelude.push_str(&format!("{pad}int64_t {val_tmp} = -1;
"));
                    prelude.push_str(&format!("{pad}int {ok_tmp} = nc_raw_hwkey_open({a0}, &{val_tmp});
"));
                    return format!(
                        "({ok_tmp} ? nc_res_i64_str_ok({val_tmp}) : nc_res_i64_str_err(nc_hwkey_last_error()))"
                    );
                }
                if is_intrinsic && callee == "hwkey_sign" {
                    let pad = "    ".repeat(indent);
                    let raw_tmp = self.fresh_tmp("hk_sig");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("\"\"");
                    prelude.push_str(&format!("{pad}char* {raw_tmp} = nc_raw_hwkey_sign({a0}, {a1});
"));
                    return format!(
                        "({raw_tmp} ? nc_res_str_str_ok({raw_tmp}) : nc_res_str_str_err(nc_hwkey_last_error()))"
                    );
                }
                if is_intrinsic && callee == "hwkey_pubkey" {
                    let pad = "    ".repeat(indent);
                    let raw_tmp = self.fresh_tmp("hk_pub");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    prelude.push_str(&format!("{pad}char* {raw_tmp} = nc_raw_hwkey_pubkey({a0});
"));
                    return format!(
                        "({raw_tmp} ? nc_res_str_str_ok({raw_tmp}) : nc_res_str_str_err(nc_hwkey_last_error()))"
                    );
                }
                if is_intrinsic && callee == "time_parse_iso8601" {
                    let pad = "    ".repeat(indent);
                    let ok_tmp = self.fresh_tmp("tp_ok");
                    let val_tmp = self.fresh_tmp("tp_val");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("\"\"");
                    prelude.push_str(&format!("{pad}int64_t {val_tmp} = 0;\n"));
                    prelude.push_str(&format!("{pad}int {ok_tmp} = nc_raw_time_parse_iso8601({a0}, &{val_tmp});\n"));
                    return format!(
                        "({ok_tmp} ? nc_res_i64_str_ok({val_tmp}) : nc_res_i64_str_err(\"invalid ISO-8601 timestamp\"))"
                    );
                }
                if is_intrinsic && callee == "tcp_write_all_timeout" {
                    let pad = "    ".repeat(indent);
                    let raw_tmp = self.fresh_tmp("tcp_w");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("-1");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("\"\"");
                    let a2 = ac.get(2).map(|s| s.as_str()).unwrap_or("0");
                    prelude.push_str(&format!("{pad}int64_t {raw_tmp} = nc_raw_tcp_write_all_timeout({a0}, {a1}, {a2});\n"));
                    return format!(
                        "({raw_tmp} >= 0 ? nc_res_i64_str_ok({raw_tmp}) : nc_res_i64_str_err(\"tcp_write_all_timeout failed\"))"
                    );
                }
                if is_intrinsic && callee == "tcp_write_hex" {
                    let pad = "    ".repeat(indent);
                    let raw_tmp = self.fresh_tmp("tcp_wh");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("-1");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("\"\"");
                    let a2 = ac.get(2).map(|s| s.as_str()).unwrap_or("0");
                    prelude.push_str(&format!("{pad}int64_t {raw_tmp} = nc_raw_tcp_write_hex({a0}, {a1}, {a2});\n"));
                    return format!(
                        "({raw_tmp} >= 0 ? nc_res_i64_str_ok({raw_tmp}) : nc_res_i64_str_err(\"tcp_write_hex failed\"))"
                    );
                }
                if is_intrinsic && callee == "ai_infer" {
                    let pad = "    ".repeat(indent);
                    let raw_tmp = self.fresh_tmp("ai_res");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("\"\"");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("\"\"");
                    prelude.push_str(&format!("{pad}char* {raw_tmp} = nc_raw_ai_infer({a0}, {a1});\n"));
                    return format!(
                        "({raw_tmp} ? nc_res_untrusted_str_str_ok(((nc_untrusted_str){{ .value = {raw_tmp} }})) : nc_res_untrusted_str_str_err(\"ai_infer failed or denied by policy\"))"
                    );
                }
                if is_intrinsic && callee == "ai_infer_retry" {
                    let pad = "    ".repeat(indent);
                    let raw_tmp = self.fresh_tmp("ai_res");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("\"\"");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("\"\"");
                    let a2 = ac.get(2).map(|s| s.as_str()).unwrap_or("\"\"");
                    let a3 = ac.get(3).map(|s| s.as_str()).unwrap_or("1");
                    prelude.push_str(&format!("{pad}char* {raw_tmp} = nc_raw_ai_infer_retry({a0}, {a1}, {a2}, {a3});\n"));
                    return format!(
                        "({raw_tmp} ? nc_res_untrusted_str_str_ok(((nc_untrusted_str){{ .value = {raw_tmp} }})) : nc_res_untrusted_str_str_err(\"ai_infer_retry failed\"))"
                    );
                }
                if is_intrinsic && callee == "canary" {
                    let cty = self
                        .type_info
                        .expr_types
                        .get(&expr.span)
                        .cloned()
                        .expect("checked canary type");
                    let cc = self.c_type(&cty);
                    let arg0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    return format!("(({cc}){{ .value = ({arg0}) }})");
                }
                if is_intrinsic && callee == "uncertain" {
                    let uty = self
                        .type_info
                        .expr_types
                        .get(&expr.span)
                        .cloned()
                        .expect("checked uncertain type");
                    let uc = self.c_type(&uty);
                    let arg0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    let arg1 = ac.get(1).map(|s| s.as_str()).unwrap_or("0.0");
                    return format!("(({uc}){{ .value = ({arg0}), .confidence = (double)({arg1}) }})");
                }
                if is_intrinsic && callee == "confidence_of" {
                    let arg0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    return format!("(({arg0}).confidence)");
                }
                if is_intrinsic && callee == "settle" {
                    let pad = "    ".repeat(indent);
                    let opt_ty = self
                        .type_info
                        .expr_types
                        .get(&expr.span)
                        .cloned()
                        .expect("checked settle opt type");
                    let opt_c = self.c_type(&opt_ty);
                    let arg0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    let arg1 = ac.get(1).map(|s| s.as_str()).unwrap_or("0.0");
                    let utmp = self.fresh_tmp("unc");
                    let uty = args
                        .first()
                        .and_then(|a| self.type_info.expr_types.get(&a.span))
                        .cloned()
                        .unwrap_or(Type::Uncertain(Box::new(Type::Str)));
                    let uc = self.c_type(&uty);
                    prelude.push_str(&format!("{pad}{uc} {utmp} = {arg0};\n"));
                    return format!(
                        "(({utmp}).confidence >= (double)({arg1}) ? {opt_c}_some(({utmp}).value) : {opt_c}_none())"
                    );
                }
                if is_intrinsic && callee == "untrusted" {
                    let uty = self
                        .type_info
                        .expr_types
                        .get(&expr.span)
                        .cloned()
                        .expect("checked untrusted type");
                    let uc = self.c_type(&uty);
                    let arg0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    return format!("(({uc}){{ .value = ({arg0}) }})");
                }
                if is_intrinsic && callee == "trust" {
                    let arg0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    return format!("(({arg0}).value)");
                }
                if is_intrinsic && callee == "secret" {
                    let sty = self
                        .type_info
                        .expr_types
                        .get(&expr.span)
                        .cloned()
                        .expect("checked secret type");
                    let sc = self.c_type(&sty);
                    let arg0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    return format!("(({sc}){{ .value = ({arg0}) }})");
                }
                if is_intrinsic && callee == "declassify" {
                    let arg0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    return format!("(({arg0}).value)");
                }
                if is_intrinsic && callee == "ct_eq" {
                    let pad = "    ".repeat(indent);
                    let aty = self.type_info.expr_types.get(&args[0].span).cloned().unwrap_or(Type::I64);
                    let arg0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    let arg1 = ac.get(1).map(|s| s.as_str()).unwrap_or("0");
                    return match aty {
                        Type::Str => format!("nc_ct_eq_str({arg0}, {arg1})"),
                        Type::Bytes(_) | Type::Secret(_) => format!("{}_eq({arg0}, {arg1})", self.c_type(&aty)),
                        _ => {
                            let ct = self.c_type(&aty);
                            let t1 = self.fresh_tmp("ct");
                            let t2 = self.fresh_tmp("ct");
                            prelude.push_str(&format!("{pad}{ct} {t1} = {arg0}; {ct} {t2} = {arg1};\n"));
                            format!("nc_ct_eq_mem(&{t1}, &{t2}, sizeof({t1}))")
                        }
                    };
                }
                if is_intrinsic && callee == "csprng_bytes" {
                    let pad = "    ".repeat(indent);
                    let bty = self
                        .type_info
                        .expr_types
                        .get(&expr.span)
                        .cloned()
                        .expect("checked csprng_bytes type");
                    let bct = self.c_type(&bty);
                    let tmp = self.fresh_tmp("rng");
                    prelude.push_str(&format!("{pad}{bct} {tmp}; nc_csprng_fill({tmp}.data, sizeof({tmp}.data));\n"));
                    return tmp;
                }
                if is_intrinsic && callee == "bytes_zero" {
                    let bty = self
                        .type_info
                        .expr_types
                        .get(&expr.span)
                        .cloned()
                        .expect("checked bytes_zero type");
                    return format!("(({}){{0}})", self.c_type(&bty));
                }
                if matches!(callee.as_str(), "tensor_zeros" | "tensor_fill" | "tensor_from_vec")
                    && !self.module.functions.iter().any(|fun| fun.name == *callee)
                {
                    let tty = self
                        .type_info
                        .expr_types
                        .get(&expr.span)
                        .cloned()
                        .expect("checked tensor constructor type");
                    let tc = self.c_type(&tty);
                    return match callee.as_str() {
                        "tensor_zeros" => format!("{tc}_zeros()"),
                        "tensor_fill" => {
                            let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                            format!("{tc}_fill({a0})")
                        }
                        _ => {
                            let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                            format!("{tc}_from_vec({a0})")
                        }
                    };
                }
                if is_intrinsic {
                    let rty = self
                        .type_info
                        .expr_types
                        .get(&expr.span)
                        .cloned()
                        .unwrap_or(Type::U64);
                    let tag = match rty {
                        Type::I64 => "i64",
                        Type::U8 => "u8",
                        Type::U32 => "u32",
                        _ => "u64",
                    };
                    let count = self.emit_bit_count(&args[1], &ac[1]);
                    return format!("nc_{tag}_{callee}({}, {count})", ac[0]);
                }
                if callee == "str_len" && args.len() == 1 {
                    if let ExprKind::Ident(var) = &args[0].kind {
                        if let Some((_, kl, _, _, _, _)) = self.lookup_stack_key(var) {
                            return format!("((int64_t){kl})");
                        }
                        if let Some(tmp) = self.lookup_hoisted_str_len(var) {
                            return tmp.to_string();
                        }
                    }
                }
                if callee == "sb_append" && args.len() == 2 {
                    if let ExprKind::Str(s) = &args[1].kind {
                        let sb_c = self.emit_expr(&args[0], f, indent, prelude);
                        let lit_c = self.emit_expr(&args[1], f, indent, prelude);
                        return format!("nc_sb_append_lit({sb_c}, {lit_c}, {}U)", s.len());
                    }
                }
                if !self.module.functions.iter().any(|mf| mf.name == *callee) {
                    match callee.as_str() {
                        "len" if args.len() == 1 => {
                            let raw_a = self.emit_expr(&args[0], f, indent, prelude);
                            let ac = self.maybe_materialize_temp(&args[0], raw_a, indent, prelude);
                            let at = self.type_info.expr_types.get(&args[0].span).cloned();
                            return match at {
                                Some(Type::Str) => format!("nc_str_len({ac})"),
                                Some(Type::Bytes(n)) => format!("((void)({ac}), (int64_t){n})"),
                                Some(Type::Tensor(_, dims)) => {
                                    let total: usize = dims.iter().product();
                                    format!("((void)({ac}), (int64_t){total})")
                                }
                                Some(t @ (Type::Vec(_) | Type::Map(_, _))) => {
                                    format!("{}_len({ac})", self.c_type(&t))
                                }
                                _ => format!("((void)({ac}), (int64_t)0)"),
                            };
                        }
                        "abs" if args.len() == 1 => {
                            let ac = self.emit_expr(&args[0], f, indent, prelude);
                            let at = self.type_info.expr_types.get(&args[0].span).cloned();
                            return match at {
                                Some(Type::F64) => format!("nc_f64_abs({ac})"),
                                Some(Type::F32) => format!("nc_f32_abs({ac})"),
                                _ => {
                                    let tmp = self.fresh_tmp("abs");
                                    prelude.push_str(&format!(
                                        "{pad}int64_t {tmp} = {ac}; {tmp} = ({tmp} < 0) ? nc_i64_neg({tmp}) : {tmp};\n"
                                    ));
                                    tmp
                                }
                            };
                        }
                        "sum" if args.len() == 1 => {
                            let raw_a = self.emit_expr(&args[0], f, indent, prelude);
                            let ac = self.maybe_materialize_temp(&args[0], raw_a, indent, prelude);
                            let at = self.type_info.expr_types.get(&args[0].span).cloned();
                            if let Some(Type::Vec(elem)) = at {
                                let vt = self.c_type(&Type::Vec(elem.clone()));
                                let ec = self.c_type(&elem);
                                let vtmp = self.fresh_tmp("sum_v");
                                let acc = self.fresh_tmp("sum_a");
                                let idx = self.fresh_tmp("sum_i");
                                let zero = if matches!(elem.as_ref(), Type::F32 | Type::F64) { "0.0" } else { "0" };
                                prelude.push_str(&format!(
                                    "{pad}{ec} {acc} = {zero}; {{ {vt} {vtmp} = {ac}; for (int64_t {idx} = 0; {vtmp} && {idx} < {vtmp}->len; {idx}++) {acc} += {vtmp}->data[{idx}]; }}\n"
                                ));
                                return acc;
                            }
                        }
                        "min" | "max" if args.len() == 1 => {
                            let raw_a = self.emit_expr(&args[0], f, indent, prelude);
                            let ac = self.maybe_materialize_temp(&args[0], raw_a, indent, prelude);
                            let at = self.type_info.expr_types.get(&args[0].span).cloned();
                            if let Some(Type::Vec(elem)) = at {
                                let vt = self.c_type(&Type::Vec(elem.clone()));
                                let ec = self.c_type(&elem);
                                let vtmp = self.fresh_tmp("mm_v");
                                let best = self.fresh_tmp("mm_b");
                                let idx = self.fresh_tmp("mm_i");
                                let cmp = if callee == "min" { "<" } else { ">" };
                                prelude.push_str(&format!(
                                    "{pad}{ec} {best}; {{ {vt} {vtmp} = {ac}; if (!{vtmp} || {vtmp}->len <= 0) {{ fprintf(stderr, \"panic: {callee}() arg is an empty vec\\n\"); abort(); }} {best} = {vtmp}->data[0]; for (int64_t {idx} = 1; {idx} < {vtmp}->len; {idx}++) {{ if ({vtmp}->data[{idx}] {cmp} {best}) {best} = {vtmp}->data[{idx}]; }} }}\n"
                                ));
                                return best;
                            }
                        }
                        "min" | "max" if args.len() == 2 => {
                            let a_c = self.emit_expr(&args[0], f, indent, prelude);
                            let b_c = self.emit_expr(&args[1], f, indent, prelude);
                            let at = self.type_info.expr_types.get(&args[0].span).cloned().unwrap_or(Type::I64);
                            let ec = self.c_type(&at);
                            let ta = self.fresh_tmp("mm_a");
                            let tb = self.fresh_tmp("mm_b");
                            let cmp = if callee == "min" { "<" } else { ">" };
                            prelude.push_str(&format!(
                                "{pad}{ec} {ta} = {a_c}; {ec} {tb} = {b_c};\n"
                            ));
                            return format!("(({ta} {cmp} {tb}) ? {ta} : {tb})");
                        }
                        "any" | "all" if args.len() == 1 => {
                            let raw_a = self.emit_expr(&args[0], f, indent, prelude);
                            let ac = self.maybe_materialize_temp(&args[0], raw_a, indent, prelude);
                            let at = self.type_info.expr_types.get(&args[0].span).cloned();
                            if let Some(Type::Vec(elem)) = at {
                                let vt = self.c_type(&Type::Vec(elem));
                                let vtmp = self.fresh_tmp("ba_v");
                                let res = self.fresh_tmp("ba_r");
                                let idx = self.fresh_tmp("ba_i");
                                if callee == "any" {
                                    prelude.push_str(&format!(
                                        "{pad}bool {res} = false; {{ {vt} {vtmp} = {ac}; for (int64_t {idx} = 0; {vtmp} && {idx} < {vtmp}->len; {idx}++) {{ if ({vtmp}->data[{idx}]) {{ {res} = true; break; }} }} }}\n"
                                    ));
                                } else {
                                    prelude.push_str(&format!(
                                        "{pad}bool {res} = true; {{ {vt} {vtmp} = {ac}; for (int64_t {idx} = 0; {vtmp} && {idx} < {vtmp}->len; {idx}++) {{ if (!{vtmp}->data[{idx}]) {{ {res} = false; break; }} }} }}\n"
                                    ));
                                }
                                return res;
                            }
                        }
                        "sorted" if args.len() == 1 => {
                            let raw_a = self.emit_expr(&args[0], f, indent, prelude);
                            let ac = self.maybe_materialize_temp(&args[0], raw_a, indent, prelude);
                            let at = self.type_info.expr_types.get(&args[0].span).cloned();
                            if let Some(Type::Vec(_)) = &at {
                                let vt = self.c_type(at.as_ref().unwrap());
                                let vtmp = self.fresh_tmp("srt_v");
                                let out = self.fresh_tmp("srt_o");
                                let idx = self.fresh_tmp("srt_i");
                                prelude.push_str(&format!(
                                    "{pad}{vt} {out} = {vt}_new(); {{ {vt} {vtmp} = {ac}; for (int64_t {idx} = 0; {vtmp} && {idx} < {vtmp}->len; {idx}++) {{ {out} = {vt}_push({out}, {vtmp}->data[{idx}]); }} {vt}_sort(&{out}); }}\n"
                                ));
                                return out;
                            }
                        }
                        "__nc_fmt" if args.len() == 2 => {
                            let val_ty = self.type_info.expr_types.get(&args[0].span).cloned();
                            return match val_ty {
                                Some(Type::F64 | Type::F32) => format!("nc_fmt_f64((double)({}), {})", ac[0], ac[1]),
                                Some(Type::I64 | Type::U8 | Type::U32 | Type::U64 | Type::Bool) => format!("nc_fmt_i64((int64_t)({}), {})", ac[0], ac[1]),
                                Some(Type::Str) => format!("nc_fmt_str({}, {})", ac[0], ac[1]),
                                _ => {
                                    let sb = self.fresh_tmp("fmtsb");
                                    let sraw = self.fresh_tmp("fmtraw");
                                    let out = self.fresh_tmp("fmtout");
                                    prelude.push_str(&format!("{pad}nc_strbuf {sb} = nc_strbuf_new();
"));
                                    self.emit_strbuf_append_val(&sb, &ac[0], val_ty.as_ref(), false, indent, prelude);
                                    prelude.push_str(&format!(
                                        "{pad}nc_str {sraw} = nc_strbuf_finish_own(&{sb}); nc_strbuf_free(&{sb}); nc_str {out} = nc_fmt_str({sraw}, {}); nc_str_dec({sraw});
",
                                        ac[1]
                                    ));
                                    out
                                }
                            };
                        }
                        "round" if args.len() == 1 => {
                            let ty = self.type_info.expr_types.get(&args[0].span).cloned();
                            return if matches!(ty, Some(Type::I64)) {
                                ac[0].clone()
                            } else {
                                format!("((int64_t)nc_round_d((double)({})))", ac[0])
                            };
                        }
                        "round" if args.len() == 2 => {
                            return format!("nc_round_f64_digits((double)({}), {})", ac[0], ac[1]);
                        }
                        "pow" if args.len() == 2 => {
                            let ty = self.type_info.expr_types.get(&args[0].span).cloned();
                            return match ty {
                                Some(Type::F32) => format!("powf({}, {})", ac[0], ac[1]),
                                Some(Type::F64) => format!("pow({}, {})", ac[0], ac[1]),
                                _ => format!("nc_i64_pow({}, {})", ac[0], ac[1]),
                            };
                        }
                        "pow" if args.len() == 3 => {
                            return format!("nc_i64_pow_mod({}, {}, {})", ac[0], ac[1], ac[2]);
                        }
                        "chr" if args.len() == 1 => {
                            return format!("nc_chr({})", ac[0]);
                        }
                        "ord" if args.len() == 1 => {
                            return format!("nc_ord({})", ac[0]);
                        }
                        "hex" if args.len() == 1 => {
                            return format!("nc_hex_i64({})", ac[0]);
                        }
                        "bin" if args.len() == 1 => {
                            return format!("nc_bin_i64({})", ac[0]);
                        }
                        "oct" if args.len() == 1 => {
                            return format!("nc_oct_i64({})", ac[0]);
                        }
                        "reversed" if args.len() == 1 => {
                            let raw_a = self.emit_expr(&args[0], f, indent, prelude);
                            let ac = self.maybe_materialize_temp(&args[0], raw_a, indent, prelude);
                            let at = self.type_info.expr_types.get(&args[0].span).cloned();
                            match at {
                                Some(Type::Vec(_)) => {
                                    let vt = self.c_type(at.as_ref().unwrap());
                                    let tmp = self.fresh_tmp("rev_v");
                                    prelude.push_str(&format!(
                                        "{pad}{vt} {tmp} = {vt}_py_slice({ac}, false, 0, false, 0, -1);\n"
                                    ));
                                    return tmp;
                                }
                                Some(Type::Str) => {
                                    let tmp = self.fresh_tmp("rev_s");
                                    prelude.push_str(&format!(
                                        "{pad}nc_str {tmp} = nc_str_py_slice({ac}, false, 0, false, 0, -1);\n"
                                    ));
                                    return tmp;
                                }
                                _ => {}
                            }
                        }
                        "str" if args.len() == 1 => {
                            let raw_a = self.emit_expr(&args[0], f, indent, prelude);
                            let val_c = self.maybe_materialize_temp(&args[0], raw_a, indent, prelude);
                            let ty = self.type_info.expr_types.get(&args[0].span).cloned();
                            let sb = self.fresh_tmp("str_sb");
                            let out = self.fresh_tmp("str_o");
                            prelude.push_str(&format!("{pad}nc_strbuf {sb} = nc_strbuf_new();\n"));
                            self.emit_strbuf_append_val(&sb, &val_c, ty.as_ref(), false, indent, prelude);
                            prelude.push_str(&format!(
                                "{pad}nc_str {out} = nc_strbuf_finish_own(&{sb}); nc_strbuf_free(&{sb});\n"
                            ));
                            return out;
                        }
                        "int" if args.len() == 1 => {
                            let a_c = self.emit_expr(&args[0], f, indent, prelude);
                            return format!("((int64_t)({a_c}))");
                        }
                        "float" if args.len() == 1 => {
                            let a_c = self.emit_expr(&args[0], f, indent, prelude);
                            return format!("((double)({a_c}))");
                        }
                        "bool" if args.len() == 1 => {
                            let raw_a = self.emit_expr(&args[0], f, indent, prelude);
                            let ac = self.maybe_materialize_temp(&args[0], raw_a, indent, prelude);
                            let at = self.type_info.expr_types.get(&args[0].span).cloned();
                            return match at {
                                Some(Type::Bool) => format!("((bool)({ac}))"),
                                Some(Type::Str) => {
                                    let st = self.fresh_tmp("bs");
                                    prelude.push_str(&format!("{pad}nc_str {st} = {ac};\n"));
                                    format!("({st} != NULL && {st}[0] != \'\\0\')")
                                }
                                Some(Type::Vec(_)) | Some(Type::Map(_, _)) => {
                                    let ct = self.c_type(at.as_ref().unwrap());
                                    let vt = self.fresh_tmp("bv");
                                    prelude.push_str(&format!("{pad}{ct} {vt} = {ac};\n"));
                                    format!("({vt} != NULL && {vt}->len > 0)")
                                }
                                _ => format!("(({ac}) != 0)"),
                            };
                        }
                        _ => {}
                    }
                }
                if callee == "print"
                    && (args.len() != 1
                        || self.type_info.expr_types.get(&args[0].span) != Some(&Type::Str))
                {
                    let pfn = if self.mocked_ops.contains("print") {
                        "__nc_call_print"
                    } else {
                        "nc_print"
                    };
                    if args.is_empty() {
                        return format!("{pfn}(\"\")");
                    }
                    let sb = self.fresh_tmp("psb");
                    let out = self.fresh_tmp("pout");
                    prelude.push_str(&format!("{pad}nc_strbuf {sb} = nc_strbuf_new();\n"));
                    for (i, a) in args.iter().enumerate() {
                        if i > 0 {
                            prelude.push_str(&format!(
                                "{pad}if (nc_strbuf_push(&{sb}, \" \", 1u) != 0) nc_oom();\n"
                            ));
                        }
                        let val_c = &ac[i];
                        let ty = self.type_info.expr_types.get(&a.span).cloned();
                        self.emit_strbuf_append_val(&sb, val_c, ty.as_ref(), false, indent, prelude);
                    }
                    prelude.push_str(&format!(
                        "{pad}{{ nc_str {out} = nc_strbuf_finish_own(&{sb}); nc_strbuf_free(&{sb}); {pfn}({out}); nc_str_dec({out}); }}\n"
                    ));
                    return "((void)0)".to_string();
                }
                let c_name = if self.mocked_ops.contains(callee.as_str()) {
                    format!("__nc_call_{}", callee)
                } else {
                    match callee.as_str() {
                    "print" => "nc_print".to_string(),
                    "print_i64" => "nc_print_i64".to_string(),
                    "print_bool" => "nc_print_bool".to_string(),
                    "print_f64" => "nc_print_f64".to_string(),
                    "print_f32" => "nc_print_f32".to_string(),
                    "i64_to_f64" => "nc_i64_to_f64".to_string(),
                    "f64_to_i64" => "nc_f64_to_i64".to_string(),
                    "f64_to_str" => "nc_f64_to_str".to_string(),
                    "f64_abs" => "nc_f64_abs".to_string(),
                    "i64_to_f32" => "nc_i64_to_f32".to_string(),
                    "f32_to_i64" => "nc_f32_to_i64".to_string(),
                    "f32_to_f64" => "nc_f32_to_f64".to_string(),
                    "f64_to_f32" => "nc_f64_to_f32".to_string(),
                    "f32_to_str" => "nc_f32_to_str".to_string(),
                    "f32_abs" => "nc_f32_abs".to_string(),
                    "rc_live" => "nc_rc_live".to_string(),
                    "rc_reuses" => "nc_rc_reuses".to_string(),
                    "str_rc_live" => "nc_str_rc_live".to_string(),
                    "backtrace_capture" => "nc_backtrace_capture".to_string(),
                    "backtrace_depth" => "nc_backtrace_depth".to_string(),
                    "fs_read" => "nc_stdlib_fs_read".to_string(),
                    "fs_write" => "nc_stdlib_fs_write".to_string(),
                    "fs_exists" => "nc_fs_exists".to_string(),
                    "fs_remove" => "nc_stdlib_fs_remove".to_string(),
                    "fs_mkdir" => "nc_stdlib_fs_mkdir".to_string(),
                    "fs_append" => "nc_stdlib_fs_append".to_string(),
                    "fs_rename" => "nc_stdlib_fs_rename".to_string(),
                    "fs_sync" => "nc_stdlib_fs_sync".to_string(),
                    "fs_write_atomic" => "nc_stdlib_fs_write_atomic".to_string(),
                    "fs_list_dir" => "nc_stdlib_fs_list_dir".to_string(),
                    "env_get" => "nc_stdlib_env_get".to_string(),
                    "args_len" => "nc_args_len".to_string(),
                    "args_get" => "nc_stdlib_args_get".to_string(),
                    "clock_now_ms" => "nc_clock_now_ms".to_string(),
                    "sleep_ms" => "nc_sleep_ms".to_string(),
                    "csprng_u64" => "nc_csprng_u64".to_string(),
                    "pqc_kem_keygen" => "nc_pqc_kem_keygen".to_string(),
                    "pqc_kem_encap" => "nc_pqc_kem_encap".to_string(),
                    "pqc_sign" => "nc_pqc_sign".to_string(),
                    "pqc_verify" => "nc_pqc_verify".to_string(),
                    "pqc_mldsa_keygen" => {
                        self.emits_pqc_bridge_mldsa = true;
                        "nc_pqc_mldsa_keygen".to_string()
                    }
                    "pqc_mldsa_sign" => {
                        self.emits_pqc_bridge_mldsa = true;
                        "nc_pqc_mldsa_sign".to_string()
                    }
                    "pqc_mldsa_verify" => {
                        self.emits_pqc_bridge_mldsa = true;
                        "nc_pqc_mldsa_verify".to_string()
                    }
                    "pqc_mlkem_keygen" => {
                        self.emits_pqc_bridge_mlkem = true;
                        "nc_pqc_mlkem_keygen".to_string()
                    }
                    "pqc_mlkem_encap" => {
                        self.emits_pqc_bridge_mlkem = true;
                        "nc_pqc_mlkem_encap".to_string()
                    }
                    "pqc_mlkem_decap" => {
                        self.emits_pqc_bridge_mlkem = true;
                        "nc_pqc_mlkem_decap".to_string()
                    }
                    "pqc_xwing_keygen" => {
                        self.emits_pqc_bridge_xwing = true;
                        "nc_pqc_xwing_keygen".to_string()
                    }
                    "pqc_xwing_encap" => {
                        self.emits_pqc_bridge_xwing = true;
                        "nc_pqc_xwing_encap".to_string()
                    }
                    "pqc_xwing_decap" => {
                        self.emits_pqc_bridge_xwing = true;
                        "nc_pqc_xwing_decap".to_string()
                    }
                    "proc_run" => "nc_stdlib_proc_run".to_string(),
                    "proc_exec" => "nc_stdlib_proc_exec".to_string(),
                    "proc_spawn" => "nc_stdlib_proc_spawn".to_string(),
                    "proc_stop" => "nc_proc_stop".to_string(),
                    "fs_rmdir" => "nc_fs_rmdir".to_string(),
                    "proc_status" => "nc_stdlib_proc_status".to_string(),
                    "http_get" => "nc_stdlib_http_get".to_string(),
                    "http_post" => "nc_stdlib_http_post".to_string(),
                    "pg_query" => {
                        self.emits_live_net = true;
                        "nc_stdlib_pg_query".to_string()
                    }
                    name if self.is_pg_builtin(name, f) => format!("nc_stdlib_{name}"),
                    "redis_cmd" => {
                        self.emits_live_net = true;
                        "nc_stdlib_redis_cmd".to_string()
                    }
                    "http_live_request" => {
                        self.emits_live_net = true;
                        "nc_stdlib_http_live_request".to_string()
                    }
                    "http_live_post_json" => {
                        self.emits_live_net = true;
                        "nc_stdlib_http_live_post_json".to_string()
                    }
                    "httpd_listen" | "httpd_port" | "httpd_stop" | "httpd_serve"
                        if !self.module.functions.iter().any(|fun| fun.name == *callee) =>
                    {
                        self.emit_httpd_glue(callee);
                        format!("nc_stdlib_{callee}")
                    }
                    "http_server_bind" => {
                        self.emits_http_server_live = true;
                        "nc_stdlib_http_server_bind".to_string()
                    }
                    "http_server_port" => {
                        self.emits_http_server_live = true;
                        "nc_stdlib_http_server_port".to_string()
                    }
                    "http_server_accept" => {
                        self.emits_http_server_live = true;
                        "nc_stdlib_http_server_accept".to_string()
                    }
                    "http_server_peer_addr" => {
                        self.emits_http_server_live = true;
                        "nc_stdlib_http_server_peer_addr".to_string()
                    }
                    "http_server_respond" => {
                        self.emits_http_server_live = true;
                        "nc_stdlib_http_server_respond".to_string()
                    }
                    "http_server_close" => {
                        self.emits_http_server_live = true;
                        "nc_stdlib_http_server_close".to_string()
                    }
                    "cancel_token_new" => {
                        self.emits_structured_async = true;
                        "nc_stdlib_cancel_token_new".to_string()
                    }
                    "cancel_token_child" => {
                        self.emits_structured_async = true;
                        "nc_stdlib_cancel_token_child".to_string()
                    }
                    "cancel_token_cancel" => {
                        self.emits_structured_async = true;
                        "nc_stdlib_cancel_token_cancel".to_string()
                    }
                    "cancel_token_is_cancelled" => {
                        self.emits_structured_async = true;
                        "nc_stdlib_cancel_token_is_cancelled".to_string()
                    }
                    "cancel_token_close" => {
                        self.emits_structured_async = true;
                        "nc_stdlib_cancel_token_close".to_string()
                    }
                    "async_sleep_ms" => {
                        self.emits_structured_async = true;
                        "nc_stdlib_async_sleep_ms".to_string()
                    }
                    "async_chan_new" => {
                        self.emits_structured_async = true;
                        "nc_stdlib_async_chan_new".to_string()
                    }
                    "async_chan_send" => {
                        self.emits_structured_async = true;
                        "nc_stdlib_async_chan_send".to_string()
                    }
                    "async_chan_recv" => {
                        self.emits_structured_async = true;
                        "nc_stdlib_async_chan_recv".to_string()
                    }
                    "async_chan_close" => {
                        self.emits_structured_async = true;
                        "nc_stdlib_async_chan_close".to_string()
                    }
                    "async_chan_free" => {
                        self.emits_structured_async = true;
                        "nc_stdlib_async_chan_free".to_string()
                    }
                    "async_timeout_task" => {
                        self.emits_async_runtime = true;
                        self.emits_structured_async = true;
                        "nc_stdlib_async_timeout_task".to_string()
                    }
                    "async_race_2" => {
                        self.emits_async_runtime = true;
                        self.emits_structured_async = true;
                        "nc_stdlib_async_race_2".to_string()
                    }
                    "reactor_server_new" => {
                        self.emits_c10k_net = true;
                        "nc_stdlib_reactor_server_new".to_string()
                    }
                    "reactor_server_route" => {
                        self.emits_c10k_net = true;
                        "nc_stdlib_reactor_server_route".to_string()
                    }
                    "reactor_server_start" => {
                        self.emits_c10k_net = true;
                        "nc_stdlib_reactor_server_start".to_string()
                    }
                    "reactor_server_active_conns" => {
                        self.emits_c10k_net = true;
                        "nc_stdlib_reactor_server_active_conns".to_string()
                    }
                    "reactor_server_total_reqs" => {
                        self.emits_c10k_net = true;
                        "nc_stdlib_reactor_server_total_reqs".to_string()
                    }
                    "reactor_server_is_draining" => {
                        self.emits_c10k_net = true;
                        "nc_stdlib_reactor_server_is_draining".to_string()
                    }
                    "reactor_server_drain" => {
                        self.emits_c10k_net = true;
                        "nc_stdlib_reactor_server_drain".to_string()
                    }
                    "reactor_server_close" => {
                        self.emits_c10k_net = true;
                        "nc_stdlib_reactor_server_close".to_string()
                    }
                    "reactor_backend_name" => {
                        self.emits_c10k_net = true;
                        "nc_stdlib_reactor_backend_name".to_string()
                    }
                    "http_serve_once" => "nc_stdlib_http_serve_once".to_string(),
                    "http_serve_n" => "nc_stdlib_http_serve_n".to_string(),
                    "tcp_connect_timeout" => "nc_tcp_connect_timeout".to_string(),
                    "hwkey_seal" => "nc_stdlib_hwkey_seal".to_string(),
                    "hwkey_unseal" => "nc_stdlib_hwkey_unseal".to_string(),
                    "assert" => "nc_assert".to_string(),
                    "assert_eq" => "nc_assert_eq".to_string(),
                    "assert_str_eq" => "nc_assert_str_eq".to_string(),
                    "str_len" => "nc_str_len".to_string(),
                    "str_concat" => "nc_str_concat".to_string(),
                    "str_split" => "nc_stdlib_str_split".to_string(),
                    "str_join" => "nc_stdlib_str_join".to_string(),
                    "str_contains" => "nc_str_contains".to_string(),
                    "str_trim" => "nc_str_trim".to_string(),
                    "str_eq" => "nc_str_eq".to_string(),
                    "str_starts_with" => "nc_str_starts_with".to_string(),
                    "str_slice" => "nc_str_slice".to_string(),
                    "str_replace" => "nc_str_replace".to_string(),
                    "path_join" => "nc_path_join".to_string(),
                    "stdin_read_line" => "nc_stdlib_stdin_read_line".to_string(),
                    "i64_to_str" => "nc_i64_to_str".to_string(),
                    "wrapping_add" => "nc_i64_wrapping_add".to_string(),
                    "wrapping_sub" => "nc_i64_wrapping_sub".to_string(),
                    "wrapping_mul" => "nc_i64_wrapping_mul".to_string(),
                    "wrapping_neg" => "nc_i64_wrapping_neg".to_string(),
                    "json_get" => "nc_stdlib_json_get".to_string(),
                    "json_obj_get" => "nc_stdlib_json_obj_get".to_string(),
                    "json_is_valid" => "nc_raw_json_is_valid".to_string(),
                    "json_has_key" => "nc_raw_json_has_key".to_string(),
                    "json_get_str" => "nc_stdlib_json_get_str".to_string(),
                    "json_get_i64" => "nc_stdlib_json_get_i64".to_string(),
                    "json_get_bool" => "nc_stdlib_json_get_bool".to_string(),
                    "json_array_len" => "nc_stdlib_json_array_len".to_string(),
                    "json_array_at" => "nc_stdlib_json_array_at".to_string(),
                    "json_quote" => "nc_raw_json_quote".to_string(),
                    "json_raw_field_raw" => "nc_raw_json_field_raw".to_string(),
                    "json_raw_field_str" => "nc_raw_json_field_str".to_string(),
                    "json_raw_field_i64" => "nc_raw_json_field_i64".to_string(),
                    "json_raw_field_bool" => "nc_raw_json_field_bool".to_string(),
                    "json_raw_object_1" => "nc_raw_json_object_1".to_string(),
                    "json_raw_object_2" => "nc_raw_json_object_2".to_string(),
                    "json_raw_object_3" => "nc_raw_json_object_3".to_string(),
                    "json_encode_bool" => "nc_raw_json_encode_bool".to_string(),
                    "json_array_build" => "nc_stdlib_json_array_build".to_string(),
                    "json_object_build" => "nc_stdlib_json_object_build".to_string(),
                    "strbuf_reset" => "nc_strbuf_reset".to_string(),
                    "strbuf_reserve" => "nc_strbuf_reserve".to_string(),
                    "strbuf_push_i64" => "nc_strbuf_push_i64".to_string(),
                    "strbuf_push_json_str" => "nc_strbuf_push_json_str".to_string(),
                    "strbuf_finish_own" => "nc_strbuf_finish_own".to_string(),
                    "sb_new" => "nc_sb_new".to_string(),
                    "sb_with_cap" => "nc_sb_with_cap".to_string(),
                    "sb_reserve" => "nc_sb_reserve".to_string(),
                    "sb_append" => "nc_sb_append".to_string(),
                    "sb_append_i64" => "nc_sb_append_i64".to_string(),
                    "sb_len" => "nc_sb_len".to_string(),
                    "sb_reset" => "nc_sb_reset".to_string(),
                    "sb_finish" => "nc_sb_finish".to_string(),
                    "sb_free" => "nc_sb_free".to_string(),
                    "cli_flag" => "nc_stdlib_cli_flag".to_string(),
                    "cli_has_flag" => "nc_raw_cli_has_flag".to_string(),
                    "time_format_utc" => "nc_raw_time_format_utc".to_string(),
                    "time_parse_utc" => "nc_stdlib_time_parse_utc".to_string(),
                    "clock_now_s" => "nc_clock_now_s".to_string(),
                    "clock_now_ns" => "nc_clock_now_ns".to_string(),
                    "csv_parse_field" => "nc_stdlib_csv_parse_field".to_string(),
                    "csv_escape_field" => "nc_csv_escape_field".to_string(),
                    "csv_encode_field" => "nc_stdlib_csv_encode_field".to_string(),
                    "csv_encode_row" => "nc_stdlib_csv_encode_row".to_string(),
                    "toml_get" => "nc_stdlib_toml_get".to_string(),
                    "toml_encode_str" => "nc_toml_encode_str".to_string(),
                    "toml_encode_kv" => "nc_stdlib_toml_encode_kv".to_string(),
                    "str_format_i64" => "nc_str_format_i64".to_string(),
                    "time_format_tz" => "nc_time_format_tz".to_string(),
                    "http_route_match" => "nc_http_route_match".to_string(),
                    "http_route_param" => "nc_stdlib_http_route_param".to_string(),
                    "ws_accept_key" => "nc_ws_accept_key".to_string(),
                    "ws_encode_text_frame" => "nc_ws_encode_text_frame".to_string(),
                    "ws_decode_frame" => "nc_stdlib_ws_decode_frame".to_string(),
                    "tcp_listen_port" => "nc_tcp_listen_port".to_string(),
                    "tcp_read_exact_hex" => "nc_tcp_read_exact_hex".to_string(),
                    "reactor_set_nonblock" => "nc_reactor_set_nonblock".to_string(),
                    "reactor_accept_nb" => "nc_reactor_accept_nb".to_string(),
                    "reactor_recv_nb" => "nc_reactor_recv_nb".to_string(),
                    "reactor_recv_nb_status" => "nc_reactor_recv_nb_status".to_string(),
                    "reactor_recv_last_status" => "nc_reactor_recv_last_status".to_string(),
                    "reactor_send_nb" => "nc_reactor_send_nb".to_string(),
                    "reactor_send_nb_off" => "nc_reactor_send_nb_off".to_string(),
                    "http_parse_method" => "nc_http_parse_method".to_string(),
                    "http_parse_path" => "nc_http_parse_path".to_string(),
                    "http_parse_header" => "nc_stdlib_http_parse_header".to_string(),
                    "http_status_reason" => "nc_http_status_reason".to_string(),
                    "http_format_response" => "nc_http_format_response".to_string(),
                    "http_format_response_ka" => "nc_http_format_response_ka".to_string(),
                    "http_decode_chunked" => "nc_stdlib_http_decode_chunked".to_string(),
                    "h2_is_preface" => "nc_h2_is_preface_str".to_string(),
                    "h2_frame_type" => "nc_h2_frame_type_hex".to_string(),
                    "ws_is_upgrade" => "nc_ws_is_upgrade".to_string(),
                    "ws_upgrade_response" => "nc_stdlib_ws_upgrade_response".to_string(),
                    "tarpit_new" => "nc_tarpit_new".to_string(),
                    "tarpit_tick" => "nc_tarpit_tick".to_string(),
                    "tarpit_close" => "nc_tarpit_close".to_string(),
                    "stdout_write" => "nc_stdout_write".to_string(),
                    "stdout_flush" => "nc_stdout_flush".to_string(),
                    other => {
                        if self.fn_locals.contains(other) || f.params.iter().any(|p| p.name == other && matches!(p.ty, Type::Fn(_, _, _))) {
                            let mut fat_args = vec![format!("{other}.env")];
                            fat_args.extend(ac.iter().cloned());
                            return format!("{other}.fn({})", fat_args.join(", "));
                        } else {
                            self.emit_integer_builtin_name(other)
                        }
                    }
                    }
                };
                format!("{}({})", c_name, ac.join(", "))
            }
            ExprKind::StructLit { name, fields, .. } => {
                let mut inits = Vec::new();
                for (fname, fval) in fields {
                    let vc = self.emit_expr(fval, f, indent, prelude);
                    let fty = self
                        .structs
                        .get(name)
                        .and_then(|s| s.fields.iter().find(|sf| sf.name == *fname))
                        .map(|sf| sf.ty.clone())
                        .or_else(|| self.type_info.expr_types.get(&fval.span).cloned());
                    let init_c = match fty {
                        Some(ref t) if self.is_managed_ty(t) && self.borrows(&fval.kind) => {
                            let fct = self.c_type(t);
                            format!("{}_inc({})", fct, vc)
                        }
                        _ => vc,
                    };
                    let init_c = match self.field_ty(name, fname) {
                        Some(t) => self.slot_new(name, true, &t, init_c),
                        None => init_c,
                    };
                    inits.push(format!(".{} = {}", fname, init_c));
                }
                format!("((nc_struct_{}){{ {} }})", name, inits.join(", "))
            }
            ExprKind::EnumLit {
                enum_name,
                variant,
                payload,
                ..
            } => {
                if let Some(vt) = self.module.validated_types.iter().find(|v| v.name == *enum_name) {
                    let arg0 = payload.as_deref().map(|a| {
                        let raw = self.emit_expr(a, f, indent, prelude);
                        let tainted = self
                            .type_info
                            .expr_types
                            .get(&a.span)
                            .is_some_and(|t| matches!(t, Type::Untrusted(_)));
                        if tainted { format!("({raw}).value") } else { raw }
                    }).unwrap_or_default();
                    match variant.as_str() {
                        "parse" => return format!("nc_vt_parse_{enum_name}({arg0})"),
                        "new" => return format!("nc_vt_new_{enum_name}({arg0})"),
                        "from" => {
                            let base_c = self.c_type(&vt.base_ty);
                            return format!("((nc_struct_{enum_name}){{ ._v = ({base_c})(({arg0})._v) }})");
                        }
                        _ => {}
                    }
                }
                match payload {
                Some(p) => {
                    let raw = self.emit_expr(p, f, indent, prelude);
                    let payload_ty = self.type_info.expr_types.get(&p.span).cloned();
                    let pc = match payload_ty {
                        Some(ty) if self.payload_needs_retain(p, &ty) => {
                            format!("{}_inc({})", self.c_type(&ty), raw)
                        }
                        _ => raw,
                    };
                    let declared = self
                        .enums
                        .get(enum_name)
                        .and_then(|e| e.variants.iter().find(|v| v.name == *variant))
                        .and_then(|v| v.payload.clone());
                    let pc = match declared {
                        Some(t) => self.slot_new(enum_name, false, &t, pc),
                        None => pc,
                    };
                    format!(
                        "((nc_enum_{}){{ .tag = NC_TAG_{}_{}, .data = {{ .{} = {} }} }})",
                        enum_name, enum_name, variant, variant, pc
                    )
                }
                None => format!(
                    "((nc_enum_{}){{ .tag = NC_TAG_{}_{} }})",
                    enum_name, enum_name, variant
                ),
                }
            }
            ExprKind::FieldAccess { object, field } => {
                let oc = self.emit_expr(object, f, indent, prelude);
                let oc = self.maybe_materialize_temp(object, oc, indent, prelude);
                let slot = format!("({}).{}", oc, field);
                let owner = self
                    .type_info
                    .expr_types
                    .get(&object.span)
                    .and_then(Self::struct_name_of);
                match owner.and_then(|o| Some((self.field_ty(&o, field)?, o))) {
                    Some((ty, o)) => self.slot_get(&o, true, &ty, &slot),
                    None => slot,
                }
            }
            ExprKind::MethodCall {
                receiver,
                method,
                args,
            } => {
                if let ExprKind::Ident(tname) = &receiver.kind {
                    if let Some(vt) = self.module.validated_types.iter().find(|v| v.name == *tname) {
                        if !self.fn_locals.contains(tname) && !f.params.iter().any(|p| p.name == *tname) {
                            let arg0 = args.first().map(|a| {
                                let raw = self.emit_expr(a, f, indent, prelude);
                                let tainted = self
                                    .type_info
                                    .expr_types
                                    .get(&a.span)
                                    .is_some_and(|t| matches!(t, Type::Untrusted(_)));
                                if tainted { format!("({raw}).value") } else { raw }
                            }).unwrap_or_default();
                            match method.as_str() {
                                "parse" => return format!("nc_vt_parse_{tname}({arg0})"),
                                "new" => return format!("nc_vt_new_{tname}({arg0})"),
                                "from" => {
                                    let base_c = self.c_type(&vt.base_ty);
                                    return format!("((nc_struct_{tname}){{ ._v = ({base_c})(({arg0})._v) }})");
                                }
                                _ => {}
                            }
                        }
                    }
                }
                let recv_ty = self
                    .type_info
                    .expr_types
                    .get(&receiver.span)
                    .cloned()
                    .unwrap_or(Type::I64);
                if let Type::Named(tname) = &recv_ty {
                    if self.module.validated_types.iter().any(|v| v.name == *tname) && method == "raw" {
                        let rc = self.emit_expr(receiver, f, indent, prelude);
                        return format!("(({rc})._v)");
                    }
                }
                // --- Wave 15 Track 3: Zero-Allocation Lazy Iterator Fusion ---
                if matches!(&recv_ty, Type::Iter(_))
                    && matches!(
                        method.as_str(),
                        "collect" | "fold" | "sum" | "count" | "any" | "all" | "find"
                    )
                {
                    return self.emit_fused_iter_pipeline(
                        expr, receiver, method, args, f, indent, prelude,
                    );
                }
                if self.mutates_place(f, expr, receiver, method) {
                    return self.emit_place_mutation(receiver, method, args, f, indent, prelude);
                }
                if matches!(&recv_ty, Type::Vec(_))
                    && matches!(method.as_str(), "swap" | "sort" | "sort_by" | "insert" | "remove")
                    && !self
                        .type_info
                        .resolved_methods
                        .contains_key(&(f.name.clone(), expr.span))
                {
                    let mut indices = Vec::new();
                    self.emit_place_indices(receiver, f, indent, prelude, &mut indices);
                    let mut call_args = String::new();
                    // The comparator is made before the place is taken, so that
                    // anything it captures still shares the vector and forces a copy.
                    for a in args.iter().filter(|_| method == "sort_by") {
                        let cc = self.emit_expr(a, f, indent, prelude);
                        let fn_ct = self
                            .type_info
                            .expr_types
                            .get(&a.span)
                            .map(|t| self.c_type(t))
                            .unwrap_or_else(|| "void*".to_string());
                        let tmp = self.fresh_tmp("cmp");
                        prelude.push_str(&format!("{pad}{fn_ct} {tmp} = {cc};\n"));
                        call_args.push_str(&format!(", {tmp}.env, {tmp}.fn"));
                        if !self.borrows(&a.kind) {
                            if let Some(top) = self.temp_drops.last_mut() {
                                top.push((tmp, fn_ct));
                            }
                        }
                    }
                    for a in args.iter().filter(|_| method == "swap") {
                        let ac = self.emit_expr(a, f, indent, prelude);
                        let tmp = self.fresh_tmp("swap_idx");
                        prelude.push_str(&format!("{pad}int64_t {tmp} = {ac};\n"));
                        call_args.push_str(&format!(", {tmp}"));
                    }
                    // Arguments are held in variables, so that they are read before
                    // the place is made writable.
                    for (i, a) in args.iter().enumerate() {
                        if method != "insert" && method != "remove" {
                            break;
                        }
                        let ac = self.emit_expr(a, f, indent, prelude);
                        let ct = match &recv_ty {
                            Type::Vec(elem) if i == 1 => self.c_type(elem),
                            _ => "int64_t".to_string(),
                        };
                        let mut ac = self.maybe_materialize_temp(a, ac, indent, prelude);
                        if i == 1 && self.type_graph.is_deep(&recv_ty) && self.borrows(&a.kind) {
                            let held = self.fresh_tmp("held");
                            prelude.push_str(&format!("{pad}{ct} {held} = {ct}_inc({ac});\n"));
                            if let Some(top) = self.temp_drops.last_mut() {
                                top.push((held.clone(), ct.clone()));
                            }
                            ac = held;
                        }
                        let tmp = self.fresh_tmp("edit_arg");
                        prelude.push_str(&format!("{pad}{ct} {tmp} = {ac};\n"));
                        call_args.push_str(&format!(", {tmp}"));
                    }
                    let place = self.emit_place(receiver, &mut indices.into_iter(), indent, prelude);
                    let call = format!("{}_{}(&({}){})", self.c_type(&recv_ty), method, place, call_args);
                    return match &recv_ty {
                        Type::Vec(elem) if method == "remove" => {
                            let ct = self.c_type(elem);
                            let tmp = self.fresh_tmp("removed");
                            prelude.push_str(&format!("{pad}{ct} {tmp} = {call};\n"));
                            tmp
                        }
                        _ => call,
                    };
                }
                let rc = self.emit_expr(receiver, f, indent, prelude);
                if matches!(recv_ty, Type::Vec(_)) && method == SLICE_METHOD {
                    let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                    let start = self.emit_expr(&args[0], f, indent, prelude);
                    let end = self.emit_expr(&args[1], f, indent, prelude);
                    let ct = self.c_type(&recv_ty);
                    let tmp = self.fresh_tmp("slice");
                    prelude.push_str(&format!("{pad}{ct} {tmp} = {ct}_slice({rc}, {start}, {end});\n"));
                    return tmp;
                }
                if matches!(recv_ty, Type::Vec(_)) && method == PY_SLICE_METHOD {
                    let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                    let hs = self.emit_expr(&args[0], f, indent, prelude);
                    let start = self.emit_expr(&args[1], f, indent, prelude);
                    let he = self.emit_expr(&args[2], f, indent, prelude);
                    let end = self.emit_expr(&args[3], f, indent, prelude);
                    let step = self.emit_expr(&args[4], f, indent, prelude);
                    let ct = self.c_type(&recv_ty);
                    let tmp = self.fresh_tmp("slice");
                    prelude.push_str(&format!("{pad}{ct} {tmp} = {ct}_py_slice({rc}, {hs}, {start}, {he}, {end}, {step});\n"));
                    return tmp;
                }
                if matches!(recv_ty, Type::Str) && method == SLICE_METHOD {
                    let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                    let start = self.emit_expr(&args[0], f, indent, prelude);
                    let end = self.emit_expr(&args[1], f, indent, prelude);
                    let tmp = self.fresh_tmp("sslice");
                    prelude.push_str(&format!("{pad}nc_str {tmp} = nc_str_slice_range({rc}, {start}, {end});\n"));
                    return tmp;
                }
                if matches!(recv_ty, Type::Str) && method == PY_SLICE_METHOD {
                    let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                    let hs = self.emit_expr(&args[0], f, indent, prelude);
                    let start = self.emit_expr(&args[1], f, indent, prelude);
                    let he = self.emit_expr(&args[2], f, indent, prelude);
                    let end = self.emit_expr(&args[3], f, indent, prelude);
                    let step = self.emit_expr(&args[4], f, indent, prelude);
                    let tmp = self.fresh_tmp("sslice");
                    prelude.push_str(&format!("{pad}nc_str {tmp} = nc_str_py_slice({rc}, {hs}, {start}, {he}, {end}, {step});\n"));
                    return tmp;
                }
                match (&recv_ty, method.as_str()) {
                    (Type::Tensor(_, dims), "rank") => format!("((void)({rc}), (int64_t){})", dims.len()),
                    (Type::Tensor(_, dims), "len") => {
                        let total: usize = dims.iter().product();
                        format!("((void)({rc}), (int64_t){total})")
                    }
                    (Type::Tensor(_, dims), "dim") => {
                        let rank = dims.len() as i64;
                        let axis_c = self.emit_expr(&args[0], f, indent, prelude);
                        let tmp = self.fresh_tmp("axis");
                        prelude.push_str(&format!(
                            "{pad}int64_t {tmp} = {axis_c}; if ({tmp} < 0 || {tmp} >= {rank}) nc_tensor_axis_fail({tmp}, {rank});\n"
                        ));
                        let mut expr = "0".to_string();
                        for (i, d) in dims.iter().enumerate().rev() {
                            expr = format!("({tmp} == {i} ? (int64_t){d} : {expr})");
                        }
                        expr
                    }
                    (Type::Tensor(_, dims), "get") => {
                        let idxs: Vec<String> = args
                            .iter()
                            .map(|a| self.emit_expr(a, f, indent, prelude))
                            .collect();
                        let tc = self.c_type(&recv_ty);
                        if idxs.is_empty() {
                            let _ = dims;
                            format!("({tc}){rc}")
                        } else {
                            format!("{tc}_at({rc}, {})", idxs.join(", "))
                        }
                    }
                    (Type::Tensor(_, dims), "set") => {
                        let idxs: Vec<String> = args[..dims.len()]
                            .iter()
                            .map(|a| self.emit_expr(a, f, indent, prelude))
                            .collect();
                        let val_c = self.emit_expr(&args[dims.len()], f, indent, prelude);
                        let tc = self.c_type(&recv_ty);
                        if let ExprKind::Ident(vname) = &receiver.kind {
                            prelude.push_str(&format!(
                                "{pad}{tc}_set(&{vname}, {}, {val_c});\n",
                                idxs.join(", ")
                            ));
                        }
                        format!("((void)0)")
                    }
                    (Type::Tensor(_, _), "add") => {
                        let ac = self.emit_expr(&args[0], f, indent, prelude);
                        format!("{}_add({rc}, {ac})", self.c_type(&recv_ty))
                    }
                    (Type::Tensor(_, _), "sub") => {
                        let ac = self.emit_expr(&args[0], f, indent, prelude);
                        format!("{}_sub({rc}, {ac})", self.c_type(&recv_ty))
                    }
                    (Type::Tensor(_, _), "scale") => {
                        let ac = self.emit_expr(&args[0], f, indent, prelude);
                        format!("{}_scale({rc}, {ac})", self.c_type(&recv_ty))
                    }
                    (Type::Tensor(_, _), "relu") => {
                        format!("{}_relu({rc})", self.c_type(&recv_ty))
                    }
                    (Type::Tensor(_, _), "sum") => {
                        format!("{}_sum({rc})", self.c_type(&recv_ty))
                    }
                    (Type::Tensor(_, _), "to_vec") => {
                        format!("{}_to_vec({rc})", self.c_type(&recv_ty))
                    }
                    (Type::Tensor(elem, dims), "matmul") => {
                        let arg_ty = self
                            .type_info
                            .expr_types
                            .get(&args[0].span)
                            .cloned()
                            .unwrap_or_else(|| recv_ty.clone());
                        let ac = self.emit_expr(&args[0], f, indent, prelude);
                        let (a_dims, b_dims) = match &arg_ty {
                            Type::Tensor(_, bd) => (dims.clone(), bd.clone()),
                            _ => (dims.clone(), dims.clone()),
                        };
                        if dims.len() == 2 && b_dims.len() == 2 {
                            let (m, k) = (dims[0], dims[1]);
                            let n = b_dims[1];
                            let res_ty = Type::Tensor(elem.clone(), vec![m, n]);
                            let restc = self.c_type(&res_ty);
                            let elem_c = self.c_type(elem);
                            let tc = self.c_type(&recv_ty);
                            let btc = self.c_type(&arg_ty);
                            let atmp = self.fresh_tmp("mm_a");
                            let btmp = self.fresh_tmp("mm_b");
                            let rtmp = self.fresh_tmp("mm_r");
                            prelude.push_str(&format!(
                                "{pad}{tc} {atmp} = {rc}; {btc} {btmp} = {ac};\n{pad}{restc} {rtmp}; memset(&{rtmp}, 0, sizeof({rtmp}));\n{pad}for (int64_t i = 0; i < {m}; i++) {{ {elem_c}* restrict {rtmp}_row = {rtmp}.data + i * {n}; for (int64_t k = 0; k < {k}; k++) {{ const {elem_c} {atmp}_ik = {atmp}.data[i * {k} + k]; const {elem_c}* restrict {btmp}_row = {btmp}.data + k * {n}; for (int64_t j = 0; j < {n}; j++) {rtmp}_row[j] += {atmp}_ik * {btmp}_row[j]; }} }}\n"
                            ));
                            rtmp
                        } else {
                            let _ = a_dims;
                            format!("{rc}")
                        }
                    }
                    (Type::Tensor(elem, dims), "matvec") => {
                        let ac = self.emit_expr(&args[0], f, indent, prelude);
                        if dims.len() == 2 {
                            let (m, k) = (dims[0], dims[1]);
                            let res_ty = Type::Tensor(elem.clone(), vec![m]);
                            let restc = self.c_type(&res_ty);
                            let tc = self.c_type(&recv_ty);
                            let arg_ty = self
                                .type_info
                                .expr_types
                                .get(&args[0].span)
                                .cloned()
                                .unwrap_or_else(|| Type::Tensor(elem.clone(), vec![k]));
                            let vc = self.c_type(&arg_ty);
                            let atmp = self.fresh_tmp("mv_a");
                            let vtmp = self.fresh_tmp("mv_v");
                            let rtmp = self.fresh_tmp("mv_r");
                            prelude.push_str(&format!(
                                "{pad}{tc} {atmp} = {rc}; {vc} {vtmp} = {ac};\n{pad}{restc} {rtmp}; memset(&{rtmp}, 0, sizeof({rtmp}));\n{pad}for (int64_t i = 0; i < {m}; i++) for (int64_t k = 0; k < {k}; k++) {rtmp}.data[i] += {atmp}.data[i * {k} + k] * {vtmp}.data[k];\n"
                            ));
                            rtmp
                        } else {
                            format!("{rc}")
                        }
                    }
                    (Type::Bytes(n), "len") => format!("((void)({rc}), (int64_t){n})"),
                    (Type::Bytes(_), "get") => {
                        let idx_c = self.emit_expr(&args[0], f, indent, prelude);
                        format!("{}_at({rc}, {idx_c})", self.c_type(&recv_ty))
                    }
                    (Type::Bytes(n), "set") => {
                        let idx_c = self.emit_expr(&args[0], f, indent, prelude);
                        let val_c = self.emit_expr(&args[1], f, indent, prelude);
                        format!("nc_bytes_set(({}).data, {}, {}, {})", rc, n, idx_c, val_c)
                    }
                    (Type::Str, "len") => {
                        if let ExprKind::Ident(var) = &receiver.kind {
                            if let Some(tmp) = self.lookup_hoisted_str_len(var) {
                                return tmp.to_string();
                            }
                        }
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        format!("nc_str_len({})", rc)
                    }
                    (Type::Vec(_), "len") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        format!("{}_len({})", self.c_type(&recv_ty), rc)
                    }
                    (Type::Vec(_), "is_empty") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        format!("({}_len({}) == 0)", self.c_type(&recv_ty), rc)
                    }
                    (Type::Vec(_), "first") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        format!("{}_get({}, 0)", self.c_type(&recv_ty), rc)
                    }
                    (Type::Vec(_), "last") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        let vc = self.c_type(&recv_ty);
                        let ltmp = self.fresh_tmp("vlen");
                        prelude.push_str(&format!("{pad}int64_t {ltmp} = {vc}_len({rc});
"));
                        format!("({ltmp} > 0 ? {vc}_get({rc}, {ltmp} - 1) : {vc}_get({rc}, -1))")
                    }
                    // --- Wave 13 Track 3: Higher-Order & Closures ---
                    (Type::Vec(_), "clear") => {
                        let vc = self.c_type(&recv_ty);
                        if matches!(receiver.kind, ExprKind::Ident(_) | ExprKind::FieldAccess { .. }) {
                            prelude.push_str(&format!("{pad}{vc}_dec({rc}); {rc} = {vc}_new();
"));
                        }
                        "((void)0)".to_string()
                    }
                    (Type::Vec(_), "copy") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        let vc = self.c_type(&recv_ty);
                        let vtmp = self.fresh_tmp("vcp_v");
                        let out = self.fresh_tmp("vcp_o");
                        let idx = self.fresh_tmp("vcp_i");
                        prelude.push_str(&format!(
                            "{pad}{vc} {out} = {vc}_new(); {{ {vc} {vtmp} = {rc}; for (int64_t {idx} = 0; {vtmp} && {idx} < {vtmp}->len; {idx}++) {{ {out} = {vc}_push({out}, {vtmp}->data[{idx}]); }} }}
"
                        ));
                        out
                    }
                    (Type::Vec(_), "reverse") => {
                        let vc = self.c_type(&recv_ty);
                        if matches!(receiver.kind, ExprKind::Ident(_) | ExprKind::FieldAccess { .. }) {
                            let old_v = self.fresh_tmp("vrev_old");
                            let new_v = self.fresh_tmp("vrev_new");
                            let idx = self.fresh_tmp("vrev_i");
                            prelude.push_str(&format!(
                                "{pad}{{ {vc} {old_v} = {rc}; {vc} {new_v} = {vc}_new(); for (int64_t {idx} = ({old_v} ? {old_v}->len : 0) - 1; {idx} >= 0; {idx}--) {{ {new_v} = {vc}_push({new_v}, {old_v}->data[{idx}]); }} {vc}_dec({old_v}); {rc} = {new_v}; }}
"
                            ));
                        }
                        "((void)0)".to_string()
                    }
                    (Type::Vec(elem), "index") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        let raw_needle = self.emit_expr(&args[0], f, indent, prelude);
                        let needle = self.maybe_materialize_temp(&args[0], raw_needle, indent, prelude);
                        let vt = self.c_type(&recv_ty);
                        let ec = self.c_type(elem);
                        let vtmp = self.fresh_tmp("vidx_v");
                        let ntmp = self.fresh_tmp("vidx_n");
                        let idx = self.fresh_tmp("vidx_i");
                        let res = self.fresh_tmp("vidx_r");
                        let cmp_expr = if matches!(elem.as_ref(), Type::Str) {
                            format!("nc_str_eq({vtmp}->data[{idx}], {ntmp})")
                        } else {
                            format!("({vtmp}->data[{idx}] == {ntmp})")
                        };
                        prelude.push_str(&format!(
                            "{pad}int64_t {res} = -1; {{ {vt} {vtmp} = {rc}; {ec} {ntmp} = {needle}; for (int64_t {idx} = 0; {vtmp} && {idx} < {vtmp}->len; {idx}++) {{ if ({cmp_expr}) {{ {res} = {idx}; break; }} }} }}
"
                        ));
                        res
                    }
                    (Type::Vec(elem), "count")
                        if args.len() == 1
                            && !matches!(args[0].kind, ExprKind::Closure { .. })
                            && !matches!(self.type_info.expr_types.get(&args[0].span), Some(Type::Fn { .. })) =>
                    {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        let raw_needle = self.emit_expr(&args[0], f, indent, prelude);
                        let needle = self.maybe_materialize_temp(&args[0], raw_needle, indent, prelude);
                        let vt = self.c_type(&recv_ty);
                        let ec = self.c_type(elem);
                        let vtmp = self.fresh_tmp("vcnt_v");
                        let ntmp = self.fresh_tmp("vcnt_n");
                        let idx = self.fresh_tmp("vcnt_i");
                        let res = self.fresh_tmp("vcnt_r");
                        let cmp_expr = if matches!(elem.as_ref(), Type::Str) {
                            format!("nc_str_eq({vtmp}->data[{idx}], {ntmp})")
                        } else {
                            format!("({vtmp}->data[{idx}] == {ntmp})")
                        };
                        prelude.push_str(&format!(
                            "{pad}int64_t {res} = 0; {{ {vt} {vtmp} = {rc}; {ec} {ntmp} = {needle}; for (int64_t {idx} = 0; {vtmp} && {idx} < {vtmp}->len; {idx}++) {{ if ({cmp_expr}) {{ {res}++; }} }} }}
"
                        ));
                        res
                    }
                    (Type::Vec(_), "map")
                    | (Type::Vec(_), "filter")
                    | (Type::Vec(_), "fold")
                    | (Type::Vec(_), "any")
                    | (Type::Vec(_), "all")
                    | (Type::Vec(_), "find")
                    | (Type::Vec(_), "count")
                    | (Type::Vec(_), "flat_map") => {
                        self.emit_vec_hof_method(expr, receiver, &recv_ty, &rc, method, args, f, indent, prelude)
                    }
                    (Type::Map(_, _), "is_empty") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        format!("({}_len({}) == 0)", self.c_type(&recv_ty), rc)
                    }
                    (Type::Str, "is_empty") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        format!("(nc_str_len({}) == 0)", rc)
                    }
                    (Type::Str, "starts_with" | "startswith") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        let ac = self.emit_expr(&args[0], f, indent, prelude);
                        let ac = self.maybe_materialize_temp(&args[0], ac, indent, prelude);
                        format!("nc_str_starts_with({}, {})", rc, ac)
                    }
                    (Type::Str, "ends_with" | "endswith") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        let ac = self.emit_expr(&args[0], f, indent, prelude);
                        let ac = self.maybe_materialize_temp(&args[0], ac, indent, prelude);
                        format!("nc_str_ends_with({}, {})", rc, ac)
                    }
                    (Type::Str, "contains") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        let ac = self.emit_expr(&args[0], f, indent, prelude);
                        let ac = self.maybe_materialize_temp(&args[0], ac, indent, prelude);
                        format!("nc_str_contains({}, {})", rc, ac)
                    }
                    (Type::Str, "strip" | "trim") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        format!("nc_str_trim({})", rc)
                    }
                    (Type::Str, "lstrip") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        format!("nc_str_lstrip({})", rc)
                    }
                    (Type::Str, "rstrip") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        format!("nc_str_rstrip({})", rc)
                    }
                    (Type::Str, "lower" | "to_lower") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        format!("nc_str_lower({})", rc)
                    }
                    (Type::Str, "upper" | "to_upper") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        format!("nc_str_upper({})", rc)
                    }
                    (Type::Str, "split") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        let ac = self.emit_expr(&args[0], f, indent, prelude);
                        let ac = self.maybe_materialize_temp(&args[0], ac, indent, prelude);
                        format!("nc_stdlib_str_split({}, {})", rc, ac)
                    }
                    (Type::Str, "replace") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        let a0 = self.emit_expr(&args[0], f, indent, prelude);
                        let a0 = self.maybe_materialize_temp(&args[0], a0, indent, prelude);
                        let a1 = self.emit_expr(&args[1], f, indent, prelude);
                        let a1 = self.maybe_materialize_temp(&args[1], a1, indent, prelude);
                        format!("nc_str_replace({}, {}, {})", rc, a0, a1)
                    }
                    (Type::Str, "join") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        let ac = self.emit_expr(&args[0], f, indent, prelude);
                        let ac = self.maybe_materialize_temp(&args[0], ac, indent, prelude);
                        format!("nc_stdlib_str_join({}, {})", ac, rc)
                    }
                    (Type::Str, "find") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        let ac = self.emit_expr(&args[0], f, indent, prelude);
                        let ac = self.maybe_materialize_temp(&args[0], ac, indent, prelude);
                        format!("nc_str_find({}, {})", rc, ac)
                    }
                    (Type::Str, "count") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        let ac = self.emit_expr(&args[0], f, indent, prelude);
                        let ac = self.maybe_materialize_temp(&args[0], ac, indent, prelude);
                        format!("nc_str_count({}, {})", rc, ac)
                    }
                    (Type::Str, "isdigit") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        format!("nc_str_isdigit({})", rc)
                    }
                    (Type::Str, "isalpha") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        format!("nc_str_isalpha({})", rc)
                    }
                    (Type::Str, "isalnum") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        format!("nc_str_isalnum({})", rc)
                    }
                    (Type::Str, "isspace") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        format!("nc_str_isspace({})", rc)
                    }
                    (Type::Str, "capitalize") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        format!("nc_str_capitalize({})", rc)
                    }
                    (Type::Str, "title") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        format!("nc_str_title({})", rc)
                    }
                    (Type::Str, "removeprefix") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        let ac = self.emit_expr(&args[0], f, indent, prelude);
                        let ac = self.maybe_materialize_temp(&args[0], ac, indent, prelude);
                        format!("nc_str_removeprefix({}, {})", rc, ac)
                    }
                    (Type::Str, "swapcase") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        format!("nc_str_swapcase({})", rc)
                    }
                    (Type::Str, "islower") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        format!("nc_str_islower({})", rc)
                    }
                    (Type::Str, "isupper") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        format!("nc_str_isupper({})", rc)
                    }
                    (Type::Str, "istitle") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        format!("nc_str_istitle({})", rc)
                    }
                    (Type::Str, "isnumeric") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        format!("nc_str_isdigit({})", rc)
                    }
                    (Type::Str, "isascii") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        format!("nc_str_isascii({})", rc)
                    }
                    (Type::Str, "zfill") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        let ac = self.emit_expr(&args[0], f, indent, prelude);
                        format!("nc_str_zfill({}, {})", rc, ac)
                    }
                    (Type::Str, "ljust") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        let ac = self.emit_expr(&args[0], f, indent, prelude);
                        format!("nc_str_ljust({}, {})", rc, ac)
                    }
                    (Type::Str, "rjust") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        let ac = self.emit_expr(&args[0], f, indent, prelude);
                        format!("nc_str_rjust({}, {})", rc, ac)
                    }
                    (Type::Str, "center") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        let ac = self.emit_expr(&args[0], f, indent, prelude);
                        format!("nc_str_center({}, {})", rc, ac)
                    }
                    (Type::Str, "rfind") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        let ac = self.emit_expr(&args[0], f, indent, prelude);
                        let ac = self.maybe_materialize_temp(&args[0], ac, indent, prelude);
                        format!("nc_str_rfind({}, {})", rc, ac)
                    }
                    (Type::Str, "splitlines") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        let out = self.fresh_tmp("spl_o");
                        let s_v = self.fresh_tmp("spl_s");
                        let len_v = self.fresh_tmp("spl_n");
                        let i_v = self.fresh_tmp("spl_i");
                        let st_v = self.fresh_tmp("spl_st");
                        let seg = self.fresh_tmp("spl_seg");
                        let buf = self.fresh_tmp("spl_buf");
                        let clen = self.fresh_tmp("spl_cl");
                        prelude.push_str(&format!(
                            "{pad}nc_vec_str {out} = nc_vec_str_new(); {{ nc_str {s_v} = {rc}; size_t {len_v} = {s_v} ? nc_str_len_fast({s_v}) : 0u; size_t {i_v} = 0u; while ({i_v} < {len_v}) {{ size_t {st_v} = {i_v}; while ({i_v} < {len_v} && {s_v}[{i_v}] != '\\n' && {s_v}[{i_v}] != '\\r') {{ {i_v}++; }} size_t {clen} = {i_v} - {st_v}; char* {buf} = (char*)malloc({clen} + 1u); if (!{buf}) nc_oom(); if ({clen} > 0u) memcpy({buf}, {s_v} + {st_v}, {clen}); {buf}[{clen}] = '\\0'; nc_str {seg} = nc_str_own({buf}); {out} = nc_vec_str_push({out}, {seg}); nc_str_dec({seg}); if ({i_v} < {len_v}) {{ if ({s_v}[{i_v}] == '\\r' && {i_v} + 1u < {len_v} && {s_v}[{i_v} + 1u] == '\\n') {i_v} += 2u; else {i_v} += 1u; }} }} }}\n"
                        ));
                        out
                    }
                    (Type::Str, "removesuffix") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        let ac = self.emit_expr(&args[0], f, indent, prelude);
                        let ac = self.maybe_materialize_temp(&args[0], ac, indent, prelude);
                        format!("nc_str_removesuffix({}, {})", rc, ac)
                    }

                    (Type::Vec(_), "get") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        let idx_c = self.emit_expr(&args[0], f, indent, prelude);
                        format!("{}_get({}, {})", self.c_type(&recv_ty), rc, idx_c)
                    }
                    (Type::Vec(elem), "pop") if args.len() == 1 => {
                        let vc = self.c_type(&recv_ty);
                        let ec = self.c_type(elem);
                        let opt_c = self.c_type(&Type::Opt(elem.clone()));
                        let idx_c = self.emit_expr(&args[0], f, indent, prelude);
                        let old_v = self.fresh_tmp("vpopi_old");
                        let new_v = self.fresh_tmp("vpopi_new");
                        let pos = self.fresh_tmp("vpopi_p");
                        let loop_i = self.fresh_tmp("vpopi_i");
                        let res = self.fresh_tmp("vpopi_r");
                        let inc_e = if self.is_managed_ty(elem) {
                            format!("{ec}_inc({old_v}->data[{pos}])")
                        } else {
                            format!("{old_v}->data[{pos}]")
                        };
                        let writeback = if matches!(receiver.kind, ExprKind::Ident(_) | ExprKind::FieldAccess { .. }) {
                            format!("{vc}_dec({old_v}); {rc} = {new_v}; ")
                        } else {
                            format!("{vc}_dec({new_v}); ")
                        };
                        prelude.push_str(&format!(
                            "{pad}{opt_c} {res} = {opt_c}_none(); {{ {vc} {old_v} = {rc}; int64_t {pos} = {idx_c}; if ({old_v}) {{ if ({pos} < 0) {pos} += {old_v}->len; if ({pos} >= 0 && {pos} < {old_v}->len) {{ {res} = {opt_c}_some({inc_e}); {vc} {new_v} = {vc}_new(); for (int64_t {loop_i} = 0; {loop_i} < {old_v}->len; {loop_i}++) {{ if ({loop_i} != {pos}) {{ {new_v} = {vc}_push({new_v}, {old_v}->data[{loop_i}]); }} }} {writeback}}} }} }}
"
                        ));
                        res
                    }
                    (Type::Vec(_), "pop") => {
                        format!("{}_pop(&{})", self.c_type(&recv_ty), rc)
                    }
                    (Type::Vec(elem), "contains") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        let raw_needle = self.emit_expr(&args[0], f, indent, prelude);
                        let needle = self.maybe_materialize_temp(&args[0], raw_needle, indent, prelude);
                        let vt = self.c_type(&recv_ty);
                        let ec = self.c_type(elem);
                        let vtmp = self.fresh_tmp("vc_v");
                        let ntmp = self.fresh_tmp("vc_n");
                        let idx = self.fresh_tmp("vc_i");
                        let res = self.fresh_tmp("vc_ok");
                        let cmp_expr = if matches!(elem.as_ref(), Type::Str) {
                            format!("nc_str_eq({vtmp}->data[{idx}], {ntmp})")
                        } else {
                            format!("({vtmp}->data[{idx}] == {ntmp})")
                        };
                        prelude.push_str(&format!(
                            "{pad}bool {res} = false; {{ {vt} {vtmp} = {rc}; {ec} {ntmp} = {needle}; for (int64_t {idx} = 0; {vtmp} && {idx} < {vtmp}->len; {idx}++) {{ if ({cmp_expr}) {{ {res} = true; break; }} }} }}\n"
                        ));
                        res
                    }
                    (Type::Map(_, _), "len") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        format!("{}_len({})", self.c_type(&recv_ty), rc)
                    }
                    (Type::Map(_k_ty, v_ty), "get") if args.len() == 2 => {
                        let mc = self.c_type(&recv_ty);
                        let vc = self.c_type(v_ty);
                        let opt_c = self.c_type(&Type::Opt(v_ty.clone()));
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        let raw_kc = self.emit_expr(&args[0], f, indent, prelude);
                        let kc = self.maybe_materialize_temp(&args[0], raw_kc, indent, prelude);
                        let raw_dc = self.emit_expr(&args[1], f, indent, prelude);
                        let dc = self.maybe_materialize_temp(&args[1], raw_dc, indent, prelude);
                        let otmp = self.fresh_tmp("mget2_o");
                        let rtmp = self.fresh_tmp("mget2_r");
                        let inc_stmt = if self.is_managed_ty(v_ty) {
                            format!("{vc}_inc({rtmp}); ")
                        } else {
                            String::new()
                        };
                        prelude.push_str(&format!(
                            "{pad}{opt_c} {otmp} = {mc}_get({rc}, {kc}); {vc} {rtmp} = {otmp}.is_some ? {otmp}.value : ({dc}); {inc_stmt}
"
                        ));
                        rtmp
                    }
                    (Type::Map(k_ty, v_ty), "copy") => {
                        let mc = self.c_type(&recv_ty);
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        let mtmp = self.fresh_tmp("mcp_m");
                        let out = self.fresh_tmp("mcp_o");
                        let idx = self.fresh_tmp("mcp_i");
                        let is_i64_flat = !self.type_graph.is_deep(&recv_ty)
                            && matches!((k_ty.as_ref(), v_ty.as_ref()), (Type::I64, Type::I64));
                        let (k_expr, v_expr) = if is_i64_flat {
                            (
                                format!("{mtmp}->slots[{mtmp}->order[{idx}]].key"),
                                format!("{mtmp}->slots[{mtmp}->order[{idx}]].val"),
                            )
                        } else {
                            (
                                format!("{mtmp}->entries[{idx}].key"),
                                format!("{mtmp}->entries[{idx}].val"),
                            )
                        };
                        prelude.push_str(&format!(
                            "{pad}{mc} {out} = {mc}_new(); {{ {mc} {mtmp} = {rc}; for (int64_t {idx} = 0; {mtmp} && {idx} < {mtmp}->len; {idx}++) {{ {out} = {mc}_set({out}, {k_expr}, {v_expr}); }} }}
"
                        ));
                        out
                    }
                    (Type::Map(k_ty, v_ty), "keys") => {
                        let mc = self.c_type(&recv_ty);
                        let kvec_ty = Type::Vec(k_ty.clone());
                        let kvc = self.c_type(&kvec_ty);
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        let mtmp = self.fresh_tmp("mkeys_m");
                        let out = self.fresh_tmp("mkeys_o");
                        let idx = self.fresh_tmp("mkeys_i");
                        let is_i64_flat = !self.type_graph.is_deep(&recv_ty)
                            && matches!((k_ty.as_ref(), v_ty.as_ref()), (Type::I64, Type::I64));
                        let k_expr = if is_i64_flat {
                            format!("{mtmp}->slots[{mtmp}->order[{idx}]].key")
                        } else {
                            format!("{mtmp}->entries[{idx}].key")
                        };
                        prelude.push_str(&format!(
                            "{pad}{kvc} {out} = {kvc}_new(); {{ {mc} {mtmp} = {rc}; for (int64_t {idx} = 0; {mtmp} && {idx} < {mtmp}->len; {idx}++) {{ {out} = {kvc}_push({out}, {k_expr}); }} }}
"
                        ));
                        out
                    }
                    (Type::Map(k_ty, v_ty), "values") => {
                        let mc = self.c_type(&recv_ty);
                        let vvec_ty = Type::Vec(v_ty.clone());
                        let vvc = self.c_type(&vvec_ty);
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        let mtmp = self.fresh_tmp("mvals_m");
                        let out = self.fresh_tmp("mvals_o");
                        let idx = self.fresh_tmp("mvals_i");
                        let is_i64_flat = !self.type_graph.is_deep(&recv_ty)
                            && matches!((k_ty.as_ref(), v_ty.as_ref()), (Type::I64, Type::I64));
                        let v_expr = if is_i64_flat {
                            format!("{mtmp}->slots[{mtmp}->order[{idx}]].val")
                        } else {
                            format!("{mtmp}->entries[{idx}].val")
                        };
                        prelude.push_str(&format!(
                            "{pad}{vvc} {out} = {vvc}_new(); {{ {mc} {mtmp} = {rc}; for (int64_t {idx} = 0; {mtmp} && {idx} < {mtmp}->len; {idx}++) {{ {out} = {vvc}_push({out}, {v_expr}); }} }}
"
                        ));
                        out
                    }
                    (Type::Map(_, v_ty), "pop") if args.len() == 2 => {
                        let mc = self.c_type(&recv_ty);
                        let vc = self.c_type(v_ty);
                        let opt_c = self.c_type(&Type::Opt(v_ty.clone()));
                        let raw_kc = self.emit_expr(&args[0], f, indent, prelude);
                        let kc = self.maybe_materialize_temp(&args[0], raw_kc, indent, prelude);
                        let raw_dc = self.emit_expr(&args[1], f, indent, prelude);
                        let dc = self.maybe_materialize_temp(&args[1], raw_dc, indent, prelude);
                        let otmp = self.fresh_tmp("mpop2_o");
                        let rtmp = self.fresh_tmp("mpop2_r");
                        let inc_default = if self.is_managed_ty(v_ty) {
                            format!("{vc}_inc({rtmp}); ")
                        } else {
                            String::new()
                        };
                        prelude.push_str(&format!(
                            "{pad}{opt_c} {otmp} = {mc}_remove(&{rc}, {kc}); {vc} {rtmp}; if ({otmp}.is_some) {{ {rtmp} = {otmp}.value; }} else {{ {rtmp} = {dc}; {inc_default}}}
"
                        ));
                        rtmp
                    }
                    (Type::Map(_, _), "pop") => {
                        let kc = self.emit_expr(&args[0], f, indent, prelude);
                        let kc = self.maybe_materialize_temp(&args[0], kc, indent, prelude);
                        format!("{}_remove(&{}, {})", self.c_type(&recv_ty), rc, kc)
                    }
                    (Type::Map(k_ty, v_ty), "update") => {
                        let mc = self.c_type(&recv_ty);
                        let raw_o = self.emit_expr(&args[0], f, indent, prelude);
                        let oc = self.maybe_materialize_temp(&args[0], raw_o, indent, prelude);
                        let rtmp = self.fresh_tmp("mupd_r");
                        let otmp = self.fresh_tmp("mupd_o");
                        let idx = self.fresh_tmp("mupd_i");
                        let is_i64_flat = !self.type_graph.is_deep(&recv_ty)
                            && matches!((k_ty.as_ref(), v_ty.as_ref()), (Type::I64, Type::I64));
                        let (k_expr, v_expr) = if is_i64_flat {
                            (
                                format!("{otmp}->slots[{otmp}->order[{idx}]].key"),
                                format!("{otmp}->slots[{otmp}->order[{idx}]].val"),
                            )
                        } else {
                            (
                                format!("{otmp}->entries[{idx}].key"),
                                format!("{otmp}->entries[{idx}].val"),
                            )
                        };
                        let writeback = if matches!(receiver.kind, ExprKind::Ident(_) | ExprKind::FieldAccess { .. }) {
                            format!("{rc} = {rtmp};")
                        } else {
                            format!("(void){rtmp};")
                        };
                        prelude.push_str(&format!(
                            "{pad}{{ {mc} {rtmp} = {rc}; {mc} {otmp} = {oc}; if ({rtmp} != {otmp}) {{ for (int64_t {idx} = 0; {otmp} && {idx} < {otmp}->len; {idx}++) {{ {rtmp} = {mc}_set({rtmp}, {k_expr}, {v_expr}); }} }} {writeback} }}
"
                        ));
                        "((void)0)".to_string()
                    }
                    (Type::Map(_, _), "clear") => {
                        let mc = self.c_type(&recv_ty);
                        if matches!(receiver.kind, ExprKind::Ident(_) | ExprKind::FieldAccess { .. }) {
                            prelude.push_str(&format!("{pad}{mc}_dec({rc}); {rc} = {mc}_new();
"));
                        }
                        "((void)0)".to_string()
                    }
                    (Type::Map(_, v_ty), "setdefault") => {
                        let mc = self.c_type(&recv_ty);
                        let vc = self.c_type(v_ty);
                        let opt_c = self.c_type(&Type::Opt(v_ty.clone()));
                        let raw_kc = self.emit_expr(&args[0], f, indent, prelude);
                        let kc = self.maybe_materialize_temp(&args[0], raw_kc, indent, prelude);
                        let raw_dc = self.emit_expr(&args[1], f, indent, prelude);
                        let dc = self.maybe_materialize_temp(&args[1], raw_dc, indent, prelude);
                        let otmp = self.fresh_tmp("msd_o");
                        let rtmp = self.fresh_tmp("msd_r");
                        let inc_stmt = if self.is_managed_ty(v_ty) {
                            format!("{vc}_inc({rtmp}); ")
                        } else {
                            String::new()
                        };
                        let set_stmt = if matches!(receiver.kind, ExprKind::Ident(_) | ExprKind::FieldAccess { .. }) {
                            format!("{rc} = {mc}_set({rc}, {kc}, {dc}); ")
                        } else {
                            format!("(void){mc}_set({rc}, {kc}, {dc}); ")
                        };
                        prelude.push_str(&format!(
                            "{pad}{opt_c} {otmp} = {mc}_get({rc}, {kc}); {vc} {rtmp}; if ({otmp}.is_some) {{ {rtmp} = {otmp}.value; {inc_stmt}}} else {{ {set_stmt}{rtmp} = {dc}; {inc_stmt}}}
"
                        ));
                        rtmp
                    }
                    (Type::Map(k_ty, v_ty), "get") => {
                        let mc = self.c_type(&recv_ty);
                        let rc_orig = rc.clone();
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        let rc_was_mat = rc != rc_orig;
                        if matches!(k_ty.as_ref(), Type::Str) {
                            let eph_key = if let ExprKind::Ident(kname) = &args[0].kind {
                                self.lookup_stack_key(kname)
                            } else {
                                None
                            };
                            if let Some((kb, kl, kh, kh_set, kslot, kmap)) = eph_key {
                                let rc_lval = if matches!(receiver.kind, ExprKind::Ident(_))
                                    || rc_was_mat
                                {
                                    rc
                                } else {
                                    let mtmp = self.fresh_tmp("mapr");
                                    prelude.push_str(&format!("{pad}{mc} {mtmp} = {rc};\n"));
                                    mtmp
                                };
                                let opt_c = self.c_type(&Type::Opt(v_ty.clone()));
                                let rtmp = self.fresh_tmp("mget");
                                prelude.push_str(&format!(
                                    "{pad}{opt_c} {rtmp} = {mc}_get_h_slot({rc_lval}, {kb}, {kl}, &{kh}, &{kslot});\n{pad}{kh_set} = 1;\n{pad}{kmap} = (void*)({rc_lval});\n"
                                ));
                                return rtmp;
                            }
                            if let Some((lit_first, lit, i64_expr)) =
                                Self::match_stack_key_pattern(&args[0])
                            {
                                let rc_lval = if matches!(receiver.kind, ExprKind::Ident(_))
                                    || rc_was_mat
                                {
                                    rc
                                } else {
                                    let mtmp = self.fresh_tmp("mapr");
                                    prelude.push_str(&format!("{pad}{mc} {mtmp} = {rc};\n"));
                                    mtmp
                                };
                                let (kb, kl) = self.emit_stack_key_buf(
                                    lit_first,
                                    lit,
                                    i64_expr,
                                    "get",
                                    f,
                                    indent,
                                    prelude,
                                );
                                return format!("{mc}_get_len({rc_lval}, {kb}, {kl})");
                            }
                        }
                        let kc = self.emit_expr(&args[0], f, indent, prelude);
                        // Borrow key when already a live local `Ident` (lookup never retains it).
                        let kc = if matches!(&args[0].kind, ExprKind::Ident(_)) {
                            kc
                        } else {
                            self.maybe_materialize_temp(&args[0], kc, indent, prelude)
                        };
                        if let (
                            Some((hm, hk, sh, shv, ss)),
                            ExprKind::Ident(rn),
                            ExprKind::Ident(kn),
                        ) = (&self.active_map_slot_hint, &receiver.kind, &args[0].kind)
                        {
                            if rn == hm && kn == hk {
                                return format!("{mc}_get_slot({rc}, {kc}, &{sh}, &{shv}, &{ss})");
                            }
                        }
                        format!("{}_get({}, {})", mc, rc, kc)
                    }
                    (Type::Map(k_ty, _), "has" | "contains") => {
                        let mc = self.c_type(&recv_ty);
                        let rc_orig = rc.clone();
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        let rc_was_mat = rc != rc_orig;
                        if matches!(k_ty.as_ref(), Type::Str) {
                            let eph_key = if let ExprKind::Ident(kname) = &args[0].kind {
                                self.lookup_stack_key(kname)
                            } else {
                                None
                            };
                            if let Some((kb, kl, _, _, _, _)) = eph_key {
                                let rc_lval = if matches!(receiver.kind, ExprKind::Ident(_))
                                    || rc_was_mat
                                {
                                    rc
                                } else {
                                    let mtmp = self.fresh_tmp("mapr");
                                    prelude.push_str(&format!("{pad}{mc} {mtmp} = {rc};\n"));
                                    mtmp
                                };
                                return format!("{mc}_has_len({rc_lval}, {kb}, {kl})");
                            }
                            if let Some((lit_first, lit, i64_expr)) =
                                Self::match_stack_key_pattern(&args[0])
                            {
                                let rc_lval = if matches!(receiver.kind, ExprKind::Ident(_))
                                    || rc_was_mat
                                {
                                    rc
                                } else {
                                    let mtmp = self.fresh_tmp("mapr");
                                    prelude.push_str(&format!("{pad}{mc} {mtmp} = {rc};\n"));
                                    mtmp
                                };
                                let (kb, kl) = self.emit_stack_key_buf(
                                    lit_first,
                                    lit,
                                    i64_expr,
                                    "has",
                                    f,
                                    indent,
                                    prelude,
                                );
                                return format!("{mc}_has_len({rc_lval}, {kb}, {kl})");
                            }
                        }
                        let kc = self.emit_expr(&args[0], f, indent, prelude);
                        // Borrow key when already a live local `Ident` (lookup never retains it).
                        let kc = if matches!(&args[0].kind, ExprKind::Ident(_)) {
                            kc
                        } else {
                            self.maybe_materialize_temp(&args[0], kc, indent, prelude)
                        };
                        format!("{}_has({}, {})", mc, rc, kc)
                    }
                    (Type::Map(_, _), "remove") => {
                        let kc = self.emit_expr(&args[0], f, indent, prelude);
                        let kc = self.maybe_materialize_temp(&args[0], kc, indent, prelude);
                        format!("{}_remove(&{}, {})", self.c_type(&recv_ty), rc, kc)
                    }
                    (Type::Map(k_ty, _), "set") => {
                        let mc = self.c_type(&recv_ty);
                        if matches!(k_ty.as_ref(), Type::Str) {
                            let eph_key = if let ExprKind::Ident(kname) = &args[0].kind {
                                self.lookup_stack_key(kname)
                            } else {
                                None
                            };
                            if let Some((kb, kl, kh, kh_set, kslot, kmap)) = eph_key {
                                let vc = self.emit_expr(&args[1], f, indent, prelude);
                                let v_dec = self
                                    .type_info
                                    .expr_types
                                    .get(&args[1].span)
                                    .cloned()
                                    .filter(|t| {
                                        (t.is_rc() || *t == Type::Str)
                                            && !self.borrows(&args[1].kind)
                                            && !self.is_immortal_str_expr(&args[1].kind)
                                    })
                                    .map(|t| (self.fresh_tmp("mval"), self.c_type(&t)));
                                let v_arg = if let Some((ref tmp, ref ct)) = v_dec {
                                    prelude.push_str(&format!("{}{} {} = {};\n", pad, ct, tmp, vc));
                                    tmp.clone()
                                } else {
                                    vc
                                };
                                let rtmp = self.fresh_tmp("mset");
                                prelude.push_str(&format!("{pad}{mc} {rtmp} = {rc};\n"));
                                prelude.push_str(&format!(
                                    "{pad}if ({kh_set} && {kmap} == (void*)({rtmp})) {{ {rtmp} = {mc}_set_stack_h_slot({rtmp}, {kb}, {kl}, {kh}, {kslot}, {v_arg}); if ({kslot} < 0) {{ {kslot} = -1; {kmap} = NULL; }} }} else if ({kh_set}) {{ {rtmp} = {mc}_set_stack_h({rtmp}, {kb}, {kl}, {kh}, {v_arg}); }} else {{ {rtmp} = {mc}_set_stack({rtmp}, {kb}, {kl}, {v_arg}); }}\n"
                                ));
                                if let Some((tmp, ct)) = v_dec {
                                    prelude.push_str(&format!("{}{}_dec({});\n", pad, ct, tmp));
                                }
                                return rtmp;
                            }
                            if let Some((lit_first, lit, i64_expr)) =
                                Self::match_stack_key_pattern(&args[0])
                            {
                                let (kb, kl) = self.emit_stack_key_buf(
                                    lit_first,
                                    lit,
                                    i64_expr,
                                    "set",
                                    f,
                                    indent,
                                    prelude,
                                );
                                let vc = self.emit_expr(&args[1], f, indent, prelude);
                                let v_dec = self
                                    .type_info
                                    .expr_types
                                    .get(&args[1].span)
                                    .cloned()
                                    .filter(|t| {
                                        (t.is_rc() || *t == Type::Str)
                                            && !self.borrows(&args[1].kind)
                                            && !self.is_immortal_str_expr(&args[1].kind)
                                    })
                                    .map(|t| (self.fresh_tmp("mval"), self.c_type(&t)));
                                let v_arg = if let Some((ref tmp, ref ct)) = v_dec {
                                    prelude.push_str(&format!("{}{} {} = {};\n", pad, ct, tmp, vc));
                                    tmp.clone()
                                } else {
                                    vc
                                };
                                let rtmp = self.fresh_tmp("mset");
                                prelude.push_str(&format!("{pad}{mc} {rtmp} = {rc};\n"));
                                prelude.push_str(&format!(
                                    "{pad}{rtmp} = {mc}_set_stack({rtmp}, {kb}, {kl}, {v_arg});\n"
                                ));
                                if let Some((tmp, ct)) = v_dec {
                                    prelude.push_str(&format!("{}{}_dec({});\n", pad, ct, tmp));
                                }
                                return rtmp;
                            }
                        }
                        let kc = self.emit_expr(&args[0], f, indent, prelude);
                        let vc = self.emit_expr(&args[1], f, indent, prelude);
                        let k_dec = self
                            .type_info
                            .expr_types
                            .get(&args[0].span)
                            .cloned()
                            .filter(|t| {
                                (t.is_rc() || *t == Type::Str)
                                    && !self.borrows(&args[0].kind)
                                    && !self.is_immortal_str_expr(&args[0].kind)
                            })
                            .map(|t| (self.fresh_tmp("mkey"), self.c_type(&t)));
                        let v_dec = self
                            .type_info
                            .expr_types
                            .get(&args[1].span)
                            .cloned()
                            .filter(|t| {
                                (t.is_rc() || *t == Type::Str)
                                    && !self.borrows(&args[1].kind)
                                    && !self.is_immortal_str_expr(&args[1].kind)
                            })
                            .map(|t| (self.fresh_tmp("mval"), self.c_type(&t)));
                        if k_dec.is_some() || v_dec.is_some() {
                            let k_arg = if let Some((ref tmp, ref ct)) = k_dec {
                                prelude.push_str(&format!("{}{} {} = {};\n", pad, ct, tmp, kc));
                                tmp.clone()
                            } else {
                                kc
                            };
                            let v_arg = if let Some((ref tmp, ref ct)) = v_dec {
                                prelude.push_str(&format!("{}{} {} = {};\n", pad, ct, tmp, vc));
                                tmp.clone()
                            } else {
                                vc
                            };
                            let rtmp = self.fresh_tmp("mset");
                            prelude.push_str(&format!(
                                "{}{} {} = {}_set({}, {}, {});\n",
                                pad, mc, rtmp, mc, rc, k_arg, v_arg
                            ));
                            if let Some((tmp, ct)) = k_dec {
                                prelude.push_str(&format!("{}{}_dec({});\n", pad, ct, tmp));
                            }
                            if let Some((tmp, ct)) = v_dec {
                                prelude.push_str(&format!("{}{}_dec({});\n", pad, ct, tmp));
                            }
                            rtmp
                        } else {
                            format!("{}_set({}, {}, {})", mc, rc, kc, vc)
                        }
                    }
                    (Type::Vec(_), "extend") => {
                        let vc = self.c_type(&recv_ty);
                        let raw_o = self.emit_expr(&args[0], f, indent, prelude);
                        let oc = self.maybe_materialize_temp(&args[0], raw_o, indent, prelude);
                        let otmp = self.fresh_tmp("ext_o");
                        let rtmp = self.fresh_tmp("ext_r");
                        // Self-extension must visit only the original elements.
                        let count = self.fresh_tmp("ext_count");
                        let idx = self.fresh_tmp("ext_i");
                        let writeback = if matches!(receiver.kind, ExprKind::Ident(_) | ExprKind::FieldAccess { .. }) {
                            format!("{rc} = {rtmp};")
                        } else {
                            format!("(void){rtmp};")
                        };
                        prelude.push_str(&format!(
                            "{pad}{{ {vc} {rtmp} = {rc}; {vc} {otmp} = {oc}; const int64_t {count} = {otmp} ? {otmp}->len : 0; for (int64_t {idx} = 0; {idx} < {count}; {idx}++) {{ {rtmp} = {vc}_push({rtmp}, {otmp}->data[{idx}]); }} {writeback} }}\n"
                        ));
                        "((void)0)".to_string()
                    }
                    (Type::Vec(_), "push" | "append") => {
                        let vc = self.c_type(&recv_ty);
                        let arg_c = self.emit_expr(&args[0], f, indent, prelude);
                        let a_dec = self
                            .type_info
                            .expr_types
                            .get(&args[0].span)
                            .cloned()
                            .filter(|t| {
                                (t.is_rc() || *t == Type::Str)
                                    && !self.borrows(&args[0].kind)
                                    && !self.is_immortal_str_expr(&args[0].kind)
                            })
                            .map(|t| (self.fresh_tmp("varg"), self.c_type(&t)));
                        if let Some((tmp, ct)) = a_dec {
                            let rtmp = self.fresh_tmp("vpush");
                            prelude.push_str(&format!("{}{} {} = {};\n", pad, ct, tmp, arg_c));
                            prelude.push_str(&format!(
                                "{}{} {} = {}_push({}, {});\n",
                                pad, vc, rtmp, vc, rc, tmp
                            ));
                            prelude.push_str(&format!("{}{}_dec({});\n", pad, ct, tmp));
                            rtmp
                        } else {
                            format!("{}_push({}, {})", vc, rc, arg_c)
                        }
                    }
                    (Type::Opt(_), "is_some") | (Type::Opt(_), "is_none") => {
                        let neg = if method == "is_none" { "!" } else { "" };
                        if self.is_managed_ty(&recv_ty) && !self.borrows(&receiver.kind) {
                            let recv_c = self.c_type(&recv_ty);
                            let ttmp = self.fresh_tmp("opt_chk");
                            let rtmp = self.fresh_tmp("opt_b");
                            prelude.push_str(&format!("{pad}{recv_c} {ttmp} = {rc};\n"));
                            prelude.push_str(&format!("{pad}bool {rtmp} = {neg}{ttmp}.is_some;\n"));
                            prelude.push_str(&format!("{pad}{recv_c}_dec({ttmp});\n"));
                            rtmp
                        } else {
                            format!("({neg}({}).is_some)", rc)
                        }
                    }
                    (Type::Res(_, _), "is_ok") | (Type::Res(_, _), "is_err") => {
                        let neg = if method == "is_err" { "!" } else { "" };
                        if self.is_managed_ty(&recv_ty) && !self.borrows(&receiver.kind) {
                            let recv_c = self.c_type(&recv_ty);
                            let ttmp = self.fresh_tmp("res_chk");
                            let rtmp = self.fresh_tmp("res_b");
                            prelude.push_str(&format!("{pad}{recv_c} {ttmp} = {rc};\n"));
                            prelude.push_str(&format!("{pad}bool {rtmp} = {neg}{ttmp}.is_ok;\n"));
                            prelude.push_str(&format!("{pad}{recv_c}_dec({ttmp});\n"));
                            rtmp
                        } else {
                            format!("({neg}({}).is_ok)", rc)
                        }
                    }
                    (Type::Opt(elem), "unwrap_or") => {
                        let recv_c = self.c_type(&recv_ty);
                        let elem_c = self.c_type(elem);
                        let recv_managed = self.is_managed_ty(&recv_ty);
                        let elem_managed = self.is_managed_ty(elem);
                        let is_borrowed_container_get = matches!(
                            &receiver.kind,
                            ExprKind::MethodCall { method: m, .. }
                                if matches!(m.as_str(), "get" | "first" | "last")
                        );
                        let recv_owned = recv_managed
                            && !self.borrows(&receiver.kind)
                            && !is_borrowed_container_get;
                        let ttmp = self.fresh_tmp("opt_uwo");
                        let rtmp = self.fresh_tmp("opt_val");
                        prelude.push_str(&format!("{pad}{recv_c} {ttmp} = {rc};\n"));
                        prelude.push_str(&format!("{pad}{elem_c} {rtmp};\n"));
                        let borrowed_str_uwo = self.is_borrowed_str_uwo(&expr.kind).is_some();
                        let ok_val = if elem_managed && !borrowed_str_uwo {
                            format!("{elem_c}_inc({ttmp}.value)")
                        } else {
                            format!("{ttmp}.value")
                        };
                        prelude.push_str(&format!("{pad}if ({ttmp}.is_some) {{\n{pad}    {rtmp} = {ok_val};\n{pad}}} else {{\n"));
                        let mut def_prelude = String::new();
                        self.temp_drops.push(Vec::new());
                        let mut def_c = self.emit_expr(&args[0], f, indent + 1, &mut def_prelude);
                        let else_drops = self.temp_drops.pop().unwrap_or_default();
                        if elem_managed && !borrowed_str_uwo && self.borrows(&args[0].kind) {
                            def_c = format!("{elem_c}_inc({def_c})");
                        }
                        prelude.push_str(&def_prelude);
                        prelude.push_str(&format!("{pad}    {rtmp} = {def_c};\n"));
                        for (dtmp, dct) in else_drops.into_iter().rev() {
                            prelude.push_str(&format!("{pad}    {dct}_dec({dtmp});\n"));
                        }
                        prelude.push_str(&format!("{pad}}}\n"));
                        if recv_owned {
                            prelude.push_str(&format!("{pad}{recv_c}_dec({ttmp});\n"));
                        }
                        rtmp
                    }
                    (Type::Res(ok_ty, _), "unwrap_or") => {
                        let recv_c = self.c_type(&recv_ty);
                        let ok_c = self.c_type(ok_ty);
                        let recv_managed = self.is_managed_ty(&recv_ty);
                        let ok_managed = self.is_managed_ty(ok_ty);
                        let is_borrowed_container_get = matches!(
                            &receiver.kind,
                            ExprKind::MethodCall { method: m, .. }
                                if matches!(m.as_str(), "get" | "first" | "last")
                        );
                        let recv_owned = recv_managed
                            && !self.borrows(&receiver.kind)
                            && !is_borrowed_container_get;
                        let ttmp = self.fresh_tmp("res_uwo");
                        let rtmp = self.fresh_tmp("res_val");
                        prelude.push_str(&format!("{pad}{recv_c} {ttmp} = {rc};\n"));
                        prelude.push_str(&format!("{pad}{ok_c} {rtmp};\n"));
                        let ok_val = if ok_managed {
                            format!("{ok_c}_inc({ttmp}.data.ok)")
                        } else {
                            format!("{ttmp}.data.ok")
                        };
                        prelude.push_str(&format!("{pad}if ({ttmp}.is_ok) {{\n{pad}    {rtmp} = {ok_val};\n{pad}}} else {{\n"));
                        let mut def_prelude = String::new();
                        self.temp_drops.push(Vec::new());
                        let mut def_c = self.emit_expr(&args[0], f, indent + 1, &mut def_prelude);
                        let else_drops = self.temp_drops.pop().unwrap_or_default();
                        if ok_managed && self.borrows(&args[0].kind) {
                            def_c = format!("{ok_c}_inc({def_c})");
                        }
                        prelude.push_str(&def_prelude);
                        prelude.push_str(&format!("{pad}    {rtmp} = {def_c};\n"));
                        for (dtmp, dct) in else_drops.into_iter().rev() {
                            prelude.push_str(&format!("{pad}    {dct}_dec({dtmp});\n"));
                        }
                        prelude.push_str(&format!("{pad}}}\n"));
                        if recv_owned {
                            prelude.push_str(&format!("{pad}{recv_c}_dec({ttmp});\n"));
                        }
                        rtmp
                    }
                    (Type::Opt(elem), "map") => {
                        let out_ty = self
                            .type_info
                            .expr_types
                            .get(&expr.span)
                            .cloned()
                            .unwrap_or_else(|| recv_ty.clone());
                        let out_elem_ty = match &out_ty {
                            Type::Opt(u) => (**u).clone(),
                            _ => (**elem).clone(),
                        };
                        let recv_c = self.c_type(&recv_ty);
                        let out_c = self.c_type(&out_ty);
                        let out_elem_c = self.c_type(&out_elem_ty);
                        let recv_managed = self.is_managed_ty(&recv_ty);
                        let is_borrowed_container_get = matches!(
                            &receiver.kind,
                            ExprKind::MethodCall { method: m, .. }
                                if matches!(m.as_str(), "get" | "first" | "last")
                        );
                        let recv_owned = recv_managed
                            && !self.borrows(&receiver.kind)
                            && !is_borrowed_container_get;
                        let fn_arg = &args[0];
                        let fn_ty = self
                            .type_info
                            .expr_types
                            .get(&fn_arg.span)
                            .cloned()
                            .unwrap_or_else(|| Type::Fn(vec![(**elem).clone()], Box::new(out_elem_ty.clone()), Vec::new()));
                        let fn_ct = self.c_type(&fn_ty);
                        let ttmp = self.fresh_tmp("opt_map");
                        let rtmp = self.fresh_tmp("opt_mres");
                        let fn_tmp = self.fresh_tmp("om_fn");
                        let mv = self.fresh_tmp("om_v");
                        prelude.push_str(&format!("{pad}{recv_c} {ttmp} = {rc};\n"));
                        prelude.push_str(&format!("{pad}{out_c} {rtmp};\n"));
                        prelude.push_str(&format!("{pad}if ({ttmp}.is_some) {{\n"));
                        let mut br_prelude = String::new();
                        self.temp_drops.push(Vec::new());
                        let fn_c = self.emit_expr(fn_arg, f, indent + 1, &mut br_prelude);
                        let br_drops = self.temp_drops.pop().unwrap_or_default();
                        prelude.push_str(&br_prelude);
                        prelude.push_str(&format!("{pad}    {fn_ct} {fn_tmp} = {fn_c};\n"));
                        prelude.push_str(&format!("{pad}    {out_elem_c} {mv} = {fn_tmp}.fn({fn_tmp}.env, {ttmp}.value);\n"));
                        prelude.push_str(&format!("{pad}    {rtmp} = {out_c}_some({mv});\n"));
                        if !self.borrows(&fn_arg.kind) {
                            prelude.push_str(&format!("{pad}    {fn_ct}_dec({fn_tmp});\n"));
                        }
                        for (dtmp, dct) in br_drops.into_iter().rev() {
                            prelude.push_str(&format!("{pad}    {dct}_dec({dtmp});\n"));
                        }
                        prelude.push_str(&format!("{pad}}} else {{\n{pad}    {rtmp} = {out_c}_none();\n{pad}}}\n"));
                        if recv_owned {
                            prelude.push_str(&format!("{pad}{recv_c}_dec({ttmp});\n"));
                        }
                        rtmp
                    }
                    (Type::Opt(elem), "and_then") => {
                        let out_ty = self
                            .type_info
                            .expr_types
                            .get(&expr.span)
                            .cloned()
                            .unwrap_or_else(|| recv_ty.clone());
                        let recv_c = self.c_type(&recv_ty);
                        let out_c = self.c_type(&out_ty);
                        let recv_managed = self.is_managed_ty(&recv_ty);
                        let is_borrowed_container_get = matches!(
                            &receiver.kind,
                            ExprKind::MethodCall { method: m, .. }
                                if matches!(m.as_str(), "get" | "first" | "last")
                        );
                        let recv_owned = recv_managed
                            && !self.borrows(&receiver.kind)
                            && !is_borrowed_container_get;
                        let fn_arg = &args[0];
                        let fn_ty = self
                            .type_info
                            .expr_types
                            .get(&fn_arg.span)
                            .cloned()
                            .unwrap_or_else(|| Type::Fn(vec![(**elem).clone()], Box::new(out_ty.clone()), Vec::new()));
                        let fn_ct = self.c_type(&fn_ty);
                        let ttmp = self.fresh_tmp("opt_at");
                        let rtmp = self.fresh_tmp("opt_atres");
                        let fn_tmp = self.fresh_tmp("oa_fn");
                        prelude.push_str(&format!("{pad}{recv_c} {ttmp} = {rc};\n"));
                        prelude.push_str(&format!("{pad}{out_c} {rtmp};\n"));
                        prelude.push_str(&format!("{pad}if ({ttmp}.is_some) {{\n"));
                        let mut br_prelude = String::new();
                        self.temp_drops.push(Vec::new());
                        let fn_c = self.emit_expr(fn_arg, f, indent + 1, &mut br_prelude);
                        let br_drops = self.temp_drops.pop().unwrap_or_default();
                        prelude.push_str(&br_prelude);
                        prelude.push_str(&format!("{pad}    {fn_ct} {fn_tmp} = {fn_c};\n"));
                        prelude.push_str(&format!("{pad}    {rtmp} = {fn_tmp}.fn({fn_tmp}.env, {ttmp}.value);\n"));
                        if !self.borrows(&fn_arg.kind) {
                            prelude.push_str(&format!("{pad}    {fn_ct}_dec({fn_tmp});\n"));
                        }
                        for (dtmp, dct) in br_drops.into_iter().rev() {
                            prelude.push_str(&format!("{pad}    {dct}_dec({dtmp});\n"));
                        }
                        prelude.push_str(&format!("{pad}}} else {{\n{pad}    {rtmp} = {out_c}_none();\n{pad}}}\n"));
                        if recv_owned {
                            prelude.push_str(&format!("{pad}{recv_c}_dec({ttmp});\n"));
                        }
                        rtmp
                    }
                    (Type::Opt(elem), "ok_or") => {
                        let out_ty = self
                            .type_info
                            .expr_types
                            .get(&expr.span)
                            .cloned()
                            .unwrap_or_else(|| Type::Res(elem.clone(), Box::new(Type::Str)));
                        let err_ty = match &out_ty {
                            Type::Res(_, e) => (**e).clone(),
                            _ => Type::Str,
                        };
                        let recv_c = self.c_type(&recv_ty);
                        let out_c = self.c_type(&out_ty);
                        let elem_c = self.c_type(elem);
                        let err_c = self.c_type(&err_ty);
                        let recv_managed = self.is_managed_ty(&recv_ty);
                        let elem_managed = self.is_managed_ty(elem);
                        let err_managed = self.is_managed_ty(&err_ty);
                        let is_borrowed_container_get = matches!(
                            &receiver.kind,
                            ExprKind::MethodCall { method: m, .. }
                                if matches!(m.as_str(), "get" | "first" | "last")
                        );
                        let recv_owned = recv_managed
                            && !self.borrows(&receiver.kind)
                            && !is_borrowed_container_get;
                        let ttmp = self.fresh_tmp("opt_oko");
                        let rtmp = self.fresh_tmp("opt_okores");
                        prelude.push_str(&format!("{pad}{recv_c} {ttmp} = {rc};\n"));
                        prelude.push_str(&format!("{pad}{out_c} {rtmp};\n"));
                        let ok_val = if elem_managed {
                            format!("{elem_c}_inc({ttmp}.value)")
                        } else {
                            format!("{ttmp}.value")
                        };
                        prelude.push_str(&format!("{pad}if ({ttmp}.is_some) {{\n{pad}    {rtmp} = {out_c}_ok({ok_val});\n{pad}}} else {{\n"));
                        let mut err_prelude = String::new();
                        self.temp_drops.push(Vec::new());
                        let mut err_expr = self.emit_expr(&args[0], f, indent + 1, &mut err_prelude);
                        let else_drops = self.temp_drops.pop().unwrap_or_default();
                        if err_managed
                            && (self.borrows(&args[0].kind)
                                || self.is_immortal_str_expr(&args[0].kind))
                        {
                            err_expr = format!("{err_c}_inc({err_expr})");
                        }
                        prelude.push_str(&err_prelude);
                        prelude.push_str(&format!("{pad}    {rtmp} = {out_c}_err({err_expr});\n"));
                        for (dtmp, dct) in else_drops.into_iter().rev() {
                            prelude.push_str(&format!("{pad}    {dct}_dec({dtmp});\n"));
                        }
                        prelude.push_str(&format!("{pad}}}\n"));
                        if recv_owned {
                            prelude.push_str(&format!("{pad}{recv_c}_dec({ttmp});\n"));
                        }
                        rtmp
                    }
                    (Type::Res(ok_ty, err_ty), "map") => {
                        let out_ty = self
                            .type_info
                            .expr_types
                            .get(&expr.span)
                            .cloned()
                            .unwrap_or_else(|| recv_ty.clone());
                        let out_ok_ty = match &out_ty {
                            Type::Res(u, _) => (**u).clone(),
                            _ => (**ok_ty).clone(),
                        };
                        let recv_c = self.c_type(&recv_ty);
                        let out_c = self.c_type(&out_ty);
                        let out_ok_c = self.c_type(&out_ok_ty);
                        let err_c = self.c_type(err_ty);
                        let recv_managed = self.is_managed_ty(&recv_ty);
                        let err_managed = self.is_managed_ty(err_ty);
                        let recv_owned = recv_managed && !self.borrows(&receiver.kind);
                        let fn_arg = &args[0];
                        let fn_ty = self
                            .type_info
                            .expr_types
                            .get(&fn_arg.span)
                            .cloned()
                            .unwrap_or_else(|| Type::Fn(vec![(**ok_ty).clone()], Box::new(out_ok_ty.clone()), Vec::new()));
                        let fn_ct = self.c_type(&fn_ty);
                        let ttmp = self.fresh_tmp("res_map");
                        let rtmp = self.fresh_tmp("res_mres");
                        let fn_tmp = self.fresh_tmp("rm_fn");
                        let mv = self.fresh_tmp("rm_v");
                        prelude.push_str(&format!("{pad}{recv_c} {ttmp} = {rc};\n"));
                        prelude.push_str(&format!("{pad}{out_c} {rtmp};\n"));
                        prelude.push_str(&format!("{pad}if ({ttmp}.is_ok) {{\n"));
                        let mut br_prelude = String::new();
                        self.temp_drops.push(Vec::new());
                        let fn_c = self.emit_expr(fn_arg, f, indent + 1, &mut br_prelude);
                        let br_drops = self.temp_drops.pop().unwrap_or_default();
                        prelude.push_str(&br_prelude);
                        prelude.push_str(&format!("{pad}    {fn_ct} {fn_tmp} = {fn_c};\n"));
                        prelude.push_str(&format!("{pad}    {out_ok_c} {mv} = {fn_tmp}.fn({fn_tmp}.env, {ttmp}.data.ok);\n"));
                        prelude.push_str(&format!("{pad}    {rtmp} = {out_c}_ok({mv});\n"));
                        if !self.borrows(&fn_arg.kind) {
                            prelude.push_str(&format!("{pad}    {fn_ct}_dec({fn_tmp});\n"));
                        }
                        for (dtmp, dct) in br_drops.into_iter().rev() {
                            prelude.push_str(&format!("{pad}    {dct}_dec({dtmp});\n"));
                        }
                        let err_val = if err_managed {
                            format!("{err_c}_inc({ttmp}.data.err)")
                        } else {
                            format!("{ttmp}.data.err")
                        };
                        prelude.push_str(&format!("{pad}}} else {{\n{pad}    {rtmp} = {out_c}_err({err_val});\n{pad}}}\n"));
                        if recv_owned {
                            prelude.push_str(&format!("{pad}{recv_c}_dec({ttmp});\n"));
                        }
                        rtmp
                    }
                    (Type::Res(ok_ty, err_ty), "map_err") => {
                        let out_ty = self
                            .type_info
                            .expr_types
                            .get(&expr.span)
                            .cloned()
                            .unwrap_or_else(|| recv_ty.clone());
                        let out_err_ty = match &out_ty {
                            Type::Res(_, fe) => (**fe).clone(),
                            _ => (**err_ty).clone(),
                        };
                        let recv_c = self.c_type(&recv_ty);
                        let out_c = self.c_type(&out_ty);
                        let ok_c = self.c_type(ok_ty);
                        let out_err_c = self.c_type(&out_err_ty);
                        let recv_managed = self.is_managed_ty(&recv_ty);
                        let ok_managed = self.is_managed_ty(ok_ty);
                        let recv_owned = recv_managed && !self.borrows(&receiver.kind);
                        let fn_arg = &args[0];
                        let fn_ty = self
                            .type_info
                            .expr_types
                            .get(&fn_arg.span)
                            .cloned()
                            .unwrap_or_else(|| Type::Fn(vec![(**err_ty).clone()], Box::new(out_err_ty.clone()), Vec::new()));
                        let fn_ct = self.c_type(&fn_ty);
                        let ttmp = self.fresh_tmp("res_me");
                        let rtmp = self.fresh_tmp("res_meres");
                        let fn_tmp = self.fresh_tmp("rme_fn");
                        let mv = self.fresh_tmp("rme_v");
                        prelude.push_str(&format!("{pad}{recv_c} {ttmp} = {rc};\n"));
                        prelude.push_str(&format!("{pad}{out_c} {rtmp};\n"));
                        let ok_val = if ok_managed {
                            format!("{ok_c}_inc({ttmp}.data.ok)")
                        } else {
                            format!("{ttmp}.data.ok")
                        };
                        prelude.push_str(&format!("{pad}if ({ttmp}.is_ok) {{\n{pad}    {rtmp} = {out_c}_ok({ok_val});\n{pad}}} else {{\n"));
                        let mut br_prelude = String::new();
                        self.temp_drops.push(Vec::new());
                        let fn_c = self.emit_expr(fn_arg, f, indent + 1, &mut br_prelude);
                        let br_drops = self.temp_drops.pop().unwrap_or_default();
                        prelude.push_str(&br_prelude);
                        prelude.push_str(&format!("{pad}    {fn_ct} {fn_tmp} = {fn_c};\n"));
                        prelude.push_str(&format!("{pad}    {out_err_c} {mv} = {fn_tmp}.fn({fn_tmp}.env, {ttmp}.data.err);\n"));
                        prelude.push_str(&format!("{pad}    {rtmp} = {out_c}_err({mv});\n"));
                        if !self.borrows(&fn_arg.kind) {
                            prelude.push_str(&format!("{pad}    {fn_ct}_dec({fn_tmp});\n"));
                        }
                        for (dtmp, dct) in br_drops.into_iter().rev() {
                            prelude.push_str(&format!("{pad}    {dct}_dec({dtmp});\n"));
                        }
                        prelude.push_str(&format!("{pad}}}\n"));
                        if recv_owned {
                            prelude.push_str(&format!("{pad}{recv_c}_dec({ttmp});\n"));
                        }
                        rtmp
                    }
                    (Type::Res(ok_ty, err_ty), "and_then") => {
                        let out_ty = self
                            .type_info
                            .expr_types
                            .get(&expr.span)
                            .cloned()
                            .unwrap_or_else(|| recv_ty.clone());
                        let recv_c = self.c_type(&recv_ty);
                        let out_c = self.c_type(&out_ty);
                        let err_c = self.c_type(err_ty);
                        let recv_managed = self.is_managed_ty(&recv_ty);
                        let err_managed = self.is_managed_ty(err_ty);
                        let recv_owned = recv_managed && !self.borrows(&receiver.kind);
                        let fn_arg = &args[0];
                        let fn_ty = self
                            .type_info
                            .expr_types
                            .get(&fn_arg.span)
                            .cloned()
                            .unwrap_or_else(|| Type::Fn(vec![(**ok_ty).clone()], Box::new(out_ty.clone()), Vec::new()));
                        let fn_ct = self.c_type(&fn_ty);
                        let ttmp = self.fresh_tmp("res_at");
                        let rtmp = self.fresh_tmp("res_atres");
                        let fn_tmp = self.fresh_tmp("rat_fn");
                        prelude.push_str(&format!("{pad}{recv_c} {ttmp} = {rc};\n"));
                        prelude.push_str(&format!("{pad}{out_c} {rtmp};\n"));
                        prelude.push_str(&format!("{pad}if ({ttmp}.is_ok) {{\n"));
                        let mut br_prelude = String::new();
                        self.temp_drops.push(Vec::new());
                        let fn_c = self.emit_expr(fn_arg, f, indent + 1, &mut br_prelude);
                        let br_drops = self.temp_drops.pop().unwrap_or_default();
                        prelude.push_str(&br_prelude);
                        prelude.push_str(&format!("{pad}    {fn_ct} {fn_tmp} = {fn_c};\n"));
                        prelude.push_str(&format!("{pad}    {rtmp} = {fn_tmp}.fn({fn_tmp}.env, {ttmp}.data.ok);\n"));
                        if !self.borrows(&fn_arg.kind) {
                            prelude.push_str(&format!("{pad}    {fn_ct}_dec({fn_tmp});\n"));
                        }
                        for (dtmp, dct) in br_drops.into_iter().rev() {
                            prelude.push_str(&format!("{pad}    {dct}_dec({dtmp});\n"));
                        }
                        let err_val = if err_managed {
                            format!("{err_c}_inc({ttmp}.data.err)")
                        } else {
                            format!("{ttmp}.data.err")
                        };
                        prelude.push_str(&format!("{pad}}} else {{\n{pad}    {rtmp} = {out_c}_err({err_val});\n{pad}}}\n"));
                        if recv_owned {
                            prelude.push_str(&format!("{pad}{recv_c}_dec({ttmp});\n"));
                        }
                        rtmp
                    }
                    (Type::Res(ok_ty, _), "context") => {
                        let recv_c = self.c_type(&recv_ty);
                        let ok_c = self.c_type(ok_ty);
                        let recv_managed = self.is_managed_ty(&recv_ty);
                        let ok_managed = self.is_managed_ty(ok_ty);
                        let recv_owned = recv_managed && !self.borrows(&receiver.kind);
                        let ttmp = self.fresh_tmp("res_ctx");
                        let rtmp = self.fresh_tmp("res_ctxres");
                        let ctx_str = self.fresh_tmp("ctx_s");
                        prelude.push_str(&format!("{pad}{recv_c} {ttmp} = {rc};\n"));
                        prelude.push_str(&format!("{pad}{recv_c} {rtmp};\n"));
                        let ok_val = if ok_managed {
                            format!("{ok_c}_inc({ttmp}.data.ok)")
                        } else {
                            format!("{ttmp}.data.ok")
                        };
                        prelude.push_str(&format!("{pad}if ({ttmp}.is_ok) {{\n{pad}    {rtmp} = {recv_c}_ok({ok_val});\n{pad}}} else {{\n"));
                        let mut msg_prelude = String::new();
                        self.temp_drops.push(Vec::new());
                        let raw_msg = self.emit_expr(&args[0], f, indent + 1, &mut msg_prelude);
                        let msg_c = self.maybe_materialize_temp(&args[0], raw_msg, indent + 1, &mut msg_prelude);
                        let else_drops = self.temp_drops.pop().unwrap_or_default();
                        prelude.push_str(&msg_prelude);
                        prelude.push_str(&format!("{pad}    nc_str {ctx_str} = nc_str_context({msg_c}, {ttmp}.data.err);\n"));
                        prelude.push_str(&format!("{pad}    {rtmp} = {recv_c}_err({ctx_str});\n"));
                        for (dtmp, dct) in else_drops.into_iter().rev() {
                            prelude.push_str(&format!("{pad}    {dct}_dec({dtmp});\n"));
                        }
                        prelude.push_str(&format!("{pad}}}\n"));
                        if recv_owned {
                            prelude.push_str(&format!("{pad}{recv_c}_dec({ttmp});\n"));
                        }
                        rtmp
                    }
                    _ => {
                        if let Type::DynTrait(tr_name) = &recv_ty {
                            let mut call_args = Vec::new();
                            let dyn_recv_owned = !self.borrows(&receiver.kind);
                            let recv_expr = if dyn_recv_owned {
                                let dtmp = self.fresh_tmp("dynr");
                                let dct = format!("NomancryDyn_{tr_name}");
                                prelude.push_str(&format!("{pad}{dct} {dtmp} = {rc};\n"));
                                if let Some(top) = self.temp_drops.last_mut() {
                                    top.push((dtmp.clone(), dct));
                                }
                                dtmp
                            } else {
                                rc
                            };
                            call_args.push(format!("{recv_expr}.data"));
                            for a in args {
                                let raw = self.emit_expr(a, f, indent, prelude);
                                let arg_c = self.maybe_materialize_temp(a, raw, indent, prelude);
                                call_args.push(arg_c);
                            }
                            format!("{recv_expr}.vtable->{method}({})", call_args.join(", "))
                        } else if let Some(mangled) = self.type_info.resolved_methods.get(&(f.name.clone(), expr.span)).cloned() {
                            let mut call_args = vec![self.maybe_materialize_temp(receiver, rc, indent, prelude)];
                            for a in args {
                                let raw = self.emit_expr(a, f, indent, prelude);
                                let arg_c = self.maybe_materialize_temp(a, raw, indent, prelude);
                                call_args.push(arg_c);
                            }
                            format!("{}({})", mangled, call_args.join(", "))
                        } else {
                            "0".to_string()
                        }
                    }
                }
            }
            ExprKind::Index { object, index } => {
                if let Some(element) = self.fast_element(object, index) {
                    return element;
                }
                let obj_ty = self
                    .type_info
                    .expr_types
                    .get(&object.span)
                    .cloned()
                    .unwrap_or_else(|| Type::Vec(Box::new(Type::I64)));
                let oc = self.emit_expr(object, f, indent, prelude);
                let oc = self.release_indexed_temporary(object, &obj_ty, oc, &pad, prelude);
                let ic = self.emit_expr(index, f, indent, prelude);
                if matches!(obj_ty, Type::Str) {
                    return format!("nc_str_at({}, {})", oc, ic);
                }
                if let Type::Map(_, ref vt) = obj_ty {
                    let mc = self.c_type(&obj_ty);
                    let opt_c = self.c_type(&Type::Opt(vt.clone()));
                    let tmp = self.fresh_tmp("mget");
                    prelude.push_str(&format!(
                        "{pad}{opt_c} {tmp} = {mc}_get({oc}, {ic}); if (!{tmp}.is_some) nc_map_key_fail();\n"
                    ));
                    return format!("{tmp}.value");
                }
                if matches!(obj_ty, Type::Vec(_)) && self.range_plan.can_elide_bounds(expr.span) {
                    format!("{}_at_unchecked({}, {})", self.c_type(&obj_ty), oc, ic)
                } else if matches!(obj_ty, Type::Bytes(_))
                    && self.range_plan.can_elide_bounds(expr.span)
                {
                    format!("({}).data[{}]", oc, ic)
                } else if matches!(obj_ty, Type::Tensor(_, _)) {
                    format!("{}_at({}, {})", self.c_type(&obj_ty), oc, ic)
                } else {
                    format!("{}_at({}, {})", self.c_type(&obj_ty), oc, ic)
                }
            }
            ExprKind::VecLit { elems, .. } => {
                let vty = self
                    .type_info
                    .expr_types
                    .get(&expr.span)
                    .cloned()
                    .unwrap_or_else(|| Type::Vec(Box::new(Type::I64)));
                let vc = self.c_type(&vty);
                let tmp = self.fresh_tmp("vlit");
                prelude.push_str(&format!("{}{} {} = {}_new();\n", pad, vc, tmp, vc));
                for e in elems {
                    let ec = self.emit_expr(e, f, indent, prelude);
                    let e_dec = self
                        .type_info
                        .expr_types
                        .get(&e.span)
                        .cloned()
                        .filter(|t| {
                            self.is_managed_ty(t) && !self.borrows(&e.kind)
                        })
                        .map(|t| (self.fresh_tmp("velem"), self.c_type(&t)));
                    if let Some((etmp, ect)) = e_dec {
                        prelude.push_str(&format!("{}{} {} = {};\n", pad, ect, etmp, ec));
                        prelude.push_str(&format!(
                            "{}{} = {}_push({}, {});\n",
                            pad, tmp, vc, tmp, etmp
                        ));
                        prelude.push_str(&format!("{}{}_dec({});\n", pad, ect, etmp));
                    } else {
                        prelude.push_str(&format!(
                            "{}{} = {}_push({}, {});\n",
                            pad, tmp, vc, tmp, ec
                        ));
                    }
                }
                tmp
            }
            ExprKind::MapLit { key_ty, val_ty } => {
                let mty = Type::Map(Box::new(key_ty.clone()), Box::new(val_ty.clone()));
                format!("{}_new()", self.c_type(&mty))
            }
            ExprKind::OptSome(inner) => {
                let oty = self
                    .type_info
                    .expr_types
                    .get(&expr.span)
                    .cloned()
                    .unwrap_or_else(|| Type::Opt(Box::new(Type::I64)));
                let oc = self.c_type(&oty);
                let mut ic = self.emit_expr(inner, f, indent, prelude);
                if let Type::Opt(inner_ty) = &oty {
                    if self.payload_needs_retain(inner, inner_ty) {
                        ic = format!("{}_inc({})", self.c_type(inner_ty), ic);
                    }
                }
                format!("{}_some({})", oc, ic)
            }
            ExprKind::OptNone => {
                let oty = self
                    .type_info
                    .expr_types
                    .get(&expr.span)
                    .cloned()
                    .unwrap_or_else(|| Type::Opt(Box::new(Type::I64)));
                let oc = self.c_type(&oty);
                format!("{}_none()", oc)
            }
            ExprKind::ResOk(inner) => {
                let rty = self
                    .type_info
                    .expr_types
                    .get(&expr.span)
                    .cloned()
                    .unwrap_or_else(|| Type::Res(Box::new(Type::I64), Box::new(Type::Str)));
                let rc = self.c_type(&rty);
                let mut ic = self.emit_expr(inner, f, indent, prelude);
                if let Type::Res(ok_ty, _) = &rty {
                    if self.payload_needs_retain(inner, ok_ty) {
                        ic = format!("{}_inc({})", self.c_type(ok_ty), ic);
                    }
                }
                format!("{}_ok({})", rc, ic)
            }
            ExprKind::ResErr(inner) => {
                let rty = self
                    .type_info
                    .expr_types
                    .get(&expr.span)
                    .cloned()
                    .unwrap_or_else(|| Type::Res(Box::new(Type::I64), Box::new(Type::Str)));
                let rc = self.c_type(&rty);
                let mut ic = self.emit_expr(inner, f, indent, prelude);
                if let Type::Res(_, err_ty) = &rty {
                    if self.payload_needs_retain(inner, err_ty) {
                        ic = format!("{}_inc({})", self.c_type(err_ty), ic);
                    }
                }
                format!("{}_err({})", rc, ic)
            }
            ExprKind::Spawn(inner) => {
                self.emits_async_runtime = true;
                let tid = self.fresh_tmp("atramp");
                let arg_struct = format!("{}_args", tid);
                let inner_ty = self
                    .type_info
                    .expr_types
                    .get(&inner.span)
                    .cloned()
                    .unwrap_or(Type::Unit);
                let ret_c = self.c_type(&inner_ty);
                let th = self.fresh_tmp("task");

                if let ExprKind::Call { callee, args } = &inner.kind {
                    let mut tdef = "typedef struct {\n".to_string();
                    if args.is_empty() {
                        tdef.push_str("    int _unused;\n");
                    } else {
                        for (i, a) in args.iter().enumerate() {
                            let aty = self
                                .type_info
                                .expr_types
                                .get(&a.span)
                                .cloned()
                                .unwrap_or(Type::I64);
                            tdef.push_str(&format!("    {} a{};\n", self.c_type(&aty), i));
                        }
                    }
                    tdef.push_str(&format!("}} {};\n", arg_struct));
                    tdef.push_str(&format!(
                        "static void* {}(void* __raw, nc_cancel_token_t* __cancel) {{\n",
                        tid
                    ));
                    tdef.push_str("    (void)__cancel;\n");
                    tdef.push_str(&format!("    {}* __a = ({}*)__raw;\n", arg_struct, arg_struct));
                    let call_args: Vec<String> = (0..args.len()).map(|i| format!("__a->a{}", i)).collect();
                    let c_callee = match callee.as_str() {
                        "print" => "nc_print".to_string(),
                        "print_i64" => "nc_print_i64".to_string(),
                        "print_bool" => "nc_print_bool".to_string(),
                        "print_f64" => "nc_print_f64".to_string(),
                        "print_f32" => "nc_print_f32".to_string(),
                        "str_concat" => "nc_str_concat".to_string(),
                        "str_len" => "nc_str_len".to_string(),
                        "str_format_i64" => "nc_str_format_i64".to_string(),
                        "httpd_listen" | "httpd_port" | "httpd_stop"
                            if !self.module.functions.iter().any(|fun| fun.name == *callee) =>
                        {
                            self.emit_httpd_glue(callee);
                            format!("nc_stdlib_{callee}")
                        }
                        other => {
                            if self.fn_locals.contains(other)
                                || f.params.iter().any(|p| p.name == other && matches!(p.ty, Type::Fn(_, _, _)))
                            {
                                other.to_string()
                            } else {
                                self.emit_integer_builtin_name(other)
                            }
                        }
                    };
                    let call = format!("{}({})", c_callee, call_args.join(", "));
                    let owned_args: Vec<Option<String>> = args
                        .iter()
                        .map(|a| {
                            let ty = self.type_info.expr_types.get(&a.span)?;
                            self.is_managed_ty(ty).then(|| self.c_type(ty))
                        })
                        .collect();
                    if inner_ty == Type::Unit {
                        tdef.push_str(&format!("    {};\n", call));
                        for (i, ct) in owned_args.iter().enumerate() {
                            if let Some(ct) = ct {
                                tdef.push_str(&format!("    {ct}_dec(__a->a{i});\n"));
                            }
                        }
                        tdef.push_str("    free(__a);\n    return NULL;\n}\n\n");
                    } else {
                        tdef.push_str(&format!(
                            "    {}* __res = ({}*)malloc(sizeof({}));\n    if (!__res) nc_oom();\n    *__res = {};\n",
                            ret_c, ret_c, ret_c, call
                        ));
                        for (i, ct) in owned_args.iter().enumerate() {
                            if let Some(ct) = ct {
                                tdef.push_str(&format!("    {ct}_dec(__a->a{i});\n"));
                            }
                        }
                        tdef.push_str("    free(__a);\n    return (void*)__res;\n}\n\n");
                    }
                    self.trampolines.push_str(&tdef);

                    let mut eval_args = Vec::new();
                    for (a, owned) in args.iter().zip(&owned_args) {
                        let val = self.emit_expr(a, f, indent, prelude);
                        eval_args.push(match owned {
                            Some(ct) if self.borrows(&a.kind) => format!("{ct}_inc({val})"),
                            _ => val,
                        });
                    }
                    let ap = self.fresh_tmp("aarg");
                    prelude.push_str(&format!(
                        "{}{}* {} = ({}*)malloc(sizeof({}));\n{}if (!{}) nc_oom();\n",
                        pad, arg_struct, ap, arg_struct, arg_struct, pad, ap
                    ));
                    for (i, val) in eval_args.iter().enumerate() {
                        prelude.push_str(&format!("{}{}->a{} = {};\n", pad, ap, i, val));
                    }
                    prelude.push_str(&format!(
                        "{}nc_task_handle_t {} = nc_async_spawn_or_run(__nc_get_global_rt(), {}, {});\n",
                        pad, th, tid, ap
                    ));
                } else {
                    let mut val = self.emit_expr(inner, f, indent, prelude);
                    // The awaiting side owns the result, so a read takes its own reference.
                    if self.is_managed_ty(&inner_ty) && self.borrows(&inner.kind) {
                        val = format!("{ret_c}_inc({val})");
                    }
                    let mut tdef = format!("typedef struct {{ {} v; }} {};\n", if inner_ty == Type::Unit { "int" } else { &ret_c }, arg_struct);
                    tdef.push_str(&format!(
                        "static void* {}(void* __raw, nc_cancel_token_t* __cancel) {{\n    (void)__cancel;\n",
                        tid
                    ));
                    if inner_ty == Type::Unit {
                        tdef.push_str("    free(__raw);\n    return NULL;\n}\n\n");
                    } else {
                        tdef.push_str("    return __raw;\n}\n\n");
                    }
                    self.trampolines.push_str(&tdef);
                    let ap = self.fresh_tmp("aarg");
                    prelude.push_str(&format!(
                        "{}{}* {} = ({}*)malloc(sizeof({}));\n{}if (!{}) nc_oom();\n",
                        pad, arg_struct, ap, arg_struct, arg_struct, pad, ap
                    ));
                    if inner_ty == Type::Unit {
                        prelude.push_str(&format!("{}(void)({});\n{}{}->v = 0;\n", pad, val, pad, ap));
                    } else {
                        prelude.push_str(&format!("{}{}->v = {};\n", pad, ap, val));
                    }
                    prelude.push_str(&format!(
                        "{}nc_task_handle_t {} = nc_async_spawn_or_run(__nc_get_global_rt(), {}, {});\n",
                        pad, th, tid, ap
                    ));
                }
                th
            }
            ExprKind::Await(inner) => {
                let inner_ty = self
                    .type_info
                    .expr_types
                    .get(&inner.span)
                    .cloned()
                    .unwrap_or_else(|| Type::Task(Box::new(Type::Unit)));
                if matches!(&inner.kind, ExprKind::Call { .. }) && !matches!(inner_ty, Type::Task(_))
                {
                    // Zero-hop fast path for direct `await foo(args)` when `foo` does not
                    // return a `Task[T]` handle: the task is never detached or polled
                    // concurrently, so invoke `foo(args)` directly on the current thread
                    // without heap-allocating an arg struct, spawning onto the thread pool,
                    // or blocking on a condvar.
                    return self.emit_expr(inner, f, indent, prelude);
                }
                self.emits_async_runtime = true;
                let ret_ty = match inner_ty {
                    Type::Task(t) => *t,
                    other => other,
                };
                let v = self.emit_expr(inner, f, indent, prelude);
                let h_var = self.fresh_tmp("ath");
                prelude.push_str(&format!("{}nc_task_handle_t {} = {};\n", pad, h_var, v));
                let raw = self.fresh_tmp("araw");
                let rc = self.fresh_tmp("arc");
                prelude.push_str(&format!(
                    "{}void* {} = NULL;\n{}int {} = nc_async_await(&{}, &{}, -1, NULL);\n{}if ({} == NC_ASYNC_AWAITED) nc_task_fail(\"task was already awaited\");\n",
                    pad, raw, pad, rc, h_var, raw, pad, rc
                ));
                if ret_ty == Type::Unit {
                    prelude.push_str(&format!("{}(void){};\n{}(void){};\n", pad, rc, pad, raw));
                    "0".to_string()
                } else {
                    let ret_c = self.c_type(&ret_ty);
                    let aval = self.fresh_tmp("aval");
                    prelude.push_str(&format!(
                        "{}{} {};\n{}memset(&{}, 0, sizeof({}));\n{}if ({} == NC_ASYNC_OK && {} != NULL) {{ {} = *({}*){}; free({}); }}\n",
                        pad, ret_c, aval, pad, aval, aval, pad, rc, raw, aval, ret_c, raw, raw
                    ));
                    aval
                }
            }
            ExprKind::Try(inner) => {
                let inner_ty = self
                    .type_info
                    .expr_types
                    .get(&inner.span)
                    .cloned()
                    .unwrap_or_else(|| Type::Opt(Box::new(Type::I64)));
                let ic = self.emit_expr(inner, f, indent, prelude);
                let ttmp = self.fresh_tmp("try");
                let inner_c = self.c_type(&inner_ty);
                let ret_c = self.c_type(&f.ret_ty);
                prelude.push_str(&format!("{}{} {} = {};\n", pad, inner_c, ttmp, ic));

                // Collect scope joins, zeroize, RC dec, and frame pop for early return
                let mut dec_lines = String::new();
                for entries in self.mock_stack.iter().rev() {
                    dec_lines.push_str(&Self::mock_restore_str(entries, &format!("{}    ", pad)));
                }
                for (sv, _) in self.scope_stack.iter().rev() {
                    dec_lines.push_str(&format!("{}    nc_scope_join(&{});\n", pad, sv));
                }
                {
                    let saved_out = std::mem::take(&mut self.out);
                    self.emit_defers_from_depth(f, 0, indent + 1);
                    let defer_c = std::mem::replace(&mut self.out, saved_out);
                    dec_lines.push_str(&defer_c);
                }
                for scope in self.rc_scopes.iter().rev() {
                    for (vname, cty) in scope.iter().rev() {
                        if Self::is_non_owning_rc_tag(&cty) {
                            continue;
                        }
                        dec_lines
                            .push_str(&format!("{}    {}_dec({});\n", pad, cty, vname));
                    }
                }
                for scope in self.zeroize_scopes.iter().rev() {
                    for vname in scope.iter().rev() {
                        dec_lines.push_str(&format!(
                            "{}    nc_secret_barrier(&{}, sizeof({}));\n{}    nc_zeroize(&{}, sizeof({}));\n",
                            pad, vname, vname, pad, vname, vname
                        ));
                    }
                }
                for temps in self.temp_drops.iter().rev() {
                    for (tmp, ct) in temps.iter().rev() {
                        dec_lines.push_str(&format!("{}    {}_dec({});\n", pad, ct, tmp));
                    }
                }
                if self.fn_has_frame {
                    dec_lines.push_str(&format!("{}    nc_frame_pop();\n", pad));
                }

                match &inner_ty {
                    Type::Opt(_) => {
                        prelude.push_str(&format!(
                            "{}if (!{}.is_some) {{\n{}{}    return {}_none();\n{}}}\n",
                            pad, ttmp, dec_lines, pad, ret_c, pad
                        ));
                        format!("{}.value", ttmp)
                    }
                    Type::Res(_, _) => {
                        // The error outlives the local result it came from.
                        if self.is_managed_ty(&inner_ty) && self.borrows(&inner.kind) {
                            dec_lines.insert_str(0, &format!("{pad}    {inner_c}_inc({ttmp});\n"));
                        }
                        prelude.push_str(&format!(
                            "{}if (!{}.is_ok) {{\n{}{}    return {}_err({}.data.err);\n{}}}\n",
                            pad, ttmp, dec_lines, pad, ret_c, ttmp, pad
                        ));
                        format!("{}.data.ok", ttmp)
                    }
                    _ => ttmp,
                }
            }
            ExprKind::Closure {
                params,
                ret_ty,
                uses,
                body,
            } => {
                let cname = self.fresh_tmp("closure");
                let captures = self
                    .type_info
                    .closure_captures
                    .get(&expr.span)
                    .cloned()
                    .unwrap_or_default();
                let fn_ty = self
                    .type_info
                    .expr_types
                    .get(&expr.span)
                    .cloned()
                    .unwrap_or_else(|| {
                        Type::Fn(
                            params.iter().map(|p| p.ty.clone()).collect(),
                            Box::new(ret_ty.clone()),
                            uses.clone(),
                        )
                    });
                // --- Wave 13 Track 3: Higher-Order & Closures ---
                let (resolved_param_tys, resolved_ret_ty) = match &fn_ty {
                    Type::Fn(ps, r, _) if ps.len() == params.len() => (ps.clone(), (**r).clone()),
                    _ => (
                        params.iter().map(|p| p.ty.clone()).collect(),
                        ret_ty.clone(),
                    ),
                };
                let c_ret = self.c_type(&resolved_ret_ty);
                let fn_ct = self.c_type(&fn_ty);

                let mut c_params: Vec<String> = vec!["void* __env".to_string()];
                c_params.extend(
                    params
                        .iter()
                        .zip(resolved_param_tys.iter())
                        .map(|(pr, rty)| format!("{} {}", self.c_type(rty), pr.name)),
                );

                let env_struct_name = format!("nc_env_{cname}");
                let env_drop_name = format!("nc_env_drop_{cname}");
                let mut env_defs = String::new();
                if !captures.is_empty() {
                    env_defs.push_str(&format!("typedef struct {{\n    nc_closure_env_hdr hdr;\n"));
                    for cap in &captures {
                        env_defs.push_str(&format!("    {} {};\n", self.c_type(&cap.ty), cap.name));
                    }
                    env_defs.push_str(&format!("}} {env_struct_name};\n"));
                    env_defs.push_str(&format!("static void {env_drop_name}(void* __raw) {{\n"));
                    env_defs.push_str(&format!("    {env_struct_name}* __e = ({env_struct_name}*)__raw;\n"));
                    env_defs.push_str("    (void)__e;\n");
                    for cap in &captures {
                        if self.is_managed_ty(&cap.ty) {
                            let cap_ct = self.c_type(&cap.ty);
                            env_defs.push_str(&format!("    {cap_ct}_dec(__e->{});\n", cap.name));
                        }
                        if pqc::contains_secret(&cap.ty) || matches!(cap.ty, Type::Bytes(_)) {
                            env_defs.push_str(&format!(
                                "    nc_secret_barrier(&__e->{0}, sizeof(__e->{0}));\n    nc_zeroize(&__e->{0}, sizeof(__e->{0}));\n",
                                cap.name
                            ));
                        }
                    }
                    env_defs.push_str("}\n\n");
                }

                let saved_out = std::mem::take(&mut self.out);
                let saved_rc = std::mem::take(&mut self.rc_scopes);
                let saved_z = std::mem::take(&mut self.zeroize_scopes);
                let saved_defer = std::mem::take(&mut self.defer_scopes);
                let saved_loop_rc = std::mem::take(&mut self.loop_rc_depths);
                let saved_hoisted_str_lens = std::mem::take(&mut self.hoisted_str_lens);
                let saved_ephemeral_stack_keys = std::mem::take(&mut self.ephemeral_stack_keys);
                let saved_map_slot_hint = self.active_map_slot_hint.take();
                let saved_eligible_stack_key_lets =
                    std::mem::take(&mut self.eligible_stack_key_lets);
                let saved_eligible_borrowed_uwo_lets =
                    std::mem::take(&mut self.eligible_borrowed_uwo_lets);
                let saved_scopes = std::mem::take(&mut self.scope_stack);
                let saved_mocks = std::mem::take(&mut self.mock_stack);
                let saved_temps = std::mem::take(&mut self.temp_drops);
                let saved_fn_locals = std::mem::take(&mut self.fn_locals);
                let saved_bindings = std::mem::take(&mut self.borrowed_bindings);
                let saved_mock_restore = std::mem::take(&mut self.mock_restore_stack);
                self.rc_scopes.push(Vec::new());
                self.zeroize_scopes.push(Vec::new());
                self.defer_scopes.push(Vec::new());
                self.out.push_str(&format!(
                    "static {} {}({}) {{\n",
                    c_ret,
                    cname,
                    c_params.join(", ")
                ));
                if captures.is_empty() {
                    self.out.push_str("    (void)__env;\n");
                } else {
                    self.out.push_str(&format!(
                        "    {env_struct_name}* __e = ({env_struct_name}*)__env;\n"
                    ));
                    for cap in &captures {
                        let cap_ct = self.c_type(&cap.ty);
                        self.out.push_str(&format!(
                            "    {cap_ct} {0} = __e->{0};\n",
                            cap.name
                        ));
                        if matches!(cap.ty, Type::Fn(_, _, _)) {
                            self.fn_locals.insert(cap.name.clone());
                        }
                    }
                }
                let resolved_closure_params: Vec<Param> = params
                    .iter()
                    .zip(resolved_param_tys.iter())
                    .map(|(pr, rty)| Param {
                        name: pr.name.clone(),
                        ty: rty.clone(),
                        span: pr.span,
                    })
                    .collect();
                let closure_fn = FnDecl {
                    is_pub: false,
                    is_extern: false,
                    is_c_abi: false,
                    is_variadic: false,
                    is_no_heap: false,
                    is_async: false,
                    routes: Vec::new(),
                    link: None,
                    link_name: None,
                    export_name: None,
                    name: cname.clone(),
                    type_params: Vec::new(),
                    type_param_bounds: Vec::new(),
                    required_trait_impls: Vec::new(),
                    params: resolved_closure_params,
                    ret_ty: resolved_ret_ty,
                    uses: uses.clone(),
                    pre: Vec::new(),
                    post: Vec::new(),
                    body: body.clone(),
                    span: expr.span,
                };
                // A closure need not use every argument it is given.
                for p in params {
                    self.out.push_str(&format!("    (void){};\n", p.name));
                }
                self.emit_stmts_with_stack_keys(body, &closure_fn, 1);
                self.emit_top_defers(&closure_fn, 1);
                let top_rc = self.rc_scopes.pop().unwrap_or_default();
                for (vname, cty) in top_rc.into_iter().rev() {
                    if Self::is_non_owning_rc_tag(&cty) {
                        continue;
                    }
                    self.out.push_str(&format!("    {cty}_dec({vname});\n"));
                }
                let top_z = self.zeroize_scopes.pop().unwrap_or_default();
                for vname in top_z.into_iter().rev() {
                    self.out.push_str(&format!(
                        "    nc_secret_barrier(&{0}, sizeof({0}));\n    nc_zeroize(&{0}, sizeof({0}));\n",
                        vname
                    ));
                }
                self.out.push_str("}\n\n");
                let fn_def = std::mem::replace(&mut self.out, saved_out);
                self.rc_scopes = saved_rc;
                self.zeroize_scopes = saved_z;
                self.defer_scopes = saved_defer;
                self.loop_rc_depths = saved_loop_rc;
                self.hoisted_str_lens = saved_hoisted_str_lens;
                self.ephemeral_stack_keys = saved_ephemeral_stack_keys;
                self.active_map_slot_hint = saved_map_slot_hint;
                self.eligible_stack_key_lets = saved_eligible_stack_key_lets;
                self.eligible_borrowed_uwo_lets = saved_eligible_borrowed_uwo_lets;
                self.scope_stack = saved_scopes;
                self.mock_stack = saved_mocks;
                self.temp_drops = saved_temps;
                self.fn_locals = saved_fn_locals;
                self.borrowed_bindings = saved_bindings;
                self.mock_restore_stack = saved_mock_restore;
                self.trampolines.push_str(&env_defs);
                self.trampolines.push_str(&fn_def);

                if captures.is_empty() {
                    format!("(({fn_ct}){{ .fn = {cname}, .env = NULL }})")
                } else {
                    let pad = "    ".repeat(indent);
                    let env_tmp = self.fresh_tmp("cenv");
                    prelude.push_str(&format!(
                        "{pad}{env_struct_name}* {env_tmp} = ({env_struct_name}*)malloc(sizeof({env_struct_name}));\n                         {pad}if (!{env_tmp}) nc_oom();\n                         {pad}{env_tmp}->hdr.rc = 1;\n                         {pad}{env_tmp}->hdr.drop = {env_drop_name};\n                         {pad}NC_COUNT_LIVE(1);\n"
                    ));
                    for cap in &captures {
                        if self.is_managed_ty(&cap.ty) {
                            let cap_ct = self.c_type(&cap.ty);
                            prelude.push_str(&format!(
                                "{pad}{env_tmp}->{0} = {cap_ct}_inc({0});\n",
                                cap.name
                            ));
                        } else {
                            prelude.push_str(&format!("{pad}{env_tmp}->{0} = {0};\n", cap.name));
                        }
                    }
                    format!("(({fn_ct}){{ .fn = {cname}, .env = (void*){env_tmp} }})")
                }
            }
            // Each branch retains what it borrows, so the result is always owned
            // and `collect_returned_vars` need not look inside.
            ExprKind::If {
                cond,
                then_expr,
                else_expr,
            } => {
                let res_ty = self
                    .type_info
                    .expr_types
                    .get(&expr.span)
                    .cloned()
                    .unwrap_or(Type::I64);
                let rct = self.c_type(&res_ty);
                let cc = self.emit_expr(cond, f, indent, prelude);
                let rtmp = self.fresh_tmp("ifres");
                prelude.push_str(&format!("{pad}{rct} {rtmp};\n{pad}if ({cc}) {{\n"));
                self.emit_branch_value(then_expr, &res_ty, &rtmp, f, indent + 1, prelude);
                prelude.push_str(&format!("{pad}}} else {{\n"));
                self.emit_branch_value(else_expr, &res_ty, &rtmp, f, indent + 1, prelude);
                prelude.push_str(&format!("{pad}}}\n"));
                rtmp
            }
            ExprKind::MatchExpr { scrutinee, arms } => {
                let scrut_ty = self
                    .type_info
                    .expr_types
                    .get(&scrutinee.span)
                    .cloned()
                    .unwrap_or(Type::I64);
                let res_ty = self
                    .type_info
                    .expr_types
                    .get(&expr.span)
                    .cloned()
                    .unwrap_or(Type::I64);
                let sc = self.emit_expr(scrutinee, f, indent, prelude);
                let stmp = self.fresh_tmp("mscrut");
                let rtmp = self.fresh_tmp("mres");
                let sct = self.c_type(&scrut_ty);
                let rct = self.c_type(&res_ty);

                prelude.push_str(&format!("{}{} {} = {};\n", pad, sct, stmp, sc));
                prelude.push_str(&format!("{}{} {};\n", pad, rct, rtmp));
                let has_guards = arms.iter().any(|arm| arm.guard.is_some());
                let matched_var = if has_guards {
                    let mv = self.fresh_tmp("matched");
                    prelude.push_str(&format!("{}int {} = 0;\n", pad, mv));
                    Some(mv)
                } else {
                    None
                };
                for (i, arm) in arms.iter().enumerate() {
                    let mut conds = Vec::new();
                    let mut binds = Vec::new();
                    self.emit_pattern_check(&arm.pattern, &scrut_ty, &stmp, &mut conds, &mut binds);
                    let pat_cond = if conds.is_empty() {
                        "1".to_string()
                    } else {
                        conds.join(" && ")
                    };
                    if let Some(mv) = &matched_var {
                        prelude.push_str(&format!(
                            "{}if (!{} && ({})) {{\n",
                            pad, mv, pat_cond
                        ));
                    } else {
                        let kw = if i == 0 { "if" } else { "else if" };
                        if pat_cond == "1" && i > 0 {
                            prelude.push_str(&format!("{}else {{\n", pad));
                        } else {
                            prelude.push_str(&format!("{}{} ({}) {{\n", pad, kw, pat_cond));
                        }
                    }
                    for bs in &binds {
                        prelude.push_str(&format!("{}    {}\n", pad, bs));
                    }
                    let bindings = self.borrowed_bindings.len();
                    let mut pbinds = Vec::new();
                    arm.pattern.collect_bindings(&mut pbinds);
                    for name in &pbinds {
                        self.borrowed_bindings
                            .push((name.clone(), self.rc_scopes.len()));
                    }
                    let arm_indent = if arm.guard.is_some() {
                        indent + 2
                    } else {
                        indent + 1
                    };
                    let arm_pad = "    ".repeat(arm_indent);
                    if let Some(guard) = &arm.guard {
                        let mut gpre = String::new();
                        let gval = self.emit_expr(guard, f, indent + 1, &mut gpre);
                        prelude.push_str(&gpre);
                        prelude.push_str(&format!("{}    if ({}) {{\n", pad, gval));
                    }
                    if let Some(mv) = &matched_var {
                        prelude.push_str(&format!("{}{} = 1;\n", arm_pad, mv));
                    }
                    let mut arm_pre = String::new();
                    self.begin_temp_drops();
                    let arm_val = self.emit_expr(&arm.expr, f, arm_indent, &mut arm_pre);
                    self.borrowed_bindings.truncate(bindings);
                    prelude.push_str(&arm_pre);
                    let skip_immortal =
                        res_ty == Type::Str && self.is_immortal_str_expr(&arm.expr.kind);
                    let retain_arm = self.is_managed_ty(&res_ty)
                        && self.borrows(&arm.expr.kind)
                        && !skip_immortal;
                    if retain_arm {
                        prelude.push_str(&format!(
                            "{}{} = {}_inc({});\n",
                            arm_pad, rtmp, rct, arm_val
                        ));
                    } else {
                        prelude.push_str(&format!("{}{} = {};\n", arm_pad, rtmp, arm_val));
                    }
                    self.emit_temp_drops_into(prelude, arm_indent);
                    if let Some(name) = secret_pattern_binding(&arm.pattern, &scrut_ty) {
                        prelude.push_str(&format!(
                            "{arm_pad}nc_secret_barrier(&{name}, sizeof({name}));\n{arm_pad}nc_zeroize(&{name}, sizeof({name}));\n"
                        ));
                    }
                    if arm.guard.is_some() {
                        prelude.push_str(&format!("{}    }}\n", pad));
                    }
                    prelude.push_str(&format!("{}}}\n", pad));
                }
                // The checker guarantees exhaustiveness (E207), but the C compiler
                // cannot see that the result is assigned on every path.
                let has_unguarded_wc = arms.iter().any(|arm| {
                    arm.guard.is_none()
                        && matches!(arm.pattern, Pattern::Wildcard | Pattern::Bind(_))
                });
                if let Some(mv) = &matched_var {
                    if !has_unguarded_wc {
                        prelude.push_str(&format!("{pad}if (!{}) {{ abort(); }}\n", mv));
                    }
                } else if !has_unguarded_wc {
                    prelude.push_str(&format!("{pad}else {{ abort(); }}\n"));
                }
                self.emit_scrutinee_drop(&scrut_ty, scrutinee, &stmp, &pad, prelude);
                if pqc::contains_secret(&scrut_ty) {
                    prelude.push_str(&format!(
                        "{pad}nc_secret_barrier(&{stmp}, sizeof({stmp}));\n{pad}nc_zeroize(&{stmp}, sizeof({stmp}));\n"
                    ));
                }
                rtmp
            }
            ExprKind::Range { .. } => "0".to_string(),
        }
    }

    /// Indexing a vector that an `if`, a slice or `remove` produced must release it,
    /// at the end of the statement: the element read from it is borrowed until
    /// its consumer has taken a reference of its own.
    fn release_indexed_temporary(
        &mut self,
        object: &Expr,
        ty: &Type,
        value: String,
        pad: &str,
        prelude: &mut String,
    ) -> String {
        let made_here = match &object.kind {
            ExprKind::If { .. } => true,
            ExprKind::MethodCall { method, .. } => method == SLICE_METHOD || method == PY_SLICE_METHOD || method == "remove",
            _ => false,
        };
        if !matches!(ty, Type::Vec(_)) || !made_here {
            return value;
        }
        let ct = self.c_type(ty);
        let tmp = self.fresh_tmp("stmp");
        prelude.push_str(&format!("{pad}{ct} {tmp} = {value};\n"));
        if let Some(top) = self.temp_drops.last_mut() {
            top.push((tmp.clone(), ct));
        }
        tmp
    }

    /// Evaluates one branch of an `if` expression into `result`, with its own
    /// temporaries, so that only the taken branch runs.
    fn emit_branch_value(
        &mut self,
        branch: &Expr,
        ty: &Type,
        result: &str,
        f: &FnDecl,
        indent: usize,
        prelude: &mut String,
    ) {
        let pad = "    ".repeat(indent);
        self.begin_temp_drops();
        let mut branch_pre = String::new();
        let value = self.emit_expr(branch, f, indent, &mut branch_pre);
        prelude.push_str(&branch_pre);
        let immortal = *ty == Type::Str && self.is_immortal_str_expr(&branch.kind);
        if self.is_managed_ty(ty) && self.borrows(&branch.kind) && !immortal {
            let ct = self.c_type(ty);
            prelude.push_str(&format!("{pad}{result} = {ct}_inc({value});\n"));
        } else {
            prelude.push_str(&format!("{pad}{result} = {value};\n"));
        }
        self.emit_temp_drops_into(prelude, indent);
    }

    fn emit_bit_count(&self, expr: &Expr, value: &str) -> String {
        if self.type_info.expr_types.get(&expr.span) == Some(&Type::U64) {
            format!("nc_u64_to_i64({value})")
        } else {
            format!("(int64_t)({value})")
        }
    }

    fn emit_integer_builtin_name(&self, name: &str) -> String {
        if matches!(
            name,
            "print_u8" | "print_u32" | "print_u64" | "arena_mark" | "arena_reset" | "signal_trap_int" | "signal_interrupted" | "str_ends_with" | "json_escape" | "utf8_char_count" | "regex_match" | "time_format_iso8601" | "tcp_listen" | "tcp_listen_addr" | "tcp_accept_timeout" | "tcp_close" | "io_poll_sleep_ms" | "tcp_read_exact_hex" | "http_set_sock_timeouts" | "reactor_new" | "reactor_add" | "reactor_mod" | "reactor_del" | "reactor_poll" | "reactor_poll_events" | "reactor_last_events" | "reactor_close" | "hwkey_close" | "deception_alert" | "deception_pow_verify" | "u8_to_i64" | "u32_to_i64"
                | "u64_to_i64" | "i64_to_u64" | "human_approve" | "autonomy_budget_check"
        ) && !self.module.functions.iter().any(|fun| fun.name == name)
        {
            format!("nc_{name}")
        } else if matches!(name, "ai_embed" | "ml_dot" | "ml_cosine_sim")
            && !self.module.functions.iter().any(|fun| fun.name == name)
        {
            format!("nc_stdlib_{name}")
        } else if let Some(fun) = self.module.functions.iter().find(|fun| fun.name == name && fun.is_extern) {
            fun.link_name.clone().unwrap_or_else(|| crate::loader::extern_link_name(name).to_string())
        } else if let Some(fun) = self.module.functions.iter().find(|fun| fun.name == name && fun.is_c_abi) {
            fun.export_name.clone().unwrap_or_else(|| fun.name.clone())
        } else {
            format!("nc_fn_{name}")
        }
    }
}

#[allow(dead_code)]
fn pattern_binding(pattern: &Pattern) -> Option<&str> {
    match pattern {
        Pattern::EnumVariant { binding, .. }
        | Pattern::OptSome(binding)
        | Pattern::ResOk(binding)
        | Pattern::ResErr(binding) => binding.as_deref(),
        Pattern::Bind(name) => Some(name.as_str()),
        Pattern::OptNone
        | Pattern::Int(_)
        | Pattern::Str(_)
        | Pattern::Wildcard
        | Pattern::OptSomeNested(_)
        | Pattern::ResOkNested(_)
        | Pattern::ResErrNested(_)
        | Pattern::EnumVariantNested { .. }
        | Pattern::Struct { .. }
        | Pattern::Or(_) => None,
    }
}

fn secret_pattern_binding<'a>(pattern: &'a Pattern, ty: &Type) -> Option<&'a str> {
    let (binding, payload) = match (pattern, ty) {
        (Pattern::ResOk(name), Type::Res(ok, _)) => (name, ok),
        (Pattern::ResErr(name), Type::Res(_, err)) => (name, err),
        (Pattern::OptSome(name), Type::Opt(inner)) => (name, inner),
        _ => return None,
    };
    binding.as_deref().filter(|_| pqc::contains_secret(payload))
}

fn contains_c_ident(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let nlen = needle.len();
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(needle) {
        let pos = start + rel;
        let before_ok = pos == 0 || !is_ident(bytes[pos - 1]);
        let after = pos + nlen;
        let after_ok = after == bytes.len() || !is_ident(bytes[after]);
        if before_ok && after_ok {
            return true;
        }
        start = pos + 1;
    }
    false
}

fn collect_stmts_mocked_ops(stmts: &[Stmt], out: &mut HashSet<String>) {
    for s in stmts {
        match s {
            Stmt::Mock { handlers, body, .. } => {
                for h in handlers {
                    out.insert(h.op_name.clone());
                }
                collect_stmts_mocked_ops(body, out);
            }
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_stmts_mocked_ops(then_body, out);
                collect_stmts_mocked_ops(else_body, out);
            }
            Stmt::While { body, .. } | Stmt::For { body, .. } | Stmt::Scope { body, .. } => {
                collect_stmts_mocked_ops(body, out);
            }
            Stmt::Match { arms, .. } => {
                for arm in arms {
                    collect_stmts_mocked_ops(&arm.body, out);
                }
            }
            _ => {}
        }
    }
}

fn collect_module_mocked_ops(module: &Module) -> HashSet<String> {
    let mut ops = HashSet::new();
    for f in &module.functions {
        collect_stmts_mocked_ops(&f.body, &mut ops);
    }
    ops
}

pub(crate) fn module_has_mock(module: &Module) -> bool {
    !collect_module_mocked_ops(module).is_empty()
}

impl<'a> CGen<'a> {
    fn emit_mock_restores(&mut self, pad: &str) {
        for frame in self.mock_restore_stack.iter().rev() {
            for (op, prev_active, prev_fn) in frame.iter().rev() {
                self.out.push_str(&format!(
                    "{}__nc_mock_active_{} = {};\n",
                    pad, op, prev_active
                ));
                self.out.push_str(&format!(
                    "{}__nc_mock_fn_{} = {};\n",
                    pad, op, prev_fn
                ));
            }
        }
    }

    fn emit_mock_defs(&mut self) {
        let mut ops: Vec<String> = self.mocked_ops.iter().cloned().collect();
        ops.sort();
        for op in &ops {
            let Some((_, params, ret)) = crate::checker::mock_op_spec(op) else {
                continue;
            };
            let fn_ty = Type::Fn(params.clone(), Box::new(ret.clone()), Vec::new());
            let fn_ct = self.c_type(&fn_ty);
            let ret_ct = self.c_type(&ret);
            self.out.push_str(&format!(
                "static bool __nc_mock_active_{op} = false;\nstatic {fn_ct} __nc_mock_fn_{op};\n"
            ));
            let c_params: Vec<String> = params
                .iter()
                .enumerate()
                .map(|(i, t)| format!("{} __a{}", self.c_type(t), i))
                .collect();
            let p_str = if c_params.is_empty() {
                "void".to_string()
            } else {
                c_params.join(", ")
            };
            let call_args: Vec<String> = (0..params.len()).map(|i| format!("__a{}", i)).collect();
            let mut fn_call_args = vec![format!("__nc_mock_fn_{op}.env")];
            fn_call_args.extend(call_args.iter().cloned());
            let fallback = match op.as_str() {
                "clock_now_ms" => "return nc_clock_now_ms();".to_string(),
                "clock_now_s" => "return nc_clock_now_s();".to_string(),
                "clock_now_ns" => "return nc_clock_now_ns();".to_string(),
                "env_get" => "if (nc_mock_env_get_fn != NULL) { return ((nc_opt_str (*)(void*, nc_str))nc_mock_env_get_fn)(nc_mock_env_get_env, __a0); } nc_str v = nc_raw_env_get(__a0); return v ? nc_opt_str_some(v) : nc_opt_str_none();".to_string(),
                "fs_read" => "if (nc_mock_fs_read_fn != NULL) { return ((nc_res_str_str (*)(void*, nc_str))nc_mock_fs_read_fn)(nc_mock_fs_read_env, __a0); } char* b = nc_raw_fs_read(__a0); return b ? nc_res_str_str_ok(b) : nc_res_str_str_err(\"fs_read failed\");".to_string(),
                "fs_write" => "int64_t n = nc_raw_fs_write(__a0, __a1); return n >= 0 ? nc_res_i64_str_ok(n) : nc_res_i64_str_err(\"fs_write failed\");".to_string(),
                "http_get" => "if (nc_mock_http_get_fn != NULL) { return ((nc_res_str_str (*)(void*, nc_str))nc_mock_http_get_fn)(nc_mock_http_get_env, __a0); } char* b = nc_raw_http_get(__a0); return b ? nc_res_str_str_ok(b) : nc_res_str_str_err(\"http_get failed\");".to_string(),
                "http_post" => "char* b = nc_raw_http_post(__a0, __a1); return b ? nc_res_str_str_ok(b) : nc_res_str_str_err(\"http_post failed\");".to_string(),
                "print" => "nc_print(__a0);".to_string(),
                "csprng_u64" => "return nc_csprng_u64();".to_string(),
                _ => continue,
            };
            if ret == Type::Unit {
                self.out.push_str(&format!(
                    "static inline void __nc_call_{op}({p_str}) {{\n    if (__nc_mock_active_{op}) {{ __nc_mock_fn_{op}.fn({}); return; }}\n    {fallback}\n}}\n",
                    fn_call_args.join(", ")
                ));
            } else {
                self.out.push_str(&format!(
                    "static inline {ret_ct} __nc_call_{op}({p_str}) {{\n    if (__nc_mock_active_{op}) {{ return __nc_mock_fn_{op}.fn({}); }}\n    {fallback}\n}}\n",
                    fn_call_args.join(", ")
                ));
            }
        }
        self.out.push_str("static void nc_reset_mocks(void) {\n");
        for op in &ops {
            self.out
                .push_str(&format!("    __nc_mock_active_{op} = false;\n"));
        }
        self.out.push_str("}\n\n");
    }

    // --- Wave 13 Track 3: Higher-Order & Closures ---
    #[allow(clippy::too_many_arguments)]
    fn emit_vec_hof_method(
        &mut self,
        call_expr: &Expr,
        receiver: &Expr,
        recv_ty: &Type,
        rc: &str,
        method: &str,
        args: &[Expr],
        f: &FnDecl,
        indent: usize,
        prelude: &mut String,
    ) -> String {
        let pad = "    ".repeat(indent);
        let elem_ty = match recv_ty {
            Type::Vec(inner) => (**inner).clone(),
            _ => return rc.to_string(),
        };
        let vc = self.c_type(recv_ty);
        let elem_ct = self.c_type(&elem_ty);
        let src = self.maybe_materialize_temp(receiver, rc.to_string(), indent, prelude);
        let idx = self.fresh_tmp("hi");
        let len_tmp = self.fresh_tmp("hlen");

        match method {
            "map" => {
                let fn_arg = &args[0];
                let fn_ty = self
                    .type_info
                    .expr_types
                    .get(&fn_arg.span)
                    .cloned()
                    .unwrap_or_else(|| Type::Fn(vec![elem_ty.clone()], Box::new(elem_ty.clone()), Vec::new()));
                let fn_ct = self.c_type(&fn_ty);
                let out_ty = self
                    .type_info
                    .expr_types
                    .get(&call_expr.span)
                    .cloned()
                    .unwrap_or_else(|| recv_ty.clone());
                let out_vc = self.c_type(&out_ty);
                let out_elem_ty = match &out_ty {
                    Type::Vec(inner) => (**inner).clone(),
                    _ => elem_ty.clone(),
                };
                let out_elem_ct = self.c_type(&out_elem_ty);

                let fn_c = self.emit_expr(fn_arg, f, indent, prelude);
                let fn_tmp = self.fresh_tmp("hfn");
                prelude.push_str(&format!("{pad}{fn_ct} {fn_tmp} = {fn_c};\n"));
                let out = self.fresh_tmp("hmap");
                let ev = self.fresh_tmp("he");
                let mv = self.fresh_tmp("hm");
                prelude.push_str(&format!("{pad}{out_vc} {out} = {out_vc}_new();\n"));
                prelude.push_str(&format!("{pad}int64_t {len_tmp} = {vc}_len({src});\n"));
                prelude.push_str(&format!(
                    "{pad}for (int64_t {idx} = 0; {idx} < {len_tmp}; {idx}++) {{\n"
                ));
                prelude.push_str(&format!("{pad}    {elem_ct} {ev} = {vc}_at({src}, {idx});\n"));
                prelude.push_str(&format!(
                    "{pad}    {out_elem_ct} {mv} = {fn_tmp}.fn({fn_tmp}.env, {ev});\n"
                ));
                prelude.push_str(&format!("{pad}    {out} = {out_vc}_push({out}, {mv});\n"));
                if self.is_managed_ty(&out_elem_ty) {
                    prelude.push_str(&format!("{pad}    {out_elem_ct}_dec({mv});\n"));
                }
                prelude.push_str(&format!("{pad}}}\n"));
                if !self.borrows(&fn_arg.kind) {
                    prelude.push_str(&format!("{pad}{fn_ct}_dec({fn_tmp});\n"));
                }
                out
            }
            "filter" => {
                let fn_arg = &args[0];
                let fn_ty = self
                    .type_info
                    .expr_types
                    .get(&fn_arg.span)
                    .cloned()
                    .unwrap_or_else(|| Type::Fn(vec![elem_ty.clone()], Box::new(Type::Bool), Vec::new()));
                let fn_ct = self.c_type(&fn_ty);

                let fn_c = self.emit_expr(fn_arg, f, indent, prelude);
                let fn_tmp = self.fresh_tmp("hfn");
                prelude.push_str(&format!("{pad}{fn_ct} {fn_tmp} = {fn_c};\n"));
                let out = self.fresh_tmp("hfilt");
                let ev = self.fresh_tmp("he");
                prelude.push_str(&format!("{pad}{vc} {out} = {vc}_new();\n"));
                prelude.push_str(&format!("{pad}int64_t {len_tmp} = {vc}_len({src});\n"));
                prelude.push_str(&format!(
                    "{pad}for (int64_t {idx} = 0; {idx} < {len_tmp}; {idx}++) {{\n"
                ));
                prelude.push_str(&format!("{pad}    {elem_ct} {ev} = {vc}_at({src}, {idx});\n"));
                prelude.push_str(&format!(
                    "{pad}    if ({fn_tmp}.fn({fn_tmp}.env, {ev})) {{ {out} = {vc}_push({out}, {ev}); }}\n"
                ));
                prelude.push_str(&format!("{pad}}}\n"));
                if !self.borrows(&fn_arg.kind) {
                    prelude.push_str(&format!("{pad}{fn_ct}_dec({fn_tmp});\n"));
                }
                out
            }
            "fold" => {
                let init_arg = &args[0];
                let fn_arg = &args[1];
                let acc_ty = self
                    .type_info
                    .expr_types
                    .get(&call_expr.span)
                    .cloned()
                    .unwrap_or_else(|| {
                        self.type_info
                            .expr_types
                            .get(&init_arg.span)
                            .cloned()
                            .unwrap_or(Type::I64)
                    });
                let acc_ct = self.c_type(&acc_ty);
                let fn_ty = self
                    .type_info
                    .expr_types
                    .get(&fn_arg.span)
                    .cloned()
                    .unwrap_or_else(|| {
                        Type::Fn(
                            vec![acc_ty.clone(), elem_ty.clone()],
                            Box::new(acc_ty.clone()),
                            Vec::new(),
                        )
                    });
                let fn_ct = self.c_type(&fn_ty);

                let init_c = self.emit_expr(init_arg, f, indent, prelude);
                let acc = self.fresh_tmp("hacc");
                prelude.push_str(&format!("{pad}{acc_ct} {acc} = {init_c};\n"));
                if self.is_managed_ty(&acc_ty)
                    && (self.borrows(&init_arg.kind)
                        || self.is_immortal_str_expr(&init_arg.kind))
                {
                    prelude.push_str(&format!("{pad}{acc} = {acc_ct}_inc({acc});\n"));
                }
                let fn_c = self.emit_expr(fn_arg, f, indent, prelude);
                let fn_tmp = self.fresh_tmp("hfn");
                prelude.push_str(&format!("{pad}{fn_ct} {fn_tmp} = {fn_c};\n"));
                let ev = self.fresh_tmp("he");
                let next = self.fresh_tmp("hnext");
                prelude.push_str(&format!("{pad}int64_t {len_tmp} = {vc}_len({src});\n"));
                prelude.push_str(&format!(
                    "{pad}for (int64_t {idx} = 0; {idx} < {len_tmp}; {idx}++) {{\n"
                ));
                prelude.push_str(&format!("{pad}    {elem_ct} {ev} = {vc}_at({src}, {idx});\n"));
                prelude.push_str(&format!(
                    "{pad}    {acc_ct} {next} = {fn_tmp}.fn({fn_tmp}.env, {acc}, {ev});\n"
                ));
                if self.is_managed_ty(&acc_ty) {
                    prelude.push_str(&format!("{pad}    {acc_ct}_dec({acc});\n"));
                }
                prelude.push_str(&format!("{pad}    {acc} = {next};\n"));
                prelude.push_str(&format!("{pad}}}\n"));
                if !self.borrows(&fn_arg.kind) {
                    prelude.push_str(&format!("{pad}{fn_ct}_dec({fn_tmp});\n"));
                }
                acc
            }
            "any" | "all" => {
                let is_any = method == "any";
                let fn_arg = &args[0];
                let fn_ty = self
                    .type_info
                    .expr_types
                    .get(&fn_arg.span)
                    .cloned()
                    .unwrap_or_else(|| Type::Fn(vec![elem_ty.clone()], Box::new(Type::Bool), Vec::new()));
                let fn_ct = self.c_type(&fn_ty);

                let fn_c = self.emit_expr(fn_arg, f, indent, prelude);
                let fn_tmp = self.fresh_tmp("hfn");
                prelude.push_str(&format!("{pad}{fn_ct} {fn_tmp} = {fn_c};\n"));
                let res = self.fresh_tmp("hres");
                let ev = self.fresh_tmp("he");
                prelude.push_str(&format!(
                    "{pad}bool {res} = {};\n",
                    if is_any { "false" } else { "true" }
                ));
                prelude.push_str(&format!("{pad}int64_t {len_tmp} = {vc}_len({src});\n"));
                prelude.push_str(&format!(
                    "{pad}for (int64_t {idx} = 0; {idx} < {len_tmp}; {idx}++) {{\n"
                ));
                prelude.push_str(&format!("{pad}    {elem_ct} {ev} = {vc}_at({src}, {idx});\n"));
                if is_any {
                    prelude.push_str(&format!(
                        "{pad}    if ({fn_tmp}.fn({fn_tmp}.env, {ev})) {{ {res} = true; break; }}\n"
                    ));
                } else {
                    prelude.push_str(&format!(
                        "{pad}    if (!{fn_tmp}.fn({fn_tmp}.env, {ev})) {{ {res} = false; break; }}\n"
                    ));
                }
                prelude.push_str(&format!("{pad}}}\n"));
                if !self.borrows(&fn_arg.kind) {
                    prelude.push_str(&format!("{pad}{fn_ct}_dec({fn_tmp});\n"));
                }
                res
            }
            "find" => {
                let fn_arg = &args[0];
                let fn_ty = self
                    .type_info
                    .expr_types
                    .get(&fn_arg.span)
                    .cloned()
                    .unwrap_or_else(|| {
                        Type::Fn(vec![elem_ty.clone()], Box::new(Type::Bool), Vec::new())
                    });
                let fn_ct = self.c_type(&fn_ty);
                let opt_ty = Type::Opt(Box::new(elem_ty.clone()));
                let opt_ct = self.c_type(&opt_ty);

                let fn_c = self.emit_expr(fn_arg, f, indent, prelude);
                let fn_tmp = self.fresh_tmp("hfn");
                prelude.push_str(&format!("{pad}{fn_ct} {fn_tmp} = {fn_c};\n"));
                let res = self.fresh_tmp("hfind");
                let ev = self.fresh_tmp("he");
                prelude.push_str(&format!("{pad}{opt_ct} {res} = {opt_ct}_none();\n"));
                prelude.push_str(&format!("{pad}int64_t {len_tmp} = {vc}_len({src});\n"));
                prelude.push_str(&format!(
                    "{pad}for (int64_t {idx} = 0; {idx} < {len_tmp}; {idx}++) {{\n"
                ));
                prelude.push_str(&format!("{pad}    {elem_ct} {ev} = {vc}_at({src}, {idx});\n"));
                let some_val = if self.is_managed_ty(&elem_ty) {
                    format!("{elem_ct}_inc({ev})")
                } else {
                    ev.clone()
                };
                prelude.push_str(&format!(
                    "{pad}    if ({fn_tmp}.fn({fn_tmp}.env, {ev})) {{ {res} = {opt_ct}_some({some_val}); break; }}\n"
                ));
                prelude.push_str(&format!("{pad}}}\n"));
                if !self.borrows(&fn_arg.kind) {
                    prelude.push_str(&format!("{pad}{fn_ct}_dec({fn_tmp});\n"));
                }
                res
            }
            "count" => {
                let fn_arg = &args[0];
                let fn_ty = self
                    .type_info
                    .expr_types
                    .get(&fn_arg.span)
                    .cloned()
                    .unwrap_or_else(|| {
                        Type::Fn(vec![elem_ty.clone()], Box::new(Type::Bool), Vec::new())
                    });
                let fn_ct = self.c_type(&fn_ty);

                let fn_c = self.emit_expr(fn_arg, f, indent, prelude);
                let fn_tmp = self.fresh_tmp("hfn");
                prelude.push_str(&format!("{pad}{fn_ct} {fn_tmp} = {fn_c};\n"));
                let res = self.fresh_tmp("hcnt");
                let ev = self.fresh_tmp("he");
                prelude.push_str(&format!("{pad}int64_t {res} = 0;\n"));
                prelude.push_str(&format!("{pad}int64_t {len_tmp} = {vc}_len({src});\n"));
                prelude.push_str(&format!(
                    "{pad}for (int64_t {idx} = 0; {idx} < {len_tmp}; {idx}++) {{\n"
                ));
                prelude.push_str(&format!("{pad}    {elem_ct} {ev} = {vc}_at({src}, {idx});\n"));
                prelude.push_str(&format!(
                    "{pad}    if ({fn_tmp}.fn({fn_tmp}.env, {ev})) {{ {res}++; }}\n"
                ));
                prelude.push_str(&format!("{pad}}}\n"));
                if !self.borrows(&fn_arg.kind) {
                    prelude.push_str(&format!("{pad}{fn_ct}_dec({fn_tmp});\n"));
                }
                res
            }
            "flat_map" => {
                let fn_arg = &args[0];
                let out_ty = self
                    .type_info
                    .expr_types
                    .get(&call_expr.span)
                    .cloned()
                    .unwrap_or_else(|| recv_ty.clone());
                let out_vc = self.c_type(&out_ty);
                let out_elem_ty = match &out_ty {
                    Type::Vec(inner) => (**inner).clone(),
                    _ => elem_ty.clone(),
                };
                let out_elem_ct = self.c_type(&out_elem_ty);
                let fn_ty = self
                    .type_info
                    .expr_types
                    .get(&fn_arg.span)
                    .cloned()
                    .unwrap_or_else(|| {
                        Type::Fn(vec![elem_ty.clone()], Box::new(out_ty.clone()), Vec::new())
                    });
                let fn_ct = self.c_type(&fn_ty);

                let fn_c = self.emit_expr(fn_arg, f, indent, prelude);
                let fn_tmp = self.fresh_tmp("hfn");
                prelude.push_str(&format!("{pad}{fn_ct} {fn_tmp} = {fn_c};\n"));
                let out = self.fresh_tmp("hfmap");
                let ev = self.fresh_tmp("he");
                let mv = self.fresh_tmp("hinner");
                let mlen = self.fresh_tmp("hilen");
                let jidx = self.fresh_tmp("hj");
                let me = self.fresh_tmp("hie");
                prelude.push_str(&format!("{pad}{out_vc} {out} = {out_vc}_new();\n"));
                prelude.push_str(&format!("{pad}int64_t {len_tmp} = {vc}_len({src});\n"));
                prelude.push_str(&format!(
                    "{pad}for (int64_t {idx} = 0; {idx} < {len_tmp}; {idx}++) {{\n"
                ));
                prelude.push_str(&format!("{pad}    {elem_ct} {ev} = {vc}_at({src}, {idx});\n"));
                prelude.push_str(&format!(
                    "{pad}    {out_vc} {mv} = {fn_tmp}.fn({fn_tmp}.env, {ev});\n"
                ));
                prelude.push_str(&format!("{pad}    int64_t {mlen} = {out_vc}_len({mv});\n"));
                prelude.push_str(&format!(
                    "{pad}    for (int64_t {jidx} = 0; {jidx} < {mlen}; {jidx}++) {{\n"
                ));
                prelude.push_str(&format!(
                    "{pad}        {out_elem_ct} {me} = {out_vc}_at({mv}, {jidx});\n"
                ));
                prelude.push_str(&format!("{pad}        {out} = {out_vc}_push({out}, {me});\n"));
                prelude.push_str(&format!("{pad}    }}\n"));
                prelude.push_str(&format!("{pad}    {out_vc}_dec({mv});\n"));
                prelude.push_str(&format!("{pad}}}\n"));
                if !self.borrows(&fn_arg.kind) {
                    prelude.push_str(&format!("{pad}{fn_ct}_dec({fn_tmp});\n"));
                }
                out
            }
            _ => rc.to_string(),
        }
    }

    // --- Wave 15 Track 3: Zero-Allocation Lazy Iterator Fusion ---
    fn emit_fused_iter_pipeline(
        &mut self,
        call_expr: &Expr,
        receiver: &Expr,
        terminal: &str,
        term_args: &[Expr],
        f: &FnDecl,
        indent: usize,
        prelude: &mut String,
    ) -> String {
        enum IterStage<'a> {
            Filter {
                fn_arg: &'a Expr,
                elem_ty: Type,
            },
            Map {
                fn_arg: &'a Expr,
                in_ty: Type,
                out_ty: Type,
            },
            Take {
                n_arg: &'a Expr,
            },
            Skip {
                n_arg: &'a Expr,
            },
        }

        let pad = "    ".repeat(indent);

        // Unwind the lazy iterator chain backwards back to `<vec>.iter()`.
        let mut stages: Vec<IterStage<'_>> = Vec::new();
        let mut cur = receiver;
        let root_vec_expr: &Expr = loop {
            match &cur.kind {
                ExprKind::MethodCall {
                    receiver: inner_recv,
                    method,
                    args,
                } => match method.as_str() {
                    "iter" => {
                        break inner_recv;
                    }
                    "filter" => {
                        let elem_ty = match self.type_info.expr_types.get(&cur.span) {
                            Some(Type::Iter(inner)) => (**inner).clone(),
                            _ => Type::I64,
                        };
                        stages.push(IterStage::Filter {
                            fn_arg: &args[0],
                            elem_ty,
                        });
                        cur = inner_recv;
                    }
                    "map" => {
                        let in_ty = match self.type_info.expr_types.get(&inner_recv.span) {
                            Some(Type::Iter(inner)) => (**inner).clone(),
                            _ => Type::I64,
                        };
                        let out_ty = match self.type_info.expr_types.get(&cur.span) {
                            Some(Type::Iter(inner)) => (**inner).clone(),
                            _ => in_ty.clone(),
                        };
                        stages.push(IterStage::Map {
                            fn_arg: &args[0],
                            in_ty,
                            out_ty,
                        });
                        cur = inner_recv;
                    }
                    "take" => {
                        stages.push(IterStage::Take { n_arg: &args[0] });
                        cur = inner_recv;
                    }
                    "skip" => {
                        stages.push(IterStage::Skip { n_arg: &args[0] });
                        cur = inner_recv;
                    }
                    other => panic!("unsupported lazy iterator stage: {}", other),
                },
                _ => panic!("lazy iterator pipeline must originate from vec.iter()"),
            }
        };
        stages.reverse();

        let src_vec_ty = self
            .type_info
            .expr_types
            .get(&root_vec_expr.span)
            .cloned()
            .unwrap_or_else(|| Type::Vec(Box::new(Type::I64)));
        let src_elem_ty = match &src_vec_ty {
            Type::Vec(inner) => (**inner).clone(),
            _ => Type::I64,
        };
        let src_vc = self.c_type(&src_vec_ty);
        let src_elem_ct = self.c_type(&src_elem_ty);

        let src_raw = self.emit_expr(root_vec_expr, f, indent, prelude);
        let src = self.maybe_materialize_temp(root_vec_expr, src_raw, indent, prelude);

        // Pre-emit stage state variables & closures outside the fused loop.
        struct PreparedStage {
            kind: PreparedStageKind,
        }
        enum PreparedStageKind {
            Filter {
                fn_tmp: String,
            },
            Map {
                fn_tmp: String,
                out_ty: Type,
                out_ct: String,
            },
            Take {
                limit_tmp: String,
                seen_tmp: String,
            },
            Skip {
                limit_tmp: String,
                seen_tmp: String,
            },
        }

        let mut prepared_stages = Vec::with_capacity(stages.len());
        let mut owned_closures: Vec<(String, String)> = Vec::new(); // (c_type, tmp_var)

        for st in &stages {
            match st {
                IterStage::Filter { fn_arg, elem_ty } => {
                    let fn_ty = self
                        .type_info
                        .expr_types
                        .get(&fn_arg.span)
                        .cloned()
                        .unwrap_or_else(|| {
                            Type::Fn(vec![elem_ty.clone()], Box::new(Type::Bool), Vec::new())
                        });
                    let fn_ct = self.c_type(&fn_ty);
                    let fn_c = self.emit_expr(fn_arg, f, indent, prelude);
                    let fn_tmp = self.fresh_tmp("ifn");
                    prelude.push_str(&format!("{pad}{fn_ct} {fn_tmp} = {fn_c};\n"));
                    if !self.borrows(&fn_arg.kind) {
                        owned_closures.push((fn_ct, fn_tmp.clone()));
                    }
                    prepared_stages.push(PreparedStage {
                        kind: PreparedStageKind::Filter { fn_tmp },
                    });
                }
                IterStage::Map {
                    fn_arg,
                    in_ty,
                    out_ty,
                } => {
                    let fn_ty = self
                        .type_info
                        .expr_types
                        .get(&fn_arg.span)
                        .cloned()
                        .unwrap_or_else(|| {
                            Type::Fn(vec![in_ty.clone()], Box::new(out_ty.clone()), Vec::new())
                        });
                    let fn_ct = self.c_type(&fn_ty);
                    let fn_c = self.emit_expr(fn_arg, f, indent, prelude);
                    let fn_tmp = self.fresh_tmp("ifn");
                    prelude.push_str(&format!("{pad}{fn_ct} {fn_tmp} = {fn_c};\n"));
                    if !self.borrows(&fn_arg.kind) {
                        owned_closures.push((fn_ct, fn_tmp.clone()));
                    }
                    let out_ct = self.c_type(out_ty);
                    prepared_stages.push(PreparedStage {
                        kind: PreparedStageKind::Map {
                            fn_tmp,
                            out_ty: out_ty.clone(),
                            out_ct,
                        },
                    });
                }
                IterStage::Take { n_arg } => {
                    let n_c = self.emit_expr(n_arg, f, indent, prelude);
                    let limit_tmp = self.fresh_tmp("itakelim");
                    let seen_tmp = self.fresh_tmp("itakeseen");
                    prelude.push_str(&format!("{pad}int64_t {limit_tmp} = {n_c};\n"));
                    prelude.push_str(&format!("{pad}int64_t {seen_tmp} = 0;\n"));
                    prepared_stages.push(PreparedStage {
                        kind: PreparedStageKind::Take {
                            limit_tmp,
                            seen_tmp,
                        },
                    });
                }
                IterStage::Skip { n_arg } => {
                    let n_c = self.emit_expr(n_arg, f, indent, prelude);
                    let limit_tmp = self.fresh_tmp("iskiplim");
                    let seen_tmp = self.fresh_tmp("iskipseen");
                    prelude.push_str(&format!("{pad}int64_t {limit_tmp} = {n_c};\n"));
                    prelude.push_str(&format!("{pad}int64_t {seen_tmp} = 0;\n"));
                    prepared_stages.push(PreparedStage {
                        kind: PreparedStageKind::Skip {
                            limit_tmp,
                            seen_tmp,
                        },
                    });
                }
            }
        }

        // Determine final element type leaving the stage pipeline.
        let final_elem_ty = match self.type_info.expr_types.get(&receiver.span) {
            Some(Type::Iter(inner)) => (**inner).clone(),
            _ => src_elem_ty.clone(),
        };
        let final_elem_ct = self.c_type(&final_elem_ty);

        // Pre-emit terminal accumulator / closure outside the fused loop.
        let res_var: String;
        let mut term_fn_tmp = String::new();
        let mut acc_ty_opt: Option<Type> = None;
        let mut out_vc_opt: Option<String> = None;
        let mut opt_ct_opt: Option<String> = None;

        match terminal {
            "collect" => {
                let out_ty = Type::Vec(Box::new(final_elem_ty.clone()));
                let out_vc = self.c_type(&out_ty);
                res_var = self.fresh_tmp("icol");
                prelude.push_str(&format!("{pad}{out_vc} {res_var} = {out_vc}_new();\n"));
                out_vc_opt = Some(out_vc);
            }
            "count" => {
                res_var = self.fresh_tmp("icnt");
                prelude.push_str(&format!("{pad}int64_t {res_var} = 0;\n"));
            }
            "sum" => {
                res_var = self.fresh_tmp("isum");
                let zero = match final_elem_ty {
                    Type::F32 => "0.0f",
                    Type::F64 => "0.0",
                    _ => "0",
                };
                prelude.push_str(&format!("{pad}{final_elem_ct} {res_var} = {zero};\n"));
            }
            "fold" => {
                let init_arg = &term_args[0];
                let fn_arg = &term_args[1];
                let acc_ty = self
                    .type_info
                    .expr_types
                    .get(&call_expr.span)
                    .cloned()
                    .unwrap_or_else(|| {
                        self.type_info
                            .expr_types
                            .get(&init_arg.span)
                            .cloned()
                            .unwrap_or(Type::I64)
                    });
                let acc_ct = self.c_type(&acc_ty);
                let fn_ty = self
                    .type_info
                    .expr_types
                    .get(&fn_arg.span)
                    .cloned()
                    .unwrap_or_else(|| {
                        Type::Fn(
                            vec![acc_ty.clone(), final_elem_ty.clone()],
                            Box::new(acc_ty.clone()),
                            Vec::new(),
                        )
                    });
                let fn_ct = self.c_type(&fn_ty);
                let init_c = self.emit_expr(init_arg, f, indent, prelude);
                res_var = self.fresh_tmp("iacc");
                prelude.push_str(&format!("{pad}{acc_ct} {res_var} = {init_c};\n"));
                if self.is_managed_ty(&acc_ty)
                    && (self.borrows(&init_arg.kind)
                        || self.is_immortal_str_expr(&init_arg.kind))
                {
                    prelude.push_str(&format!("{pad}{res_var} = {acc_ct}_inc({res_var});\n"));
                }
                let fn_c = self.emit_expr(fn_arg, f, indent, prelude);
                term_fn_tmp = self.fresh_tmp("ifn");
                prelude.push_str(&format!("{pad}{fn_ct} {term_fn_tmp} = {fn_c};\n"));
                if !self.borrows(&fn_arg.kind) {
                    owned_closures.push((fn_ct, term_fn_tmp.clone()));
                }
                acc_ty_opt = Some(acc_ty);
            }
            "any" | "all" => {
                let is_any = terminal == "any";
                let fn_arg = &term_args[0];
                let fn_ty = self
                    .type_info
                    .expr_types
                    .get(&fn_arg.span)
                    .cloned()
                    .unwrap_or_else(|| {
                        Type::Fn(
                            vec![final_elem_ty.clone()],
                            Box::new(Type::Bool),
                            Vec::new(),
                        )
                    });
                let fn_ct = self.c_type(&fn_ty);
                let fn_c = self.emit_expr(fn_arg, f, indent, prelude);
                term_fn_tmp = self.fresh_tmp("ifn");
                prelude.push_str(&format!("{pad}{fn_ct} {term_fn_tmp} = {fn_c};\n"));
                if !self.borrows(&fn_arg.kind) {
                    owned_closures.push((fn_ct, term_fn_tmp.clone()));
                }
                res_var = self.fresh_tmp("ibool");
                prelude.push_str(&format!(
                    "{pad}bool {res_var} = {};\n",
                    if is_any { "false" } else { "true" }
                ));
            }
            "find" => {
                let fn_arg = &term_args[0];
                let fn_ty = self
                    .type_info
                    .expr_types
                    .get(&fn_arg.span)
                    .cloned()
                    .unwrap_or_else(|| {
                        Type::Fn(
                            vec![final_elem_ty.clone()],
                            Box::new(Type::Bool),
                            Vec::new(),
                        )
                    });
                let fn_ct = self.c_type(&fn_ty);
                let fn_c = self.emit_expr(fn_arg, f, indent, prelude);
                term_fn_tmp = self.fresh_tmp("ifn");
                prelude.push_str(&format!("{pad}{fn_ct} {term_fn_tmp} = {fn_c};\n"));
                if !self.borrows(&fn_arg.kind) {
                    owned_closures.push((fn_ct, term_fn_tmp.clone()));
                }
                let opt_ty = Type::Opt(Box::new(final_elem_ty.clone()));
                let opt_ct = self.c_type(&opt_ty);
                res_var = self.fresh_tmp("ifind");
                prelude.push_str(&format!("{pad}{opt_ct} {res_var} = {opt_ct}_none();\n"));
                opt_ct_opt = Some(opt_ct);
            }
            other => panic!("unsupported iterator terminal: {}", other),
        }

        // Emit ONE single fused C99 `for` loop!
        let idx = self.fresh_tmp("ii");
        let len_tmp = self.fresh_tmp("ilen");
        let mut cur_var = self.fresh_tmp("ie");
        let mut cur_ty = src_elem_ty.clone();
        let mut cur_ct = src_elem_ct.clone();
        let mut cur_owned = false; // vc_at() borrows element from source vec

        prelude.push_str(&format!("{pad}int64_t {len_tmp} = {src_vc}_len({src});\n"));
        prelude.push_str(&format!(
            "{pad}for (int64_t {idx} = 0; {idx} < {len_tmp}; {idx}++) {{\n"
        ));
        prelude.push_str(&format!(
            "{pad}    {cur_ct} {cur_var} = {src_vc}_at({src}, {idx});\n"
        ));

        for st in &prepared_stages {
            match &st.kind {
                PreparedStageKind::Skip {
                    limit_tmp,
                    seen_tmp,
                } => {
                    let dec_stmt = if cur_owned && self.is_managed_ty(&cur_ty) {
                        format!("{cur_ct}_dec({cur_var}); ")
                    } else {
                        String::new()
                    };
                    prelude.push_str(&format!(
                        "{pad}    if ({seen_tmp} < {limit_tmp}) {{ {seen_tmp}++; {dec_stmt}continue; }}\n"
                    ));
                }
                PreparedStageKind::Take {
                    limit_tmp,
                    seen_tmp,
                } => {
                    let dec_stmt = if cur_owned && self.is_managed_ty(&cur_ty) {
                        format!("{cur_ct}_dec({cur_var}); ")
                    } else {
                        String::new()
                    };
                    prelude.push_str(&format!(
                        "{pad}    if ({seen_tmp} >= {limit_tmp}) {{ {dec_stmt}break; }}\n"
                    ));
                    prelude.push_str(&format!("{pad}    {seen_tmp}++;\n"));
                }
                PreparedStageKind::Filter { fn_tmp } => {
                    let dec_stmt = if cur_owned && self.is_managed_ty(&cur_ty) {
                        format!("{cur_ct}_dec({cur_var}); ")
                    } else {
                        String::new()
                    };
                    prelude.push_str(&format!(
                        "{pad}    if (!{fn_tmp}.fn({fn_tmp}.env, {cur_var})) {{ {dec_stmt}continue; }}\n"
                    ));
                }
                PreparedStageKind::Map {
                    fn_tmp,
                    out_ty,
                    out_ct,
                } => {
                    let next_var = self.fresh_tmp("im");
                    prelude.push_str(&format!(
                        "{pad}    {out_ct} {next_var} = {fn_tmp}.fn({fn_tmp}.env, {cur_var});\n"
                    ));
                    if cur_owned && self.is_managed_ty(&cur_ty) {
                        prelude.push_str(&format!("{pad}    {cur_ct}_dec({cur_var});\n"));
                    }
                    cur_var = next_var;
                    cur_ty = out_ty.clone();
                    cur_ct = out_ct.clone();
                    cur_owned = true;
                }
            }
        }

        // Terminal consumer body inside the same fused loop.
        match terminal {
            "collect" => {
                let out_vc = out_vc_opt.as_ref().unwrap();
                prelude.push_str(&format!(
                    "{pad}    {res_var} = {out_vc}_push({res_var}, {cur_var});\n"
                ));
                if cur_owned && self.is_managed_ty(&cur_ty) {
                    prelude.push_str(&format!("{pad}    {cur_ct}_dec({cur_var});\n"));
                }
            }
            "count" => {
                prelude.push_str(&format!("{pad}    {res_var}++;\n"));
                if cur_owned && self.is_managed_ty(&cur_ty) {
                    prelude.push_str(&format!("{pad}    {cur_ct}_dec({cur_var});\n"));
                }
            }
            "sum" => {
                prelude.push_str(&format!("{pad}    {res_var} += {cur_var};\n"));
            }
            "fold" => {
                let acc_ty = acc_ty_opt.as_ref().unwrap();
                let acc_ct = self.c_type(acc_ty);
                let next_acc = self.fresh_tmp("inext");
                prelude.push_str(&format!(
                    "{pad}    {acc_ct} {next_acc} = {term_fn_tmp}.fn({term_fn_tmp}.env, {res_var}, {cur_var});\n"
                ));
                if self.is_managed_ty(acc_ty) {
                    prelude.push_str(&format!("{pad}    {acc_ct}_dec({res_var});\n"));
                }
                prelude.push_str(&format!("{pad}    {res_var} = {next_acc};\n"));
                if cur_owned && self.is_managed_ty(&cur_ty) {
                    prelude.push_str(&format!("{pad}    {cur_ct}_dec({cur_var});\n"));
                }
            }
            "any" => {
                let dec_stmt = if cur_owned && self.is_managed_ty(&cur_ty) {
                    format!("{cur_ct}_dec({cur_var}); ")
                } else {
                    String::new()
                };
                prelude.push_str(&format!(
                    "{pad}    if ({term_fn_tmp}.fn({term_fn_tmp}.env, {cur_var})) {{ {dec_stmt}{res_var} = true; break; }}\n"
                ));
                if cur_owned && self.is_managed_ty(&cur_ty) {
                    prelude.push_str(&format!("{pad}    {cur_ct}_dec({cur_var});\n"));
                }
            }
            "all" => {
                let dec_stmt = if cur_owned && self.is_managed_ty(&cur_ty) {
                    format!("{cur_ct}_dec({cur_var}); ")
                } else {
                    String::new()
                };
                prelude.push_str(&format!(
                    "{pad}    if (!{term_fn_tmp}.fn({term_fn_tmp}.env, {cur_var})) {{ {dec_stmt}{res_var} = false; break; }}\n"
                ));
                if cur_owned && self.is_managed_ty(&cur_ty) {
                    prelude.push_str(&format!("{pad}    {cur_ct}_dec({cur_var});\n"));
                }
            }
            "find" => {
                let opt_ct = opt_ct_opt.as_ref().unwrap();
                let some_val = if !self.is_managed_ty(&cur_ty) || cur_owned {
                    cur_var.clone()
                } else {
                    format!("{cur_ct}_inc({cur_var})")
                };
                prelude.push_str(&format!(
                    "{pad}    if ({term_fn_tmp}.fn({term_fn_tmp}.env, {cur_var})) {{ {res_var} = {opt_ct}_some({some_val}); break; }}\n"
                ));
                if cur_owned && self.is_managed_ty(&cur_ty) {
                    prelude.push_str(&format!("{pad}    {cur_ct}_dec({cur_var});\n"));
                }
            }
            _ => unreachable!(),
        }

        prelude.push_str(&format!("{pad}}}\n"));

        // Release all owned closure environments hoisted before the loop.
        for (fn_ct, fn_tmp) in owned_closures.into_iter().rev() {
            prelude.push_str(&format!("{pad}{fn_ct}_dec({fn_tmp});\n"));
        }

        res_var
    }
}

fn c_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) <= 0x1f || (c as u32) == 0x7f => {
                use std::fmt::Write;
                let _ = write!(out, "\\{:03o}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}



#[cfg(test)]
mod tests {
    use super::{c_escape, emit_c_with_options, os_only_names};

    fn asks_for_os_headers(body: &str) -> bool {
        let src = format!("mod t\n\npub fn main() -> i64 uses [IO, Clock, FS.Read, FS.Write] {{\n{body}\n    return 0\n}}\n");
        let tokens = crate::lexer::tokenize("t.nc", &src).expect("lex");
        let module = crate::parser::parse_module("t.nc", &tokens).expect("parse");
        let checked = crate::checker::check_module("t.nc", &module);
        assert!(checked.diags.is_empty(), "{:?}", checked.diags);
        emit_c_with_options(&module, &checked.type_info, false, false).contains("#define NC_NEEDS_OS_HEADERS 1")
    }

    #[test]
    fn only_programs_that_call_the_os_ask_for_its_headers() {
        // Every program pays for these headers on Windows if this check says yes too often.
        assert!(!asks_for_os_headers("    let mut m: map[str, i64] = map[str, i64]()\n    m.set(\"a\", 1)\n    print(\"hi\")"));
        assert!(asks_for_os_headers("    print(f\"{clock_now_ms()}\")"));
        assert!(asks_for_os_headers("    let ok = fs_rename(\"a\", \"b\")"));
    }

    #[test]
    fn os_only_names_come_from_the_markers_in_the_runtime() {
        let rt = include_str!("../runtime/nc_rt.h");
        let count = |marker: &str| rt.lines().filter(|l| l.ends_with(marker)).count();
        assert_eq!(count("/* NC_RT_OS_BEGIN */"), count("/* NC_RT_OS_END */"));
        let names = os_only_names(rt);
        for name in ["nc_clock_now_ms", "nc_scope", "nc_scope_spawn", "nc_cancel_token", "nc_raw_fs_list_dir", "nc_signal_interrupted"] {
            assert!(names.contains(name), "{name} is missing from {names:?}");
        }
        assert!(!names.contains("nc_raw_fs_read"));
    }

    #[test]
    fn c_escape_escapes_ascii_control_bytes_as_octal() {
        assert_eq!(c_escape("\x1b[31mhi\x07\x7f\n\t\"\\"), "\\033[31mhi\\007\\177\\n\\t\\\"\\\\");
    }
}
