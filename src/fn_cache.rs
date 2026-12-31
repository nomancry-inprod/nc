#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::ast::{
    BinOp, Expr, ExprKind, FStrPart, FnDecl, LinkSpec, MatchArm, MatchExprArm, MockHandler, Module,
    Param, Pattern, PostContract, PreContract, RouteAttr, Stmt, Type, UnaryOp,
};
use crate::content_hash::hash_module_ast;

const FNV_PRIME_64: u64 = 0x0000_0100_0000_01b3;
const FNV_OFFSET_64_LO: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_OFFSET_64_HI: u64 = 0x8422_2325_cbf2_9ce4;

/// Dual-lane 64-bit FNV-1a hasher producing a 128-bit digest as 32 lowercase hex chars.
struct Hasher128 {
    lo: u64,
    hi: u64,
}

impl Hasher128 {
    fn new() -> Self {
        Self {
            lo: FNV_OFFSET_64_LO,
            hi: FNV_OFFSET_64_HI,
        }
    }

    fn write_byte(&mut self, b: u8) {
        self.lo ^= b as u64;
        self.lo = self.lo.wrapping_mul(FNV_PRIME_64);

        self.hi ^= (b ^ 0x9e) as u64;
        self.hi = self.hi.wrapping_mul(FNV_PRIME_64);
    }

    fn write_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.write_byte(b);
        }
    }

    fn write_tag(&mut self, tag: &str) {
        self.write_str(tag);
    }

    fn write_u64(&mut self, v: u64) {
        self.write_bytes(&v.to_le_bytes());
    }

    fn write_i64(&mut self, v: i64) {
        self.write_bytes(&v.to_le_bytes());
    }

    fn write_usize(&mut self, v: usize) {
        self.write_u64(v as u64);
    }

    fn write_bool(&mut self, v: bool) {
        self.write_byte(if v { 1 } else { 0 });
    }

    fn write_str(&mut self, s: &str) {
        self.write_usize(s.len());
        self.write_bytes(s.as_bytes());
    }

    fn write_opt_str(&mut self, s: &Option<String>) {
        match s {
            Some(v) => {
                self.write_byte(1);
                self.write_str(v);
            }
            None => self.write_byte(0),
        }
    }

    fn finish_hex(self) -> String {
        format!("{:016x}{:016x}", self.hi, self.lo)
    }
}

/// Content-addressed cache metadata for a single function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FnCacheEntry {
    pub fn_name: String,
    pub fn_hash: String,
    pub sig_hash: String,
    pub body_hash: String,
    pub artifact_key: String,
}

/// Per-module manifest of content-addressed function cache entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FnCacheManifest {
    pub module_name: String,
    pub entries: BTreeMap<String, FnCacheEntry>,
}

/// Incremental compilation status of a function relative to a previous manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FnCacheStatus {
    /// Function hash is unchanged; cached artifact can be reused as-is.
    Hit,
    /// Signature is unchanged, only the function body changed.
    BodyOnlyDirty,
    /// Function signature (or attributes/contracts/capabilities) changed.
    SigDirty,
    /// Function was not present in the previous manifest.
    New,
}

/// Build a per-function content-addressed cache manifest for a parsed module.
///
/// Reuses `hash_module_ast` for each function's combined `fn_hash` and computes
/// separate `sig_hash` and `body_hash` digests to distinguish body-only edits
/// from signature changes.
pub fn build_fn_manifest(module: &Module) -> FnCacheManifest {
    let mod_hashes = hash_module_ast(module);
    let mut entries = BTreeMap::new();

    for f in &module.functions {
        let fn_hash = mod_hashes
            .fn_hashes
            .get(&f.name)
            .cloned()
            .unwrap_or_default();
        let sig_hash = compute_sig_hash(f);
        let body_hash = compute_body_hash(f);
        let artifact_key = format!("{}:{}:{}", module.name, f.name, fn_hash);

        entries.insert(
            f.name.clone(),
            FnCacheEntry {
                fn_name: f.name.clone(),
                fn_hash,
                sig_hash,
                body_hash,
                artifact_key,
            },
        );
    }

    FnCacheManifest {
        module_name: module.name.clone(),
        entries,
    }
}

/// Compare `next` against `prev` and classify every function in `next`.
pub fn diff_fn_manifest(
    prev: &FnCacheManifest,
    next: &FnCacheManifest,
) -> BTreeMap<String, FnCacheStatus> {
    let mut statuses = BTreeMap::new();

    for (name, next_entry) in &next.entries {
        let status = match prev.entries.get(name) {
            None => FnCacheStatus::New,
            Some(prev_entry) => {
                if prev_entry.fn_hash == next_entry.fn_hash {
                    FnCacheStatus::Hit
                } else if prev_entry.sig_hash != next_entry.sig_hash {
                    FnCacheStatus::SigDirty
                } else {
                    FnCacheStatus::BodyOnlyDirty
                }
            }
        };
        statuses.insert(name.clone(), status);
    }

    statuses
}

/// Serialize a `FnCacheManifest` to JSON and write it to `path`.
pub fn save_manifest_json(path: &Path, m: &FnCacheManifest) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "failed to create manifest parent directory '{}': {}",
                    parent.display(),
                    e
                )
            })?;
        }
    }

    let json = serialize_manifest_json(m);
    fs::write(path, json)
        .map_err(|e| format!("failed to write manifest '{}': {}", path.display(), e))
}

/// Read and deserialize a `FnCacheManifest` from a JSON file at `path`.
pub fn load_manifest_json(path: &Path) -> Result<FnCacheManifest, String> {
    let contents = fs::read_to_string(path)
        .map_err(|e| format!("failed to read manifest '{}': {}", path.display(), e))?;
    parse_manifest_json(&contents)
        .map_err(|e| format!("failed to parse manifest '{}': {}", path.display(), e))
}

fn compute_sig_hash(f: &FnDecl) -> String {
    let mut h = Hasher128::new();
    h.write_tag("sig");
    h.write_bool(f.is_pub);
    h.write_bool(f.is_extern);
    h.write_bool(f.is_c_abi);
    h.write_bool(f.is_variadic);
    h.write_bool(f.is_no_heap);
    h.write_bool(f.is_async);

    match &f.link {
        Some(link) => {
            h.write_byte(1);
            hash_link(&mut h, link);
        }
        None => h.write_byte(0),
    }
    h.write_opt_str(&f.link_name);
    h.write_opt_str(&f.export_name);

    h.write_usize(f.routes.len());
    for r in &f.routes {
        hash_route(&mut h, r);
    }

    h.write_str(&f.name);
    h.write_usize(f.type_params.len());
    for tp in &f.type_params {
        h.write_str(tp);
    }
    hash_type_param_bounds(&mut h, &f.type_param_bounds);

    h.write_usize(f.required_trait_impls.len());
    for (ty, trait_name, _span) in &f.required_trait_impls {
        hash_type(&mut h, ty);
        h.write_str(trait_name);
    }

    h.write_usize(f.params.len());
    for p in &f.params {
        hash_param(&mut h, p);
    }
    hash_type(&mut h, &f.ret_ty);

    let mut sorted_caps: Vec<&str> = f.uses.iter().map(String::as_str).collect();
    sorted_caps.sort_unstable();
    h.write_tag("uses");
    h.write_usize(sorted_caps.len());
    for cap in sorted_caps {
        h.write_str(cap);
    }

    h.write_usize(f.pre.len());
    for pre in &f.pre {
        hash_pre(&mut h, pre);
    }
    h.write_usize(f.post.len());
    for post in &f.post {
        hash_post(&mut h, post);
    }

    h.finish_hex()
}

fn compute_body_hash(f: &FnDecl) -> String {
    let mut h = Hasher128::new();
    h.write_tag("body");
    h.write_usize(f.body.len());
    for stmt in &f.body {
        hash_stmt(&mut h, stmt);
    }
    h.finish_hex()
}

fn hash_link(h: &mut Hasher128, link: &LinkSpec) {
    h.write_tag("link");
    h.write_opt_str(&link.lib);
    h.write_opt_str(&link.header);
    h.write_opt_str(&link.framework);
}

fn hash_route(h: &mut Hasher128, r: &RouteAttr) {
    h.write_tag("route");
    h.write_str(&r.method);
    h.write_str(&r.path);
}

fn hash_type_param_bounds(h: &mut Hasher128, bounds: &[(String, Vec<String>)]) {
    h.write_usize(bounds.len());
    for (param, traits) in bounds {
        h.write_str(param);
        h.write_usize(traits.len());
        for tr in traits {
            h.write_str(tr);
        }
    }
}

fn hash_param(h: &mut Hasher128, p: &Param) {
    h.write_tag("param");
    h.write_str(&p.name);
    hash_type(h, &p.ty);
}

fn hash_pre(h: &mut Hasher128, pre: &PreContract) {
    h.write_tag("pre");
    hash_expr(h, &pre.expr);
}

fn hash_post(h: &mut Hasher128, post: &PostContract) {
    h.write_tag("post");
    h.write_str(&post.result_name);
    hash_expr(h, &post.expr);
}

fn hash_type(h: &mut Hasher128, ty: &Type) {
    match ty {
        Type::I64 => h.write_tag("T:i64"),
        Type::U8 => h.write_tag("T:u8"),
        Type::U32 => h.write_tag("T:u32"),
        Type::U64 => h.write_tag("T:u64"),
        Type::F32 => h.write_tag("T:f32"),
        Type::F64 => h.write_tag("T:f64"),
        Type::Bool => h.write_tag("T:bool"),
        Type::Str => h.write_tag("T:str"),
        Type::Unit => h.write_tag("T:unit"),
        Type::Ptr => h.write_tag("T:ptr"),
        Type::PtrT(inner) => {
            h.write_tag("T:PtrT");
            hash_type(h, inner);
        }
        Type::MutPtrT(inner) => {
            h.write_tag("T:MutPtrT");
            hash_type(h, inner);
        }
        Type::CStr => h.write_tag("T:c_str"),
        Type::CInt => h.write_tag("T:c_int"),
        Type::CUInt => h.write_tag("T:c_uint"),
        Type::CLong => h.write_tag("T:c_long"),
        Type::CULong => h.write_tag("T:c_ulong"),
        Type::CShort => h.write_tag("T:c_short"),
        Type::CUShort => h.write_tag("T:c_ushort"),
        Type::CChar => h.write_tag("T:c_char"),
        Type::CUChar => h.write_tag("T:c_uchar"),
        Type::CSize => h.write_tag("T:c_size"),
        Type::CSSize => h.write_tag("T:c_ssize"),
        Type::CFloat => h.write_tag("T:c_float"),
        Type::CDouble => h.write_tag("T:c_double"),
        Type::CVoid => h.write_tag("T:c_void"),
        Type::Bytes(n) => {
            h.write_tag("T:bytes");
            h.write_usize(*n);
        }
        Type::Tensor(elem, dims) => {
            h.write_tag("T:tensor");
            hash_type(h, elem);
            h.write_usize(dims.len());
            for d in dims {
                h.write_usize(*d);
            }
        }
        Type::Secret(inner) => {
            h.write_tag("T:secret");
            hash_type(h, inner);
        }
        Type::Untrusted(inner) => {
            h.write_tag("T:untrusted");
            hash_type(h, inner);
        }
        Type::Canary(inner) => {
            h.write_tag("T:canary");
            hash_type(h, inner);
        }
        Type::Uncertain(inner) => {
            h.write_tag("T:uncertain");
            hash_type(h, inner);
        }
        Type::Named(n) => {
            h.write_tag("T:named");
            h.write_str(n);
        }
        Type::GenericInst(n, args) => {
            h.write_tag("T:generic");
            h.write_str(n);
            h.write_usize(args.len());
            for a in args {
                hash_type(h, a);
            }
        }
        Type::Opt(inner) => {
            h.write_tag("T:opt");
            hash_type(h, inner);
        }
        Type::Res(ok, err) => {
            h.write_tag("T:res");
            hash_type(h, ok);
            hash_type(h, err);
        }
        Type::Vec(inner) => {
            h.write_tag("T:vec");
            hash_type(h, inner);
        }
        Type::Iter(inner) => {
            h.write_tag("T:iter");
            hash_type(h, inner);
        }
        Type::Chan(inner) => {
            h.write_tag("T:chan");
            hash_type(h, inner);
        }
        Type::Task(inner) => {
            h.write_tag("T:task");
            hash_type(h, inner);
        }
        Type::Map(k, v) => {
            h.write_tag("T:map");
            hash_type(h, k);
            hash_type(h, v);
        }
        Type::Fn(params, ret, uses) => {
            h.write_tag("T:fn");
            h.write_usize(params.len());
            for p in params {
                hash_type(h, p);
            }
            hash_type(h, ret);
            let mut sorted_uses: Vec<&str> = uses.iter().map(String::as_str).collect();
            sorted_uses.sort_unstable();
            h.write_usize(sorted_uses.len());
            for u in sorted_uses {
                h.write_str(u);
            }
        }
        Type::DynTrait(n) => {
            h.write_tag("T:dyn");
            h.write_str(n);
        }
    }
}

fn hash_pattern(h: &mut Hasher128, pat: &Pattern) {
    match pat {
        Pattern::EnumVariant {
            enum_name,
            type_args,
            variant,
            binding,
        } => {
            h.write_tag("P:ev");
            h.write_str(enum_name);
            h.write_usize(type_args.len());
            for ta in type_args {
                hash_type(h, ta);
            }
            h.write_str(variant);
            h.write_opt_str(binding);
        }
        Pattern::EnumVariantNested {
            enum_name,
            type_args,
            variant,
            inner,
        } => {
            h.write_tag("P:evn");
            h.write_str(enum_name);
            h.write_usize(type_args.len());
            for ta in type_args {
                hash_type(h, ta);
            }
            h.write_str(variant);
            hash_pattern(h, inner);
        }
        Pattern::OptSome(b) => {
            h.write_tag("P:some");
            h.write_opt_str(b);
        }
        Pattern::OptSomeNested(inner) => {
            h.write_tag("P:somen");
            hash_pattern(h, inner);
        }
        Pattern::OptNone => h.write_tag("P:none"),
        Pattern::ResOk(b) => {
            h.write_tag("P:ok");
            h.write_opt_str(b);
        }
        Pattern::ResOkNested(inner) => {
            h.write_tag("P:okn");
            hash_pattern(h, inner);
        }
        Pattern::ResErr(b) => {
            h.write_tag("P:err");
            h.write_opt_str(b);
        }
        Pattern::ResErrNested(inner) => {
            h.write_tag("P:errn");
            hash_pattern(h, inner);
        }
        Pattern::Int(v) => {
            h.write_tag("P:int");
            h.write_i64(*v);
        }
        Pattern::Str(s) => {
            h.write_tag("P:str");
            h.write_str(s);
        }
        Pattern::Bind(name) => {
            h.write_tag("P:bind");
            h.write_str(name);
        }
        Pattern::Struct { name, fields } => {
            h.write_tag("P:struct");
            h.write_str(name);
            h.write_usize(fields.len());
            for (fname, fpat) in fields {
                h.write_str(fname);
                hash_pattern(h, fpat);
            }
        }
        Pattern::Or(pats) => {
            h.write_tag("P:or");
            h.write_usize(pats.len());
            for p in pats {
                hash_pattern(h, p);
            }
        }
        Pattern::Wildcard => h.write_tag("P:wild"),
    }
}

fn hash_opt_binop(h: &mut Hasher128, op: Option<BinOp>) {
    match op {
        Some(o) => {
            h.write_byte(1);
            hash_binop(h, o);
        }
        None => h.write_byte(0),
    }
}

fn hash_binop(h: &mut Hasher128, op: BinOp) {
    let code: u8 = match op {
        BinOp::Add => 1,
        BinOp::Sub => 2,
        BinOp::Mul => 3,
        BinOp::Div => 4,
        BinOp::Mod => 5,
        BinOp::Eq => 6,
        BinOp::Ne => 7,
        BinOp::Lt => 8,
        BinOp::Le => 9,
        BinOp::Gt => 10,
        BinOp::Ge => 11,
        BinOp::And => 12,
        BinOp::Or => 13,
        BinOp::BitAnd => 14,
        BinOp::BitOr => 15,
        BinOp::BitXor => 16,
        BinOp::Shl => 17,
        BinOp::Shr => 18,
        BinOp::Pow => 19,
    };
    h.write_byte(code);
}

fn hash_unaryop(h: &mut Hasher128, op: UnaryOp) {
    let code: u8 = match op {
        UnaryOp::Neg => 1,
        UnaryOp::Not => 2,
        UnaryOp::BitNot => 3,
    };
    h.write_byte(code);
}

fn hash_match_arm(h: &mut Hasher128, arm: &MatchArm) {
    h.write_tag("arm");
    hash_pattern(h, &arm.pattern);
    match &arm.guard {
        Some(g) => {
            h.write_byte(1);
            hash_expr(h, g);
        }
        None => h.write_byte(0),
    }
    h.write_usize(arm.body.len());
    for s in &arm.body {
        hash_stmt(h, s);
    }
}

fn hash_match_expr_arm(h: &mut Hasher128, arm: &MatchExprArm) {
    h.write_tag("earm");
    hash_pattern(h, &arm.pattern);
    match &arm.guard {
        Some(g) => {
            h.write_byte(1);
            hash_expr(h, g);
        }
        None => h.write_byte(0),
    }
    hash_expr(h, &arm.expr);
}

fn hash_mock_handler(h: &mut Hasher128, mh: &MockHandler) {
    h.write_tag("mock_handler");
    h.write_str(&mh.op_name);
    hash_expr(h, &mh.handler);
}

fn hash_stmt(h: &mut Hasher128, stmt: &Stmt) {
    match stmt {
        Stmt::Let {
            mutable,
            name,
            ty,
            value,
            ..
        } => {
            h.write_tag("S:let");
            h.write_bool(*mutable);
            h.write_str(name);
            match ty {
                Some(t) => {
                    h.write_byte(1);
                    hash_type(h, t);
                }
                None => h.write_byte(0),
            }
            hash_expr(h, value);
        }
        Stmt::Assign {
            name, value, op, ..
        } => {
            h.write_tag("S:assign");
            h.write_str(name);
            hash_opt_binop(h, *op);
            hash_expr(h, value);
        }
        Stmt::FieldAssign {
            object,
            fields,
            value,
            op,
            ..
        } => {
            h.write_tag("S:fassign");
            h.write_str(object);
            h.write_usize(fields.len());
            for f in fields {
                h.write_str(f);
            }
            hash_opt_binop(h, *op);
            hash_expr(h, value);
        }
        Stmt::IndexAssign {
            target, value, op, ..
        } => {
            h.write_tag("S:iassign");
            hash_expr(h, target);
            hash_opt_binop(h, *op);
            hash_expr(h, value);
        }
        Stmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            h.write_tag("S:if");
            hash_expr(h, cond);
            h.write_usize(then_body.len());
            for s in then_body {
                hash_stmt(h, s);
            }
            h.write_usize(else_body.len());
            for s in else_body {
                hash_stmt(h, s);
            }
        }
        Stmt::While {
            cond,
            invariants,
            body,
            ..
        } => {
            h.write_tag("S:while");
            hash_expr(h, cond);
            h.write_usize(invariants.len());
            for inv in invariants {
                hash_expr(h, inv);
            }
            h.write_usize(body.len());
            for s in body {
                hash_stmt(h, s);
            }
        }
        Stmt::For {
            var,
            val_var,
            iter,
            invariants,
            body,
            ..
        } => {
            h.write_tag("S:for");
            h.write_str(var);
            h.write_opt_str(val_var);
            hash_expr(h, iter);
            h.write_usize(invariants.len());
            for inv in invariants {
                hash_expr(h, inv);
            }
            h.write_usize(body.len());
            for s in body {
                hash_stmt(h, s);
            }
        }
        Stmt::Match {
            scrutinee, arms, ..
        } => {
            h.write_tag("S:match");
            hash_expr(h, scrutinee);
            h.write_usize(arms.len());
            for arm in arms {
                hash_match_arm(h, arm);
            }
        }
        Stmt::Scope { body, .. } => {
            h.write_tag("S:scope");
            h.write_usize(body.len());
            for s in body {
                hash_stmt(h, s);
            }
        }
        Stmt::Defer { body, .. } => {
            h.write_tag("S:defer");
            hash_stmt(h, body);
        }
        Stmt::Mock {
            capability,
            handlers,
            body,
            ..
        } => {
            h.write_tag("S:mock");
            h.write_opt_str(capability);
            h.write_usize(handlers.len());
            for mh in handlers {
                hash_mock_handler(h, mh);
            }
            h.write_usize(body.len());
            for s in body {
                hash_stmt(h, s);
            }
        }
        Stmt::Spawn { callee, args, .. } => {
            h.write_tag("S:spawn");
            h.write_str(callee);
            h.write_usize(args.len());
            for a in args {
                hash_expr(h, a);
            }
        }
        Stmt::Return { value, .. } => {
            h.write_tag("S:ret");
            match value {
                Some(e) => {
                    h.write_byte(1);
                    hash_expr(h, e);
                }
                None => h.write_byte(0),
            }
        }
        Stmt::Continue { .. } => h.write_tag("S:continue"),
        Stmt::Break { .. } => h.write_tag("S:break"),
        Stmt::Expr { expr, .. } => {
            h.write_tag("S:expr");
            hash_expr(h, expr);
        }
    }
}

fn hash_expr(h: &mut Hasher128, expr: &Expr) {
    match &expr.kind {
        ExprKind::Int(v) => {
            h.write_tag("E:int");
            h.write_i64(*v);
        }
        ExprKind::UInt(v) => {
            h.write_tag("E:uint");
            h.write_u64(*v);
        }
        ExprKind::Float(s) => {
            h.write_tag("E:float");
            h.write_str(s);
        }
        ExprKind::Bool(b) => {
            h.write_tag("E:bool");
            h.write_bool(*b);
        }
        ExprKind::Str(s) => {
            h.write_tag("E:str");
            h.write_str(s);
        }
        ExprKind::FStr(parts) => {
            h.write_tag("E:fstr");
            h.write_usize(parts.len());
            for p in parts {
                match p {
                    FStrPart::Literal(lit) => {
                        h.write_byte(0);
                        h.write_str(lit);
                    }
                    FStrPart::Expr(e) => {
                        h.write_byte(1);
                        hash_expr(h, e);
                    }
                }
            }
        }
        ExprKind::Ident(name) => {
            h.write_tag("E:ident");
            h.write_str(name);
        }
        ExprKind::Unary { op, expr } => {
            h.write_tag("E:unary");
            hash_unaryop(h, *op);
            hash_expr(h, expr);
        }
        ExprKind::Cast { expr, target_ty } => {
            h.write_tag("E:cast");
            hash_expr(h, expr);
            hash_type(h, target_ty);
        }
        ExprKind::Binary { op, left, right } => {
            h.write_tag("E:bin");
            hash_binop(h, *op);
            hash_expr(h, left);
            hash_expr(h, right);
        }
        ExprKind::Call { callee, args } => {
            h.write_tag("E:call");
            h.write_str(callee);
            h.write_usize(args.len());
            for a in args {
                hash_expr(h, a);
            }
        }
        ExprKind::StructLit {
            name,
            type_args,
            fields,
        } => {
            h.write_tag("E:slit");
            h.write_str(name);
            h.write_usize(type_args.len());
            for ta in type_args {
                hash_type(h, ta);
            }
            h.write_usize(fields.len());
            for (fname, fexpr) in fields {
                h.write_str(fname);
                hash_expr(h, fexpr);
            }
        }
        ExprKind::EnumLit {
            enum_name,
            type_args,
            variant,
            payload,
        } => {
            h.write_tag("E:elit");
            h.write_str(enum_name);
            h.write_usize(type_args.len());
            for ta in type_args {
                hash_type(h, ta);
            }
            h.write_str(variant);
            match payload {
                Some(e) => {
                    h.write_byte(1);
                    hash_expr(h, e);
                }
                None => h.write_byte(0),
            }
        }
        ExprKind::FieldAccess { object, field } => {
            h.write_tag("E:field");
            hash_expr(h, object);
            h.write_str(field);
        }
        ExprKind::MethodCall {
            receiver,
            method,
            args,
        } => {
            h.write_tag("E:method");
            hash_expr(h, receiver);
            h.write_str(method);
            h.write_usize(args.len());
            for a in args {
                hash_expr(h, a);
            }
        }
        ExprKind::Index { object, index } => {
            h.write_tag("E:index");
            hash_expr(h, object);
            hash_expr(h, index);
        }
        ExprKind::VecLit { elem_ty, elems } => {
            h.write_tag("E:vec");
            match elem_ty {
                Some(t) => {
                    h.write_byte(1);
                    hash_type(h, t);
                }
                None => h.write_byte(0),
            }
            h.write_usize(elems.len());
            for e in elems {
                hash_expr(h, e);
            }
        }
        ExprKind::MapLit { key_ty, val_ty } => {
            h.write_tag("E:map");
            hash_type(h, key_ty);
            hash_type(h, val_ty);
        }
        ExprKind::Range {
            start,
            end,
            inclusive,
        } => {
            h.write_tag("E:range");
            hash_expr(h, start);
            hash_expr(h, end);
            h.write_bool(*inclusive);
        }
        ExprKind::OptSome(inner) => {
            h.write_tag("E:some");
            hash_expr(h, inner);
        }
        ExprKind::OptNone => h.write_tag("E:none"),
        ExprKind::ResOk(inner) => {
            h.write_tag("E:ok");
            hash_expr(h, inner);
        }
        ExprKind::ResErr(inner) => {
            h.write_tag("E:err");
            hash_expr(h, inner);
        }
        ExprKind::Try(inner) => {
            h.write_tag("E:try");
            hash_expr(h, inner);
        }
        ExprKind::If {
            cond,
            then_expr,
            else_expr,
        } => {
            h.write_tag("E:if");
            hash_expr(h, cond);
            hash_expr(h, then_expr);
            hash_expr(h, else_expr);
        }
        ExprKind::MatchExpr { scrutinee, arms } => {
            h.write_tag("E:match");
            hash_expr(h, scrutinee);
            h.write_usize(arms.len());
            for arm in arms {
                hash_match_expr_arm(h, arm);
            }
        }
        ExprKind::Closure {
            params,
            ret_ty,
            uses,
            body,
        } => {
            h.write_tag("E:closure");
            h.write_usize(params.len());
            for p in params {
                hash_param(h, p);
            }
            hash_type(h, ret_ty);
            let mut sorted_uses: Vec<&str> = uses.iter().map(String::as_str).collect();
            sorted_uses.sort_unstable();
            h.write_usize(sorted_uses.len());
            for u in sorted_uses {
                h.write_str(u);
            }
            h.write_usize(body.len());
            for s in body {
                hash_stmt(h, s);
            }
        }
        ExprKind::Spawn(inner) => {
            h.write_tag("E:spawn");
            hash_expr(h, inner);
        }
        ExprKind::Await(inner) => {
            h.write_tag("E:await");
            hash_expr(h, inner);
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal std-only JSON serializer / parser for FnCacheManifest
// ---------------------------------------------------------------------------

fn json_escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn serialize_manifest_json(m: &FnCacheManifest) -> String {
    let mut out = String::new();
    out.push_str("{\n  \"module_name\": \"");
    out.push_str(&json_escape_str(&m.module_name));
    out.push_str("\",\n  \"entries\": {");

    let mut first = true;
    for (key, entry) in &m.entries {
        if !first {
            out.push(',');
        }
        first = false;
        out.push_str("\n    \"");
        out.push_str(&json_escape_str(key));
        out.push_str("\": {\n      \"fn_name\": \"");
        out.push_str(&json_escape_str(&entry.fn_name));
        out.push_str("\",\n      \"fn_hash\": \"");
        out.push_str(&json_escape_str(&entry.fn_hash));
        out.push_str("\",\n      \"sig_hash\": \"");
        out.push_str(&json_escape_str(&entry.sig_hash));
        out.push_str("\",\n      \"body_hash\": \"");
        out.push_str(&json_escape_str(&entry.body_hash));
        out.push_str("\",\n      \"artifact_key\": \"");
        out.push_str(&json_escape_str(&entry.artifact_key));
        out.push_str("\"\n    }");
    }

    if !m.entries.is_empty() {
        out.push_str("\n  ");
    }
    out.push_str("}\n}\n");
    out
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), String> {
        self.skip_ws();
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            Some(b) => Err(format!(
                "expected '{}' at byte {}, found '{}'",
                expected as char, self.pos, b as char
            )),
            None => Err(format!(
                "expected '{}' at byte {}, found EOF",
                expected as char, self.pos
            )),
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err(format!("truncated \\u escape at byte {}", self.pos));
        }
        let slice = &self.bytes[self.pos..self.pos + 4];
        let s = std::str::from_utf8(slice)
            .map_err(|_| format!("invalid utf-8 in \\u escape at byte {}", self.pos))?;
        let val = u16::from_str_radix(s, 16)
            .map_err(|_| format!("invalid hex digits '{}' in \\u escape", s))?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            } else if b == b'\\' {
                self.pos += 1;
                let esc = self
                    .peek()
                    .ok_or_else(|| format!("unterminated escape at byte {}", self.pos))?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{08}'),
                    b'f' => out.push('\u{0c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            // UTF-16 surrogate pair
                            if self.pos + 2 > self.bytes.len()
                                || self.bytes[self.pos] != b'\\'
                                || self.bytes[self.pos + 1] != b'u'
                            {
                                return Err(format!(
                                    "missing low surrogate after \\u{:04x} at byte {}",
                                    code, self.pos
                                ));
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(format!("invalid low surrogate \\u{:04x}", low));
                            }
                            let scalar = 0x10000
                                + (((code - 0xD800) as u32) << 10)
                                + ((low - 0xDC00) as u32);
                            let ch = char::from_u32(scalar)
                                .ok_or_else(|| format!("invalid unicode scalar 0x{:x}", scalar))?;
                            out.push(ch);
                        } else {
                            let ch = char::from_u32(code as u32)
                                .ok_or_else(|| format!("invalid unicode code unit 0x{:x}", code))?;
                            out.push(ch);
                        }
                    }
                    other => {
                        return Err(format!(
                            "invalid escape sequence '\\{}' at byte {}",
                            other as char, self.pos
                        ));
                    }
                }
            } else if b < 0x20 {
                return Err(format!(
                    "unescaped control byte 0x{:02x} in string at byte {}",
                    b, self.pos
                ));
            } else {
                // Consume a full UTF-8 character safely from the remaining slice.
                let rest = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| format!("invalid utf-8 in string at byte {}", self.pos))?;
                let ch = rest
                    .chars()
                    .next()
                    .ok_or_else(|| format!("unexpected EOF in string at byte {}", self.pos))?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_entry(&mut self) -> Result<FnCacheEntry, String> {
        let mut fn_name: Option<String> = None;
        let mut fn_hash: Option<String> = None;
        let mut sig_hash: Option<String> = None;
        let mut body_hash: Option<String> = None;
        let mut artifact_key: Option<String> = None;

        self.expect_byte(b'{')?;
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
        } else {
            loop {
                let k = self.parse_string()?;
                self.expect_byte(b':')?;
                let v = self.parse_string()?;
                match k.as_str() {
                    "fn_name" => fn_name = Some(v),
                    "fn_hash" => fn_hash = Some(v),
                    "sig_hash" => sig_hash = Some(v),
                    "body_hash" => body_hash = Some(v),
                    "artifact_key" => artifact_key = Some(v),
                    other => return Err(format!("unknown entry field '{}'", other)),
                }
                self.skip_ws();
                match self.peek() {
                    Some(b',') => self.pos += 1,
                    Some(b'}') => {
                        self.pos += 1;
                        break;
                    }
                    Some(b) => {
                        return Err(format!(
                            "expected ',' or '}}' in entry at byte {}, found '{}'",
                            self.pos, b as char
                        ));
                    }
                    None => return Err("unexpected EOF inside entry object".to_string()),
                }
            }
        }

        Ok(FnCacheEntry {
            fn_name: fn_name.ok_or_else(|| "missing field 'fn_name'".to_string())?,
            fn_hash: fn_hash.ok_or_else(|| "missing field 'fn_hash'".to_string())?,
            sig_hash: sig_hash.ok_or_else(|| "missing field 'sig_hash'".to_string())?,
            body_hash: body_hash.ok_or_else(|| "missing field 'body_hash'".to_string())?,
            artifact_key: artifact_key.ok_or_else(|| "missing field 'artifact_key'".to_string())?,
        })
    }

    fn parse_entries_map(&mut self) -> Result<BTreeMap<String, FnCacheEntry>, String> {
        let mut entries = BTreeMap::new();
        self.expect_byte(b'{')?;
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(entries);
        }

        loop {
            let key = self.parse_string()?;
            self.expect_byte(b':')?;
            let entry = self.parse_entry()?;
            entries.insert(key, entry);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(entries);
                }
                Some(b) => {
                    return Err(format!(
                        "expected ',' or '}}' in entries map at byte {}, found '{}'",
                        self.pos, b as char
                    ));
                }
                None => return Err("unexpected EOF inside entries map".to_string()),
            }
        }
    }

    fn parse_manifest(&mut self) -> Result<FnCacheManifest, String> {
        let mut module_name: Option<String> = None;
        let mut entries: Option<BTreeMap<String, FnCacheEntry>> = None;

        self.expect_byte(b'{')?;
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
        } else {
            loop {
                let k = self.parse_string()?;
                self.expect_byte(b':')?;
                match k.as_str() {
                    "module_name" => module_name = Some(self.parse_string()?),
                    "entries" => entries = Some(self.parse_entries_map()?),
                    other => return Err(format!("unknown manifest field '{}'", other)),
                }
                self.skip_ws();
                match self.peek() {
                    Some(b',') => self.pos += 1,
                    Some(b'}') => {
                        self.pos += 1;
                        break;
                    }
                    Some(b) => {
                        return Err(format!(
                            "expected ',' or '}}' in manifest at byte {}, found '{}'",
                            self.pos, b as char
                        ));
                    }
                    None => return Err("unexpected EOF inside manifest object".to_string()),
                }
            }
        }

        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(format!(
                "trailing characters after JSON manifest at byte {}",
                self.pos
            ));
        }

        Ok(FnCacheManifest {
            module_name: module_name.ok_or_else(|| "missing field 'module_name'".to_string())?,
            entries: entries.ok_or_else(|| "missing field 'entries'".to_string())?,
        })
    }
}

fn parse_manifest_json(input: &str) -> Result<FnCacheManifest, String> {
    let mut parser = JsonParser::new(input);
    parser.parse_manifest()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lexer::tokenize;
    use crate::parser::parse_module;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn manifest_from_src(src: &str) -> FnCacheManifest {
        let tokens = tokenize("test.nc", src).expect("lex should succeed");
        let module = parse_module("test.nc", &tokens).expect("parse should succeed");
        build_fn_manifest(&module)
    }

    fn temp_manifest_path(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be after epoch")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "nomancry_fn_cache_{}_{}_{}.json",
            label,
            std::process::id(),
            nanos
        ))
    }

    #[test]
    fn hit_when_unchanged_or_reformatted() {
        let v1 = r#"
mod demo

fn add(x: i64, y: i64) -> i64 {
    return x + y
}

fn const_val() -> i64 {
    return 42
}
"#;
        let v2 = r#"
// comment
mod demo

fn add(  x : i64 , y : i64 ) -> i64 {
    // inline comment
    return x +   y
}

fn const_val() -> i64 {
    return 42
}
"#;
        let m1 = manifest_from_src(v1);
        let m2 = manifest_from_src(v2);

        assert_eq!(m1.module_name, "demo");
        assert_eq!(m1.entries.len(), 2);

        let diff = diff_fn_manifest(&m1, &m2);
        assert_eq!(diff.get("add"), Some(&FnCacheStatus::Hit));
        assert_eq!(diff.get("const_val"), Some(&FnCacheStatus::Hit));
    }

    #[test]
    fn body_only_dirty_when_only_body_changes() {
        let v1 = r#"
mod math

fn keep(x: i64) -> i64 {
    return x * 2
}

fn calc(x: i64) -> i64 {
    return x + 1
}
"#;
        let v2 = r#"
mod math

fn keep(x: i64) -> i64 {
    return x * 2
}

fn calc(x: i64) -> i64 {
    return x + 99
}
"#;
        let m1 = manifest_from_src(v1);
        let m2 = manifest_from_src(v2);

        assert_eq!(m1.entries["calc"].sig_hash, m2.entries["calc"].sig_hash);
        assert_ne!(m1.entries["calc"].body_hash, m2.entries["calc"].body_hash);
        assert_ne!(m1.entries["calc"].fn_hash, m2.entries["calc"].fn_hash);
        assert_ne!(
            m1.entries["calc"].artifact_key,
            m2.entries["calc"].artifact_key
        );

        let diff = diff_fn_manifest(&m1, &m2);
        assert_eq!(diff.get("keep"), Some(&FnCacheStatus::Hit));
        assert_eq!(diff.get("calc"), Some(&FnCacheStatus::BodyOnlyDirty));
    }

    #[test]
    fn sig_dirty_when_signature_or_capability_changes() {
        let v1 = r#"
mod api

fn greet(x: i64) -> i64 {
    return x
}

fn io_op() -> i64 uses [fs] {
    return 1
}
"#;
        let v2 = r#"
mod api

fn greet(x: i64, y: i64) -> i64 {
    return x
}

fn io_op() -> i64 uses [fs, net] {
    return 1
}
"#;
        let m1 = manifest_from_src(v1);
        let m2 = manifest_from_src(v2);

        assert_ne!(m1.entries["greet"].sig_hash, m2.entries["greet"].sig_hash);
        assert_eq!(m1.entries["greet"].body_hash, m2.entries["greet"].body_hash);
        assert_ne!(m1.entries["io_op"].sig_hash, m2.entries["io_op"].sig_hash);

        let diff = diff_fn_manifest(&m1, &m2);
        assert_eq!(diff.get("greet"), Some(&FnCacheStatus::SigDirty));
        assert_eq!(diff.get("io_op"), Some(&FnCacheStatus::SigDirty));
    }

    #[test]
    fn new_fn_detected_accurately() {
        let v1 = r#"
mod grow

fn existing() -> i64 {
    return 1
}
"#;
        let v2 = r#"
mod grow

fn existing() -> i64 {
    return 1
}

fn added() -> i64 {
    return 2
}
"#;
        let m1 = manifest_from_src(v1);
        let m2 = manifest_from_src(v2);

        let diff = diff_fn_manifest(&m1, &m2);
        assert_eq!(diff.get("existing"), Some(&FnCacheStatus::Hit));
        assert_eq!(diff.get("added"), Some(&FnCacheStatus::New));
    }

    #[test]
    fn roundtrip_save_and_load_manifest_json() {
        let src = r#"
mod persist

fn alpha(x: i64) -> i64 {
    return x + 1
}

fn beta() -> i64 {
    return 7
}
"#;
        let manifest = manifest_from_src(src);
        let path = temp_manifest_path("roundtrip");

        save_manifest_json(&path, &manifest).expect("save should succeed");
        let loaded = load_manifest_json(&path).expect("load should succeed");
        let _ = fs::remove_file(&path);

        assert_eq!(manifest, loaded);
    }

    #[test]
    fn roundtrip_escapes_special_chars_and_empty_entries() {
        let mut entries = BTreeMap::new();
        entries.insert(
            "fn\"with\\slash".to_string(),
            FnCacheEntry {
                fn_name: "fn\"with\\slash".to_string(),
                fn_hash: "0123456789abcdef0123456789abcdef".to_string(),
                sig_hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                body_hash: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
                artifact_key: "mod\nline\t\"key\"".to_string(),
            },
        );
        let manifest = FnCacheManifest {
            module_name: "weird\"mod\\name".to_string(),
            entries,
        };
        let path = temp_manifest_path("escaped");
        save_manifest_json(&path, &manifest).expect("save should succeed");
        let loaded = load_manifest_json(&path).expect("load should succeed");
        let _ = fs::remove_file(&path);
        assert_eq!(manifest, loaded);

        let empty = FnCacheManifest {
            module_name: "empty_mod".to_string(),
            entries: BTreeMap::new(),
        };
        let empty_path = temp_manifest_path("empty");
        save_manifest_json(&empty_path, &empty).expect("save empty should succeed");
        let loaded_empty = load_manifest_json(&empty_path).expect("load empty should succeed");
        let _ = fs::remove_file(&empty_path);
        assert_eq!(empty, loaded_empty);
    }
}
