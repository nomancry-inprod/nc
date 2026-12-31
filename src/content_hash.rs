#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};

use crate::ast::{
    BinOp, ConstDecl, EnumDecl, Expr, ExprKind, FStrPart, FieldDecl, FnDecl, ImplDecl, LinkSpec,
    MatchArm, MatchExprArm, MockHandler, Module, Param, Pattern, PostContract, PreContract,
    RouteAttr, Stmt, StructDecl, TraitDecl, Type, UnaryOp, ValidatedTypeDecl, VariantDecl,
};
use crate::diag::json_escape;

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

/// Content-addressed semantic hashes for a parsed AST module.
///
/// All hashes ignore source spans, line numbers, comments, and formatting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleContentHash {
    pub module_digest: String,
    pub fn_hashes: BTreeMap<String, String>,
    pub struct_hashes: BTreeMap<String, String>,
    pub enum_hashes: BTreeMap<String, String>,
    pub validated_hashes: BTreeMap<String, String>,
}

/// Diff between two `ModuleContentHash` snapshots.
///
/// Entries are prefixed by item kind: `fn:<name>`, `struct:<name>`,
/// `enum:<name>`, and `validated:<name>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
    pub unchanged: Vec<String>,
}

pub fn hash_module_ast(module: &Module) -> ModuleContentHash {
    let mut fn_hashes = BTreeMap::new();
    for f in &module.functions {
        let mut h = Hasher128::new();
        hash_fn(&mut h, f);
        fn_hashes.insert(f.name.clone(), h.finish_hex());
    }

    let mut struct_hashes = BTreeMap::new();
    for s in &module.structs {
        let mut h = Hasher128::new();
        hash_struct(&mut h, s);
        struct_hashes.insert(s.name.clone(), h.finish_hex());
    }

    let mut enum_hashes = BTreeMap::new();
    for e in &module.enums {
        let mut h = Hasher128::new();
        hash_enum(&mut h, e);
        enum_hashes.insert(e.name.clone(), h.finish_hex());
    }

    let mut validated_hashes = BTreeMap::new();
    for v in &module.validated_types {
        let mut h = Hasher128::new();
        hash_validated(&mut h, v);
        validated_hashes.insert(v.name.clone(), h.finish_hex());
    }

    let mut mh = Hasher128::new();
    mh.write_tag("module");
    mh.write_str(&module.name);

    mh.write_tag("imports");
    mh.write_usize(module.imports.len());
    for imp in &module.imports {
        mh.write_str(&imp.name);
    }

    mh.write_tag("opaque_types");
    mh.write_usize(module.opaque_types.len());
    for op in &module.opaque_types {
        mh.write_bool(op.is_pub);
        mh.write_str(&op.name);
    }

    mh.write_tag("links");
    mh.write_usize(module.links.len());
    for link in &module.links {
        hash_link(&mut mh, link);
    }

    mh.write_tag("consts");
    mh.write_usize(module.consts.len());
    for c in &module.consts {
        hash_const(&mut mh, c);
    }

    mh.write_tag("traits");
    mh.write_usize(module.traits.len());
    for t in &module.traits {
        hash_trait(&mut mh, t);
    }

    mh.write_tag("impls");
    mh.write_usize(module.impls.len());
    for im in &module.impls {
        hash_impl(&mut mh, im);
    }

    mh.write_tag("structs");
    mh.write_usize(struct_hashes.len());
    for (name, digest) in &struct_hashes {
        mh.write_str(name);
        mh.write_str(digest);
    }

    mh.write_tag("enums");
    mh.write_usize(enum_hashes.len());
    for (name, digest) in &enum_hashes {
        mh.write_str(name);
        mh.write_str(digest);
    }

    mh.write_tag("validated");
    mh.write_usize(validated_hashes.len());
    for (name, digest) in &validated_hashes {
        mh.write_str(name);
        mh.write_str(digest);
    }

    mh.write_tag("functions");
    mh.write_usize(fn_hashes.len());
    for (name, digest) in &fn_hashes {
        mh.write_str(name);
        mh.write_str(digest);
    }

    ModuleContentHash {
        module_digest: mh.finish_hex(),
        fn_hashes,
        struct_hashes,
        enum_hashes,
        validated_hashes,
    }
}

pub fn diff_module_hashes(prev: &ModuleContentHash, next: &ModuleContentHash) -> HashDiff {
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    let mut unchanged = Vec::new();

    diff_map("fn", &prev.fn_hashes, &next.fn_hashes, &mut added, &mut removed, &mut changed, &mut unchanged);
    diff_map("struct", &prev.struct_hashes, &next.struct_hashes, &mut added, &mut removed, &mut changed, &mut unchanged);
    diff_map("enum", &prev.enum_hashes, &next.enum_hashes, &mut added, &mut removed, &mut changed, &mut unchanged);
    diff_map("validated", &prev.validated_hashes, &next.validated_hashes, &mut added, &mut removed, &mut changed, &mut unchanged);

    HashDiff {
        added,
        removed,
        changed,
        unchanged,
    }
}

fn diff_map(
    prefix: &str,
    prev: &BTreeMap<String, String>,
    next: &BTreeMap<String, String>,
    added: &mut Vec<String>,
    removed: &mut Vec<String>,
    changed: &mut Vec<String>,
    unchanged: &mut Vec<String>,
) {
    let mut keys = BTreeSet::new();
    for k in prev.keys() {
        keys.insert(k.as_str());
    }
    for k in next.keys() {
        keys.insert(k.as_str());
    }

    for k in keys {
        let label = format!("{}:{}", prefix, k);
        match (prev.get(k), next.get(k)) {
            (None, Some(_)) => added.push(label),
            (Some(_), None) => removed.push(label),
            (Some(old_h), Some(new_h)) if old_h != new_h => changed.push(label),
            (Some(_), Some(_)) => unchanged.push(label),
            (None, None) => {}
        }
    }
}

pub fn render_hash_json(h: &ModuleContentHash) -> String {
    let render_map = |m: &BTreeMap<String, String>| -> String {
        let pairs: Vec<String> = m
            .iter()
            .map(|(k, v)| format!("\"{}\":\"{}\"", json_escape(k), json_escape(v)))
            .collect();
        format!("{{{}}}", pairs.join(","))
    };

    format!(
        "{{\"module_digest\":\"{}\",\"functions\":{},\"structs\":{},\"enums\":{},\"validated\":{}}}\n",
        json_escape(&h.module_digest),
        render_map(&h.fn_hashes),
        render_map(&h.struct_hashes),
        render_map(&h.enum_hashes),
        render_map(&h.validated_hashes),
    )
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

fn hash_const(h: &mut Hasher128, c: &ConstDecl) {
    h.write_tag("const");
    h.write_bool(c.is_pub);
    h.write_str(&c.name);
    hash_type(h, &c.ty);
    hash_expr(h, &c.value);
}

fn hash_trait(h: &mut Hasher128, t: &TraitDecl) {
    h.write_tag("trait");
    h.write_bool(t.is_pub);
    h.write_str(&t.name);
    h.write_usize(t.methods.len());
    for m in &t.methods {
        hash_fn(h, m);
    }
}

fn hash_impl(h: &mut Hasher128, im: &ImplDecl) {
    h.write_tag("impl");
    h.write_str(&im.trait_name);
    hash_type(h, &im.target_ty);
    h.write_usize(im.methods.len());
    for m in &im.methods {
        hash_fn(h, m);
    }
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

fn hash_struct(h: &mut Hasher128, s: &StructDecl) {
    h.write_tag("struct");
    h.write_bool(s.is_pub);
    h.write_bool(s.is_linear);
    h.write_bool(s.is_repr_c);
    h.write_str(&s.name);
    h.write_usize(s.type_params.len());
    for tp in &s.type_params {
        h.write_str(tp);
    }
    hash_type_param_bounds(h, &s.type_param_bounds);
    h.write_usize(s.derives.len());
    for d in &s.derives {
        h.write_str(d);
    }
    h.write_usize(s.fields.len());
    for f in &s.fields {
        hash_field(h, f);
    }
}

fn hash_field(h: &mut Hasher128, f: &FieldDecl) {
    h.write_tag("field");
    h.write_str(&f.name);
    hash_type(h, &f.ty);
}

fn hash_enum(h: &mut Hasher128, e: &EnumDecl) {
    h.write_tag("enum");
    h.write_bool(e.is_pub);
    h.write_bool(e.is_repr_c);
    h.write_str(&e.name);
    h.write_usize(e.type_params.len());
    for tp in &e.type_params {
        h.write_str(tp);
    }
    hash_type_param_bounds(h, &e.type_param_bounds);
    h.write_usize(e.derives.len());
    for d in &e.derives {
        h.write_str(d);
    }
    h.write_usize(e.variants.len());
    for v in &e.variants {
        hash_variant(h, v);
    }
}

fn hash_variant(h: &mut Hasher128, v: &VariantDecl) {
    h.write_tag("variant");
    h.write_str(&v.name);
    match &v.payload {
        Some(ty) => {
            h.write_byte(1);
            hash_type(h, ty);
        }
        None => h.write_byte(0),
    }
}

fn hash_validated(h: &mut Hasher128, v: &ValidatedTypeDecl) {
    h.write_tag("validated");
    h.write_bool(v.is_pub);
    h.write_str(&v.name);
    hash_type(h, &v.base_ty);
    hash_expr(h, &v.predicate);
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

fn hash_fn(h: &mut Hasher128, f: &FnDecl) {
    h.write_tag("fn");
    h.write_bool(f.is_pub);
    h.write_bool(f.is_extern);
    h.write_bool(f.is_c_abi);
    h.write_bool(f.is_variadic);
    h.write_bool(f.is_no_heap);
    h.write_bool(f.is_async);

    match &f.link {
        Some(link) => {
            h.write_byte(1);
            hash_link(h, link);
        }
        None => h.write_byte(0),
    }
    h.write_opt_str(&f.link_name);
    h.write_opt_str(&f.export_name);

    h.write_usize(f.routes.len());
    for r in &f.routes {
        hash_route(h, r);
    }

    h.write_str(&f.name);
    h.write_usize(f.type_params.len());
    for tp in &f.type_params {
        h.write_str(tp);
    }
    hash_type_param_bounds(h, &f.type_param_bounds);

    h.write_usize(f.required_trait_impls.len());
    for (ty, trait_name, _span) in &f.required_trait_impls {
        hash_type(h, ty);
        h.write_str(trait_name);
    }

    h.write_usize(f.params.len());
    for p in &f.params {
        hash_param(h, p);
    }
    hash_type(h, &f.ret_ty);

    let mut sorted_caps: Vec<&str> = f.uses.iter().map(String::as_str).collect();
    sorted_caps.sort_unstable();
    h.write_tag("uses");
    h.write_usize(sorted_caps.len());
    for cap in sorted_caps {
        h.write_str(cap);
    }

    h.write_usize(f.pre.len());
    for pre in &f.pre {
        hash_pre(h, pre);
    }
    h.write_usize(f.post.len());
    for post in &f.post {
        hash_post(h, post);
    }

    h.write_usize(f.body.len());
    for stmt in &f.body {
        hash_stmt(h, stmt);
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lexer::tokenize;
    use crate::parser::parse_module;

    fn hash_src(src: &str) -> ModuleContentHash {
        let tokens = tokenize("test.nc", src).expect("lex should succeed");
        let module = parse_module("test.nc", &tokens).expect("parse should succeed");
        hash_module_ast(&module)
    }

    #[test]
    fn formatting_and_comments_produce_identical_hashes() {
        let a = r#"
mod demo

fn add(x: i64, y: i64) -> i64 {
    return x + y
}

fn greet() -> i64 {
    return 42
}
"#;
        let b = r#"
// leading comment
mod demo


// doc comment for add
fn add(  x : i64 ,   y : i64  ) -> i64 {
    // inline comment inside body
    return   x   +   y
}

// another comment
fn greet() -> i64 {

    return 42   // trailing comment
}
"#;

        let ha = hash_src(a);
        let hb = hash_src(b);

        assert_eq!(ha.module_digest.len(), 32);
        assert!(ha.module_digest.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert_eq!(ha.module_digest, hb.module_digest);
        assert_eq!(ha.fn_hashes, hb.fn_hashes);
        assert_eq!(ha.struct_hashes, hb.struct_hashes);
        assert_eq!(ha.enum_hashes, hb.enum_hashes);
        assert_eq!(ha.validated_hashes, hb.validated_hashes);

        let diff = diff_module_hashes(&ha, &hb);
        assert!(diff.added.is_empty());
        assert!(diff.removed.is_empty());
        assert!(diff.changed.is_empty());
        assert_eq!(diff.unchanged, vec!["fn:add".to_string(), "fn:greet".to_string()]);
    }

    #[test]
    fn changing_function_body_or_constant_changes_only_that_function() {
        let v1 = r#"
mod math

fn add(x: i64, y: i64) -> i64 {
    return x + y
}

fn answer() -> i64 {
    return 42
}
"#;
        let v2 = r#"
mod math

fn add(x: i64, y: i64) -> i64 {
    return x + y
}

fn answer() -> i64 {
    return 43
}
"#;

        let h1 = hash_src(v1);
        let h2 = hash_src(v2);

        assert_ne!(h1.module_digest, h2.module_digest);
        assert_eq!(h1.fn_hashes["add"], h2.fn_hashes["add"]);
        assert_ne!(h1.fn_hashes["answer"], h2.fn_hashes["answer"]);

        let diff = diff_module_hashes(&h1, &h2);
        assert!(diff.added.is_empty());
        assert!(diff.removed.is_empty());
        assert_eq!(diff.changed, vec!["fn:answer".to_string()]);
        assert_eq!(diff.unchanged, vec!["fn:add".to_string()]);
    }

    #[test]
    fn changing_function_capability_changes_only_that_function() {
        let v1 = r#"
mod caps

fn pure_fn(x: i64) -> i64 {
    return x * 2
}

fn io_fn() -> i64 uses [fs] {
    return 1
}
"#;
        let v2 = r#"
mod caps

fn pure_fn(x: i64) -> i64 {
    return x * 2
}

fn io_fn() -> i64 uses [fs, net] {
    return 1
}
"#;

        let h1 = hash_src(v1);
        let h2 = hash_src(v2);

        assert_ne!(h1.module_digest, h2.module_digest);
        let diff = diff_module_hashes(&h1, &h2);
        assert_eq!(diff.changed, vec!["fn:io_fn".to_string()]);
        assert_eq!(diff.unchanged, vec!["fn:pure_fn".to_string()]);
    }

    #[test]
    fn adding_and_removing_functions_detected_accurately() {
        let v1 = r#"
mod life

fn keep() -> i64 {
    return 1
}

fn old_fn() -> i64 {
    return 2
}
"#;
        let v2 = r#"
mod life

fn keep() -> i64 {
    return 1
}

fn new_fn() -> i64 {
    return 3
}
"#;

        let h1 = hash_src(v1);
        let h2 = hash_src(v2);

        assert_ne!(h1.module_digest, h2.module_digest);
        let diff = diff_module_hashes(&h1, &h2);
        assert_eq!(diff.added, vec!["fn:new_fn".to_string()]);
        assert_eq!(diff.removed, vec!["fn:old_fn".to_string()]);
        assert!(diff.changed.is_empty());
        assert_eq!(diff.unchanged, vec!["fn:keep".to_string()]);
    }

    #[test]
    fn render_hash_json_contains_expected_fields() {
        let h = hash_src(
            r#"
mod jtest
fn f() -> i64 {
    return 7
}
"#,
        );
        let json = render_hash_json(&h);
        assert!(json.contains(&format!("\"module_digest\":\"{}\"", h.module_digest)));
        assert!(json.contains(&format!("\"f\":\"{}\"", h.fn_hashes["f"])));
        assert!(json.contains("\"structs\":{}"));
        assert!(json.contains("\"enums\":{}"));
        assert!(json.contains("\"validated\":{}"));
    }
}
