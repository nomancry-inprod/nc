//! Pure-Rust WebAssembly 1.0 binary & WAT compiler backend (`src/codegen_wasm.rs`).
//!
//! Compiles an `ast::Module` directly to:
//! - Valid WebAssembly 1.0 binary bytes (`compile_to_wasm`), starting with `\x00asm\x01\x00\x00\x00`.
//! - Human-readable WebAssembly Text Format (`emit_wat`).
//!
//! Zero external crates (`std` only).

use std::collections::HashMap;

use crate::checker::TypeInfo;
use crate::typegraph::TypeGraph;
use crate::ast::*;
use crate::validated::{
    AnalyzedDomain, AnalyzedFloatDomain, AnalyzedIntDomain, CmpOp, FloatInterval, IntBase,
    Interval, ModAtom,
};

/// Target host ABI for generated WebAssembly modules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WasmTarget {
    /// WASI Preview 1 (`wasi_snapshot_preview1`: `fd_write`, `clock_time_get`, `proc_exit`).
    WasiPreview1,
    /// Browser / Playground / Edge JS host (`env`: `nc_print`, `nc_print_i64`, `nc_print_f64`).
    Browser,
}

/// WebAssembly 1.0 scalar value types used by this backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ValType {
    I32,
    I64,
    F64,
}

impl ValType {
    fn byte(self) -> u8 {
        match self {
            ValType::I32 => 0x7F,
            ValType::I64 => 0x7E,
            ValType::F64 => 0x7C,
        }
    }

    fn wat(self) -> &'static str {
        match self {
            ValType::I32 => "i32",
            ValType::I64 => "i64",
            ValType::F64 => "f64",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FuncSig {
    params: Vec<ValType>,
    results: Vec<ValType>,
}

/// Encodes an unsigned integer as LEB128 into `out`.
pub fn encode_uleb128(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

/// Encodes a signed integer as SLEB128 into `out`.
pub fn encode_sleb128(mut value: i64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        let done = (value == 0 && (byte & 0x40) == 0) || (value == -1 && (byte & 0x40) != 0);
        if !done {
            byte |= 0x80;
        }
        out.push(byte);
        if done {
            break;
        }
    }
}

fn encode_string(s: &str, out: &mut Vec<u8>) {
    encode_uleb128(s.len() as u64, out);
    out.extend_from_slice(s.as_bytes());
}

fn emit_section(id: u8, payload: &[u8], out: &mut Vec<u8>) {
    out.push(id);
    encode_uleb128(payload.len() as u64, out);
    out.extend_from_slice(payload);
}

fn wasm_valtype(ty: &Type) -> ValType {
    match ty {
        Type::F32 | Type::F64 => ValType::F64,
        _ => ValType::I64,
    }
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
struct LocalInfo {
    index: u32,
    ty: ValType,
    is_float: bool,
    is_str: bool,
    is_vec: bool,
    struct_name: Option<String>,
    validated_name: Option<String>,
    res_ok_validated: Option<String>,
}

#[derive(Debug, Clone)]
struct LoopFrame {
    /// Block depth at the outer `block` (target of `break`).
    break_depth: u32,
    /// Block depth at the `loop` or continue-latch `block` (target of `continue`).
    continue_depth: u32,
}

#[derive(Debug, Clone)]
struct StructLayout {
    fields: HashMap<String, u32>, // field name -> byte offset (8-byte slots)
    size_bytes: u32,
}

/// Dual binary + WAT function body emitter.
#[allow(dead_code)]
struct BodyBuilder {
    code: Vec<u8>,
    wat: Vec<String>,
    indent: usize,
    locals: Vec<(u32, ValType)>, // declared non-param locals (index, type)
    next_local: u32,
    param_count: u32,
    block_depth: u32,
    loops: Vec<LoopFrame>,
}

impl BodyBuilder {
    fn new(param_count: u32) -> Self {
        Self {
            code: Vec::new(),
            wat: Vec::new(),
            indent: 2,
            locals: Vec::new(),
            next_local: param_count,
            param_count,
            block_depth: 0,
            loops: Vec::new(),
        }
    }

    fn alloc_local(&mut self, ty: ValType) -> u32 {
        let idx = self.next_local;
        self.next_local += 1;
        self.locals.push((idx, ty));
        idx
    }

    fn pad(&self) -> String {
        "  ".repeat(self.indent)
    }

    fn w(&mut self, line: impl Into<String>) {
        let p = self.pad();
        self.wat.push(format!("{}{}", p, line.into()));
    }

    fn op(&mut self, byte: u8, wat: &str) {
        self.code.push(byte);
        self.w(wat);
    }

    fn i32_const(&mut self, v: i32) {
        self.code.push(0x41);
        encode_sleb128(v as i64, &mut self.code);
        self.w(format!("i32.const {}", v));
    }

    fn i64_const(&mut self, v: i64) {
        self.code.push(0x42);
        encode_sleb128(v, &mut self.code);
        self.w(format!("i64.const {}", v));
    }

    fn f64_const(&mut self, v: f64) {
        self.code.push(0x44);
        self.code.extend_from_slice(&v.to_le_bytes());
        self.w(format!("f64.const {}", v));
    }

    fn local_get(&mut self, idx: u32) {
        self.code.push(0x20);
        encode_uleb128(idx as u64, &mut self.code);
        self.w(format!("local.get {}", idx));
    }

    fn local_set(&mut self, idx: u32) {
        self.code.push(0x21);
        encode_uleb128(idx as u64, &mut self.code);
        self.w(format!("local.set {}", idx));
    }

    fn global_get(&mut self, idx: u32) {
        self.code.push(0x23);
        encode_uleb128(idx as u64, &mut self.code);
        self.w(format!("global.get {}", idx));
    }

    fn global_set(&mut self, idx: u32) {
        self.code.push(0x24);
        encode_uleb128(idx as u64, &mut self.code);
        self.w(format!("global.set {}", idx));
    }

    fn call(&mut self, fn_idx: u32, label: &str) {
        self.code.push(0x10);
        encode_uleb128(fn_idx as u64, &mut self.code);
        self.w(format!("call ${}", label));
    }

    fn i32_store(&mut self, offset: u32) {
        self.code.push(0x36);
        encode_uleb128(2, &mut self.code); // align=4 (2^2)
        encode_uleb128(offset as u64, &mut self.code);
        self.w(format!("i32.store offset={}", offset));
    }

    fn i32_load8_u(&mut self) {
        self.code.extend_from_slice(&[0x2D, 0, 0]);
        self.w("i32.load8_u");
    }

    fn i32_store8(&mut self, offset: u32) {
        self.code.push(0x3A);
        encode_uleb128(0, &mut self.code); // align=1 (2^0)
        encode_uleb128(offset as u64, &mut self.code);
        self.w(format!("i32.store8 offset={}", offset));
    }

    fn i64_store(&mut self, offset: u32) {
        self.code.push(0x37);
        encode_uleb128(3, &mut self.code); // align=8 (2^3)
        encode_uleb128(offset as u64, &mut self.code);
        self.w(format!("i64.store offset={}", offset));
    }

    fn i64_load(&mut self, offset: u32) {
        self.code.push(0x29);
        encode_uleb128(3, &mut self.code); // align=8 (2^3)
        encode_uleb128(offset as u64, &mut self.code);
        self.w(format!("i64.load offset={}", offset));
    }

    fn block_void(&mut self) {
        self.code.push(0x02);
        self.code.push(0x40); // empty block type
        self.w("block");
        self.indent += 1;
        self.block_depth += 1;
    }

    fn loop_void(&mut self) {
        self.code.push(0x03);
        self.code.push(0x40);
        self.w("loop");
        self.indent += 1;
        self.block_depth += 1;
    }

    fn if_void(&mut self) {
        self.code.push(0x04);
        self.code.push(0x40);
        self.w("if");
        self.indent += 1;
        self.block_depth += 1;
    }

    fn if_result(&mut self, ty: ValType) {
        self.code.push(0x04);
        self.code.push(ty.byte());
        self.w(format!("if (result {})", ty.wat()));
        self.indent += 1;
        self.block_depth += 1;
    }

    fn else_(&mut self) {
        self.indent = self.indent.saturating_sub(1);
        self.code.push(0x05);
        self.w("else");
        self.indent += 1;
    }

    fn end_block(&mut self) {
        self.indent = self.indent.saturating_sub(1);
        self.block_depth = self.block_depth.saturating_sub(1);
        self.code.push(0x0B);
        self.w("end");
    }

    fn br(&mut self, rel_depth: u32) {
        self.code.push(0x0C);
        encode_uleb128(rel_depth as u64, &mut self.code);
        self.w(format!("br {}", rel_depth));
    }

    fn br_if(&mut self, rel_depth: u32) {
        self.code.push(0x0D);
        encode_uleb128(rel_depth as u64, &mut self.code);
        self.w(format!("br_if {}", rel_depth));
    }

    fn encode_code_entry(&self) -> Vec<u8> {
        let mut entry = Vec::new();
        // Group consecutive locals of the same ValType.
        let mut groups: Vec<(u32, ValType)> = Vec::new();
        for &(_, ty) in &self.locals {
            if let Some(last) = groups.last_mut() {
                if last.1 == ty {
                    last.0 += 1;
                    continue;
                }
            }
            groups.push((1, ty));
        }
        encode_uleb128(groups.len() as u64, &mut entry);
        for (count, ty) in groups {
            encode_uleb128(count as u64, &mut entry);
            entry.push(ty.byte());
        }
        entry.extend_from_slice(&self.code);
        entry.push(0x0B); // function end
        let mut out = Vec::new();
        encode_uleb128(entry.len() as u64, &mut out);
        out.extend_from_slice(&entry);
        out
    }

    fn wat_locals(&self) -> String {
        let mut out = String::new();
        for (idx, ty) in &self.locals {
            out.push_str(&format!("    (local $l{} {})\n", idx, ty.wat()));
        }
        out
    }
}

#[allow(dead_code)]
struct CompiledFunc {
    name: String,
    type_idx: u32,
    sig: FuncSig,
    is_pub: bool,
    export_name: Option<String>,
    body: BodyBuilder,
}

const DATA_BASE: u32 = 1024;
const SCRATCH_IOVEC: i32 = 0;
const SCRATCH_NWRITTEN: i32 = 8;
const SCRATCH_NL: i32 = 16;
const SCRATCH_BUF_END: i32 = 96; // decimal digits written backwards into [64..96)

struct WasmCompiler<'a> {
    type_info: &'a TypeInfo,
    target: WasmTarget,
    types: Vec<FuncSig>,
    type_map: HashMap<FuncSig, u32>,
    imports: Vec<(String, String, u32, String)>, // (module, field, type_idx, label)
    funcs: Vec<CompiledFunc>,
    fn_indices: HashMap<String, u32>,
    fn_sigs: HashMap<String, FuncSig>,
    fn_ret_types: HashMap<String, Type>,
    structs: HashMap<String, StructLayout>,
    validated_types: HashMap<String, (Type, AnalyzedDomain)>,
    data: Vec<u8>,
    string_cache: HashMap<String, (u32, u32)>,
    heap_base: u32,

    // Well-known indices
    imp_fd_write: u32,
    imp_proc_exit: u32,
    imp_print: u32,
    imp_print_i64: u32,
    imp_print_f64: u32,
    fn_write_str: u32,
    fn_write_nl: u32,
    fn_write_i64: u32,
}

impl<'a> WasmCompiler<'a> {
    fn new(target: WasmTarget, type_info: &'a TypeInfo) -> Self {
        Self {
            target,
            type_info,
            types: Vec::new(),
            type_map: HashMap::new(),
            imports: Vec::new(),
            funcs: Vec::new(),
            fn_indices: HashMap::new(),
            fn_sigs: HashMap::new(),
            fn_ret_types: HashMap::new(),
            structs: HashMap::new(),
            validated_types: HashMap::new(),
            data: Vec::new(),
            string_cache: HashMap::new(),
            heap_base: 65536,
            imp_fd_write: 0,
            imp_proc_exit: 0,
            imp_print: 0,
            imp_print_i64: 0,
            imp_print_f64: 0,
            fn_write_str: 0,
            fn_write_nl: 0,
            fn_write_i64: 0,
        }
    }

    fn intern_type(&mut self, sig: FuncSig) -> u32 {
        if let Some(&idx) = self.type_map.get(&sig) {
            return idx;
        }
        let idx = self.types.len() as u32;
        self.types.push(sig.clone());
        self.type_map.insert(sig, idx);
        idx
    }

    fn intern_string(&mut self, s: &str) -> (u32, u32) {
        if let Some(&pair) = self.string_cache.get(s) {
            return pair;
        }
        let ptr = DATA_BASE + (self.data.len() as u32);
        let len = s.len() as u32;
        self.data.extend_from_slice(s.as_bytes());
        self.string_cache.insert(s.to_string(), (ptr, len));
        (ptr, len)
    }

    fn add_import(&mut self, module: &str, field: &str, sig: FuncSig, label: &str) -> u32 {
        let type_idx = self.intern_type(sig.clone());
        let idx = self.imports.len() as u32;
        self.imports
            .push((module.to_string(), field.to_string(), type_idx, label.to_string()));
        self.fn_indices.insert(label.to_string(), idx);
        self.fn_sigs.insert(label.to_string(), sig);
        idx
    }

    fn setup_imports_and_helpers(&mut self) {
        match self.target {
            WasmTarget::WasiPreview1 => {
                self.imp_fd_write = self.add_import(
                    "wasi_snapshot_preview1",
                    "fd_write",
                    FuncSig {
                        params: vec![ValType::I32, ValType::I32, ValType::I32, ValType::I32],
                        results: vec![ValType::I32],
                    },
                    "fd_write",
                );
                let _clock = self.add_import(
                    "wasi_snapshot_preview1",
                    "clock_time_get",
                    FuncSig {
                        params: vec![ValType::I32, ValType::I64, ValType::I32],
                        results: vec![ValType::I32],
                    },
                    "clock_time_get",
                );
                self.imp_proc_exit = self.add_import(
                    "wasi_snapshot_preview1",
                    "proc_exit",
                    FuncSig {
                        params: vec![ValType::I32],
                        results: vec![],
                    },
                    "proc_exit",
                );
            }
            WasmTarget::Browser => {
                self.imp_print = self.add_import(
                    "env",
                    "nc_print",
                    FuncSig {
                        params: vec![ValType::I32, ValType::I32],
                        results: vec![],
                    },
                    "nc_print",
                );
                self.imp_print_i64 = self.add_import(
                    "env",
                    "nc_print_i64",
                    FuncSig {
                        params: vec![ValType::I64],
                        results: vec![],
                    },
                    "nc_print_i64",
                );
                self.imp_print_f64 = self.add_import(
                    "env",
                    "nc_print_f64",
                    FuncSig {
                        params: vec![ValType::F64],
                        results: vec![],
                    },
                    "nc_print_f64",
                );
            }
        }

        let base = self.imports.len() as u32;
        self.fn_write_str = base;
        self.fn_write_nl = base + 1;
        self.fn_write_i64 = base + 2;

        // $write_str(ptr: i32, len: i32)
        let sig_ws = FuncSig {
            params: vec![ValType::I32, ValType::I32],
            results: vec![],
        };
        let t_ws = self.intern_type(sig_ws.clone());
        let mut b_ws = BodyBuilder::new(2);
        match self.target {
            WasmTarget::WasiPreview1 => {
                b_ws.i32_const(SCRATCH_IOVEC);
                b_ws.local_get(0);
                b_ws.i32_store(0);
                b_ws.i32_const(SCRATCH_IOVEC + 4);
                b_ws.local_get(1);
                b_ws.i32_store(0);
                b_ws.i32_const(1); // stdout fd
                b_ws.i32_const(SCRATCH_IOVEC);
                b_ws.i32_const(1); // iovs_len
                b_ws.i32_const(SCRATCH_NWRITTEN);
                b_ws.call(self.imp_fd_write, "fd_write");
                b_ws.op(0x1A, "drop");
            }
            WasmTarget::Browser => {
                b_ws.local_get(0);
                b_ws.local_get(1);
                b_ws.call(self.imp_print, "nc_print");
            }
        }
        self.funcs.push(CompiledFunc {
            name: "__write_str".to_string(),
            type_idx: t_ws,
            sig: sig_ws,
            is_pub: false,
            export_name: None,
            body: b_ws,
        });

        // $write_newline()
        let sig_nl = FuncSig {
            params: vec![],
            results: vec![],
        };
        let t_nl = self.intern_type(sig_nl.clone());
        let mut b_nl = BodyBuilder::new(0);
        b_nl.i32_const(SCRATCH_NL);
        b_nl.i32_const(10); // '\n'
        b_nl.i32_store8(0);
        b_nl.i32_const(SCRATCH_NL);
        b_nl.i32_const(1);
        b_nl.call(self.fn_write_str, "__write_str");
        self.funcs.push(CompiledFunc {
            name: "__write_newline".to_string(),
            type_idx: t_nl,
            sig: sig_nl,
            is_pub: false,
            export_name: None,
            body: b_nl,
        });

        // $write_i64(val: i64)
        let sig_i64 = FuncSig {
            params: vec![ValType::I64],
            results: vec![],
        };
        let t_i64 = self.intern_type(sig_i64.clone());
        let mut b_i64 = BodyBuilder::new(1);
        match self.target {
            WasmTarget::WasiPreview1 => {
                let l_pos = b_i64.alloc_local(ValType::I32);
                let l_neg = b_i64.alloc_local(ValType::I32);
                let l_mag = b_i64.alloc_local(ValType::I64);
                let l_digit = b_i64.alloc_local(ValType::I32);

                // pos = SCRATCH_BUF_END
                b_i64.i32_const(SCRATCH_BUF_END);
                b_i64.local_set(l_pos);

                // if val < 0: neg = 1, mag = 0 - val else neg = 0, mag = val
                b_i64.local_get(0);
                b_i64.i64_const(0);
                b_i64.op(0x53, "i64.lt_s");
                b_i64.if_void();
                b_i64.i32_const(1);
                b_i64.local_set(l_neg);
                b_i64.i64_const(0);
                b_i64.local_get(0);
                b_i64.op(0x7D, "i64.sub");
                b_i64.local_set(l_mag);
                b_i64.else_();
                b_i64.i32_const(0);
                b_i64.local_set(l_neg);
                b_i64.local_get(0);
                b_i64.local_set(l_mag);
                b_i64.end_block();

                // if mag == 0: write '0'
                b_i64.local_get(l_mag);
                b_i64.op(0x50, "i64.eqz");
                b_i64.if_void();
                b_i64.local_get(l_pos);
                b_i64.i32_const(1);
                b_i64.op(0x6B, "i32.sub");
                b_i64.local_set(l_pos);
                b_i64.local_get(l_pos);
                b_i64.i32_const(48); // '0'
                b_i64.i32_store8(0);
                b_i64.else_();
                // loop while mag != 0 (unsigned div/rem handles i64::MIN too)
                b_i64.block_void();
                b_i64.loop_void();
                b_i64.local_get(l_mag);
                b_i64.op(0x50, "i64.eqz");
                b_i64.br_if(1);
                b_i64.local_get(l_mag);
                b_i64.i64_const(10);
                b_i64.op(0x82, "i64.rem_u");
                b_i64.op(0xA7, "i32.wrap_i64");
                b_i64.i32_const(48);
                b_i64.op(0x6A, "i32.add");
                b_i64.local_set(l_digit);
                b_i64.local_get(l_pos);
                b_i64.i32_const(1);
                b_i64.op(0x6B, "i32.sub");
                b_i64.local_set(l_pos);
                b_i64.local_get(l_pos);
                b_i64.local_get(l_digit);
                b_i64.i32_store8(0);
                b_i64.local_get(l_mag);
                b_i64.i64_const(10);
                b_i64.op(0x80, "i64.div_u");
                b_i64.local_set(l_mag);
                b_i64.br(0);
                b_i64.end_block();
                b_i64.end_block();
                b_i64.end_block();

                // if neg: prepend '-'
                b_i64.local_get(l_neg);
                b_i64.if_void();
                b_i64.local_get(l_pos);
                b_i64.i32_const(1);
                b_i64.op(0x6B, "i32.sub");
                b_i64.local_set(l_pos);
                b_i64.local_get(l_pos);
                b_i64.i32_const(45); // '-'
                b_i64.i32_store8(0);
                b_i64.end_block();

                // call __write_str(pos, SCRATCH_BUF_END - pos)
                b_i64.local_get(l_pos);
                b_i64.i32_const(SCRATCH_BUF_END);
                b_i64.local_get(l_pos);
                b_i64.op(0x6B, "i32.sub");
                b_i64.call(self.fn_write_str, "__write_str");
            }
            WasmTarget::Browser => {
                b_i64.local_get(0);
                b_i64.call(self.imp_print_i64, "nc_print_i64");
            }
        }
        self.funcs.push(CompiledFunc {
            name: "__write_i64".to_string(),
            type_idx: t_i64,
            sig: sig_i64,
            is_pub: false,
            export_name: None,
            body: b_i64,
        });
    }

    fn collect_structs(&mut self, module: &Module) {
        for s in &module.structs {
            let mut fields = HashMap::new();
            for (i, f) in s.fields.iter().enumerate() {
                fields.insert(f.name.clone(), (i as u32) * 8);
            }
            self.structs.insert(
                s.name.clone(),
                StructLayout {
                    fields,
                    size_bytes: (s.fields.len() as u32).max(1) * 8,
                },
            );
        }
    }

    fn collect_validated_types(&mut self, module: &Module) -> Result<(), String> {
        for vt in &module.validated_types {
            let dom = crate::validated::analyze_validated_type(vt).map_err(|e| {
                format!(
                    "wasm codegen: invalid validated type '{}': {}",
                    vt.name, e.message
                )
            })?;
            self.validated_types
                .insert(vt.name.clone(), (vt.base_ty.clone(), dom));
        }
        Ok(())
    }

    fn resolve_valtype(&self, ty: &Type) -> ValType {
        match ty {
            Type::Named(n) => {
                if let Some((base_ty, _)) = self.validated_types.get(n) {
                    wasm_valtype(base_ty)
                } else {
                    ValType::I64
                }
            }
            other => wasm_valtype(other),
        }
    }

    fn resolve_ret(&self, ty: &Type) -> Vec<ValType> {
        match ty {
            Type::Unit => Vec::new(),
            other => vec![self.resolve_valtype(other)],
        }
    }

    fn compile_module(&mut self, module: &Module) -> Result<(), String> {
        if let Some(name) = TypeGraph::new(module).first_recursive() {
            return Err(format!(
                "recursive type '{name}' is not supported by the WebAssembly backend; build with the C99 backend"
            ));
        }
        self.setup_imports_and_helpers();
        self.collect_structs(module);
        self.collect_validated_types(module)?;

        // Pre-register user functions so forward calls and recursion resolve cleanly.
        let user_base = self.imports.len() as u32 + self.funcs.len() as u32;
        let user_fns: Vec<&FnDecl> = module
            .functions
            .iter()
            .filter(|f| !f.is_extern)
            .collect();
        for (i, f) in user_fns.iter().enumerate() {
            let sig = FuncSig {
                params: f.params.iter().map(|p| self.resolve_valtype(&p.ty)).collect(),
                results: self.resolve_ret(&f.ret_ty),
            };
            let idx = user_base + (i as u32);
            self.fn_indices.insert(f.name.clone(), idx);
            self.fn_sigs.insert(f.name.clone(), sig);
            self.fn_ret_types.insert(f.name.clone(), f.ret_ty.clone());
        }

        for f in &user_fns {
            let sig = self.fn_sigs[&f.name].clone();
            let type_idx = self.intern_type(sig.clone());
            let mut body = BodyBuilder::new(f.params.len() as u32);
            let mut env: HashMap<String, LocalInfo> = HashMap::new();
            for (i, p) in f.params.iter().enumerate() {
                let val_ty = self.resolve_valtype(&p.ty);
                let is_float = val_ty == ValType::F64;
                let struct_name = match &p.ty {
                    Type::Named(n) if self.structs.contains_key(n) => Some(n.clone()),
                    _ => None,
                };
                let validated_name = match &p.ty {
                    Type::Named(n) if self.validated_types.contains_key(n) => Some(n.clone()),
                    _ => None,
                };
                let res_ok_validated = match &p.ty {
                    Type::Res(ok, _) => match ok.as_ref() {
                        Type::Named(n) if self.validated_types.contains_key(n) => Some(n.clone()),
                        _ => None,
                    },
                    _ => None,
                };
                let is_str = matches!(p.ty, Type::Str);
                let is_vec = matches!(p.ty, Type::Vec(_));
                env.insert(
                    p.name.clone(),
                    LocalInfo {
                        index: i as u32,
                        ty: val_ty,
                        is_float,
                        is_str,
                        is_vec,
                        struct_name,
                        validated_name,
                        res_ok_validated,
                    },
                );
            }

            for stmt in &f.body {
                self.emit_stmt(stmt, &mut body, &mut env, &f.ret_ty)?;
            }

            // Ensure non-void functions always leave a value on stack at fallthrough.
            if !sig.results.is_empty() {
                match sig.results[0] {
                    ValType::F64 => body.f64_const(0.0),
                    ValType::I64 => body.i64_const(0),
                    ValType::I32 => body.i32_const(0),
                }
            }

            let export_name = if f.is_pub || (self.target == WasmTarget::Browser && f.name == "main") {
                Some(f.name.clone())
            } else {
                None
            };

            self.funcs.push(CompiledFunc {
                name: f.name.clone(),
                type_idx,
                sig,
                is_pub: f.is_pub,
                export_name,
                body,
            });
        }

        // For WASI Preview 1, synthesize `_start` calling `main` + `proc_exit(0)`.
        if self.target == WasmTarget::WasiPreview1 {
            if let Some(&main_idx) = self.fn_indices.get("main") {
                let main_sig = self.fn_sigs["main"].clone();
                let sig_start = FuncSig {
                    params: vec![],
                    results: vec![],
                };
                let t_start = self.intern_type(sig_start.clone());
                let mut b = BodyBuilder::new(0);
                b.call(main_idx, "main");
                if !main_sig.results.is_empty() {
                    b.op(0x1A, "drop");
                }
                b.i32_const(0);
                b.call(self.imp_proc_exit, "proc_exit");
                self.funcs.push(CompiledFunc {
                    name: "_start".to_string(),
                    type_idx: t_start,
                    sig: sig_start,
                    is_pub: true,
                    export_name: Some("_start".to_string()),
                    body: b,
                });
            }
        }

        let data_end = DATA_BASE + (self.data.len() as u32);
        if data_end >= self.heap_base {
            self.heap_base = ((data_end + 63) / 64) * 64 + 64;
        }
        Ok(())
    }

    fn emit_stmt(
        &mut self,
        stmt: &Stmt,
        b: &mut BodyBuilder,
        env: &mut HashMap<String, LocalInfo>,
        fn_ret: &Type,
    ) -> Result<(), String> {
        match stmt {
            Stmt::Let {
                name, ty, value, ..
            } => {
                let (val_ty, struct_name) = self.infer_expr_kind(value, env);
                let declared_ty = ty
                    .as_ref()
                    .map(|t| self.resolve_valtype(t))
                    .unwrap_or(val_ty);
                let is_float = declared_ty == ValType::F64;
                let sname = match ty {
                    Some(Type::Named(n)) if self.structs.contains_key(n) => Some(n.clone()),
                    _ => struct_name,
                };
                let vname = match ty {
                    Some(Type::Named(n)) if self.validated_types.contains_key(n) => Some(n.clone()),
                    _ => self.infer_validated_name(value, env),
                };
                let res_ok_vname = match ty {
                    Some(Type::Res(ok, _)) => match ok.as_ref() {
                        Type::Named(n) if self.validated_types.contains_key(n) => Some(n.clone()),
                        _ => None,
                    },
                    _ => self.infer_res_ok_validated(value, env),
                };
                let idx = b.alloc_local(declared_ty);
                self.emit_expr(value, b, env)?;
                self.coerce(b, val_ty, declared_ty);
                b.local_set(idx);
                let is_str = matches!(ty, Some(Type::Str)) || self.is_str_expr(value, env);
                let is_vec = matches!(ty, Some(Type::Vec(_))) || self.is_vec_expr(value, env);
                env.insert(
                    name.clone(),
                    LocalInfo {
                        index: idx,
                        ty: declared_ty,
                        is_float,
                        is_str,
                        is_vec,
                        struct_name: sname,
                        validated_name: vname,
                        res_ok_validated: res_ok_vname,
                    },
                );
            }
            Stmt::Assign { name, value, .. } => {
                let info = env
                    .get(name)
                    .cloned()
                    .ok_or_else(|| format!("wasm codegen: unknown local '{}'", name))?;
                let (val_ty, _) = self.infer_expr_kind(value, env);
                self.emit_expr(value, b, env)?;
                self.coerce(b, val_ty, info.ty);
                b.local_set(info.index);
            }
            Stmt::IndexAssign { target, value, .. } => {
                let (object, index) = match &target.kind {
                    ExprKind::Index { object, index } => (object.as_ref(), index.as_ref()),
                    _ => {
                        return Err(
                            "wasm codegen: index assignment target must be an index expression"
                                .to_string(),
                        );
                    }
                };
                if self.is_str_expr(object, env) {
                    return Err("wasm codegen: cannot mutate immutable str by index".to_string());
                }
                self.emit_expr(object, b, env)?;
                let l_hdr = b.alloc_local(ValType::I32);
                b.op(0xA7, "i32.wrap_i64");
                b.local_set(l_hdr);

                let l_len = b.alloc_local(ValType::I64);
                b.local_get(l_hdr);
                b.i64_load(0);
                b.local_set(l_len);

                let l_idx = b.alloc_local(ValType::I64);
                self.emit_expr(index, b, env)?;
                b.local_set(l_idx);
                self.emit_norm_index_or_trap(b, l_idx, l_len);

                // addr = data_ptr + i32(l_idx) * 8
                b.local_get(l_hdr);
                b.i64_load(16);
                b.op(0xA7, "i32.wrap_i64");
                b.local_get(l_idx);
                b.op(0xA7, "i32.wrap_i64");
                b.i32_const(8);
                b.op(0x6C, "i32.mul");
                b.op(0x6A, "i32.add");

                let (val_ty, _) = self.infer_expr_kind(value, env);
                self.emit_expr(value, b, env)?;
                if val_ty == ValType::F64 {
                    b.op(0xBD, "i64.reinterpret_f64");
                }
                b.i64_store(0);
            }
            Stmt::FieldAssign {
                object,
                fields,
                value,
                ..
            } => {
                let info = env
                    .get(object)
                    .cloned()
                    .ok_or_else(|| format!("wasm codegen: unknown struct local '{}'", object))?;
                let sname = info
                    .struct_name
                    .as_deref()
                    .ok_or_else(|| format!("wasm codegen: '{}' is not a known struct", object))?;
                let field_name = fields
                    .last()
                    .ok_or_else(|| "wasm codegen: empty field path".to_string())?;
                let offset = self
                    .structs
                    .get(sname)
                    .and_then(|l| l.fields.get(field_name))
                    .copied()
                    .ok_or_else(|| {
                        format!("wasm codegen: unknown field '{}.{}'", sname, field_name)
                    })?;
                // address = i32.wrap_i64(local)
                b.local_get(info.index);
                b.op(0xA7, "i32.wrap_i64");
                let (val_ty, _) = self.infer_expr_kind(value, env);
                self.emit_expr(value, b, env)?;
                if val_ty == ValType::F64 {
                    b.op(0xBD, "i64.reinterpret_f64");
                }
                b.i64_store(offset);
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                self.emit_cond_i32(cond, b, env)?;
                b.if_void();
                for s in then_body {
                    self.emit_stmt(s, b, env, fn_ret)?;
                }
                if !else_body.is_empty() {
                    b.else_();
                    for s in else_body {
                        self.emit_stmt(s, b, env, fn_ret)?;
                    }
                }
                b.end_block();
            }
            Stmt::While { cond, body, .. } => {
                b.block_void();
                let break_depth = b.block_depth;
                b.loop_void();
                let continue_depth = b.block_depth;
                b.loops.push(LoopFrame {
                    break_depth,
                    continue_depth,
                });

                // Exit if !cond
                self.emit_cond_i32(cond, b, env)?;
                b.op(0x45, "i32.eqz");
                b.br_if(1);

                for s in body {
                    self.emit_stmt(s, b, env, fn_ret)?;
                }
                b.br(0);
                b.loops.pop();
                b.end_block(); // loop
                b.end_block(); // block
            }
            Stmt::For {
                var, iter, body, ..
            } => {
                if !matches!(iter.kind, ExprKind::Range { .. }) && self.is_vec_expr(iter, env) {
                    self.emit_expr(iter, b, env)?;
                    let l_hdr = b.alloc_local(ValType::I32);
                    b.op(0xA7, "i32.wrap_i64");
                    b.local_set(l_hdr);

                    let l_len = b.alloc_local(ValType::I64);
                    b.local_get(l_hdr);
                    b.i64_load(0);
                    b.local_set(l_len);

                    let l_data = b.alloc_local(ValType::I32);
                    b.local_get(l_hdr);
                    b.i64_load(16);
                    b.op(0xA7, "i32.wrap_i64");
                    b.local_set(l_data);

                    let l_idx = b.alloc_local(ValType::I64);
                    b.i64_const(0);
                    b.local_set(l_idx);

                    let l_var = b.alloc_local(ValType::I64);
                    let prev = env.insert(
                        var.clone(),
                        LocalInfo {
                            index: l_var,
                            ty: ValType::I64,
                            is_float: false,
                            is_str: false,
                            is_vec: false,
                            struct_name: None,
                            validated_name: None,
                            res_ok_validated: None,
                        },
                    );

                    b.block_void();
                    let break_depth = b.block_depth;
                    b.loop_void();

                    b.local_get(l_idx);
                    b.local_get(l_len);
                    b.op(0x59, "i64.ge_s");
                    b.br_if(1);

                    // l_var = data[l_idx * 8]
                    b.local_get(l_data);
                    b.local_get(l_idx);
                    b.op(0xA7, "i32.wrap_i64");
                    b.i32_const(8);
                    b.op(0x6C, "i32.mul");
                    b.op(0x6A, "i32.add");
                    b.i64_load(0);
                    b.local_set(l_var);

                    b.block_void();
                    let continue_depth = b.block_depth;
                    b.loops.push(LoopFrame {
                        break_depth,
                        continue_depth,
                    });
                    for s in body {
                        self.emit_stmt(s, b, env, fn_ret)?;
                    }
                    b.loops.pop();
                    b.end_block();

                    b.local_get(l_idx);
                    b.i64_const(1);
                    b.op(0x7C, "i64.add");
                    b.local_set(l_idx);
                    b.br(0);

                    b.end_block();
                    b.end_block();

                    if let Some(old) = prev {
                        env.insert(var.clone(), old);
                    } else {
                        env.remove(var);
                    }
                    return Ok(());
                }

                let (start_e, end_e, inclusive) = match &iter.kind {
                    ExprKind::Range {
                        start,
                        end,
                        inclusive,
                    } => (start.as_ref(), end.as_ref(), *inclusive),
                    _ => return Err("wasm codegen: only range and vec 'for' loops are supported".to_string()),
                };
                let l_var = b.alloc_local(ValType::I64);
                let l_end = b.alloc_local(ValType::I64);
                self.emit_expr(start_e, b, env)?;
                b.local_set(l_var);
                self.emit_expr(end_e, b, env)?;
                b.local_set(l_end);

                let prev = env.insert(
                    var.clone(),
                    LocalInfo {
                        index: l_var,
                        ty: ValType::I64,
                        is_float: false,
                        is_str: false,
                        is_vec: false,
                        struct_name: None,
                        validated_name: None,
                        res_ok_validated: None,
                    },
                );

                b.block_void(); // outer break block
                let break_depth = b.block_depth;
                b.loop_void(); // loop header
                let loop_depth = b.block_depth;

                // Exit condition
                b.local_get(l_var);
                b.local_get(l_end);
                if inclusive {
                    b.op(0x55, "i64.gt_s");
                } else {
                    b.op(0x57, "i64.ge_s");
                }
                b.br_if(1);

                // Inner block so `continue` jumps to the increment latch.
                b.block_void();
                let continue_depth = b.block_depth;
                b.loops.push(LoopFrame {
                    break_depth,
                    continue_depth,
                });
                for s in body {
                    self.emit_stmt(s, b, env, fn_ret)?;
                }
                b.loops.pop();
                b.end_block(); // continue latch

                // var += 1
                b.local_get(l_var);
                b.i64_const(1);
                b.op(0x7C, "i64.add");
                b.local_set(l_var);
                debug_assert_eq!(loop_depth + 1, continue_depth);
                b.br(0); // jump to loop header

                b.end_block(); // loop
                b.end_block(); // outer break block

                if let Some(old) = prev {
                    env.insert(var.clone(), old);
                } else {
                    env.remove(var);
                }
            }
            Stmt::Return { value, .. } => {
                if let Some(expr) = value {
                    let (val_ty, _) = self.infer_expr_kind(expr, env);
                    self.emit_expr(expr, b, env)?;
                    let expected = self.resolve_ret(fn_ret);
                    if let Some(&ret_vt) = expected.first() {
                        self.coerce(b, val_ty, ret_vt);
                    }
                }
                b.op(0x0F, "return");
            }
            Stmt::Break { .. } => {
                let frame = b
                    .loops
                    .last()
                    .ok_or_else(|| "wasm codegen: 'break' outside loop".to_string())?
                    .clone();
                let rel = b.block_depth - frame.break_depth;
                b.br(rel);
            }
            Stmt::Continue { .. } => {
                let frame = b
                    .loops
                    .last()
                    .ok_or_else(|| "wasm codegen: 'continue' outside loop".to_string())?
                    .clone();
                let rel = b.block_depth - frame.continue_depth;
                b.br(rel);
            }
            Stmt::Scope { body, .. } | Stmt::Mock { body, .. } => {
                for s in body {
                    self.emit_stmt(s, b, env, fn_ret)?;
                }
            }
            Stmt::Expr { expr, .. } => {
                let ret_ty = self.emit_expr_opt(expr, b, env)?;
                if ret_ty.is_some() {
                    b.op(0x1A, "drop");
                }
            }
            Stmt::Match {
                scrutinee, arms, ..
            } => {
                self.emit_match_stmt(scrutinee, arms, b, env, fn_ret)?;
            }
            Stmt::Spawn { .. } | Stmt::Defer { .. } => {
                return Err("wasm codegen: spawn/defer statements are not yet lowered".to_string());
            }
        }
        Ok(())
    }

    fn emit_match_stmt(
        &mut self,
        scrutinee: &Expr,
        arms: &[MatchArm],
        b: &mut BodyBuilder,
        env: &HashMap<String, LocalInfo>,
        fn_ret: &Type,
    ) -> Result<(), String> {
        let mut is_result_match = false;
        for arm in arms {
            if arm.guard.is_some() {
                return Err("wasm codegen: match arm guards are not yet lowered".to_string());
            }
            match &arm.pattern {
                Pattern::ResOk(_) | Pattern::ResErr(_) => {
                    is_result_match = true;
                }
                Pattern::Wildcard | Pattern::Int(_) | Pattern::Bind(_) => {}
                Pattern::Or(pats)
                    if !pats.is_empty() && pats.iter().all(|p| matches!(p, Pattern::Int(_))) => {}
                _ => {
                    return Err(format!(
                        "wasm codegen: unsupported match pattern {:?}; only Ok(v), Err(e), integer literals, bindings, and _ are supported",
                        arm.pattern
                    ));
                }
            }
        }

        if !is_result_match {
            // Direct scalar i64 match (integer literals, OR-int patterns, bindings, wildcard).
            let (scrut_ty, _) = self.infer_expr_kind(scrutinee, env);
            self.emit_expr(scrutinee, b, env)?;
            self.coerce(b, scrut_ty, ValType::I64);
            let l_scrut = b.alloc_local(ValType::I64);
            b.local_set(l_scrut);

            let mut open_blocks = 0usize;
            for (i, arm) in arms.iter().enumerate() {
                let mut arm_env = env.clone();
                match &arm.pattern {
                    Pattern::Wildcard => {
                        for s in &arm.body {
                            self.emit_stmt(s, b, &mut arm_env, fn_ret)?;
                        }
                        break;
                    }
                    Pattern::Bind(bind_name) => {
                        let l_bind = b.alloc_local(ValType::I64);
                        b.local_get(l_scrut);
                        b.local_set(l_bind);
                        arm_env.insert(
                            bind_name.clone(),
                            LocalInfo {
                                index: l_bind,
                                ty: ValType::I64,
                                is_float: false,
                                is_str: false,
                                is_vec: false,
                                struct_name: None,
                                validated_name: None,
                                res_ok_validated: None,
                            },
                        );
                        for s in &arm.body {
                            self.emit_stmt(s, b, &mut arm_env, fn_ret)?;
                        }
                        break;
                    }
                    Pattern::Int(v) => {
                        b.local_get(l_scrut);
                        b.i64_const(*v);
                        b.op(0x51, "i64.eq");
                        b.if_void();
                        open_blocks += 1;
                        for s in &arm.body {
                            self.emit_stmt(s, b, &mut arm_env, fn_ret)?;
                        }
                        if i + 1 < arms.len() {
                            b.else_();
                        }
                    }
                    Pattern::Or(pats) => {
                        for (j, p) in pats.iter().enumerate() {
                            if let Pattern::Int(v) = p {
                                b.local_get(l_scrut);
                                b.i64_const(*v);
                                b.op(0x51, "i64.eq");
                                if j > 0 {
                                    b.op(0x72, "i32.or");
                                }
                            }
                        }
                        b.if_void();
                        open_blocks += 1;
                        for s in &arm.body {
                            self.emit_stmt(s, b, &mut arm_env, fn_ret)?;
                        }
                        if i + 1 < arms.len() {
                            b.else_();
                        }
                    }
                    _ => unreachable!(),
                }
            }
            for _ in 0..open_blocks {
                b.end_block();
            }
            return Ok(());
        }

        let ok_validated = self.infer_res_ok_validated(scrutinee, env);
        let ok_vt = ok_validated
            .as_deref()
            .and_then(|n| self.validated_types.get(n))
            .map(|(base_ty, _)| wasm_valtype(base_ty))
            .unwrap_or(ValType::I64);

        // Scrutinee is a 16-byte Result cell pointer (offset 0 = tag: 0=Ok, 1=Err; offset 8 = payload).
        self.emit_expr(scrutinee, b, env)?;
        let l_ptr = b.alloc_local(ValType::I32);
        b.op(0xA7, "i32.wrap_i64");
        b.local_set(l_ptr);
        let l_tag = b.alloc_local(ValType::I64);
        b.local_get(l_ptr);
        b.i64_load(0);
        b.local_set(l_tag);

        let mut open_blocks = 0usize;
        for (i, arm) in arms.iter().enumerate() {
            let mut arm_env = env.clone();
            match &arm.pattern {
                Pattern::Wildcard => {
                    for s in &arm.body {
                        self.emit_stmt(s, b, &mut arm_env, fn_ret)?;
                    }
                    break;
                }
                Pattern::ResOk(opt_bind) => {
                    b.local_get(l_tag);
                    b.op(0x50, "i64.eqz");
                    b.if_void();
                    open_blocks += 1;
                    if let Some(bind) = opt_bind {
                        let l_val = b.alloc_local(ok_vt);
                        b.local_get(l_ptr);
                        b.i64_load(8);
                        if ok_vt == ValType::F64 {
                            b.op(0xBF, "f64.reinterpret_i64");
                        }
                        b.local_set(l_val);
                        arm_env.insert(
                            bind.clone(),
                            LocalInfo {
                                index: l_val,
                                ty: ok_vt,
                                is_float: ok_vt == ValType::F64,
                                is_str: false,
                                is_vec: false,
                                struct_name: None,
                                validated_name: ok_validated.clone(),
                                res_ok_validated: None,
                            },
                        );
                    }
                    for s in &arm.body {
                        self.emit_stmt(s, b, &mut arm_env, fn_ret)?;
                    }
                    if i + 1 < arms.len() {
                        b.else_();
                    }
                }
                Pattern::ResErr(opt_bind) => {
                    b.local_get(l_tag);
                    b.i64_const(1);
                    b.op(0x51, "i64.eq");
                    b.if_void();
                    open_blocks += 1;
                    if let Some(bind) = opt_bind {
                        let l_err = b.alloc_local(ValType::I64);
                        b.local_get(l_ptr);
                        b.i64_load(8);
                        b.local_set(l_err);
                        arm_env.insert(
                            bind.clone(),
                            LocalInfo {
                                index: l_err,
                                ty: ValType::I64,
                                is_float: false,
                                is_str: true,
                                is_vec: false,
                                struct_name: None,
                                validated_name: None,
                                res_ok_validated: None,
                            },
                        );
                    }
                    for s in &arm.body {
                        self.emit_stmt(s, b, &mut arm_env, fn_ret)?;
                    }
                    if i + 1 < arms.len() {
                        b.else_();
                    }
                }
                _ => unreachable!(),
            }
        }
        for _ in 0..open_blocks {
            b.end_block();
        }
        Ok(())
    }

    fn emit_cond_i32(
        &mut self,
        expr: &Expr,
        b: &mut BodyBuilder,
        env: &HashMap<String, LocalInfo>,
    ) -> Result<(), String> {
        self.emit_expr(expr, b, env)?;
        let (ty, _) = self.infer_expr_kind(expr, env);
        match ty {
            ValType::I64 => {
                b.i64_const(0);
                b.op(0x52, "i64.ne"); // yields i32
            }
            ValType::F64 => {
                b.f64_const(0.0);
                b.op(0x62, "f64.ne"); // yields i32
            }
            ValType::I32 => {}
        }
        Ok(())
    }

    fn coerce(&self, b: &mut BodyBuilder, from: ValType, to: ValType) {
        if from == to {
            return;
        }
        match (from, to) {
            (ValType::I32, ValType::I64) => b.op(0xAD, "i64.extend_i32_u"),
            (ValType::I64, ValType::I32) => b.op(0xA7, "i32.wrap_i64"),
            (ValType::I64, ValType::F64) => b.op(0xB9, "f64.convert_i64_s"),
            (ValType::F64, ValType::I64) => b.op(0xAA, "i64.trunc_f64_s"),
            _ => {}
        }
    }

    fn infer_res_ok_validated(
        &self,
        expr: &Expr,
        env: &HashMap<String, LocalInfo>,
    ) -> Option<String> {
        match &expr.kind {
            ExprKind::Ident(n) => env.get(n).and_then(|info| info.res_ok_validated.clone()),
            ExprKind::EnumLit {
                enum_name, variant, ..
            } if self.validated_types.contains_key(enum_name) && variant == "new" => {
                Some(enum_name.clone())
            }
            ExprKind::MethodCall {
                receiver, method, ..
            } => {
                if let ExprKind::Ident(tname) = &receiver.kind {
                    if !env.contains_key(tname)
                        && self.validated_types.contains_key(tname)
                        && method == "new"
                    {
                        return Some(tname.clone());
                    }
                }
                None
            }
            _ => None,
        }
    }

    fn infer_validated_name(
        &self,
        expr: &Expr,
        env: &HashMap<String, LocalInfo>,
    ) -> Option<String> {
        match &expr.kind {
            ExprKind::Ident(n) => env.get(n).and_then(|info| info.validated_name.clone()),
            ExprKind::Call { callee, .. } if self.validated_types.contains_key(callee) => {
                Some(callee.clone())
            }
            ExprKind::EnumLit {
                enum_name, variant, ..
            } if self.validated_types.contains_key(enum_name) && variant == "from" => {
                Some(enum_name.clone())
            }
            ExprKind::MethodCall {
                receiver, method, ..
            } => {
                if let ExprKind::Ident(tname) = &receiver.kind {
                    if !env.contains_key(tname)
                        && self.validated_types.contains_key(tname)
                        && method == "from"
                    {
                        return Some(tname.clone());
                    }
                }
                None
            }
            _ => None,
        }
    }

    fn is_str_expr(&self, expr: &Expr, env: &HashMap<String, LocalInfo>) -> bool {
        match &expr.kind {
            ExprKind::Str(_) => true,
            ExprKind::Ident(n) => env.get(n).map(|i| i.is_str).unwrap_or(false),
            ExprKind::Index { object, index } => {
                matches!(index.kind, ExprKind::Range { .. }) && self.is_str_expr(object, env)
            }
            ExprKind::MethodCall {
                receiver, method, ..
            } => (method == "slice" || method == SLICE_METHOD || method == PY_SLICE_METHOD)
                && self.is_str_expr(receiver, env),
            ExprKind::Call { callee, .. } => callee == "str_slice" || callee == "str_concat",
            ExprKind::If {
                then_expr,
                else_expr,
                ..
            } => self.is_str_expr(then_expr, env) || self.is_str_expr(else_expr, env),
            _ => false,
        }
    }

    fn is_vec_expr(&self, expr: &Expr, env: &HashMap<String, LocalInfo>) -> bool {
        match &expr.kind {
            ExprKind::VecLit { .. } => true,
            ExprKind::Ident(n) => env.get(n).map(|i| i.is_vec).unwrap_or(false),
            ExprKind::Index { object, index } => {
                matches!(index.kind, ExprKind::Range { .. }) && self.is_vec_expr(object, env)
            }
            ExprKind::MethodCall {
                receiver, method, ..
            } => (method == "slice" || method == SLICE_METHOD || method == PY_SLICE_METHOD)
                && self.is_vec_expr(receiver, env),
            ExprKind::If {
                then_expr,
                else_expr,
                ..
            } => self.is_vec_expr(then_expr, env) || self.is_vec_expr(else_expr, env),
            _ => false,
        }
    }

    /// Normalize Pythonic negative index `l_idx` against `l_len`, trapping if out of bounds.
    fn emit_norm_index_or_trap(&self, b: &mut BodyBuilder, l_idx: u32, l_len: u32) {
        // if l_idx < 0 { l_idx = l_idx + l_len }
        b.local_get(l_idx);
        b.i64_const(0);
        b.op(0x53, "i64.lt_s");
        b.if_void();
        b.local_get(l_idx);
        b.local_get(l_len);
        b.op(0x7C, "i64.add");
        b.local_set(l_idx);
        b.end_block();

        // if l_idx < 0 || l_idx >= l_len { unreachable }
        b.local_get(l_idx);
        b.i64_const(0);
        b.op(0x53, "i64.lt_s");
        b.local_get(l_idx);
        b.local_get(l_len);
        b.op(0x59, "i64.ge_s");
        b.op(0x72, "i32.or");
        b.if_void();
        b.op(0x00, "unreachable");
        b.end_block();
    }

    /// Clamp Pythonic slice bounds `[l_start, l_end)` against `l_len`.
    fn emit_clamp_slice(&self, b: &mut BodyBuilder, l_start: u32, l_end: u32, l_len: u32) {
        for &l_bound in &[l_start, l_end] {
            // if bound < 0 { bound += len }
            b.local_get(l_bound);
            b.i64_const(0);
            b.op(0x53, "i64.lt_s");
            b.if_void();
            b.local_get(l_bound);
            b.local_get(l_len);
            b.op(0x7C, "i64.add");
            b.local_set(l_bound);
            b.end_block();
            // if bound < 0 { bound = 0 }
            b.local_get(l_bound);
            b.i64_const(0);
            b.op(0x53, "i64.lt_s");
            b.if_void();
            b.i64_const(0);
            b.local_set(l_bound);
            b.end_block();
            // if bound > len { bound = len }
            b.local_get(l_bound);
            b.local_get(l_len);
            b.op(0x55, "i64.gt_s");
            b.if_void();
            b.local_get(l_len);
            b.local_set(l_bound);
            b.end_block();
        }
        // if l_end < l_start { l_end = l_start }
        b.local_get(l_end);
        b.local_get(l_start);
        b.op(0x53, "i64.lt_s");
        b.if_void();
        b.local_get(l_start);
        b.local_set(l_end);
        b.end_block();
    }

    // Packed strings store a pointer in the upper half and a byte length in the lower half.
    fn emit_str_byte(b: &mut BodyBuilder, packed: u32, offset: u32) {
        b.local_get(packed);
        b.i64_const(32);
        b.op(0x88, "i64.shr_u");
        b.op(0xA7, "i32.wrap_i64");
        b.local_get(offset);
        b.op(0x6A, "i32.add");
        b.i32_load8_u();
    }

    // Called inside the membership loop. A match exits the outer block, a mismatch
    // resumes the scan at the next slot. Empty strings never dereference a pointer.
    fn emit_str_member_match(b: &mut BodyBuilder, needle: u32) {
        let item = b.alloc_local(ValType::I64);
        b.local_set(item);
        b.local_get(item);
        b.op(0xA7, "i32.wrap_i64");
        b.local_get(needle);
        b.op(0xA7, "i32.wrap_i64");
        b.op(0x46, "i32.eq");
        b.if_void();
        let offset = b.alloc_local(ValType::I32);
        b.i32_const(0);
        b.local_set(offset);
        b.loop_void();
        b.local_get(offset);
        b.local_get(needle);
        b.op(0xA7, "i32.wrap_i64");
        b.op(0x46, "i32.eq");
        b.br_if(3);
        Self::emit_str_byte(b, item, offset);
        Self::emit_str_byte(b, needle, offset);
        b.op(0x47, "i32.ne");
        b.br_if(1);
        b.local_get(offset);
        b.i32_const(1);
        b.op(0x6A, "i32.add");
        b.local_set(offset);
        b.br(0);
        b.end_block();
        b.end_block();
    }

    fn emit_str_concat(
        &mut self,
        args: &[Expr],
        b: &mut BodyBuilder,
        env: &HashMap<String, LocalInfo>,
    ) -> Result<(), String> {
        let left = b.alloc_local(ValType::I64);
        let right = b.alloc_local(ValType::I64);
        self.emit_expr(&args[0], b, env)?;
        b.local_set(left);
        self.emit_expr(&args[1], b, env)?;
        b.local_set(right);

        let start = b.alloc_local(ValType::I32);
        let dst = b.alloc_local(ValType::I32);
        let offset = b.alloc_local(ValType::I32);
        b.global_get(0);
        b.local_set(start);
        b.local_get(start);
        b.local_set(dst);
        for source in [left, right] {
            b.i32_const(0);
            b.local_set(offset);
            b.block_void();
            b.loop_void();
            b.local_get(offset);
            b.local_get(source);
            b.op(0xA7, "i32.wrap_i64");
            b.op(0x46, "i32.eq");
            b.br_if(1);
            b.local_get(dst);
            Self::emit_str_byte(b, source, offset);
            b.i32_store8(0);
            for local in [dst, offset] {
                b.local_get(local);
                b.i32_const(1);
                b.op(0x6A, "i32.add");
                b.local_set(local);
            }
            b.br(0);
            b.end_block();
            b.end_block();
        }
        // Keep subsequent vector allocations aligned.
        b.local_get(dst);
        b.i32_const(7);
        b.op(0x6A, "i32.add");
        b.i32_const(-8);
        b.op(0x71, "i32.and");
        b.global_set(0);
        b.local_get(start);
        b.op(0xAD, "i64.extend_i32_u");
        b.i64_const(32);
        b.op(0x86, "i64.shl");
        b.local_get(dst);
        b.local_get(start);
        b.op(0x6B, "i32.sub");
        b.op(0xAD, "i64.extend_i32_u");
        b.op(0x84, "i64.or");
        Ok(())
    }

    fn emit_str_slice_packed(
        &mut self,
        str_expr: &Expr,
        start_e: &Expr,
        end_e: &Expr,
        inclusive: bool,
        b: &mut BodyBuilder,
        env: &HashMap<String, LocalInfo>,
    ) -> Result<Option<ValType>, String> {
        self.emit_expr(str_expr, b, env)?;
        let l_packed = b.alloc_local(ValType::I64);
        b.local_set(l_packed);

        let l_ptr = b.alloc_local(ValType::I64);
        b.local_get(l_packed);
        b.i64_const(32);
        b.op(0x88, "i64.shr_u");
        b.local_set(l_ptr);

        let l_len = b.alloc_local(ValType::I64);
        b.local_get(l_packed);
        b.i64_const(0xFFFF_FFFF);
        b.op(0x83, "i64.and");
        b.local_set(l_len);

        let l_start = b.alloc_local(ValType::I64);
        self.emit_expr(start_e, b, env)?;
        b.local_set(l_start);

        let l_end = b.alloc_local(ValType::I64);
        self.emit_expr(end_e, b, env)?;
        if inclusive {
            b.i64_const(1);
            b.op(0x7C, "i64.add");
        }
        b.local_set(l_end);

        self.emit_clamp_slice(b, l_start, l_end, l_len);

        // ((ptr + start) << 32) | (end - start)
        b.local_get(l_ptr);
        b.local_get(l_start);
        b.op(0x7C, "i64.add");
        b.i64_const(32);
        b.op(0x86, "i64.shl");
        b.local_get(l_end);
        b.local_get(l_start);
        b.op(0x7D, "i64.sub");
        b.op(0x84, "i64.or");
        Ok(Some(ValType::I64))
    }

    // All vector slots hold 64 bits, including packed strings and f64 bits.
    fn emit_vec_push_slot(&mut self, b: &mut BodyBuilder, l_hdr: u32, value: u32) {
        let l_len = b.alloc_local(ValType::I64);
        b.local_get(l_hdr);
        b.i64_load(0);
        b.local_set(l_len);

        let l_cap = b.alloc_local(ValType::I64);
        b.local_get(l_hdr);
        b.i64_load(8);
        b.local_set(l_cap);

        let l_data = b.alloc_local(ValType::I32);
        b.local_get(l_hdr);
        b.i64_load(16);
        b.op(0xA7, "i32.wrap_i64");
        b.local_set(l_data);

        // Grow if len >= cap
        b.local_get(l_len);
        b.local_get(l_cap);
        b.op(0x59, "i64.ge_s");
        b.if_void();

        let l_new_cap = b.alloc_local(ValType::I64);
        b.local_get(l_cap);
        b.i64_const(0);
        b.op(0x57, "i64.le_s");
        b.if_result(ValType::I64);
        b.i64_const(8);
        b.else_();
        b.local_get(l_cap);
        b.i64_const(2);
        b.op(0x7E, "i64.mul");
        b.end_block();
        b.local_set(l_new_cap);

        let l_new_data = b.alloc_local(ValType::I32);
        b.global_get(0);
        b.local_set(l_new_data);
        b.global_get(0);
        b.local_get(l_new_cap);
        b.op(0xA7, "i32.wrap_i64");
        b.i32_const(8);
        b.op(0x6C, "i32.mul");
        b.op(0x6A, "i32.add");
        b.global_set(0);

        // Copy old elements [0..len)
        let l_k = b.alloc_local(ValType::I64);
        b.i64_const(0);
        b.local_set(l_k);
        b.block_void();
        b.loop_void();
        b.local_get(l_k);
        b.local_get(l_len);
        b.op(0x59, "i64.ge_s");
        b.br_if(1);

        b.local_get(l_new_data);
        b.local_get(l_k);
        b.op(0xA7, "i32.wrap_i64");
        b.i32_const(8);
        b.op(0x6C, "i32.mul");
        b.op(0x6A, "i32.add");

        b.local_get(l_data);
        b.local_get(l_k);
        b.op(0xA7, "i32.wrap_i64");
        b.i32_const(8);
        b.op(0x6C, "i32.mul");
        b.op(0x6A, "i32.add");
        b.i64_load(0);
        b.i64_store(0);

        b.local_get(l_k);
        b.i64_const(1);
        b.op(0x7C, "i64.add");
        b.local_set(l_k);
        b.br(0);
        b.end_block();
        b.end_block();

        b.local_get(l_hdr);
        b.local_get(l_new_cap);
        b.i64_store(8);
        b.local_get(l_hdr);
        b.local_get(l_new_data);
        b.op(0xAD, "i64.extend_i32_u");
        b.i64_store(16);
        b.local_get(l_new_data);
        b.local_set(l_data);

        b.end_block(); // end if len >= cap

        // data[len * 8] = val
        b.local_get(l_data);
        b.local_get(l_len);
        b.op(0xA7, "i32.wrap_i64");
        b.i32_const(8);
        b.op(0x6C, "i32.mul");
        b.op(0x6A, "i32.add");
        b.local_get(value);
        b.i64_store(0);

        // hdr.len = len + 1
        b.local_get(l_hdr);
        b.local_get(l_len);
        b.i64_const(1);
        b.op(0x7C, "i64.add");
        b.i64_store(0);
    }

    fn emit_vec_extend(&mut self, b: &mut BodyBuilder, dst: u32, src: u32) {
        // Snapshot the original range so xs.extend(xs) stops even across growth.
        // The Wasm bump allocator keeps the old data alive after a resize.
        let count = b.alloc_local(ValType::I64);
        let cursor = b.alloc_local(ValType::I32);
        b.local_get(src);
        b.i64_load(0);
        b.local_set(count);
        b.local_get(src);
        b.i64_load(16);
        b.op(0xA7, "i32.wrap_i64");
        b.local_set(cursor);

        b.block_void();
        b.loop_void();
        b.local_get(count);
        b.op(0x50, "i64.eqz");
        b.br_if(1);
        let slot = b.alloc_local(ValType::I64);
        b.local_get(cursor);
        b.i64_load(0);
        b.local_set(slot);
        self.emit_vec_push_slot(b, dst, slot);
        b.local_get(cursor);
        b.i32_const(8);
        b.op(0x6A, "i32.add");
        b.local_set(cursor);
        b.local_get(count);
        b.i64_const(1);
        b.op(0x7D, "i64.sub");
        b.local_set(count);
        b.br(0);
        b.end_block();
        b.end_block();
    }

    fn emit_vec_slice(
        &mut self,
        vec_expr: &Expr,
        start_e: &Expr,
        end_e: &Expr,
        inclusive: bool,
        b: &mut BodyBuilder,
        env: &HashMap<String, LocalInfo>,
    ) -> Result<Option<ValType>, String> {
        self.emit_expr(vec_expr, b, env)?;
        let l_src_hdr = b.alloc_local(ValType::I32);
        b.op(0xA7, "i32.wrap_i64");
        b.local_set(l_src_hdr);

        let l_len = b.alloc_local(ValType::I64);
        b.local_get(l_src_hdr);
        b.i64_load(0);
        b.local_set(l_len);

        let l_src_data = b.alloc_local(ValType::I32);
        b.local_get(l_src_hdr);
        b.i64_load(16);
        b.op(0xA7, "i32.wrap_i64");
        b.local_set(l_src_data);

        let l_start = b.alloc_local(ValType::I64);
        self.emit_expr(start_e, b, env)?;
        b.local_set(l_start);

        let l_end = b.alloc_local(ValType::I64);
        self.emit_expr(end_e, b, env)?;
        if inclusive {
            b.i64_const(1);
            b.op(0x7C, "i64.add");
        }
        b.local_set(l_end);

        self.emit_clamp_slice(b, l_start, l_end, l_len);

        let l_new_len = b.alloc_local(ValType::I64);
        b.local_get(l_end);
        b.local_get(l_start);
        b.op(0x7D, "i64.sub");
        b.local_set(l_new_len);

        let l_new_cap = b.alloc_local(ValType::I64);
        b.local_get(l_new_len);
        b.i64_const(8);
        b.op(0x53, "i64.lt_s");
        b.if_result(ValType::I64);
        b.i64_const(8);
        b.else_();
        b.local_get(l_new_len);
        b.end_block();
        b.local_set(l_new_cap);

        // Allocate 24-byte header
        let l_dst_hdr = b.alloc_local(ValType::I32);
        b.global_get(0);
        b.local_set(l_dst_hdr);
        b.global_get(0);
        b.i32_const(24);
        b.op(0x6A, "i32.add");
        b.global_set(0);

        // Allocate data buffer: new_cap * 8
        let l_dst_data = b.alloc_local(ValType::I32);
        b.global_get(0);
        b.local_set(l_dst_data);
        b.global_get(0);
        b.local_get(l_new_cap);
        b.op(0xA7, "i32.wrap_i64");
        b.i32_const(8);
        b.op(0x6C, "i32.mul");
        b.op(0x6A, "i32.add");
        b.global_set(0);

        // Populate header
        b.local_get(l_dst_hdr);
        b.local_get(l_new_len);
        b.i64_store(0);
        b.local_get(l_dst_hdr);
        b.local_get(l_new_cap);
        b.i64_store(8);
        b.local_get(l_dst_hdr);
        b.local_get(l_dst_data);
        b.op(0xAD, "i64.extend_i32_u");
        b.i64_store(16);

        // Copy loop: k = 0..new_len
        let l_k = b.alloc_local(ValType::I64);
        b.i64_const(0);
        b.local_set(l_k);
        b.block_void();
        b.loop_void();
        b.local_get(l_k);
        b.local_get(l_new_len);
        b.op(0x59, "i64.ge_s");
        b.br_if(1);

        // dst_data[k*8] = src_data[(start + k)*8]
        b.local_get(l_dst_data);
        b.local_get(l_k);
        b.op(0xA7, "i32.wrap_i64");
        b.i32_const(8);
        b.op(0x6C, "i32.mul");
        b.op(0x6A, "i32.add");

        b.local_get(l_src_data);
        b.local_get(l_start);
        b.local_get(l_k);
        b.op(0x7C, "i64.add");
        b.op(0xA7, "i32.wrap_i64");
        b.i32_const(8);
        b.op(0x6C, "i32.mul");
        b.op(0x6A, "i32.add");
        b.i64_load(0);
        b.i64_store(0);

        b.local_get(l_k);
        b.i64_const(1);
        b.op(0x7C, "i64.add");
        b.local_set(l_k);
        b.br(0);
        b.end_block();
        b.end_block();

        b.local_get(l_dst_hdr);
        b.op(0xAD, "i64.extend_i32_u");
        Ok(Some(ValType::I64))
    }

    fn infer_expr_kind(
        &self,
        expr: &Expr,
        env: &HashMap<String, LocalInfo>,
    ) -> (ValType, Option<String>) {
        match &expr.kind {
            ExprKind::Float(_) => (ValType::F64, None),
            ExprKind::Ident(n) => match env.get(n) {
                Some(info) => (info.ty, info.struct_name.clone()),
                None => (ValType::I64, None),
            },
            ExprKind::StructLit { name, .. } => (ValType::I64, Some(name.clone())),
            ExprKind::If {
                then_expr,
                else_expr,
                ..
            } => {
                let (tt, ts) = self.infer_expr_kind(then_expr, env);
                let (et, _) = self.infer_expr_kind(else_expr, env);
                if tt == ValType::F64 || et == ValType::F64 {
                    (ValType::F64, None)
                } else {
                    (tt, ts)
                }
            }
            ExprKind::Unary { expr: inner, op } => match op {
                UnaryOp::Neg => self.infer_expr_kind(inner, env),
                UnaryOp::Not | UnaryOp::BitNot => (ValType::I64, None),
            },
            ExprKind::Binary { op, left, right } => match op {
                BinOp::Eq
                | BinOp::Ne
                | BinOp::Lt
                | BinOp::Le
                | BinOp::Gt
                | BinOp::Ge
                | BinOp::And
                | BinOp::Or => (ValType::I64, None),
                BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div => {
                    let (lt, _) = self.infer_expr_kind(left, env);
                    let (rt, _) = self.infer_expr_kind(right, env);
                    if lt == ValType::F64 || rt == ValType::F64 {
                        (ValType::F64, None)
                    } else {
                        (ValType::I64, None)
                    }
                }
                _ => (ValType::I64, None),
            },
            ExprKind::Call { callee, .. } => {
                if !self.fn_sigs.contains_key(callee) && callee == "float" {
                    return (ValType::F64, None);
                }
                if let Some((base_ty, _)) = self.validated_types.get(callee) {
                    return (wasm_valtype(base_ty), None);
                }
                if let Some(sig) = self.fn_sigs.get(callee) {
                    if let Some(&vt) = sig.results.first() {
                        return (vt, None);
                    }
                }
                (ValType::I64, None)
            }
            ExprKind::EnumLit {
                enum_name, variant, ..
            } => {
                if let Some((base_ty, _)) = self.validated_types.get(enum_name) {
                    if matches!(variant.as_str(), "raw" | "from") {
                        return (wasm_valtype(base_ty), None);
                    }
                }
                (ValType::I64, None)
            }
            ExprKind::MethodCall {
                receiver, method, ..
            } => {
                if let ExprKind::Ident(tname) = &receiver.kind {
                    if !env.contains_key(tname) {
                        if let Some((base_ty, _)) = self.validated_types.get(tname) {
                            if matches!(method.as_str(), "raw" | "from") {
                                return (wasm_valtype(base_ty), None);
                            }
                            return (ValType::I64, None);
                        }
                    }
                }
                if method == "raw" {
                    return self.infer_expr_kind(receiver, env);
                }
                (ValType::I64, None)
            }
            _ => (ValType::I64, None),
        }
    }

    fn emit_expr(
        &mut self,
        expr: &Expr,
        b: &mut BodyBuilder,
        env: &HashMap<String, LocalInfo>,
    ) -> Result<(), String> {
        let got = self.emit_expr_opt(expr, b, env)?;
        if got.is_none() {
            b.i64_const(0);
        }
        Ok(())
    }

    fn emit_expr_opt(
        &mut self,
        expr: &Expr,
        b: &mut BodyBuilder,
        env: &HashMap<String, LocalInfo>,
    ) -> Result<Option<ValType>, String> {
        match &expr.kind {
            ExprKind::Int(v) => {
                b.i64_const(*v);
                Ok(Some(ValType::I64))
            }
            ExprKind::UInt(v) => {
                b.i64_const(*v as i64);
                Ok(Some(ValType::I64))
            }
            ExprKind::Float(s) => {
                let v = s.parse::<f64>().unwrap_or(0.0);
                b.f64_const(v);
                Ok(Some(ValType::F64))
            }
            ExprKind::Bool(v) => {
                b.i64_const(if *v { 1 } else { 0 });
                Ok(Some(ValType::I64))
            }
            ExprKind::Str(s) => {
                let (ptr, len) = self.intern_string(s);
                let packed = ((ptr as i64) << 32) | (len as i64);
                b.i64_const(packed);
                Ok(Some(ValType::I64))
            }
            ExprKind::Ident(name) => {
                let info = env
                    .get(name)
                    .ok_or_else(|| format!("wasm codegen: undefined identifier '{}'", name))?;
                b.local_get(info.index);
                Ok(Some(info.ty))
            }
            ExprKind::Unary { op, expr: inner } => {
                let (ty, _) = self.infer_expr_kind(inner, env);
                match op {
                    UnaryOp::Neg => {
                        if ty == ValType::F64 {
                            self.emit_expr(inner, b, env)?;
                            b.op(0x9A, "f64.neg");
                            Ok(Some(ValType::F64))
                        } else {
                            b.i64_const(0);
                            self.emit_expr(inner, b, env)?;
                            b.op(0x7D, "i64.sub");
                            Ok(Some(ValType::I64))
                        }
                    }
                    UnaryOp::Not => {
                        self.emit_expr(inner, b, env)?;
                        b.op(0x50, "i64.eqz");
                        b.op(0xAD, "i64.extend_i32_u");
                        Ok(Some(ValType::I64))
                    }
                    UnaryOp::BitNot => {
                        self.emit_expr(inner, b, env)?;
                        b.i64_const(-1);
                        b.op(0x85, "i64.xor");
                        Ok(Some(ValType::I64))
                    }
                }
            }
            ExprKind::Binary { op, left, right } => {
                let (lt, _) = self.infer_expr_kind(left, env);
                let (rt, _) = self.infer_expr_kind(right, env);
                let use_float = (lt == ValType::F64 || rt == ValType::F64)
                    && matches!(
                        op,
                        BinOp::Add
                            | BinOp::Sub
                            | BinOp::Mul
                            | BinOp::Div
                            | BinOp::Eq
                            | BinOp::Ne
                            | BinOp::Lt
                            | BinOp::Le
                            | BinOp::Gt
                            | BinOp::Ge
                    );
                self.emit_expr(left, b, env)?;
                if use_float {
                    self.coerce(b, lt, ValType::F64);
                }
                self.emit_expr(right, b, env)?;
                if use_float {
                    self.coerce(b, rt, ValType::F64);
                }
                if use_float {
                    match op {
                        BinOp::Add => {
                            b.op(0xA0, "f64.add");
                            return Ok(Some(ValType::F64));
                        }
                        BinOp::Sub => {
                            b.op(0xA1, "f64.sub");
                            return Ok(Some(ValType::F64));
                        }
                        BinOp::Mul => {
                            b.op(0xA2, "f64.mul");
                            return Ok(Some(ValType::F64));
                        }
                        BinOp::Div => {
                            b.op(0xA3, "f64.div");
                            return Ok(Some(ValType::F64));
                        }
                        BinOp::Eq => b.op(0x61, "f64.eq"),
                        BinOp::Ne => b.op(0x62, "f64.ne"),
                        BinOp::Lt => b.op(0x63, "f64.lt"),
                        BinOp::Le => b.op(0x65, "f64.le"),
                        BinOp::Gt => b.op(0x64, "f64.gt"),
                        BinOp::Ge => b.op(0x66, "f64.ge"),
                        _ => unreachable!(),
                    }
                    b.op(0xAD, "i64.extend_i32_u");
                    Ok(Some(ValType::I64))
                } else {
                    match op {
                        BinOp::Add => b.op(0x7C, "i64.add"),
                        BinOp::Sub => b.op(0x7D, "i64.sub"),
                        BinOp::Mul => b.op(0x7E, "i64.mul"),
                        BinOp::Div => b.op(0x7F, "i64.div_s"),
                        BinOp::Mod => b.op(0x81, "i64.rem_s"),
                        BinOp::BitAnd => b.op(0x83, "i64.and"),
                        BinOp::BitOr => b.op(0x84, "i64.or"),
                        BinOp::BitXor => b.op(0x85, "i64.xor"),
                        BinOp::Shl => b.op(0x86, "i64.shl"),
                        BinOp::Shr => b.op(0x87, "i64.shr_s"),
                        BinOp::And => b.op(0x83, "i64.and"),
                        BinOp::Or => b.op(0x84, "i64.or"),
                        BinOp::Eq => {
                            b.op(0x51, "i64.eq");
                            b.op(0xAD, "i64.extend_i32_u");
                        }
                        BinOp::Ne => {
                            b.op(0x52, "i64.ne");
                            b.op(0xAD, "i64.extend_i32_u");
                        }
                        BinOp::Lt => {
                            b.op(0x53, "i64.lt_s");
                            b.op(0xAD, "i64.extend_i32_u");
                        }
                        BinOp::Le => {
                            b.op(0x57, "i64.le_s");
                            b.op(0xAD, "i64.extend_i32_u");
                        }
                        BinOp::Gt => {
                            b.op(0x55, "i64.gt_s");
                            b.op(0xAD, "i64.extend_i32_u");
                        }
                        BinOp::Ge => {
                            b.op(0x59, "i64.ge_s");
                            b.op(0xAD, "i64.extend_i32_u");
                        }
                        BinOp::Pow => {
                            let l_exp = b.alloc_local(ValType::I64);
                            let l_base = b.alloc_local(ValType::I64);
                            let l_acc = b.alloc_local(ValType::I64);
                            b.local_set(l_exp);
                            b.local_set(l_base);
                            // Trap on negative integer exponent
                            b.local_get(l_exp);
                            b.i64_const(0);
                            b.op(0x53, "i64.lt_s");
                            b.if_void();
                            b.op(0x00, "unreachable");
                            b.end_block();
                            b.i64_const(1);
                            b.local_set(l_acc);
                            b.block_void();
                            b.loop_void();
                            b.local_get(l_exp);
                            b.i64_const(0);
                            b.op(0x57, "i64.le_s");
                            b.br_if(1);
                            b.local_get(l_exp);
                            b.i64_const(1);
                            b.op(0x83, "i64.and");
                            b.i64_const(0);
                            b.op(0x52, "i64.ne");
                            b.if_void();
                            b.local_get(l_acc);
                            b.local_get(l_base);
                            b.op(0x7E, "i64.mul");
                            b.local_set(l_acc);
                            b.end_block();
                            b.local_get(l_exp);
                            b.i64_const(1);
                            b.op(0x87, "i64.shr_s");
                            b.local_set(l_exp);
                            b.local_get(l_exp);
                            b.i64_const(0);
                            b.op(0x55, "i64.gt_s");
                            b.if_void();
                            b.local_get(l_base);
                            b.local_get(l_base);
                            b.op(0x7E, "i64.mul");
                            b.local_set(l_base);
                            b.end_block();
                            b.br(0);
                            b.end_block();
                            b.end_block();
                            b.local_get(l_acc);
                        }
                    }
                    Ok(Some(ValType::I64))
                }
            }
            ExprKind::Call { callee, args } => {
                if matches!(callee.as_str(), "print" | "println" | "print_i64" | "print_f64" | "print_bool" | "print_u64" | "print_u32" | "print_u8") {
                    let newline = true;
                    if let Some(arg) = args.first() {
                        self.emit_print_arg(arg, b, env)?;
                    }
                    if newline {
                        b.call(self.fn_write_nl, "__write_newline");
                    }
                    return Ok(None);
                }
                if callee == "assert" {
                    if let Some(cond) = args.first() {
                        self.emit_cond_i32(cond, b, env)?;
                        b.op(0x45, "i32.eqz");
                        b.if_void();
                        b.op(0x00, "unreachable");
                        b.end_block();
                    }
                    return Ok(None);
                }
                if callee == "str_len" && args.len() == 1 {
                    self.emit_expr(&args[0], b, env)?;
                    b.i64_const(0xFFFF_FFFF);
                    b.op(0x83, "i64.and");
                    return Ok(Some(ValType::I64));
                }
                if callee == "str_concat" && args.len() == 2 {
                    self.emit_str_concat(args, b, env)?;
                    return Ok(Some(ValType::I64));
                }
                if callee == "str_slice" && args.len() == 3 {
                    return self.emit_str_slice_packed(&args[0], &args[1], &args[2], false, b, env);
                }
                if callee == "len" && args.len() == 1 {
                    if self.is_str_expr(&args[0], env) {
                        self.emit_expr(&args[0], b, env)?;
                        b.i64_const(0xFFFF_FFFF);
                        b.op(0x83, "i64.and");
                    } else {
                        self.emit_expr(&args[0], b, env)?;
                        b.op(0xA7, "i32.wrap_i64");
                        b.i64_load(0);
                    }
                    return Ok(Some(ValType::I64));
                }
                if !self.fn_sigs.contains_key(callee) {
                    match callee.as_str() {
                        "abs" if args.len() == 1 => {
                            let (vt, _) = self.infer_expr_kind(&args[0], env);
                            self.emit_expr(&args[0], b, env)?;
                            if vt == ValType::F64 {
                                b.op(0x99, "f64.abs");
                                return Ok(Some(ValType::F64));
                            }
                            let l_v = b.alloc_local(ValType::I64);
                            b.local_set(l_v);
                            b.local_get(l_v);
                            b.i64_const(0);
                            b.op(0x53, "i64.lt_s");
                            b.if_void();
                            b.i64_const(0);
                            b.local_get(l_v);
                            b.op(0x7D, "i64.sub");
                            b.local_set(l_v);
                            b.end_block();
                            b.local_get(l_v);
                            return Ok(Some(ValType::I64));
                        }
                        "min" | "max" if args.len() == 2 => {
                            let (vt, _) = self.infer_expr_kind(&args[0], env);
                            self.emit_expr(&args[0], b, env)?;
                            self.emit_expr(&args[1], b, env)?;
                            if vt == ValType::F64 {
                                if callee == "min" {
                                    b.op(0xA4, "f64.min");
                                } else {
                                    b.op(0xA5, "f64.max");
                                }
                                return Ok(Some(ValType::F64));
                            }
                            let l_b = b.alloc_local(ValType::I64);
                            let l_a = b.alloc_local(ValType::I64);
                            b.local_set(l_b);
                            b.local_set(l_a);
                            b.local_get(l_b);
                            b.local_get(l_a);
                            if callee == "min" {
                                b.op(0x53, "i64.lt_s");
                            } else {
                                b.op(0x55, "i64.gt_s");
                            }
                            b.if_void();
                            b.local_get(l_b);
                            b.local_set(l_a);
                            b.end_block();
                            b.local_get(l_a);
                            return Ok(Some(ValType::I64));
                        }
                        "sum" if args.len() == 1 => {
                            self.emit_expr(&args[0], b, env)?;
                            let l_hdr = b.alloc_local(ValType::I32);
                            let l_len = b.alloc_local(ValType::I64);
                            let l_data = b.alloc_local(ValType::I32);
                            let l_i = b.alloc_local(ValType::I64);
                            let l_acc = b.alloc_local(ValType::I64);
                            b.op(0xA7, "i32.wrap_i64");
                            b.local_set(l_hdr);
                            b.local_get(l_hdr);
                            b.i64_load(0);
                            b.local_set(l_len);
                            b.local_get(l_hdr);
                            b.i64_load(16);
                            b.op(0xA7, "i32.wrap_i64");
                            b.local_set(l_data);
                            b.i64_const(0);
                            b.local_set(l_i);
                            b.i64_const(0);
                            b.local_set(l_acc);
                            b.block_void();
                            b.loop_void();
                            b.local_get(l_i);
                            b.local_get(l_len);
                            b.op(0x59, "i64.ge_s");
                            b.br_if(1);
                            b.local_get(l_acc);
                            b.local_get(l_data);
                            b.local_get(l_i);
                            b.op(0xA7, "i32.wrap_i64");
                            b.i32_const(8);
                            b.op(0x6C, "i32.mul");
                            b.op(0x6A, "i32.add");
                            b.i64_load(0);
                            b.op(0x7C, "i64.add");
                            b.local_set(l_acc);
                            b.local_get(l_i);
                            b.i64_const(1);
                            b.op(0x7C, "i64.add");
                            b.local_set(l_i);
                            b.br(0);
                            b.end_block();
                            b.end_block();
                            b.local_get(l_acc);
                            return Ok(Some(ValType::I64));
                        }
                        "min" | "max" if args.len() == 1 => {
                            self.emit_expr(&args[0], b, env)?;
                            let l_hdr = b.alloc_local(ValType::I32);
                            let l_len = b.alloc_local(ValType::I64);
                            let l_data = b.alloc_local(ValType::I32);
                            let l_i = b.alloc_local(ValType::I64);
                            let l_best = b.alloc_local(ValType::I64);
                            let l_cur = b.alloc_local(ValType::I64);
                            b.op(0xA7, "i32.wrap_i64");
                            b.local_set(l_hdr);
                            b.local_get(l_hdr);
                            b.i64_load(0);
                            b.local_set(l_len);
                            b.local_get(l_len);
                            b.i64_const(0);
                            b.op(0x57, "i64.le_s");
                            b.if_void();
                            b.op(0x00, "unreachable");
                            b.end_block();
                            b.local_get(l_hdr);
                            b.i64_load(16);
                            b.op(0xA7, "i32.wrap_i64");
                            b.local_set(l_data);
                            b.local_get(l_data);
                            b.i64_load(0);
                            b.local_set(l_best);
                            b.i64_const(1);
                            b.local_set(l_i);
                            b.block_void();
                            b.loop_void();
                            b.local_get(l_i);
                            b.local_get(l_len);
                            b.op(0x59, "i64.ge_s");
                            b.br_if(1);
                            b.local_get(l_data);
                            b.local_get(l_i);
                            b.op(0xA7, "i32.wrap_i64");
                            b.i32_const(8);
                            b.op(0x6C, "i32.mul");
                            b.op(0x6A, "i32.add");
                            b.i64_load(0);
                            b.local_set(l_cur);
                            b.local_get(l_cur);
                            b.local_get(l_best);
                            if callee == "min" {
                                b.op(0x53, "i64.lt_s");
                            } else {
                                b.op(0x55, "i64.gt_s");
                            }
                            b.if_void();
                            b.local_get(l_cur);
                            b.local_set(l_best);
                            b.end_block();
                            b.local_get(l_i);
                            b.i64_const(1);
                            b.op(0x7C, "i64.add");
                            b.local_set(l_i);
                            b.br(0);
                            b.end_block();
                            b.end_block();
                            b.local_get(l_best);
                            return Ok(Some(ValType::I64));
                        }
                        "any" | "all" if args.len() == 1 => {
                            let is_any = callee == "any";
                            self.emit_expr(&args[0], b, env)?;
                            let l_hdr = b.alloc_local(ValType::I32);
                            let l_len = b.alloc_local(ValType::I64);
                            let l_data = b.alloc_local(ValType::I32);
                            let l_i = b.alloc_local(ValType::I64);
                            let l_res = b.alloc_local(ValType::I64);
                            b.op(0xA7, "i32.wrap_i64");
                            b.local_set(l_hdr);
                            b.local_get(l_hdr);
                            b.i64_load(0);
                            b.local_set(l_len);
                            b.local_get(l_hdr);
                            b.i64_load(16);
                            b.op(0xA7, "i32.wrap_i64");
                            b.local_set(l_data);
                            b.i64_const(0);
                            b.local_set(l_i);
                            b.i64_const(if is_any { 0 } else { 1 });
                            b.local_set(l_res);
                            b.block_void();
                            b.loop_void();
                            b.local_get(l_i);
                            b.local_get(l_len);
                            b.op(0x59, "i64.ge_s");
                            b.br_if(1);
                            b.local_get(l_data);
                            b.local_get(l_i);
                            b.op(0xA7, "i32.wrap_i64");
                            b.i32_const(8);
                            b.op(0x6C, "i32.mul");
                            b.op(0x6A, "i32.add");
                            b.i64_load(0);
                            b.i64_const(0);
                            if is_any {
                                b.op(0x52, "i64.ne");
                            } else {
                                b.op(0x51, "i64.eq");
                            }
                            b.if_void();
                            b.i64_const(if is_any { 1 } else { 0 });
                            b.local_set(l_res);
                            b.br(2);
                            b.end_block();
                            b.local_get(l_i);
                            b.i64_const(1);
                            b.op(0x7C, "i64.add");
                            b.local_set(l_i);
                            b.br(0);
                            b.end_block();
                            b.end_block();
                            b.local_get(l_res);
                            return Ok(Some(ValType::I64));
                        }
                        "int" if args.len() == 1 => {
                            let (vt, _) = self.infer_expr_kind(&args[0], env);
                            self.emit_expr(&args[0], b, env)?;
                            if vt == ValType::F64 {
                                b.op(0xB0, "i64.trunc_f64_s");
                            }
                            return Ok(Some(ValType::I64));
                        }
                        "float" if args.len() == 1 => {
                            let (vt, _) = self.infer_expr_kind(&args[0], env);
                            self.emit_expr(&args[0], b, env)?;
                            if vt != ValType::F64 {
                                b.op(0xB9, "f64.convert_i64_s");
                            }
                            return Ok(Some(ValType::F64));
                        }
                        "bool" if args.len() == 1 => {
                            if self.is_str_expr(&args[0], env) {
                                self.emit_expr(&args[0], b, env)?;
                                b.i64_const(0xFFFF_FFFF);
                                b.op(0x83, "i64.and");
                                b.i64_const(0);
                                b.op(0x52, "i64.ne");
                                b.op(0xAD, "i64.extend_i32_u");
                            } else if self.is_vec_expr(&args[0], env) {
                                self.emit_expr(&args[0], b, env)?;
                                b.op(0xA7, "i32.wrap_i64");
                                b.i64_load(0);
                                b.i64_const(0);
                                b.op(0x55, "i64.gt_s");
                                b.op(0xAD, "i64.extend_i32_u");
                            } else {
                                let (vt, _) = self.infer_expr_kind(&args[0], env);
                                self.emit_expr(&args[0], b, env)?;
                                if vt == ValType::F64 {
                                    b.f64_const(0.0);
                                    b.op(0x62, "f64.ne");
                                } else {
                                    b.i64_const(0);
                                    b.op(0x52, "i64.ne");
                                }
                                b.op(0xAD, "i64.extend_i32_u");
                            }
                            return Ok(Some(ValType::I64));
                        }
                        _ => {}
                    }
                }

                if let Some((base_ty, dom)) = self.validated_types.get(callee).cloned() {
                    let target_vt = wasm_valtype(&base_ty);
                    let arg = args.first().ok_or_else(|| {
                        format!(
                            "wasm codegen: validated type constructor '{}' requires 1 argument",
                            callee
                        )
                    })?;
                    let (at, _) = self.infer_expr_kind(arg, env);
                    self.emit_expr(arg, b, env)?;
                    self.coerce(b, at, target_vt);
                    let l_val = b.alloc_local(target_vt);
                    b.local_set(l_val);
                    self.emit_validated_domain_check(l_val, &dom, b);
                    b.op(0x45, "i32.eqz");
                    b.if_void();
                    b.op(0x00, "unreachable");
                    b.end_block();
                    b.local_get(l_val);
                    return Ok(Some(target_vt));
                }

                let fn_idx = *self
                    .fn_indices
                    .get(callee)
                    .ok_or_else(|| format!("wasm codegen: unknown function '{}'", callee))?;
                let sig = self.fn_sigs[callee].clone();
                for (arg, &param_ty) in args.iter().zip(sig.params.iter()) {
                    let (at, _) = self.infer_expr_kind(arg, env);
                    self.emit_expr(arg, b, env)?;
                    self.coerce(b, at, param_ty);
                }
                b.call(fn_idx, callee);
                Ok(sig.results.first().copied())
            }
            ExprKind::StructLit { name, fields, .. } => {
                let layout = self
                    .structs
                    .get(name)
                    .cloned()
                    .ok_or_else(|| format!("wasm codegen: unknown struct '{}'", name))?;
                let l_ptr = b.alloc_local(ValType::I32);
                // ptr = heap_ptr; heap_ptr += size_bytes
                b.global_get(0);
                b.local_set(l_ptr);
                b.global_get(0);
                b.i32_const(layout.size_bytes as i32);
                b.op(0x6A, "i32.add");
                b.global_set(0);

                for (fname, fexpr) in fields {
                    if let Some(&off) = layout.fields.get(fname) {
                        b.local_get(l_ptr);
                        let (ft, _) = self.infer_expr_kind(fexpr, env);
                        self.emit_expr(fexpr, b, env)?;
                        if ft == ValType::F64 {
                            b.op(0xBD, "i64.reinterpret_f64");
                        }
                        b.i64_store(off);
                    }
                }
                b.local_get(l_ptr);
                b.op(0xAD, "i64.extend_i32_u");
                Ok(Some(ValType::I64))
            }
            ExprKind::FieldAccess { object, field } => {
                let (_, sname) = self.infer_expr_kind(object, env);
                let offset = sname
                    .as_deref()
                    .and_then(|n| self.structs.get(n))
                    .and_then(|l| l.fields.get(field))
                    .copied()
                    .unwrap_or(0);
                self.emit_expr(object, b, env)?;
                b.op(0xA7, "i32.wrap_i64");
                b.i64_load(offset);
                Ok(Some(ValType::I64))
            }
            ExprKind::EnumLit {
                enum_name,
                variant,
                payload,
                ..
            } => {
                if let Some((base_ty, dom)) = self.validated_types.get(enum_name).cloned() {
                    let arg = payload.as_deref().ok_or_else(|| {
                        format!(
                            "wasm codegen: '{}.{}' requires 1 argument",
                            enum_name, variant
                        )
                    })?;
                    return self.emit_validated_assoc_call(enum_name, variant, arg, &base_ty, &dom, b, env);
                }
                Err(format!(
                    "wasm codegen: enum literal '{}::{}' is not yet lowered",
                    enum_name, variant
                ))
            }
            ExprKind::MethodCall {
                receiver,
                method,
                args,
            } => {
                if let ExprKind::Ident(tname) = &receiver.kind {
                    if !env.contains_key(tname) {
                        if let Some((base_ty, dom)) = self.validated_types.get(tname).cloned() {
                            let arg = args.first().ok_or_else(|| {
                                format!(
                                    "wasm codegen: '{}.{}' requires 1 argument",
                                    tname, method
                                )
                            })?;
                            return self.emit_validated_assoc_call(tname, method, arg, &base_ty, &dom, b, env);
                        }
                    }
                }
                if method == "raw" && args.is_empty() {
                    let is_validated = match &receiver.kind {
                        ExprKind::Ident(n) => env
                            .get(n)
                            .and_then(|info| info.validated_name.as_deref())
                            .is_some(),
                        ExprKind::Call { callee, .. } => {
                            self.validated_types.contains_key(callee)
                        }
                        ExprKind::EnumLit {
                            enum_name, variant, ..
                        } => {
                            self.validated_types.contains_key(enum_name)
                                && matches!(variant.as_str(), "from" | "raw")
                        }
                        ExprKind::MethodCall {
                            receiver: inner,
                            method: m,
                            ..
                        } => {
                            if let ExprKind::Ident(tname) = &inner.kind {
                                !env.contains_key(tname)
                                    && self.validated_types.contains_key(tname)
                                    && matches!(m.as_str(), "from" | "raw")
                            } else {
                                false
                            }
                        }
                        _ => false,
                    };
                    if is_validated {
                        return self.emit_expr_opt(receiver, b, env);
                    }
                }
                if method == "len" && args.is_empty() {
                    if self.is_str_expr(receiver, env) {
                        self.emit_expr(receiver, b, env)?;
                        b.i64_const(0xFFFF_FFFF);
                        b.op(0x83, "i64.and");
                    } else {
                        self.emit_expr(receiver, b, env)?;
                        b.op(0xA7, "i32.wrap_i64");
                        b.i64_load(0);
                    }
                    return Ok(Some(ValType::I64));
                }
                if method == "contains" && args.len() == 1 {
                    let Some(Type::Vec(elem)) = self.type_info.expr_types.get(&receiver.span) else {
                        return Err("wasm codegen: membership requires a vector receiver".to_string());
                    };
                    let compare_strings = matches!(elem.as_ref(), Type::Str);
                    self.emit_expr(receiver, b, env)?;
                    b.op(0xA7, "i32.wrap_i64");
                    let header = b.alloc_local(ValType::I32);
                    b.local_set(header);
                    if self.emit_expr_opt(&args[0], b, env)? != Some(ValType::I64) {
                        return Err("wasm codegen: vector membership requires an i64 operand".to_string());
                    }
                    let needle = b.alloc_local(ValType::I64);
                    b.local_set(needle);

                    // Read the current storage after evaluating the argument, which may grow the vector.
                    let remaining = b.alloc_local(ValType::I64);
                    let cursor = b.alloc_local(ValType::I32);
                    b.local_get(header);
                    b.i64_load(0);
                    b.local_set(remaining);
                    b.local_get(header);
                    b.i64_load(16);
                    b.op(0xA7, "i32.wrap_i64");
                    b.local_set(cursor);

                    b.block_void();
                    b.loop_void();
                    b.local_get(remaining);
                    b.op(0x50, "i64.eqz");
                    b.br_if(1);
                    b.local_get(cursor);
                    b.i64_load(0);
                    if compare_strings {
                        Self::emit_str_member_match(b, needle);
                    } else {
                        b.local_get(needle);
                        b.op(0x51, "i64.eq");
                        b.br_if(1);
                    }
                    b.local_get(cursor);
                    b.i32_const(8);
                    b.op(0x6A, "i32.add");
                    b.local_set(cursor);
                    b.local_get(remaining);
                    b.i64_const(1);
                    b.op(0x7D, "i64.sub");
                    b.local_set(remaining);
                    b.br(0);
                    b.end_block();
                    b.end_block();

                    // A match exits before consuming the matching slot.
                    b.local_get(remaining);
                    b.i64_const(0);
                    b.op(0x52, "i64.ne");
                    b.op(0xAD, "i64.extend_i32_u");
                    return Ok(Some(ValType::I64));
                }
                if method == "is_empty" && args.is_empty() && !self.is_str_expr(receiver, env) {
                    self.emit_expr(receiver, b, env)?;
                    b.op(0xA7, "i32.wrap_i64");
                    b.i64_load(0);
                    b.op(0x50, "i64.eqz");
                    return Ok(Some(ValType::I32));
                }
                if (method == "slice" || method == SLICE_METHOD) && args.len() == 2 {
                    if self.is_str_expr(receiver, env) {
                        return self.emit_str_slice_packed(
                            receiver, &args[0], &args[1], false, b, env,
                        );
                    } else {
                        return self.emit_vec_slice(receiver, &args[0], &args[1], false, b, env);
                    }
                }
                if method == PY_SLICE_METHOD && args.len() == 5 {
                    // args = [has_start, start, has_end, end, step]
                    let hs = matches!(args[0].kind, ExprKind::Int(1));
                    let he = matches!(args[2].kind, ExprKind::Int(1));
                    let step_is_one = matches!(args[4].kind, ExprKind::Int(1));
                    if !step_is_one {
                        return Err("wasm codegen: Pythonic slice with step != 1 is not yet lowered".to_string());
                    }
                    let zero_expr = Expr { kind: ExprKind::Int(0), span: receiver.span };
                    let len_expr = Expr {
                        kind: ExprKind::MethodCall {
                            receiver: receiver.clone(),
                            method: "len".to_string(),
                            args: vec![],
                        },
                        span: receiver.span,
                    };
                    let start_e = if hs { &args[1] } else { &zero_expr };
                    let end_e = if he { &args[3] } else { &len_expr };
                    if self.is_str_expr(receiver, env) {
                        return self.emit_str_slice_packed(receiver, start_e, end_e, false, b, env);
                    } else {
                        return self.emit_vec_slice(receiver, start_e, end_e, false, b, env);
                    }
                }
                if matches!(method.as_str(), "push" | "append" | "extend") && args.len() == 1 {
                    self.emit_expr(receiver, b, env)?;
                    let header = b.alloc_local(ValType::I32);
                    b.op(0xA7, "i32.wrap_i64");
                    b.local_set(header);

                    let (vt, _) = self.infer_expr_kind(&args[0], env);
                    self.emit_expr(&args[0], b, env)?;
                    if method == "extend" {
                        let source = b.alloc_local(ValType::I32);
                        b.op(0xA7, "i32.wrap_i64");
                        b.local_set(source);
                        self.emit_vec_extend(b, header, source);
                    } else {
                        let value = b.alloc_local(ValType::I64);
                        if vt == ValType::F64 {
                            b.op(0xBD, "i64.reinterpret_f64");
                        }
                        b.local_set(value);
                        self.emit_vec_push_slot(b, header, value);
                    }
                    return Ok(None);
                }
                if method == "pop" && args.is_empty() {
                    self.emit_expr(receiver, b, env)?;
                    let l_hdr = b.alloc_local(ValType::I32);
                    b.op(0xA7, "i32.wrap_i64");
                    b.local_set(l_hdr);

                    let l_len = b.alloc_local(ValType::I64);
                    b.local_get(l_hdr);
                    b.i64_load(0);
                    b.local_set(l_len);

                    // Trap on pop from empty vec
                    b.local_get(l_len);
                    b.i64_const(0);
                    b.op(0x57, "i64.le_s");
                    b.if_void();
                    b.op(0x00, "unreachable");
                    b.end_block();

                    let l_new_len = b.alloc_local(ValType::I64);
                    b.local_get(l_len);
                    b.i64_const(1);
                    b.op(0x7D, "i64.sub");
                    b.local_set(l_new_len);

                    b.local_get(l_hdr);
                    b.local_get(l_new_len);
                    b.i64_store(0);

                    b.local_get(l_hdr);
                    b.i64_load(16);
                    b.op(0xA7, "i32.wrap_i64");
                    b.local_get(l_new_len);
                    b.op(0xA7, "i32.wrap_i64");
                    b.i32_const(8);
                    b.op(0x6C, "i32.mul");
                    b.op(0x6A, "i32.add");
                    b.i64_load(0);
                    return Ok(Some(ValType::I64));
                }
                Err(format!(
                    "wasm codegen: method call '.{}()' is not yet lowered",
                    method
                ))
            }
            ExprKind::VecLit { elems, .. } => {
                let len = elems.len() as i64;
                let cap = if len < 8 { 8 } else { len };
                let l_hdr = b.alloc_local(ValType::I32);
                b.global_get(0);
                b.local_set(l_hdr);
                b.global_get(0);
                b.i32_const(24);
                b.op(0x6A, "i32.add");
                b.global_set(0);

                let l_data = b.alloc_local(ValType::I32);
                b.global_get(0);
                b.local_set(l_data);
                b.global_get(0);
                b.i32_const((cap * 8) as i32);
                b.op(0x6A, "i32.add");
                b.global_set(0);

                b.local_get(l_hdr);
                b.i64_const(len);
                b.i64_store(0);
                b.local_get(l_hdr);
                b.i64_const(cap);
                b.i64_store(8);
                b.local_get(l_hdr);
                b.local_get(l_data);
                b.op(0xAD, "i64.extend_i32_u");
                b.i64_store(16);

                for (i, elem) in elems.iter().enumerate() {
                    b.local_get(l_data);
                    let (et, _) = self.infer_expr_kind(elem, env);
                    self.emit_expr(elem, b, env)?;
                    if et == ValType::F64 {
                        b.op(0xBD, "i64.reinterpret_f64");
                    }
                    b.i64_store((i * 8) as u32);
                }

                b.local_get(l_hdr);
                b.op(0xAD, "i64.extend_i32_u");
                Ok(Some(ValType::I64))
            }
            ExprKind::Index { object, index } => {
                if let ExprKind::Range {
                    start,
                    end,
                    inclusive,
                } = &index.kind
                {
                    if self.is_str_expr(object, env) {
                        return self.emit_str_slice_packed(
                            object, start, end, *inclusive, b, env,
                        );
                    } else {
                        return self.emit_vec_slice(object, start, end, *inclusive, b, env);
                    }
                }
                if self.is_str_expr(object, env) {
                    return Err("wasm codegen: single-byte str indexing is not yet lowered; use str slicing s[a..b]".to_string());
                }
                self.emit_expr(object, b, env)?;
                let l_hdr = b.alloc_local(ValType::I32);
                b.op(0xA7, "i32.wrap_i64");
                b.local_set(l_hdr);

                let l_len = b.alloc_local(ValType::I64);
                b.local_get(l_hdr);
                b.i64_load(0);
                b.local_set(l_len);

                let l_idx = b.alloc_local(ValType::I64);
                self.emit_expr(index, b, env)?;
                b.local_set(l_idx);
                self.emit_norm_index_or_trap(b, l_idx, l_len);

                b.local_get(l_hdr);
                b.i64_load(16);
                b.op(0xA7, "i32.wrap_i64");
                b.local_get(l_idx);
                b.op(0xA7, "i32.wrap_i64");
                b.i32_const(8);
                b.op(0x6C, "i32.mul");
                b.op(0x6A, "i32.add");
                b.i64_load(0);
                Ok(Some(ValType::I64))
            }
            ExprKind::If {
                cond,
                then_expr,
                else_expr,
            } => {
                let (tt, _) = self.infer_expr_kind(then_expr, env);
                let (et, _) = self.infer_expr_kind(else_expr, env);
                let res_ty = if tt == ValType::F64 || et == ValType::F64 {
                    ValType::F64
                } else {
                    tt
                };
                self.emit_cond_i32(cond, b, env)?;
                b.if_result(res_ty);
                self.emit_expr(then_expr, b, env)?;
                self.coerce(b, tt, res_ty);
                b.else_();
                self.emit_expr(else_expr, b, env)?;
                self.coerce(b, et, res_ty);
                b.end_block();
                Ok(Some(res_ty))
            }
            _ => Err("wasm codegen: unsupported expression kind".to_string()),
        }
    }

    fn emit_validated_assoc_call(
        &mut self,
        tname: &str,
        method: &str,
        arg: &Expr,
        base_ty: &Type,
        dom: &AnalyzedDomain,
        b: &mut BodyBuilder,
        env: &HashMap<String, LocalInfo>,
    ) -> Result<Option<ValType>, String> {
        let target_vt = wasm_valtype(base_ty);
        match method {
            "raw" | "from" => {
                let (at, _) = self.infer_expr_kind(arg, env);
                self.emit_expr(arg, b, env)?;
                self.coerce(b, at, target_vt);
                Ok(Some(target_vt))
            }
            "new" => {
                // Allocate a 16-byte Result<T, str> cell on the bump heap:
                // offset 0: tag (0 = Ok, 1 = Err)
                // offset 8: Ok value (f64 reinterpreted as i64) or packed Err str (ptr << 32 | len)
                let (at, _) = self.infer_expr_kind(arg, env);
                self.emit_expr(arg, b, env)?;
                self.coerce(b, at, target_vt);
                let l_val = b.alloc_local(target_vt);
                b.local_set(l_val);

                let l_ptr = b.alloc_local(ValType::I32);
                b.global_get(0);
                b.local_set(l_ptr);
                b.global_get(0);
                b.i32_const(16);
                b.op(0x6A, "i32.add");
                b.global_set(0);

                let (err_ptr, err_len) =
                    self.intern_string(&format!("{} validation failed", tname));
                let err_packed = ((err_ptr as i64) << 32) | (err_len as i64);

                self.emit_validated_domain_check(l_val, dom, b);
                b.if_void();
                // Ok(val)
                b.local_get(l_ptr);
                b.i64_const(0);
                b.i64_store(0);
                b.local_get(l_ptr);
                b.local_get(l_val);
                if target_vt == ValType::F64 {
                    b.op(0xBD, "i64.reinterpret_f64");
                }
                b.i64_store(8);
                b.else_();
                // Err(msg)
                b.local_get(l_ptr);
                b.i64_const(1);
                b.i64_store(0);
                b.local_get(l_ptr);
                b.i64_const(err_packed);
                b.i64_store(8);
                b.end_block();

                b.local_get(l_ptr);
                b.op(0xAD, "i64.extend_i32_u");
                Ok(Some(ValType::I64))
            }
            "parse" => Err(format!(
                "wasm codegen: '{}.parse' is not yet supported on the WebAssembly backend; validate numerically with '{}.new' or build with the C99 backend",
                tname, tname
            )),
            _ => Err(format!(
                "wasm codegen: unsupported validated type method '{}.{}'",
                tname, method
            )),
        }
    }

    fn emit_validated_domain_check(
        &self,
        val_local: u32,
        dom: &AnalyzedDomain,
        b: &mut BodyBuilder,
    ) {
        match dom {
            AnalyzedDomain::Int(int_dom) => self.emit_int_domain_check(val_local, int_dom, b),
            AnalyzedDomain::Float(flt_dom) => self.emit_float_domain_check(val_local, flt_dom, b),
        }
    }

    fn emit_int_domain_check(
        &self,
        val_local: u32,
        dom: &AnalyzedIntDomain,
        b: &mut BodyBuilder,
    ) {
        if dom.is_tautology {
            b.i32_const(1);
            return;
        }
        let signed = matches!(dom.base, IntBase::I64);
        let mut emitted_clause = false;
        for clause in &dom.clauses {
            let mut emitted_conj = false;
            if !clause.intervals.is_full(dom.base) {
                let mut emitted_iv = false;
                for &iv in &clause.intervals.ranges {
                    self.emit_int_interval_check(val_local, dom.base, iv, signed, b);
                    if emitted_iv {
                        b.op(0x72, "i32.or");
                    }
                    emitted_iv = true;
                }
                if !emitted_iv {
                    b.i32_const(0);
                }
                emitted_conj = true;
            }
            for &m in &clause.mods {
                self.emit_mod_atom_check(val_local, m, signed, b);
                if emitted_conj {
                    b.op(0x71, "i32.and");
                }
                emitted_conj = true;
            }
            if !emitted_conj {
                b.i32_const(1);
            }
            if emitted_clause {
                b.op(0x72, "i32.or");
            }
            emitted_clause = true;
        }
        if !emitted_clause {
            b.i32_const(0);
        }
    }

    fn emit_int_interval_check(
        &self,
        val_local: u32,
        base: IntBase,
        iv: Interval,
        signed: bool,
        b: &mut BodyBuilder,
    ) {
        let lo_is_min = iv.lo <= base.min();
        let hi_is_max = iv.hi >= base.max();
        if lo_is_min && hi_is_max {
            b.i32_const(1);
            return;
        }
        let as_i64 = |v: i128| -> i64 {
            if signed {
                v as i64
            } else {
                (v as u64) as i64
            }
        };
        if iv.lo == iv.hi {
            b.local_get(val_local);
            b.i64_const(as_i64(iv.lo));
            b.op(0x51, "i64.eq");
            return;
        }
        let mut emitted = false;
        if !lo_is_min {
            b.local_get(val_local);
            b.i64_const(as_i64(iv.lo));
            if signed {
                b.op(0x59, "i64.ge_s");
            } else {
                b.op(0x5A, "i64.ge_u");
            }
            emitted = true;
        }
        if !hi_is_max {
            b.local_get(val_local);
            b.i64_const(as_i64(iv.hi));
            if signed {
                b.op(0x57, "i64.le_s");
            } else {
                b.op(0x58, "i64.le_u");
            }
            if emitted {
                b.op(0x71, "i32.and");
            }
        }
    }

    fn emit_mod_atom_check(
        &self,
        val_local: u32,
        m: ModAtom,
        signed: bool,
        b: &mut BodyBuilder,
    ) {
        let as_i64 = |v: i128| -> i64 {
            if signed {
                v as i64
            } else {
                (v as u64) as i64
            }
        };
        b.local_get(val_local);
        b.i64_const(as_i64(m.divisor));
        if signed {
            b.op(0x81, "i64.rem_s");
        } else {
            b.op(0x82, "i64.rem_u");
        }
        b.i64_const(as_i64(m.remainder));
        match (m.op, signed) {
            (CmpOp::Eq, _) => b.op(0x51, "i64.eq"),
            (CmpOp::Ne, _) => b.op(0x52, "i64.ne"),
            (CmpOp::Lt, true) => b.op(0x53, "i64.lt_s"),
            (CmpOp::Lt, false) => b.op(0x54, "i64.lt_u"),
            (CmpOp::Le, true) => b.op(0x57, "i64.le_s"),
            (CmpOp::Le, false) => b.op(0x58, "i64.le_u"),
            (CmpOp::Gt, true) => b.op(0x55, "i64.gt_s"),
            (CmpOp::Gt, false) => b.op(0x56, "i64.gt_u"),
            (CmpOp::Ge, true) => b.op(0x59, "i64.ge_s"),
            (CmpOp::Ge, false) => b.op(0x5A, "i64.ge_u"),
        }
    }

    fn emit_float_domain_check(
        &self,
        val_local: u32,
        dom: &AnalyzedFloatDomain,
        b: &mut BodyBuilder,
    ) {
        // is_finite(x): (x - x) == 0.0 (false for NaN, +Inf, -Inf)
        b.local_get(val_local);
        b.local_get(val_local);
        b.op(0xA1, "f64.sub");
        b.f64_const(0.0);
        b.op(0x61, "f64.eq");

        if dom.is_tautology {
            return;
        }
        let mut emitted_iv = false;
        for &iv in &dom.ranges {
            self.emit_float_interval_check(val_local, iv, b);
            if emitted_iv {
                b.op(0x72, "i32.or");
            }
            emitted_iv = true;
        }
        if !emitted_iv {
            b.i32_const(0);
        }
        b.op(0x71, "i32.and");
    }

    fn emit_float_interval_check(
        &self,
        val_local: u32,
        iv: FloatInterval,
        b: &mut BodyBuilder,
    ) {
        let has_lo = iv.lo.is_finite();
        let has_hi = iv.hi.is_finite();
        if !has_lo && !has_hi {
            b.i32_const(1);
            return;
        }
        let mut emitted = false;
        if has_lo {
            b.local_get(val_local);
            b.f64_const(iv.lo);
            if iv.lo_inc {
                b.op(0x66, "f64.ge");
            } else {
                b.op(0x64, "f64.gt");
            }
            emitted = true;
        }
        if has_hi {
            b.local_get(val_local);
            b.f64_const(iv.hi);
            if iv.hi_inc {
                b.op(0x65, "f64.le");
            } else {
                b.op(0x63, "f64.lt");
            }
            if emitted {
                b.op(0x71, "i32.and");
            }
        }
    }

    fn emit_print_arg(
        &mut self,
        arg: &Expr,
        b: &mut BodyBuilder,
        env: &HashMap<String, LocalInfo>,
    ) -> Result<(), String> {
        match &arg.kind {
            ExprKind::Str(s) => {
                let (ptr, len) = self.intern_string(s);
                b.i32_const(ptr as i32);
                b.i32_const(len as i32);
                b.call(self.fn_write_str, "__write_str");
            }
            ExprKind::Bool(v) => {
                let s = if *v { "true" } else { "false" };
                let (ptr, len) = self.intern_string(s);
                b.i32_const(ptr as i32);
                b.i32_const(len as i32);
                b.call(self.fn_write_str, "__write_str");
            }
            ExprKind::Float(s) => match self.target {
                WasmTarget::Browser => {
                    b.f64_const(s.parse::<f64>().unwrap_or(0.0));
                    b.call(self.imp_print_f64, "nc_print_f64");
                }
                WasmTarget::WasiPreview1 => {
                    let (ptr, len) = self.intern_string(s);
                    b.i32_const(ptr as i32);
                    b.i32_const(len as i32);
                    b.call(self.fn_write_str, "__write_str");
                }
            },
            _ => {
                if self.is_str_expr(arg, env) {
                    let l_s = b.alloc_local(ValType::I64);
                    self.emit_expr(arg, b, env)?;
                    b.local_set(l_s);
                    b.local_get(l_s);
                    b.i64_const(32);
                    b.op(0x88, "i64.shr_u");
                    b.op(0xA7, "i32.wrap_i64");
                    b.local_get(l_s);
                    b.i64_const(0xFFFF_FFFF);
                    b.op(0x83, "i64.and");
                    b.op(0xA7, "i32.wrap_i64");
                    b.call(self.fn_write_str, "__write_str");
                    return Ok(());
                }
                let (ty, _) = self.infer_expr_kind(arg, env);
                self.emit_expr(arg, b, env)?;
                if ty == ValType::F64 {
                    match self.target {
                        WasmTarget::Browser => {
                            b.call(self.imp_print_f64, "nc_print_f64");
                        }
                        WasmTarget::WasiPreview1 => {
                            b.op(0xAA, "i64.trunc_f64_s");
                            b.call(self.fn_write_i64, "__write_i64");
                        }
                    }
                } else {
                    b.call(self.fn_write_i64, "__write_i64");
                }
            }
        }
        Ok(())
    }

    fn encode_binary(&self) -> Vec<u8> {
        let mut wasm = Vec::new();
        // WebAssembly 1.0 magic + version
        wasm.extend_from_slice(&[0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00]);

        // Section 1: Type
        let mut sec_type = Vec::new();
        encode_uleb128(self.types.len() as u64, &mut sec_type);
        for sig in &self.types {
            sec_type.push(0x60);
            encode_uleb128(sig.params.len() as u64, &mut sec_type);
            for p in &sig.params {
                sec_type.push(p.byte());
            }
            encode_uleb128(sig.results.len() as u64, &mut sec_type);
            for r in &sig.results {
                sec_type.push(r.byte());
            }
        }
        emit_section(1, &sec_type, &mut wasm);

        // Section 2: Import
        if !self.imports.is_empty() {
            let mut sec_imp = Vec::new();
            encode_uleb128(self.imports.len() as u64, &mut sec_imp);
            for (mod_name, field_name, type_idx, _) in &self.imports {
                encode_string(mod_name, &mut sec_imp);
                encode_string(field_name, &mut sec_imp);
                sec_imp.push(0x00); // func import
                encode_uleb128(*type_idx as u64, &mut sec_imp);
            }
            emit_section(2, &sec_imp, &mut wasm);
        }

        // Section 3: Function
        let mut sec_fn = Vec::new();
        encode_uleb128(self.funcs.len() as u64, &mut sec_fn);
        for f in &self.funcs {
            encode_uleb128(f.type_idx as u64, &mut sec_fn);
        }
        emit_section(3, &sec_fn, &mut wasm);

        // Section 5: Memory (initial 4 pages = 256 KiB)
        let mut sec_mem = Vec::new();
        encode_uleb128(1, &mut sec_mem);
        sec_mem.push(0x00); // limits: min only
        encode_uleb128(4, &mut sec_mem);
        emit_section(5, &sec_mem, &mut wasm);

        // Section 6: Global ($heap_ptr: mut i32)
        let mut sec_glob = Vec::new();
        encode_uleb128(1, &mut sec_glob);
        sec_glob.push(ValType::I32.byte());
        sec_glob.push(0x01); // mutable
        sec_glob.push(0x41); // i32.const
        encode_sleb128(self.heap_base as i64, &mut sec_glob);
        sec_glob.push(0x0B); // end
        emit_section(6, &sec_glob, &mut wasm);

        // Section 7: Export
        let mut exports: Vec<(String, u8, u32)> = vec![("memory".to_string(), 0x02, 0)];
        let imp_count = self.imports.len() as u32;
        for (i, f) in self.funcs.iter().enumerate() {
            if let Some(ref ex) = f.export_name {
                exports.push((ex.clone(), 0x00, imp_count + (i as u32)));
            }
        }
        let mut sec_exp = Vec::new();
        encode_uleb128(exports.len() as u64, &mut sec_exp);
        for (name, kind, idx) in exports {
            encode_string(&name, &mut sec_exp);
            sec_exp.push(kind);
            encode_uleb128(idx as u64, &mut sec_exp);
        }
        emit_section(7, &sec_exp, &mut wasm);

        // Section 10: Code
        let mut sec_code = Vec::new();
        encode_uleb128(self.funcs.len() as u64, &mut sec_code);
        for f in &self.funcs {
            sec_code.extend_from_slice(&f.body.encode_code_entry());
        }
        emit_section(10, &sec_code, &mut wasm);

        // Section 11: Data
        if !self.data.is_empty() {
            let mut sec_data = Vec::new();
            encode_uleb128(1, &mut sec_data);
            sec_data.push(0x00); // active segment, memory 0
            sec_data.push(0x41); // i32.const DATA_BASE
            encode_sleb128(DATA_BASE as i64, &mut sec_data);
            sec_data.push(0x0B);
            encode_uleb128(self.data.len() as u64, &mut sec_data);
            sec_data.extend_from_slice(&self.data);
            emit_section(11, &sec_data, &mut wasm);
        }

        wasm
    }

    fn format_wat(&self) -> String {
        let mut out = String::new();
        out.push_str("(module\n");
        for (mod_name, field_name, type_idx, label) in &self.imports {
            let sig = &self.types[*type_idx as usize];
            let ps = sig
                .params
                .iter()
                .map(|p| format!("(param {})", p.wat()))
                .collect::<Vec<_>>()
                .join(" ");
            let rs = sig
                .results
                .iter()
                .map(|r| format!("(result {})", r.wat()))
                .collect::<Vec<_>>()
                .join(" ");
            out.push_str(&format!(
                "  (import \"{}\" \"{}\" (func ${} {} {}))\n",
                mod_name, field_name, label, ps, rs
            ));
        }
        out.push_str("  (memory (export \"memory\") 4)\n");
        out.push_str(&format!(
            "  (global $heap_ptr (mut i32) (i32.const {}))\n",
            self.heap_base
        ));
        for f in &self.funcs {
            let exp = match &f.export_name {
                Some(name) => format!(" (export \"{}\")", name),
                None => String::new(),
            };
            let ps = f
                .sig
                .params
                .iter()
                .enumerate()
                .map(|(i, p)| format!("(param $p{} {})", i, p.wat()))
                .collect::<Vec<_>>()
                .join(" ");
            let rs = f
                .sig
                .results
                .iter()
                .map(|r| format!("(result {})", r.wat()))
                .collect::<Vec<_>>()
                .join(" ");
            out.push_str(&format!("  (func ${}{} {} {}\n", f.name, exp, ps, rs));
            out.push_str(&f.body.wat_locals());
            for line in &f.body.wat {
                out.push_str(line);
                out.push('\n');
            }
            out.push_str("  )\n");
        }
        if !self.data.is_empty() {
            let escaped = self
                .data
                .iter()
                .map(|&b| {
                    if b.is_ascii_graphic() && b != b'"' && b != b'\\' {
                        (b as char).to_string()
                    } else if b == b' ' {
                        " ".to_string()
                    } else {
                        format!("\\{:02x}", b)
                    }
                })
                .collect::<String>();
            out.push_str(&format!(
                "  (data (i32.const {}) \"{}\")\n",
                DATA_BASE, escaped
            ));
        }
        out.push_str(")\n");
        out
    }
}

/// Compiles `module` into a valid WebAssembly 1.0 binary for `target`.
pub fn compile_to_wasm(
    module: &Module,
    target: WasmTarget,
    types: &TypeInfo,
) -> Result<Vec<u8>, String> {
    let mut compiler = WasmCompiler::new(target, types);
    compiler.compile_module(module)?;
    Ok(compiler.encode_binary())
}

/// Compiles `module` into human-readable WebAssembly Text Format (WAT) for `target`.
pub fn emit_wat(
    module: &Module,
    target: WasmTarget,
    types: &TypeInfo,
) -> Result<String, String> {
    let mut compiler = WasmCompiler::new(target, types);
    compiler.compile_module(module)?;
    Ok(compiler.format_wat())
}


#[allow(dead_code)]
fn wit_type(ty: &Type) -> String {
    match ty {
        Type::I64 => "s64".to_string(),
        Type::U64 => "u64".to_string(),
        Type::U32 => "u32".to_string(),
        Type::U8 => "u8".to_string(),
        Type::F32 => "f32".to_string(),
        Type::F64 => "f64".to_string(),
        Type::Bool => "bool".to_string(),
        Type::Str => "string".to_string(),
        Type::Vec(inner) => format!("list<{}>", wit_type(inner)),
        Type::Opt(inner) => format!("option<{}>", wit_type(inner)),
        Type::Res(ok, err) => format!("result<{}, {}>", wit_type(ok), wit_type(err)),
        Type::Unit => "unit".to_string(),
        other => other.display().to_ascii_lowercase().replace('_', "-"),
    }
}

#[allow(dead_code)]
fn to_kebab(name: &str) -> String {
    name.replace('_', "-").to_ascii_lowercase()
}

/// Emits a WASI Preview 2 (`wasi@0.2.0`) Component Model `.wit` world definition
/// mapping declared Nomancry `uses [...]` capabilities to standard WASI 0.2 interfaces
/// and exporting all `pub fn` entrypoints.
#[allow(dead_code)]
pub fn emit_wasi_p2_wit(module: &Module) -> String {
    let pkg_name = to_kebab(&module.name);
    let mut caps: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for f in &module.functions {
        for c in &f.uses {
            caps.insert(c.as_str());
        }
    }

    let mut imports: std::collections::BTreeSet<&'static str> = std::collections::BTreeSet::new();
    for c in &caps {
        match *c {
            "IO" => {
                imports.insert("wasi:cli/stdout@0.2.0");
                imports.insert("wasi:cli/stderr@0.2.0");
            }
            "Clock" => {
                imports.insert("wasi:clocks/wall-clock@0.2.0");
                imports.insert("wasi:clocks/monotonic-clock@0.2.0");
            }
            "Env" => {
                imports.insert("wasi:cli/environment@0.2.0");
            }
            "Crypto.Rng" => {
                imports.insert("wasi:random/random@0.2.0");
            }
            "FS" | "FS.Read" | "FS.Write" => {
                imports.insert("wasi:filesystem/types@0.2.0");
                imports.insert("wasi:filesystem/preopens@0.2.0");
            }
            "Net" | "Net.Http" => {
                imports.insert("wasi:http/outgoing-handler@0.2.0");
            }
            "Net.Listen" => {
                imports.insert("wasi:http/incoming-handler@0.2.0");
            }
            _ => {}
        }
    }

    let mut out = String::new();
    out.push_str(&format!("package nc:{}@0.1.0;\n\n", pkg_name));
    out.push_str(&format!("world {} {{\n", pkg_name));
    for imp in &imports {
        out.push_str(&format!("  import {};\n", imp));
    }
    if !imports.is_empty() {
        out.push('\n');
    }
    for f in &module.functions {
        if !f.is_pub {
            continue;
        }
        let params: Vec<String> = f
            .params
            .iter()
            .map(|p| format!("{}: {}", to_kebab(&p.name), wit_type(&p.ty)))
            .collect();
        if matches!(f.ret_ty, Type::Unit) {
            out.push_str(&format!(
                "  export {}: func({});\n",
                to_kebab(&f.name),
                params.join(", ")
            ));
        } else {
            out.push_str(&format!(
                "  export {}: func({}) -> {};\n",
                to_kebab(&f.name),
                params.join(", "),
                wit_type(&f.ret_ty)
            ));
        }
    }
    out.push_str("}\n");
    out
}

#[cfg(test)]
mod wave16_wasm_tests {
    use super::*;
    use crate::lexer;
    use crate::parser;

    fn parse(src: &str) -> Module {
        let (tokens, _) = lexer::tokenize_with_comments("t.nc", src).expect("lex");
        parser::parse_module("t.nc", &tokens).expect("parse")
    }

    #[test]
    fn leb128_and_sleb128_encoding() {
        let mut u = Vec::new();
        encode_uleb128(624485, &mut u);
        assert_eq!(u, vec![0xE5, 0x8E, 0x26]);

        let mut s = Vec::new();
        encode_sleb128(-123456, &mut s);
        assert_eq!(s, vec![0xC0, 0xBB, 0x78]);
    }

    #[test]
    fn emits_valid_wasi_wasm_and_wat() {
        let src = r#"mod hello

pub fn add(a: i64, b: i64) -> i64 {
    return a + b
}

fn main() -> i64 {
    println("hello")
    println(add(20, 22))
    return 0
}
"#;
        let m = parse(src);
        let types = crate::checker::check_module("t.nc", &m).type_info;
        let bin = compile_to_wasm(&m, WasmTarget::WasiPreview1, &types).expect("compile wasi");
        assert!(bin.len() > 8);
        assert_eq!(&bin[0..8], &[0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00]);
        assert!(bin.windows(8).any(|w| w == b"fd_write"));
        assert!(bin.windows(6).any(|w| w == b"_start"));

        let wat = emit_wat(&m, WasmTarget::WasiPreview1, &types).expect("emit wasi wat");
        assert!(wat.contains("wasi_snapshot_preview1"));
        assert!(wat.contains("(export \"_start\")"));
        assert!(wat.contains("(export \"add\")"));
        assert!(wat.contains("$__write_i64"));
    }

    #[test]
    fn emits_valid_browser_wasm_with_structs_and_recursion() {
        let src = r#"mod app

struct Point {
    x: i64,
    y: i64,
}

pub fn fib(n: i64) -> i64 {
    if n <= 1 {
        return n
    }
    return fib(n - 1) + fib(n - 2)
}

pub fn sum_point() -> i64 {
    let p: Point = Point { x: 10, y: 32 }
    return p.x + p.y
}
"#;
        let m = parse(src);
        let types = crate::checker::check_module("t.nc", &m).type_info;
        let bin = compile_to_wasm(&m, WasmTarget::Browser, &types).expect("compile browser");
        assert_eq!(&bin[0..8], &[0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00]);
        assert!(bin.windows(8).any(|w| w == b"nc_print"));
        assert!(bin.windows(3).any(|w| w == b"fib"));

        let wat = emit_wat(&m, WasmTarget::Browser, &types).expect("emit browser wat");
        assert!(wat.contains("nc_print_i64"));
        assert!(wat.contains("(export \"fib\")"));
        assert!(wat.contains("(export \"sum_point\")"));
        assert!(wat.contains("i64.load"));
    }

    #[test]
    fn emits_wasi_preview2_wit_world_from_capabilities() {
        let src = r#"mod edge_worker

pub fn fetch_time(label: str) -> i64 uses [Clock, Net.Http, IO] {
    return 42
}

pub fn pure_add(a: i64, b: i64) -> i64 {
    return a + b
}
"#;
        let m = parse(src);
        let wit = emit_wasi_p2_wit(&m);
        assert!(wit.contains("package nc:edge-worker@0.1.0;"), "{}", wit);
        assert!(wit.contains("world edge-worker {"), "{}", wit);
        assert!(wit.contains("import wasi:clocks/wall-clock@0.2.0;"), "{}", wit);
        assert!(wit.contains("import wasi:http/outgoing-handler@0.2.0;"), "{}", wit);
        assert!(wit.contains("import wasi:cli/stdout@0.2.0;"), "{}", wit);
        assert!(wit.contains("export fetch-time: func(label: string) -> s64;"), "{}", wit);
        assert!(wit.contains("export pure-add: func(a: s64, b: s64) -> s64;"), "{}", wit);
    }

    #[test]
    fn lowers_result_match_stmt_for_validated_new() {
        let src = r#"mod net

type Port = u32 where self >= 1 && self <= 65535
type Ratio = f64 where self >= 0.0 && self <= 1.0

pub fn check_port(p: i64) -> i64 {
    match Port.new(p) {
        Ok(port) => { return port.raw() }
        Err(e) => { return -1 }
    }
    return 0
}

pub fn check_ratio(x: f64) -> f64 {
    let r = Ratio.new(x)
    match r {
        Ok(v) => { return v.raw() }
        _ => { return -1.0 }
    }
    return 0.0
}
"#;
        let m = parse(src);
        let types = crate::checker::check_module("t.nc", &m).type_info;
        let bin = compile_to_wasm(&m, WasmTarget::Browser, &types).expect("compile match");
        assert_eq!(&bin[0..8], &[0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00]);
        let wat = emit_wat(&m, WasmTarget::Browser, &types).expect("emit match wat");
        assert!(wat.contains("i64.load offset=0"), "{}", wat);
        assert!(wat.contains("i64.load offset=8"), "{}", wat);
        assert!(wat.contains("f64.reinterpret_i64"), "{}", wat);
    }

    #[test]
    fn rejects_unsupported_match_pattern_honestly() {
        let src = r#"mod bad

pub fn f(s: str) -> i64 {
    match s {
        "hello" => { return 1 }
        _ => { return 0 }
    }
    return 0
}
"#;
        let m = parse(src);
        let types = crate::checker::check_module("t.nc", &m).type_info;
        let err = compile_to_wasm(&m, WasmTarget::Browser, &types).unwrap_err();
        assert!(err.contains("unsupported match pattern"), "{}", err);
    }

    #[test]
    fn lowers_pythonic_vec_str_slice_if_expr_and_int_match() {
        let src = r#"mod pywasm

pub fn test_vec_ops() -> i64 {
    let v = [10, 20, 30]
    v.push(40)
    v.push(50)
    v[1] = 25
    let last = v[-1]
    let popped = v.pop()
    let sub = v[1..3]
    let sum = 0
    for x in sub {
        sum = sum + x
    }
    return last + popped + sum + v.len()
}

pub fn test_str_and_control(n: i64) -> i64 {
    let s = "nomancry-wasm"
    let sl = s[0..8]
    let bonus = if n > 5 { 100 } else { 10 }
    let tag = 0
    match n {
        1 => { tag = 1 }
        2 | 3 => { tag = 23 }
        _ => { tag = 99 }
    }
    return sl.len() + bonus + tag
}
"#;
        let m = parse(src);
        let types = crate::checker::check_module("t.nc", &m).type_info;
        let bin = compile_to_wasm(&m, WasmTarget::Browser, &types).expect("compile pythonic wasm");
        assert_eq!(&bin[0..8], &[0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00]);
        let wat = emit_wat(&m, WasmTarget::Browser, &types).expect("emit pythonic wat");
        assert!(wat.contains("if (result i64)"), "{}", wat);
        assert!(wat.contains("(export \"test_vec_ops\")"), "{}", wat);
        assert!(wat.contains("(export \"test_str_and_control\")"), "{}", wat);
    }

    #[test]
    fn lowers_pythonic_part2_to_4_pow_builtins_chained_cmp_ternary_elif() {
        let src = r#"mod pywasm24

pub fn test_pow_and_prec(a: i64, b: i64) -> i64 {
    return (a ** b) + (-2 ** 2) + (2 ** 3 ** 2)
}

pub fn test_chained_and_elif(x: i64) -> i64 {
    if 0 <= x < 10 {
        return 1
    } elif 10 <= x <= 20 {
        return 2
    } else {
        return 0
    }
}

pub fn test_ternary_and_builtins(x: i64) -> i64 {
    let mut v: vec[i64] = [1, 2, 3]
    v.append(4)
    let t: i64 = 100 if x > 0 else (-100 if x < 0 else 0)
    let a: i64 = abs(-42) + min(10, 3) + max(10, 3) + sum(v)
    let fi: i64 = int(3.9) + int(float(5))
    let bf: i64 = 1 if bool(42) else 0
    let bv: vec[bool] = [false, true, false]
    let ba: i64 = (1 if any(bv) else 0) + (1 if all(bv) else 0)
    return t + a + fi + bf + ba
}
"#;
        let m = parse(src);
        let types = crate::checker::check_module("t.nc", &m).type_info;
        let bin = compile_to_wasm(&m, WasmTarget::Browser, &types).expect("compile pythonic 2-4 wasm");
        assert_eq!(&bin[0..8], &[0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00]);
        let wat = emit_wat(&m, WasmTarget::Browser, &types).expect("emit pythonic 2-4 wat");
        assert!(wat.contains("i64.trunc_f64_s"), "{}", wat);
        assert!(wat.contains("f64.convert_i64_s"), "{}", wat);
        assert!(wat.contains("i64.mul"), "{}", wat);
        assert!(wat.contains("unreachable"), "{}", wat);
    }
}
