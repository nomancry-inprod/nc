//! Standalone pure-Rust x86_64 assembly & machine-code encoding primitives.
//!
//! Zero external dependencies (`std`-only). Supports both System V AMD64 (`SysV`)
//! and Microsoft x64 (`Win64`) calling conventions, emitting Intel-syntax
//! assembly text alongside exact x86_64 machine-code bytes.

use std::collections::HashMap;
use std::fmt::Write as _;

use crate::native_ir::{verify_native_fn, BlockId, NativeFn, NativeInst, NativeTerm, NativeTy, VReg};

/// x86_64 calling convention ABI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum X64Abi {
    /// System V AMD64 ABI (Linux, macOS, BSD).
    SysV,
    /// Microsoft x64 ABI (Windows).
    Win64,
}

/// General-purpose 64-bit x86_64 register.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum X64Reg {
    Rax,
    Rcx,
    Rdx,
    Rbx,
    Rsp,
    Rbp,
    Rsi,
    Rdi,
    R8,
    R9,
    R10,
    R11,
    R12,
    R13,
    R14,
    R15,
}

impl X64Reg {
    /// Canonical lowercase Intel register name.
    pub const fn name(self) -> &'static str {
        match self {
            X64Reg::Rax => "rax",
            X64Reg::Rcx => "rcx",
            X64Reg::Rdx => "rdx",
            X64Reg::Rbx => "rbx",
            X64Reg::Rsp => "rsp",
            X64Reg::Rbp => "rbp",
            X64Reg::Rsi => "rsi",
            X64Reg::Rdi => "rdi",
            X64Reg::R8 => "r8",
            X64Reg::R9 => "r9",
            X64Reg::R10 => "r10",
            X64Reg::R11 => "r11",
            X64Reg::R12 => "r12",
            X64Reg::R13 => "r13",
            X64Reg::R14 => "r14",
            X64Reg::R15 => "r15",
        }
    }

    /// 4-bit hardware register encoding (0..=15).
    ///
    /// Bit 3 feeds `REX.R` / `REX.B`; bits 0..=2 feed `ModRM.reg`, `ModRM.rm`,
    /// or the opcode register field.
    pub const fn encoding(self) -> u8 {
        match self {
            X64Reg::Rax => 0,
            X64Reg::Rcx => 1,
            X64Reg::Rdx => 2,
            X64Reg::Rbx => 3,
            X64Reg::Rsp => 4,
            X64Reg::Rbp => 5,
            X64Reg::Rsi => 6,
            X64Reg::Rdi => 7,
            X64Reg::R8 => 8,
            X64Reg::R9 => 9,
            X64Reg::R10 => 10,
            X64Reg::R11 => 11,
            X64Reg::R12 => 12,
            X64Reg::R13 => 13,
            X64Reg::R14 => 14,
            X64Reg::R15 => 15,
        }
    }
}

const SYSV_ARG_REGS: &[X64Reg] = &[
    X64Reg::Rdi,
    X64Reg::Rsi,
    X64Reg::Rdx,
    X64Reg::Rcx,
    X64Reg::R8,
    X64Reg::R9,
];

const WIN64_ARG_REGS: &[X64Reg] = &[X64Reg::Rcx, X64Reg::Rdx, X64Reg::R8, X64Reg::R9];

/// Integer/pointer argument registers in call order for `abi`.
pub fn arg_regs(abi: X64Abi) -> &'static [X64Reg] {
    match abi {
        X64Abi::SysV => SYSV_ARG_REGS,
        X64Abi::Win64 => WIN64_ARG_REGS,
    }
}

/// Round `n` up to the next multiple of 16 bytes (saturating).
const fn align_up_16(n: u32) -> u32 {
    match n.checked_add(15) {
        Some(v) => v & !15,
        None => u32::MAX & !15,
    }
}

/// Encode an x86_64 REX prefix byte.
const fn rex(w: bool, r: bool, x: bool, b: bool) -> u8 {
    0x40 | ((w as u8) << 3) | ((r as u8) << 2) | ((x as u8) << 1) | (b as u8)
}

/// Encode a register-direct (`mod = 0b11`) ModR/M byte.
const fn modrm_rr(reg: u8, rm: u8) -> u8 {
    0xC0 | ((reg & 0x07) << 3) | (rm & 0x07)
}

/// Stateful emitter producing both Intel-syntax assembly text and raw x86_64 bytes.
#[derive(Debug, Clone)]
pub struct X64Emitter {
    pub abi: X64Abi,
    asm: String,
    bytes: Vec<u8>,
}

impl X64Emitter {
    /// Create a new emitter targeting `abi`.
    pub fn new(abi: X64Abi) -> Self {
        Self {
            abi,
            asm: String::new(),
            bytes: Vec::new(),
        }
    }

    /// Emit a 16-byte stack-aligned function prologue.
    ///
    /// On function entry `rsp % 16 == 8` (due to the pushed return address).
    /// `push rbp` aligns `rsp` to a 16-byte boundary, and `frame_bytes` is
    /// rounded up to a multiple of 16 before reserving local stack space.
    pub fn emit_fn_prologue(&mut self, name: &str, frame_bytes: u32) {
        let aligned = align_up_16(frame_bytes);

        let _ = writeln!(self.asm, "{name}:");
        let _ = writeln!(self.asm, "    push rbp");
        self.bytes.push(0x55);

        let _ = writeln!(self.asm, "    mov rbp, rsp");
        self.bytes.extend_from_slice(&[0x48, 0x89, 0xE5]);

        if aligned > 0 {
            let _ = writeln!(self.asm, "    sub rsp, {aligned}");
            if aligned <= i8::MAX as u32 {
                self.bytes.extend_from_slice(&[0x48, 0x83, 0xEC, aligned as u8]);
            } else {
                self.bytes.extend_from_slice(&[0x48, 0x81, 0xEC]);
                self.bytes.extend_from_slice(&aligned.to_le_bytes());
            }
        }
    }

    /// Emit a standard frame-pointer function epilogue ending in `ret`.
    pub fn emit_fn_epilogue(&mut self) {
        let _ = writeln!(self.asm, "    mov rsp, rbp");
        self.bytes.extend_from_slice(&[0x48, 0x89, 0xEC]);

        let _ = writeln!(self.asm, "    pop rbp");
        self.bytes.push(0x5D);

        self.emit_ret();
    }

    /// Emit `mov dst, imm64` (`REX.W + (0xB8 + dst) + imm64`).
    pub fn emit_mov_imm64(&mut self, dst: X64Reg, imm: i64) {
        let _ = writeln!(self.asm, "    mov {}, {imm}", dst.name());
        let enc = dst.encoding();
        let rex_byte = rex(true, false, false, enc >= 8);
        let opcode = 0xB8 + (enc & 0x07);
        self.bytes.push(rex_byte);
        self.bytes.push(opcode);
        self.bytes.extend_from_slice(&imm.to_le_bytes());
    }

    /// Emit `add dst, src` (`REX.W + 0x01 + ModRM(11, src, dst)`).
    pub fn emit_add_reg(&mut self, dst: X64Reg, src: X64Reg) {
        let _ = writeln!(self.asm, "    add {}, {}", dst.name(), src.name());
        self.emit_alu_rr(0x01, dst, src);
    }

    /// Emit `sub dst, src` (`REX.W + 0x29 + ModRM(11, src, dst)`).
    pub fn emit_sub_reg(&mut self, dst: X64Reg, src: X64Reg) {
        let _ = writeln!(self.asm, "    sub {}, {}", dst.name(), src.name());
        self.emit_alu_rr(0x29, dst, src);
    }

    /// Emit `imul dst, src` (`REX.W + 0x0F 0xAF + ModRM(11, dst, src)`).
    pub fn emit_imul_reg(&mut self, dst: X64Reg, src: X64Reg) {
        let _ = writeln!(self.asm, "    imul {}, {}", dst.name(), src.name());
        let d = dst.encoding();
        let s = src.encoding();
        self.bytes.push(rex(true, d >= 8, false, s >= 8));
        self.bytes.push(0x0F);
        self.bytes.push(0xAF);
        self.bytes.push(modrm_rr(d, s));
    }

    /// Emit `cmp lhs, rhs` (`REX.W + 0x39 + ModRM(11, rhs, lhs)`).
    pub fn emit_cmp_reg(&mut self, lhs: X64Reg, rhs: X64Reg) {
        let _ = writeln!(self.asm, "    cmp {}, {}", lhs.name(), rhs.name());
        self.emit_alu_rr(0x39, lhs, rhs);
    }

    /// Emit `set<cc> al` (`0x0F <cc_opcode> 0xC0`) followed by `movzx rax, al` (`0x48 0x0F 0xB6 0xC0`).
    pub fn emit_setcc_to_rax(&mut self, mnemonic: &str, cc_opcode: u8) {
        let _ = writeln!(self.asm, "    {mnemonic} al");
        self.bytes.extend_from_slice(&[0x0F, cc_opcode, 0xC0]);

        let _ = writeln!(self.asm, "    movzx rax, al");
        self.bytes.extend_from_slice(&[0x48, 0x0F, 0xB6, 0xC0]);
    }

    /// Emit `test lhs, rhs` (`REX.W + 0x85 + ModRM(11, rhs, lhs)`).
    pub fn emit_test_reg(&mut self, lhs: X64Reg, rhs: X64Reg) {
        let _ = writeln!(self.asm, "    test {}, {}", lhs.name(), rhs.name());
        self.emit_alu_rr(0x85, lhs, rhs);
    }

    /// Emit `mov [rbp - abs_offset], src` (`REX.W + 0x89 /r`).
    pub fn emit_store_rbp(&mut self, abs_offset: u32, src: X64Reg) {
        let _ = writeln!(self.asm, "    mov [rbp - {abs_offset}], {}", src.name());
        self.emit_rbp_mem(0x89, src, -(abs_offset as i32));
    }

    /// Emit `mov dst, [rbp - abs_offset]` (`REX.W + 0x8B /r`).
    pub fn emit_load_rbp(&mut self, dst: X64Reg, abs_offset: u32) {
        let _ = writeln!(self.asm, "    mov {}, [rbp - {abs_offset}]", dst.name());
        self.emit_rbp_mem(0x8B, dst, -(abs_offset as i32));
    }

    /// Emit a local basic-block label and return its byte offset.
    pub fn emit_label(&mut self, label: &str) -> usize {
        let _ = writeln!(self.asm, "{label}:");
        self.bytes.len()
    }

    /// Emit `jmp <label>` with a 4-byte `rel32` placeholder; returns the patch byte offset.
    pub fn emit_jmp_rel32_placeholder(&mut self, label: &str) -> usize {
        let _ = writeln!(self.asm, "    jmp {label}");
        self.bytes.push(0xE9);
        let patch_pos = self.bytes.len();
        self.bytes.extend_from_slice(&0i32.to_le_bytes());
        patch_pos
    }

    /// Emit `jnz <label>` with a 4-byte `rel32` placeholder; returns the patch byte offset.
    pub fn emit_jnz_rel32_placeholder(&mut self, label: &str) -> usize {
        let _ = writeln!(self.asm, "    jnz {label}");
        self.bytes.extend_from_slice(&[0x0F, 0x85]);
        let patch_pos = self.bytes.len();
        self.bytes.extend_from_slice(&0i32.to_le_bytes());
        patch_pos
    }

    /// Patch a 4-byte `rel32` displacement at `patch_pos` targeting `target_offset`.
    pub fn patch_rel32(&mut self, patch_pos: usize, target_offset: usize) -> Result<(), String> {
        let next_ip = patch_pos
            .checked_add(4)
            .ok_or_else(|| "rel32 patch offset overflow".to_string())?;
        if next_ip > self.bytes.len() {
            return Err(format!(
                "rel32 patch position {} out of bounds (len {})",
                patch_pos,
                self.bytes.len()
            ));
        }
        let delta = (target_offset as i64) - (next_ip as i64);
        let rel = i32::try_from(delta)
            .map_err(|_| format!("jump displacement {} exceeds rel32 range", delta))?;
        self.bytes[patch_pos..next_ip].copy_from_slice(&rel.to_le_bytes());
        Ok(())
    }

    /// Emit `ret` (`0xC3`).
    pub fn emit_ret(&mut self) {
        let _ = writeln!(self.asm, "    ret");
        self.bytes.push(0xC3);
    }

    /// Emit `syscall` (`0x0F, 0x05`).
    pub fn emit_syscall_stub(&mut self) {
        let _ = writeln!(self.asm, "    syscall");
        self.bytes.extend_from_slice(&[0x0F, 0x05]);
    }

    /// Consume the emitter and return the accumulated Intel assembly text.
    pub fn into_asm(self) -> String {
        self.asm
    }

    /// Consume the emitter and return both assembly text and raw machine-code bytes.
    pub fn into_parts(self) -> (String, Vec<u8>) {
        (self.asm, self.bytes)
    }

    /// Borrow the emitted x86_64 machine-code bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    fn emit_alu_rr(&mut self, opcode: u8, dst: X64Reg, src: X64Reg) {
        let d = dst.encoding();
        let s = src.encoding();
        self.bytes.push(rex(true, s >= 8, false, d >= 8));
        self.bytes.push(opcode);
        self.bytes.push(modrm_rr(s, d));
    }

    fn emit_rbp_mem(&mut self, opcode: u8, reg: X64Reg, disp: i32) {
        let r = reg.encoding();
        self.bytes.push(rex(true, r >= 8, false, false));
        self.bytes.push(opcode);
        if let Ok(d8) = i8::try_from(disp) {
            let modrm = 0x40 | ((r & 0x07) << 3) | 5;
            self.bytes.push(modrm);
            self.bytes.push(d8 as u8);
        } else {
            let modrm = 0x80 | ((r & 0x07) << 3) | 5;
            self.bytes.push(modrm);
            self.bytes.extend_from_slice(&disp.to_le_bytes());
        }
    }
}

/// Compiled native x86_64 function containing Intel assembly and machine-code bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X64CompiledFn {
    pub name: String,
    pub abi: X64Abi,
    pub asm: String,
    pub bytes: Vec<u8>,
}

fn slot_abs_offset(v: VReg) -> Result<u32, String> {
    let idx = v
        .checked_add(1)
        .ok_or_else(|| format!("vreg index v{} overflow", v))?;
    let bytes = idx
        .checked_mul(8)
        .ok_or_else(|| format!("stack slot offset overflow for v{}", v))?;
    if bytes > i32::MAX as u32 {
        return Err(format!("stack slot offset {} exceeds disp32 range", bytes));
    }
    Ok(bytes)
}

fn compute_slot_count(f: &NativeFn) -> Result<u32, String> {
    let mut max_vreg: Option<VReg> = if f.params.is_empty() {
        None
    } else {
        Some((f.params.len() - 1) as VReg)
    };

    let mut observe = |v: VReg| {
        max_vreg = Some(match max_vreg {
            Some(cur) => cur.max(v),
            None => v,
        });
    };

    for block in &f.blocks {
        for inst in &block.insts {
            match inst {
                NativeInst::ConstI64(dst, _) | NativeInst::ConstBool(dst, _) => observe(*dst),
                NativeInst::Copy(dst, src) => {
                    observe(*dst);
                    observe(*src);
                }
                NativeInst::AddI64(dst, a, b)
                | NativeInst::SubI64(dst, a, b)
                | NativeInst::MulI64(dst, a, b)
                | NativeInst::EqI64(dst, a, b)
                | NativeInst::LtI64(dst, a, b)
                | NativeInst::LeI64(dst, a, b)
                | NativeInst::GtI64(dst, a, b)
                | NativeInst::GeI64(dst, a, b) => {
                    observe(*dst);
                    observe(*a);
                    observe(*b);
                }
                NativeInst::Call(dst, _, args) => {
                    if let Some(d) = dst {
                        observe(*d);
                    }
                    for a in args {
                        observe(*a);
                    }
                }
            }
        }
        match &block.term {
            NativeTerm::Return(Some(v)) => observe(*v),
            NativeTerm::Return(None) | NativeTerm::Jump(_) => {}
            NativeTerm::Branch(cond, _, _) => observe(*cond),
        }
    }

    match max_vreg {
        None => Ok(0),
        Some(m) => m
            .checked_add(1)
            .ok_or_else(|| "vreg count overflow".to_string()),
    }
}

/// Compile a verified [`NativeFn`] into real x86_64 machine-code bytes and matching
/// Intel-syntax assembly for `abi`.
///
/// Every virtual register `v` is assigned a deterministic 8-byte stack slot at
/// `[rbp - 8 * (v + 1)]`, with a 16-byte aligned stack frame. Branch and jump
/// targets are resolved in a second pass over the emitted byte buffer.
pub fn compile_native_fn_x64(f: &NativeFn, abi: X64Abi) -> Result<X64CompiledFn, String> {
    verify_native_fn(f)?;

    let abi_regs = arg_regs(abi);
    if f.params.len() > abi_regs.len() {
        return Err(format!(
            "function `{}` has {} parameters, exceeding {:?} register limit of {}",
            f.name,
            f.params.len(),
            abi,
            abi_regs.len()
        ));
    }

    for (pname, pty) in &f.params {
        if *pty == NativeTy::F64 {
            return Err(format!(
                "function `{}` parameter `{}` has unsupported type `f64` in native x64 backend",
                f.name, pname
            ));
        }
    }
    if f.ret_ty == NativeTy::F64 {
        return Err(format!(
            "function `{}` has unsupported return type `f64` in native x64 backend",
            f.name
        ));
    }

    let slot_count = compute_slot_count(f)?;
    let frame_bytes = slot_count
        .checked_mul(8)
        .ok_or_else(|| format!("function `{}` stack frame size overflow", f.name))?;

    let mut em = X64Emitter::new(abi);
    em.emit_fn_prologue(&f.name, frame_bytes);

    // Spill incoming ABI argument registers to their VReg stack slots (v0..params.len()).
    for (i, _) in f.params.iter().enumerate() {
        let off = slot_abs_offset(i as VReg)?;
        em.emit_store_rbp(off, abi_regs[i]);
    }

    let mut block_offsets: HashMap<BlockId, usize> = HashMap::with_capacity(f.blocks.len());
    let mut patches: Vec<(usize, BlockId)> = Vec::new();

    for block in &f.blocks {
        let label = format!(".Lbb{}", block.id);
        let offset = em.emit_label(&label);
        block_offsets.insert(block.id, offset);

        for inst in &block.insts {
            match inst {
                NativeInst::ConstI64(dst, imm) => {
                    em.emit_mov_imm64(X64Reg::Rax, *imm);
                    em.emit_store_rbp(slot_abs_offset(*dst)?, X64Reg::Rax);
                }
                NativeInst::ConstBool(dst, b) => {
                    em.emit_mov_imm64(X64Reg::Rax, if *b { 1 } else { 0 });
                    em.emit_store_rbp(slot_abs_offset(*dst)?, X64Reg::Rax);
                }
                NativeInst::Copy(dst, src) => {
                    em.emit_load_rbp(X64Reg::Rax, slot_abs_offset(*src)?);
                    em.emit_store_rbp(slot_abs_offset(*dst)?, X64Reg::Rax);
                }
                NativeInst::AddI64(dst, a, b) => {
                    em.emit_load_rbp(X64Reg::Rax, slot_abs_offset(*a)?);
                    em.emit_load_rbp(X64Reg::Rcx, slot_abs_offset(*b)?);
                    em.emit_add_reg(X64Reg::Rax, X64Reg::Rcx);
                    em.emit_store_rbp(slot_abs_offset(*dst)?, X64Reg::Rax);
                }
                NativeInst::SubI64(dst, a, b) => {
                    em.emit_load_rbp(X64Reg::Rax, slot_abs_offset(*a)?);
                    em.emit_load_rbp(X64Reg::Rcx, slot_abs_offset(*b)?);
                    em.emit_sub_reg(X64Reg::Rax, X64Reg::Rcx);
                    em.emit_store_rbp(slot_abs_offset(*dst)?, X64Reg::Rax);
                }
                NativeInst::MulI64(dst, a, b) => {
                    em.emit_load_rbp(X64Reg::Rax, slot_abs_offset(*a)?);
                    em.emit_load_rbp(X64Reg::Rcx, slot_abs_offset(*b)?);
                    em.emit_imul_reg(X64Reg::Rax, X64Reg::Rcx);
                    em.emit_store_rbp(slot_abs_offset(*dst)?, X64Reg::Rax);
                }
                NativeInst::EqI64(dst, a, b) => {
                    em.emit_load_rbp(X64Reg::Rax, slot_abs_offset(*a)?);
                    em.emit_load_rbp(X64Reg::Rcx, slot_abs_offset(*b)?);
                    em.emit_cmp_reg(X64Reg::Rax, X64Reg::Rcx);
                    em.emit_setcc_to_rax("sete", 0x94);
                    em.emit_store_rbp(slot_abs_offset(*dst)?, X64Reg::Rax);
                }
                NativeInst::LtI64(dst, a, b) => {
                    em.emit_load_rbp(X64Reg::Rax, slot_abs_offset(*a)?);
                    em.emit_load_rbp(X64Reg::Rcx, slot_abs_offset(*b)?);
                    em.emit_cmp_reg(X64Reg::Rax, X64Reg::Rcx);
                    em.emit_setcc_to_rax("setl", 0x9C);
                    em.emit_store_rbp(slot_abs_offset(*dst)?, X64Reg::Rax);
                }
                NativeInst::LeI64(dst, a, b) => {
                    em.emit_load_rbp(X64Reg::Rax, slot_abs_offset(*a)?);
                    em.emit_load_rbp(X64Reg::Rcx, slot_abs_offset(*b)?);
                    em.emit_cmp_reg(X64Reg::Rax, X64Reg::Rcx);
                    em.emit_setcc_to_rax("setle", 0x9E);
                    em.emit_store_rbp(slot_abs_offset(*dst)?, X64Reg::Rax);
                }
                NativeInst::GtI64(dst, a, b) => {
                    em.emit_load_rbp(X64Reg::Rax, slot_abs_offset(*a)?);
                    em.emit_load_rbp(X64Reg::Rcx, slot_abs_offset(*b)?);
                    em.emit_cmp_reg(X64Reg::Rax, X64Reg::Rcx);
                    em.emit_setcc_to_rax("setg", 0x9F);
                    em.emit_store_rbp(slot_abs_offset(*dst)?, X64Reg::Rax);
                }
                NativeInst::GeI64(dst, a, b) => {
                    em.emit_load_rbp(X64Reg::Rax, slot_abs_offset(*a)?);
                    em.emit_load_rbp(X64Reg::Rcx, slot_abs_offset(*b)?);
                    em.emit_cmp_reg(X64Reg::Rax, X64Reg::Rcx);
                    em.emit_setcc_to_rax("setge", 0x9D);
                    em.emit_store_rbp(slot_abs_offset(*dst)?, X64Reg::Rax);
                }
                NativeInst::Call(_, callee, _) => {
                    return Err(format!(
                        "unsupported `call {}` in native x64 backend (linker/relocation table not yet implemented)",
                        callee
                    ));
                }
            }
        }

        match &block.term {
            NativeTerm::Return(opt_vreg) => {
                if let Some(v) = opt_vreg {
                    em.emit_load_rbp(X64Reg::Rax, slot_abs_offset(*v)?);
                }
                em.emit_fn_epilogue();
            }
            NativeTerm::Jump(target_bb) => {
                let target_label = format!(".Lbb{}", target_bb);
                let patch_pos = em.emit_jmp_rel32_placeholder(&target_label);
                patches.push((patch_pos, *target_bb));
            }
            NativeTerm::Branch(cond, then_bb, else_bb) => {
                em.emit_load_rbp(X64Reg::Rax, slot_abs_offset(*cond)?);
                em.emit_test_reg(X64Reg::Rax, X64Reg::Rax);

                let then_label = format!(".Lbb{}", then_bb);
                let jnz_pos = em.emit_jnz_rel32_placeholder(&then_label);
                patches.push((jnz_pos, *then_bb));

                let else_label = format!(".Lbb{}", else_bb);
                let jmp_pos = em.emit_jmp_rel32_placeholder(&else_label);
                patches.push((jmp_pos, *else_bb));
            }
        }
    }

    // Pass 2: patch all rel32 branch/jump displacements.
    for (patch_pos, target_bb) in patches {
        let target_offset = *block_offsets.get(&target_bb).ok_or_else(|| {
            format!(
                "missing label offset for target block bb{} in function `{}`",
                target_bb, f.name
            )
        })?;
        em.patch_rel32(patch_pos, target_offset)?;
    }

    let (asm, bytes) = em.into_parts();
    Ok(X64CompiledFn {
        name: f.name.clone(),
        abi,
        asm,
        bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_arg_reg_order() {
        assert_eq!(
            arg_regs(X64Abi::SysV),
            &[
                X64Reg::Rdi,
                X64Reg::Rsi,
                X64Reg::Rdx,
                X64Reg::Rcx,
                X64Reg::R8,
                X64Reg::R9,
            ]
        );
        assert_eq!(
            arg_regs(X64Abi::Win64),
            &[X64Reg::Rcx, X64Reg::Rdx, X64Reg::R8, X64Reg::R9]
        );
    }

    #[test]
    fn register_names_and_encodings() {
        let expected = [
            (X64Reg::Rax, "rax", 0),
            (X64Reg::Rcx, "rcx", 1),
            (X64Reg::Rdx, "rdx", 2),
            (X64Reg::Rbx, "rbx", 3),
            (X64Reg::Rsp, "rsp", 4),
            (X64Reg::Rbp, "rbp", 5),
            (X64Reg::Rsi, "rsi", 6),
            (X64Reg::Rdi, "rdi", 7),
            (X64Reg::R8, "r8", 8),
            (X64Reg::R9, "r9", 9),
            (X64Reg::R10, "r10", 10),
            (X64Reg::R11, "r11", 11),
            (X64Reg::R12, "r12", 12),
            (X64Reg::R13, "r13", 13),
            (X64Reg::R14, "r14", 14),
            (X64Reg::R15, "r15", 15),
        ];
        for (reg, name, enc) in expected {
            assert_eq!(reg.name(), name);
            assert_eq!(reg.encoding(), enc);
        }
    }

    #[test]
    fn encodes_mov_imm64_low_and_high_regs() {
        let mut em = X64Emitter::new(X64Abi::SysV);
        em.emit_mov_imm64(X64Reg::Rax, 0x0102_0304_0506_0708);
        assert_eq!(
            em.as_bytes(),
            &[0x48, 0xB8, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01]
        );
        assert_eq!(
            em.into_asm(),
            format!("    mov rax, {}\n", 0x0102_0304_0506_0708i64)
        );

        let mut em_hi = X64Emitter::new(X64Abi::Win64);
        em_hi.emit_mov_imm64(X64Reg::R15, -1);
        assert_eq!(
            em_hi.as_bytes(),
            &[0x49, 0xBF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]
        );
        assert_eq!(em_hi.into_asm(), "    mov r15, -1\n");
    }

    #[test]
    fn encodes_add_and_sub_reg() {
        let mut em = X64Emitter::new(X64Abi::SysV);
        em.emit_add_reg(X64Reg::Rax, X64Reg::Rcx);
        assert_eq!(em.as_bytes(), &[0x48, 0x01, 0xC8]);

        em.emit_add_reg(X64Reg::R8, X64Reg::R9);
        assert_eq!(&em.as_bytes()[3..], &[0x4D, 0x01, 0xC8]);

        em.emit_sub_reg(X64Reg::Rcx, X64Reg::R12);
        assert_eq!(&em.as_bytes()[6..], &[0x4C, 0x29, 0xE1]);

        assert_eq!(
            em.into_asm(),
            "    add rax, rcx\n    add r8, r9\n    sub rcx, r12\n"
        );
    }

    #[test]
    fn encodes_ret_and_syscall() {
        let mut em = X64Emitter::new(X64Abi::SysV);
        em.emit_syscall_stub();
        em.emit_ret();
        assert_eq!(em.as_bytes(), &[0x0F, 0x05, 0xC3]);
        assert_eq!(em.into_asm(), "    syscall\n    ret\n");
    }

    #[test]
    fn prologue_and_epilogue_are_16_byte_aligned() {
        let mut em = X64Emitter::new(X64Abi::SysV);
        em.emit_fn_prologue("add_fn", 1);
        em.emit_fn_epilogue();

        assert_eq!(
            em.as_bytes(),
            &[
                0x55, // push rbp
                0x48, 0x89, 0xE5, // mov rbp, rsp
                0x48, 0x83, 0xEC, 0x10, // sub rsp, 16
                0x48, 0x89, 0xEC, // mov rsp, rbp
                0x5D, // pop rbp
                0xC3, // ret
            ]
        );
        assert_eq!(
            em.into_asm(),
            concat!(
                "add_fn:\n",
                "    push rbp\n",
                "    mov rbp, rsp\n",
                "    sub rsp, 16\n",
                "    mov rsp, rbp\n",
                "    pop rbp\n",
                "    ret\n",
            )
        );
    }

    #[test]
    fn prologue_handles_zero_and_large_frames() {
        let mut zero = X64Emitter::new(X64Abi::Win64);
        zero.emit_fn_prologue("leaf", 0);
        assert_eq!(zero.as_bytes(), &[0x55, 0x48, 0x89, 0xE5]);
        assert_eq!(
            zero.into_asm(),
            "leaf:\n    push rbp\n    mov rbp, rsp\n"
        );

        let mut large = X64Emitter::new(X64Abi::Win64);
        large.emit_fn_prologue("big", 200);
        assert_eq!(
            large.as_bytes(),
            &[
                0x55, // push rbp
                0x48, 0x89, 0xE5, // mov rbp, rsp
                0x48, 0x81, 0xEC, 0xD0, 0x00, 0x00, 0x00, // sub rsp, 208
            ]
        );
        assert_eq!(
            large.into_asm(),
            "big:\n    push rbp\n    mov rbp, rsp\n    sub rsp, 208\n"
        );
    }

    fn compile_nc_fn(src: &str, name: &str, abi: X64Abi) -> X64CompiledFn {
        let wrapped = if src.trim_start().starts_with("mod ") {
            src.to_string()
        } else {
            format!("mod test_mod\n{}", src.replace(';', ""))
        };
        let tokens = crate::lexer::tokenize("test.nc", &wrapped).expect("tokenize failed");
        let module = crate::parser::parse_module("test.nc", &tokens).expect("parse_module failed");
        let f = module
            .functions
            .into_iter()
            .find(|f| f.name == name)
            .expect("function not found");
        let ir = crate::native_ir::lower_fn_to_native(&f).expect("lower_fn_to_native failed");
        crate::native_ir::verify_native_fn(&ir).expect("verify_native_fn failed");
        compile_native_fn_x64(&ir, abi).expect("compile_native_fn_x64 failed")
    }

    #[test]
    fn encodes_imul_cmp_setcc_test_and_rbp_slots() {
        let mut em = X64Emitter::new(X64Abi::SysV);
        em.emit_imul_reg(X64Reg::Rax, X64Reg::Rcx);
        assert_eq!(em.as_bytes(), &[0x48, 0x0F, 0xAF, 0xC1]);

        em.emit_cmp_reg(X64Reg::Rax, X64Reg::Rcx);
        assert_eq!(&em.as_bytes()[4..7], &[0x48, 0x39, 0xC8]);

        em.emit_setcc_to_rax("setg", 0x9F);
        assert_eq!(
            &em.as_bytes()[7..14],
            &[0x0F, 0x9F, 0xC0, 0x48, 0x0F, 0xB6, 0xC0]
        );

        em.emit_test_reg(X64Reg::Rax, X64Reg::Rax);
        assert_eq!(&em.as_bytes()[14..17], &[0x48, 0x85, 0xC0]);

        // disp8 and disp32 rbp memory accesses
        let mut mem = X64Emitter::new(X64Abi::SysV);
        mem.emit_store_rbp(8, X64Reg::Rdi);
        mem.emit_store_rbp(24, X64Reg::R8);
        mem.emit_load_rbp(X64Reg::Rax, 8);
        mem.emit_store_rbp(136, X64Reg::Rax);
        assert_eq!(
            mem.as_bytes(),
            &[
                0x48, 0x89, 0x7D, 0xF8, // mov [rbp - 8], rdi
                0x4C, 0x89, 0x45, 0xE8, // mov [rbp - 24], r8
                0x48, 0x8B, 0x45, 0xF8, // mov rax, [rbp - 8]
                0x48, 0x89, 0x85, 0x78, 0xFF, 0xFF, 0xFF, // mov [rbp - 136], rax
            ]
        );
    }

    #[test]
    fn compiles_add_for_sysv_and_win64() {
        let src = r#"
fn add(a: i64, b: i64) -> i64 {
    return a + b;
}
"#;
        let sysv = compile_nc_fn(src, "add", X64Abi::SysV);
        assert_eq!(sysv.name, "add");
        assert_eq!(sysv.abi, X64Abi::SysV);
        assert!(!sysv.bytes.is_empty());
        assert_eq!(sysv.bytes.first(), Some(&0x55)); // push rbp
        assert_eq!(sysv.bytes.last(), Some(&0xC3)); // ret
        assert!(sysv.asm.contains("add:\n"));
        assert!(sysv.asm.contains("    sub rsp, 32\n")); // 3 slots * 8 = 24 -> aligned to 32
        assert!(sysv.asm.contains("    mov [rbp - 8], rdi\n"));
        assert!(sysv.asm.contains("    mov [rbp - 16], rsi\n"));
        assert!(sysv.asm.contains("    add rax, rcx\n"));
        assert!(sysv.asm.contains("    mov rsp, rbp\n    pop rbp\n    ret\n"));

        let win64 = compile_nc_fn(src, "add", X64Abi::Win64);
        assert_eq!(win64.name, "add");
        assert_eq!(win64.abi, X64Abi::Win64);
        assert!(!win64.bytes.is_empty());
        assert_eq!(win64.bytes.first(), Some(&0x55));
        assert_eq!(win64.bytes.last(), Some(&0xC3));
        assert!(win64.asm.contains("    mov [rbp - 8], rcx\n"));
        assert!(win64.asm.contains("    mov [rbp - 16], rdx\n"));
        assert!(win64.asm.contains("    add rax, rcx\n"));
        assert_ne!(sysv.bytes, win64.bytes);
    }

    #[test]
    fn compiles_max_if_else_and_patches_branch_offsets() {
        let src = r#"
fn max(a: i64, b: i64) -> i64 {
    if a > b {
        return a;
    } else {
        return b;
    }
}
"#;
        for abi in [X64Abi::SysV, X64Abi::Win64] {
            let compiled = compile_nc_fn(src, "max", abi);
            assert!(!compiled.bytes.is_empty());
            assert!(compiled.asm.contains("    cmp rax, rcx\n"));
            assert!(compiled.asm.contains("    setg al\n"));
            assert!(compiled.asm.contains("    movzx rax, al\n"));
            assert!(compiled.asm.contains("    test rax, rax\n"));
            assert!(compiled.asm.contains("    jnz .Lbb1\n"));
            assert!(compiled.asm.contains("    jmp .Lbb2\n"));
            assert!(compiled.asm.contains(".Lbb1:\n"));
            assert!(compiled.asm.contains(".Lbb2:\n"));

            // Locate `test rax, rax` (48 85 C0) followed by `jnz rel32` (0F 85) and `jmp rel32` (E9).
            let pos = compiled
                .bytes
                .windows(5)
                .position(|w| w == [0x48, 0x85, 0xC0, 0x0F, 0x85])
                .expect("expected test rax, rax + jnz rel32");
            let jnz_rel_pos = pos + 5;
            let jnz_rel = i32::from_le_bytes(
                compiled.bytes[jnz_rel_pos..jnz_rel_pos + 4]
                    .try_into()
                    .unwrap(),
            );
            let jmp_op_pos = jnz_rel_pos + 4;
            assert_eq!(compiled.bytes[jmp_op_pos], 0xE9);
            let jmp_rel_pos = jmp_op_pos + 1;
            let jmp_rel = i32::from_le_bytes(
                compiled.bytes[jmp_rel_pos..jmp_rel_pos + 4]
                    .try_into()
                    .unwrap(),
            );

            // `jnz .Lbb1` jumps immediately past the 5-byte `jmp .Lbb2`, so rel32 == 5.
            assert_eq!(jnz_rel, 5);
            let bb1_target = (jnz_rel_pos + 4) as isize + jnz_rel as isize;
            let bb2_target = (jmp_rel_pos + 4) as isize + jmp_rel as isize;
            assert!(bb1_target > 0 && (bb1_target as usize) < compiled.bytes.len());
            assert!(bb2_target > bb1_target && (bb2_target as usize) < compiled.bytes.len());

            // Both bb1 and bb2 start with `mov rax, [rbp - ...]` (48 8B 45 ...).
            assert_eq!(
                &compiled.bytes[bb1_target as usize..bb1_target as usize + 3],
                &[0x48, 0x8B, 0x45]
            );
            assert_eq!(
                &compiled.bytes[bb2_target as usize..bb2_target as usize + 3],
                &[0x48, 0x8B, 0x45]
            );
        }
    }

    #[test]
    fn compiles_clamp_with_jumps_and_branches_for_both_abis() {
        let src = r#"
fn clamp(x: i64) -> i64 {
    if x < 0 {
        return 0;
    }
    if x > 100 {
        return 100;
    }
    return x;
}
"#;
        for abi in [X64Abi::SysV, X64Abi::Win64] {
            let compiled = compile_nc_fn(src, "clamp", abi);
            assert_eq!(compiled.name, "clamp");
            assert_eq!(compiled.abi, abi);
            assert!(!compiled.bytes.is_empty());
            assert!(compiled.asm.contains("    mov rax, 0\n"));
            assert!(compiled.asm.contains("    mov rax, 100\n"));
            assert!(compiled.asm.contains("    setl al\n"));
            assert!(compiled.asm.contains("    setg al\n"));
            assert!(compiled.asm.contains("    jnz .Lbb1\n"));
            assert!(compiled.asm.contains("    jmp .Lbb3\n"));
            assert!(compiled.asm.contains("    jmp .Lbb6\n"));
            assert_eq!(compiled.bytes.last(), Some(&0xC3));
        }
    }

    #[test]
    fn compiles_all_arithmetic_comparisons_copy_and_bool() {
        let src = r#"
fn poly(a: i64, b: i64) -> i64 {
    let diff: i64 = a - b;
    let prod: i64 = diff * a;
    if prod <= 10 {
        if prod == 0 {
            return 1;
        }
        return prod;
    }
    if prod >= 100 {
        return 100;
    }
    return prod + b;
}
"#;
        for abi in [X64Abi::SysV, X64Abi::Win64] {
            let compiled = compile_nc_fn(src, "poly", abi);
            assert!(!compiled.bytes.is_empty());
            assert!(compiled.asm.contains("    sub rax, rcx\n"));
            assert!(compiled.asm.contains("    imul rax, rcx\n"));
            assert!(compiled.asm.contains("    setle al\n"));
            assert!(compiled.asm.contains("    sete al\n"));
            assert!(compiled.asm.contains("    setge al\n"));
            assert!(compiled.asm.contains("    add rax, rcx\n"));
        }
    }

    #[test]
    fn rejects_calls_and_excess_abi_params_honestly() {
        let call_src = r#"
fn caller(x: i64) -> i64 {
    return helper(x, 1);
}
"#;
        let wrapped = format!("mod test_mod\n{}", call_src.replace(';', ""));
        let tokens = crate::lexer::tokenize("test.nc", &wrapped).unwrap();
        let module = crate::parser::parse_module("test.nc", &tokens).unwrap();
        let ir = crate::native_ir::lower_fn_to_native(&module.functions[0]).unwrap();
        let err = compile_native_fn_x64(&ir, X64Abi::SysV).unwrap_err();
        assert!(err.contains("call helper"));

        // 5 params: allowed on SysV (<= 6), rejected on Win64 (> 4).
        let five_params = NativeFn {
            name: "five".into(),
            params: (0..5)
                .map(|i| (format!("p{i}"), NativeTy::I64))
                .collect(),
            ret_ty: NativeTy::I64,
            blocks: vec![crate::native_ir::NativeBlock {
                id: 0,
                insts: vec![],
                term: NativeTerm::Return(Some(4)),
            }],
        };
        let sysv_ok = compile_native_fn_x64(&five_params, X64Abi::SysV).unwrap();
        assert!(sysv_ok.asm.contains("    mov [rbp - 40], r8\n"));
        let win64_err = compile_native_fn_x64(&five_params, X64Abi::Win64).unwrap_err();
        assert!(win64_err.contains("Win64") && win64_err.contains("5"));

        // 7 params: rejected on SysV (> 6).
        let seven_params = NativeFn {
            name: "seven".into(),
            params: (0..7)
                .map(|i| (format!("p{i}"), NativeTy::I64))
                .collect(),
            ret_ty: NativeTy::I64,
            blocks: vec![crate::native_ir::NativeBlock {
                id: 0,
                insts: vec![],
                term: NativeTerm::Return(Some(0)),
            }],
        };
        let sysv_err = compile_native_fn_x64(&seven_params, X64Abi::SysV).unwrap_err();
        assert!(sysv_err.contains("SysV") && sysv_err.contains("7"));
    }
}
