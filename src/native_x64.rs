//! Standalone pure-Rust x86_64 assembly & machine-code encoding primitives.
//!
//! Zero external dependencies (`std`-only). Supports both System V AMD64 (`SysV`)
//! and Microsoft x64 (`Win64`) calling conventions, emitting Intel-syntax
//! assembly text alongside exact x86_64 machine-code bytes.

use std::fmt::Write as _;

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
}
