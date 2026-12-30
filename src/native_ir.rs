#![allow(dead_code)]

//! Low-level SSA-friendly Native IR and AST lowering.
//!
//! This module is a zero-dependency (`std`-only) foundation intended to reduce
//! dependence on an external C compiler by lowering a pure integer/boolean
//! subset of Nomancry functions into an explicit basic-block IR.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

use crate::ast::{BinOp, Expr, ExprKind, FnDecl, Stmt, Type};

pub type VReg = u32;
pub type BlockId = u32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeTy {
    I64,
    F64,
    Bool,
    Void,
}

impl NativeTy {
    pub fn display(self) -> &'static str {
        match self {
            NativeTy::I64 => "i64",
            NativeTy::F64 => "f64",
            NativeTy::Bool => "bool",
            NativeTy::Void => "void",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeInst {
    ConstI64(VReg, i64),
    ConstBool(VReg, bool),
    Copy(VReg, VReg),
    AddI64(VReg, VReg, VReg),
    SubI64(VReg, VReg, VReg),
    MulI64(VReg, VReg, VReg),
    EqI64(VReg, VReg, VReg),
    LtI64(VReg, VReg, VReg),
    LeI64(VReg, VReg, VReg),
    GtI64(VReg, VReg, VReg),
    GeI64(VReg, VReg, VReg),
    Call(Option<VReg>, String, Vec<VReg>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeTerm {
    Return(Option<VReg>),
    Jump(BlockId),
    Branch(VReg, BlockId, BlockId),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeBlock {
    pub id: BlockId,
    pub insts: Vec<NativeInst>,
    pub term: NativeTerm,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeFn {
    pub name: String,
    pub params: Vec<(String, NativeTy)>,
    pub ret_ty: NativeTy,
    pub blocks: Vec<NativeBlock>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeModule {
    pub name: String,
    pub functions: Vec<NativeFn>,
}

struct Lowerer {
    next_vreg: VReg,
    next_block: BlockId,
    blocks: Vec<NativeBlock>,
    cur_block: Option<(BlockId, Vec<NativeInst>)>,
    env: HashMap<String, VReg>,
}

impl Lowerer {
    fn new() -> Self {
        Self {
            next_vreg: 0,
            next_block: 0,
            blocks: Vec::new(),
            cur_block: None,
            env: HashMap::new(),
        }
    }

    fn fresh_vreg(&mut self) -> VReg {
        let r = self.next_vreg;
        self.next_vreg += 1;
        r
    }

    fn fresh_block(&mut self) -> BlockId {
        let id = self.next_block;
        self.next_block += 1;
        id
    }

    fn start_block(&mut self, id: BlockId) {
        debug_assert!(
            self.cur_block.is_none(),
            "previous block must be terminated before starting a new block"
        );
        self.cur_block = Some((id, Vec::new()));
    }

    fn emit(&mut self, inst: NativeInst) -> Result<(), String> {
        let (_, insts) = self
            .cur_block
            .as_mut()
            .ok_or_else(|| "cannot emit instruction without an active basic block".to_string())?;
        insts.push(inst);
        Ok(())
    }

    fn terminate(&mut self, term: NativeTerm) -> Result<(), String> {
        let (id, insts) = self
            .cur_block
            .take()
            .ok_or_else(|| "cannot terminate when no basic block is active".to_string())?;
        self.blocks.push(NativeBlock { id, insts, term });
        Ok(())
    }

    fn has_open_block(&self) -> bool {
        self.cur_block.is_some()
    }

    fn lower_stmts(&mut self, stmts: &[Stmt]) -> Result<(), String> {
        for stmt in stmts {
            if !self.has_open_block() {
                break;
            }
            self.lower_stmt(stmt)?;
        }
        Ok(())
    }

    fn lower_stmt(&mut self, stmt: &Stmt) -> Result<(), String> {
        match stmt {
            Stmt::Let {
                name, ty, value, ..
            } => {
                if let Some(t) = ty {
                    lower_ty(t)?;
                }
                let src = self.lower_expr(value)?;
                let dst = self.fresh_vreg();
                self.emit(NativeInst::Copy(dst, src))?;
                self.env.insert(name.clone(), dst);
                Ok(())
            }
            Stmt::Return { value, .. } => {
                let v = match value {
                    Some(expr) => Some(self.lower_expr(expr)?),
                    None => None,
                };
                self.terminate(NativeTerm::Return(v))
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                let cond_reg = self.lower_expr(cond)?;
                let then_id = self.fresh_block();
                let else_id = self.fresh_block();
                let merge_id = self.fresh_block();
                self.terminate(NativeTerm::Branch(cond_reg, then_id, else_id))?;

                let saved_env = self.env.clone();
                let mut needs_merge = false;

                self.start_block(then_id);
                self.lower_stmts(then_body)?;
                if self.has_open_block() {
                    self.terminate(NativeTerm::Jump(merge_id))?;
                    needs_merge = true;
                }

                self.env = saved_env.clone();
                self.start_block(else_id);
                self.lower_stmts(else_body)?;
                if self.has_open_block() {
                    self.terminate(NativeTerm::Jump(merge_id))?;
                    needs_merge = true;
                }

                self.env = saved_env;
                if needs_merge {
                    self.start_block(merge_id);
                }
                Ok(())
            }
            Stmt::Expr { expr, .. } => {
                if let ExprKind::Call { callee, args } = &expr.kind {
                    let mut arg_regs = Vec::with_capacity(args.len());
                    for a in args {
                        arg_regs.push(self.lower_expr(a)?);
                    }
                    self.emit(NativeInst::Call(None, callee.clone(), arg_regs))
                } else {
                    let _ = self.lower_expr(expr)?;
                    Ok(())
                }
            }
            other => Err(format!("unsupported statement in native IR lowering: {:?}", other)),
        }
    }

    fn lower_expr(&mut self, expr: &Expr) -> Result<VReg, String> {
        match &expr.kind {
            ExprKind::Int(n) => {
                let dst = self.fresh_vreg();
                self.emit(NativeInst::ConstI64(dst, *n))?;
                Ok(dst)
            }
            ExprKind::Bool(b) => {
                let dst = self.fresh_vreg();
                self.emit(NativeInst::ConstBool(dst, *b))?;
                Ok(dst)
            }
            ExprKind::Ident(name) => self
                .env
                .get(name)
                .copied()
                .ok_or_else(|| format!("unknown variable `{}` in native IR lowering", name)),
            ExprKind::Binary { op, left, right } => {
                let lhs = self.lower_expr(left)?;
                let rhs = self.lower_expr(right)?;
                let dst = self.fresh_vreg();
                let inst = match op {
                    BinOp::Add => NativeInst::AddI64(dst, lhs, rhs),
                    BinOp::Sub => NativeInst::SubI64(dst, lhs, rhs),
                    BinOp::Mul => NativeInst::MulI64(dst, lhs, rhs),
                    BinOp::Eq => NativeInst::EqI64(dst, lhs, rhs),
                    BinOp::Lt => NativeInst::LtI64(dst, lhs, rhs),
                    BinOp::Le => NativeInst::LeI64(dst, lhs, rhs),
                    BinOp::Gt => NativeInst::GtI64(dst, lhs, rhs),
                    BinOp::Ge => NativeInst::GeI64(dst, lhs, rhs),
                    other => {
                        return Err(format!(
                            "unsupported binary operator `{}` in native IR lowering",
                            other.symbol()
                        ));
                    }
                };
                self.emit(inst)?;
                Ok(dst)
            }
            ExprKind::Call { callee, args } => {
                let mut arg_regs = Vec::with_capacity(args.len());
                for a in args {
                    arg_regs.push(self.lower_expr(a)?);
                }
                let dst = self.fresh_vreg();
                self.emit(NativeInst::Call(Some(dst), callee.clone(), arg_regs))?;
                Ok(dst)
            }
            ExprKind::If {
                cond,
                then_expr,
                else_expr,
            } => {
                let cond_reg = self.lower_expr(cond)?;
                let result = self.fresh_vreg();
                let then_id = self.fresh_block();
                let else_id = self.fresh_block();
                let merge_id = self.fresh_block();
                self.terminate(NativeTerm::Branch(cond_reg, then_id, else_id))?;

                let saved_env = self.env.clone();

                self.start_block(then_id);
                let tv = self.lower_expr(then_expr)?;
                self.emit(NativeInst::Copy(result, tv))?;
                self.terminate(NativeTerm::Jump(merge_id))?;

                self.env = saved_env.clone();
                self.start_block(else_id);
                let ev = self.lower_expr(else_expr)?;
                self.emit(NativeInst::Copy(result, ev))?;
                self.terminate(NativeTerm::Jump(merge_id))?;

                self.env = saved_env;
                self.start_block(merge_id);
                Ok(result)
            }
            other => Err(format!("unsupported expression in native IR lowering: {:?}", other)),
        }
    }
}

fn lower_ty(ty: &Type) -> Result<NativeTy, String> {
    match ty {
        Type::I64 => Ok(NativeTy::I64),
        Type::F64 => Ok(NativeTy::F64),
        Type::Bool => Ok(NativeTy::Bool),
        Type::Unit => Ok(NativeTy::Void),
        other => Err(format!(
            "unsupported type `{}` in native IR lowering",
            other.display()
        )),
    }
}

/// Lower a pure integer/boolean `FnDecl` into [`NativeFn`].
pub fn lower_fn_to_native(f: &FnDecl) -> Result<NativeFn, String> {
    if f.is_extern {
        return Err(format!("extern function `{}` cannot be lowered to native IR", f.name));
    }
    if f.is_async {
        return Err(format!("async function `{}` cannot be lowered to native IR", f.name));
    }
    if f.is_variadic {
        return Err(format!("variadic function `{}` cannot be lowered to native IR", f.name));
    }
    if !f.type_params.is_empty() {
        return Err(format!("generic function `{}` cannot be lowered to native IR", f.name));
    }

    let ret_ty = lower_ty(&f.ret_ty)?;
    let mut lowerer = Lowerer::new();
    let mut params = Vec::with_capacity(f.params.len());
    for p in &f.params {
        let p_ty = lower_ty(&p.ty)?;
        let reg = lowerer.fresh_vreg();
        lowerer.env.insert(p.name.clone(), reg);
        params.push((p.name.clone(), p_ty));
    }

    let entry = lowerer.fresh_block();
    lowerer.start_block(entry);
    lowerer.lower_stmts(&f.body)?;

    if lowerer.has_open_block() {
        if ret_ty == NativeTy::Void {
            lowerer.terminate(NativeTerm::Return(None))?;
        } else {
            return Err(format!(
                "function `{}` may exit without returning a value",
                f.name
            ));
        }
    }

    Ok(NativeFn {
        name: f.name.clone(),
        params,
        ret_ty,
        blocks: lowerer.blocks,
    })
}

/// Verify structural invariants of a [`NativeFn`]: non-empty function block
/// list, unique block IDs, and valid branch/jump targets.
pub fn verify_native_fn(f: &NativeFn) -> Result<(), String> {
    if f.blocks.is_empty() {
        return Err(format!("function `{}` has no basic blocks", f.name));
    }

    let mut ids = HashSet::with_capacity(f.blocks.len());
    for block in &f.blocks {
        if !ids.insert(block.id) {
            return Err(format!(
                "function `{}` has duplicate block id bb{}",
                f.name, block.id
            ));
        }
    }

    for block in &f.blocks {
        match &block.term {
            NativeTerm::Return(_) => {}
            NativeTerm::Jump(target) => {
                if !ids.contains(target) {
                    return Err(format!(
                        "function `{}` block bb{} jumps to unknown block bb{}",
                        f.name, block.id, target
                    ));
                }
            }
            NativeTerm::Branch(_, then_id, else_id) => {
                if !ids.contains(then_id) {
                    return Err(format!(
                        "function `{}` block bb{} branches to unknown then-block bb{}",
                        f.name, block.id, then_id
                    ));
                }
                if !ids.contains(else_id) {
                    return Err(format!(
                        "function `{}` block bb{} branches to unknown else-block bb{}",
                        f.name, block.id, else_id
                    ));
                }
            }
        }
    }

    Ok(())
}

/// Render a [`NativeModule`] into a readable textual IR representation.
pub fn render_native_ir(m: &NativeModule) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "module {}", m.name);

    for f in &m.functions {
        let params: Vec<String> = f
            .params
            .iter()
            .map(|(n, ty)| format!("{}: {}", n, ty.display()))
            .collect();
        let _ = writeln!(
            out,
            "\nfn {}({}) -> {} {{",
            f.name,
            params.join(", "),
            f.ret_ty.display()
        );

        for block in &f.blocks {
            let _ = writeln!(out, "  bb{}:", block.id);
            for inst in &block.insts {
                match inst {
                    NativeInst::ConstI64(dst, val) => {
                        let _ = writeln!(out, "    v{} = const.i64 {}", dst, val);
                    }
                    NativeInst::ConstBool(dst, val) => {
                        let _ = writeln!(out, "    v{} = const.bool {}", dst, val);
                    }
                    NativeInst::Copy(dst, src) => {
                        let _ = writeln!(out, "    v{} = copy v{}", dst, src);
                    }
                    NativeInst::AddI64(dst, a, b) => {
                        let _ = writeln!(out, "    v{} = add.i64 v{}, v{}", dst, a, b);
                    }
                    NativeInst::SubI64(dst, a, b) => {
                        let _ = writeln!(out, "    v{} = sub.i64 v{}, v{}", dst, a, b);
                    }
                    NativeInst::MulI64(dst, a, b) => {
                        let _ = writeln!(out, "    v{} = mul.i64 v{}, v{}", dst, a, b);
                    }
                    NativeInst::EqI64(dst, a, b) => {
                        let _ = writeln!(out, "    v{} = eq.i64 v{}, v{}", dst, a, b);
                    }
                    NativeInst::LtI64(dst, a, b) => {
                        let _ = writeln!(out, "    v{} = lt.i64 v{}, v{}", dst, a, b);
                    }
                    NativeInst::LeI64(dst, a, b) => {
                        let _ = writeln!(out, "    v{} = le.i64 v{}, v{}", dst, a, b);
                    }
                    NativeInst::GtI64(dst, a, b) => {
                        let _ = writeln!(out, "    v{} = gt.i64 v{}, v{}", dst, a, b);
                    }
                    NativeInst::GeI64(dst, a, b) => {
                        let _ = writeln!(out, "    v{} = ge.i64 v{}, v{}", dst, a, b);
                    }
                    NativeInst::Call(dst, callee, args) => {
                        let rendered_args: Vec<String> =
                            args.iter().map(|r| format!("v{}", r)).collect();
                        if let Some(d) = dst {
                            let _ = writeln!(
                                out,
                                "    v{} = call {}({})",
                                d,
                                callee,
                                rendered_args.join(", ")
                            );
                        } else {
                            let _ = writeln!(
                                out,
                                "    call {}({})",
                                callee,
                                rendered_args.join(", ")
                            );
                        }
                    }
                }
            }

            match &block.term {
                NativeTerm::Return(Some(v)) => {
                    let _ = writeln!(out, "    ret v{}", v);
                }
                NativeTerm::Return(None) => {
                    let _ = writeln!(out, "    ret");
                }
                NativeTerm::Jump(target) => {
                    let _ = writeln!(out, "    jmp bb{}", target);
                }
                NativeTerm::Branch(cond, then_id, else_id) => {
                    let _ = writeln!(out, "    br v{}, bb{}, bb{}", cond, then_id, else_id);
                }
            }
        }

        let _ = writeln!(out, "}}");
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lexer::tokenize;
    use crate::parser::parse_module;

    fn parse_fn(src: &str, name: &str) -> FnDecl {
        let wrapped = if src.trim_start().starts_with("mod ") {
            src.to_string()
        } else {
            format!("mod test_mod\n{}", src.replace(';', ""))
        };
        let tokens = tokenize("test.nc", &wrapped).expect("tokenize failed");
        let module = parse_module("test.nc", &tokens).expect("parse_module failed");
        module
            .functions
            .into_iter()
            .find(|f| f.name == name)
            .expect("function not found")
    }

    #[test]
    fn lowers_add_and_verifies() {
        let src = r#"
fn add(a: i64, b: i64) -> i64 {
    return a + b;
}
"#;
        let f = parse_fn(src, "add");
        let ir = lower_fn_to_native(&f).expect("lower add failed");
        verify_native_fn(&ir).expect("verify add failed");

        assert_eq!(ir.name, "add");
        assert_eq!(ir.params, vec![("a".into(), NativeTy::I64), ("b".into(), NativeTy::I64)]);
        assert_eq!(ir.ret_ty, NativeTy::I64);
        assert_eq!(ir.blocks.len(), 1);
        assert!(matches!(ir.blocks[0].insts.as_slice(), [NativeInst::AddI64(2, 0, 1)]));
        assert_eq!(ir.blocks[0].term, NativeTerm::Return(Some(2)));
    }

    #[test]
    fn lowers_max_with_if_else_and_verifies_branches() {
        let src = r#"
fn max(a: i64, b: i64) -> i64 {
    if a > b {
        return a;
    } else {
        return b;
    }
}
"#;
        let f = parse_fn(src, "max");
        let ir = lower_fn_to_native(&f).expect("lower max failed");
        verify_native_fn(&ir).expect("verify max failed");

        assert_eq!(ir.blocks.len(), 3);
        assert!(matches!(
            ir.blocks[0].insts.as_slice(),
            [NativeInst::GtI64(2, 0, 1)]
        ));
        assert_eq!(ir.blocks[0].term, NativeTerm::Branch(2, 1, 2));
        assert_eq!(ir.blocks[1].term, NativeTerm::Return(Some(0)));
        assert_eq!(ir.blocks[2].term, NativeTerm::Return(Some(1)));
    }

    #[test]
    fn lowers_let_and_call() {
        let src = r#"
fn compute(x: i64) -> i64 {
    let doubled: i64 = x * 2;
    let res: i64 = helper(doubled, 1);
    return res - 3;
}
"#;
        let f = parse_fn(src, "compute");
        let ir = lower_fn_to_native(&f).expect("lower compute failed");
        verify_native_fn(&ir).expect("verify compute failed");
        assert!(ir
            .blocks[0]
            .insts
            .iter()
            .any(|i| matches!(i, NativeInst::Call(Some(_), name, args) if name == "helper" && args.len() == 2)));
    }

    #[test]
    fn rejects_invalid_branch_target_and_empty_blocks() {
        let empty = NativeFn {
            name: "empty".into(),
            params: vec![],
            ret_ty: NativeTy::Void,
            blocks: vec![],
        };
        assert!(verify_native_fn(&empty).is_err());

        let bad_target = NativeFn {
            name: "bad".into(),
            params: vec![],
            ret_ty: NativeTy::Void,
            blocks: vec![NativeBlock {
                id: 0,
                insts: vec![NativeInst::ConstBool(0, true)],
                term: NativeTerm::Branch(0, 1, 99),
            }],
        };
        let err = verify_native_fn(&bad_target).unwrap_err();
        assert!(err.contains("bb1") || err.contains("bb99"));
    }

    #[test]
    fn rejects_unsupported_construct_honestly() {
        let src = r#"
fn unsupported(n: i64) -> i64 {
    while n > 0 {
        return n;
    }
    return 0;
}
"#;
        let f = parse_fn(src, "unsupported");
        let err = lower_fn_to_native(&f).unwrap_err();
        assert!(err.contains("unsupported statement"));
    }

    #[test]
    fn renders_readable_ir() {
        let src = r#"
fn add(a: i64, b: i64) -> i64 {
    return a + b;
}
fn max(a: i64, b: i64) -> i64 {
    if a > b {
        return a;
    } else {
        return b;
    }
}
"#;
        let add_fn = lower_fn_to_native(&parse_fn(src, "add")).unwrap();
        let max_fn = lower_fn_to_native(&parse_fn(src, "max")).unwrap();
        let module = NativeModule {
            name: "math".into(),
            functions: vec![add_fn, max_fn],
        };
        let text = render_native_ir(&module);
        assert!(text.contains("module math"));
        assert!(text.contains("fn add(a: i64, b: i64) -> i64"));
        assert!(text.contains("add.i64 v0, v1"));
        assert!(text.contains("fn max(a: i64, b: i64) -> i64"));
        assert!(text.contains("br v2, bb1, bb2"));
        assert!(text.contains("ret v0"));
        assert!(text.contains("ret v1"));
    }
}
