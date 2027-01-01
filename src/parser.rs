use crate::ast::*;
use crate::diag::Diagnostic;
use crate::lexer::{Token, TokenKind};

pub fn parse_module(file: &str, tokens: &[Token]) -> Result<Module, Vec<Diagnostic>> {
    parse_module_with_macros(file, tokens, &[]).map(|(m, _)| m)
}

pub fn parse_module_with_macros(
    file: &str,
    tokens: &[Token],
    imported_macros: &[crate::macro_expand::MacroDef],
) -> Result<(Module, Vec<crate::macro_expand::MacroDef>), Vec<Diagnostic>> {
    let (expanded, exported_macros) =
        crate::macro_expand::expand_macros_with_imports(file, tokens, imported_macros)?;
    let mut module = parse_surface(file, &expanded)?;
    // Constants imported from other modules are resolved later, by the loader.
    let imports = Default::default();
    let complete = module.imports.is_empty();
    let diags = crate::lower::lower_module(file, &mut module, &imports, complete);
    if diags.is_empty() {
        Ok((module, exported_macros))
    } else {
        Err(diags)
    }
}

/// Parses without lowering, so the module still mirrors the source text.
/// Only tools that print source back, such as the formatter, want this.
pub fn parse_surface(file: &str, tokens: &[Token]) -> Result<Module, Vec<Diagnostic>> {
    let mut p = Parser {
        file: file.to_string(),
        tokens,
        pos: 0,
        diags: Vec::new(),
        no_struct_lit: false,
        no_as_cast: false,
        no_ternary: false,
        pending_before: Vec::new(),
        pending_after: Vec::new(),
        synth_counter: 0,
        current_fn_uses: Vec::new(),
        allow_pending_stmts: true,
        fn_defaults: std::collections::HashMap::new(),
        pending_kw_calls: std::collections::HashMap::new(),
        synth_structs: Vec::new(),
        synth_tuple_arities: std::collections::HashMap::new(),
        current_fn_ret_ty: None,
        var_scopes: Vec::new(),
    };
    let mut module = p.parse_mod();
    p.resolve_default_and_kw_calls(&mut module);
    if p.diags.is_empty() {
        Ok(module)
    } else {
        Err(p.diags)
    }
}

#[derive(Clone)]
enum LocalVarKind {
    Other,
    Vec(Option<Type>),
}

struct Parser<'a> {
    file: String,
    tokens: &'a [Token],
    pos: usize,
    diags: Vec<Diagnostic>,
    no_struct_lit: bool,
    no_as_cast: bool,
    no_ternary: bool,
    pending_before: Vec<Stmt>,
    pending_after: Vec<Stmt>,
    synth_counter: usize,
    current_fn_uses: Vec<String>,
    allow_pending_stmts: bool,
    fn_defaults: std::collections::HashMap<String, Vec<(String, Option<Expr>)>>,
    pending_kw_calls: std::collections::HashMap<Span, Vec<(Option<String>, Expr, Span)>>,
    synth_structs: Vec<StructDecl>,
    synth_tuple_arities: std::collections::HashMap<String, usize>,
    current_fn_ret_ty: Option<Type>,
    var_scopes: Vec<std::collections::HashMap<String, LocalVarKind>>,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> &Token {
        self.tokens
            .get(self.pos)
            .unwrap_or_else(|| self.tokens.last().unwrap())
    }

    fn peek_next(&self) -> &Token {
        self.tokens
            .get(self.pos + 1)
            .unwrap_or_else(|| self.tokens.last().unwrap())
    }

    fn peek_at(&self, offset: usize) -> &Token {
        self.tokens
            .get(self.pos + offset)
            .unwrap_or_else(|| self.tokens.last().unwrap())
    }

    fn advance(&mut self) -> &Token {
        let idx = self.pos.min(self.tokens.len().saturating_sub(1));
        if !matches!(self.tokens[idx].kind, TokenKind::Eof) {
            self.pos += 1;
        }
        &self.tokens[idx]
    }

    fn err(&mut self, span: Span, msg: impl Into<String>) {
        self.diags
            .push(Diagnostic::new("E102_PARSE_ERROR", &self.file, span.line, span.col, msg));
    }

    fn expect(&mut self, expected: TokenKind, label: &str) -> bool {
        if self.peek().kind == expected {
            self.advance();
            true
        } else {
            let sp = self.peek().span;
            self.err(sp, format!("expected {}", label));
            false
        }
    }

    fn expect_ident(&mut self, label: &str) -> Option<(String, Span)> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Ident(s) => {
                self.advance();
                Some((s, tok.span))
            }
            // Allow Ok/Err/Some/None as enum variant names or field names where expected
            TokenKind::Ok => {
                self.advance();
                Some(("Ok".to_string(), tok.span))
            }
            TokenKind::Err => {
                self.advance();
                Some(("Err".to_string(), tok.span))
            }
            TokenKind::Some => {
                self.advance();
                Some(("Some".to_string(), tok.span))
            }
            TokenKind::None => {
                self.advance();
                Some(("None".to_string(), tok.span))
            }
            _ => {
                self.err(tok.span, format!("expected {}", label));
                None
            }
        }
    }

    fn parse_mod(&mut self) -> Module {
        let name = if self.peek().kind == TokenKind::Mod {
            self.advance();
            self.expect_ident("module name")
                .map(|(s, _)| s)
                .unwrap_or_else(|| "unknown".to_string())
        } else {
            let sp = self.peek().span;
            self.err(sp, "module must start with 'mod <name>'");
            "unknown".to_string()
        };

        let mut imports = Vec::new();
        while self.peek().kind == TokenKind::Import {
            let sp = self.peek().span;
            self.advance();
            if let Some((iname, _)) = self.expect_ident("module name after 'import'") {
                imports.push(ImportDecl { name: iname, span: sp });
            }
        }

        let mut opaque_types = Vec::new();
        let mut validated_types = Vec::new();
        let mut links: Vec<LinkSpec> = Vec::new();
        let mut structs = Vec::new();
        let mut enums = Vec::new();
        let mut traits = Vec::new();
        let mut impls = Vec::new();
        let mut functions = Vec::new();
        let mut consts = Vec::new();

        while !matches!(self.peek().kind, TokenKind::Eof) {
            let span = self.peek().span;
            let attrs = self.parse_item_attrs();
            let is_no_heap = attrs.is_no_heap;
            let is_pub = if self.peek().kind == TokenKind::Pub {
                self.advance();
                true
            } else {
                false
            };
            let peek_is_fn = matches!(self.peek().kind, TokenKind::Fn | TokenKind::Async)
                || matches!(&self.peek().kind, TokenKind::Ident(s) if s == "extern");
            if !attrs.routes.is_empty() && !peek_is_fn {
                self.err(span, "route attributes are only supported on functions");
            }

            match self.peek().kind {
                // `const` is a keyword only here, so it stays usable as a name elsewhere.
                TokenKind::Ident(ref s) if s == "const" => {
                    if !attrs.derives.is_empty() {
                        self.err(span, "#[derive(...)] is only supported on struct and enum declarations");
                    }
                    self.advance();
                    if let Some(c) = self.parse_const(is_pub, span) {
                        consts.push(c);
                    }
                }
                TokenKind::Ident(ref s) if s == "type" => {
                    if !attrs.derives.is_empty() {
                        self.err(span, "#[derive(...)] is not supported on validated type declarations");
                    }
                    self.advance();
                    if let Some(vt) = self.parse_validated_type(is_pub, span) {
                        validated_types.push(vt);
                    }
                }
                TokenKind::Ident(ref s) if s == "opaque" => {
                    self.advance();
                    if let TokenKind::Ident(ref kw) = self.peek().kind {
                        if kw == "type" {
                            self.advance();
                        } else {
                            self.err(self.peek().span, "expected 'type' after 'opaque'");
                        }
                    } else {
                        self.err(self.peek().span, "expected 'type' after 'opaque'");
                    }
                    if let Some((oname, ospan)) = self.expect_ident("opaque type name") {
                        if self.peek().kind == TokenKind::Semi {
                            self.advance();
                        }
                        opaque_types.push(OpaqueTypeDecl {
                            is_pub,
                            name: oname,
                            span: ospan,
                        });
                    }
                }
                TokenKind::Ident(ref s) if s == "linear" => {
                    self.advance();
                    if let Some(st) = self.parse_struct(is_pub, true, attrs.is_repr_c, attrs.derives, span) {
                        structs.push(st);
                    }
                }
                TokenKind::Struct => {
                    if let Some(s) = self.parse_struct(is_pub, false, attrs.is_repr_c, attrs.derives, span) {
                        structs.push(s);
                    }
                }
                TokenKind::Enum => {
                    if let Some(e) = self.parse_enum(is_pub, attrs.is_repr_c, attrs.derives, span) {
                        enums.push(e);
                    }
                }
                TokenKind::Ident(ref s) if s == "extern" => {
                    if !attrs.derives.is_empty() {
                        self.err(span, "#[derive(...)] is only supported on struct and enum declarations");
                    }
                    self.advance();
                    if let Some(ref lk) = attrs.link {
                        if !links.iter().any(|x| x.lib == lk.lib && x.header == lk.header && x.framework == lk.framework) {
                            links.push(lk.clone());
                        }
                    }
                    let mut is_c_abi = false;
                    if let TokenKind::Str(ref abi) = self.peek().kind {
                        let abi_s = abi.clone();
                        let abi_sp = self.peek().span;
                        self.advance();
                        if abi_s == "C" || abi_s == "c" {
                            is_c_abi = true;
                        } else {
                            self.err(abi_sp, format!("unsupported extern ABI '{}'; expected \"C\"", abi_s));
                            is_c_abi = true;
                        }
                    }
                    if is_c_abi && (self.peek().kind == TokenKind::LBrace || self.peek().kind == TokenKind::Uses) {
                        let mut block_uses = Vec::new();
                        if self.peek().kind == TokenKind::Uses {
                            self.advance();
                            self.expect(TokenKind::LBracket, "'['");
                            while !matches!(self.peek().kind, TokenKind::RBracket | TokenKind::Eof) {
                                if let Some(cap) = self.parse_capability() {
                                    block_uses.push(cap);
                                } else {
                                    break;
                                }
                                if self.peek().kind == TokenKind::Comma {
                                    self.advance();
                                } else {
                                    break;
                                }
                            }
                            self.expect(TokenKind::RBracket, "']'");
                        }
                        self.expect(TokenKind::LBrace, "'{'");
                        while !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
                            let fspan = self.peek().span;
                            let fattrs = self.parse_item_attrs();
                            let f_pub = if self.peek().kind == TokenKind::Pub {
                                self.advance();
                                true
                            } else {
                                is_pub
                            };
                            let merged_link = fattrs.link.clone().or_else(|| attrs.link.clone());
                            if let Some(ref lk) = merged_link {
                                if !links.iter().any(|x| x.lib == lk.lib && x.header == lk.header && x.framework == lk.framework) {
                                    links.push(lk.clone());
                                }
                            }
                            if let Some(mut f) = self.parse_fn_ext(
                                f_pub,
                                true,
                                true,
                                fattrs.is_no_heap || is_no_heap,
                                false,
                                false,
                                merged_link,
                                fattrs.link_name,
                                fattrs.export_name,
                                fattrs.routes,
                                fspan,
                            ) {
                                for u in &block_uses {
                                    if !f.uses.contains(u) {
                                        f.uses.push(u.clone());
                                    }
                                }
                                functions.push(f);
                            } else {
                                self.advance();
                            }
                        }
                        self.expect(TokenKind::RBrace, "'}'");
                    } else {
                        if let Some(f) = self.parse_fn_ext(
                            is_pub,
                            true,
                            is_c_abi,
                            is_no_heap,
                            false,
                            is_c_abi,
                            attrs.link,
                            attrs.link_name,
                            attrs.export_name,
                            attrs.routes,
                            span,
                        ) {
                            functions.push(f);
                        }
                    }
                }
                TokenKind::Ident(ref s) if s == "trait" => {
                    if !attrs.derives.is_empty() {
                        self.err(span, "#[derive(...)] is only supported on struct and enum declarations");
                    }
                    self.advance();
                    if let Some(t) = self.parse_trait(is_pub, span) {
                        traits.push(t);
                    }
                }
                TokenKind::Ident(ref s) if s == "impl" => {
                    if !attrs.derives.is_empty() {
                        self.err(span, "#[derive(...)] is only supported on struct and enum declarations");
                    }
                    self.advance();
                    if let Some(im) = self.parse_impl(span) {
                        impls.push(im);
                    }
                }
                TokenKind::Async => {
                    if !attrs.derives.is_empty() {
                        self.err(span, "#[derive(...)] is only supported on struct and enum declarations");
                    }
                    self.advance();
                    if let Some(f) = self.parse_fn(is_pub, false, is_no_heap, true, false, attrs.routes, span) {
                        functions.push(f);
                    }
                }
                TokenKind::Fn => {
                    if !attrs.derives.is_empty() {
                        self.err(span, "#[derive(...)] is only supported on struct and enum declarations");
                    }
                    if let Some(f) = self.parse_fn(is_pub, false, is_no_heap, false, false, attrs.routes, span) {
                        functions.push(f);
                    }
                }
                _ => {
                    self.err(self.peek().span, "expected 'struct', 'enum', or 'fn'");
                    self.advance();
                    while !matches!(
                        self.peek().kind,
                        TokenKind::Pub
                            | TokenKind::Struct
                            | TokenKind::Enum
                            | TokenKind::Async
                            | TokenKind::Fn
                            | TokenKind::Eof
                    ) {
                        self.advance();
                    }
                }
            }
        }

        structs.append(&mut self.synth_structs);
        Module {
            name,
            consts,
            const_exports: Default::default(),
            const_pins: Default::default(),
            imports,
            opaque_types,
            validated_types,
            links,
            structs,
            enums,
            traits,
            impls,
            functions,
            module_order: Vec::new(),
            fn_origins: Default::default(),
            module_imports: Default::default(),
        }
    }

    fn parse_validated_type(&mut self, is_pub: bool, span: Span) -> Option<ValidatedTypeDecl> {
        let (name, _) = self.expect_ident("validated type name")?;
        self.expect(TokenKind::Eq, "'=' after validated type name");
        let base_ty = self.parse_type()?;
        if let TokenKind::Ident(ref kw) = self.peek().kind {
            if kw == "where" {
                self.advance();
            } else {
                self.err(self.peek().span, "expected 'where' after base type in validated type declaration");
                return None;
            }
        } else {
            self.err(self.peek().span, "expected 'where' after base type in validated type declaration");
            return None;
        }
        let predicate = self.parse_expr()?;
        if self.peek().kind == TokenKind::Semi {
            self.advance();
        }
        Some(ValidatedTypeDecl {
            is_pub,
            name,
            base_ty,
            predicate,
            span,
        })
    }

    fn parse_const(&mut self, is_pub: bool, span: Span) -> Option<ConstDecl> {
        let (name, _) = self.expect_ident("constant name")?;
        if !self.expect(TokenKind::Colon, "':' and a type after the constant name") {
            return None;
        }
        let ty = self.parse_type()?;
        if !self.expect(TokenKind::Eq, "'='") {
            return None;
        }
        let value = self.parse_expr()?;
        if self.peek().kind == TokenKind::Semi {
            self.advance();
        }
        Some(ConstDecl {
            is_pub,
            name,
            ty,
            value,
            span,
        })
    }

    fn parse_derive_args(&mut self, derives: &mut Vec<String>) {
        self.expect(TokenKind::LParen, "'('");
        while !matches!(self.peek().kind, TokenKind::RParen | TokenKind::Eof) {
            if let Some((dname, _)) = self.expect_ident("derive name") {
                derives.push(dname);
            } else {
                break;
            }
            if self.peek().kind == TokenKind::Comma {
                self.advance();
            } else {
                break;
            }
        }
        self.expect(TokenKind::RParen, "')'");
    }

    fn parse_link_args(&mut self, span: Span) -> LinkSpec {
        let mut spec = LinkSpec { span, ..Default::default() };
        self.expect(TokenKind::LParen, "'('");
        while !matches!(self.peek().kind, TokenKind::RParen | TokenKind::Eof) {
            if let TokenKind::Str(s) = self.peek().kind.clone() {
                self.advance();
                spec.lib = Some(s);
            } else if let Some((key, _)) = self.expect_ident("link attribute key") {
                self.expect(TokenKind::Eq, "'='");
                if let TokenKind::Str(val) = self.peek().kind.clone() {
                    self.advance();
                    match key.as_str() {
                        "lib" | "name" => spec.lib = Some(val),
                        "header" => spec.header = Some(val),
                        "framework" => spec.framework = Some(val),
                        other => self.err(span, format!("unknown #[link(...)] key '{}'", other)),
                    }
                } else {
                    self.err(self.peek().span, "expected string literal value in #[link(...)]");
                    break;
                }
            } else {
                break;
            }
            if self.peek().kind == TokenKind::Comma {
                self.advance();
            } else {
                break;
            }
        }
        self.expect(TokenKind::RParen, "')'");
        spec
    }

    fn expect_attr_name(&mut self) -> Option<(String, Span)> {
        if self.peek().kind == TokenKind::Post {
            let sp = self.peek().span;
            self.advance();
            return Some(("post".to_string(), sp));
        }
        self.expect_ident("attribute name")
    }

    fn parse_attr_body(&mut self, attr: &str, span: Span, attrs: &mut ItemAttrs) {
        if crate::no_heap::is_no_heap_attr(attr) {
            attrs.is_no_heap = true;
        } else if attr == "derive" && self.peek().kind == TokenKind::LParen {
            self.parse_derive_args(&mut attrs.derives);
        } else if attr == "repr" && self.peek().kind == TokenKind::LParen {
            self.advance();
            if let Some((rname, rspan)) = self.expect_ident("repr name") {
                if rname == "C" {
                    attrs.is_repr_c = true;
                } else {
                    self.err(rspan, format!("unsupported #[repr({})]; expected #[repr(C)]", rname));
                }
            }
            self.expect(TokenKind::RParen, "')'");
        } else if attr == "link" && self.peek().kind == TokenKind::LParen {
            attrs.link = Some(self.parse_link_args(span));
        } else if attr == "link_name" && self.peek().kind == TokenKind::Eq {
            self.advance();
            if let TokenKind::Str(val) = self.peek().kind.clone() {
                self.advance();
                attrs.link_name = Some(val);
            } else {
                self.err(self.peek().span, "expected string literal after link_name =");
            }
        } else if attr == "export_name" && self.peek().kind == TokenKind::Eq {
            self.advance();
            if let TokenKind::Str(val) = self.peek().kind.clone() {
                self.advance();
                attrs.export_name = Some(val);
            } else {
                self.err(self.peek().span, "expected string literal after export_name =");
            }
        } else if matches!(attr, "get" | "post" | "put" | "patch" | "delete") {
            if self.peek().kind != TokenKind::LParen {
                self.err(span, format!("route attribute #[{}] expects (\"path\")", attr));
            } else {
                self.advance();
                if let TokenKind::Str(val) = self.peek().kind.clone() {
                    self.advance();
                    attrs.routes.push(RouteAttr {
                        method: attr.to_ascii_uppercase(),
                        path: val,
                        span,
                    });
                } else {
                    self.err(self.peek().span, format!("route attribute #[{}] expects a string literal path", attr));
                }
                self.expect(TokenKind::RParen, "')' after route path");
            }
        }
    }

    fn parse_item_attrs(&mut self) -> ItemAttrs {
        let mut attrs = ItemAttrs::default();
        loop {
            let span = self.peek().span;
            match self.peek().kind {
                TokenKind::Hash if self.peek_next().kind == TokenKind::LBracket => {
                    self.advance();
                    self.advance();
                    if let Some((attr, _)) = self.expect_attr_name() {
                        self.parse_attr_body(&attr, span, &mut attrs);
                    }
                    self.expect(TokenKind::RBracket, "']'");
                }
                TokenKind::At => {
                    self.advance();
                    if let Some((attr, _)) = self.expect_attr_name() {
                        self.parse_attr_body(&attr, span, &mut attrs);
                    }
                }
                _ => break,
            }
        }
        attrs
    }

    fn parse_trait(&mut self, is_pub: bool, span: Span) -> Option<TraitDecl> {
        let (name, _) = self.expect_ident("trait name")?;
        self.expect(TokenKind::LBrace, "'{'");
        let mut methods = Vec::new();
        while !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
            let mspan = self.peek().span;
            let attrs = self.parse_item_attrs();
            if !attrs.derives.is_empty() {
                self.err(mspan, "#[derive(...)] is only supported on struct and enum declarations");
            }
            if let Some(m) = self.parse_fn(true, false, attrs.is_no_heap, false, true, Vec::new(), mspan) {
                methods.push(m);
            } else {
                self.advance();
            }
        }
        self.expect(TokenKind::RBrace, "'}'");
        Some(TraitDecl { is_pub, name, methods, span })
    }

    fn parse_impl(&mut self, span: Span) -> Option<ImplDecl> {
        let (trait_name, _) = self.expect_ident("trait name")?;
        self.expect(TokenKind::For, "'for'");
        let target_ty = self.parse_type()?;
        self.expect(TokenKind::LBrace, "'{'");
        let mut methods = Vec::new();
        while !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
            let mspan = self.peek().span;
            let attrs = self.parse_item_attrs();
            if !attrs.derives.is_empty() {
                self.err(mspan, "#[derive(...)] is only supported on struct and enum declarations");
            }
            if let Some(m) = self.parse_fn(true, false, attrs.is_no_heap, false, false, Vec::new(), mspan) {
                methods.push(m);
            } else {
                self.advance();
            }
        }
        self.expect(TokenKind::RBrace, "'}'");
        Some(ImplDecl { trait_name, target_ty, methods, span })
    }

    fn parse_type_params(&mut self) -> (Vec<String>, Vec<(String, Vec<String>)>) {
        let mut type_params = Vec::new();
        let mut type_param_bounds: Vec<(String, Vec<String>)> = Vec::new();
        if self.peek().kind == TokenKind::LBracket {
            self.advance();
            while !matches!(self.peek().kind, TokenKind::RBracket | TokenKind::Eof) {
                let Some((tp, _)) = self.expect_ident("type parameter") else {
                    break;
                };
                let mut bounds = Vec::new();
                if self.peek().kind == TokenKind::Colon {
                    self.advance();
                    loop {
                        let Some((tr_name, _)) = self.expect_ident("trait bound name") else {
                            break;
                        };
                        bounds.push(tr_name);
                        if self.peek().kind == TokenKind::Plus {
                            self.advance();
                        } else {
                            break;
                        }
                    }
                }
                if !bounds.is_empty() {
                    type_param_bounds.push((tp.clone(), bounds));
                }
                type_params.push(tp);
                if self.peek().kind == TokenKind::Comma {
                    self.advance();
                } else {
                    break;
                }
            }
            self.expect(TokenKind::RBracket, "']'");
        }
        (type_params, type_param_bounds)
    }

    fn try_parse_type_args_before(&mut self, follow: &TokenKind) -> Vec<Type> {
        if self.peek().kind != TokenKind::LBracket {
            return Vec::new();
        }
        let saved_pos = self.pos;
        let saved_diags = self.diags.len();
        self.advance(); // '['
        let mut args = Vec::new();
        while !matches!(self.peek().kind, TokenKind::RBracket | TokenKind::Eof) {
            if let Some(ty) = self.parse_type() {
                args.push(ty);
            } else {
                self.pos = saved_pos;
                self.diags.truncate(saved_diags);
                return Vec::new();
            }
            if self.peek().kind == TokenKind::Comma {
                self.advance();
            } else {
                break;
            }
        }
        if self.peek().kind != TokenKind::RBracket || args.is_empty() {
            self.pos = saved_pos;
            self.diags.truncate(saved_diags);
            return Vec::new();
        }
        self.advance(); // ']'
        if &self.peek().kind == follow {
            args
        } else {
            self.pos = saved_pos;
            self.diags.truncate(saved_diags);
            Vec::new()
        }
    }

    fn parse_struct(
        &mut self,
        is_pub: bool,
        is_linear: bool,
        is_repr_c: bool,
        derives: Vec<String>,
        span: Span,
    ) -> Option<StructDecl> {
        self.expect(TokenKind::Struct, "'struct'");
        let (name, _) = self.expect_ident("struct name")?;
        let (type_params, type_param_bounds) = self.parse_type_params();
        self.expect(TokenKind::LBrace, "'{'");
        let mut fields = Vec::new();
        while !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
            let (fname, fspan) = self.expect_ident("field name")?;
            self.expect(TokenKind::Colon, "':'");
            let ty = self.parse_type().unwrap_or(Type::I64);
            fields.push(FieldDecl {
                name: fname,
                ty,
                span: fspan,
            });
            if self.peek().kind == TokenKind::Comma {
                self.advance();
            } else if !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
                let sp = self.peek().span;
                self.err(sp, "expected ',' after struct field (or '}' to close struct)");
                if !matches!(self.peek().kind, TokenKind::Ident(_)) {
                    break;
                }
            } else {
                break;
            }
        }
        self.expect(TokenKind::RBrace, "'}'");
        Some(StructDecl {
            is_pub,
            is_linear,
            is_repr_c,
            name,
            type_params,
            type_param_bounds,
            derives,
            fields,
            span,
        })
    }

    fn parse_enum(&mut self, is_pub: bool, is_repr_c: bool, derives: Vec<String>, span: Span) -> Option<EnumDecl> {
        self.expect(TokenKind::Enum, "'enum'");
        let (name, _) = self.expect_ident("enum name")?;
        let (type_params, type_param_bounds) = self.parse_type_params();
        self.expect(TokenKind::LBrace, "'{'");
        let mut variants = Vec::new();
        while !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
            let (vname, vspan) = self.expect_ident("variant name")?;
            let payload = if self.peek().kind == TokenKind::LParen {
                self.advance();
                let ty = self.parse_type();
                self.expect(TokenKind::RParen, "')'");
                ty
            } else {
                None
            };
            variants.push(VariantDecl {
                name: vname,
                payload,
                span: vspan,
            });
            if self.peek().kind == TokenKind::Comma {
                self.advance();
            } else {
                break;
            }
        }
        self.expect(TokenKind::RBrace, "'}'");
        Some(EnumDecl {
            is_pub,
            is_repr_c,
            name,
            type_params,
            type_param_bounds,
            derives,
            variants,
            span,
        })
    }

    fn parse_type(&mut self) -> Option<Type> {
        let tok = self.peek().clone();
        if tok.kind == TokenKind::LParen {
            let lp_sp = tok.span;
            self.advance();
            let mut tys = Vec::new();
            while !matches!(self.peek().kind, TokenKind::RParen | TokenKind::Eof) {
                if let Some(t) = self.parse_type() {
                    tys.push(t);
                }
                if self.peek().kind == TokenKind::Comma {
                    self.advance();
                } else {
                    break;
                }
            }
            self.expect(TokenKind::RParen, "')'");
            if tys.len() < 2 {
                self.err(lp_sp, "tuple type requires at least 2 element types");
                return None;
            }
            let sname = self.ensure_tuple_struct(&tys, lp_sp);
            return Some(Type::Named(sname));
        }
        if tok.kind == TokenKind::Dyn {
            self.advance();
            let (trait_name, _) = self.expect_ident("trait name after 'dyn'")?;
            return Some(Type::DynTrait(trait_name));
        }
        if tok.kind == TokenKind::Fn {
            self.advance();
            self.expect(TokenKind::LParen, "'(' after 'fn'");
            let mut params = Vec::new();
            while !matches!(self.peek().kind, TokenKind::RParen | TokenKind::Eof) {
                if matches!(self.peek().kind, TokenKind::Ident(_))
                    && self.tokens.get(self.pos + 1).is_some_and(|t| t.kind == TokenKind::Colon)
                {
                    self.advance();
                    self.advance();
                }
                if let Some(pt) = self.parse_type() {
                    params.push(pt);
                }
                if self.peek().kind == TokenKind::Comma {
                    self.advance();
                } else {
                    break;
                }
            }
            self.expect(TokenKind::RParen, "')'");
            self.expect(TokenKind::Arrow, "'->'");
            let ret = self.parse_type()?;
            let mut uses = Vec::new();
            if self.peek().kind == TokenKind::Uses {
                self.advance();
                self.expect(TokenKind::LBracket, "'[' after 'uses'");
                while !matches!(self.peek().kind, TokenKind::RBracket | TokenKind::Eof) {
                    if let Some(cap) = self.parse_capability() {
                        uses.push(cap);
                    }
                    if self.peek().kind == TokenKind::Comma {
                        self.advance();
                    } else {
                        break;
                    }
                }
                self.expect(TokenKind::RBracket, "']'");
                uses.sort();
                uses.dedup();
            }
            return Some(Type::Fn(params, Box::new(ret), uses));
        }
        if let TokenKind::Ident(s) = tok.kind {
            self.advance();
            match s.as_str() {
                "i64" => Some(Type::I64),
                "u8" | "byte" => Some(Type::U8),
                "u32" => Some(Type::U32),
                "u64" => Some(Type::U64),
                "f32" => Some(Type::F32),
                "f64" => Some(Type::F64),
                "bool" => Some(Type::Bool),
                "str" => Some(Type::Str),
                "unit" => Some(Type::Unit),
                "ptr" => Some(Type::Ptr),
                "Ptr" => {
                    self.expect(TokenKind::LBracket, "'[' after 'Ptr'");
                    let inner = self.parse_type().unwrap_or(Type::CVoid);
                    self.expect(TokenKind::RBracket, "']'");
                    Some(Type::PtrT(Box::new(inner)))
                }
                "MutPtr" => {
                    self.expect(TokenKind::LBracket, "'[' after 'MutPtr'");
                    let inner = self.parse_type().unwrap_or(Type::CVoid);
                    self.expect(TokenKind::RBracket, "']'");
                    Some(Type::MutPtrT(Box::new(inner)))
                }
                "c_str" => Some(Type::CStr),
                "c_int" => Some(Type::CInt),
                "c_uint" => Some(Type::CUInt),
                "c_long" => Some(Type::CLong),
                "c_ulong" => Some(Type::CULong),
                "c_short" => Some(Type::CShort),
                "c_ushort" => Some(Type::CUShort),
                "c_char" => Some(Type::CChar),
                "c_uchar" => Some(Type::CUChar),
                "c_size" => Some(Type::CSize),
                "c_ssize" => Some(Type::CSSize),
                "c_float" => Some(Type::CFloat),
                "c_double" => Some(Type::CDouble),
                "c_void" => Some(Type::CVoid),
                "tensor" => {
                    self.expect(TokenKind::LBracket, "'[' after 'tensor'");
                    let elem = self.parse_type().unwrap_or(Type::F32);
                    let mut dims = Vec::new();
                    while self.peek().kind == TokenKind::Comma {
                        self.advance();
                        let dtok = self.peek().clone();
                        match dtok.kind {
                            TokenKind::Int(v @ 1..=1_048_576) => {
                                dims.push(v as usize);
                                self.advance();
                            }
                            TokenKind::Int(_) | TokenKind::UInt(_) => {
                                self.err(dtok.span, "tensor dimension must be between 1 and 1048576");
                                dims.push(1);
                                self.advance();
                            }
                            _ => {
                                self.err(dtok.span, "tensor[f32, 2, 3] requires positive integer literal dimensions");
                                dims.push(1);
                            }
                        }
                    }
                    self.expect(TokenKind::RBracket, "']'");
                    if dims.is_empty() {
                        self.err(tok.span, "tensor[T, ...] requires at least one static dimension");
                    }
                    Some(Type::Tensor(Box::new(elem), dims))
                }
                "bytes" if self.peek().kind == TokenKind::LBracket => {
                    self.expect(TokenKind::LBracket, "'[' after 'bytes'");
                    let ltok = self.peek().clone();
                    let n = match ltok.kind {
                        TokenKind::Int(v @ 1..=1_048_576) => v as usize,
                        TokenKind::Int(v) if v > 0 => {
                            self.err(ltok.span, "bytes[N] length exceeds 1048576 bytes");
                            1
                        }
                        TokenKind::UInt(_) => {
                            self.err(ltok.span, "bytes[N] length exceeds 1048576 bytes");
                            1
                        }
                        _ => {
                            self.err(ltok.span, "bytes[N] requires a positive integer literal length");
                            1
                        }
                    };
                    if matches!(ltok.kind, TokenKind::Int(_) | TokenKind::UInt(_)) {
                        self.advance();
                    }
                    self.expect(TokenKind::RBracket, "']'");
                    Some(Type::Bytes(n))
                }
                "secret" => {
                    self.expect(TokenKind::LBracket, "'[' after 'secret'");
                    let inner = self.parse_type().unwrap_or(Type::I64);
                    self.expect(TokenKind::RBracket, "']'");
                    Some(Type::Secret(Box::new(inner)))
                }
                "untrusted" => {
                    self.expect(TokenKind::LBracket, "'[' after 'untrusted'");
                    let inner = self.parse_type().unwrap_or(Type::I64);
                    self.expect(TokenKind::RBracket, "']'");
                    Some(Type::Untrusted(Box::new(inner)))
                }
                "canary" => {
                    self.expect(TokenKind::LBracket, "'[' after 'canary'");
                    let inner = self.parse_type().unwrap_or(Type::I64);
                    self.expect(TokenKind::RBracket, "']'");
                    Some(Type::Canary(Box::new(inner)))
                }
                "uncertain" => {
                    self.expect(TokenKind::LBracket, "'[' after 'uncertain'");
                    let inner = self.parse_type().unwrap_or(Type::I64);
                    self.expect(TokenKind::RBracket, "']'");
                    Some(Type::Uncertain(Box::new(inner)))
                }
                "opt" => {
                    self.expect(TokenKind::LBracket, "'[' after 'opt'");
                    let inner = self.parse_type().unwrap_or(Type::I64);
                    self.expect(TokenKind::RBracket, "']'");
                    Some(Type::Opt(Box::new(inner)))
                }
                "res" => {
                    self.expect(TokenKind::LBracket, "'[' after 'res'");
                    let ok_ty = self.parse_type().unwrap_or(Type::I64);
                    self.expect(TokenKind::Comma, "',' in res[T, E]");
                    let err_ty = self.parse_type().unwrap_or(Type::Str);
                    self.expect(TokenKind::RBracket, "']'");
                    Some(Type::Res(Box::new(ok_ty), Box::new(err_ty)))
                }
                "vec" => {
                    self.expect(TokenKind::LBracket, "'[' after 'vec'");
                    let inner = self.parse_type().unwrap_or(Type::I64);
                    self.expect(TokenKind::RBracket, "']'");
                    Some(Type::Vec(Box::new(inner)))
                }
                "chan" => {
                    self.expect(TokenKind::LBracket, "'[' after 'chan'");
                    let inner = self.parse_type().unwrap_or(Type::I64);
                    self.expect(TokenKind::RBracket, "']'");
                    Some(Type::Chan(Box::new(inner)))
                }
                "Task" | "task" => {
                    self.expect(TokenKind::LBracket, "'[' after 'Task'");
                    let inner = self.parse_type().unwrap_or(Type::I64);
                    self.expect(TokenKind::RBracket, "']'");
                    Some(Type::Task(Box::new(inner)))
                }
                "map" => {
                    self.expect(TokenKind::LBracket, "'[' after 'map'");
                    let kt = self.parse_type().unwrap_or(Type::Str);
                    self.expect(TokenKind::Comma, "',' in map[K, V]");
                    let vt = self.parse_type().unwrap_or(Type::I64);
                    self.expect(TokenKind::RBracket, "']'");
                    Some(Type::Map(Box::new(kt), Box::new(vt)))
                }
                _ => {
                    if self.peek().kind == TokenKind::LBracket {
                        self.advance();
                        let mut args = Vec::new();
                        while !matches!(self.peek().kind, TokenKind::RBracket | TokenKind::Eof) {
                            if let Some(arg) = self.parse_type() {
                                args.push(arg);
                            } else {
                                break;
                            }
                            if self.peek().kind == TokenKind::Comma {
                                self.advance();
                            } else {
                                break;
                            }
                        }
                        self.expect(TokenKind::RBracket, "']'");
                        if args.is_empty() {
                            Some(Type::Named(s))
                        } else {
                            Some(Type::GenericInst(s, args))
                        }
                    } else {
                        Some(Type::Named(s))
                    }
                }
            }
        } else {
            self.err(
                tok.span,
                "expected type name (i64, bool, str, unit, opt[T], res[T, E], vec[T], or user type)",
            );
            None
        }
    }

    fn parse_capability(&mut self) -> Option<String> {
        let (first, _) = self.expect_ident("capability name")?;
        let mut cap = first;
        if self.peek().kind == TokenKind::Dot {
            self.advance();
            let (second, _) = self.expect_ident("sub-capability name")?;
            cap.push('.');
            cap.push_str(&second);
        }
        if self.peek().kind == TokenKind::LParen {
            self.advance();
            if let TokenKind::Str(scope) = self.peek().kind.clone() {
                self.advance();
                self.expect(TokenKind::RParen, "')'");
                cap.push_str("(\"");
                cap.push_str(&scope);
                cap.push_str("\")");
            } else {
                let sp = self.peek().span;
                self.err(sp, "expected string literal scope in capability");
                return None;
            }
        }
        Some(cap)
    }

    fn parse_fn(&mut self, is_pub: bool, is_extern: bool, is_no_heap: bool, is_async: bool, allow_default_body: bool, routes: Vec<RouteAttr>, span: Span) -> Option<FnDecl> {
        self.parse_fn_ext(
            is_pub,
            is_extern,
            false,
            is_no_heap,
            is_async,
            allow_default_body,
            None,
            None,
            None,
            routes,
            span,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn parse_fn_ext(
        &mut self,
        is_pub: bool,
        is_extern: bool,
        is_c_abi: bool,
        is_no_heap: bool,
        is_async: bool,
        allow_default_body: bool,
        link: Option<LinkSpec>,
        link_name: Option<String>,
        export_name: Option<String>,
        routes: Vec<RouteAttr>,
        span: Span,
    ) -> Option<FnDecl> {
        if !self.expect(TokenKind::Fn, "'fn'") {
            return None;
        }
        let (name, name_span) = self.expect_ident("function name")?;
        if is_extern && crate::loader::extern_link_name(&name) != name {
            self.err(
                name_span,
                format!("extern function name '{name}' contains a sequence reserved for module mangling"),
            );
        }
        let mut type_params = Vec::new();
        let mut type_param_bounds: Vec<(String, Vec<String>)> = Vec::new();
        if self.peek().kind == TokenKind::LBracket {
            self.advance();
            while !matches!(self.peek().kind, TokenKind::RBracket | TokenKind::Eof) {
                let (tp, _) = self.expect_ident("type parameter")?;
                let mut bounds = Vec::new();
                if self.peek().kind == TokenKind::Colon {
                    self.advance();
                    loop {
                        let (tr_name, _) = self.expect_ident("trait bound name")?;
                        bounds.push(tr_name);
                        if self.peek().kind == TokenKind::Plus {
                            self.advance();
                        } else {
                            break;
                        }
                    }
                }
                if !bounds.is_empty() {
                    type_param_bounds.push((tp.clone(), bounds));
                }
                type_params.push(tp);
                if self.peek().kind == TokenKind::Comma {
                    self.advance();
                } else {
                    break;
                }
            }
            self.expect(TokenKind::RBracket, "']'");
        }
        self.expect(TokenKind::LParen, "'('");

        let mut params = Vec::new();
        let mut param_defaults: Vec<(String, Option<Expr>)> = Vec::new();
        let mut seen_default = false;
        let mut is_variadic = false;
        while !matches!(self.peek().kind, TokenKind::RParen | TokenKind::Eof) {
            if self.peek().kind == TokenKind::DotDotDot {
                let vspan = self.peek().span;
                self.advance();
                if !is_extern {
                    self.err(vspan, "variadic '...' parameters are only allowed in extern \"C\" function declarations");
                }
                is_variadic = true;
                if self.peek().kind == TokenKind::Comma {
                    self.advance();
                }
                break;
            }
            let (pname, pspan) = self.expect_ident("parameter name")?;
            self.expect(TokenKind::Colon, "':'");
            let ty = self.parse_type().unwrap_or(Type::I64);
            let default_val = if self.peek().kind == TokenKind::Eq {
                self.advance();
                let d_expr = self.parse_expr()?;
                if !Self::is_pure_const_default(&d_expr) {
                    self.err(
                        d_expr.span,
                        "default parameter value must be a pure literal constant (mutable or dynamic defaults are not allowed)",
                    );
                }
                seen_default = true;
                Some(d_expr)
            } else {
                if seen_default {
                    self.err(
                        pspan,
                        "required parameter cannot follow a parameter with a default value",
                    );
                }
                None
            };
            param_defaults.push((pname.clone(), default_val));
            params.push(Param {
                name: pname,
                ty,
                span: pspan,
            });
            if self.peek().kind == TokenKind::Comma {
                self.advance();
            } else {
                break;
            }
        }
        self.expect(TokenKind::RParen, "')'");
        if !is_variadic && !self.fn_defaults.contains_key(&name) {
            self.fn_defaults.insert(name.clone(), param_defaults);
        }

        let ret_ty = if self.peek().kind == TokenKind::Arrow {
            self.advance();
            self.parse_type().unwrap_or(Type::Unit)
        } else {
            Type::Unit
        };

        let mut uses = Vec::new();
        let mut pre = Vec::new();
        let mut post = Vec::new();

        loop {
            match self.peek().kind {
                TokenKind::Uses => {
                    self.advance();
                    self.expect(TokenKind::LBracket, "'['");
                    while !matches!(self.peek().kind, TokenKind::RBracket | TokenKind::Eof) {
                        if let Some(c) = self.parse_capability() {
                            uses.push(c);
                        }
                        if self.peek().kind == TokenKind::Comma {
                            self.advance();
                        } else {
                            break;
                        }
                    }
                    self.expect(TokenKind::RBracket, "']'");
                }
                TokenKind::Pre => {
                    let sp = self.peek().span;
                    self.advance();
                    let prev = self.no_struct_lit;
                    self.no_struct_lit = true;
                    let expr_opt = self.parse_expr();
                    self.no_struct_lit = prev;
                    if let Some(expr) = expr_opt {
                        let raw = expr_to_string(&expr);
                        pre.push(PreContract {
                            expr,
                            raw,
                            span: sp,
                        });
                    }
                }
                TokenKind::Post => {
                    let sp = self.peek().span;
                    self.advance();
                    self.expect(TokenKind::LParen, "'('");
                    let (rname, _) = self
                        .expect_ident("post result binding")
                        .unwrap_or_else(|| ("out".to_string(), sp));
                    self.expect(TokenKind::RParen, "')'");
                    self.expect(TokenKind::FatArrow, "'=>'");
                    let prev = self.no_struct_lit;
                    self.no_struct_lit = true;
                    let expr_opt = self.parse_expr();
                    self.no_struct_lit = prev;
                    if let Some(expr) = expr_opt {
                        let raw = expr_to_string(&expr);
                        post.push(PostContract {
                            result_name: rname,
                            expr,
                            raw,
                            span: sp,
                        });
                    }
                }
                _ => break,
            }
        }

        let prev_fn_uses = std::mem::replace(&mut self.current_fn_uses, uses.clone());
        let prev_ret_ty = self.current_fn_ret_ty.replace(ret_ty.clone());
        let prev_var_scopes = std::mem::take(&mut self.var_scopes);
        let mut fn_scope = std::collections::HashMap::new();
        for p in &params {
            let kind = match &p.ty {
                Type::Vec(elem_ty) => LocalVarKind::Vec(Some((**elem_ty).clone())),
                _ => LocalVarKind::Other,
            };
            fn_scope.insert(p.name.clone(), kind);
        }
        self.var_scopes.push(fn_scope);
        let body_res = if is_extern && allow_default_body && self.peek().kind == TokenKind::LBrace {
            self.parse_block().map(|b| (false, b))
        } else if is_extern {
            if self.peek().kind == TokenKind::Semi {
                self.advance();
            }
            Some((true, Vec::new()))
        } else if allow_default_body {
            if self.peek().kind == TokenKind::LBrace {
                self.parse_block().map(|b| (false, b))
            } else {
                if self.peek().kind == TokenKind::Semi {
                    self.advance();
                }
                Some((true, Vec::new()))
            }
        } else {
            self.parse_block().map(|b| (false, b))
        };
        self.var_scopes = prev_var_scopes;
        self.current_fn_uses = prev_fn_uses;
        self.current_fn_ret_ty = prev_ret_ty;
        let (is_extern, body) = body_res?;

        if !routes.is_empty() && !type_params.is_empty() {
            self.err(
                span,
                "route attributes are not allowed on generic functions",
            );
        }
        Some(FnDecl {
            is_pub,
            is_extern,
            is_c_abi,
            is_variadic,
            is_no_heap,
            is_async,
            link,
            link_name,
            export_name,
            routes,
            name,
            type_params,
            type_param_bounds,
            required_trait_impls: Vec::new(),
            params,
            ret_ty,
            uses,
            pre,
            post,
            body,
            span,
        })
    }

    fn parse_block(&mut self) -> Option<Vec<Stmt>> {
        if !self.expect(TokenKind::LBrace, "'{'") {
            return None;
        }
        self.var_scopes.push(std::collections::HashMap::new());
        let mut stmts = Vec::new();
        while !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
            if let Some(stmt) = self.parse_stmt() {
                stmts.append(&mut self.pending_before);
                stmts.push(stmt);
                stmts.append(&mut self.pending_after);
            } else {
                self.pending_before.clear();
                self.pending_after.clear();
                self.advance();
            }
            if self.peek().kind == TokenKind::Semi {
                self.advance();
            }
        }
        self.var_scopes.pop();
        self.expect(TokenKind::RBrace, "'}'");
        Some(stmts)
    }

    fn parse_pattern(&mut self) -> Option<Pattern> {
        let first = self.parse_pattern_atom()?;
        if self.peek().kind != TokenKind::Pipe {
            return Some(first);
        }
        let mut pats = vec![first];
        while self.peek().kind == TokenKind::Pipe {
            self.advance();
            pats.push(self.parse_pattern_atom()?);
        }
        Some(Pattern::Or(pats))
    }

    fn parse_pattern_atom(&mut self) -> Option<Pattern> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Some => {
                self.advance();
                self.expect(TokenKind::LParen, "'(' after Some");
                let inner = self.parse_pattern()?;
                self.expect(TokenKind::RParen, "')'");
                Some(match inner {
                    Pattern::Wildcard => Pattern::OptSome(None),
                    Pattern::Bind(name) => Pattern::OptSome(Some(name)),
                    other => Pattern::OptSomeNested(Box::new(other)),
                })
            }
            TokenKind::None => {
                self.advance();
                Some(Pattern::OptNone)
            }
            TokenKind::Ok => {
                self.advance();
                self.expect(TokenKind::LParen, "'(' after Ok");
                let inner = self.parse_pattern()?;
                self.expect(TokenKind::RParen, "')'");
                Some(match inner {
                    Pattern::Wildcard => Pattern::ResOk(None),
                    Pattern::Bind(name) => Pattern::ResOk(Some(name)),
                    other => Pattern::ResOkNested(Box::new(other)),
                })
            }
            TokenKind::Err => {
                self.advance();
                self.expect(TokenKind::LParen, "'(' after Err");
                let inner = self.parse_pattern()?;
                self.expect(TokenKind::RParen, "')'");
                Some(match inner {
                    Pattern::Wildcard => Pattern::ResErr(None),
                    Pattern::Bind(name) => Pattern::ResErr(Some(name)),
                    other => Pattern::ResErrNested(Box::new(other)),
                })
            }
            TokenKind::Int(n) => {
                self.advance();
                Some(Pattern::Int(n))
            }
            TokenKind::Str(s) => {
                self.advance();
                Some(Pattern::Str(s))
            }
            TokenKind::Minus => {
                self.advance();
                let next = self.peek().clone();
                match next.kind {
                    TokenKind::Int(n) => {
                        self.advance();
                        Some(Pattern::Int(-n))
                    }
                    TokenKind::UInt(n) if n == (i64::MAX as u64) + 1 => {
                        self.advance();
                        Some(Pattern::Int(i64::MIN))
                    }
                    _ => {
                        self.err(
                            next.span,
                            "expected integer literal after '-' in match pattern",
                        );
                        None
                    }
                }
            }
            TokenKind::Ident(s) if s == "_" => {
                self.advance();
                Some(Pattern::Wildcard)
            }
            TokenKind::Ident(name) => {
                self.advance();
                // Struct destructuring pattern: Point { x, y } or Point { x: px, y: 0 }
                if self.peek().kind == TokenKind::LBrace {
                    self.advance();
                    let mut fields = Vec::new();
                    while !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
                        if self.peek().kind == TokenKind::DotDot {
                            self.advance();
                            if self.peek().kind == TokenKind::Comma {
                                self.advance();
                            }
                            break;
                        }
                        let (fname, _) = self.expect_ident("struct field name")?;
                        let fpat = if self.peek().kind == TokenKind::Colon {
                            self.advance();
                            self.parse_pattern()?
                        } else {
                            Pattern::Bind(fname.clone())
                        };
                        fields.push((fname, fpat));
                        if self.peek().kind == TokenKind::Comma {
                            self.advance();
                        } else {
                            break;
                        }
                    }
                    self.expect(TokenKind::RBrace, "'}'");
                    return Some(Pattern::Struct { name, fields });
                }
                // Enum variant pattern: Enum.Variant or Enum[T].Variant(pat)
                let type_args = if self.peek().kind == TokenKind::LBracket {
                    self.try_parse_type_args_before(&TokenKind::Dot)
                } else {
                    Vec::new()
                };
                if self.peek().kind == TokenKind::Dot || !type_args.is_empty() {
                    self.expect(TokenKind::Dot, "'.' in enum pattern");
                    let (variant, _) = self.expect_ident("variant name")?;
                    if self.peek().kind == TokenKind::LParen {
                        self.advance();
                        let inner = self.parse_pattern()?;
                        self.expect(TokenKind::RParen, "')'");
                        match inner {
                            Pattern::Wildcard => Some(Pattern::EnumVariant {
                                enum_name: name,
                                type_args,
                                variant,
                                binding: None,
                            }),
                            Pattern::Bind(b) => Some(Pattern::EnumVariant {
                                enum_name: name,
                                type_args,
                                variant,
                                binding: Some(b),
                            }),
                            other => Some(Pattern::EnumVariantNested {
                                enum_name: name,
                                type_args,
                                variant,
                                inner: Box::new(other),
                            }),
                        }
                    } else {
                        Some(Pattern::EnumVariant {
                            enum_name: name,
                            type_args,
                            variant,
                            binding: None,
                        })
                    }
                } else {
                    Some(Pattern::Bind(name))
                }
            }
            _ => {
                self.err(tok.span, "expected match pattern");
                None
            }
        }
    }

    #[allow(dead_code)]
    fn parse_pat_binding(&mut self) -> Option<String> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Ident(s) => {
                self.advance();
                if s == "_" { None } else { Some(s) }
            }
            _ => {
                self.err(tok.span, "expected pattern binding identifier or '_'");
                None
            }
        }
    }

    fn parse_expr_no_struct(&mut self) -> Option<Expr> {
        let prev = self.no_struct_lit;
        self.no_struct_lit = true;
        let res = self.parse_expr();
        self.no_struct_lit = prev;
        res
    }

    fn parse_expr_no_ternary_no_struct(&mut self) -> Option<Expr> {
        let prev_s = self.no_struct_lit;
        let prev_t = self.no_ternary;
        self.no_struct_lit = true;
        self.no_ternary = true;
        let res = self.parse_expr();
        self.no_struct_lit = prev_s;
        self.no_ternary = prev_t;
        res
    }

    /// Parses zero or more loop `invariant <expr>` clauses (comma-separated
    /// expressions within one clause are also accepted).
    fn parse_loop_invariants(&mut self) -> Option<Vec<Expr>> {
        let mut invs = Vec::new();
        while matches!(self.peek().kind, TokenKind::Ident(ref s) if s == "invariant") {
            self.advance();
            loop {
                invs.push(self.parse_expr_no_struct()?);
                if self.peek().kind == TokenKind::Comma {
                    self.advance();
                } else {
                    break;
                }
            }
        }
        Some(invs)
    }

    fn tuple_type_key(ty: &Type) -> String {
        match ty {
            Type::I64 => "i64".to_string(),
            Type::U8 => "u8".to_string(),
            Type::U32 => "u32".to_string(),
            Type::U64 => "u64".to_string(),
            Type::F64 => "f64".to_string(),
            Type::Bool => "bool".to_string(),
            Type::Str => "str".to_string(),
            Type::Unit => "unit".to_string(),
            Type::Vec(inner) => format!("vec_{}", Self::tuple_type_key(inner)),
            Type::Opt(inner) => format!("opt_{}", Self::tuple_type_key(inner)),
            Type::Map(k, v) => format!("map_{}_{}", Self::tuple_type_key(k), Self::tuple_type_key(v)),
            Type::Res(ok, err) => format!("res_{}_{}", Self::tuple_type_key(ok), Self::tuple_type_key(err)),
            Type::Named(n) => format!("n_{}", n.replace('.', "_")),
            other => format!("t_{}", other.display().replace(|c: char| !c.is_ascii_alphanumeric(), "_")),
        }
    }

    fn ensure_tuple_struct(&mut self, tys: &[Type], span: Span) -> String {
        let parts: Vec<String> = tys.iter().map(Self::tuple_type_key).collect();
        let name = format!("__nc_tup_{}_{}", tys.len(), parts.join("_"));
        if !self.synth_tuple_arities.contains_key(&name) {
            let fields = tys
                .iter()
                .enumerate()
                .map(|(i, t)| FieldDecl {
                    name: format!("_{}", i),
                    ty: t.clone(),
                    span,
                })
                .collect();
            self.synth_tuple_arities.insert(name.clone(), tys.len());
            self.synth_structs.push(StructDecl {
                is_pub: true,
                is_linear: false,
                is_repr_c: false,
                name: name.clone(),
                type_params: Vec::new(),
                type_param_bounds: Vec::new(),
                derives: Vec::new(),
                fields,
                span,
            });
        }
        name
    }

    fn parse_paren_or_tuple_expr(&mut self, target_tuple_name: Option<&str>) -> Option<Expr> {
        let lp_sp = self.peek().span;
        self.advance(); // consume '('
        let prev = self.no_struct_lit;
        let prev_as = self.no_as_cast;
        self.no_struct_lit = false;
        self.no_as_cast = false;
        let first = self.parse_expr();
        if self.peek().kind != TokenKind::Comma {
            self.no_struct_lit = prev;
            self.no_as_cast = prev_as;
            let expr = first?;
            self.expect(TokenKind::RParen, "')'");
            return Some(expr);
        }
        let mut elems = vec![first?];
        while self.peek().kind == TokenKind::Comma {
            self.advance();
            if self.peek().kind == TokenKind::RParen {
                break;
            }
            if let Some(e) = self.parse_expr() {
                elems.push(e);
            }
        }
        self.no_struct_lit = prev;
        self.no_as_cast = prev_as;
        self.expect(TokenKind::RParen, "')'");
        let Some(sname) = target_tuple_name else {
            self.err(
                lp_sp,
                "tuple literal requires a tuple return type, ': (T0, T1, ...)' annotation, or 'let (a, b) = ...'",
            );
            return None;
        };
        let expected_arity = self.synth_tuple_arities.get(sname).copied().unwrap_or(elems.len());
        if elems.len() != expected_arity {
            self.err(
                lp_sp,
                format!(
                    "tuple literal has {} element(s), expected {}",
                    elems.len(),
                    expected_arity
                ),
            );
            return None;
        }
        Some(Expr {
            kind: ExprKind::StructLit {
                name: sname.to_string(),
                type_args: Vec::new(),
                fields: elems
                    .into_iter()
                    .enumerate()
                    .map(|(i, e)| (format!("_{}", i), e))
                    .collect(),
            },
            span: lp_sp,
        })
    }

    fn next_synth_span(&mut self, base: Span) -> Span {
        self.synth_counter += 1;
        Span {
            file_id: base.file_id,
            line: base.line,
            col: 1_000_000 + self.synth_counter,
        }
    }

    fn infer_literal_type(expr: &Expr) -> Option<Type> {
        match &expr.kind {
            ExprKind::Int(_) => Some(Type::I64),
            ExprKind::UInt(_) => Some(Type::U64),
            ExprKind::Float(_) => Some(Type::F64),
            ExprKind::Bool(_) => Some(Type::Bool),
            ExprKind::Str(_) | ExprKind::FStr(_) => Some(Type::Str),
            ExprKind::Unary {
                op: UnaryOp::Neg,
                expr: inner,
            } => match &inner.kind {
                ExprKind::Int(_) => Some(Type::I64),
                ExprKind::Float(_) => Some(Type::F64),
                _ => None,
            },
            _ => None,
        }
    }

    fn literal_map_key_fingerprint(expr: &Expr) -> Option<String> {
        match &expr.kind {
            ExprKind::Str(s) => Some(format!("s:{s}")),
            ExprKind::Int(n) => Some(format!("i:{n}")),
            ExprKind::UInt(n) => Some(format!("u:{n}")),
            ExprKind::Bool(b) => Some(format!("b:{b}")),
            ExprKind::Unary {
                op: UnaryOp::Neg,
                expr: inner,
            } => match &inner.kind {
                ExprKind::Int(n) => Some(format!("i:{}", n.wrapping_neg())),
                _ => None,
            },
            _ => None,
        }
    }

    fn parse_let_map_lit(
        &mut self,
        mutable: bool,
        name: String,
        ty: Option<Type>,
        sp: Span,
    ) -> Option<Stmt> {
        let brace_sp = self.peek().span;
        self.advance(); // consume '{'
        let mut entries: Vec<(Expr, Expr, Span)> = Vec::new();
        let mut seen_keys = std::collections::HashSet::new();
        while !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
            let entry_sp = self.peek().span;
            let k = self.parse_expr()?;
            if !self.expect(TokenKind::Colon, "':' in map literal") {
                return None;
            }
            let v = self.parse_expr()?;
            if entries.is_empty() && self.peek().kind == TokenKind::For {
                self.advance(); // consume 'for'
                let (var, _) = self.expect_ident("loop variable")?;
                self.expect(TokenKind::In, "'in'");
                let raw_iter = self.parse_expr_no_ternary_no_struct()?;
                let iter = self.desugar_range_call(raw_iter);
                let cond = if self.peek().kind == TokenKind::If {
                    self.advance();
                    Some(self.parse_expr()?)
                } else {
                    None
                };
                if !self.expect(TokenKind::RBrace, "'}'") {
                    return None;
                }
                if matches!(
                    &iter.kind,
                    ExprKind::VecLit { elem_ty: None, elems } if elems.is_empty()
                ) {
                    self.err(
                        iter.span,
                        "cannot infer element type of empty vec literal '[]' in map comprehension; use 'vec[T]()' instead",
                    );
                    return None;
                }
                let (key_ty, val_ty) = match ty.as_ref() {
                    Some(Type::Map(kt, vt)) => ((**kt).clone(), (**vt).clone()),
                    Some(_) => {
                        self.err(brace_sp, "map comprehension requires type 'map[K, V]'");
                        return None;
                    }
                    None => {
                        let var_ty = self.infer_iter_elem_ty(&iter);
                        let inferred_k = Self::infer_comp_elem_type(&k, &var, var_ty.as_ref());
                        let inferred_v = Self::infer_comp_elem_type(&v, &var, var_ty.as_ref());
                        match (inferred_k, inferred_v) {
                            (Some(kt), Some(vt)) => (kt, vt),
                            _ => {
                                self.err(
                                    brace_sp,
                                    "cannot infer map comprehension types; add ': map[K, V]'",
                                );
                                return None;
                            }
                        }
                    }
                };
                let tmp = format!("__nc_dcomp_{}", self.synth_counter);
                self.synth_counter += 1;
                let map_init_sp = self.next_synth_span(brace_sp);
                let set_recv_sp = self.next_synth_span(entry_sp);
                let set_call_sp = self.next_synth_span(entry_sp);
                let tmp_ref_sp = self.next_synth_span(brace_sp);
                let map_ty = Type::Map(Box::new(key_ty.clone()), Box::new(val_ty.clone()));
                self.pending_before.push(Stmt::Let {
                    mutable: true,
                    name: tmp.clone(),
                    ty: Some(map_ty.clone()),
                    value: Expr {
                        kind: ExprKind::MapLit { key_ty, val_ty },
                        span: map_init_sp,
                    },
                    span: map_init_sp,
                });
                let set_stmt = Stmt::Expr {
                    expr: Expr {
                        kind: ExprKind::MethodCall {
                            receiver: Box::new(Expr {
                                kind: ExprKind::Ident(tmp.clone()),
                                span: set_recv_sp,
                            }),
                            method: "set".to_string(),
                            args: vec![k, v],
                        },
                        span: set_call_sp,
                    },
                    span: set_call_sp,
                };
                let loop_body = if let Some(cond_expr) = cond {
                    let cond_sp = cond_expr.span;
                    vec![Stmt::If {
                        cond: cond_expr,
                        then_body: vec![set_stmt],
                        else_body: Vec::new(),
                        span: cond_sp,
                    }]
                } else {
                    vec![set_stmt]
                };
                self.pending_before.push(Stmt::For {
                    var,
                    val_var: None,
                    iter,
                    invariants: Vec::new(),
                    body: loop_body,
                    span: brace_sp,
                });
                return Some(Stmt::Let {
                    mutable,
                    name,
                    ty: Some(map_ty),
                    value: Expr {
                        kind: ExprKind::Ident(tmp),
                        span: tmp_ref_sp,
                    },
                    span: sp,
                });
            }
            if let Some(fp) = Self::literal_map_key_fingerprint(&k) {
                if !seen_keys.insert(fp) {
                    self.err(k.span, "duplicate key in map literal");
                    return None;
                }
            }
            entries.push((k, v, entry_sp));
            if self.peek().kind == TokenKind::Comma {
                self.advance();
            } else {
                break;
            }
        }
        if !self.expect(TokenKind::RBrace, "'}'") {
            return None;
        }
        let (key_ty, val_ty) = match ty.as_ref() {
            Some(Type::Map(k, v)) => ((**k).clone(), (**v).clone()),
            Some(_) => {
                self.err(brace_sp, "map literal requires type 'map[K, V]'");
                return None;
            }
            None => {
                let Some((k0, v0, _)) = entries.first() else {
                    self.err(
                        brace_sp,
                        "cannot infer key and value types for empty map literal; add ': map[K, V]'",
                    );
                    return None;
                };
                let (Some(kt), Some(vt)) = (
                    Self::infer_literal_type(k0),
                    Self::infer_literal_type(v0),
                ) else {
                    self.err(
                        brace_sp,
                        "cannot infer map literal types from non-literal entry; add ': map[K, V]'",
                    );
                    return None;
                };
                (kt, vt)
            }
        };
        let map_lit = Expr {
            kind: ExprKind::MapLit { key_ty, val_ty },
            span: brace_sp,
        };
        if mutable || entries.is_empty() {
            for (k, v, entry_sp) in entries {
                let recv_sp = self.next_synth_span(entry_sp);
                let call_sp = self.next_synth_span(entry_sp);
                self.pending_after.push(Stmt::Expr {
                    expr: Expr {
                        kind: ExprKind::MethodCall {
                            receiver: Box::new(Expr {
                                kind: ExprKind::Ident(name.clone()),
                                span: recv_sp,
                            }),
                            method: "set".to_string(),
                            args: vec![k, v],
                        },
                        span: call_sp,
                    },
                    span: entry_sp,
                });
            }
            Some(Stmt::Let {
                mutable,
                name,
                ty,
                value: map_lit,
                span: sp,
            })
        } else {
            let tmp = format!("__nc_map_{}", self.synth_counter);
            self.synth_counter += 1;
            let tmp_ref_sp = self.next_synth_span(brace_sp);
            self.pending_before.push(Stmt::Let {
                mutable: true,
                name: tmp.clone(),
                ty: ty.clone(),
                value: map_lit,
                span: brace_sp,
            });
            for (k, v, entry_sp) in entries {
                let recv_sp = self.next_synth_span(entry_sp);
                let call_sp = self.next_synth_span(entry_sp);
                self.pending_before.push(Stmt::Expr {
                    expr: Expr {
                        kind: ExprKind::MethodCall {
                            receiver: Box::new(Expr {
                                kind: ExprKind::Ident(tmp.clone()),
                                span: recv_sp,
                            }),
                            method: "set".to_string(),
                            args: vec![k, v],
                        },
                        span: call_sp,
                    },
                    span: entry_sp,
                });
            }
            Some(Stmt::Let {
                mutable: false,
                name,
                ty,
                value: Expr {
                    kind: ExprKind::Ident(tmp),
                    span: tmp_ref_sp,
                },
                span: sp,
            })
        }
    }

    fn record_var_kind(&mut self, name: &str, kind: LocalVarKind) {
        if let Some(scope) = self.var_scopes.last_mut() {
            scope.insert(name.to_string(), kind);
        }
    }

    fn lookup_var_kind(&self, name: &str) -> Option<&LocalVarKind> {
        for scope in self.var_scopes.iter().rev() {
            if let Some(k) = scope.get(name) {
                return Some(k);
            }
        }
        None
    }

    fn is_vec_expr(&self, expr: &Expr) -> bool {
        match &expr.kind {
            ExprKind::VecLit { .. } => true,
            ExprKind::Ident(name) => {
                matches!(self.lookup_var_kind(name), Some(LocalVarKind::Vec(_)))
            }
            ExprKind::MethodCall {
                receiver, method, ..
            } if matches!(
                method.as_str(),
                "map" | "filter" | "slice" | "[..]" | "[:]"
            ) =>
            {
                self.is_vec_expr(receiver)
            }
            _ => false,
        }
    }

    fn infer_iter_elem_ty(&self, iter: &Expr) -> Option<Type> {
        match &iter.kind {
            ExprKind::Range { .. } => Some(Type::I64),
            ExprKind::VecLit {
                elem_ty: Some(et), ..
            } => Some(et.clone()),
            ExprKind::VecLit {
                elem_ty: None,
                elems,
            } if !elems.is_empty() => Self::infer_literal_type(&elems[0]),
            ExprKind::Ident(name) => match self.lookup_var_kind(name) {
                Some(LocalVarKind::Vec(Some(et))) => Some(et.clone()),
                _ => None,
            },
            _ => None,
        }
    }

    fn infer_comp_elem_type(expr: &Expr, var: &str, var_ty: Option<&Type>) -> Option<Type> {
        match &expr.kind {
            ExprKind::Int(_) => Some(Type::I64),
            ExprKind::UInt(_) => Some(Type::U64),
            ExprKind::Float(_) => Some(Type::F64),
            ExprKind::Bool(_) => Some(Type::Bool),
            ExprKind::Str(_) | ExprKind::FStr(_) => Some(Type::Str),
            ExprKind::Ident(n) if n == var => var_ty.cloned(),
            ExprKind::Unary {
                op: UnaryOp::Neg,
                expr: inner,
            } => Self::infer_comp_elem_type(inner, var, var_ty),
            ExprKind::Unary {
                op: UnaryOp::Not, ..
            } => Some(Type::Bool),
            ExprKind::Cast { target_ty, .. } => Some(target_ty.clone()),
            ExprKind::Binary { op, left, right } => match op {
                BinOp::Eq
                | BinOp::Ne
                | BinOp::Lt
                | BinOp::Le
                | BinOp::Gt
                | BinOp::Ge
                | BinOp::And
                | BinOp::Or => Some(Type::Bool),
                _ => {
                    let lt = Self::infer_comp_elem_type(left, var, var_ty)?;
                    let rt = Self::infer_comp_elem_type(right, var, var_ty)?;
                    if lt == rt {
                        Some(lt)
                    } else {
                        None
                    }
                }
            },
            ExprKind::If {
                then_expr,
                else_expr,
                ..
            } => {
                let tt = Self::infer_comp_elem_type(then_expr, var, var_ty)?;
                let et = Self::infer_comp_elem_type(else_expr, var, var_ty)?;
                if tt == et {
                    Some(tt)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// Attempts to desugar `let [mut] name[: vec[T]] = [expr for var in iter [if cond]]`
    /// directly into `Stmt::For` + `.push(...)` so it works identically on both C99 and WASM.
    /// Returns `Ok(Some(stmt))` if desugared, `Ok(None)` to fall back to regular `parse_expr`,
    /// or `Err(())` if a parse error was emitted.
    fn try_parse_let_comp_loop(
        &mut self,
        mutable: bool,
        name: &str,
        elem_ty: Option<Type>,
        ty: &Option<Type>,
        sp: Span,
    ) -> Result<Option<Stmt>, ()> {
        let saved_pos = self.pos;
        let saved_diags = self.diags.len();
        let lbr_sp = self.peek().span;
        self.advance(); // consume '['
        if matches!(self.peek().kind, TokenKind::RBracket | TokenKind::Eof) {
            self.pos = saved_pos;
            self.diags.truncate(saved_diags);
            return Ok(None);
        }
        let Some(first) = self.parse_expr() else {
            self.pos = saved_pos;
            self.diags.truncate(saved_diags);
            return Ok(None);
        };
        if self.peek().kind != TokenKind::For {
            self.pos = saved_pos;
            self.diags.truncate(saved_diags);
            return Ok(None);
        }
        self.advance(); // consume 'for'
        let Some((var, _)) = self.expect_ident("loop variable") else {
            return Err(());
        };
        if !self.expect(TokenKind::In, "'in'") {
            return Err(());
        }
        let Some(raw_iter) = self.parse_expr_no_ternary_no_struct() else {
            return Err(());
        };
        let iter = self.desugar_range_call(raw_iter);
        let cond = if self.peek().kind == TokenKind::If {
            self.advance();
            match self.parse_expr() {
                Some(c) => Some(c),
                None => return Err(()),
            }
        } else {
            None
        };
        if !self.expect(TokenKind::RBracket, "']'") {
            return Err(());
        }
        if ty.is_none()
            && matches!(self.peek().kind, TokenKind::Dot | TokenKind::LBracket)
        {
            self.pos = saved_pos;
            self.diags.truncate(saved_diags);
            return Ok(None);
        }
        if matches!(
            &iter.kind,
            ExprKind::VecLit { elem_ty: None, elems } if elems.is_empty()
        ) {
            self.err(
                iter.span,
                "cannot infer element type of empty vec literal '[]' in list comprehension; use 'vec[T]()' instead",
            );
            return Err(());
        }
        let resolved_elem_ty = elem_ty.or_else(|| {
            let var_ty = self.infer_iter_elem_ty(&iter);
            Self::infer_comp_elem_type(&first, &var, var_ty.as_ref())
        });
        let Some(et) = resolved_elem_ty else {
            self.pos = saved_pos;
            self.diags.truncate(saved_diags);
            return Ok(None);
        };
        let tmp = format!("__nc_comp_{}", self.synth_counter);
        self.synth_counter += 1;
        let vec_init_sp = self.next_synth_span(lbr_sp);
        let push_recv_sp = self.next_synth_span(lbr_sp);
        let push_call_sp = self.next_synth_span(lbr_sp);
        let tmp_ref_sp = self.next_synth_span(lbr_sp);
        let vec_ty = Type::Vec(Box::new(et.clone()));
        self.pending_before.push(Stmt::Let {
            mutable: true,
            name: tmp.clone(),
            ty: Some(vec_ty),
            value: Expr {
                kind: ExprKind::VecLit {
                    elem_ty: Some(et.clone()),
                    elems: Vec::new(),
                },
                span: vec_init_sp,
            },
            span: vec_init_sp,
        });
        let push_stmt = Stmt::Expr {
            expr: Expr {
                kind: ExprKind::MethodCall {
                    receiver: Box::new(Expr {
                        kind: ExprKind::Ident(tmp.clone()),
                        span: push_recv_sp,
                    }),
                    method: "push".to_string(),
                    args: vec![first],
                },
                span: push_call_sp,
            },
            span: push_call_sp,
        };
        let loop_body = if let Some(cond_expr) = cond {
            let cond_sp = cond_expr.span;
            vec![Stmt::If {
                cond: cond_expr,
                then_body: vec![push_stmt],
                else_body: Vec::new(),
                span: cond_sp,
            }]
        } else {
            vec![push_stmt]
        };
        self.pending_before.push(Stmt::For {
            var,
            val_var: None,
            iter,
            invariants: Vec::new(),
            body: loop_body,
            span: lbr_sp,
        });
        self.record_var_kind(name, LocalVarKind::Vec(Some(et)));
        Ok(Some(Stmt::Let {
            mutable,
            name: name.to_string(),
            ty: ty.clone(),
            value: Expr {
                kind: ExprKind::Ident(tmp),
                span: tmp_ref_sp,
            },
            span: sp,
        }))
    }

    fn desugar_range_call(&mut self, expr: Expr) -> Expr {
        if let ExprKind::Call { callee, mut args } = expr.kind {
            if callee == "range" && (args.len() == 1 || args.len() == 2) {
                let sp = expr.span;
                let (start, end) = if args.len() == 1 {
                    let end = args.remove(0);
                    (
                        Expr {
                            kind: ExprKind::Int(0),
                            span: self.next_synth_span(sp),
                        },
                        end,
                    )
                } else {
                    let start = args.remove(0);
                    let end = args.remove(0);
                    (start, end)
                };
                return Expr {
                    kind: ExprKind::Range {
                        start: Box::new(start),
                        end: Box::new(end),
                        inclusive: false,
                    },
                    span: sp,
                };
            }
            return Expr {
                kind: ExprKind::Call { callee, args },
                span: expr.span,
            };
        }
        expr
    }

    fn parse_stmt(&mut self) -> Option<Stmt> {
        let sp = self.peek().span;
        match self.peek().kind.clone() {
            TokenKind::Let => {
                self.advance();
                let mutable = if self.peek().kind == TokenKind::Mut {
                    self.advance();
                    true
                } else {
                    false
                };
                if self.peek().kind == TokenKind::LParen {
                    let lp_sp = self.peek().span;
                    self.advance();
                    let mut bindings: Vec<(bool, String, Span)> = Vec::new();
                    while !matches!(self.peek().kind, TokenKind::RParen | TokenKind::Eof) {
                        let b_mut = if self.peek().kind == TokenKind::Mut {
                            self.advance();
                            true
                        } else {
                            mutable
                        };
                        let (bname, bsp) = self.expect_ident("tuple binding variable")?;
                        bindings.push((b_mut, bname, bsp));
                        if self.peek().kind == TokenKind::Comma {
                            self.advance();
                        } else {
                            break;
                        }
                    }
                    self.expect(TokenKind::RParen, "')'");
                    if bindings.len() < 2 {
                        self.err(lp_sp, "tuple destructuring requires at least 2 bindings");
                        return None;
                    }
                    self.expect(TokenKind::Eq, "'='");
                    // Direct tuple-literal destructuring (supports swap: let (x, y) = (y, x))
                    if self.peek().kind == TokenKind::LParen {
                        let rhs_lp_sp = self.peek().span;
                        self.advance();
                        let first = self.parse_expr()?;
                        if self.peek().kind == TokenKind::Comma {
                            let mut elems = vec![first];
                            while self.peek().kind == TokenKind::Comma {
                                self.advance();
                                if self.peek().kind == TokenKind::RParen {
                                    break;
                                }
                                if let Some(e) = self.parse_expr() {
                                    elems.push(e);
                                }
                            }
                            self.expect(TokenKind::RParen, "')'");
                            if elems.len() != bindings.len() {
                                self.err(
                                    rhs_lp_sp,
                                    format!(
                                        "tuple destructuring has {} binding(s), got {} value(s)",
                                        bindings.len(),
                                        elems.len()
                                    ),
                                );
                                return None;
                            }
                            let mut tmps = Vec::with_capacity(elems.len());
                            for e in elems {
                                let tname = format!("__nc_te_{}", self.synth_counter);
                                self.synth_counter += 1;
                                let tsp = self.next_synth_span(rhs_lp_sp);
                                self.pending_before.push(Stmt::Let {
                                    mutable: false,
                                    name: tname.clone(),
                                    ty: None,
                                    value: e,
                                    span: tsp,
                                });
                                tmps.push(tname);
                            }
                            let mut out_lets = Vec::new();
                            for ((b_mut, bname, bsp), tname) in bindings.into_iter().zip(tmps) {
                                if bname == "_" {
                                    continue;
                                }
                                let ref_sp = self.next_synth_span(bsp);
                                out_lets.push(Stmt::Let {
                                    mutable: b_mut,
                                    name: bname,
                                    ty: None,
                                    value: Expr {
                                        kind: ExprKind::Ident(tname),
                                        span: ref_sp,
                                    },
                                    span: bsp,
                                });
                            }
                            if out_lets.is_empty() {
                                return Some(Stmt::Scope {
                                    body: Vec::new(),
                                    span: sp,
                                });
                            }
                            let first_let = out_lets.remove(0);
                            self.pending_after.extend(out_lets);
                            return Some(first_let);
                        }
                        self.expect(TokenKind::RParen, "')'");
                        let is_vec = self.is_vec_expr(&first);
                        let tmp = format!("__nc_td_{}", self.synth_counter);
                        self.synth_counter += 1;
                        let tmp_sp = self.next_synth_span(lp_sp);
                        let mut out_lets = Vec::new();
                        for (i, (b_mut, bname, bsp)) in bindings.into_iter().enumerate() {
                            if bname == "_" {
                                continue;
                            }
                            self.record_var_kind(&bname, LocalVarKind::Other);
                            let recv_sp = self.next_synth_span(bsp);
                            let access_sp = self.next_synth_span(bsp);
                            let value = if is_vec {
                                let idx_sp = self.next_synth_span(bsp);
                                Expr {
                                    kind: ExprKind::Index {
                                        object: Box::new(Expr {
                                            kind: ExprKind::Ident(tmp.clone()),
                                            span: recv_sp,
                                        }),
                                        index: Box::new(Expr {
                                            kind: ExprKind::Int(i as i64),
                                            span: idx_sp,
                                        }),
                                    },
                                    span: access_sp,
                                }
                            } else {
                                Expr {
                                    kind: ExprKind::FieldAccess {
                                        object: Box::new(Expr {
                                            kind: ExprKind::Ident(tmp.clone()),
                                            span: recv_sp,
                                        }),
                                        field: format!("_{}", i),
                                    },
                                    span: access_sp,
                                }
                            };
                            out_lets.push(Stmt::Let {
                                mutable: b_mut,
                                name: bname,
                                ty: None,
                                value,
                                span: bsp,
                            });
                        }
                        self.pending_after.extend(out_lets);
                        return Some(Stmt::Let {
                            mutable: false,
                            name: tmp,
                            ty: None,
                            value: first,
                            span: tmp_sp,
                        });
                    }
                    let rhs = self.parse_expr()?;
                    let is_vec = self.is_vec_expr(&rhs);
                    let tmp = format!("__nc_td_{}", self.synth_counter);
                    self.synth_counter += 1;
                    let tmp_sp = self.next_synth_span(lp_sp);
                    let mut out_lets = Vec::new();
                    for (i, (b_mut, bname, bsp)) in bindings.into_iter().enumerate() {
                        if bname == "_" {
                            continue;
                        }
                        self.record_var_kind(&bname, LocalVarKind::Other);
                        let recv_sp = self.next_synth_span(bsp);
                        let access_sp = self.next_synth_span(bsp);
                        let value = if is_vec {
                            let idx_sp = self.next_synth_span(bsp);
                            Expr {
                                kind: ExprKind::Index {
                                    object: Box::new(Expr {
                                        kind: ExprKind::Ident(tmp.clone()),
                                        span: recv_sp,
                                    }),
                                    index: Box::new(Expr {
                                        kind: ExprKind::Int(i as i64),
                                        span: idx_sp,
                                    }),
                                },
                                span: access_sp,
                            }
                        } else {
                            Expr {
                                kind: ExprKind::FieldAccess {
                                    object: Box::new(Expr {
                                        kind: ExprKind::Ident(tmp.clone()),
                                        span: recv_sp,
                                    }),
                                    field: format!("_{}", i),
                                },
                                span: access_sp,
                            }
                        };
                        out_lets.push(Stmt::Let {
                            mutable: b_mut,
                            name: bname,
                            ty: None,
                            value,
                            span: bsp,
                        });
                    }
                    self.pending_after.extend(out_lets);
                    return Some(Stmt::Let {
                        mutable: false,
                        name: tmp,
                        ty: None,
                        value: rhs,
                        span: tmp_sp,
                    });
                }
                if self.peek().kind == TokenKind::LBracket {
                    let lb_sp = self.peek().span;
                    self.advance();
                    let mut bindings: Vec<(bool, String, Span)> = Vec::new();
                    while !matches!(self.peek().kind, TokenKind::RBracket | TokenKind::Eof) {
                        let b_mut = if self.peek().kind == TokenKind::Mut {
                            self.advance();
                            true
                        } else {
                            mutable
                        };
                        let (bname, bsp) = self.expect_ident("sequence binding variable")?;
                        bindings.push((b_mut, bname, bsp));
                        if self.peek().kind == TokenKind::Comma {
                            self.advance();
                        } else {
                            break;
                        }
                    }
                    self.expect(TokenKind::RBracket, "']'");
                    if bindings.is_empty() {
                        self.err(lb_sp, "sequence destructuring requires at least 1 binding");
                        return None;
                    }
                    self.expect(TokenKind::Eq, "'='");
                    let rhs = self.parse_expr()?;
                    let tmp = format!("__nc_unpack_{}", self.synth_counter);
                    self.synth_counter += 1;
                    let tmp_sp = self.next_synth_span(lb_sp);
                    let mut out_lets = Vec::new();
                    for (i, (b_mut, bname, bsp)) in bindings.into_iter().enumerate() {
                        if bname == "_" {
                            continue;
                        }
                        self.record_var_kind(&bname, LocalVarKind::Other);
                        let recv_sp = self.next_synth_span(bsp);
                        let idx_sp = self.next_synth_span(bsp);
                        let access_sp = self.next_synth_span(bsp);
                        out_lets.push(Stmt::Let {
                            mutable: b_mut,
                            name: bname,
                            ty: None,
                            value: Expr {
                                kind: ExprKind::Index {
                                    object: Box::new(Expr {
                                        kind: ExprKind::Ident(tmp.clone()),
                                        span: recv_sp,
                                    }),
                                    index: Box::new(Expr {
                                        kind: ExprKind::Int(i as i64),
                                        span: idx_sp,
                                    }),
                                },
                                span: access_sp,
                            },
                            span: bsp,
                        });
                    }
                    self.pending_after.extend(out_lets);
                    return Some(Stmt::Let {
                        mutable: false,
                        name: tmp,
                        ty: None,
                        value: rhs,
                        span: tmp_sp,
                    });
                }
                let (name, _) = self.expect_ident("variable name")?;
                let ty = if self.peek().kind == TokenKind::Colon {
                    self.advance();
                    self.parse_type()
                } else {
                    None
                };
                self.expect(TokenKind::Eq, "'='");
                if self.peek().kind == TokenKind::LBrace {
                    self.record_var_kind(&name, LocalVarKind::Other);
                    return self.parse_let_map_lit(mutable, name, ty, sp);
                }
                if self.peek().kind == TokenKind::LBracket {
                    let elem_ty = match &ty {
                        Some(Type::Vec(et)) => Some((**et).clone()),
                        _ => None,
                    };
                    if elem_ty.is_some() || ty.is_none() {
                        match self.try_parse_let_comp_loop(mutable, &name, elem_ty, &ty, sp) {
                            Ok(Some(stmt)) => return Some(stmt),
                            Ok(None) => {}
                            Err(()) => return None,
                        }
                    }
                }
                if self.peek().kind == TokenKind::LParen {
                    if let Some(Type::Named(ref sname)) = ty {
                        if self.synth_tuple_arities.contains_key(sname) {
                            let sname_owned = sname.clone();
                            let value = self.parse_paren_or_tuple_expr(Some(&sname_owned))?;
                            self.record_var_kind(&name, LocalVarKind::Other);
                            return Some(Stmt::Let {
                                mutable,
                                name,
                                ty,
                                value,
                                span: sp,
                            });
                        }
                    }
                }
                let value = self.parse_expr()?;
                let var_kind = match &ty {
                    Some(Type::Vec(et)) => LocalVarKind::Vec(Some((**et).clone())),
                    Some(_) => LocalVarKind::Other,
                    None => match &value.kind {
                        ExprKind::VecLit { elem_ty, elems } => LocalVarKind::Vec(
                            elem_ty
                                .clone()
                                .or_else(|| elems.first().and_then(Self::infer_literal_type)),
                        ),
                        _ if self.is_vec_expr(&value) => LocalVarKind::Vec(None),
                        _ => LocalVarKind::Other,
                    },
                };
                self.record_var_kind(&name, var_kind);
                Some(Stmt::Let {
                    mutable,
                    name,
                    ty,
                    value,
                    span: sp,
                })
            }
            TokenKind::If => {
                self.parse_if_stmt_body(sp)
            }
            TokenKind::While => {
                self.advance();
                let cond = self.parse_expr_no_struct()?;
                let invariants = self.parse_loop_invariants()?;
                let body = self.parse_block().unwrap_or_default();
                Some(Stmt::While {
                    cond,
                    invariants,
                    body,
                    span: sp,
                })
            }
            TokenKind::For => {
                self.advance();
                let (var, val_var) = if self.peek().kind == TokenKind::LParen {
                    self.advance();
                    let (k, _) = self.expect_ident("key variable")?;
                    self.expect(TokenKind::Comma, "',' in 'for (k, v) in ...'");
                    let (v, _) = self.expect_ident("value variable")?;
                    self.expect(TokenKind::RParen, "')' after tuple pattern");
                    (k, Some(v))
                } else {
                    let (k, _) = self.expect_ident("loop variable")?;
                    if self.peek().kind == TokenKind::Comma {
                        self.advance();
                        let (v, _) = self.expect_ident("second loop variable")?;
                        (k, Some(v))
                    } else {
                        (k, None)
                    }
                };
                self.expect(TokenKind::In, "'in'");
                let raw_iter = self.parse_expr_no_struct()?;
                let iter = self.desugar_range_call(raw_iter);
                let iter = if val_var.is_some() {
                    match iter.kind {
                        ExprKind::MethodCall { receiver, ref method, ref args }
                            if method == "items" && args.is_empty() =>
                        {
                            *receiver
                        }
                        _ => iter,
                    }
                } else {
                    iter
                };
                let invariants = self.parse_loop_invariants()?;
                let body = self.parse_block().unwrap_or_default();

                // Desugar `for i, x in enumerate(seq[, start])`
                if let Some(elem_var) = val_var.clone() {
                    if let ExprKind::Call { ref callee, ref args } = iter.kind {
                        if callee == "enumerate" && (args.len() == 1 || args.len() == 2) {
                            let seq_expr = args[0].clone();
                            let start_expr = args.get(1).cloned();
                            let tmp_seq = format!("__nc_enum_{}", self.next_synth_span(sp).col);
                            let seq_sp = self.next_synth_span(sp);
                            self.pending_before.push(Stmt::Let {
                                mutable: false,
                                name: tmp_seq.clone(),
                                ty: None,
                                value: seq_expr,
                                span: seq_sp,
                            });
                            let idx_var = if start_expr.is_some() {
                                format!("__nc_enum_i_{}", self.next_synth_span(sp).col)
                            } else {
                                var.clone()
                            };
                            let mut new_body = Vec::with_capacity(body.len() + 2);
                            if let Some(st) = start_expr {
                                let i_sp = self.next_synth_span(sp);
                                new_body.push(Stmt::Let {
                                    mutable: false,
                                    name: var.clone(),
                                    ty: None,
                                    value: Expr {
                                        kind: ExprKind::Binary {
                                            op: BinOp::Add,
                                            left: Box::new(st),
                                            right: Box::new(Expr {
                                                kind: ExprKind::Ident(idx_var.clone()),
                                                span: self.next_synth_span(sp),
                                            }),
                                        },
                                        span: i_sp,
                                    },
                                    span: i_sp,
                                });
                            }
                            let elem_sp = self.next_synth_span(sp);
                            new_body.push(Stmt::Let {
                                mutable: false,
                                name: elem_var,
                                ty: None,
                                value: Expr {
                                    kind: ExprKind::Index {
                                        object: Box::new(Expr {
                                            kind: ExprKind::Ident(tmp_seq.clone()),
                                            span: self.next_synth_span(sp),
                                        }),
                                        index: Box::new(Expr {
                                            kind: ExprKind::Ident(idx_var.clone()),
                                            span: self.next_synth_span(sp),
                                        }),
                                    },
                                    span: elem_sp,
                                },
                                span: elem_sp,
                            });
                            new_body.extend(body);
                            let len_call = Expr {
                                kind: ExprKind::MethodCall {
                                    receiver: Box::new(Expr {
                                        kind: ExprKind::Ident(tmp_seq),
                                        span: self.next_synth_span(sp),
                                    }),
                                    method: "len".to_string(),
                                    args: vec![],
                                },
                                span: self.next_synth_span(sp),
                            };
                            let range_iter = Expr {
                                kind: ExprKind::Range {
                                    start: Box::new(Expr {
                                        kind: ExprKind::Int(0),
                                        span: self.next_synth_span(sp),
                                    }),
                                    end: Box::new(len_call),
                                    inclusive: false,
                                },
                                span: iter.span,
                            };
                            return Some(Stmt::For {
                                var: idx_var,
                                val_var: None,
                                iter: range_iter,
                                invariants,
                                body: new_body,
                                span: sp,
                            });
                        }
                        if callee == "zip" && args.len() == 2 {
                            let a_expr = args[0].clone();
                            let b_expr = args[1].clone();
                            let sid = self.next_synth_span(sp).col;
                            let tmp_a = format!("__nc_zip_a_{}", sid);
                            let tmp_b = format!("__nc_zip_b_{}", sid);
                            let tmp_n = format!("__nc_zip_n_{}", sid);
                            let idx_var = format!("__nc_zip_i_{}", sid);
                            let sp_a = self.next_synth_span(sp);
                            let sp_b = self.next_synth_span(sp);
                            let sp_n = self.next_synth_span(sp);
                            self.pending_before.push(Stmt::Let {
                                mutable: false,
                                name: tmp_a.clone(),
                                ty: None,
                                value: a_expr,
                                span: sp_a,
                            });
                            self.pending_before.push(Stmt::Let {
                                mutable: false,
                                name: tmp_b.clone(),
                                ty: None,
                                value: b_expr,
                                span: sp_b,
                            });
                            let len_a = Expr {
                                kind: ExprKind::MethodCall {
                                    receiver: Box::new(Expr {
                                        kind: ExprKind::Ident(tmp_a.clone()),
                                        span: self.next_synth_span(sp),
                                    }),
                                    method: "len".to_string(),
                                    args: vec![],
                                },
                                span: self.next_synth_span(sp),
                            };
                            let len_b = Expr {
                                kind: ExprKind::MethodCall {
                                    receiver: Box::new(Expr {
                                        kind: ExprKind::Ident(tmp_b.clone()),
                                        span: self.next_synth_span(sp),
                                    }),
                                    method: "len".to_string(),
                                    args: vec![],
                                },
                                span: self.next_synth_span(sp),
                            };
                            let min_len = Expr {
                                kind: ExprKind::If {
                                    cond: Box::new(Expr {
                                        kind: ExprKind::Binary {
                                            op: BinOp::Lt,
                                            left: Box::new(len_a.clone()),
                                            right: Box::new(len_b.clone()),
                                        },
                                        span: self.next_synth_span(sp),
                                    }),
                                    then_expr: Box::new(Expr {
                                        kind: ExprKind::MethodCall {
                                            receiver: Box::new(Expr {
                                                kind: ExprKind::Ident(tmp_a.clone()),
                                                span: self.next_synth_span(sp),
                                            }),
                                            method: "len".to_string(),
                                            args: vec![],
                                        },
                                        span: self.next_synth_span(sp),
                                    }),
                                    else_expr: Box::new(Expr {
                                        kind: ExprKind::MethodCall {
                                            receiver: Box::new(Expr {
                                                kind: ExprKind::Ident(tmp_b.clone()),
                                                span: self.next_synth_span(sp),
                                            }),
                                            method: "len".to_string(),
                                            args: vec![],
                                        },
                                        span: self.next_synth_span(sp),
                                    }),
                                },
                                span: sp_n,
                            };
                            self.pending_before.push(Stmt::Let {
                                mutable: false,
                                name: tmp_n.clone(),
                                ty: None,
                                value: min_len,
                                span: sp_n,
                            });
                            let mut new_body = Vec::with_capacity(body.len() + 2);
                            let sp_ea = self.next_synth_span(sp);
                            new_body.push(Stmt::Let {
                                mutable: false,
                                name: var,
                                ty: None,
                                value: Expr {
                                    kind: ExprKind::Index {
                                        object: Box::new(Expr {
                                            kind: ExprKind::Ident(tmp_a),
                                            span: self.next_synth_span(sp),
                                        }),
                                        index: Box::new(Expr {
                                            kind: ExprKind::Ident(idx_var.clone()),
                                            span: self.next_synth_span(sp),
                                        }),
                                    },
                                    span: sp_ea,
                                },
                                span: sp_ea,
                            });
                            let sp_eb = self.next_synth_span(sp);
                            new_body.push(Stmt::Let {
                                mutable: false,
                                name: elem_var,
                                ty: None,
                                value: Expr {
                                    kind: ExprKind::Index {
                                        object: Box::new(Expr {
                                            kind: ExprKind::Ident(tmp_b),
                                            span: self.next_synth_span(sp),
                                        }),
                                        index: Box::new(Expr {
                                            kind: ExprKind::Ident(idx_var.clone()),
                                            span: self.next_synth_span(sp),
                                        }),
                                    },
                                    span: sp_eb,
                                },
                                span: sp_eb,
                            });
                            new_body.extend(body);
                            let range_iter = Expr {
                                kind: ExprKind::Range {
                                    start: Box::new(Expr {
                                        kind: ExprKind::Int(0),
                                        span: self.next_synth_span(sp),
                                    }),
                                    end: Box::new(Expr {
                                        kind: ExprKind::Ident(tmp_n),
                                        span: self.next_synth_span(sp),
                                    }),
                                    inclusive: false,
                                },
                                span: iter.span,
                            };
                            return Some(Stmt::For {
                                var: idx_var,
                                val_var: None,
                                iter: range_iter,
                                invariants,
                                body: new_body,
                                span: sp,
                            });
                        }
                    }
                }

                Some(Stmt::For {
                    var,
                    val_var,
                    iter,
                    invariants,
                    body,
                    span: sp,
                })
            }
            TokenKind::Match => {
                self.advance();
                let scrutinee = self.parse_expr_no_struct()?;
                self.expect(TokenKind::LBrace, "'{'");
                let mut arms = Vec::new();
                while !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
                    let arm_sp = self.peek().span;
                    let pat = self.parse_pattern()?;
                    let guard = if self.peek().kind == TokenKind::If {
                        self.advance();
                        Some(self.parse_expr_no_struct()?)
                    } else {
                        None
                    };
                    self.expect(TokenKind::FatArrow, "'=>'");
                    let body = if self.peek().kind == TokenKind::LBrace {
                        self.parse_block().unwrap_or_default()
                    } else if let Some(s) = self.parse_stmt() {
                        vec![s]
                    } else {
                        Vec::new()
                    };
                    if self.peek().kind == TokenKind::Comma {
                        self.advance();
                    }
                    arms.push(MatchArm {
                        pattern: pat,
                        guard,
                        body,
                        span: arm_sp,
                    });
                }
                self.expect(TokenKind::RBrace, "'}'");
                Some(Stmt::Match {
                    scrutinee,
                    arms,
                    span: sp,
                })
            }
            TokenKind::Scope => {
                self.advance();
                let body = self.parse_block().unwrap_or_default();
                Some(Stmt::Scope { body, span: sp })
            }
            TokenKind::Ident(ref s)
                if s == "defer"
                    && !matches!(
                        self.peek_next().kind,
                        TokenKind::Eq
                            | TokenKind::Colon
                            | TokenKind::Comma
                            | TokenKind::Dot
                            | TokenKind::LParen
                            | TokenKind::RParen
                            | TokenKind::RBrace
                            | TokenKind::LBracket
                            | TokenKind::RBracket
                            | TokenKind::Semi
                            | TokenKind::Eof
                    )
                    && compound_op(&self.peek_next().kind).is_none() =>
            {
                self.advance();
                let body = Box::new(self.parse_stmt()?);
                Some(Stmt::Defer { body, span: sp })
            }
            TokenKind::Ident(ref s)
                if s == "with"
                    && !matches!(
                        self.peek_next().kind,
                        TokenKind::Eq
                            | TokenKind::Colon
                            | TokenKind::Comma
                            | TokenKind::Dot
                            | TokenKind::LParen
                            | TokenKind::RParen
                            | TokenKind::RBrace
                            | TokenKind::LBracket
                            | TokenKind::RBracket
                            | TokenKind::Semi
                            | TokenKind::Eof
                    )
                    && compound_op(&self.peek_next().kind).is_none() =>
            {
                self.advance();
                let mut bindings: Vec<(bool, String, Span, Expr)> = Vec::new();
                loop {
                    let prev_no_as = self.no_as_cast;
                    self.no_as_cast = true;
                    let expr = self.parse_expr_no_struct();
                    self.no_as_cast = prev_no_as;
                    let expr = expr?;
                    if !matches!(&self.peek().kind, TokenKind::Ident(k) if k == "as") {
                        self.err(self.peek().span, "expected 'as' in 'with <expr> as <name> { ... }'");
                        return None;
                    }
                    self.advance();
                    let mutable = if self.peek().kind == TokenKind::Mut {
                        self.advance();
                        true
                    } else {
                        false
                    };
                    let (name, name_sp) = self.expect_ident("context variable name")?;
                    bindings.push((mutable, name, name_sp, expr));
                    if self.peek().kind == TokenKind::Comma {
                        self.advance();
                    } else {
                        break;
                    }
                }
                if self.peek().kind != TokenKind::LBrace {
                    self.err(self.peek().span, "expected '{' after 'with' binding");
                    return None;
                }
                let mut inner_body = self.parse_block().unwrap_or_default();
                for (mutable, name, name_sp, expr) in bindings.into_iter().rev() {
                    let let_stmt = Stmt::Let {
                        mutable,
                        name: name.clone(),
                        ty: None,
                        value: expr,
                        span: name_sp,
                    };
                    let defer_close = Stmt::Defer {
                        body: Box::new(Stmt::Expr {
                            expr: Expr {
                                kind: ExprKind::MethodCall {
                                    receiver: Box::new(Expr {
                                        kind: ExprKind::Ident(name),
                                        span: name_sp,
                                    }),
                                    method: "close".to_string(),
                                    args: Vec::new(),
                                },
                                span: name_sp,
                            },
                            span: name_sp,
                        }),
                        span: name_sp,
                    };
                    let mut scope_stmts = Vec::with_capacity(inner_body.len() + 2);
                    scope_stmts.push(let_stmt);
                    scope_stmts.push(defer_close);
                    scope_stmts.extend(inner_body);
                    inner_body = vec![Stmt::Scope {
                        body: scope_stmts,
                        span: sp,
                    }];
                }
                inner_body.into_iter().next()
            }
            TokenKind::Ident(ref s) if s == "mock" && self.looks_like_mock_stmt() => {
                self.advance();
                let capability = if self.peek().kind != TokenKind::LBrace {
                    self.parse_capability()
                } else {
                    None
                };
                self.expect(TokenKind::LBrace, "'{'");
                let mut handlers = Vec::new();
                while !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
                    let h_sp = self.peek().span;
                    let (op_name, _) = self.expect_ident("mock operation name")?;
                    self.expect(TokenKind::Colon, "':'");
                    let handler = self.parse_expr()?;
                    handlers.push(MockHandler {
                        op_name,
                        handler,
                        span: h_sp,
                    });
                    if self.peek().kind == TokenKind::Comma {
                        self.advance();
                    } else {
                        break;
                    }
                }
                self.expect(TokenKind::RBrace, "'}'");
                let body = self.parse_block().unwrap_or_default();
                Some(Stmt::Mock {
                    capability,
                    handlers,
                    body,
                    span: sp,
                })
            }
            TokenKind::Ident(ref s)
                if s == "provide"
                    && matches!(
                        self.tokens.get(self.pos + 1).map(|t| &t.kind),
                        Some(TokenKind::LBrace)
                    ) =>
            {
                self.advance(); // consume 'provide'
                self.expect(TokenKind::LBrace, "'{'");
                let mut providers = Vec::new();
                while !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
                    let (pname, _) = self.expect_ident("provider name (e.g. MemFs, FakeClock, MemEnv)")?;
                    providers.push(pname);
                    if self.peek().kind == TokenKind::Comma {
                        self.advance();
                    } else {
                        break;
                    }
                }
                self.expect(TokenKind::RBrace, "'}'");
                let body = self.parse_block().unwrap_or_default();
                let capability = if providers.is_empty() {
                    None
                } else {
                    Some(providers.join(","))
                };
                Some(Stmt::Mock {
                    capability,
                    handlers: Vec::new(),
                    body,
                    span: sp,
                })
            }
            TokenKind::Spawn => {
                self.advance();
                let (callee, _) = self.expect_ident("function name after 'spawn'")?;
                self.expect(TokenKind::LParen, "'(' after spawn callee");
                let args = self.parse_arg_list();
                Some(Stmt::Spawn {
                    callee,
                    args,
                    span: sp,
                })
            }
            TokenKind::Return => {
                self.advance();
                let value = if matches!(
                    self.peek().kind,
                    TokenKind::RBrace | TokenKind::Semi | TokenKind::Comma | TokenKind::Eof
                ) {
                    None
                } else if self.peek().kind == TokenKind::LParen {
                    let target = match &self.current_fn_ret_ty {
                        Some(Type::Named(sname)) if self.synth_tuple_arities.contains_key(sname) => {
                            Some(sname.clone())
                        }
                        _ => None,
                    };
                    if let Some(sname) = target {
                        self.parse_paren_or_tuple_expr(Some(&sname))
                    } else {
                        self.parse_expr()
                    }
                } else {
                    self.parse_expr()
                };
                Some(Stmt::Return { value, span: sp })
            }
            TokenKind::Continue => {
                self.advance();
                Some(Stmt::Continue { span: sp })
            }
            TokenKind::Break => {
                self.advance();
                Some(Stmt::Break { span: sp })
            }
            TokenKind::Ident(name)
                if self.peek_next().kind == TokenKind::Eq
                    || compound_op(&self.peek_next().kind).is_some() =>
            {
                self.advance();
                let op_tok = self.advance().clone();
                let op = compound_op(&op_tok.kind);
                let mut value = self.parse_expr()?;
                if let Some(op) = op {
                    let place = Expr {
                        kind: ExprKind::Ident(name.clone()),
                        span: sp,
                    };
                    value = compound_value(op, place, value, op_tok.span);
                }
                Some(Stmt::Assign {
                    name,
                    value,
                    op,
                    span: sp,
                })
            }
            TokenKind::Ident(object) if self.looks_like_field_assign() => {
                self.advance();
                let mut fields = Vec::new();
                let mut place = Expr {
                    kind: ExprKind::Ident(object.clone()),
                    span: sp,
                };
                while self.peek().kind == TokenKind::Dot {
                    let dot = self.advance().span;
                    let (field, _) = self.expect_ident("field name after '.'")?;
                    place = Expr {
                        kind: ExprKind::FieldAccess {
                            object: Box::new(place),
                            field: field.clone(),
                        },
                        span: dot,
                    };
                    fields.push(field);
                }
                let op_tok = self.peek().clone();
                let op = compound_op(&op_tok.kind);
                if op.is_some() {
                    self.advance();
                } else if !self.expect(TokenKind::Eq, "'=' after field path") {
                    return None;
                }
                let mut value = self.parse_expr()?;
                if let Some(op) = op {
                    value = compound_value(op, place, value, op_tok.span);
                }
                Some(Stmt::FieldAssign {
                    object,
                    fields,
                    value,
                    op,
                    span: sp,
                })
            }
            _ => {
                let expr = self.parse_expr()?;
                if self.peek().kind == TokenKind::Eq && is_index_place(&expr) {
                    self.advance();
                    let value = self.parse_expr()?;
                    return Some(Stmt::IndexAssign {
                        target: expr,
                        value,
                        op: None,
                        span: sp,
                    });
                }
                if let Some(op) = compound_op(&self.peek().kind) {
                    let op_span = self.advance().span;
                    let rhs = self.parse_expr()?;
                    if !is_index_place(&expr) {
                        self.err(
                            op_span,
                            "compound assignment needs a variable, field or element on the left",
                        );
                        return Some(Stmt::Expr { expr, span: sp });
                    }
                    let value = compound_value(op, expr.clone(), rhs, op_span);
                    return Some(Stmt::IndexAssign {
                        target: expr,
                        value,
                        op: Some(op),
                        span: sp,
                    });
                }
                Some(Stmt::Expr { expr, span: sp })
            }
        }
    }

    fn looks_like_mock_stmt(&self) -> bool {
        if self.peek_at(1).kind == TokenKind::LBrace {
            return true;
        }
        if matches!(self.peek_at(1).kind, TokenKind::Ident(_)) {
            let mut idx = 2;
            if self.peek_at(idx).kind == TokenKind::Dot
                && matches!(self.peek_at(idx + 1).kind, TokenKind::Ident(_))
            {
                idx += 2;
            }
            if self.peek_at(idx).kind == TokenKind::LParen
                && matches!(self.peek_at(idx + 1).kind, TokenKind::Str(_))
                && self.peek_at(idx + 2).kind == TokenKind::RParen
            {
                idx += 3;
            }
            return self.peek_at(idx).kind == TokenKind::LBrace;
        }
        false
    }

    fn looks_like_field_assign(&self) -> bool {
        let mut i = 1;
        let mut saw_field = false;
        while self.peek_at(i).kind == TokenKind::Dot {
            if !matches!(self.peek_at(i + 1).kind, TokenKind::Ident(_)) {
                return false;
            }
            saw_field = true;
            i += 2;
        }
        let next = &self.peek_at(i).kind;
        saw_field && (*next == TokenKind::Eq || compound_op(next).is_some())
    }

    fn parse_expr(&mut self) -> Option<Expr> {
        let then_expr = self.parse_range()?;
        if !self.no_ternary
            && self.peek().kind == TokenKind::If
            && self.pos > 0
            && self.peek().span.line == self.tokens[self.pos - 1].span.line
        {
            let if_sp = self.advance().span;
            let cond = self.parse_or()?;
            if !self.expect(TokenKind::Else, "'else' in conditional expression") {
                return None;
            }
            let else_expr = self.parse_expr()?;
            return Some(Expr {
                kind: ExprKind::If {
                    cond: Box::new(cond),
                    then_expr: Box::new(then_expr),
                    else_expr: Box::new(else_expr),
                },
                span: if_sp,
            });
        }
        Some(then_expr)
    }

    fn parse_range(&mut self) -> Option<Expr> {
        let start = self.parse_or()?;
        let inclusive = match self.peek().kind {
            TokenKind::DotDot => false,
            TokenKind::DotDotEq => true,
            _ => return Some(start),
        };
        let sp = self.peek().span;
        self.advance();
        let end = self.parse_or()?;
        Some(Expr {
            kind: ExprKind::Range {
                start: Box::new(start),
                end: Box::new(end),
                inclusive,
            },
            span: sp,
        })
    }

    fn parse_or(&mut self) -> Option<Expr> {
        let mut left = self.parse_and()?;
        while self.peek().kind == TokenKind::OrOr {
            let sp = self.peek().span;
            self.advance();
            let right = self.parse_and()?;
            left = Expr {
                kind: ExprKind::Binary {
                    op: BinOp::Or,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span: sp,
            };
        }
        Some(left)
    }

    fn parse_and(&mut self) -> Option<Expr> {
        let mut left = self.parse_bitor()?;
        while self.peek().kind == TokenKind::AndAnd {
            let sp = self.peek().span;
            self.advance();
            let right = self.parse_bitor()?;
            left = Expr {
                kind: ExprKind::Binary {
                    op: BinOp::And,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span: sp,
            };
        }
        Some(left)
    }

    fn parse_bitor(&mut self) -> Option<Expr> {
        let mut left = self.parse_bitxor()?;
        while self.peek().kind == TokenKind::Pipe {
            let sp = self.peek().span;
            self.advance();
            let right = self.parse_bitxor()?;
            left = Expr {
                kind: ExprKind::Binary {
                    op: BinOp::BitOr,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span: sp,
            };
        }
        Some(left)
    }

    fn parse_bitxor(&mut self) -> Option<Expr> {
        let mut left = self.parse_bitand()?;
        while self.peek().kind == TokenKind::Caret {
            let sp = self.peek().span;
            self.advance();
            let right = self.parse_bitand()?;
            left = Expr {
                kind: ExprKind::Binary {
                    op: BinOp::BitXor,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span: sp,
            };
        }
        Some(left)
    }

    fn parse_bitand(&mut self) -> Option<Expr> {
        let mut left = self.parse_eq()?;
        while self.peek().kind == TokenKind::Amp {
            let sp = self.peek().span;
            self.advance();
            let right = self.parse_eq()?;
            left = Expr {
                kind: ExprKind::Binary {
                    op: BinOp::BitAnd,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span: sp,
            };
        }
        Some(left)
    }

    fn is_pure_chain_operand(e: &Expr) -> bool {
        matches!(
            e.kind,
            ExprKind::Ident(_)
                | ExprKind::Int(_)
                | ExprKind::UInt(_)
                | ExprKind::Float(_)
                | ExprKind::Bool(_)
                | ExprKind::Str(_)
        )
    }

    fn build_bin_chain(&mut self, left: Expr, rest: Vec<(BinOp, Span, Expr)>) -> Expr {
        let mut iter = rest.into_iter();
        let Some((op, sp, mid)) = iter.next() else {
            return left;
        };
        let tail: Vec<(BinOp, Span, Expr)> = iter.collect();
        if tail.is_empty() {
            return Expr {
                kind: ExprKind::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(mid),
                },
                span: sp,
            };
        }
        if Self::is_pure_chain_operand(&mid) {
            let mid_dup = Expr {
                kind: mid.kind.clone(),
                span: self.next_synth_span(mid.span),
            };
            let lhs_cmp = Expr {
                kind: ExprKind::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(mid),
                },
                span: sp,
            };
            let rhs_chain = self.build_bin_chain(mid_dup, tail);
            let and_sp = self.next_synth_span(sp);
            Expr {
                kind: ExprKind::Binary {
                    op: BinOp::And,
                    left: Box::new(lhs_cmp),
                    right: Box::new(rhs_chain),
                },
                span: and_sp,
            }
        } else {
            let tmp = format!("__nc_cmp_{}", self.synth_counter);
            self.synth_counter += 1;
            let mid_sp = mid.span;
            let ref1_sp = self.next_synth_span(mid_sp);
            let ref2_sp = self.next_synth_span(mid_sp);
            let ref1 = Expr {
                kind: ExprKind::Ident(tmp.clone()),
                span: ref1_sp,
            };
            let ref2 = Expr {
                kind: ExprKind::Ident(tmp.clone()),
                span: ref2_sp,
            };
            let lhs_cmp = Expr {
                kind: ExprKind::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(ref1),
                },
                span: sp,
            };
            let rhs_chain = self.build_bin_chain(ref2, tail);
            let and_sp = self.next_synth_span(sp);
            let body = Expr {
                kind: ExprKind::Binary {
                    op: BinOp::And,
                    left: Box::new(lhs_cmp),
                    right: Box::new(rhs_chain),
                },
                span: and_sp,
            };
            let match_sp = self.next_synth_span(sp);
            Expr {
                kind: ExprKind::MatchExpr {
                    scrutinee: Box::new(mid),
                    arms: vec![MatchExprArm {
                        pattern: Pattern::Bind(tmp),
                        guard: None,
                        expr: body,
                        span: mid_sp,
                    }],
                },
                span: match_sp,
            }
        }
    }

    fn parse_eq(&mut self) -> Option<Expr> {
        let first = self.parse_cmp()?;
        let mut chain: Vec<(BinOp, Span, Expr)> = Vec::new();
        loop {
            let op = match self.peek().kind {
                TokenKind::EqEq => BinOp::Eq,
                TokenKind::BangEq => BinOp::Ne,
                _ => break,
            };
            let sp = self.peek().span;
            self.advance();
            let right = self.parse_cmp()?;
            chain.push((op, sp, right));
        }
        if chain.is_empty() {
            Some(first)
        } else {
            Some(self.build_bin_chain(first, chain))
        }
    }

    fn parse_cmp(&mut self) -> Option<Expr> {
        let mut left = self.parse_shift()?;
        let mut rel_chain: Vec<(BinOp, Span, Expr)> = Vec::new();
        loop {
            if rel_chain.is_empty() && self.peek().kind == TokenKind::In {
                let sp = self.peek().span;
                self.advance();
                let right = self.parse_shift()?;
                left = Expr {
                    kind: ExprKind::MethodCall {
                        receiver: Box::new(right),
                        method: "contains".to_string(),
                        args: vec![left],
                    },
                    span: sp,
                };
                continue;
            }
            if rel_chain.is_empty()
                && matches!(&self.peek().kind, TokenKind::Ident(s) if s == "not")
                && self.peek_next().kind == TokenKind::In
            {
                let sp = self.peek().span;
                self.advance();
                self.advance();
                let right = self.parse_shift()?;
                let contains_sp = self.next_synth_span(sp);
                let contains_call = Expr {
                    kind: ExprKind::MethodCall {
                        receiver: Box::new(right),
                        method: "contains".to_string(),
                        args: vec![left],
                    },
                    span: contains_sp,
                };
                left = Expr {
                    kind: ExprKind::Unary {
                        op: UnaryOp::Not,
                        expr: Box::new(contains_call),
                    },
                    span: sp,
                };
                continue;
            }
            let op = match self.peek().kind {
                TokenKind::Lt => BinOp::Lt,
                TokenKind::LtEq => BinOp::Le,
                TokenKind::Gt => BinOp::Gt,
                TokenKind::GtEq => BinOp::Ge,
                _ => break,
            };
            let sp = self.peek().span;
            self.advance();
            let right = self.parse_shift()?;
            rel_chain.push((op, sp, right));
        }
        if rel_chain.is_empty() {
            Some(left)
        } else {
            Some(self.build_bin_chain(left, rel_chain))
        }
    }

    fn parse_shift(&mut self) -> Option<Expr> {
        let mut left = self.parse_add()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::Shl => BinOp::Shl,
                TokenKind::Shr => BinOp::Shr,
                _ => break,
            };
            let sp = self.peek().span;
            self.advance();
            let right = self.parse_add()?;
            left = Expr {
                kind: ExprKind::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span: sp,
            };
        }
        Some(left)
    }

    fn parse_add(&mut self) -> Option<Expr> {
        let mut left = self.parse_mul()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::Plus => BinOp::Add,
                TokenKind::Minus => BinOp::Sub,
                _ => break,
            };
            let sp = self.peek().span;
            self.advance();
            let right = self.parse_mul()?;
            left = Expr {
                kind: ExprKind::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span: sp,
            };
        }
        Some(left)
    }

    fn parse_cast(&mut self) -> Option<Expr> {
        let mut expr = self.parse_unary()?;
        while !self.no_as_cast && matches!(&self.peek().kind, TokenKind::Ident(s) if s == "as") {
            let sp = self.peek().span;
            self.advance();
            let target_ty = self.parse_type()?;
            expr = Expr {
                kind: ExprKind::Cast {
                    expr: Box::new(expr),
                    target_ty,
                },
                span: sp,
            };
        }
        Some(expr)
    }

    fn parse_mul(&mut self) -> Option<Expr> {
        let mut left = self.parse_cast()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::Star => BinOp::Mul,
                TokenKind::Slash => BinOp::Div,
                TokenKind::Percent => BinOp::Mod,
                _ => break,
            };
            let sp = self.peek().span;
            self.advance();
            let right = self.parse_cast()?;
            left = Expr {
                kind: ExprKind::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span: sp,
            };
        }
        Some(left)
    }

    fn parse_unary(&mut self) -> Option<Expr> {
        let sp = self.peek().span;
        match self.peek().kind {
            TokenKind::Bang => {
                self.advance();
                let expr = self.parse_unary()?;
                Some(Expr {
                    kind: ExprKind::Unary {
                        op: UnaryOp::Not,
                        expr: Box::new(expr),
                    },
                    span: sp,
                })
            }
            TokenKind::Minus => {
                self.advance();
                let expr = self.parse_unary()?;
                Some(Expr {
                    kind: ExprKind::Unary {
                        op: UnaryOp::Neg,
                        expr: Box::new(expr),
                    },
                    span: sp,
                })
            }
            TokenKind::Tilde => {
                self.advance();
                let expr = self.parse_unary()?;
                Some(Expr {
                    kind: ExprKind::Unary {
                        op: UnaryOp::BitNot,
                        expr: Box::new(expr),
                    },
                    span: sp,
                })
            }
            TokenKind::Spawn => {
                self.advance();
                let expr = self.parse_unary()?;
                Some(Expr {
                    kind: ExprKind::Spawn(Box::new(expr)),
                    span: sp,
                })
            }
            TokenKind::Await => {
                self.advance();
                let expr = self.parse_unary()?;
                Some(Expr {
                    kind: ExprKind::Await(Box::new(expr)),
                    span: sp,
                })
            }
            _ => self.parse_pow(),
        }
    }

    fn parse_pow(&mut self) -> Option<Expr> {
        let left = self.parse_postfix()?;
        if self.peek().kind == TokenKind::StarStar {
            let sp = self.advance().span;
            let right = self.parse_unary()?;
            return Some(Expr {
                kind: ExprKind::Binary {
                    op: BinOp::Pow,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span: sp,
            });
        }
        Some(left)
    }

    fn parse_postfix(&mut self) -> Option<Expr> {
        let mut expr = self.parse_primary()?;
        loop {
            match self.peek().kind {
                TokenKind::Dot => {
                    let sp = self.peek().span;
                    self.advance();
                    let (member, _) = self.expect_ident("field or method name")?;
                    if self.peek().kind == TokenKind::LParen {
                        self.advance();
                        let args = self.parse_arg_list();
                        expr = Expr {
                            kind: ExprKind::MethodCall {
                                receiver: Box::new(expr),
                                method: member,
                                args,
                            },
                            span: sp,
                        };
                    } else {
                        expr = Expr {
                            kind: ExprKind::FieldAccess {
                                object: Box::new(expr),
                                field: member,
                            },
                            span: sp,
                        };
                    }
                }
                TokenKind::LBracket => {
                    let sp = self.peek().span;
                    self.advance();
                    if self.peek().kind == TokenKind::Colon {
                        self.advance();
                        let end_opt = if matches!(self.peek().kind, TokenKind::Colon | TokenKind::RBracket | TokenKind::Eof) {
                            None
                        } else {
                            Some(self.parse_expr()?)
                        };
                        let step_opt = if self.peek().kind == TokenKind::Colon {
                            self.advance();
                            if matches!(self.peek().kind, TokenKind::RBracket | TokenKind::Eof) {
                                None
                            } else {
                                Some(self.parse_expr()?)
                            }
                        } else {
                            None
                        };
                        self.expect(TokenKind::RBracket, "']'");
                        let hs = Expr { kind: ExprKind::Int(0), span: self.next_synth_span(sp) };
                        let s = Expr { kind: ExprKind::Int(0), span: self.next_synth_span(sp) };
                        let (he, e) = match end_opt {
                            Some(ee) => (Expr { kind: ExprKind::Int(1), span: self.next_synth_span(sp) }, ee),
                            None => (Expr { kind: ExprKind::Int(0), span: self.next_synth_span(sp) }, Expr { kind: ExprKind::Int(0), span: self.next_synth_span(sp) }),
                        };
                        let step = step_opt.unwrap_or_else(|| Expr { kind: ExprKind::Int(1), span: self.next_synth_span(sp) });
                        expr = Expr {
                            kind: ExprKind::MethodCall {
                                receiver: Box::new(expr),
                                method: PY_SLICE_METHOD.to_string(),
                                args: vec![hs, s, he, e, step],
                            },
                            span: sp,
                        };
                    } else {
                        let index = self.parse_expr()?;
                        if self.peek().kind == TokenKind::Colon {
                            self.advance();
                            let end_opt = if matches!(self.peek().kind, TokenKind::Colon | TokenKind::RBracket | TokenKind::Eof) {
                                None
                            } else {
                                Some(self.parse_expr()?)
                            };
                            let step_opt = if self.peek().kind == TokenKind::Colon {
                                self.advance();
                                if matches!(self.peek().kind, TokenKind::RBracket | TokenKind::Eof) {
                                    None
                                } else {
                                    Some(self.parse_expr()?)
                                }
                            } else {
                                None
                            };
                            self.expect(TokenKind::RBracket, "']'");
                            let hs = Expr { kind: ExprKind::Int(1), span: self.next_synth_span(sp) };
                            let (he, e) = match end_opt {
                                Some(ee) => (Expr { kind: ExprKind::Int(1), span: self.next_synth_span(sp) }, ee),
                                None => (Expr { kind: ExprKind::Int(0), span: self.next_synth_span(sp) }, Expr { kind: ExprKind::Int(0), span: self.next_synth_span(sp) }),
                            };
                            let step = step_opt.unwrap_or_else(|| Expr { kind: ExprKind::Int(1), span: self.next_synth_span(sp) });
                            expr = Expr {
                                kind: ExprKind::MethodCall {
                                    receiver: Box::new(expr),
                                    method: PY_SLICE_METHOD.to_string(),
                                    args: vec![hs, index, he, e, step],
                                },
                                span: sp,
                            };
                        } else {
                            self.expect(TokenKind::RBracket, "']'");
                            let object = Box::new(expr);
                            let kind = match index.kind {
                                ExprKind::Range {
                                    start,
                                    end,
                                    inclusive: false,
                                } => ExprKind::MethodCall {
                                    receiver: object,
                                    method: SLICE_METHOD.to_string(),
                                    args: vec![*start, *end],
                                },
                                kind => ExprKind::Index {
                                    object,
                                    index: Box::new(Expr { kind, ..index }),
                                },
                            };
                            expr = Expr { kind, span: sp };
                        }
                    }
                }
                TokenKind::Question => {
                    let sp = self.peek().span;
                    self.advance();
                    expr = Expr {
                        kind: ExprKind::Try(Box::new(expr)),
                        span: sp,
                    };
                }
                _ => break,
            }
        }
        Some(expr)
    }

    fn parse_arg_list(&mut self) -> Vec<Expr> {
        let mut args = Vec::new();
        while !matches!(self.peek().kind, TokenKind::RParen | TokenKind::Eof) {
            if let Some(a) = self.parse_expr() {
                args.push(a);
            }
            if self.peek().kind == TokenKind::Comma {
                self.advance();
            } else {
                break;
            }
        }
        self.expect(TokenKind::RParen, "')'");
        args
    }

    fn parse_call_arg_list(&mut self, call_span: Span) -> Vec<Expr> {
        let mut raw: Vec<(Option<String>, Expr, Span)> = Vec::new();
        let mut seen_kw = false;
        while !matches!(self.peek().kind, TokenKind::RParen | TokenKind::Eof) {
            let arg_sp = self.peek().span;
            if let TokenKind::Ident(kname) = self.peek().kind.clone() {
                if self.peek_next().kind == TokenKind::Eq {
                    self.advance(); // ident
                    self.advance(); // '='
                    seen_kw = true;
                    if let Some(val) = self.parse_expr() {
                        raw.push((Some(kname), val, arg_sp));
                    }
                    if self.peek().kind == TokenKind::Comma {
                        self.advance();
                        continue;
                    }
                    break;
                }
            }
            if let Some(val) = self.parse_expr() {
                if seen_kw {
                    self.err(val.span, "positional argument cannot follow keyword argument");
                } else {
                    raw.push((None, val, arg_sp));
                }
            }
            if self.peek().kind == TokenKind::Comma {
                self.advance();
            } else {
                break;
            }
        }
        self.expect(TokenKind::RParen, "')'");
        if seen_kw {
            self.pending_kw_calls.insert(call_span, raw);
            Vec::new()
        } else {
            raw.into_iter().map(|(_, e, _)| e).collect()
        }
    }

    fn is_pure_const_default(expr: &Expr) -> bool {
        match &expr.kind {
            ExprKind::Int(_)
            | ExprKind::UInt(_)
            | ExprKind::Float(_)
            | ExprKind::Bool(_)
            | ExprKind::Str(_) => true,
            ExprKind::Unary {
                op: UnaryOp::Neg,
                expr: inner,
            } => matches!(&inner.kind, ExprKind::Int(_) | ExprKind::Float(_)),
            _ => false,
        }
    }

    fn clone_default_expr(&mut self, expr: &Expr) -> Expr {
        let sp = self.next_synth_span(expr.span);
        let kind = match &expr.kind {
            ExprKind::Unary { op, expr: inner } => ExprKind::Unary {
                op: *op,
                expr: Box::new(self.clone_default_expr(inner)),
            },
            other => other.clone(),
        };
        Expr { kind, span: sp }
    }

    fn resolve_default_and_kw_calls(&mut self, module: &mut Module) {
        if self.pending_kw_calls.is_empty()
            && self
                .fn_defaults
                .values()
                .all(|ps| ps.iter().all(|(_, d)| d.is_none()))
        {
            return;
        }
        for f in &mut module.functions {
            self.resolve_defaults_block(&mut f.body);
        }
        for imp in &mut module.impls {
            for m in &mut imp.methods {
                self.resolve_defaults_block(&mut m.body);
            }
        }
        for c in &mut module.consts {
            self.resolve_defaults_expr(&mut c.value);
        }
    }

    fn resolve_defaults_block(&mut self, stmts: &mut Vec<Stmt>) {
        let cell = std::cell::RefCell::new(self);
        for s in stmts {
            crate::lower::each_in_stmt(
                s,
                &mut |e| cell.borrow_mut().resolve_defaults_expr(e),
                &mut |b| cell.borrow_mut().resolve_defaults_block(b),
            );
        }
    }

    fn resolve_defaults_expr(&mut self, expr: &mut Expr) {
        crate::lower::each_child(expr, &mut |child| self.resolve_defaults_expr(child));
        if let ExprKind::Call { callee, args } = &mut expr.kind {
            let call_span = expr.span;
            if let Some(raw) = self.pending_kw_calls.remove(&call_span) {
                let Some(sig) = self.fn_defaults.get(callee.as_str()).cloned() else {
                    self.err(
                        call_span,
                        format!("keyword arguments are not supported for unknown function '{}'", callee),
                    );
                    return;
                };
                let mut slots: Vec<Option<Expr>> = vec![None; sig.len()];
                let mut pos_idx = 0usize;
                let mut had_err = false;
                for (kw, val, sp) in raw {
                    if let Some(kname) = kw {
                        if let Some(idx) = sig.iter().position(|(pn, _)| pn == &kname) {
                            if slots[idx].is_some() {
                                self.err(
                                    sp,
                                    format!(
                                        "parameter '{}' specified more than once in call to '{}'",
                                        kname, callee
                                    ),
                                );
                                had_err = true;
                            } else {
                                slots[idx] = Some(val);
                            }
                        } else {
                            self.err(
                                sp,
                                format!("unknown keyword argument '{}' for function '{}'", kname, callee),
                            );
                            had_err = true;
                        }
                    } else if pos_idx >= sig.len() {
                        self.err(
                            sp,
                            format!("too many positional arguments in call to '{}'", callee),
                        );
                        had_err = true;
                    } else {
                        slots[pos_idx] = Some(val);
                        pos_idx += 1;
                    }
                }
                let mut resolved = Vec::with_capacity(sig.len());
                for (i, (pname, def_opt)) in sig.iter().enumerate() {
                    if let Some(v) = slots[i].take() {
                        resolved.push(v);
                    } else if let Some(d) = def_opt {
                        resolved.push(self.clone_default_expr(d));
                    } else {
                        self.err(
                            call_span,
                            format!("missing required argument '{}' in call to '{}'", pname, callee),
                        );
                        had_err = true;
                    }
                }
                if !had_err {
                    *args = resolved;
                }
            } else if let Some(sig) = self.fn_defaults.get(callee.as_str()).cloned() {
                if args.len() < sig.len()
                    && sig[args.len()..].iter().all(|(_, d)| d.is_some())
                {
                    for (_, def_opt) in &sig[args.len()..] {
                        if let Some(d) = def_opt {
                            args.push(self.clone_default_expr(d));
                        }
                    }
                }
            }
        }
    }

    /// `if` in value position. Each branch is one expression and `else` is required.
    fn parse_if_stmt_body(&mut self, sp: Span) -> Option<Stmt> {
        self.advance(); // consume `if` or contextual `elif`
        let cond = self.parse_expr_no_struct()?;
        let then_body = self.parse_block().unwrap_or_default();
        let else_body = if matches!(&self.peek().kind, TokenKind::Ident(s) if s == "elif") {
            let elif_sp = self.peek().span;
            vec![self.parse_if_stmt_body(elif_sp)?]
        } else if self.peek().kind == TokenKind::Else {
            self.advance();
            if self.peek().kind == TokenKind::If {
                let next_sp = self.peek().span;
                vec![self.parse_if_stmt_body(next_sp)?]
            } else {
                self.parse_block().unwrap_or_default()
            }
        } else {
            Vec::new()
        };
        Some(Stmt::If {
            cond,
            then_body,
            else_body,
            span: sp,
        })
    }

    fn parse_if_expr(&mut self) -> Option<Expr> {
        let span = self.advance().span;
        let cond = self.parse_expr_no_struct()?;
        let then_expr = self.parse_branch_expr()?;
        let else_expr = if matches!(&self.peek().kind, TokenKind::Ident(s) if s == "elif") {
            self.parse_if_expr()?
        } else {
            if self.peek().kind != TokenKind::Else {
                let sp = self.peek().span;
                self.err(sp, "an if expression needs an 'else' branch");
                return None;
            }
            self.advance();
            if self.peek().kind == TokenKind::If {
                self.parse_if_expr()?
            } else {
                self.parse_branch_expr()?
            }
        };
        Some(Expr {
            kind: ExprKind::If {
                cond: Box::new(cond),
                then_expr: Box::new(then_expr),
                else_expr: Box::new(else_expr),
            },
            span,
        })
    }

    fn parse_branch_expr(&mut self) -> Option<Expr> {
        if !self.expect(TokenKind::LBrace, "'{'") {
            return None;
        }
        // Inside braces a struct literal cannot be mistaken for a block.
        let prev = std::mem::replace(&mut self.no_struct_lit, false);
        let expr = self.parse_expr();
        self.no_struct_lit = prev;
        if !self.expect(
            TokenKind::RBrace,
            "'}' (each branch of an if expression is a single expression)",
        ) {
            return None;
        }
        expr
    }

    fn parse_primary(&mut self) -> Option<Expr> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Int(n) => {
                self.advance();
                Some(Expr {
                    kind: ExprKind::Int(n),
                    span: tok.span,
                })
            }
            TokenKind::UInt(n) => {
                self.advance();
                Some(Expr {
                    kind: ExprKind::UInt(n),
                    span: tok.span,
                })
            }
            TokenKind::Float(f) => {
                self.advance();
                Some(Expr {
                    kind: ExprKind::Float(f),
                    span: tok.span,
                })
            }
            TokenKind::True => {
                self.advance();
                Some(Expr {
                    kind: ExprKind::Bool(true),
                    span: tok.span,
                })
            }
            TokenKind::False => {
                self.advance();
                Some(Expr {
                    kind: ExprKind::Bool(false),
                    span: tok.span,
                })
            }
            TokenKind::Str(s) => {
                self.advance();
                Some(Expr {
                    kind: ExprKind::Str(s),
                    span: tok.span,
                })
            }
            TokenKind::FStr(raw) => {
                self.advance();
                let chars: Vec<char> = raw.chars().collect();
                let mut parts = Vec::new();
                let mut lit = String::new();
                let mut idx = 0;
                while idx < chars.len() {
                    if chars[idx] == '{' {
                        if idx + 1 < chars.len() && chars[idx + 1] == '{' {
                            lit.push('{');
                            idx += 2;
                            continue;
                        }
                        if !lit.is_empty() {
                            parts.push(FStrPart::Literal(std::mem::take(&mut lit)));
                        }
                        idx += 1;
                        let expr_start = idx;
                        let mut depth = 1usize;
                        while idx < chars.len() && depth > 0 {
                            if chars[idx] == '"' {
                                idx += 1;
                                while idx < chars.len() {
                                    if chars[idx] == '\\' && idx + 1 < chars.len() {
                                        idx += 2;
                                        continue;
                                    }
                                    let done = chars[idx] == '"';
                                    idx += 1;
                                    if done {
                                        break;
                                    }
                                }
                                continue;
                            }
                            if chars[idx] == '{' {
                                depth += 1;
                                idx += 1;
                            } else if chars[idx] == '}' {
                                depth -= 1;
                                if depth > 0 {
                                    idx += 1;
                                }
                            } else {
                                idx += 1;
                            }
                        }
                        if depth != 0 {
                            self.err(tok.span, "unclosed '{' in f-string");
                            return None;
                        }
                        let raw_inner: String = chars[expr_start..idx].iter().collect();
                        idx += 1;
                        // Split optional Pythonic format specifier `expr:spec` at top-level ':' (not '::')
                        let (expr_src, fmt_spec): (String, Option<String>) = {
                            let ic: Vec<char> = raw_inner.chars().collect();
                            let mut p_depth = 0usize;
                            let mut b_depth = 0usize;
                            let mut c_depth = 0usize;
                            let mut split_at: Option<usize> = None;
                            let mut k = 0usize;
                            while k < ic.len() {
                                if ic[k] == '"' {
                                    k += 1;
                                    while k < ic.len() {
                                        if ic[k] == '\\' && k + 1 < ic.len() {
                                            k += 2;
                                            continue;
                                        }
                                        let done = ic[k] == '"';
                                        k += 1;
                                        if done {
                                            break;
                                        }
                                    }
                                    continue;
                                }
                                match ic[k] {
                                    '(' => p_depth += 1,
                                    ')' => p_depth = p_depth.saturating_sub(1),
                                    '[' => b_depth += 1,
                                    ']' => b_depth = b_depth.saturating_sub(1),
                                    '{' => c_depth += 1,
                                    '}' => c_depth = c_depth.saturating_sub(1),
                                    ':' if p_depth == 0 && b_depth == 0 && c_depth == 0 => {
                                        if k + 1 < ic.len() && ic[k + 1] == ':' {
                                            k += 2;
                                            continue;
                                        }
                                        split_at = Some(k);
                                        break;
                                    }
                                    _ => {}
                                }
                                k += 1;
                            }
                            if let Some(pos) = split_at {
                                let left: String = ic[..pos].iter().collect();
                                let right: String = ic[pos + 1..].iter().collect();
                                (left, Some(right))
                            } else {
                                (raw_inner, None)
                            }
                        };
                        if expr_src.trim().is_empty() {
                            self.err(tok.span, "empty '{}' expression in f-string");
                            return None;
                        }
                        let mut sub_tokens = match crate::lexer::tokenize(&self.file, &expr_src) {
                            Ok(t) => t,
                            Err(mut ds) => {
                                self.diags.append(&mut ds);
                                return None;
                            }
                        };
                        for t in &mut sub_tokens {
                            if t.span.line == 1 {
                                t.span.col = tok.span.col + 2 + expr_start + t.span.col - 1;
                            }
                            t.span.line = tok.span.line + t.span.line - 1;
                        }
                        let mut sub_parser = Parser {
                            file: self.file.clone(),
                            tokens: &sub_tokens,
                            pos: 0,
                            diags: Vec::new(),
                            no_struct_lit: false,
                            no_as_cast: false,
        no_ternary: false,
                            pending_before: Vec::new(),
                            pending_after: Vec::new(),
                            synth_counter: self.synth_counter,
                            current_fn_uses: self.current_fn_uses.clone(),
                            allow_pending_stmts: false,
                            fn_defaults: std::collections::HashMap::new(),
                            pending_kw_calls: std::collections::HashMap::new(),
                            synth_structs: Vec::new(),
                            synth_tuple_arities: std::collections::HashMap::new(),
                            current_fn_ret_ty: None,
                            var_scopes: Vec::new(),
                        };
                        let expr = sub_parser.parse_expr();
                        self.synth_counter = sub_parser.synth_counter;
                        self.pending_kw_calls.extend(sub_parser.pending_kw_calls.drain());
                        if !sub_parser.diags.is_empty() {
                            self.diags.append(&mut sub_parser.diags);
                            return None;
                        }
                        let expr = expr?;
                        if !matches!(sub_parser.peek().kind, TokenKind::Eof) {
                            let sp = sub_parser.peek().span;
                            self.err(sp, "unexpected trailing tokens in f-string expression");
                            return None;
                        }
                        let final_expr = if let Some(spec) = fmt_spec {
                            Expr {
                                kind: ExprKind::Call {
                                    callee: "__nc_fmt".to_string(),
                                    args: vec![
                                        expr,
                                        Expr {
                                            kind: ExprKind::Str(spec),
                                            span: tok.span,
                                        },
                                    ],
                                },
                                span: tok.span,
                            }
                        } else {
                            expr
                        };
                        parts.push(FStrPart::Expr(final_expr));
                    } else if chars[idx] == '}' {
                        if idx + 1 < chars.len() && chars[idx + 1] == '}' {
                            lit.push('}');
                            idx += 2;
                            continue;
                        }
                        self.err(tok.span, "single '}' in f-string; use '}}' for a literal brace");
                        return None;
                    } else {
                        lit.push(chars[idx]);
                        idx += 1;
                    }
                }
                if !lit.is_empty() {
                    parts.push(FStrPart::Literal(lit));
                }
                Some(Expr {
                    kind: ExprKind::FStr(parts),
                    span: tok.span,
                })
            }
            TokenKind::Some => {
                self.advance();
                self.expect(TokenKind::LParen, "'(' after Some");
                let inner = self.parse_expr()?;
                self.expect(TokenKind::RParen, "')'");
                Some(Expr {
                    kind: ExprKind::OptSome(Box::new(inner)),
                    span: tok.span,
                })
            }
            TokenKind::None => {
                self.advance();
                Some(Expr {
                    kind: ExprKind::OptNone,
                    span: tok.span,
                })
            }
            TokenKind::Ok => {
                self.advance();
                self.expect(TokenKind::LParen, "'(' after Ok");
                let inner = self.parse_expr()?;
                self.expect(TokenKind::RParen, "')'");
                Some(Expr {
                    kind: ExprKind::ResOk(Box::new(inner)),
                    span: tok.span,
                })
            }
            TokenKind::Err => {
                self.advance();
                self.expect(TokenKind::LParen, "'(' after Err");
                let inner = self.parse_expr()?;
                self.expect(TokenKind::RParen, "')'");
                Some(Expr {
                    kind: ExprKind::ResErr(Box::new(inner)),
                    span: tok.span,
                })
            }
            TokenKind::LBracket => {
                self.advance();
                let mut elems = Vec::new();
                if !matches!(self.peek().kind, TokenKind::RBracket | TokenKind::Eof) {
                    let first = self.parse_expr();
                    if let Some(body_expr) = first {
                        if self.peek().kind == TokenKind::For {
                            self.advance();
                            let (var, var_sp) = self.expect_ident("loop variable")?;
                            self.expect(TokenKind::In, "'in'");
                            let raw_iter = self.parse_expr_no_ternary_no_struct()?;
                            let iter = self.desugar_range_call(raw_iter);
                            let cond = if self.peek().kind == TokenKind::If {
                                self.advance();
                                Some(self.parse_expr()?)
                            } else {
                                None
                            };
                            self.expect(TokenKind::RBracket, "']'");
                            if matches!(
                                &iter.kind,
                                ExprKind::VecLit { elem_ty: None, elems } if elems.is_empty()
                            ) {
                                self.err(
                                    iter.span,
                                    "cannot infer element type of empty vec literal '[]' in list comprehension; use 'vec[T]()' instead",
                                );
                                return None;
                            }
                            let iter_expr = if matches!(&iter.kind, ExprKind::Range { .. }) {
                                if !self.allow_pending_stmts {
                                    self.err(
                                        iter.span,
                                        "range comprehension is not supported inside f-string interpolation; bind it to a 'let' variable first",
                                    );
                                    return None;
                                }
                                let rng_name = format!("__nc_rng_{}", self.synth_counter);
                                let idx_name = format!("__nc_ri_{}", self.synth_counter);
                                self.synth_counter += 1;
                                let vec_init_sp = self.next_synth_span(tok.span);
                                let push_recv_sp = self.next_synth_span(tok.span);
                                let push_arg_sp = self.next_synth_span(tok.span);
                                let push_call_sp = self.next_synth_span(tok.span);
                                let rng_ref_sp = self.next_synth_span(tok.span);
                                self.pending_before.push(Stmt::Let {
                                    mutable: true,
                                    name: rng_name.clone(),
                                    ty: None,
                                    value: Expr {
                                        kind: ExprKind::VecLit {
                                            elem_ty: Some(Type::I64),
                                            elems: Vec::new(),
                                        },
                                        span: vec_init_sp,
                                    },
                                    span: vec_init_sp,
                                });
                                self.pending_before.push(Stmt::For {
                                    var: idx_name.clone(),
                                    val_var: None,
                                    iter,
                                    invariants: Vec::new(),
                                    body: vec![Stmt::Expr {
                                        expr: Expr {
                                            kind: ExprKind::MethodCall {
                                                receiver: Box::new(Expr {
                                                    kind: ExprKind::Ident(rng_name.clone()),
                                                    span: push_recv_sp,
                                                }),
                                                method: "push".to_string(),
                                                args: vec![Expr {
                                                    kind: ExprKind::Ident(idx_name),
                                                    span: push_arg_sp,
                                                }],
                                            },
                                            span: push_call_sp,
                                        },
                                        span: push_call_sp,
                                    }],
                                    span: tok.span,
                                });
                                Expr {
                                    kind: ExprKind::Ident(rng_name),
                                    span: rng_ref_sp,
                                }
                            } else {
                                iter
                            };
                            let inherited_uses = self.current_fn_uses.clone();
                            let receiver = if let Some(cond_expr) = cond {
                                let cond_span = cond_expr.span;
                                let filter_fn_sp = self.next_synth_span(cond_span);
                                let filter_call_sp = self.next_synth_span(tok.span);
                                let filter_fn = Expr {
                                    kind: ExprKind::Closure {
                                        params: vec![Param {
                                            name: var.clone(),
                                            ty: Type::infer(),
                                            span: var_sp,
                                        }],
                                        ret_ty: Type::infer(),
                                        uses: inherited_uses.clone(),
                                        body: vec![Stmt::Return {
                                            value: Some(cond_expr),
                                            span: cond_span,
                                        }],
                                    },
                                    span: filter_fn_sp,
                                };
                                Expr {
                                    kind: ExprKind::MethodCall {
                                        receiver: Box::new(iter_expr),
                                        method: "filter".to_string(),
                                        args: vec![filter_fn],
                                    },
                                    span: filter_call_sp,
                                }
                            } else {
                                iter_expr
                            };
                            let body_span = body_expr.span;
                            let map_fn_sp = self.next_synth_span(body_span);
                            let map_call_sp = self.next_synth_span(tok.span);
                            let map_fn = Expr {
                                kind: ExprKind::Closure {
                                    params: vec![Param {
                                        name: var,
                                        ty: Type::infer(),
                                        span: var_sp,
                                    }],
                                    ret_ty: Type::infer(),
                                    uses: inherited_uses,
                                    body: vec![Stmt::Return {
                                        value: Some(body_expr),
                                        span: body_span,
                                    }],
                                },
                                span: map_fn_sp,
                            };
                            return Some(Expr {
                                kind: ExprKind::MethodCall {
                                    receiver: Box::new(receiver),
                                    method: "map".to_string(),
                                    args: vec![map_fn],
                                },
                                span: map_call_sp,
                            });
                        }
                        elems.push(body_expr);
                        if self.peek().kind == TokenKind::Comma {
                            self.advance();
                            while !matches!(self.peek().kind, TokenKind::RBracket | TokenKind::Eof) {
                                if let Some(e) = self.parse_expr() {
                                    elems.push(e);
                                }
                                if self.peek().kind == TokenKind::Comma {
                                    self.advance();
                                } else {
                                    break;
                                }
                            }
                        }
                    }
                }
                self.expect(TokenKind::RBracket, "']'");
                Some(Expr {
                    kind: ExprKind::VecLit {
                        elem_ty: None,
                        elems,
                    },
                    span: tok.span,
                })
            }
            TokenKind::Fn => {
                self.advance();
                self.expect(TokenKind::LParen, "'('");
                let mut params = Vec::new();
                while !matches!(self.peek().kind, TokenKind::RParen | TokenKind::Eof) {
                    let (pname, psp) = self.expect_ident("parameter name")?;
                    self.expect(TokenKind::Colon, "':'");
                    let pty = self.parse_type()?;
                    params.push(Param {
                        name: pname,
                        ty: pty,
                        span: psp,
                    });
                    if self.peek().kind == TokenKind::Comma {
                        self.advance();
                    } else {
                        break;
                    }
                }
                self.expect(TokenKind::RParen, "')'");
                let ret_ty = if self.peek().kind == TokenKind::Arrow {
                    self.advance();
                    self.parse_type()?
                } else {
                    Type::Unit
                };
                let mut uses = Vec::new();
                if self.peek().kind == TokenKind::Uses {
                    self.advance();
                    self.expect(TokenKind::LBracket, "'['");
                    while !matches!(self.peek().kind, TokenKind::RBracket | TokenKind::Eof) {
                        if let Some(cap) = self.parse_capability() {
                            uses.push(cap);
                        }
                        if self.peek().kind == TokenKind::Comma {
                            self.advance();
                        } else {
                            break;
                        }
                    }
                    self.expect(TokenKind::RBracket, "']'");
                    uses.sort();
                    uses.dedup();
                }
                let prev_fn_uses = std::mem::replace(&mut self.current_fn_uses, uses.clone());
                let body = self.parse_block();
                self.current_fn_uses = prev_fn_uses;
                let body = body?;
                Some(Expr {
                    kind: ExprKind::Closure {
                        params,
                        ret_ty,
                        uses,
                        body,
                    },
                    span: tok.span,
                })
            }
            // --- Wave 13 Track 3: Higher-Order & Closures ---
            // Inline lambda syntax: |x| expr, |a, b| expr, |x: T| -> U { ... }, || expr
            TokenKind::Pipe | TokenKind::OrOr => {
                let is_empty = tok.kind == TokenKind::OrOr;
                self.advance();
                let mut params = Vec::new();
                if !is_empty {
                    while !matches!(self.peek().kind, TokenKind::Pipe | TokenKind::Eof) {
                        let (pname, psp) = self.expect_ident("lambda parameter name")?;
                        let pty = if self.peek().kind == TokenKind::Colon {
                            self.advance();
                            self.parse_type()?
                        } else {
                            Type::infer()
                        };
                        params.push(Param {
                            name: pname,
                            ty: pty,
                            span: psp,
                        });
                        if self.peek().kind == TokenKind::Comma {
                            self.advance();
                        } else {
                            break;
                        }
                    }
                    self.expect(TokenKind::Pipe, "'|'");
                }
                let ret_ty = if self.peek().kind == TokenKind::Arrow {
                    self.advance();
                    self.parse_type()?
                } else {
                    Type::infer()
                };
                let body = if self.peek().kind == TokenKind::LBrace {
                    self.parse_block()?
                } else {
                    let body_expr = self.parse_expr()?;
                    let bsp = body_expr.span;
                    vec![Stmt::Return {
                        value: Some(body_expr),
                        span: bsp,
                    }]
                };
                Some(Expr {
                    kind: ExprKind::Closure {
                        params,
                        ret_ty,
                        uses: Vec::new(),
                        body,
                    },
                    span: tok.span,
                })
            }
            TokenKind::If => self.parse_if_expr(),
            TokenKind::Match => {
                self.advance();
                let scrutinee = self.parse_expr_no_struct()?;
                self.expect(TokenKind::LBrace, "'{'");
                let mut arms = Vec::new();
                while !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
                    let arm_sp = self.peek().span;
                    let pattern = self.parse_pattern()?;
                    let guard = if self.peek().kind == TokenKind::If {
                        self.advance();
                        Some(self.parse_expr_no_struct()?)
                    } else {
                        None
                    };
                    self.expect(TokenKind::FatArrow, "'=>'");
                    let expr = self.parse_expr()?;
                    if self.peek().kind == TokenKind::Comma {
                        self.advance();
                    }
                    arms.push(MatchExprArm {
                        pattern,
                        guard,
                        expr,
                        span: arm_sp,
                    });
                }
                self.expect(TokenKind::RBrace, "'}'");
                Some(Expr {
                    kind: ExprKind::MatchExpr {
                        scrutinee: Box::new(scrutinee),
                        arms,
                    },
                    span: tok.span,
                })
            }
            TokenKind::Ident(name) => {
                self.advance();
                // Typed empty map constructor: map[K, V]()
                if name == "map" && self.peek().kind == TokenKind::LBracket {
                    self.advance();
                    let key_ty = self.parse_type()?;
                    self.expect(TokenKind::Comma, "',' in map[K, V]()");
                    let val_ty = self.parse_type()?;
                    self.expect(TokenKind::RBracket, "']'");
                    self.expect(TokenKind::LParen, "'('");
                    self.expect(TokenKind::RParen, "')'");
                    return Some(Expr {
                        kind: ExprKind::MapLit { key_ty, val_ty },
                        span: tok.span,
                    });
                }
                // Typed empty vec constructor: vec[T]()
                if name == "vec" && self.peek().kind == TokenKind::LBracket {
                    self.advance();
                    let elem_ty = self.parse_type()?;
                    self.expect(TokenKind::RBracket, "']'");
                    self.expect(TokenKind::LParen, "'('");
                    self.expect(TokenKind::RParen, "')'");
                    return Some(Expr {
                        kind: ExprKind::VecLit {
                            elem_ty: Some(elem_ty),
                            elems: Vec::new(),
                        },
                        span: tok.span,
                    });
                }
                // Struct literal: Name { field: expr, ... } or Name[T, ...] { field: expr, ... }
                let struct_type_args = if !self.no_struct_lit
                    && name.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false)
                {
                    self.try_parse_type_args_before(&TokenKind::LBrace)
                } else {
                    Vec::new()
                };
                if !self.no_struct_lit
                    && self.peek().kind == TokenKind::LBrace
                    && name.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false)
                {
                    self.advance();
                    let mut fields = Vec::new();
                    while !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
                        let (fname, _) = self.expect_ident("field name")?;
                        self.expect(TokenKind::Colon, "':'");
                        let val = self.parse_expr()?;
                        fields.push((fname, val));
                        if self.peek().kind == TokenKind::Comma {
                            self.advance();
                        } else if !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
                            let sp = self.peek().span;
                            self.err(sp, "expected ',' after struct field (or '}' to close struct)");
                            if !matches!(self.peek().kind, TokenKind::Ident(_)) {
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                    self.expect(TokenKind::RBrace, "'}'");
                    return Some(Expr {
                        kind: ExprKind::StructLit {
                            name,
                            type_args: struct_type_args,
                            fields,
                        },
                        span: tok.span,
                    });
                }
                // Enum literal: EnumName.Variant or EnumName[T, ...].Variant(expr)
                let enum_type_args = if name.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false) {
                    self.try_parse_type_args_before(&TokenKind::Dot)
                } else {
                    Vec::new()
                };
                if name.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false)
                    && self.peek().kind == TokenKind::Dot
                {
                    self.advance();
                    let (variant, _) = self.expect_ident("variant name")?;
                    let payload = if self.peek().kind == TokenKind::LParen {
                        self.advance();
                        let val = self.parse_expr()?;
                        self.expect(TokenKind::RParen, "')'");
                        Some(Box::new(val))
                    } else {
                        None
                    };
                    return Some(Expr {
                        kind: ExprKind::EnumLit {
                            enum_name: name,
                            type_args: enum_type_args,
                            variant,
                            payload,
                        },
                        span: tok.span,
                    });
                }
                // Function call: name(args...)
                if self.peek().kind == TokenKind::LParen {
                    self.advance();
                    let args = self.parse_call_arg_list(tok.span);
                    Some(Expr {
                        kind: ExprKind::Call { callee: name, args },
                        span: tok.span,
                    })
                } else {
                    Some(Expr {
                        kind: ExprKind::Ident(name),
                        span: tok.span,
                    })
                }
            }
            TokenKind::LParen => {
                self.advance();
                let prev = self.no_struct_lit;
                let prev_as = self.no_as_cast;
                self.no_struct_lit = false;
                self.no_as_cast = false;
                let expr = self.parse_expr();
                self.no_struct_lit = prev;
                self.no_as_cast = prev_as;
                let expr = expr?;
                self.expect(TokenKind::RParen, "')'");
                Some(expr)
            }
            _ => {
                self.err(tok.span, "expected expression");
                None
            }
        }
    }
}

pub fn pattern_to_string(pat: &Pattern) -> String {
    match pat {
        Pattern::EnumVariant {
            enum_name,
            type_args,
            variant,
            binding,
        } => {
            let ta = if type_args.is_empty() {
                String::new()
            } else {
                let ts: Vec<String> = type_args.iter().map(|t| t.display()).collect();
                format!("[{}]", ts.join(", "))
            };
            match binding {
                Some(b) => format!("{}{}.{}({})", enum_name, ta, variant, b),
                None => format!("{}{}.{}", enum_name, ta, variant),
            }
        }
        Pattern::EnumVariantNested {
            enum_name,
            type_args,
            variant,
            inner,
        } => {
            let ta = if type_args.is_empty() {
                String::new()
            } else {
                let ts: Vec<String> = type_args.iter().map(|t| t.display()).collect();
                format!("[{}]", ts.join(", "))
            };
            format!("{}{}.{}({})", enum_name, ta, variant, pattern_to_string(inner))
        }
        Pattern::OptSome(b) => match b {
            Some(name) => format!("Some({})", name),
            None => "Some(_)".to_string(),
        },
        Pattern::OptSomeNested(inner) => format!("Some({})", pattern_to_string(inner)),
        Pattern::OptNone => "None".to_string(),
        Pattern::ResOk(b) => match b {
            Some(name) => format!("Ok({})", name),
            None => "Ok(_)".to_string(),
        },
        Pattern::ResOkNested(inner) => format!("Ok({})", pattern_to_string(inner)),
        Pattern::ResErr(b) => match b {
            Some(name) => format!("Err({})", name),
            None => "Err(_)".to_string(),
        },
        Pattern::ResErrNested(inner) => format!("Err({})", pattern_to_string(inner)),
        Pattern::Int(n) => n.to_string(),
        Pattern::Str(s) => format!("{:?}", s),
        Pattern::Bind(name) => name.clone(),
        Pattern::Struct { name, fields } => {
            let fs: Vec<String> = fields
                .iter()
                .map(|(fname, fpat)| match fpat {
                    Pattern::Bind(b) if b == fname => fname.clone(),
                    _ => format!("{}: {}", fname, pattern_to_string(fpat)),
                })
                .collect();
            format!("{} {{ {} }}", name, fs.join(", "))
        }
        Pattern::Or(pats) => pats
            .iter()
            .map(pattern_to_string)
            .collect::<Vec<_>>()
            .join(" | "),
        Pattern::Wildcard => "_".to_string(),
    }
}

fn parenthesized(expr: &Expr) -> String {
    format!("({})", expr_to_string(expr))
}

/// Prints an operand of a binary or unary operator that binds with `prec`.
fn operand_to_string(expr: &Expr, prec: u8, is_right: bool) -> String {
    let needs_parens = match &expr.kind {
        // Every binary operator is left-associative.
        ExprKind::Binary { op, .. } => {
            op.precedence() < prec || (is_right && op.precedence() == prec)
        }
        ExprKind::If { .. } | ExprKind::MatchExpr { .. } | ExprKind::Closure { .. } => true,
        _ => false,
    };
    if needs_parens {
        parenthesized(expr)
    } else {
        expr_to_string(expr)
    }
}

/// Prints the expression before a `.field`, `.method()`, `[index]` or `?`.
fn postfix_base_to_string(expr: &Expr) -> String {
    match &expr.kind {
        ExprKind::Binary { .. }
        | ExprKind::Unary { .. }
        | ExprKind::Cast { .. }
        | ExprKind::If { .. }
        | ExprKind::MatchExpr { .. }
        | ExprKind::Closure { .. } => parenthesized(expr),
        _ => expr_to_string(expr),
    }
}

fn compound_op(kind: &TokenKind) -> Option<BinOp> {
    match kind {
        TokenKind::PlusEq => Some(BinOp::Add),
        TokenKind::MinusEq => Some(BinOp::Sub),
        TokenKind::StarEq => Some(BinOp::Mul),
        TokenKind::SlashEq => Some(BinOp::Div),
        TokenKind::PercentEq => Some(BinOp::Mod),
        _ => None,
    }
}

fn compound_value(op: BinOp, place: Expr, rhs: Expr, span: Span) -> Expr {
    Expr {
        kind: ExprKind::Binary {
            op,
            left: Box::new(place),
            right: Box::new(rhs),
        },
        span,
    }
}

/// Whether `expr` names a place reached through at least one index, such as `v[i]` or `v[i].name`.
fn is_index_place(expr: &Expr) -> bool {
    match &expr.kind {
        ExprKind::Index { .. } => true,
        ExprKind::FieldAccess { object, .. } => is_index_place(object),
        _ => false,
    }
}

pub fn expr_to_string(expr: &Expr) -> String {
    match &expr.kind {
        ExprKind::Int(n) => n.to_string(),
        ExprKind::Spawn(inner) => format!("spawn {}", expr_to_string(inner)),
        ExprKind::Await(inner) => format!("await {}", expr_to_string(inner)),
        ExprKind::UInt(n) => n.to_string(),
        ExprKind::Float(f) => f.clone(),
        ExprKind::Bool(b) => b.to_string(),
        ExprKind::Str(s) => format!("\"{}\"", escape_str(s)),
        ExprKind::FStr(parts) => {
            let mut out = String::from("f\"");
            for part in parts {
                match part {
                    FStrPart::Literal(s) => {
                        let esc = escape_str(s).replace('{', "{{").replace('}', "}}");
                        out.push_str(&esc);
                    }
                    FStrPart::Expr(e) => {
                        out.push('{');
                        out.push_str(&expr_to_string(e));
                        out.push('}');
                    }
                }
            }
            out.push('"');
            out
        }
        ExprKind::Ident(s) => s.clone(),
        ExprKind::Cast { expr, target_ty } => {
            format!("({} as {})", expr_to_string(expr), target_ty.display())
        }
        ExprKind::Unary { op, expr } => {
            let sym = match op {
                UnaryOp::Neg => "-",
                UnaryOp::Not => "!",
                UnaryOp::BitNot => "~",
            };
            format!("{}{}", sym, operand_to_string(expr, u8::MAX, false))
        }
        ExprKind::Binary { op, left, right } => {
            format!(
                "{} {} {}",
                operand_to_string(left, op.precedence(), false),
                op.symbol(),
                operand_to_string(right, op.precedence(), true)
            )
        }
        ExprKind::Call { callee, args } => {
            let a: Vec<String> = args.iter().map(expr_to_string).collect();
            format!("{}({})", callee, a.join(", "))
        }
        ExprKind::StructLit {
            name,
            type_args,
            fields,
        } => {
            let ta = if type_args.is_empty() {
                String::new()
            } else {
                let ts: Vec<String> = type_args.iter().map(|t| t.display()).collect();
                format!("[{}]", ts.join(", "))
            };
            let fs: Vec<String> = fields
                .iter()
                .map(|(k, v)| format!("{}: {}", k, expr_to_string(v)))
                .collect();
            format!("{}{} {{ {} }}", name, ta, fs.join(", "))
        }
        ExprKind::EnumLit {
            enum_name,
            type_args,
            variant,
            payload,
        } => {
            let ta = if type_args.is_empty() {
                String::new()
            } else {
                let ts: Vec<String> = type_args.iter().map(|t| t.display()).collect();
                format!("[{}]", ts.join(", "))
            };
            match payload {
                Some(p) => format!("{}{}.{}({})", enum_name, ta, variant, expr_to_string(p)),
                None => format!("{}{}.{}", enum_name, ta, variant),
            }
        }
        ExprKind::FieldAccess { object, field } => {
            format!("{}.{}", postfix_base_to_string(object), field)
        }
        ExprKind::MethodCall {
            receiver,
            method,
            args,
        } => {
            let a: Vec<String> = args.iter().map(expr_to_string).collect();
            if method == SLICE_METHOD {
                format!("{}[{}]", postfix_base_to_string(receiver), a.join(".."))
            } else {
                format!("{}.{}({})", postfix_base_to_string(receiver), method, a.join(", "))
            }
        }
        ExprKind::Index { object, index } => {
            format!("{}[{}]", postfix_base_to_string(object), expr_to_string(index))
        }
        ExprKind::VecLit { elem_ty, elems } => {
            if elems.is_empty() {
                if let Some(t) = elem_ty {
                    return format!("vec[{}]()", t.display());
                }
            }
            let es: Vec<String> = elems.iter().map(expr_to_string).collect();
            format!("[{}]", es.join(", "))
        }
        ExprKind::MapLit { key_ty, val_ty } => format!("map[{}, {}]()", key_ty.display(), val_ty.display()),
        ExprKind::Range {
            start,
            end,
            inclusive,
        } => {
            let op = if *inclusive { "..=" } else { ".." };
            format!("{}{}{}", expr_to_string(start), op, expr_to_string(end))
        }
        ExprKind::OptSome(inner) => format!("Some({})", expr_to_string(inner)),
        ExprKind::OptNone => "None".to_string(),
        ExprKind::ResOk(inner) => format!("Ok({})", expr_to_string(inner)),
        ExprKind::ResErr(inner) => format!("Err({})", expr_to_string(inner)),
        ExprKind::Try(inner) => format!("{}?", postfix_base_to_string(inner)),
        ExprKind::Closure { .. } => crate::fmt::closure_to_string(expr),
        ExprKind::If {
            cond,
            then_expr,
            else_expr,
        } => {
            let tail = match else_expr.kind {
                ExprKind::If { .. } => expr_to_string(else_expr),
                _ => format!("{{ {} }}", expr_to_string(else_expr)),
            };
            format!(
                "if {} {{ {} }} else {tail}",
                expr_to_string(cond),
                expr_to_string(then_expr)
            )
        }
        ExprKind::MatchExpr { scrutinee, arms } => {
            let a: Vec<String> = arms
                .iter()
                .map(|arm| {
                    format!(
                        "{} => {}",
                        pattern_to_string(&arm.pattern),
                        expr_to_string(&arm.expr)
                    )
                })
                .collect();
            format!("match {} {{ {} }}", expr_to_string(scrutinee), a.join(", "))
        }
    }
}

pub fn escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lexer::tokenize;

    fn parse_src(src: &str) -> Result<Module, Vec<Diagnostic>> {
        let tokens = tokenize("test.nc", src).expect("lex failed");
        parse_module("test.nc", &tokens)
    }

    #[test]
    fn test_while_and_for_with_invariant() {
        let m = parse_src(
            r#"
mod inv_parse
fn f(xs: vec[i64]) -> i64 {
    let mut i = 0
    while i < 10 invariant i >= 0 {
        i = i + 1
    }
    for x in xs invariant x >= 0 {
        i = i + x
    }
    i
}
"#,
        )
        .expect("parse failed");

        let body = &m.functions[0].body;
        match &body[1] {
            Stmt::While { invariants, .. } => assert_eq!(invariants.len(), 1),
            other => panic!("expected While, got {:?}", other),
        }
        match &body[2] {
            Stmt::For { invariants, .. } => assert_eq!(invariants.len(), 1),
            other => panic!("expected For, got {:?}", other),
        }
    }

    #[test]
    fn test_multiple_loop_invariants_parse_and_format() {
        let src = r#"
mod inv_multi
fn f(xs: vec[i64]) -> i64 {
    let mut i = 0
    while i < 10 invariant i >= 0 invariant i <= 10 {
        i = i + 1
    }
    for x in 0..10 invariant x >= 0, x < 10 {
        i = i + x
    }
    i
}
"#;
        let m = parse_src(src).expect("parse failed");
        let body = &m.functions[0].body;
        match &body[1] {
            Stmt::While { invariants, .. } => assert_eq!(invariants.len(), 2),
            other => panic!("expected While, got {:?}", other),
        }
        match &body[2] {
            Stmt::For { invariants, .. } => assert_eq!(invariants.len(), 2),
            other => panic!("expected For, got {:?}", other),
        }
        let formatted = crate::fmt::format_source(src, &m).expect("formatting must succeed");
        let m2 = parse_src(&formatted).expect("formatted source must re-parse");
        match &m2.functions[0].body[1] {
            Stmt::While { invariants, .. } => assert_eq!(invariants.len(), 2),
            other => panic!("expected While after fmt, got {:?}", other),
        }
        match &m2.functions[0].body[2] {
            Stmt::For { invariants, .. } => assert_eq!(invariants.len(), 2),
            other => panic!("expected For after fmt, got {:?}", other),
        }
    }

    #[test]
    fn test_while_and_for_without_invariant_backcompat() {
        let m = parse_src(
            r#"
mod inv_none
fn f(xs: vec[i64], invariant: bool) -> i64 {
    let mut i = 0
    while invariant {
        i = i + 1
    }
    for x in xs {
        i = i + x
    }
    i
}
"#,
        )
        .expect("parse failed");

        let body = &m.functions[0].body;
        match &body[1] {
            Stmt::While { invariants, .. } => assert!(invariants.is_empty()),
            other => panic!("expected While, got {:?}", other),
        }
        match &body[2] {
            Stmt::For { invariants, .. } => assert!(invariants.is_empty()),
            other => panic!("expected For, got {:?}", other),
        }
    }

    #[test]
    fn test_parse_derive_json_and_preserve_no_heap() {
        let m = parse_src(
            r#"
mod derive_json_test

#[derive(Json)]
struct User {
    id: i64,
    name: str,
}

@derive(Json)
struct Config {
    enabled: bool,
}

#[no_heap]
#[derive(Json,)]
struct StackedA {
    x: i64,
}

@no_heap
@derive(Json)
struct StackedB {
    y: i64,
}

#[no_heap]
fn pure_add(a: i64, b: i64) -> i64 {
    a + b
}

@no_heap
fn pure_sub(a: i64, b: i64) -> i64 {
    a - b
}
"#,
        )
        .expect("parse failed");

        assert_eq!(m.structs.len(), 4);
        assert_eq!(m.structs[0].name, "User");
        assert_eq!(m.structs[0].derives, vec!["Json".to_string()]);
        assert_eq!(m.structs[1].name, "Config");
        assert_eq!(m.structs[1].derives, vec!["Json".to_string()]);
        assert_eq!(m.structs[2].name, "StackedA");
        assert_eq!(m.structs[2].derives, vec!["Json".to_string()]);
        assert_eq!(m.structs[3].name, "StackedB");
        assert_eq!(m.structs[3].derives, vec!["Json".to_string()]);

        assert_eq!(m.functions.len(), 2);
        assert!(m.functions[0].is_no_heap);
        assert!(m.functions[1].is_no_heap);
    }

    #[test]
    fn test_parse_derive_on_fn_rejected() {
        let diags = parse_src(
            r#"
mod derive_bad
#[derive(Json)]
fn nope() -> i64 { 1 }
"#,
        )
        .expect_err("expected parse error for derive on fn");
        assert!(
            diags
                .iter()
                .any(|d| d.message.contains("only supported on struct and enum declarations")),
            "unexpected diags: {:?}",
            diags
        );
    }
}

