//! Finds the modules behind `import` statements for the language server, so hover,
//! definition, references and quick fixes can cross files.
//!
//! Unlike `loader`, this never fails: it works on unsaved buffers and half-typed code, and
//! skips whatever does not resolve or parse. Import names resolve in the loader's order.

use crate::ast::Module;
use crate::lexer::{self, Token, TokenKind};
use crate::loader::{self, LoadContext};
use crate::manifest::Manifest;
use crate::{lockfile, parser};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

/// Open documents: URI to text. They win over the file on disk.
pub type Docs = HashMap<String, String>;

/// Upper bound on files read for one request.
const MAX_PROJECT_FILES: usize = 4000;

#[derive(Debug, Clone)]
pub struct SourceFile {
    /// Name that an `import` statement uses for this module.
    pub import_name: String,
    /// `None` for a module built into the compiler, which has no file to open.
    pub uri: Option<String>,
    pub text: String,
    path: PathBuf,
}

impl SourceFile {
    pub fn parse(&self) -> Option<Module> {
        let name = self.path.to_string_lossy();
        let tokens = lexer::tokenize(&name, &self.text).ok()?;
        parser::parse_module(&name, &tokens).ok()
    }

    pub fn same_file(&self, other: &SourceFile) -> bool {
        path_key(&self.path) == path_key(&other.path)
    }
}

pub fn uri_to_fs_path(uri: &str) -> Option<PathBuf> {
    let raw = uri.strip_prefix("file://")?.as_bytes();
    let mut bytes = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        let escaped = (raw[i] == b'%')
            .then(|| raw.get(i + 1..i + 3))
            .flatten()
            .and_then(|hex| std::str::from_utf8(hex).ok())
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        bytes.push(escaped.unwrap_or(raw[i]));
        i += if escaped.is_some() { 3 } else { 1 };
    }
    let decoded = String::from_utf8(bytes).ok()?;
    let has_drive = cfg!(windows) && decoded.starts_with('/') && decoded.as_bytes().get(2) == Some(&b':');
    Some(PathBuf::from(if has_drive { &decoded[1..] } else { &decoded }))
}

pub fn fs_path_to_uri(path: &Path) -> String {
    let norm = path.to_string_lossy().replace('\\', "/");
    let mut uri = String::from(if norm.starts_with('/') { "file://" } else { "file:///" });
    for b in norm.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'/' | b':' | b'-' | b'_' | b'.' | b'~') {
            uri.push(b as char);
        } else {
            uri.push_str(&format!("%{b:02X}"));
        }
    }
    uri
}

/// Identity of a file, however its path is spelled.
fn path_key(path: &Path) -> String {
    // A file that is open but not saved yet still has a directory to canonicalize.
    let unsaved = || Some(std::fs::canonicalize(path.parent()?).ok()?.join(path.file_name()?));
    let canon = std::fs::canonicalize(path).ok().or_else(unsaved).unwrap_or_else(|| path.to_path_buf());
    let key = canon.to_string_lossy().replace('\\', "/");
    if cfg!(windows) { key.to_ascii_lowercase() } else { key }
}

/// Everything one request needs to resolve files; build it once per request.
pub struct Workspace<'a> {
    open: HashMap<String, (&'a str, &'a str)>,
}

impl<'a> Workspace<'a> {
    pub fn new(docs: &'a Docs) -> Self {
        let open = docs
            .iter()
            .filter_map(|(uri, text)| Some((path_key(&uri_to_fs_path(uri)?), (uri.as_str(), text.as_str()))))
            .collect();
        Self { open }
    }

    /// The open document `uri` as a source file.
    pub fn document(&self, uri: &str, text: &str) -> Option<SourceFile> {
        let path = uri_to_fs_path(uri)?;
        Some(SourceFile {
            import_name: path.file_stem()?.to_string_lossy().into_owned(),
            uri: Some(uri.to_string()),
            text: text.to_string(),
            path,
        })
    }

    fn read(&self, import_name: &str, path: PathBuf) -> Option<SourceFile> {
        let (uri, text) = match self.open.get(&path_key(&path)) {
            Some((uri, text)) => (uri.to_string(), text.to_string()),
            None => (fs_path_to_uri(&path), std::fs::read_to_string(&path).ok()?),
        };
        Some(SourceFile { import_name: import_name.to_string(), uri: Some(uri), text, path })
    }

    fn resolve(&self, importer: &Path, name: &str, project: &Project) -> Option<SourceFile> {
        let dir = importer.parent()?;
        self.read(name, dir.join(format!("{name}.nc")))
            .or_else(|| self.read(name, project.context.resolve_alias(dir, name)?))
            .or_else(|| builtin(name))
            // Layouts the loader does not accept, kept for go-to-definition.
            .or_else(|| self.read(name, dir.join(name).join("lib.nc")))
            .or_else(|| self.read(name, dir.join("src").join(format!("{name}.nc"))))
    }

    /// Modules whose public symbols `file` can use: its imports and what they import,
    /// nearest first.
    pub fn visible_modules(&self, file: &SourceFile) -> Vec<SourceFile> {
        let project = Project::of(&file.path);
        let mut seen = HashSet::from([path_key(&file.path)]);
        let mut found: Vec<SourceFile> = Vec::new();
        let mut queue = VecDeque::from([file.clone()]);
        while let Some(current) = queue.pop_front() {
            for name in import_names(&current.text) {
                let Some(module) = self.resolve(&current.path, &name, &project) else {
                    continue;
                };
                if seen.insert(path_key(&module.path)) {
                    queue.push_back(module.clone());
                    found.push(module);
                }
            }
        }
        found
    }

    /// Modules that `file` could name in a new `import` without creating a cycle.
    pub fn importable_modules(&self, file: &SourceFile) -> Vec<SourceFile> {
        let project = Project::of(&file.path);
        let imported: HashSet<String> = import_names(&file.text).into_iter().collect();
        let mut names: Vec<String> = file
            .path
            .parent()
            .map(|dir| self.nc_files(dir, false))
            .unwrap_or_default()
            .iter()
            .filter_map(|p| Some(p.file_stem()?.to_string_lossy().into_owned()))
            .collect();
        names.sort();
        names.extend(project.dependencies.iter().cloned());
        names.extend(loader::builtin_modules().map(|(name, _)| name.to_string()));
        let mut seen = HashSet::new();
        names
            .into_iter()
            .filter(|n| is_import_name(n) && !imported.contains(n) && seen.insert(n.clone()))
            .filter_map(|n| self.resolve(&file.path, &n, &project))
            .filter(|m| !m.same_file(file) && !self.visible_modules(m).iter().any(|v| v.same_file(file)))
            .collect()
    }

    /// Source files of the project that holds `file`: everything under the nearest
    /// `nc.toml`, or only the file's own directory when there is none.
    pub fn project_files(&self, file: &SourceFile) -> Vec<SourceFile> {
        let project = Project::of(&file.path);
        let paths = match (&project.root, file.path.parent()) {
            (Some(root), _) => self.nc_files(root, true),
            (None, Some(dir)) => self.nc_files(dir, false),
            (None, None) => Vec::new(),
        };
        paths
            .into_iter()
            .filter_map(|p| {
                let name = p.file_stem()?.to_string_lossy().into_owned();
                self.read(&name, p)
            })
            .collect()
    }

    /// `.nc` files in `dir`, on disk or open but not saved yet.
    fn nc_files(&self, dir: &Path, recursive: bool) -> Vec<PathBuf> {
        let mut files = Vec::new();
        let mut pending = vec![dir.to_path_buf()];
        while let Some(current) = pending.pop() {
            let Ok(entries) = std::fs::read_dir(&current) else {
                continue;
            };
            for entry in entries.flatten() {
                if files.len() >= MAX_PROJECT_FILES {
                    return files;
                }
                // `file_type` does not follow links, so a link cannot make this loop.
                let Ok(kind) = entry.file_type() else { continue };
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if kind.is_dir() {
                    if recursive && !name.starts_with('.') && name != "target" && name != "node_modules" {
                        pending.push(entry.path());
                    }
                } else if name.ends_with(".nc") {
                    files.push(entry.path());
                }
            }
        }
        let on_disk: HashSet<String> = files.iter().map(|p| path_key(p)).collect();
        let dir_key = path_key(dir);
        for (key, (uri, _)) in &self.open {
            let inside = key.strip_prefix(&dir_key).and_then(|rest| rest.strip_prefix('/'));
            let in_scope = inside.is_some_and(|rest| rest.ends_with(".nc") && (recursive || !rest.contains('/')));
            if in_scope && !on_disk.contains(key) {
                files.extend(uri_to_fs_path(uri));
            }
        }
        files.sort();
        files
    }
}

/// The nearest `nc.toml` above a file.
#[derive(Default)]
struct Project {
    root: Option<PathBuf>,
    context: LoadContext,
    dependencies: Vec<String>,
}

impl Project {
    fn of(file: &Path) -> Self {
        let Some(root) = file.ancestors().skip(1).find(|d| d.join("nc.toml").is_file()) else {
            return Self::default();
        };
        let Ok(manifest) = Manifest::load(&root.join("nc.toml")) else {
            return Self { root: Some(root.to_path_buf()), ..Self::default() };
        };
        // `nc check` verifies the locked checksums; an editor only needs to find the files.
        let lock_path = root.join("nc.lock");
        let locked = std::fs::read_to_string(&lock_path)
            .ok()
            .and_then(|content| lockfile::parse_lockfile(&lock_path, &content).ok())
            .unwrap_or_default();
        Self {
            root: Some(root.to_path_buf()),
            context: LoadContext::from_locked(root, &manifest, &locked),
            dependencies: manifest.dependencies.keys().cloned().collect(),
        }
    }
}

fn builtin(name: &str) -> Option<SourceFile> {
    let (_, text) = loader::builtin_modules().find(|(n, _)| *n == name)?;
    Some(SourceFile {
        import_name: name.to_string(),
        uri: None,
        text: text.to_string(),
        path: PathBuf::from(format!("<builtin>/{name}.nc")),
    })
}

fn import_names(text: &str) -> Vec<String> {
    lexer::tokenize("", text)
        .map(|tokens| loader::scan_imports(&tokens).into_iter().map(|i| i.name).collect())
        .unwrap_or_default()
}

fn is_import_name(name: &str) -> bool {
    matches!(
        lexer::tokenize("", name).as_deref(),
        Ok([Token { kind: TokenKind::Ident(_), .. }, Token { kind: TokenKind::Eof, .. }])
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolKind {
    /// Function, type, trait or constant: used by its bare name.
    Item,
    /// Method or enum variant: may follow a `.`.
    Member,
}

/// A symbol that `module` declares, and whether importers can use it.
pub fn declared_symbol(module: &Module, ident: &str) -> Option<(SymbolKind, bool)> {
    let items = (module.functions.iter().map(|f| (&f.name, f.is_pub && f.name != "main")))
        .chain(module.structs.iter().map(|s| (&s.name, s.is_pub)))
        .chain(module.enums.iter().map(|e| (&e.name, e.is_pub)))
        .chain(module.consts.iter().map(|c| (&c.name, c.is_pub)))
        // The loader exports every trait, impl and opaque type.
        .chain(module.traits.iter().map(|t| (&t.name, true)))
        .chain(module.opaque_types.iter().map(|o| (&o.name, true)));
    let members = (module.enums.iter())
        .flat_map(|e| e.variants.iter().map(|v| (&v.name, e.is_pub)))
        .chain(module.impls.iter().flat_map(|i| i.methods.iter().map(|m| (&m.name, true))));
    items
        .map(|(name, public)| (name, SymbolKind::Item, public))
        .chain(members.map(|(name, public)| (name, SymbolKind::Member, public)))
        .find(|(name, ..)| *name == ident)
        .map(|(_, kind, public)| (kind, public))
}

/// The tokens of `text`, with those inside `f"{...}"` in place of each f-string.
fn tokens_with_interpolation(text: &str) -> Vec<Token> {
    let Ok(tokens) = lexer::tokenize("", text) else {
        return Vec::new();
    };
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::with_capacity(tokens.len());
    for token in tokens {
        if !matches!(token.kind, TokenKind::FStr(_)) {
            out.push(token);
            continue;
        }
        // The token holds unescaped text, so columns come from the source line.
        let line = lines.get(token.span.line - 1).copied().unwrap_or("");
        let chars: Vec<char> = line.chars().collect();
        let mut i = token.span.col + 1; // past `f"`
        while i < chars.len() && chars[i] != '"' {
            if chars[i] == '\\' || (chars[i] == '{' && chars.get(i + 1) == Some(&'{')) {
                i += 2;
                continue;
            }
            if chars[i] == '{' {
                let start = i + 1;
                let end = (start..chars.len()).find(|&j| chars[j] == '}').unwrap_or(chars.len());
                let inner: String = chars[start..end].iter().collect();
                for mut t in lexer::tokenize("", &inner).unwrap_or_default() {
                    if t.kind != TokenKind::Eof {
                        t.span.line = token.span.line;
                        t.span.col += start;
                        out.push(t);
                    }
                }
                i = end;
            }
            i += 1;
        }
    }
    out
}

/// Zero-based line, column and length of each use of a module-level symbol. Fields, and
/// functions that bind the same name to a parameter or a local, are left out.
pub fn symbol_uses(text: &str, ident: &str, kind: SymbolKind) -> Vec<(usize, usize, usize)> {
    let tokens = tokens_with_interpolation(text);
    let is_ident = |t: &Token| matches!(&t.kind, TokenKind::Ident(name) if name == ident);
    let mut uses = Vec::new();
    let mut depth = 0usize;
    let mut item_start = 0usize;
    for end in 0..tokens.len() {
        match tokens[end].kind {
            TokenKind::LBrace => depth += 1,
            TokenKind::RBrace => depth = depth.saturating_sub(1),
            _ => {}
        }
        let closes_item = depth == 0 && tokens[end].kind == TokenKind::RBrace;
        if !closes_item && end + 1 != tokens.len() {
            continue;
        }
        let item = &tokens[item_start..=end];
        item_start = end + 1;
        let before = |i: usize| i.checked_sub(1).map(|p| &item[p].kind);
        let after_const = |i: usize| matches!(before(i), Some(TokenKind::Ident(word)) if word == "const");
        let is_label = |i: usize| {
            item.get(i + 1).is_some_and(|t| t.kind == TokenKind::Colon) && !after_const(i)
        };
        let body = item.iter().position(|t| t.kind == TokenKind::LBrace).unwrap_or(item.len());
        let binds = |i: usize| {
            matches!(before(i), Some(TokenKind::Let | TokenKind::Mut | TokenKind::For))
                || (i < body && is_label(i))
        };
        let is_fn = |t: &Token| t.kind == TokenKind::Fn;
        let shadowed = kind == SymbolKind::Item
            && item.iter().any(is_fn)
            && item.iter().enumerate().any(|(i, t)| is_ident(t) && binds(i));
        if shadowed {
            continue;
        }
        for (i, token) in item.iter().enumerate().filter(|(_, t)| is_ident(t)) {
            let is_field = is_label(i) || before(i) == Some(&TokenKind::Dot);
            if kind == SymbolKind::Member || !is_field {
                uses.push((
                    token.span.line.saturating_sub(1),
                    token.span.col.saturating_sub(1),
                    ident.len(),
                ));
            }
        }
    }
    uses
}
