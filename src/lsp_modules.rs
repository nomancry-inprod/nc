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
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Read;
use std::path::{Component, Path, PathBuf, Prefix};
use std::rc::Rc;

/// Open documents: URI to text. They win over the file on disk.
pub type Docs = HashMap<String, String>;

/// Upper bounds on what one request reads from disk. A project is untrusted input: opening
/// it must not make the editor read without limit.
const MAX_PROJECT_FILES: usize = 4000;
const MAX_FILE_BYTES: u64 = 4 << 20;
const MAX_REQUEST_BYTES: u64 = 128 << 20;

#[derive(Debug, Clone)]
pub struct SourceFile {
    /// Name that an `import` statement uses for this module.
    pub import_name: String,
    /// `None` for a module built into the compiler, which has no file to open.
    pub uri: Option<String>,
    pub text: Rc<str>,
    path: PathBuf,
    /// Identity of the file, from `path_key`.
    key: String,
}

impl SourceFile {
    pub fn parse(&self) -> Option<Module> {
        let name = self.path.to_string_lossy();
        let tokens = lexer::tokenize(&name, &self.text).ok()?;
        parser::parse_module(&name, &tokens).ok()
    }

    pub fn same_file(&self, other: &SourceFile) -> bool {
        self.key == other.key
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

/// Whether opening `path` would contact another host, or a device, that `root` is not on.
/// On Windows that alone sends the user's credentials to the host, so a dependency path
/// must pass this before anything touches it.
fn leaves_host(path: &Path, root: &Path) -> bool {
    let prefix = |p: &Path| match p.components().next() {
        Some(Component::Prefix(prefix)) => Some(prefix.as_os_str().to_ascii_lowercase()),
        _ => None,
    };
    match path.components().next() {
        Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)) => false,
        Some(Component::Prefix(_)) => prefix(path) != prefix(root),
        _ => false,
    }
}

/// Whether following the links in `path` would leave this host. Links are read, never
/// followed, so the answer itself contacts nobody. Directories in `trusted` are not checked:
/// the user opened a file there, whatever links lead to it.
fn links_leave_host(path: &Path, trusted: &HashSet<PathBuf>) -> bool {
    fn walk(path: &Path, trusted: &HashSet<PathBuf>, links_left: usize) -> bool {
        let mut current = PathBuf::new();
        for component in path.components() {
            current.push(component);
            if trusted.contains(&current) {
                continue;
            }
            let Ok(target) = std::fs::read_link(&current) else {
                continue;
            };
            let target = current.parent().unwrap_or(Path::new("")).join(target);
            if links_left == 0 || leaves_host(&target, path) || walk(&target, trusted, links_left - 1) {
                return true;
            }
            current = target;
        }
        false
    }
    cfg!(windows) && walk(path, trusted, 16)
}

/// The text of a regular file of at most `limit` bytes.
fn read_text(path: &Path, limit: u64) -> Option<String> {
    // Checked before opening: opening a FIFO would block.
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > limit {
        return None;
    }
    let mut text = String::new();
    // The file may have grown since, so the read is bounded too.
    let read = std::fs::File::open(path).ok()?.take(limit + 1).read_to_string(&mut text).ok()?;
    (read as u64 <= limit).then_some(text)
}

/// Everything one request needs to resolve files; build it once per request. Caches what it
/// reads, and finds nothing more once the request's read budget is spent.
pub struct Workspace<'a> {
    open: HashMap<String, (&'a str, &'a str)>,
    /// Directories that hold an open document, and their ancestors.
    trusted: HashSet<PathBuf>,
    files: RefCell<HashMap<PathBuf, Option<SourceFile>>>,
    projects: RefCell<HashMap<Option<PathBuf>, Rc<Project>>>,
    /// Resolved imports, by project root and file.
    imports: RefCell<HashMap<(Option<PathBuf>, String), Rc<[SourceFile]>>>,
    files_left: Cell<usize>,
    bytes_left: Cell<u64>,
}

impl<'a> Workspace<'a> {
    pub fn new(docs: &'a Docs) -> Self {
        let open = docs
            .iter()
            .filter_map(|(uri, text)| Some((path_key(&uri_to_fs_path(uri)?), (uri.as_str(), text.as_str()))))
            .collect();
        let paths = docs.keys().filter_map(|uri| uri_to_fs_path(uri));
        let trusted = paths.flat_map(|p| p.ancestors().skip(1).map(Path::to_path_buf).collect::<Vec<_>>()).collect();
        Self {
            open,
            trusted,
            files: RefCell::default(),
            projects: RefCell::default(),
            imports: RefCell::default(),
            files_left: Cell::new(MAX_PROJECT_FILES),
            bytes_left: Cell::new(MAX_REQUEST_BYTES),
        }
    }

    /// The open document `uri` as a source file.
    pub fn document(&self, uri: &str, text: &str) -> Option<SourceFile> {
        let path = uri_to_fs_path(uri)?;
        Some(SourceFile {
            import_name: path.file_stem()?.to_string_lossy().into_owned(),
            uri: Some(uri.to_string()),
            text: text.into(),
            key: path_key(&path),
            path,
        })
    }

    fn read(&self, import_name: &str, path: PathBuf) -> Option<SourceFile> {
        let cached = self.files.borrow().get(&path).cloned();
        let file = cached.unwrap_or_else(|| {
            let file = self.load(&path);
            self.files.borrow_mut().insert(path, file.clone());
            file
        })?;
        Some(SourceFile { import_name: import_name.to_string(), ..file })
    }

    fn load(&self, path: &Path) -> Option<SourceFile> {
        if links_leave_host(path, &self.trusted) {
            return None;
        }
        let key = path_key(path);
        let (uri, text) = match self.open.get(&key) {
            Some((uri, text)) => (uri.to_string(), Rc::from(*text)),
            None => {
                let files_left = self.files_left.get().checked_sub(1)?;
                let text = read_text(path, MAX_FILE_BYTES.min(self.bytes_left.get()))?;
                self.files_left.set(files_left);
                self.bytes_left.set(self.bytes_left.get() - text.len() as u64);
                (fs_path_to_uri(path), Rc::from(text))
            }
        };
        Some(SourceFile { import_name: String::new(), uri: Some(uri), text, path: path.to_path_buf(), key })
    }

    fn project_of(&self, file: &Path) -> Rc<Project> {
        let has_manifest = |dir: &&Path| {
            let manifest = dir.join("nc.toml");
            !links_leave_host(&manifest, &self.trusted) && manifest.is_file()
        };
        let root = file.ancestors().skip(1).find(has_manifest).map(Path::to_path_buf);
        let mut projects = self.projects.borrow_mut();
        projects.entry(root.clone()).or_insert_with(|| Rc::new(Project::load(root, &self.trusted))).clone()
    }

    fn imports_of(&self, file: &SourceFile, project: &Project) -> Rc<[SourceFile]> {
        let id = (project.root.clone(), file.key.clone());
        if let Some(found) = self.imports.borrow().get(&id) {
            return found.clone();
        }
        let found: Rc<[SourceFile]> = import_names(&file.text)
            .iter()
            .filter_map(|name| self.resolve(&file.path, name, project))
            .collect();
        self.imports.borrow_mut().insert(id, found.clone());
        found
    }

    fn resolve(&self, importer: &Path, name: &str, project: &Project) -> Option<SourceFile> {
        let dir = importer.parent()?;
        self.read(name, dir.join(format!("{name}.nc")))
            .or_else(|| self.read(name, project.dependency(dir, name)?))
            .or_else(|| builtin(name))
            // Layouts the loader does not accept, kept for go-to-definition.
            .or_else(|| self.read(name, dir.join(name).join("lib.nc")))
            .or_else(|| self.read(name, dir.join("src").join(format!("{name}.nc"))))
    }

    /// Modules whose public symbols `file` can use: its imports and what they import,
    /// nearest first.
    pub fn visible_modules(&self, file: &SourceFile) -> Vec<SourceFile> {
        let project = self.project_of(&file.path);
        let mut seen = HashSet::from([file.key.clone()]);
        let mut found: Vec<SourceFile> = Vec::new();
        let mut queue = VecDeque::from([file.clone()]);
        while let Some(current) = queue.pop_front() {
            for module in self.imports_of(&current, &project).iter() {
                if seen.insert(module.key.clone()) {
                    queue.push_back(module.clone());
                    found.push(module.clone());
                }
            }
        }
        found
    }

    /// Modules that `file` could name in a new `import` without creating a cycle.
    pub fn importable_modules(&self, file: &SourceFile) -> Vec<SourceFile> {
        let project = self.project_of(&file.path);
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
        let project = self.project_of(&file.path);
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
                } else if name.ends_with(".nc") && !links_leave_host(&entry.path(), &self.trusted) {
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
    fn load(root: Option<PathBuf>, trusted: &HashSet<PathBuf>) -> Self {
        let Some(root) = root else {
            return Self::default();
        };
        let manifest_path = root.join("nc.toml");
        let small = std::fs::metadata(&manifest_path).is_ok_and(|m| m.len() <= MAX_FILE_BYTES);
        let Some(manifest) = small.then(|| Manifest::load(&manifest_path).ok()).flatten() else {
            return Self { root: Some(root), ..Self::default() };
        };
        // `nc check` verifies the locked checksums; an editor only needs to find the files.
        let lock_path = root.join("nc.lock");
        let mut locked = Some(&lock_path)
            .filter(|path| !links_leave_host(path, trusted))
            .and_then(|path| read_text(path, MAX_FILE_BYTES))
            .and_then(|content| lockfile::parse_lockfile(&lock_path, &content).ok())
            .unwrap_or_default();
        // `from_locked` canonicalizes these directories.
        locked.retain(|dep| {
            let version = crate::pkg::sanitize_dep_name(dep.version.as_deref().unwrap_or_default());
            let packages = root.join(".nc").join("packages");
            let dir = packages.join(crate::pkg::sanitize_dep_name(&dep.name)).join(version);
            !links_leave_host(&dir, trusted)
        });
        Self {
            context: LoadContext::from_locked(&root, &manifest, &locked),
            dependencies: manifest.dependencies.keys().cloned().collect(),
            root: Some(root),
        }
    }

    /// Entry file of the dependency that code in `dir` calls `name`.
    fn dependency(&self, dir: &Path, name: &str) -> Option<PathBuf> {
        let path = self.context.resolve_alias(dir, name)?;
        (!leaves_host(&path, self.root.as_deref()?)).then_some(path)
    }
}

fn builtin(name: &str) -> Option<SourceFile> {
    let (_, text) = loader::builtin_modules().find(|(n, _)| *n == name)?;
    let key = format!("<builtin>/{name}.nc");
    Some(SourceFile {
        import_name: name.to_string(),
        uri: None,
        text: text.into(),
        path: PathBuf::from(&key),
        key,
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

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_project(label: &str, files: &[(&str, &str)]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("nc_lsp_modules_{label}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for (name, text) in files {
            std::fs::write(dir.join(name), text).unwrap();
        }
        dir
    }

    #[test]
    fn imports_stop_when_the_read_budget_is_spent() {
        let files = [("b.nc", "mod b\nimport c\n"), ("c.nc", "mod c\nimport d\n"), ("d.nc", "mod d\n")];
        let dir = temp_project("budget", &files);
        let docs = Docs::new();
        let visible = |files: usize, bytes: u64| {
            let workspace = Workspace::new(&docs);
            workspace.files_left.set(files);
            workspace.bytes_left.set(bytes);
            let uri = fs_path_to_uri(&dir.join("a.nc"));
            let main = workspace.document(&uri, "mod a\nimport b\n").unwrap();
            workspace.visible_modules(&main).len()
        };
        assert_eq!(visible(100, 1000), 3);
        assert_eq!(visible(2, 1000), 2);
        assert_eq!(visible(100, 20), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn only_regular_files_within_the_limit_are_read() {
        let dir = temp_project("limit", &[("a.nc", "12345")]);
        assert_eq!(read_text(&dir.join("a.nc"), 5).as_deref(), Some("12345"));
        assert_eq!(read_text(&dir.join("a.nc"), 4), None);
        assert_eq!(read_text(&dir, 1 << 20), None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn dependency_paths_cannot_reach_another_host() {
        let root = Path::new(r"C:\work\app");
        for path in [r"\\evil\share\lib.nc", "//evil/share/lib.nc", r"\\?\UNC\evil\share\lib.nc", r"\\.\pipe\x"] {
            assert!(leaves_host(&root.join(path), root), "{path}");
        }
        for path in ["../lib/lib.nc", r"D:\lib\lib.nc", r"\\?\D:\lib\lib.nc"] {
            assert!(!leaves_host(&root.join(path), root), "{path}");
        }
        let share = Path::new(r"\\Files\code\app");
        assert!(!leaves_host(&share.join("lib.nc"), share));
        assert!(leaves_host(Path::new(r"\\evil\code\lib.nc"), share));
    }

    #[cfg(windows)]
    #[test]
    fn links_cannot_reach_another_host() {
        use std::os::windows::fs::{symlink_dir, symlink_file};
        let dir = temp_project("links", &[("real.nc", "mod real\n")]);
        // Creating links needs developer mode or an administrator; CI runs as one.
        if symlink_file("real.nc", dir.join("local.nc")).is_err() {
            assert!(std::env::var_os("CI").is_none(), "CI must be able to create links");
            return;
        }
        symlink_file(r"\\nc-test.invalid\share\x.nc", dir.join("remote.nc")).unwrap();
        symlink_file("remote.nc", dir.join("chain.nc")).unwrap();
        symlink_dir(r"\\nc-test.invalid\share", dir.join("vendor")).unwrap();
        let leaves = |name: &str| links_leave_host(&dir.join(name), &HashSet::new());
        assert!(!leaves("real.nc") && !leaves("local.nc"));
        assert!(leaves("remote.nc") && leaves("chain.nc") && leaves(r"vendor\lib.nc"));
        assert!(!links_leave_host(&dir.join(r"vendor\lib.nc"), &HashSet::from([dir.join("vendor")])));

        let docs = Docs::new();
        let workspace = Workspace::new(&docs);
        let text = "mod a\nimport remote\nimport chain\nimport local\n";
        let main = workspace.document(&fs_path_to_uri(&dir.join("a.nc")), text).unwrap();
        let names: Vec<String> = workspace.visible_modules(&main).into_iter().map(|m| m.import_name).collect();
        assert_eq!(names, ["local"]);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
