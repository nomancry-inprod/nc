use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn nc_bin() -> &'static str {
    env!("CARGO_BIN_EXE_nc")
}

fn stdout_norm(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n")
}

fn stderr_norm(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).replace("\r\n", "\n")
}

struct TempCase {
    dir: PathBuf,
}

impl TempCase {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "nc_typed_routing_{}_{}",
            label,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self { dir }
    }

    fn write_file(&self, name: &str, content: &str) -> PathBuf {
        let path = self.dir.join(name);
        fs::write(&path, content).expect("write .nc fixture");
        path
    }

    fn run_nc(&self, subcmd: &str, file: &PathBuf) -> std::process::Output {
        Command::new(nc_bin())
            .args([subcmd, file.to_str().expect("utf-8 fixture path")])
            .output()
            .expect("invoke nc binary")
    }
}

impl Drop for TempCase {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn typed_routes_generate_openapi_document() {
    let case = TempCase::new("openapi");
    let src = r#"mod notes

#[derive(Json, OpenApi)]
pub struct NoteIn {
    title: str,
}

#[derive(Json, OpenApi)]
pub struct Note {
    id: i64,
    title: str,
}

#[get("/notes/{id}")]
pub fn get_note(input: Note) -> Note {
    return input
}

#[get("/notes")]
pub fn list_notes() -> vec[Note] {
    return []
}

#[post("/notes")]
pub fn create_note(body: NoteIn) -> res[Note, str] {
    return Ok(Note { id: 1, title: body.title })
}

#[delete("/notes/{id}")]
pub fn delete_note(input: Note) -> str {
    return "deleted"
}

pub fn main() uses [IO] {
    print(notes_openapi_schema())
}
"#;
    let file = case.write_file("notes.nc", src);
    let out = case.run_nc("run", &file);
    assert!(
        out.status.success(),
        "run failed:\nstdout: {}\nstderr: {}",
        stdout_norm(&out),
        stderr_norm(&out)
    );
    let doc = stdout_norm(&out);
    assert!(doc.contains("\"openapi\":\"3.1.0\""), "doc: {doc}");
    assert!(doc.contains("\"title\":\"notes\""));
    assert!(doc.contains("\"/notes/{id}\":{"));
    assert!(doc.contains("\"get\":{\"operationId\":\"get_note\""));
    assert!(doc.contains("\"delete\":{\"operationId\":\"delete_note\""));
    assert!(doc.contains("\"/notes\":{\"get\":{\"operationId\":\"list_notes\""));
    assert!(doc.contains("\"post\":{\"operationId\":\"create_note\""));
    assert!(doc.contains("\"parameters\":[{\"name\":\"id\",\"in\":\"path\",\"required\":true"));
    assert!(doc.contains("\"requestBody\":{\"required\":true"));
    assert!(doc.contains("\"200\":{\"description\":\"OK\""));
    assert!(doc.contains("\"500\":{\"description\":\"Error\""));
    assert!(doc.contains("\"components\":{\"schemas\":{"));
    assert!(doc.contains("\"NoteIn\":{\"type\":\"object\",\"title\":\"NoteIn\""));
    assert!(doc.contains("\"Note\":{\"type\":\"object\",\"title\":\"Note\""));
}

#[test]
fn typed_routes_check_accepts_valid_module_without_routes_at_parse() {
    let case = TempCase::new("no_routes");
    let src = r#"mod plain

#[derive(Json, OpenApi)]
struct Item {
    id: i64,
}

pub fn main() uses [IO] {
    print("ok")
}
"#;
    let file = case.write_file("plain.nc", src);
    let check = case.run_nc("check", &file);
    assert!(
        check.status.success(),
        "check failed:\n{}\n{}",
        stdout_norm(&check),
        stderr_norm(&check)
    );
    let run = case.run_nc("run", &file);
    assert!(
        run.status.success(),
        "run failed:\n{}\n{}",
        stdout_norm(&run),
        stderr_norm(&run)
    );
    assert_eq!(stdout_norm(&run), "ok\n");
}

#[test]
fn typed_routes_reject_invalid_paths_conflicts_and_handler_shapes() {
    let case = TempCase::new("invalid");
    let src = r#"mod bad

struct Plain {
    x: i64,
}

#[derive(Json, OpenApi)]
struct Out {
    ok: bool,
}

#[get("no-slash")]
fn a() -> Out { return Out { ok: true } }

#[get("/dup/{id}")]
fn b(id: Plain) -> Plain { return id }

#[get("/dup/{other}")]
fn c(id: Plain) -> Plain { return id }

#[post("/create")]
fn d() -> Out { return Out { ok: true } }

#[post("/create2")]
fn e(body: Plain) -> Plain { return body }

#[get("/missing/{id}")]
fn f(body: Out) -> str { return "x" }

#[get("/twice")]
#[get("/twice")]
fn g() -> Out { return Out { ok: true } }
"#;
    let file = case.write_file("bad.nc", src);
    let out = case.run_nc("check", &file);
    assert!(
        !out.status.success(),
        "check unexpectedly succeeded:\n{}",
        stdout_norm(&out)
    );
    let err = stderr_norm(&out);
    assert!(err.contains("E268_INVALID_ROUTE"), "stderr: {err}");
    assert!(
        err.contains("route path 'no-slash' must start with '/'"),
        "stderr: {err}"
    );
    assert!(
        err.contains("duplicate route GET /dup/{other} on 'c'"),
        "stderr: {err}"
    );
    assert!(
        err.contains("POST /create handler 'd' must take exactly one typed body parameter"),
        "stderr: {err}"
    );
    assert!(
        err.contains("path parameter '{id}' has no matching field in request struct 'Out'"),
        "stderr: {err}"
    );
    assert!(
        err.contains("duplicate route GET /twice on 'g'"),
        "stderr: {err}"
    );
}

#[test]
fn typed_routes_reject_generic_handlers() {
    let case = TempCase::new("generic");
    let src = r#"mod generic

#[derive(Json, OpenApi)]
struct Out {
    ok: bool,
}

#[get("/generic")]
fn h[T](value: T) -> Out { return Out { ok: true } }
"#;
    let file = case.write_file("generic.nc", src);
    let out = case.run_nc("check", &file);
    assert!(
        !out.status.success(),
        "check unexpectedly succeeded:\n{}",
        stdout_norm(&out)
    );
    let err = stderr_norm(&out);
    assert!(
        err.contains("route attributes are not allowed on generic functions"),
        "stderr: {err}"
    );
}

#[test]
fn typed_routes_reject_non_function_attr() {
    let case = TempCase::new("placement");
    let src = r#"mod placement

#[derive(Json, OpenApi)]
struct Out {
    ok: bool,
}

#[get("/struct")]
struct Nope {
    x: i64,
}
"#;
    let file = case.write_file("placement.nc", src);
    let out = case.run_nc("check", &file);
    assert!(
        !out.status.success(),
        "check unexpectedly succeeded:\n{}",
        stdout_norm(&out)
    );
    let err = stderr_norm(&out);
    assert!(
        err.contains("route attributes are only supported on functions"),
        "stderr: {err}"
    );
}

#[test]
fn typed_routes_reject_extern_routes() {
    let case = TempCase::new("extern_route");
    let src = r#"mod extern_route

#[derive(Json, OpenApi)]
struct Out {
    ok: bool,
}

#[get("/extern")]
extern fn ext() -> Out
"#;
    let file = case.write_file("extern_route.nc", src);
    let out = case.run_nc("check", &file);
    assert!(
        !out.status.success(),
        "check unexpectedly succeeded:\n{}",
        stdout_norm(&out)
    );
    let err = stderr_norm(&out);
    assert!(
        err.contains("E268_INVALID_ROUTE"),
        "stderr: {err}"
    );
    assert!(
        err.contains("typed route #[get] is not allowed on extern function 'ext'"),
        "stderr: {err}"
    );
}
