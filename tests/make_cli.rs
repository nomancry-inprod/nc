use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

fn nc_bin() -> &'static str {
    env!("CARGO_BIN_EXE_nc")
}

fn run_nc(args: &[&str]) -> Output {
    Command::new(nc_bin())
        .args(args)
        .output()
        .expect("invoke nc binary")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).replace("\r\n", "\n")
}

struct TempProject {
    dir: PathBuf,
}

impl TempProject {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "nc_make_{}_{}",
            label,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let out = Command::new(nc_bin())
            .args(["init", dir.to_str().unwrap()])
            .output()
            .expect("run nc init");
        assert!(
            out.status.success(),
            "nc init failed:\n{}\n{}",
            text(&out.stdout),
            text(&out.stderr)
        );
        Self { dir }
    }

    fn path(&self) -> &str {
        self.dir.to_str().expect("utf-8 temp path")
    }
}

impl Drop for TempProject {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn make_model_controller_migration_scaffolds_a_checking_project() {
    let project = TempProject::new("scaffold");
    let model = run_nc(&[
        "make",
        "model",
        "Note",
        "--dir",
        project.path(),
        "--fields",
        "title:str,body:opt[str]",
    ]);
    assert!(
        model.status.success(),
        "make model failed:\n{}\n{}",
        text(&model.stdout),
        text(&model.stderr)
    );
    assert!(text(&model.stdout).contains("note_model.nc"));
    let model_path = project.dir.join("src").join("note_model.nc");
    let model_src = fs::read_to_string(&model_path).expect("read generated model");
    assert!(model_src.contains("mod note_model"), "{model_src}");
    assert!(model_src.contains("#[derive(Json, OpenApi)]"), "{model_src}");
    assert!(model_src.contains("pub struct Note {"), "{model_src}");
    assert!(model_src.contains("id: i64,"), "{model_src}");
    assert!(model_src.contains("title: str,"), "{model_src}");
    assert!(model_src.contains("body: opt[str],"), "{model_src}");

    let controller = run_nc(&["make", "controller", "Note", "--dir", project.path()]);
    assert!(
        controller.status.success(),
        "make controller failed:\n{}\n{}",
        text(&controller.stdout),
        text(&controller.stderr)
    );
    let controller_path = project.dir.join("src").join("note_controller.nc");
    let controller_src = fs::read_to_string(&controller_path).expect("read generated controller");
    assert!(controller_src.contains("import note_model"), "{controller_src}");
    assert!(controller_src.contains("#[get(\"/notes\")]"), "{controller_src}");
    assert!(controller_src.contains("#[get(\"/notes/{id}\")]"), "{controller_src}");
    assert!(controller_src.contains("#[post(\"/notes\")]"), "{controller_src}");
    assert!(controller_src.contains("pub fn list_notes() -> vec[Note]"), "{controller_src}");
    assert!(controller_src.contains("pub fn get_note(input: Note) -> Note"), "{controller_src}");

    let migration1 = run_nc(&["make", "migration", "create_note", "--dir", project.path()]);
    assert!(
        migration1.status.success(),
        "make migration failed:\n{}\n{}",
        text(&migration1.stdout),
        text(&migration1.stderr)
    );
    let migration1_path = project.dir.join("migrations").join("0001_create_note.sql");
    let migration1_src = fs::read_to_string(&migration1_path).expect("read migration 1");
    assert!(migration1_src.contains("CREATE TABLE IF NOT EXISTS notes"), "{migration1_src}");
    assert!(migration1_src.contains("id BIGSERIAL PRIMARY KEY"), "{migration1_src}");

    let migration2 = Command::new(nc_bin())
        .args(["make", "migration", "add_tags", "--dir"])
        .arg(project.path())
        .output()
        .expect("run second migration");
    assert!(migration2.status.success());
    assert!(project.dir.join("migrations").join("0002_add_tags.sql").exists());

    let db_status = run_nc(&[
        "db",
        "status",
        "--dir",
        &project.dir.join("migrations").to_string_lossy(),
    ]);
    assert!(
        db_status.status.success(),
        "nc db status failed:\n{}\n{}",
        text(&db_status.stdout),
        text(&db_status.stderr)
    );
    let db_out = text(&db_status.stdout);
    assert!(db_out.contains("PENDING 0001_create_note.sql"), "{db_out}");
    assert!(db_out.contains("PENDING 0002_add_tags.sql"), "{db_out}");

    let main_src = "mod app\nimport note_controller\n\npub fn main() uses [IO] {\n    print(app_openapi_schema())\n}\n";
    fs::write(project.dir.join("src").join("main.nc"), main_src).unwrap();
    let manifest = project.dir.join("nc.toml");
    let check = run_nc(&["check", "--manifest", manifest.to_str().unwrap()]);
    assert!(
        check.status.success(),
        "generated controller failed check:\n{}\n{}",
        text(&check.stdout),
        text(&check.stderr)
    );
    let run = run_nc(&["run", "--manifest", manifest.to_str().unwrap()]);
    assert!(
        run.status.success(),
        "generated controller failed run:\n{}\n{}",
        text(&run.stdout),
        text(&run.stderr)
    );
    let out = text(&run.stdout);
    assert!(out.contains("\"/notes\""), "{out}");
    assert!(out.contains("\"/notes/{id}\""), "{out}");
    assert!(out.contains("\"get\":{\"operationId\":\"get_note\""), "{out}");
    assert!(out.contains("\"post\":{\"operationId\":\"create_note\""), "{out}");
}

#[test]
fn make_handles_name_normalization_and_existing_files() {
    let project = TempProject::new("names");
    let model = run_nc(&["make", "model", "UserProfile", "--dir", project.path()]);
    assert!(model.status.success(), "{}", text(&model.stderr));
    let path = project.dir.join("src").join("user_profile_model.nc");
    let src = fs::read_to_string(&path).expect("read normalized model");
    assert!(src.contains("mod user_profile_model"), "{src}");
    assert!(src.contains("pub struct UserProfile"), "{src}");

    let again = run_nc(&["make", "model", "UserProfile", "--dir", project.path()]);
    assert!(!again.status.success());
    assert!(text(&again.stderr).contains("already exists"), "{}", text(&again.stderr));

    let forced = run_nc(&["make", "model", "UserProfile", "--dir", project.path(), "--force"]);
    assert!(forced.status.success(), "{}", text(&forced.stderr));

    let dir_form = format!("--dir={}", project.path());
    let controller = run_nc(&["make", "controller", "UserProfile", &dir_form]);
    assert!(controller.status.success(), "{}", text(&controller.stderr));
    assert!(project.dir.join("src").join("user_profile_controller.nc").exists());

    let migration = run_nc(&["make", "migration", "user_profile", &dir_form]);
    assert!(migration.status.success(), "{}", text(&migration.stderr));
    let sql = fs::read_to_string(project.dir.join("migrations").join("0001_user_profile.sql")).unwrap();
    assert!(sql.contains("CREATE TABLE IF NOT EXISTS user_profiles"), "{sql}");
}

#[test]
fn make_rejects_bad_inputs() {
    let project = TempProject::new("errors");
    let unknown = run_nc(&["make", "widget", "Thing", "--dir", project.path()]);
    assert!(!unknown.status.success());
    assert!(text(&unknown.stderr).contains("unknown kind 'widget'"));

    let missing = run_nc(&["make", "model", "--dir", project.path()]);
    assert!(!missing.status.success());
    assert!(text(&missing.stderr).contains("missing <name>"));

    let bad_name = run_nc(&["make", "model", "123bad", "--dir", project.path()]);
    assert!(!bad_name.status.success());
    assert!(text(&bad_name.stderr).contains("invalid name '123bad'"));

    let bad_field = run_nc(&[
        "make",
        "model",
        "Thing",
        "--dir",
        project.path(),
        "--fields",
        "no-colon",
    ]);
    assert!(!bad_field.status.success());
    assert!(text(&bad_field.stderr).contains("invalid field 'no-colon'"));

    let fields_on_controller = run_nc(&[
        "make",
        "controller",
        "Thing",
        "--dir",
        project.path(),
        "--fields",
        "name:str",
    ]);
    assert!(!fields_on_controller.status.success());
    assert!(text(&fields_on_controller.stderr).contains("--fields is only valid for model"));

    let missing_dir = run_nc(&[
        "make",
        "model",
        "Thing",
        "--dir",
        &project.dir.join("does_not_exist").to_string_lossy(),
    ]);
    assert!(!missing_dir.status.success());
    assert!(text(&missing_dir.stderr).contains("does not exist"));
}

#[test]
fn make_help_and_usage_are_available() {
    let help = run_nc(&["make", "--help"]);
    assert!(help.status.success());
    assert!(text(&help.stderr).contains("nc make <model|controller|migration> <name>"));

    let top = run_nc(&["make"]);
    assert!(top.status.success());
    assert!(text(&top.stderr).contains("nc make <model|controller|migration> <name>"));
}
