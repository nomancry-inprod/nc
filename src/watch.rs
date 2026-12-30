//! Zero-dependency polling file watcher and hot-reload runner for `nc dev` / `nc watch`.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant, SystemTime};

/// Configuration for the polling file watcher / hot-reload loop.
#[derive(Debug, Clone)]
pub struct WatchConfig {
    pub entry: PathBuf,
    pub interval_ms: u64,
    pub run_binary: bool,
    pub extra_args: Vec<String>,
    pub max_cycles: Option<usize>,
}

impl WatchConfig {
    #[allow(dead_code)]
    pub fn new(entry: PathBuf) -> Self {
        Self {
            entry,
            interval_ms: 250,
            run_binary: true,
            extra_args: Vec::new(),
            max_cycles: None,
        }
    }
}

/// Snapshot entry pairing a file path with its optional `(size_bytes, mtime)`.
pub type FileStamp = (PathBuf, Option<(u64, SystemTime)>);

const SKIP_DIRS: &[&str] = &[".git", "target", ".nc", ".nc-cache"];
const DEBOUNCE_MS: u64 = 150;

/// Collect all `.nc` and `nc.toml` files under the entry's directory (and any
/// parent `nc.toml` if present), skipping VCS/build/cache directories.
/// The returned list is deterministically sorted and deduplicated.
pub fn collect_watch_files(entry: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = Vec::new();

    let base_dir = if entry.is_dir() {
        entry.to_path_buf()
    } else {
        entry
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."))
    };

    if entry.is_file() {
        files.push(entry.to_path_buf());
    }

    // Walk base directory recursively.
    walk_dir(&base_dir, &mut files);

    // Check immediate parent (and ancestors) for `nc.toml`.
    let mut cur = base_dir.parent();
    while let Some(dir) = cur {
        let manifest = dir.join("nc.toml");
        if manifest.is_file() {
            files.push(manifest);
            break;
        }
        cur = dir.parent();
    }

    files.sort();
    files.dedup();
    files
}

fn walk_dir(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return;
    };
    for entry in read_dir.flatten() {
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_dir() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if SKIP_DIRS.iter().any(|s| *s == name_str.as_ref()) {
                continue;
            }
            walk_dir(&path, out);
        } else if file_type.is_file() {
            if is_watched_file(&path) {
                out.push(path);
            }
        }
    }
}

fn is_watched_file(path: &Path) -> bool {
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        if name == "nc.toml" {
            return true;
        }
    }
    matches!(path.extension().and_then(|e| e.to_str()), Some("nc"))
}

/// Capture `(size, modified_time)` for each path in `files`.
pub fn snapshot_files(files: &[PathBuf]) -> Vec<FileStamp> {
    files
        .iter()
        .map(|p| {
            let stamp = fs::metadata(p).ok().and_then(|meta| {
                let len = meta.len();
                let mtime = meta.modified().ok()?;
                Some((len, mtime))
            });
            (p.clone(), stamp)
        })
        .collect()
}

/// Return `true` if `prev` and `next` differ in file list, size, or mtime.
pub fn has_changed(prev: &[FileStamp], next: &[FileStamp]) -> bool {
    prev != next
}

/// Parse CLI arguments for `nc watch` (and `nc dev` when `--no-run` /
/// `--interval-ms` / `--max-cycles` flags are used).
pub fn parse_watch_args(args: &[String]) -> Result<WatchConfig, String> {
    let mut entry: Option<PathBuf> = None;
    let mut interval_ms: u64 = 250;
    let mut run_binary = true;
    let mut max_cycles: Option<usize> = None;
    let mut extra_args: Vec<String> = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            extra_args.extend_from_slice(&args[i + 1..]);
            break;
        }
        match arg.as_str() {
            "--no-run" => run_binary = false,
            "--interval-ms" => {
                if i + 1 >= args.len() {
                    return Err("missing value for --interval-ms".to_string());
                }
                interval_ms = args[i + 1]
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --interval-ms value '{}'", args[i + 1]))?;
                i += 1;
            }
            s if s.starts_with("--interval-ms=") => {
                let val = &s["--interval-ms=".len()..];
                interval_ms = val
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --interval-ms value '{}'", val))?;
            }
            "--max-cycles" => {
                if i + 1 >= args.len() {
                    return Err("missing value for --max-cycles".to_string());
                }
                max_cycles = Some(
                    args[i + 1]
                        .parse::<usize>()
                        .map_err(|_| format!("invalid --max-cycles value '{}'", args[i + 1]))?,
                );
                i += 1;
            }
            s if s.starts_with("--max-cycles=") => {
                let val = &s["--max-cycles=".len()..];
                max_cycles = Some(
                    val.parse::<usize>()
                        .map_err(|_| format!("invalid --max-cycles value '{}'", val))?,
                );
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown watch flag '{}'", other));
            }
            path => {
                if entry.is_some() {
                    extra_args.push(path.to_string());
                } else {
                    entry = Some(PathBuf::from(path));
                }
            }
        }
        i += 1;
    }

    let entry = entry.unwrap_or_else(|| PathBuf::from("src/main.nc"));
    Ok(WatchConfig {
        entry,
        interval_ms,
        run_binary,
        extra_args,
        max_cycles,
    })
}

fn kill_child(active: &mut Option<Child>) {
    if let Some(mut child) = active.take() {
        let _ = child.kill();
        let _ = child.wait();
    }
}

fn execute_cycle(exe: &Path, cfg: &WatchConfig, active: &mut Option<Child>) {
    kill_child(active);

    if cfg.run_binary {
        let mut cmd = Command::new(exe);
        cmd.arg("run").arg(&cfg.entry);
        if !cfg.extra_args.is_empty() {
            cmd.arg("--").args(&cfg.extra_args);
        }
        match cmd.spawn() {
            Ok(child) => {
                *active = Some(child);
            }
            Err(e) => {
                eprintln!("[watch] failed to launch process: {}", e);
            }
        }
    } else {
        let status = Command::new(exe).arg("check").arg(&cfg.entry).status();
        match status {
            Ok(s) if s.success() => eprintln!("[watch] check passed"),
            Ok(s) => eprintln!("[watch] check failed (exit {:?})", s.code()),
            Err(e) => eprintln!("[watch] failed to run check: {}", e),
        }
    }
}

/// Run the polling file watcher and hot-reload loop.
pub fn run_watch(cfg: &WatchConfig) -> Result<(), String> {
    if !cfg.entry.exists() {
        return Err(format!("entry path '{}' does not exist", cfg.entry.display()));
    }

    let exe = env::current_exe().map_err(|e| format!("failed to locate current executable: {}", e))?;
    let mut files = collect_watch_files(&cfg.entry);
    let mut prev = snapshot_files(&files);

    eprintln!("[watch] watching {} files...", files.len());

    let mut active_child: Option<Child> = None;
    let mut cycles: usize = 0;

    // Initial cycle.
    execute_cycle(&exe, cfg, &mut active_child);
    cycles += 1;

    if let Some(max) = cfg.max_cycles {
        if cycles >= max {
            if let Some(child) = active_child.as_mut() {
                let _ = child.wait();
                active_child = None;
            }
            kill_child(&mut active_child);
            return Ok(());
        }
    }

    let poll_interval = Duration::from_millis(cfg.interval_ms.max(20));
    let debounce = Duration::from_millis(DEBOUNCE_MS);

    loop {
        if let Some(child) = active_child.as_mut() {
            if let Ok(Some(_)) = child.try_wait() {
                active_child = None;
            }
        }

        std::thread::sleep(poll_interval);

        let next_files = collect_watch_files(&cfg.entry);
        let mut next = snapshot_files(&next_files);
        if !has_changed(&prev, &next) {
            continue;
        }

        // Debounce rapid consecutive changes (~150ms).
        let mut last_change = Instant::now();
        while last_change.elapsed() < debounce {
            std::thread::sleep(Duration::from_millis(25));
            let probe_files = collect_watch_files(&cfg.entry);
            let probe = snapshot_files(&probe_files);
            if has_changed(&next, &probe) {
                files = probe_files;
                next = probe;
                last_change = Instant::now();
            }
        }

        eprintln!("[watch] change detected, rebuilding...");
        if next_files.len() != files.len() {
            files = next_files;
        }
        prev = next;

        execute_cycle(&exe, cfg, &mut active_child);
        cycles += 1;

        if let Some(max) = cfg.max_cycles {
            if cycles >= max {
                if let Some(child) = active_child.as_mut() {
                    let _ = child.wait();
                    active_child = None;
                }
                kill_child(&mut active_child);
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn make_temp_dir(label: &str) -> PathBuf {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!(
            "nc_watch_test_{}_{}_{}",
            label,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn collect_watch_files_filters_and_sorts() {
        let root = make_temp_dir("collect");
        let sub = root.join("src");
        fs::create_dir_all(&sub).unwrap();
        let entry = sub.join("main.nc");
        let helper = sub.join("helper.nc");
        let manifest = root.join("nc.toml");
        let ignored_rs = sub.join("ignore.rs");

        fs::write(&entry, "fn main() {}\n").unwrap();
        fs::write(&helper, "fn h() {}\n").unwrap();
        fs::write(&manifest, "[package]\nname = \"demo\"\n").unwrap();
        fs::write(&ignored_rs, "fn x() {}\n").unwrap();

        for skip in SKIP_DIRS {
            let skip_dir = sub.join(skip);
            fs::create_dir_all(&skip_dir).unwrap();
            fs::write(skip_dir.join("skip.nc"), "fn skip() {}\n").unwrap();
        }

        let collected = collect_watch_files(&entry);
        assert!(collected.contains(&entry));
        assert!(collected.contains(&helper));
        assert!(collected.contains(&manifest));
        assert!(!collected.contains(&ignored_rs));
        for skip in SKIP_DIRS {
            assert!(!collected.contains(&sub.join(skip).join("skip.nc")));
        }

        let mut sorted = collected.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(collected, sorted);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn snapshot_and_has_changed_detects_edits() {
        let root = make_temp_dir("snap");
        let file = root.join("app.nc");
        fs::write(&file, "fn main() {}\n").unwrap();

        let files = vec![file.clone()];
        let snap1 = snapshot_files(&files);
        let snap2 = snapshot_files(&files);
        assert!(!has_changed(&snap1, &snap2));

        // Change size (guaranteed to differ even on coarse mtime filesystems).
        fs::write(&file, "fn main() { let x = 42; }\n").unwrap();
        let snap3 = snapshot_files(&files);
        assert!(has_changed(&snap1, &snap3));

        // Missing file changes stamp to None.
        fs::remove_file(&file).unwrap();
        let snap4 = snapshot_files(&files);
        assert!(has_changed(&snap3, &snap4));
        assert!(snap4[0].1.is_none());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parse_watch_args_handles_flags_and_passthrough() {
        let args: Vec<String> = vec![
            "app.nc",
            "--no-run",
            "--interval-ms",
            "100",
            "--max-cycles=3",
            "--",
            "--port",
            "8080",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let cfg = parse_watch_args(&args).unwrap();
        assert_eq!(cfg.entry, PathBuf::from("app.nc"));
        assert!(!cfg.run_binary);
        assert_eq!(cfg.interval_ms, 100);
        assert_eq!(cfg.max_cycles, Some(3));
        assert_eq!(cfg.extra_args, vec!["--port", "8080"]);
    }
}
