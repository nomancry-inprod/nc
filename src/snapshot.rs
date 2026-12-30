use std::fs;
use std::path::{Path, PathBuf};

/// Execution mode for snapshot assertions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotMode {
    /// Compare actual output against the stored snapshot without modifying disk.
    Check,
    /// Create missing snapshots and overwrite mismatched snapshots on disk.
    Bless,
}

/// Result of checking or blessing a single snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotOutcome {
    /// Actual output matched the existing snapshot (after newline normalization).
    Matched,
    /// A new snapshot file was created (Bless mode).
    Created,
    /// An existing snapshot file was updated (Bless mode).
    Updated,
    /// Actual output differed from the snapshot or the snapshot was missing (Check mode).
    Mismatch { diff: String },
}

/// Aggregate counters for a snapshot test run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SnapshotReport {
    pub matched: usize,
    pub created: usize,
    pub updated: usize,
    pub mismatched: usize,
}

impl SnapshotReport {
    /// Record the outcome of a single snapshot check into the report.
    pub fn record(&mut self, outcome: &SnapshotOutcome) {
        match outcome {
            SnapshotOutcome::Matched => self.matched += 1,
            SnapshotOutcome::Created => self.created += 1,
            SnapshotOutcome::Updated => self.updated += 1,
            SnapshotOutcome::Mismatch { .. } => self.mismatched += 1,
        }
    }

    /// Returns true if any snapshot mismatched.
    pub fn has_failures(&self) -> bool {
        self.mismatched > 0
    }
}

/// Sanitize a snapshot name into a safe single filename component.
fn sanitize_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut prev_underscore = false;

    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' {
            out.push(ch);
            prev_underscore = false;
        } else if !prev_underscore {
            out.push('_');
            prev_underscore = true;
        }
    }

    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "snapshot".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Resolve the snapshot file path for a given test file and snapshot name:
/// `<parent>/__snapshots__/<stem>__<sanitized_name>.snap`.
pub fn resolve_snapshot_path(test_file: &Path, name: &str) -> PathBuf {
    let parent = test_file.parent().unwrap_or_else(|| Path::new(""));
    let stem = test_file
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "test".to_string());
    let safe_stem = sanitize_name(&stem);
    let safe_name = sanitize_name(name);

    parent
        .join("__snapshots__")
        .join(format!("{}__{}.snap", safe_stem, safe_name))
}

/// Normalize CRLF line endings to LF for cross-platform snapshot stability.
pub fn normalize_newlines(s: &str) -> String {
    s.replace("\r\n", "\n")
}

/// Produce a concise line-by-line diff with `-`, `+`, and ` ` prefixes and line numbers.
pub fn unified_diff(expected: &str, actual: &str) -> String {
    let norm_expected = normalize_newlines(expected);
    let norm_actual = normalize_newlines(actual);

    if norm_expected == norm_actual {
        return String::new();
    }

    let exp_lines: Vec<&str> = norm_expected.lines().collect();
    let act_lines: Vec<&str> = norm_actual.lines().collect();

    let n = exp_lines.len();
    let m = act_lines.len();
    let width = n.max(m).max(1).to_string().len();

    let mut out = String::new();
    out.push_str("--- expected\n");
    out.push_str("+++ actual\n");

    // Use LCS diff for typical snapshot sizes; fall back to positional diff for very large inputs.
    if n.saturating_mul(m) <= 250_000 {
        let mut dp = vec![vec![0usize; m + 1]; n + 1];
        for i in (0..n).rev() {
            for j in (0..m).rev() {
                if exp_lines[i] == act_lines[j] {
                    dp[i][j] = dp[i + 1][j + 1] + 1;
                } else {
                    dp[i][j] = dp[i + 1][j].max(dp[i][j + 1]);
                }
            }
        }

        let mut i = 0;
        let mut j = 0;
        while i < n && j < m {
            if exp_lines[i] == act_lines[j] {
                out.push_str(&format!(" {:>w$} | {}\n", i + 1, exp_lines[i], w = width));
                i += 1;
                j += 1;
            } else if dp[i + 1][j] >= dp[i][j + 1] {
                out.push_str(&format!("-{:>w$} | {}\n", i + 1, exp_lines[i], w = width));
                i += 1;
            } else {
                out.push_str(&format!("+{:>w$} | {}\n", j + 1, act_lines[j], w = width));
                j += 1;
            }
        }
        while i < n {
            out.push_str(&format!("-{:>w$} | {}\n", i + 1, exp_lines[i], w = width));
            i += 1;
        }
        while j < m {
            out.push_str(&format!("+{:>w$} | {}\n", j + 1, act_lines[j], w = width));
            j += 1;
        }
    } else {
        let max_len = n.max(m);
        for idx in 0..max_len {
            match (exp_lines.get(idx), act_lines.get(idx)) {
                (Some(e), Some(a)) if e == a => {
                    out.push_str(&format!(" {:>w$} | {}\n", idx + 1, e, w = width));
                }
                (Some(e), Some(a)) => {
                    out.push_str(&format!("-{:>w$} | {}\n", idx + 1, e, w = width));
                    out.push_str(&format!("+{:>w$} | {}\n", idx + 1, a, w = width));
                }
                (Some(e), None) => {
                    out.push_str(&format!("-{:>w$} | {}\n", idx + 1, e, w = width));
                }
                (None, Some(a)) => {
                    out.push_str(&format!("+{:>w$} | {}\n", idx + 1, a, w = width));
                }
                (None, None) => unreachable!(),
            }
        }
    }

    // Surface trailing newline differences when line text itself looks identical.
    let exp_trailing = norm_expected.ends_with('\n');
    let act_trailing = norm_actual.ends_with('\n');
    if exp_lines == act_lines && exp_trailing != act_trailing {
        if exp_trailing {
            out.push_str("- (trailing newline expected)\n");
            out.push_str("+ (no trailing newline in actual)\n");
        } else {
            out.push_str("- (no trailing newline expected)\n");
            out.push_str("+ (trailing newline in actual)\n");
        }
    }

    out
}

/// Check `actual` against the snapshot stored at `path`, or create/update it in Bless mode.
pub fn check_or_bless(
    path: &Path,
    actual: &str,
    mode: SnapshotMode,
) -> Result<SnapshotOutcome, String> {
    let norm_actual = normalize_newlines(actual);

    if path.exists() {
        let existing = fs::read_to_string(path)
            .map_err(|e| format!("failed to read snapshot '{}': {}", path.display(), e))?;
        let norm_existing = normalize_newlines(&existing);

        if norm_existing == norm_actual {
            return Ok(SnapshotOutcome::Matched);
        }

        match mode {
            SnapshotMode::Check => Ok(SnapshotOutcome::Mismatch {
                diff: unified_diff(&norm_existing, &norm_actual),
            }),
            SnapshotMode::Bless => {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent).map_err(|e| {
                            format!(
                                "failed to create snapshot directory '{}': {}",
                                parent.display(),
                                e
                            )
                        })?;
                    }
                }
                fs::write(path, &norm_actual)
                    .map_err(|e| format!("failed to write snapshot '{}': {}", path.display(), e))?;
                Ok(SnapshotOutcome::Updated)
            }
        }
    } else {
        match mode {
            SnapshotMode::Check => {
                let diff = format!(
                    "snapshot does not exist: {}\n{}",
                    path.display(),
                    unified_diff("", &norm_actual)
                );
                Ok(SnapshotOutcome::Mismatch { diff })
            }
            SnapshotMode::Bless => {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent).map_err(|e| {
                            format!(
                                "failed to create snapshot directory '{}': {}",
                                parent.display(),
                                e
                            )
                        })?;
                    }
                }
                fs::write(path, &norm_actual)
                    .map_err(|e| format!("failed to write snapshot '{}': {}", path.display(), e))?;
                Ok(SnapshotOutcome::Created)
            }
        }
    }
}

/// Format a concise human-readable summary of a snapshot run.
pub fn format_report(report: &SnapshotReport) -> String {
    let total = report.matched + report.created + report.updated + report.mismatched;
    let status = if report.mismatched > 0 { "FAIL" } else { "PASS" };
    format!(
        "snapshots: {} ({} total: {} matched, {} created, {} updated, {} mismatched)",
        status, total, report.matched, report.created, report.updated, report.mismatched
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicUsize = AtomicUsize::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let dir = std::env::temp_dir().join(format!(
                "nc_snapshot_test_{}_{}_{}_{}",
                label,
                std::process::id(),
                nanos,
                id
            ));
            fs::create_dir_all(&dir).expect("create temp dir");
            Self { path: dir }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn normalize_newlines_converts_crlf_to_lf() {
        assert_eq!(normalize_newlines("a\r\nb\r\nc"), "a\nb\nc");
        assert_eq!(normalize_newlines("a\nb\n"), "a\nb\n");
        assert_eq!(normalize_newlines(""), "");
    }

    #[test]
    fn resolve_snapshot_path_sanitizes_name_and_uses_snapshots_dir() {
        let test_file = Path::new("tests/parser/expr_test.nc");
        let resolved = resolve_snapshot_path(test_file, "basic/add: result (v1)..2!");
        let expected = Path::new("tests/parser")
            .join("__snapshots__")
            .join("expr_test__basic_add_result_v1_2.snap");
        assert_eq!(resolved, expected);
    }

    #[test]
    fn resolve_snapshot_path_handles_empty_or_punctuation_only_name() {
        let test_file = Path::new("simple.nc");
        let resolved = resolve_snapshot_path(test_file, "../\\..");
        assert_eq!(
            resolved,
            Path::new("__snapshots__").join("simple__snapshot.snap")
        );
    }

    #[test]
    fn check_or_bless_creates_snapshot_and_parent_dirs() {
        let tmp = TempDir::new("create");
        let test_file = tmp.path.join("sample_test.nc");
        let snap_path = resolve_snapshot_path(&test_file, "initial");

        assert!(!snap_path.exists());
        let outcome = check_or_bless(&snap_path, "line1\r\nline2\r\n", SnapshotMode::Bless)
            .expect("bless should succeed");
        assert_eq!(outcome, SnapshotOutcome::Created);
        assert!(snap_path.exists());

        let saved = fs::read_to_string(&snap_path).expect("read saved snapshot");
        assert_eq!(saved, "line1\nline2\n");
    }

    #[test]
    fn check_or_bless_matches_with_crlf_normalization() {
        let tmp = TempDir::new("match_crlf");
        let snap_path = tmp.path.join("__snapshots__").join("t__ok.snap");
        fs::create_dir_all(snap_path.parent().unwrap()).unwrap();
        fs::write(&snap_path, "alpha\nbeta\ngamma\n").unwrap();

        let outcome = check_or_bless(&snap_path, "alpha\r\nbeta\r\ngamma\r\n", SnapshotMode::Check)
            .expect("check should succeed");
        assert_eq!(outcome, SnapshotOutcome::Matched);
    }

    #[test]
    fn check_or_bless_updates_existing_snapshot_in_bless_mode() {
        let tmp = TempDir::new("update");
        let snap_path = tmp.path.join("__snapshots__").join("t__upd.snap");
        fs::create_dir_all(snap_path.parent().unwrap()).unwrap();
        fs::write(&snap_path, "old value\n").unwrap();

        let outcome = check_or_bless(&snap_path, "new value\n", SnapshotMode::Bless)
            .expect("bless update should succeed");
        assert_eq!(outcome, SnapshotOutcome::Updated);
        assert_eq!(fs::read_to_string(&snap_path).unwrap(), "new value\n");
    }

    #[test]
    fn check_or_bless_returns_mismatch_diff_without_modifying_file() {
        let tmp = TempDir::new("mismatch");
        let snap_path = tmp.path.join("__snapshots__").join("t__diff.snap");
        fs::create_dir_all(snap_path.parent().unwrap()).unwrap();
        fs::write(&snap_path, "first\nsecond\nthird\n").unwrap();

        let outcome = check_or_bless(&snap_path, "first\nSECOND\nthird\n", SnapshotMode::Check)
            .expect("check should return mismatch outcome");

        match outcome {
            SnapshotOutcome::Mismatch { diff } => {
                assert!(diff.contains("--- expected"), "diff: {}", diff);
                assert!(diff.contains("+++ actual"), "diff: {}", diff);
                assert!(diff.contains("-2 | second"), "diff: {}", diff);
                assert!(diff.contains("+2 | SECOND"), "diff: {}", diff);
                assert!(diff.contains(" 1 | first"), "diff: {}", diff);
                assert!(diff.contains(" 3 | third"), "diff: {}", diff);
            }
            other => panic!("expected Mismatch, got {:?}", other),
        }

        assert_eq!(
            fs::read_to_string(&snap_path).unwrap(),
            "first\nsecond\nthird\n"
        );
    }

    #[test]
    fn check_or_bless_missing_snapshot_in_check_mode_reports_mismatch() {
        let tmp = TempDir::new("missing");
        let snap_path = tmp.path.join("__snapshots__").join("t__missing.snap");

        let outcome = check_or_bless(&snap_path, "hello\n", SnapshotMode::Check)
            .expect("check should return mismatch outcome");
        match outcome {
            SnapshotOutcome::Mismatch { diff } => {
                assert!(diff.contains("snapshot does not exist"));
                assert!(diff.contains("+1 | hello"));
            }
            other => panic!("expected Mismatch, got {:?}", other),
        }
        assert!(!snap_path.exists());
    }

    #[test]
    fn unified_diff_empty_when_equal() {
        assert_eq!(unified_diff("a\r\nb\n", "a\nb\n"), "");
    }

    #[test]
    fn format_report_summarizes_counts_and_status() {
        let mut report = SnapshotReport::default();
        report.record(&SnapshotOutcome::Matched);
        report.record(&SnapshotOutcome::Created);
        report.record(&SnapshotOutcome::Updated);
        assert!(!report.has_failures());
        assert_eq!(
            format_report(&report),
            "snapshots: PASS (3 total: 1 matched, 1 created, 1 updated, 0 mismatched)"
        );

        report.record(&SnapshotOutcome::Mismatch {
            diff: "-1 | a\n+1 | b\n".to_string(),
        });
        assert!(report.has_failures());
        assert_eq!(
            format_report(&report),
            "snapshots: FAIL (4 total: 1 matched, 1 created, 1 updated, 1 mismatched)"
        );
    }
}
