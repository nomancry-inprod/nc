//! Differential replay trace comparison (zero-dependency, `std`-only).
//!
//! Compares an expected replay trace against an actual replay trace step by
//! step, reporting either the first divergence or all divergences, with both
//! human-readable text and JSON renderers.

/// A single recorded step in a replay trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceStep {
    pub seq: u64,
    pub kind: String,
    pub key: String,
    pub payload: String,
}

/// The result of comparing an expected replay trace against an actual trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraceDivergence {
    Matching,
    KindMismatch {
        seq: u64,
        expected: String,
        actual: String,
    },
    KeyMismatch {
        seq: u64,
        expected: String,
        actual: String,
    },
    PayloadMismatch {
        seq: u64,
        key: String,
        expected: String,
        actual: String,
    },
    LengthMismatch {
        expected_len: usize,
        actual_len: usize,
    },
}

fn compare_step(expected: &TraceStep, actual: &TraceStep) -> Option<TraceDivergence> {
    if expected.kind != actual.kind {
        return Some(TraceDivergence::KindMismatch {
            seq: expected.seq,
            expected: expected.kind.clone(),
            actual: actual.kind.clone(),
        });
    }
    if expected.key != actual.key {
        return Some(TraceDivergence::KeyMismatch {
            seq: expected.seq,
            expected: expected.key.clone(),
            actual: actual.key.clone(),
        });
    }
    if expected.payload != actual.payload {
        return Some(TraceDivergence::PayloadMismatch {
            seq: expected.seq,
            key: expected.key.clone(),
            expected: expected.payload.clone(),
            actual: actual.payload.clone(),
        });
    }
    None
}

/// Compares `expected` and `actual` traces and returns the first divergence,
/// or [`TraceDivergence::Matching`] if both traces are identical.
pub fn diff_traces(expected: &[TraceStep], actual: &[TraceStep]) -> TraceDivergence {
    for (exp, act) in expected.iter().zip(actual.iter()) {
        if let Some(div) = compare_step(exp, act) {
            return div;
        }
    }
    if expected.len() != actual.len() {
        return TraceDivergence::LengthMismatch {
            expected_len: expected.len(),
            actual_len: actual.len(),
        };
    }
    TraceDivergence::Matching
}

/// Compares `expected` and `actual` traces and returns every divergence found
/// across the overlapping prefix plus a trailing
/// [`TraceDivergence::LengthMismatch`] when lengths differ.
///
/// Returns an empty `Vec` when both traces match completely.
pub fn diff_all_divergences(expected: &[TraceStep], actual: &[TraceStep]) -> Vec<TraceDivergence> {
    let mut divergences = Vec::new();
    for (exp, act) in expected.iter().zip(actual.iter()) {
        if let Some(div) = compare_step(exp, act) {
            divergences.push(div);
        }
    }
    if expected.len() != actual.len() {
        divergences.push(TraceDivergence::LengthMismatch {
            expected_len: expected.len(),
            actual_len: actual.len(),
        });
    }
    divergences
}

/// Renders a [`TraceDivergence`] as a concise human-readable line.
pub fn render_divergence_text(d: &TraceDivergence) -> String {
    match d {
        TraceDivergence::Matching => "traces match".to_string(),
        TraceDivergence::KindMismatch {
            seq,
            expected,
            actual,
        } => format!(
            "kind mismatch at seq {seq}: expected {expected:?}, actual {actual:?}"
        ),
        TraceDivergence::KeyMismatch {
            seq,
            expected,
            actual,
        } => format!(
            "key mismatch at seq {seq}: expected {expected:?}, actual {actual:?}"
        ),
        TraceDivergence::PayloadMismatch {
            seq,
            key,
            expected,
            actual,
        } => format!(
            "payload mismatch at seq {seq} (key {key:?}): expected {expected:?}, actual {actual:?}"
        ),
        TraceDivergence::LengthMismatch {
            expected_len,
            actual_len,
        } => format!(
            "length mismatch: expected {expected_len} steps, actual {actual_len} steps"
        ),
    }
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            c if c.is_control() => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Renders a [`TraceDivergence`] as a single-line JSON object string.
pub fn render_divergence_json(d: &TraceDivergence) -> String {
    match d {
        TraceDivergence::Matching => r#"{"status":"matching"}"#.to_string(),
        TraceDivergence::KindMismatch {
            seq,
            expected,
            actual,
        } => format!(
            r#"{{"status":"kind_mismatch","seq":{seq},"expected":"{}","actual":"{}"}}"#,
            escape_json(expected),
            escape_json(actual),
        ),
        TraceDivergence::KeyMismatch {
            seq,
            expected,
            actual,
        } => format!(
            r#"{{"status":"key_mismatch","seq":{seq},"expected":"{}","actual":"{}"}}"#,
            escape_json(expected),
            escape_json(actual),
        ),
        TraceDivergence::PayloadMismatch {
            seq,
            key,
            expected,
            actual,
        } => format!(
            r#"{{"status":"payload_mismatch","seq":{seq},"key":"{}","expected":"{}","actual":"{}"}}"#,
            escape_json(key),
            escape_json(expected),
            escape_json(actual),
        ),
        TraceDivergence::LengthMismatch {
            expected_len,
            actual_len,
        } => format!(
            r#"{{"status":"length_mismatch","expected_len":{expected_len},"actual_len":{actual_len}}}"#,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(seq: u64, kind: &str, key: &str, payload: &str) -> TraceStep {
        TraceStep {
            seq,
            kind: kind.to_string(),
            key: key.to_string(),
            payload: payload.to_string(),
        }
    }

    #[test]
    fn identical_traces_match() {
        let trace = vec![
            step(0, "http", "GET /a", "200"),
            step(1, "db", "SELECT 1", "rows=1"),
        ];
        assert_eq!(diff_traces(&trace, &trace), TraceDivergence::Matching);
        assert!(diff_all_divergences(&trace, &trace).is_empty());
        assert_eq!(
            render_divergence_text(&TraceDivergence::Matching),
            "traces match"
        );
    }

    #[test]
    fn empty_traces_match() {
        assert_eq!(diff_traces(&[], &[]), TraceDivergence::Matching);
        assert!(diff_all_divergences(&[], &[]).is_empty());
    }

    #[test]
    fn detects_kind_mismatch() {
        let expected = vec![step(0, "http", "k", "p"), step(1, "db", "q", "r")];
        let actual = vec![step(0, "http", "k", "p"), step(1, "rpc", "q", "r")];
        let div = diff_traces(&expected, &actual);
        assert_eq!(
            div,
            TraceDivergence::KindMismatch {
                seq: 1,
                expected: "db".to_string(),
                actual: "rpc".to_string(),
            }
        );
        let text = render_divergence_text(&div);
        assert!(text.contains("kind mismatch"));
        assert!(text.contains("seq 1"));
    }

    #[test]
    fn detects_key_mismatch() {
        let expected = vec![step(3, "fs", "read:/a", "ok")];
        let actual = vec![step(3, "fs", "read:/b", "ok")];
        let div = diff_traces(&expected, &actual);
        assert_eq!(
            div,
            TraceDivergence::KeyMismatch {
                seq: 3,
                expected: "read:/a".to_string(),
                actual: "read:/b".to_string(),
            }
        );
        let text = render_divergence_text(&div);
        assert!(text.contains("key mismatch"));
        assert!(text.contains("seq 3"));
    }

    #[test]
    fn detects_payload_mismatch() {
        let expected = vec![step(7, "env", "MODE", "prod")];
        let actual = vec![step(7, "env", "MODE", "dev")];
        let div = diff_traces(&expected, &actual);
        assert_eq!(
            div,
            TraceDivergence::PayloadMismatch {
                seq: 7,
                key: "MODE".to_string(),
                expected: "prod".to_string(),
                actual: "dev".to_string(),
            }
        );
        let text = render_divergence_text(&div);
        assert!(text.contains("payload mismatch"));
        assert!(text.contains("MODE"));
    }

    #[test]
    fn detects_length_mismatch() {
        let expected = vec![step(0, "http", "GET /a", "200"), step(1, "db", "q", "1")];
        let actual = vec![step(0, "http", "GET /a", "200")];
        let div = diff_traces(&expected, &actual);
        assert_eq!(
            div,
            TraceDivergence::LengthMismatch {
                expected_len: 2,
                actual_len: 1,
            }
        );
        let text = render_divergence_text(&div);
        assert!(text.contains("length mismatch"));
        assert!(text.contains("2"));
        assert!(text.contains("1"));
    }

    #[test]
    fn collects_all_divergences_including_length() {
        let expected = vec![
            step(0, "http", "k0", "p0"),
            step(1, "db", "k1", "p1"),
            step(2, "fs", "k2", "p2"),
            step(3, "env", "k3", "p3"),
        ];
        let actual = vec![
            step(0, "rpc", "k0", "p0"),
            step(1, "db", "other", "p1"),
            step(2, "fs", "k2", "changed"),
        ];
        let divs = diff_all_divergences(&expected, &actual);
        assert_eq!(
            divs,
            vec![
                TraceDivergence::KindMismatch {
                    seq: 0,
                    expected: "http".to_string(),
                    actual: "rpc".to_string(),
                },
                TraceDivergence::KeyMismatch {
                    seq: 1,
                    expected: "k1".to_string(),
                    actual: "other".to_string(),
                },
                TraceDivergence::PayloadMismatch {
                    seq: 2,
                    key: "k2".to_string(),
                    expected: "p2".to_string(),
                    actual: "changed".to_string(),
                },
                TraceDivergence::LengthMismatch {
                    expected_len: 4,
                    actual_len: 3,
                },
            ]
        );
    }

    #[test]
    fn renders_valid_json_for_all_variants() {
        assert_eq!(
            render_divergence_json(&TraceDivergence::Matching),
            r#"{"status":"matching"}"#
        );
        assert_eq!(
            render_divergence_json(&TraceDivergence::KindMismatch {
                seq: 1,
                expected: "a".to_string(),
                actual: "b".to_string(),
            }),
            r#"{"status":"kind_mismatch","seq":1,"expected":"a","actual":"b"}"#
        );
        assert_eq!(
            render_divergence_json(&TraceDivergence::KeyMismatch {
                seq: 2,
                expected: "k\"1".to_string(),
                actual: "k\\2".to_string(),
            }),
            r#"{"status":"key_mismatch","seq":2,"expected":"k\"1","actual":"k\\2"}"#
        );
        assert_eq!(
            render_divergence_json(&TraceDivergence::PayloadMismatch {
                seq: 3,
                key: "body".to_string(),
                expected: "line1\nline2".to_string(),
                actual: "tab\there".to_string(),
            }),
            r#"{"status":"payload_mismatch","seq":3,"key":"body","expected":"line1\nline2","actual":"tab\there"}"#
        );
        assert_eq!(
            render_divergence_json(&TraceDivergence::LengthMismatch {
                expected_len: 5,
                actual_len: 2,
            }),
            r#"{"status":"length_mismatch","expected_len":5,"actual_len":2}"#
        );
    }
}
