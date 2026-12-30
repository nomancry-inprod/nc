//! Deterministic execution recording and JSONL transcript serialization.
//!
//! Zero-dependency (`std`-only) module that captures nondeterministic host
//! interactions (clock, RNG, filesystem, network, environment, panics) as a
//! monotonically sequenced [`ReplayTranscript`] and serializes/deserializes
//! it in line-delimited JSON (JSONL) format.

use std::fmt;
use std::iter::Peekable;
use std::str::Chars;

/// Kind of nondeterministic event recorded during execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EventKind {
    ClockNow,
    RngBytes,
    FsRead,
    FsWrite,
    NetRecv,
    NetSend,
    EnvRead,
    Panic,
}

impl EventKind {
    /// Returns the canonical string tag used in JSONL transcripts.
    pub fn as_str(&self) -> &'static str {
        match self {
            EventKind::ClockNow => "ClockNow",
            EventKind::RngBytes => "RngBytes",
            EventKind::FsRead => "FsRead",
            EventKind::FsWrite => "FsWrite",
            EventKind::NetRecv => "NetRecv",
            EventKind::NetSend => "NetSend",
            EventKind::EnvRead => "EnvRead",
            EventKind::Panic => "Panic",
        }
    }

    /// Parses a canonical string tag back into an [`EventKind`].
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "ClockNow" => Ok(EventKind::ClockNow),
            "RngBytes" => Ok(EventKind::RngBytes),
            "FsRead" => Ok(EventKind::FsRead),
            "FsWrite" => Ok(EventKind::FsWrite),
            "NetRecv" => Ok(EventKind::NetRecv),
            "NetSend" => Ok(EventKind::NetSend),
            "EnvRead" => Ok(EventKind::EnvRead),
            "Panic" => Ok(EventKind::Panic),
            other => Err(format!("unknown event kind: {other:?}")),
        }
    }
}

impl fmt::Display for EventKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single recorded nondeterministic event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayEvent {
    pub seq: u64,
    pub kind: EventKind,
    pub key: String,
    pub payload: String,
    pub is_secret: bool,
}

/// Complete deterministic execution transcript for a module run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayTranscript {
    pub module: String,
    pub seed: u64,
    pub events: Vec<ReplayEvent>,
}

impl ReplayTranscript {
    /// Creates a new empty transcript for `module` with deterministic `seed`.
    pub fn new(module: impl Into<String>, seed: u64) -> Self {
        Self {
            module: module.into(),
            seed,
            events: Vec::new(),
        }
    }

    /// Appends a new event with the next monotonic sequence number and returns
    /// that sequence number.
    pub fn record(
        &mut self,
        kind: EventKind,
        key: impl Into<String>,
        payload: impl Into<String>,
        is_secret: bool,
    ) -> u64 {
        let seq = self.events.last().map_or(0, |e| e.seq + 1);
        self.events.push(ReplayEvent {
            seq,
            kind,
            key: key.into(),
            payload: payload.into(),
            is_secret,
        });
        seq
    }

    /// Serializes the transcript to JSONL: one header line followed by one line
    /// per recorded event, each terminated by `\n`.
    pub fn to_jsonl(&self) -> String {
        let mut out = String::new();
        out.push_str("{\"type\":\"header\",\"module\":\"");
        push_escaped_json(&self.module, &mut out);
        out.push_str("\",\"seed\":");
        out.push_str(&self.seed.to_string());
        out.push_str("}\n");

        for ev in &self.events {
            out.push_str("{\"type\":\"event\",\"seq\":");
            out.push_str(&ev.seq.to_string());
            out.push_str(",\"kind\":\"");
            out.push_str(ev.kind.as_str());
            out.push_str("\",\"key\":\"");
            push_escaped_json(&ev.key, &mut out);
            out.push_str("\",\"payload\":\"");
            push_escaped_json(&ev.payload, &mut out);
            out.push_str("\",\"is_secret\":");
            out.push_str(if ev.is_secret { "true" } else { "false" });
            out.push_str("}\n");
        }

        out
    }

    /// Deserializes a transcript from JSONL produced by [`Self::to_jsonl`].
    pub fn from_jsonl(input: &str) -> Result<Self, String> {
        let mut header: Option<(String, u64)> = None;
        let mut events = Vec::new();

        for (idx, raw_line) in input.lines().enumerate() {
            let line_no = idx + 1;
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }

            let fields = parse_flat_json_object(line)
                .map_err(|e| format!("line {line_no}: {e}"))?;

            let record_type = expect_str(&fields, "type", line_no)?;
            match record_type {
                "header" => {
                    if header.is_some() {
                        return Err(format!("line {line_no}: duplicate header record"));
                    }
                    let module = expect_str(&fields, "module", line_no)?.to_string();
                    let seed = expect_u64(&fields, "seed", line_no)?;
                    header = Some((module, seed));
                }
                "event" => {
                    if header.is_none() {
                        return Err(format!(
                            "line {line_no}: event record appeared before header"
                        ));
                    }
                    let seq = expect_u64(&fields, "seq", line_no)?;
                    let kind_str = expect_str(&fields, "kind", line_no)?;
                    let kind = EventKind::parse(kind_str)
                        .map_err(|e| format!("line {line_no}: {e}"))?;
                    let key = expect_str(&fields, "key", line_no)?.to_string();
                    let payload = expect_str(&fields, "payload", line_no)?.to_string();
                    let is_secret = expect_bool(&fields, "is_secret", line_no)?;
                    events.push(ReplayEvent {
                        seq,
                        kind,
                        key,
                        payload,
                        is_secret,
                    });
                }
                other => {
                    return Err(format!(
                        "line {line_no}: unknown record type {other:?}"
                    ));
                }
            }
        }

        let (module, seed) = header.ok_or_else(|| "missing header record".to_string())?;
        Ok(Self {
            module,
            seed,
            events,
        })
    }
}

/// Escapes `s` as the inner content of a JSON string (without surrounding quotes).
fn push_escaped_json(s: &str, out: &mut String) {
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                out.push_str(&format!("\\u{code:04x}"));
            }
            c => out.push(c),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum JsonVal {
    Str(String),
    U64(u64),
    Bool(bool),
}

fn skip_ws(chars: &mut Peekable<Chars<'_>>) {
    while let Some(&c) = chars.peek() {
        if c.is_ascii_whitespace() {
            chars.next();
        } else {
            break;
        }
    }
}

fn parse_hex4(chars: &mut Peekable<Chars<'_>>) -> Result<u16, String> {
    let mut val: u16 = 0;
    for _ in 0..4 {
        let c = chars
            .next()
            .ok_or_else(|| "unexpected end of string in \\u escape".to_string())?;
        let digit = c
            .to_digit(16)
            .ok_or_else(|| format!("invalid hex digit {c:?} in \\u escape"))?;
        val = (val << 4) | (digit as u16);
    }
    Ok(val)
}

fn parse_json_string(chars: &mut Peekable<Chars<'_>>) -> Result<String, String> {
    match chars.next() {
        Some('"') => {}
        _ => return Err("expected '\"' to start JSON string".to_string()),
    }

    let mut out = String::new();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Ok(out),
            '\\' => {
                let esc = chars
                    .next()
                    .ok_or_else(|| "unexpected end of string after '\\'".to_string())?;
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'b' => out.push('\u{08}'),
                    'f' => out.push('\u{0C}'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'u' => {
                        let code = parse_hex4(chars)?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            // High surrogate: must be followed by \uXXXX low surrogate.
                            if chars.next() != Some('\\') || chars.next() != Some('u') {
                                return Err(
                                    "expected low surrogate after high surrogate escape"
                                        .to_string(),
                                );
                            }
                            let low = parse_hex4(chars)?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(format!("invalid low surrogate 0x{low:04x}"));
                            }
                            let high_part = (u32::from(code) - 0xD800) << 10;
                            let low_part = u32::from(low) - 0xDC00;
                            let scalar = 0x10000 + high_part + low_part;
                            let ch = char::from_u32(scalar)
                                .ok_or_else(|| "invalid unicode scalar".to_string())?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err(format!("unexpected lone low surrogate 0x{code:04x}"));
                        } else {
                            let ch = char::from_u32(u32::from(code))
                                .ok_or_else(|| format!("invalid unicode scalar 0x{code:04x}"))?;
                            out.push(ch);
                        }
                    }
                    other => return Err(format!("invalid escape sequence \\{other}")),
                }
            }
            c if (c as u32) < 0x20 => {
                return Err(format!(
                    "unescaped control character 0x{:02x} in JSON string",
                    c as u32
                ));
            }
            c => out.push(c),
        }
    }

    Err("unterminated JSON string".to_string())
}

fn parse_json_u64(chars: &mut Peekable<Chars<'_>>) -> Result<u64, String> {
    let mut digits = String::new();
    while let Some(&c) = chars.peek() {
        if c.is_ascii_digit() {
            digits.push(c);
            chars.next();
        } else {
            break;
        }
    }
    if digits.is_empty() {
        return Err("expected unsigned integer".to_string());
    }
    digits
        .parse::<u64>()
        .map_err(|e| format!("invalid u64 {digits:?}: {e}"))
}

fn parse_literal(chars: &mut Peekable<Chars<'_>>, expected: &str) -> Result<(), String> {
    for ec in expected.chars() {
        match chars.next() {
            Some(c) if c == ec => {}
            _ => return Err(format!("expected literal {expected:?}")),
        }
    }
    Ok(())
}

fn parse_flat_json_object(line: &str) -> Result<Vec<(String, JsonVal)>, String> {
    let mut chars = line.chars().peekable();
    skip_ws(&mut chars);
    if chars.next() != Some('{') {
        return Err("expected '{' at start of JSON object".to_string());
    }
    skip_ws(&mut chars);

    let mut fields = Vec::new();
    if chars.peek() == Some(&'}') {
        chars.next();
        skip_ws(&mut chars);
        if chars.peek().is_some() {
            return Err("unexpected trailing characters after '}'".to_string());
        }
        return Ok(fields);
    }

    loop {
        skip_ws(&mut chars);
        let key = parse_json_string(&mut chars)?;
        skip_ws(&mut chars);
        if chars.next() != Some(':') {
            return Err(format!("expected ':' after key {key:?}"));
        }
        skip_ws(&mut chars);

        let val = match chars.peek().copied() {
            Some('"') => JsonVal::Str(parse_json_string(&mut chars)?),
            Some('t') => {
                parse_literal(&mut chars, "true")?;
                JsonVal::Bool(true)
            }
            Some('f') => {
                parse_literal(&mut chars, "false")?;
                JsonVal::Bool(false)
            }
            Some(c) if c.is_ascii_digit() => JsonVal::U64(parse_json_u64(&mut chars)?),
            Some(c) => return Err(format!("unexpected value start {c:?} for key {key:?}")),
            None => return Err(format!("unexpected end of input for key {key:?}")),
        };
        fields.push((key, val));

        skip_ws(&mut chars);
        match chars.next() {
            Some(',') => continue,
            Some('}') => break,
            Some(c) => return Err(format!("expected ',' or '}}', got {c:?}")),
            None => return Err("unterminated JSON object".to_string()),
        }
    }

    skip_ws(&mut chars);
    if chars.peek().is_some() {
        return Err("unexpected trailing characters after '}'".to_string());
    }

    Ok(fields)
}

fn find_field<'a>(fields: &'a [(String, JsonVal)], name: &str) -> Option<&'a JsonVal> {
    fields.iter().find(|(k, _)| k == name).map(|(_, v)| v)
}

fn expect_str<'a>(
    fields: &'a [(String, JsonVal)],
    name: &str,
    line_no: usize,
) -> Result<&'a str, String> {
    match find_field(fields, name) {
        Some(JsonVal::Str(s)) => Ok(s.as_str()),
        Some(_) => Err(format!("line {line_no}: field {name:?} must be a string")),
        None => Err(format!("line {line_no}: missing required field {name:?}")),
    }
}

fn expect_u64(
    fields: &[(String, JsonVal)],
    name: &str,
    line_no: usize,
) -> Result<u64, String> {
    match find_field(fields, name) {
        Some(JsonVal::U64(n)) => Ok(*n),
        Some(_) => Err(format!("line {line_no}: field {name:?} must be a u64")),
        None => Err(format!("line {line_no}: missing required field {name:?}")),
    }
}

fn expect_bool(
    fields: &[(String, JsonVal)],
    name: &str,
    line_no: usize,
) -> Result<bool, String> {
    match find_field(fields, name) {
        Some(JsonVal::Bool(b)) => Ok(*b),
        Some(_) => Err(format!("line {line_no}: field {name:?} must be a bool")),
        None => Err(format!("line {line_no}: missing required field {name:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_assigns_monotonic_seq() {
        let mut t = ReplayTranscript::new("auth.nc", 42);
        assert_eq!(t.record(EventKind::ClockNow, "wall", "1700000000", false), 0);
        assert_eq!(t.record(EventKind::RngBytes, "nonce", "deadbeef", false), 1);
        assert_eq!(t.record(EventKind::FsRead, "/etc/hosts", "127.0.0.1", false), 2);
        assert_eq!(t.record(EventKind::FsWrite, "/tmp/out", "ok", false), 3);
        assert_eq!(t.record(EventKind::NetRecv, "tcp:443", "hello", false), 4);
        assert_eq!(t.record(EventKind::NetSend, "tcp:443", "world", false), 5);
        assert_eq!(t.record(EventKind::EnvRead, "API_KEY", "sk-123", true), 6);
        assert_eq!(t.record(EventKind::Panic, "main", "boom", false), 7);

        let seqs: Vec<u64> = t.events.iter().map(|e| e.seq).collect();
        assert_eq!(seqs, vec![0, 1, 2, 3, 4, 5, 6, 7]);
        assert!(t.events[6].is_secret);
        assert!(!t.events[0].is_secret);
    }

    #[test]
    fn jsonl_roundtrip_with_quotes_newlines_and_secrets() {
        let mut t = ReplayTranscript::new("mod/\"quoted\"\nname", u64::MAX);
        t.record(
            EventKind::EnvRead,
            "SECRET_\"KEY\"\\1",
            "line1\nline2\r\n\t\"quoted\"\\slash\u{0007}\u{0008}\u{000c}",
            true,
        );
        t.record(
            EventKind::NetRecv,
            "emoji-\u{1F680}",
            "café \u{00E9} \u{2603}",
            false,
        );
        t.record(EventKind::FsRead, "empty", "", false);

        let jsonl = t.to_jsonl();
        assert!(jsonl.lines().count() == 4);
        // Ensure no raw newlines leaked inside any JSON line payload.
        for line in jsonl.lines() {
            assert!(line.starts_with('{') && line.ends_with('}'));
        }

        let parsed = ReplayTranscript::from_jsonl(&jsonl).expect("roundtrip should succeed");
        assert_eq!(parsed, t);
    }

    #[test]
    fn jsonl_empty_transcript_roundtrip() {
        let t = ReplayTranscript::new("empty_mod", 0);
        let jsonl = t.to_jsonl();
        assert_eq!(jsonl.lines().count(), 1);
        let parsed = ReplayTranscript::from_jsonl(&jsonl).expect("empty transcript roundtrip");
        assert_eq!(parsed, t);
    }

    #[test]
    fn jsonl_handles_unicode_surrogate_pairs_and_blank_lines() {
        let input = "\n{\"type\":\"header\",\"module\":\"uni\",\"seed\":7}\n\n\
            {\"type\":\"event\",\"seq\":0,\"kind\":\"NetSend\",\"key\":\"k\",\"payload\":\"\\uD83D\\uDE00\",\"is_secret\":false}\n\n";
        let parsed = ReplayTranscript::from_jsonl(input).expect("surrogate pair should parse");
        assert_eq!(parsed.module, "uni");
        assert_eq!(parsed.seed, 7);
        assert_eq!(parsed.events.len(), 1);
        assert_eq!(parsed.events[0].payload, "\u{1F600}");
    }

    #[test]
    fn from_jsonl_rejects_invalid_lines() {
        assert!(ReplayTranscript::from_jsonl("").is_err());
        assert!(ReplayTranscript::from_jsonl("not json").is_err());
        assert!(ReplayTranscript::from_jsonl("{\"type\":\"header\",\"module\":\"m\"}").is_err());
        assert!(ReplayTranscript::from_jsonl(
            "{\"type\":\"event\",\"seq\":0,\"kind\":\"ClockNow\",\"key\":\"k\",\"payload\":\"v\",\"is_secret\":false}"
        )
        .is_err());
        assert!(ReplayTranscript::from_jsonl(
            "{\"type\":\"header\",\"module\":\"m\",\"seed\":1}\n\
             {\"type\":\"event\",\"seq\":0,\"kind\":\"Bogus\",\"key\":\"k\",\"payload\":\"v\",\"is_secret\":false}"
        )
        .is_err());
        assert!(ReplayTranscript::from_jsonl(
            "{\"type\":\"header\",\"module\":\"m\",\"seed\":1}\n\
             {\"type\":\"header\",\"module\":\"m2\",\"seed\":2}"
        )
        .is_err());
        assert!(ReplayTranscript::from_jsonl(
            "{\"type\":\"header\",\"module\":\"m\",\"seed\":1} trailing"
        )
        .is_err());
        assert!(ReplayTranscript::from_jsonl(
            "{\"type\":\"header\",\"module\":\"m\",\"seed\":1}\n\
             {\"type\":\"event\",\"seq\":0,\"kind\":\"EnvRead\",\"key\":\"k\",\"payload\":\"v\",\"is_secret\":\"yes\"}"
        )
        .is_err());
    }
}
