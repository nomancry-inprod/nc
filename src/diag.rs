#[derive(Debug, Clone)]
pub struct Diagnostic {
    pub code: &'static str,
    pub file: String,
    pub line: usize,
    pub col: usize,
    pub message: String,
    pub suggested_patch: Option<String>,
}

impl Diagnostic {
    pub fn new(
        code: &'static str,
        file: impl Into<String>,
        line: usize,
        col: usize,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            file: file.into(),
            line,
            col,
            message: message.into(),
            suggested_patch: None,
        }
    }

    pub fn with_patch(mut self, patch: impl Into<String>) -> Self {
        self.suggested_patch = Some(patch.into());
        self
    }

    pub fn format_human(&self) -> String {
        let mut s = format!(
            "[{}] {}:{}:{}: {}",
            self.code, self.file, self.line, self.col, self.message
        );
        if let Some(patch) = &self.suggested_patch {
            s.push_str(&format!("\n  hint: {}", patch));
        }
        s
    }

    pub fn to_json(&self) -> String {
        let patch = match &self.suggested_patch {
            Some(p) => format!("\"{}\"", json_escape(p)),
            None => "null".to_string(),
        };
        format!(
            "{{\"code\":\"{}\",\"file\":\"{}\",\"line\":{},\"col\":{},\"message\":\"{}\",\"suggested_patch\":{}}}",
            json_escape(self.code),
            json_escape(&self.file),
            self.line,
            self.col,
            json_escape(&self.message),
            patch
        )
    }
}

pub fn format_json_report(diags: &[Diagnostic]) -> String {
    let ok = diags.is_empty();
    let items: Vec<String> = diags.iter().map(|d| d.to_json()).collect();
    format!(
        "{{\"ok\":{},\"count\":{},\"diagnostics\":[{}]}}",
        ok,
        diags.len(),
        items.join(",")
    )
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Computes Levenshtein edit distance between two strings (case-sensitive, UTF-8 scalar values).
pub fn edit_distance(a: &str, b: &str) -> usize {
    let ac: Vec<char> = a.chars().collect();
    let bc: Vec<char> = b.chars().collect();
    if ac.is_empty() {
        return bc.len();
    }
    if bc.is_empty() {
        return ac.len();
    }
    let mut prev: Vec<usize> = (0..=bc.len()).collect();
    let mut curr: Vec<usize> = vec![0; bc.len() + 1];
    for (i, ca) in ac.iter().enumerate() {
        curr[0] = i + 1;
        for (j, cb) in bc.iter().enumerate() {
            let cost = if ca == cb { 0 } else { 1 };
            curr[j + 1] = (prev[j + 1] + 1)
                .min(curr[j] + 1)
                .min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[bc.len()]
}

/// Returns the closest candidate string to `target` within a small edit-distance threshold.
pub fn suggest_similar<'a>(target: &str, candidates: &[&'a str]) -> Option<&'a str> {
    let max_dist = (target.chars().count() / 2).clamp(1, 3);
    let mut best: Option<(&'a str, usize)> = None;
    let t_low = target.to_ascii_lowercase();
    for &cand in candidates {
        let d = edit_distance(&t_low, &cand.to_ascii_lowercase());
        if d > 0 && d <= max_dist && best.map(|(_, bd)| d < bd).unwrap_or(true) {
            best = Some((cand, d));
        }
    }
    best.map(|(s, _)| s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suggest_similar_catches_typos() {
        let caps = ["IO", "FS.Read", "FS.Write", "Net.Http", "Net.Https", "Clock", "Env"];
        assert_eq!(suggest_similar("FS.Raed", &caps), Some("FS.Read"));
        assert_eq!(suggest_similar("Net.Htp", &caps), Some("Net.Http"));
        assert_eq!(suggest_similar("Clok", &caps), Some("Clock"));
        assert_eq!(suggest_similar("completely_unrelated_xyz", &caps), None);
    }
}
