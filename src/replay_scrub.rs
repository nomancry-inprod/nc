//! Taint-aware `secret[T]` scrubbing for replay transcripts (Ghost Capsules foundation).
//!
//! This module is intentionally standalone and uses only the Rust standard library
//! so replay transcript sanitization can run deterministically without external
//! dependencies.

/// A single recorded replay transcript entry eligible for taint-aware scrubbing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScrubItem {
    /// Entry key, header name, or field path.
    pub key: String,
    /// Raw or previously serialized entry payload.
    pub payload: String,
    /// Explicit taint flag (e.g. derived from `secret[T]`).
    pub is_secret: bool,
}

/// Summary statistics returned by [`scrub_items`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ScrubStats {
    /// Total number of items inspected.
    pub total: usize,
    /// Number of items whose payload was redacted.
    pub scrubbed: usize,
    /// Total original payload bytes across all scrubbed items.
    pub bytes_redacted: usize,
}

const SENSITIVE_KEY_PATTERNS: &[&str] = &[
    "password",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "private_key",
    "cookie",
    "credential",
];

const FNV1A_64_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_64_PRIME: u64 = 0x0000_0100_0000_01b3;

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash = FNV1A_64_OFFSET_BASIS;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV1A_64_PRIME);
    }
    hash
}

/// Returns `true` if `key` contains a known sensitive credential identifier
/// (case-insensitive).
pub fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SENSITIVE_KEY_PATTERNS
        .iter()
        .any(|pattern| lower.contains(pattern))
}

/// Produces a deterministic, format-stable redacted placeholder for `payload`
/// seeded with a 64-bit FNV-1a digest.
///
/// The format is `<REDACTED:len={byte_len}:hash={hex8}>`, where `hex8` is the
/// lowercase 8-hex-digit folded FNV-1a hash of the payload bytes.
pub fn scrub_payload_deterministic(payload: &str) -> String {
    let byte_len = payload.len();
    let digest = fnv1a_64(payload.as_bytes());
    let folded = ((digest >> 32) ^ digest) as u32;
    format!("<REDACTED:len={byte_len}:hash={folded:08x}>")
}

/// Scrubs every item in `items` where `is_secret == true` or
/// [`is_sensitive_key`] returns `true` for `item.key`.
///
/// Non-secret items are left untouched verbatim.
pub fn scrub_items(items: &mut [ScrubItem]) -> ScrubStats {
    let mut stats = ScrubStats {
        total: items.len(),
        scrubbed: 0,
        bytes_redacted: 0,
    };

    for item in items.iter_mut() {
        if item.is_secret || is_sensitive_key(&item.key) {
            stats.bytes_redacted += item.payload.len();
            stats.scrubbed += 1;
            item.payload = scrub_payload_deterministic(&item.payload);
        }
    }

    stats
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_secret_flag_scrubs_non_sensitive_key() {
        let mut items = vec![ScrubItem {
            key: "user.note".to_string(),
            payload: "super-sensitive-body".to_string(),
            is_secret: true,
        }];

        let stats = scrub_items(&mut items);

        assert_eq!(
            stats,
            ScrubStats {
                total: 1,
                scrubbed: 1,
                bytes_redacted: "super-sensitive-body".len(),
            }
        );
        assert!(items[0].payload.starts_with("<REDACTED:len=20:hash="));
        assert!(items[0].payload.ends_with('>'));
    }

    #[test]
    fn sensitive_key_detection_is_case_insensitive() {
        let sensitive_keys = [
            "password",
            "USER_PASSWORD",
            "clientSecret",
            "auth_token",
            "api_key",
            "X-ApiKey",
            "Authorization",
            "rsa_private_key",
            "Set-Cookie",
            "aws_credential_id",
        ];
        for key in sensitive_keys {
            assert!(is_sensitive_key(key), "expected sensitive key: {key}");
        }

        let safe_keys = ["username", "request_id", "content_type", "endpoint", "status"];
        for key in safe_keys {
            assert!(!is_sensitive_key(key), "expected non-sensitive key: {key}");
        }
    }

    #[test]
    fn non_secret_items_preserved_verbatim() {
        let original = "GET /v1/health HTTP/1.1".to_string();
        let mut items = vec![ScrubItem {
            key: "request_line".to_string(),
            payload: original.clone(),
            is_secret: false,
        }];

        let stats = scrub_items(&mut items);

        assert_eq!(items[0].payload, original);
        assert_eq!(
            stats,
            ScrubStats {
                total: 1,
                scrubbed: 0,
                bytes_redacted: 0,
            }
        );
    }

    #[test]
    fn scrub_payload_is_deterministic_and_distinct() {
        let a1 = scrub_payload_deterministic("alpha-secret");
        let a2 = scrub_payload_deterministic("alpha-secret");
        let b = scrub_payload_deterministic("beta-secret!");

        assert_eq!(a1, a2);
        assert!(a1.starts_with("<REDACTED:len=12:hash="));
        assert!(b.starts_with("<REDACTED:len=12:hash="));
        assert_ne!(a1, b);
    }

    #[test]
    fn stats_accuracy_across_mixed_items() {
        let mut items = vec![
            ScrubItem {
                key: "http.method".to_string(),
                payload: "POST".to_string(),
                is_secret: false,
            },
            ScrubItem {
                key: "header.Authorization".to_string(),
                payload: "Bearer abc123".to_string(), // 13 bytes
                is_secret: false,
            },
            ScrubItem {
                key: "custom.field".to_string(),
                payload: "9999".to_string(), // 4 bytes
                is_secret: true,
            },
            ScrubItem {
                key: "body.api_key".to_string(),
                payload: "sk_test_xyz".to_string(), // 11 bytes
                is_secret: true,
            },
            ScrubItem {
                key: "response.code".to_string(),
                payload: "200".to_string(),
                is_secret: false,
            },
        ];

        let stats = scrub_items(&mut items);

        assert_eq!(
            stats,
            ScrubStats {
                total: 5,
                scrubbed: 3,
                bytes_redacted: 13 + 4 + 11,
            }
        );
        assert_eq!(items[0].payload, "POST");
        assert!(items[1].payload.starts_with("<REDACTED:len=13:hash="));
        assert!(items[2].payload.starts_with("<REDACTED:len=4:hash="));
        assert!(items[3].payload.starts_with("<REDACTED:len=11:hash="));
        assert_eq!(items[4].payload, "200");
    }

    #[test]
    fn empty_slice_and_empty_payload_handled() {
        let mut empty: Vec<ScrubItem> = Vec::new();
        assert_eq!(scrub_items(&mut empty), ScrubStats::default());

        let mut items = vec![ScrubItem {
            key: "empty_token".to_string(),
            payload: String::new(),
            is_secret: false,
        }];
        let stats = scrub_items(&mut items);
        assert_eq!(
            stats,
            ScrubStats {
                total: 1,
                scrubbed: 1,
                bytes_redacted: 0,
            }
        );
        assert!(items[0].payload.starts_with("<REDACTED:len=0:hash="));
    }
}
