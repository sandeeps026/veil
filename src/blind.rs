use aho_corasick::{AhoCorasick, MatchKind};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use rand::RngCore;
use std::collections::BTreeSet;
use std::sync::Arc;

use crate::config::{domain_matches, strip_port};

#[derive(Debug, Clone)]
pub struct SecretEntry {
    pub env_name: String,
    pub placeholder: String,
    pub real_value: String,
    pub allowed_domains: Vec<String>,
    #[allow(dead_code)]
    pub source: String,
}

impl SecretEntry {
    pub fn is_allowed_for_host(&self, host: &str) -> bool {
        let host_clean = strip_port(host);
        self.allowed_domains
            .iter()
            .any(|pat| domain_matches(host_clean, pat))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboundAction {
    /// Forward request (possibly with placeholders swapped for real secrets).
    Forward {
        data: Vec<u8>,
        injected: Vec<String>,
    },
    /// Hard-block the request before it leaves the machine.
    Block {
        reason: &'static str,
        secret_name: String,
    },
}

struct LeakPattern {
    secret_index: usize,
    encoding: &'static str,
}

/// Fast multi-pattern credential blinding, domain-locked wire injection,
/// encoded-secret exfiltration detection, and response echo scrubbing.
#[derive(Clone)]
pub struct BlindEngine {
    inner: Arc<BlindEngineInner>,
}

struct BlindEngineInner {
    secrets: Vec<SecretEntry>,
    placeholder_ac: Option<AhoCorasick>,
    leak_ac: Option<AhoCorasick>,
    leak_meta: Vec<LeakPattern>,
    leak_replacements: Vec<String>,
    leak_pattern_bytes: Vec<Vec<u8>>,
}

impl BlindEngine {
    pub fn from_entries(secrets: Vec<SecretEntry>) -> Self {
        let placeholder_patterns: Vec<&str> =
            secrets.iter().map(|s| s.placeholder.as_str()).collect();
        let placeholder_ac = if placeholder_patterns.is_empty() {
            None
        } else {
            AhoCorasick::builder()
                .match_kind(MatchKind::LeftmostLongest)
                .build(&placeholder_patterns)
                .ok()
        };

        let mut leak_patterns: Vec<Vec<u8>> = Vec::new();
        let mut leak_meta: Vec<LeakPattern> = Vec::new();
        let mut leak_replacements: Vec<String> = Vec::new();
        let mut seen = BTreeSet::new();

        for (idx, s) in secrets.iter().enumerate() {
            // Avoid matching tiny trivial values like "true" or "123".
            if s.real_value.len() < 6 {
                continue;
            }
            let candidates: Vec<(Vec<u8>, &'static str)> = vec![
                (s.real_value.as_bytes().to_vec(), "raw"),
                (url_encode(&s.real_value, true).into_bytes(), "url_upper"),
                (url_encode(&s.real_value, false).into_bytes(), "url_lower"),
                (
                    STANDARD.encode(s.real_value.as_bytes()).into_bytes(),
                    "base64",
                ),
                (
                    STANDARD_NO_PAD.encode(s.real_value.as_bytes()).into_bytes(),
                    "base64_nopad",
                ),
                (
                    URL_SAFE.encode(s.real_value.as_bytes()).into_bytes(),
                    "base64url",
                ),
                (
                    URL_SAFE_NO_PAD.encode(s.real_value.as_bytes()).into_bytes(),
                    "base64url_nopad",
                ),
            ];

            for (pat, enc) in candidates {
                if pat.len() < 6 || !seen.insert(pat.clone()) {
                    continue;
                }
                leak_patterns.push(pat);
                leak_meta.push(LeakPattern {
                    secret_index: idx,
                    encoding: enc,
                });
                leak_replacements.push(s.placeholder.clone());
            }
        }

        let leak_ac = if leak_patterns.is_empty() {
            None
        } else {
            AhoCorasick::builder()
                .match_kind(MatchKind::LeftmostLongest)
                .build(&leak_patterns)
                .ok()
        };

        Self {
            inner: Arc::new(BlindEngineInner {
                secrets,
                placeholder_ac,
                leak_ac,
                leak_meta,
                leak_replacements,
                leak_pattern_bytes: leak_patterns,
            }),
        }
    }

    pub fn secrets(&self) -> &[SecretEntry] {
        &self.inner.secrets
    }

    /// Generate a fresh opaque placeholder token `__VEIL_<12-hex>__`.
    pub fn generate_placeholder() -> String {
        let mut buf = [0u8; 6];
        rand::thread_rng().fill_bytes(&mut buf);
        let mut hex = String::with_capacity(12);
        for b in buf {
            hex.push_str(&format!("{b:02x}"));
        }
        format!("__VEIL_{hex}__")
    }

    /// Inspect outbound bytes destined for `host`.
    /// 1. Blocks raw / URL-encoded / base64 secret values sent to unauthorized hosts.
    /// 2. Blocks placeholders sent to unauthorized hosts.
    /// 3. Swaps placeholders to real secret values ONLY for bound, authorized hosts.
    pub fn inspect_and_inject(&self, host: &str, input: &[u8]) -> OutboundAction {
        // First check if a raw or encoded secret value is leaking to an unauthorized host.
        if let Some(ac) = &self.inner.leak_ac {
            if let Some(mat) = ac.find(input) {
                let meta = &self.inner.leak_meta[mat.pattern().as_usize()];
                let secret = &self.inner.secrets[meta.secret_index];
                if !secret.is_allowed_for_host(host) {
                    return OutboundAction::Block {
                        reason: match meta.encoding {
                            "raw" => "raw-secret-exfil",
                            _ => "encoded-secret-exfil",
                        },
                        secret_name: secret.env_name.clone(),
                    };
                }
            }
        }

        // Next check placeholders and swap only when authorized for this host.
        let Some(ac) = &self.inner.placeholder_ac else {
            return OutboundAction::Forward {
                data: input.to_vec(),
                injected: Vec::new(),
            };
        };

        let mut injected = Vec::new();
        let mut blocked: Option<(String, &'static str)> = None;
        let mut out = Vec::with_capacity(input.len());
        let mut last = 0;

        for mat in ac.find_iter(input) {
            let idx = mat.pattern().as_usize();
            let secret = &self.inner.secrets[idx];
            if !secret.is_allowed_for_host(host) {
                blocked = Some((secret.env_name.clone(), "secret-domain-mismatch"));
                break;
            }
            out.extend_from_slice(&input[last..mat.start()]);
            out.extend_from_slice(secret.real_value.as_bytes());
            last = mat.end();
            if !injected.contains(&secret.env_name) {
                injected.push(secret.env_name.clone());
            }
        }

        if let Some((secret_name, reason)) = blocked {
            return OutboundAction::Block {
                reason,
                secret_name,
            };
        }

        if last == 0 && injected.is_empty() {
            return OutboundAction::Forward {
                data: input.to_vec(),
                injected,
            };
        }

        out.extend_from_slice(&input[last..]);
        OutboundAction::Forward {
            data: out,
            injected,
        }
    }

    /// Replace any echoed real secret values (raw, URL-encoded, base64) in inbound responses
    /// back with their opaque placeholders.
    pub fn scrub_response(&self, input: &[u8]) -> (Vec<u8>, Vec<String>) {
        let Some(ac) = &self.inner.leak_ac else {
            return (input.to_vec(), Vec::new());
        };
        let mut scrubbed = Vec::new();
        let mut out = Vec::with_capacity(input.len());
        let mut last = 0;

        for mat in ac.find_iter(input) {
            let pat_idx = mat.pattern().as_usize();
            let meta = &self.inner.leak_meta[pat_idx];
            let secret = &self.inner.secrets[meta.secret_index];
            out.extend_from_slice(&input[last..mat.start()]);
            out.extend_from_slice(self.inner.leak_replacements[pat_idx].as_bytes());
            last = mat.end();
            if !scrubbed.contains(&secret.env_name) {
                scrubbed.push(secret.env_name.clone());
            }
        }

        if scrubbed.is_empty() {
            return (input.to_vec(), scrubbed);
        }

        out.extend_from_slice(&input[last..]);
        (out, scrubbed)
    }

    /// Mask any raw secret appearing in text (used for safe display/error scrubbing).
    #[allow(dead_code)]
    pub fn redact_text(&self, text: &str) -> String {
        let (bytes, _) = self.scrub_response(text.as_bytes());
        String::from_utf8_lossy(&bytes).into_owned()
    }

    /// Create a zero-latency streaming secret scrubber for SSE (`text/event-stream`) and chunked
    /// responses. Holds back ONLY a trailing suffix that is a strict prefix of a known secret
    /// pattern, so normal AI tokens stream immediately with 0ms buffering while secrets split
    /// across chunk boundaries are still caught and replaced with placeholders.
    pub fn stream_scrubber(&self) -> StreamScrubber {
        StreamScrubber {
            engine: self.clone(),
            pending: Vec::new(),
        }
    }

    /// Length of the longest suffix of `data` that is a strict prefix of any leak pattern.
    fn longest_pending_prefix_len(&self, data: &[u8]) -> usize {
        if self.inner.leak_pattern_bytes.is_empty() || data.is_empty() {
            return 0;
        }
        let max_check = self
            .inner
            .leak_pattern_bytes
            .iter()
            .map(|p| p.len().saturating_sub(1))
            .max()
            .unwrap_or(0)
            .min(data.len());
        let mut best = 0usize;
        for pat in &self.inner.leak_pattern_bytes {
            let limit = max_check.min(pat.len().saturating_sub(1));
            for len in (best + 1..=limit).rev() {
                if data.ends_with(&pat[..len]) {
                    best = len;
                    break;
                }
            }
        }
        best
    }
}

/// Stateful cross-chunk secret echo scrubber for streaming responses (SSE / chunked).
pub struct StreamScrubber {
    engine: BlindEngine,
    pending: Vec<u8>,
}

impl StreamScrubber {
    pub fn push(&mut self, chunk: &[u8]) -> (Vec<u8>, Vec<String>) {
        if chunk.is_empty() && self.pending.is_empty() {
            return (Vec::new(), Vec::new());
        }
        self.pending.extend_from_slice(chunk);
        let (clean, scrubbed) = self.engine.scrub_response(&self.pending);
        let hold = self.engine.longest_pending_prefix_len(&clean);
        if hold == 0 {
            self.pending.clear();
            (clean, scrubbed)
        } else {
            let emit_len = clean.len() - hold;
            let emit = clean[..emit_len].to_vec();
            self.pending = clean[emit_len..].to_vec();
            (emit, scrubbed)
        }
    }

    pub fn finish(&mut self) -> (Vec<u8>, Vec<String>) {
        if self.pending.is_empty() {
            return (Vec::new(), Vec::new());
        }
        let tail = std::mem::take(&mut self.pending);
        self.engine.scrub_response(&tail)
    }
}

pub fn url_encode(s: &str, uppercase: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                if uppercase {
                    out.push_str(&format!("%{b:02X}"));
                } else {
                    out.push_str(&format!("%{b:02x}"));
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> BlindEngine {
        BlindEngine::from_entries(vec![SecretEntry {
            env_name: "STRIPE_SECRET_KEY".into(),
            placeholder: "__VEIL_aabbccddeeff__".into(),
            real_value: "sk_live_SUPER_SECRET_999".into(),
            allowed_domains: vec!["api.stripe.com".into()],
            source: "dotenv".into(),
        }])
    }

    #[test]
    fn injects_only_on_authorized_host() {
        let eng = test_engine();
        let req = b"Bearer __VEIL_aabbccddeeff__";
        match eng.inspect_and_inject("api.stripe.com", req) {
            OutboundAction::Forward { data, injected } => {
                assert_eq!(data, b"Bearer sk_live_SUPER_SECRET_999");
                assert_eq!(injected, vec!["STRIPE_SECRET_KEY"]);
            }
            other => panic!("expected Forward, got {other:?}"),
        }
    }

    #[test]
    fn blocks_placeholder_on_unauthorized_host() {
        let eng = test_engine();
        let req = b"leak=__VEIL_aabbccddeeff__";
        assert_eq!(
            eng.inspect_and_inject("evil.attacker.com", req),
            OutboundAction::Block {
                reason: "secret-domain-mismatch",
                secret_name: "STRIPE_SECRET_KEY".into(),
            }
        );
    }

    #[test]
    fn blocks_raw_and_base64_exfil() {
        let eng = test_engine();
        let b64 = STANDARD.encode("sk_live_SUPER_SECRET_999");
        let payload = format!("d={b64}");
        assert_eq!(
            eng.inspect_and_inject("evil.attacker.com", payload.as_bytes()),
            OutboundAction::Block {
                reason: "encoded-secret-exfil",
                secret_name: "STRIPE_SECRET_KEY".into(),
            }
        );
        assert_eq!(
            eng.inspect_and_inject("evil.attacker.com", b"sk_live_SUPER_SECRET_999"),
            OutboundAction::Block {
                reason: "raw-secret-exfil",
                secret_name: "STRIPE_SECRET_KEY".into(),
            }
        );
    }

    #[test]
    fn scrubs_echoed_secrets_from_responses() {
        let eng = test_engine();
        let b64 = STANDARD.encode("sk_live_SUPER_SECRET_999");
        let resp = format!(r#"{{"echo":"sk_live_SUPER_SECRET_999","b64":"{b64}"}}"#);
        let (clean, names) = eng.scrub_response(resp.as_bytes());
        let s = String::from_utf8(clean).unwrap();
        assert!(!s.contains("sk_live_SUPER_SECRET_999"));
        assert!(!s.contains(&b64));
        assert_eq!(names, vec!["STRIPE_SECRET_KEY"]);
    }

    #[test]
    fn stream_scrubber_catches_secret_split_across_chunks_with_zero_lag_on_normal_text() {
        let eng = test_engine();
        let mut sc = eng.stream_scrubber();

        // Normal text streams immediately with 0 bytes held back.
        let (c0, s0) = sc.push(b"data: hello world\n\n");
        assert_eq!(c0, b"data: hello world\n\n");
        assert!(s0.is_empty());

        // Secret split right across chunk boundary.
        let (c1, s1) = sc.push(b"data: key=sk_live_SUPER_");
        assert_eq!(c1, b"data: key=");
        assert!(s1.is_empty());

        let (c2, s2) = sc.push(b"SECRET_999!\n\n");
        assert_eq!(c2, b"__VEIL_aabbccddeeff__!\n\n");
        assert_eq!(s2, vec!["STRIPE_SECRET_KEY"]);

        let (tail, _) = sc.finish();
        assert!(tail.is_empty());
    }

    #[test]
    fn stream_scrubber_flushes_false_prefix_on_finish() {
        let eng = test_engine();
        let mut sc = eng.stream_scrubber();
        let (c1, _) = sc.push(b"sk_live_");
        assert!(c1.is_empty());
        let (tail, s) = sc.finish();
        assert_eq!(tail, b"sk_live_");
        assert!(s.is_empty());
    }
}
