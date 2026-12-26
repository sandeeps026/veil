use aho_corasick::{AhoCorasick, MatchKind};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use rand::RngCore;
use std::collections::BTreeSet;
use std::sync::Arc;
use zeroize::Zeroize;

use crate::config::{domain_matches, strip_port};

#[derive(Clone)]
pub struct SecretEntry {
    pub env_name: String,
    pub placeholder: String,
    pub real_value: String,
    pub allowed_domains: Vec<String>,
    #[allow(dead_code)]
    pub source: String,
}

impl Drop for SecretEntry {
    fn drop(&mut self) {
        self.real_value.zeroize()
    }
}
impl Drop for BlindEngineInner {
    fn drop(&mut self) {
        self.leak_pattern_bytes.zeroize()
    }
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
    outbound_ac: Option<AhoCorasick>,
    leak_meta: Vec<LeakPattern>,
    leak_replacements: Vec<String>,
    leak_pattern_bytes: Vec<Vec<u8>>,
}

impl BlindEngine {
    pub fn refresh_vault(
        &self,
        read: impl Fn(&str) -> anyhow::Result<Option<String>>,
    ) -> anyhow::Result<Self> {
        let mut entries = self.secrets().to_vec();
        let mut changed = false;
        for entry in entries.iter_mut().filter(|s| s.source == "vault") {
            let value = read(&entry.env_name)?
                .filter(|v| !v.is_empty())
                .ok_or_else(|| anyhow::anyhow!("vault entry unavailable"))?;
            if entry.real_value != value {
                changed = true;
            }
            entry.real_value.zeroize();
            entry.real_value = value;
        }
        if changed {
            Self::try_from_entries(entries)
        } else {
            Ok(self.clone())
        }
    }
    #[cfg(test)]
    pub fn from_entries(secrets: Vec<SecretEntry>) -> Self {
        Self::try_from_entries(secrets).unwrap()
    }
    pub fn try_from_entries(secrets: Vec<SecretEntry>) -> anyhow::Result<Self> {
        let placeholder_patterns: Vec<&str> =
            secrets.iter().map(|s| s.placeholder.as_str()).collect();
        let placeholder_ac = if placeholder_patterns.is_empty() {
            None
        } else {
            AhoCorasick::builder()
                .match_kind(MatchKind::LeftmostLongest)
                .build(&placeholder_patterns)
                .map(Some)?
        };

        let mut leak_patterns: Vec<Vec<u8>> = Vec::new();
        let mut leak_meta: Vec<LeakPattern> = Vec::new();
        let mut leak_replacements: Vec<String> = Vec::new();

        for (idx, s) in secrets.iter().enumerate() {
            // Avoid matching tiny trivial values like "true" or "123".
            if s.real_value.len() < 6 {
                continue;
            }
            let mut candidates: Vec<(Vec<u8>, &'static str)> = vec![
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

            // Catch JSON-escaped secrets (e.g. AWS/GCP/base64 values containing `/`, `\`, or `"`).
            if s.real_value.contains(['/', '\\', '"']) {
                let json_escaped = s
                    .real_value
                    .replace('\\', "\\\\")
                    .replace('"', "\\\"")
                    .replace('/', "\\/");
                candidates.push((json_escaped.into_bytes(), "json_escaped"));
            }

            let mut seen = BTreeSet::new();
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
                .map(Some)?
        };

        // Only the replacement pass uses leftmost-longest matching. Policy checks
        // must consider every binding including overlapping and duplicate values.
        let outbound_ac = if leak_patterns.is_empty() {
            None
        } else {
            Some(AhoCorasick::new(&leak_patterns)?)
        };
        Ok(Self {
            inner: Arc::new(BlindEngineInner {
                outbound_ac,
                secrets,
                placeholder_ac,
                leak_ac,
                leak_meta,
                leak_replacements,
                leak_pattern_bytes: leak_patterns,
            }),
        })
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

    fn block_unbound(&self, host: &str, input: &[u8]) -> Option<OutboundAction> {
        // First check if a raw or encoded secret value is leaking to an unauthorized host.
        if let Some(ac) = &self.inner.outbound_ac {
            for mat in ac.find_overlapping_iter(input) {
                let meta = &self.inner.leak_meta[mat.pattern().as_usize()];
                let secret = &self.inner.secrets[meta.secret_index];
                if !secret.is_allowed_for_host(host) {
                    return Some(OutboundAction::Block {
                        reason: match meta.encoding {
                            "raw" => "raw-secret-exfil",
                            _ => "encoded-secret-exfil",
                        },
                        secret_name: secret.env_name.clone(),
                    });
                }
            }
        }

        None
    }

    /// Inspect outbound bytes destined for `host`.
    /// 1. Blocks raw / URL-encoded / base64 secret values sent to unauthorized hosts.
    /// 2. Blocks placeholders sent to unauthorized hosts.
    /// 3. Swaps placeholders to real secret values ONLY for bound, authorized hosts.
    pub fn inspect_and_inject(&self, host: &str, input: &[u8]) -> OutboundAction {
        if let Some(blocked) = self.block_unbound(host, input) {
            return blocked;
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
            // Very short values are excluded from raw scanning and cannot be safely scrubbed.
            if secret.real_value.len() < 6 {
                return OutboundAction::Block {
                    secret_name: secret.env_name.clone(),
                    reason: "secret-too-short",
                };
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
        // A value shared by multiple names must satisfy every binding, even after substitution.
        if let Some(blocked) = self.block_unbound(host, &out) {
            out.zeroize();
            return blocked;
        }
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
    fn scrubs_json_escaped_slash_secret() {
        let eng = BlindEngine::from_entries(vec![SecretEntry {
            env_name: "AWS_SECRET".into(),
            placeholder: "__VEIL_aws__".into(),
            real_value: "wJalrXUtnFEMI/K7MDENG/bPxRfiCY".into(),
            allowed_domains: vec!["s3.amazonaws.com".into()],
            source: "env".into(),
        }]);
        let body = br#"{"secret":"wJalrXUtnFEMI\/K7MDENG\/bPxRfiCY"}"#;
        let (clean, names) = eng.scrub_response(body);
        let s = String::from_utf8(clean).unwrap();
        assert_eq!(s, r#"{"secret":"__VEIL_aws__"}"#);
        assert_eq!(names, vec!["AWS_SECRET"]);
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

    #[test]
    fn enforce_policy_for_every_detected_credential() {
        let mut entries = test_engine().secrets().to_vec();
        entries.push(SecretEntry {
            env_name: "SECOND".into(),
            placeholder: "__VEIL_abcdef000000__".into(),
            real_value: "second-fixture-value".into(),
            source: "test".into(),
            allowed_domains: vec!["example.local".into()],
        });
        let engine = BlindEngine::from_entries(entries);
        assert!(
            matches!(engine.inspect_and_inject("api.stripe.com",b"sk_live_SUPER_SECRET_999 second-fixture-value"),OutboundAction::Block{secret_name,..} if secret_name=="SECOND")
        );
    }
    #[test]
    fn stream_scrubs_every_boundary() {
        let engine = test_engine();
        let raw = engine.secrets()[0].real_value.as_bytes();
        for i in 0..=raw.len() {
            let mut stream = engine.stream_scrubber();
            let mut output = stream.push(&raw[..i]).0;
            output.extend(stream.push(&raw[i..]).0);
            output.extend(stream.finish().0);
            assert_eq!(output, engine.secrets()[0].placeholder.as_bytes());
        }
    }

    #[test]
    fn duplicate_values_respect_both_bindings() {
        let mut entries = test_engine().secrets().to_vec();
        let mut other = entries[0].clone();
        other.placeholder = "__VEIL_001122334455__".into();
        other.allowed_domains.clear();
        entries.push(other);
        let value = entries[0].real_value.clone();
        let token = entries[0].placeholder.clone();
        let engine = BlindEngine::from_entries(entries);
        assert!(matches!(
            engine.inspect_and_inject("api.stripe.com", token.as_bytes()),
            OutboundAction::Block { .. }
        ));
        assert!(matches!(
            engine.inspect_and_inject("api.stripe.com", value.as_bytes()),
            OutboundAction::Block { .. }
        ));
    }
    #[test]
    fn rotation_preserves_bindings_and_inflight_snapshot() {
        let old = BlindEngine::from_entries(vec![SecretEntry {
            env_name: "API_KEY".into(),
            placeholder: "__VEIL_rotating__".into(),
            real_value: "old-fixture".into(),
            source: "vault".into(),
            allowed_domains: vec!["ok.test".into()],
        }]);
        assert!(old.refresh_vault(|_| Ok(None)).is_err());
        let next = old
            .refresh_vault(|_| Ok(Some("new-fixture".into())))
            .unwrap();
        for (engine, expected) in [(&old, "old-fixture"), (&next, "new-fixture")] {
            assert!(
                matches!(engine.inspect_and_inject("ok.test",b"__VEIL_rotating__"),OutboundAction::Forward{data,..} if data==expected.as_bytes())
            );
            assert!(matches!(
                engine.inspect_and_inject("other.test", b"__VEIL_rotating__"),
                OutboundAction::Block { .. }
            ));
            assert_eq!(
                engine.scrub_response(expected.as_bytes()).0,
                b"__VEIL_rotating__"
            );
        }
    }
    #[test]
    fn unscannable_short_value_is_never_injected() {
        let mut entry = test_engine().secrets()[0].clone();
        entry.real_value = "12345".into();
        let token = entry.placeholder.clone();
        let engine = BlindEngine::from_entries(vec![entry]);
        assert!(matches!(
            engine.inspect_and_inject("api.stripe.com", token.as_bytes()),
            OutboundAction::Block {
                reason: "secret-too-short",
                ..
            }
        ));
    }
}
