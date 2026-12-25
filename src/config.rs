use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const DEFAULT_ALLOWLIST: &[&str] = &[
    "api.github.com",
    "github.com",
    "raw.githubusercontent.com",
    "registry.npmjs.org",
    "pypi.org",
    "files.pythonhosted.org",
    "index.crates.io",
    "static.crates.io",
    "crates.io",
];

pub const DEFAULT_DENY_ENV_PATTERNS: &[&str] = &[
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "STRIPE_SECRET_KEY",
    "STRIPE_API_KEY",
    "SLACK_TOKEN",
    "SLACK_BOT_TOKEN",
    "NPM_TOKEN",
    "PYPI_API_TOKEN",
    "DOCKER_PASSWORD",
    "DATABASE_URL",
    "PRIVATE_KEY",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VeilConfig {
    #[serde(default)]
    pub sandbox: SandboxConfig,
    #[serde(default)]
    pub egress: EgressConfig,
    #[serde(default)]
    pub secrets: BTreeMap<String, SecretRule>,
    #[serde(default)]
    pub env_files: Vec<PathBuf>,
    #[serde(default)]
    pub audit: AuditConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxConfig {
    /// "job" | "low-il" | "appcontainer" | "none"
    #[serde(default = "default_sandbox_mode")]
    pub mode: String,
    #[serde(default)]
    pub max_memory_mb: Option<u64>,
    #[serde(default)]
    pub max_processes: Option<u32>,
    #[serde(default)]
    pub deny_paths: Vec<PathBuf>,
    /// Replace secret values in on-disk `.env` files with placeholders during the session,
    /// restoring exact original bytes on exit (crash-recovery journaled in `~/.veil/backups`).
    #[serde(default = "default_true")]
    pub mask_env: bool,
    /// When false (default), only secret-looking keys (by name, value signature, or `[secrets]`)
    /// are blinded/masked in `.env` files — leaving flags like `NODE_ENV=development` or
    /// `PORT=3000` untouched so apps keep working out of the box.
    #[serde(default)]
    pub mask_all_env_keys: bool,
    /// Extra `.env` key names that should never be blinded or masked.
    #[serde(default)]
    pub public_keys: Vec<String>,
}

fn default_true() -> bool {
    true
}

fn default_sandbox_mode() -> String {
    "job".to_string()
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            mode: default_sandbox_mode(),
            max_memory_mb: None,
            max_processes: None,
            deny_paths: Vec::new(),
            mask_env: true,
            mask_all_env_keys: false,
            public_keys: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressConfig {
    /// When false (default), hosts not in `allow` or any secret rule are blocked (403).
    #[serde(default)]
    pub allow_all: bool,
    #[serde(default = "default_egress_allow")]
    pub allow: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
    /// Allowed hosts tunneled as raw encrypted TLS (no MITM) — ideal for HTTP/2 or cert-pinned
    /// IDE backends (e.g. `api3.cursor.sh`, `repo42.cursor.sh`).
    #[serde(default)]
    pub passthrough: Vec<String>,
    /// Maximum request/response body size inspected in memory (bytes).
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
}

fn default_egress_allow() -> Vec<String> {
    DEFAULT_ALLOWLIST.iter().map(|s| s.to_string()).collect()
}

fn default_max_body_bytes() -> usize {
    10 * 1024 * 1024
}

impl Default for EgressConfig {
    fn default() -> Self {
        Self {
            allow_all: false,
            allow: default_egress_allow(),
            deny: Vec::new(),
            passthrough: Vec::new(),
            max_body_bytes: default_max_body_bytes(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SecretRule {
    /// Domains allowed to receive the real value of this secret (e.g. ["api.stripe.com"]).
    #[serde(default)]
    pub domains: Vec<String>,
    /// Optional source: "env" | "vault" | "dotenv" (auto-detected if omitted).
    #[serde(default)]
    pub source: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuditConfig {
    #[serde(default)]
    pub path: Option<PathBuf>,
}

impl Default for VeilConfig {
    fn default() -> Self {
        Self {
            sandbox: SandboxConfig::default(),
            egress: EgressConfig::default(),
            secrets: BTreeMap::new(),
            env_files: vec![PathBuf::from(".env")],
            audit: AuditConfig::default(),
        }
    }
}

impl VeilConfig {
    pub fn discover(start_dir: &Path) -> Result<(Self, Option<PathBuf>)> {
        let mut dir = Some(start_dir);
        while let Some(current) = dir {
            let candidate = current.join("veil.toml");
            if candidate.is_file() {
                let raw = std::fs::read_to_string(&candidate)
                    .with_context(|| format!("failed to read {}", candidate.display()))?;
                let cfg: VeilConfig = toml::from_str(&raw)
                    .with_context(|| format!("failed to parse {}", candidate.display()))?;
                return Ok((cfg, Some(candidate)));
            }
            dir = current.parent();
        }
        Ok((Self::default(), None))
    }

    pub fn load_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let cfg: VeilConfig =
            toml::from_str(&raw).with_context(|| format!("failed to parse {}", path.display()))?;
        Ok(cfg)
    }

    pub fn all_allowed_hosts(&self) -> Vec<String> {
        let mut hosts = self.egress.allow.clone();
        for rule in self.secrets.values() {
            for d in &rule.domains {
                if !hosts.iter().any(|h| h.eq_ignore_ascii_case(d)) {
                    hosts.push(d.clone());
                }
            }
        }
        hosts
    }

    /// Decide whether a `.env` key/value pair should be blinded & masked.
    pub fn should_blind_dotenv_entry(&self, key: &str, value: &str) -> bool {
        if value.is_empty() {
            return false;
        }
        if self
            .sandbox
            .public_keys
            .iter()
            .any(|p| p.eq_ignore_ascii_case(key))
        {
            return false;
        }
        if self.secrets.contains_key(key) || self.sandbox.mask_all_env_keys {
            return true;
        }
        if is_common_public_key(key) {
            return false;
        }
        looks_sensitive_env_name(key)
            || !guess_domains_for_key(key).is_empty()
            || looks_sensitive_value(value)
    }

    pub fn is_passthrough_host(&self, host: &str) -> bool {
        let host_clean = strip_port(host).to_ascii_lowercase();
        self.egress
            .passthrough
            .iter()
            .any(|pat| domain_matches(&host_clean, pat))
    }

    pub fn is_host_allowed(&self, host: &str) -> bool {
        let host_clean = strip_port(host).to_ascii_lowercase();
        if self
            .egress
            .deny
            .iter()
            .any(|pat| domain_matches(&host_clean, pat))
        {
            return false;
        }
        if self.egress.allow_all {
            return true;
        }
        if self
            .egress
            .allow
            .iter()
            .any(|pat| domain_matches(&host_clean, pat))
        {
            return true;
        }
        if self.is_passthrough_host(&host_clean) {
            return true;
        }
        self.secrets.values().any(|rule| {
            rule.domains
                .iter()
                .any(|pat| domain_matches(&host_clean, pat))
        })
    }
}

pub fn strip_port(host: &str) -> &str {
    if host.starts_with('[') {
        if let Some(end) = host.find(']') {
            return &host[1..end];
        }
    }
    // Only split on `:` when there is exactly one colon (IPv4 / hostname + port).
    // Bare IPv6 addresses like `::1` must be returned intact.
    if host.matches(':').count() == 1 {
        if let Some((h, port)) = host.rsplit_once(':') {
            if port.chars().all(|c| c.is_ascii_digit()) {
                return h;
            }
        }
    }
    host
}

/// Matches exact hostname (case-insensitive) or `*.example.com` wildcard (matches subdomains only,
/// or `**.example.com` / exact root when specified separately).
pub fn domain_matches(host: &str, pattern: &str) -> bool {
    let h = strip_port(host).to_ascii_lowercase();
    let p = pattern.trim().to_ascii_lowercase();
    if p.is_empty() {
        return false;
    }
    if p == "*" {
        return true;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        return h.ends_with(&format!(".{suffix}")) && h.len() > suffix.len() + 1;
    }
    h == p
}

/// Parse a `.env` file into ordered `(KEY, VALUE)` pairs.
/// Handles comments, optional `export ` prefix, single/double quotes, and inline spaces.
pub fn parse_dotenv(content: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map(str::trim).unwrap_or(line);
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            continue;
        }
        let val = val.trim();
        let unquoted = if val.len() >= 2 && val.starts_with('"') && val.ends_with('"') {
            val[1..val.len() - 1]
                .replace("\\n", "\n")
                .replace("\\\"", "\"")
                .replace("\\\\", "\\")
        } else if val.len() >= 2 && val.starts_with('\'') && val.ends_with('\'') {
            val[1..val.len() - 1].to_string()
        } else {
            // Strip trailing inline comment preceded by whitespace.
            match val.find(" #") {
                Some(idx) => val[..idx].trim_end().to_string(),
                None => val.to_string(),
            }
        };
        out.push((key.to_string(), unquoted));
    }
    out
}

/// Merge user's existing `NO_PROXY` entries with required local bypasses so local dev servers
/// (Vite, Next.js, Postgres, Redis, etc.) never route through `veil`'s proxy.
pub fn merge_no_proxy(existing: Option<&str>) -> String {
    let mut items: Vec<String> = Vec::new();
    for required in ["localhost", "127.0.0.1", "::1", "*.local"] {
        items.push(required.to_string());
    }
    if let Some(raw) = existing {
        for part in raw.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() && !items.iter().any(|i| i.eq_ignore_ascii_case(trimmed)) {
                items.push(trimmed.to_string());
            }
        }
    }
    items.join(",")
}

pub struct AgentPreset {
    pub name: &'static str,
    pub allow_hosts: &'static [&'static str],
    /// Hosts tunneled as raw encrypted TLS (HTTP/2 or certificate-pinned IDE endpoints).
    pub passthrough_hosts: &'static [&'static str],
}

/// Automatically allow required API domains for known AI coding CLIs AND GUI apps so
/// `veil claude`, `veil codex`, `veil cursor`, etc. work with zero flags.
/// Unknown/attacker domains remain blocked (HTTP 403) and secret-domain locks stay enforced.
pub fn agent_preset_for_command(program: &str) -> Option<AgentPreset> {
    let base = program
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(program)
        .to_ascii_lowercase();
    let name = base
        .strip_suffix(".exe")
        .or_else(|| base.strip_suffix(".cmd"))
        .or_else(|| base.strip_suffix(".bat"))
        .unwrap_or(&base);

    match name {
        "claude" | "claude-code" => Some(AgentPreset {
            name: "claude",
            allow_hosts: &[
                "api.anthropic.com",
                "*.anthropic.com",
                "claude.ai",
                "*.claude.ai",
                "console.anthropic.com",
                "statsig.anthropic.com",
            ],
            passthrough_hosts: &[],
        }),
        "codex" => Some(AgentPreset {
            name: "codex",
            allow_hosts: &[
                "api.openai.com",
                "*.openai.com",
                "chatgpt.com",
                "*.chatgpt.com",
                "auth.openai.com",
                "*.oaistatic.com",
                "*.oaiusercontent.com",
            ],
            passthrough_hosts: &[],
        }),
        "gemini" => Some(AgentPreset {
            name: "gemini",
            allow_hosts: &[
                "generativelanguage.googleapis.com",
                "*.googleapis.com",
                "accounts.google.com",
                "oauth2.googleapis.com",
            ],
            passthrough_hosts: &[],
        }),
        "aider" => Some(AgentPreset {
            name: "aider",
            allow_hosts: &[
                "api.openai.com",
                "api.anthropic.com",
                "openrouter.ai",
                "api.deepseek.com",
            ],
            passthrough_hosts: &[],
        }),
        "opencode" => Some(AgentPreset {
            name: "opencode",
            allow_hosts: &[
                "api.openai.com",
                "api.anthropic.com",
                "openrouter.ai",
                "generativelanguage.googleapis.com",
            ],
            passthrough_hosts: &[],
        }),
        "goose" => Some(AgentPreset {
            name: "goose",
            allow_hosts: &["api.openai.com", "api.anthropic.com", "openrouter.ai"],
            passthrough_hosts: &[],
        }),
        "qwen" => Some(AgentPreset {
            name: "qwen",
            allow_hosts: &[
                "dashscope.aliyuncs.com",
                "dashscope-intl.aliyuncs.com",
                "*.aliyuncs.com",
                "api.openai.com",
            ],
            passthrough_hosts: &[],
        }),
        "cursor" => Some(AgentPreset {
            name: "cursor",
            allow_hosts: &[
                "api2.cursor.sh",
                "api3.cursor.sh",
                "api4.cursor.sh",
                "api5.cursor.sh",
                "repo42.cursor.sh",
                "*.cursor.sh",
                "cursor.com",
                "*.cursor.com",
                "marketplace.cursorapi.com",
                "cursor-cdn.com",
                "download.todesktop.com",
                "api.openai.com",
                "api.anthropic.com",
            ],
            // Cursor Tab & codebase indexing require HTTP/2 streaming.
            passthrough_hosts: &["api3.cursor.sh", "repo42.cursor.sh", "*.gcpp.cursor.sh"],
        }),
        "windsurf" => Some(AgentPreset {
            name: "windsurf",
            allow_hosts: &[
                "server.self-serve.windsurf.com",
                "*.windsurf.com",
                "inference.codeium.com",
                "*.codeium.com",
                "*.codeiumdata.com",
                "api.openai.com",
                "api.anthropic.com",
            ],
            passthrough_hosts: &["inference.codeium.com"],
        }),
        "code" | "code-insiders" | "vscode" => Some(AgentPreset {
            name: "vscode",
            allow_hosts: &[
                "update.code.visualstudio.com",
                "marketplace.visualstudio.com",
                "*.gallery.vsassets.io",
                "*.gallerycdn.vsassets.io",
                "*.vscode-cdn.net",
                "github.com",
                "api.github.com",
                "*.githubcopilot.com",
                "*.githubassets.com",
                "*.avatars.githubusercontent.com",
                "api.openai.com",
                "api.anthropic.com",
                "openrouter.ai",
                "generativelanguage.googleapis.com",
            ],
            passthrough_hosts: &[],
        }),
        "antigravity" => Some(AgentPreset {
            name: "antigravity",
            allow_hosts: &[
                "*.googleapis.com",
                "accounts.google.com",
                "oauth2.googleapis.com",
            ],
            passthrough_hosts: &[],
        }),
        _ => None,
    }
}

/// Union of all known CLI + GUI preset hosts (used by the shared background `veil proxy` daemon).
pub fn all_preset_hosts() -> (Vec<String>, Vec<String>) {
    let mut allow = Vec::new();
    let mut pass = Vec::new();
    for name in [
        "claude",
        "codex",
        "gemini",
        "aider",
        "opencode",
        "goose",
        "qwen",
        "cursor",
        "windsurf",
        "vscode",
        "antigravity",
    ] {
        if let Some(preset) = agent_preset_for_command(name) {
            for h in preset.allow_hosts {
                if !allow.iter().any(|x: &String| x.eq_ignore_ascii_case(h)) {
                    allow.push((*h).to_string());
                }
            }
            for h in preset.passthrough_hosts {
                if !pass.iter().any(|x: &String| x.eq_ignore_ascii_case(h)) {
                    pass.push((*h).to_string());
                }
            }
        }
    }
    (allow, pass)
}

pub fn guess_domains_for_key(key: &str) -> Vec<String> {
    let k = key.to_ascii_uppercase();
    if k.contains("STRIPE") {
        vec!["api.stripe.com".into()]
    } else if k.contains("OPENAI") {
        vec!["api.openai.com".into()]
    } else if k.contains("ANTHROPIC") {
        vec!["api.anthropic.com".into()]
    } else if k.contains("GITHUB") || k == "GH_TOKEN" {
        vec!["api.github.com".into(), "github.com".into()]
    } else if k.contains("SLACK") {
        vec!["slack.com".into(), "*.slack.com".into()]
    } else if k.contains("NPM") {
        vec!["registry.npmjs.org".into()]
    } else if k.contains("PYPI") {
        vec!["pypi.org".into(), "upload.pypi.org".into()]
    } else if k.contains("CLOUDFLARE") || k.starts_with("CF_") {
        vec!["api.cloudflare.com".into()]
    } else if k.contains("SUPABASE") {
        vec!["*.supabase.co".into()]
    } else if k.contains("VERCEL") {
        vec!["api.vercel.com".into()]
    } else if k.contains("AWS") {
        vec!["*.amazonaws.com".into()]
    } else if k.contains("SENDGRID") {
        vec!["api.sendgrid.com".into()]
    } else if k.contains("TWILIO") {
        vec!["api.twilio.com".into()]
    } else {
        Vec::new()
    }
}

pub fn is_common_public_key(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "NODE_ENV"
            | "APP_ENV"
            | "ENV"
            | "ENVIRONMENT"
            | "PORT"
            | "HOST"
            | "HOSTNAME"
            | "DEBUG"
            | "LOG_LEVEL"
            | "RUST_LOG"
            | "TZ"
            | "LANG"
            | "LC_ALL"
            | "PUBLIC_MODE"
            | "CI"
    ) || upper.starts_with("NEXT_PUBLIC_")
        || upper.starts_with("VITE_PUBLIC_")
}

/// Detect values that strongly resemble API keys, tokens, JWTs, private keys, or credentialed URLs,
/// even if the variable name itself looks innocuous (e.g., `MY_CUSTOM_FOO=sk_live_...`).
pub fn looks_sensitive_value(value: &str) -> bool {
    let v = value.trim();
    if v.len() < 12 {
        return false;
    }
    const PREFIXES: &[&str] = &[
        "sk-",
        "sk_live_",
        "sk_test_",
        "pk_live_",
        "rk_live_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "AKIA",
        "ASIA",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxs-",
        "AIza",
        "SG.",
        "hf_",
        "npm_",
        "pypi-",
        "eyJ", // JWT header
        "-----BEGIN ",
    ];
    if PREFIXES.iter().any(|p| v.starts_with(p)) {
        return true;
    }
    // URL containing embedded credentials (`scheme://user:password@host`).
    if let Some((_, rest)) = v.split_once("://") {
        let authority = rest.split('/').next().unwrap_or(rest);
        if let Some((creds, _host)) = authority.split_once('@') {
            if creds.contains(':') && !creds.starts_with(':') {
                return true;
            }
        }
    }
    false
}

pub fn looks_sensitive_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    if DEFAULT_DENY_ENV_PATTERNS.iter().any(|p| upper == *p) {
        return true;
    }
    const MARKERS: &[&str] = &[
        "_API_KEY",
        "_SECRET",
        "_TOKEN",
        "_PASSWORD",
        "_PRIVATE_KEY",
        "SECRET_KEY",
        "ACCESS_KEY",
        "CLIENT_SECRET",
        "AUTH_TOKEN",
    ];
    MARKERS
        .iter()
        .any(|m| upper.ends_with(m) || upper.contains(m))
}

pub fn default_veil_home() -> PathBuf {
    if let Some(dir) = std::env::var_os("VEIL_HOME") {
        return PathBuf::from(dir);
    }
    if let Some(home) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
        return PathBuf::from(home).join(".veil");
    }
    PathBuf::from(".veil")
}

pub fn generate_starter_toml(detected_keys: &[String]) -> String {
    let mut s = String::from(
        "# veil.toml — Credential-blinding sandbox & domain-locked egress proxy config\n\
         # Secret VALUES are never stored here. Only variable names & allowed domains.\n\
         \n\
         [sandbox]\n\
         # Windows modes: \"job\" (default, safe anywhere), \"low-il\", \"appcontainer\", \"none\"\n\
         mode = \"job\"\n\
         mask_env = true\n\
         mask_all_env_keys = false\n\
         # public_keys = [\"PUBLIC_API_BASE\"]\n\
         # max_memory_mb = 2048\n\
         # max_processes = 64\n\
         \n\
         # Dotenv files whose keys are automatically blinded inside the child process.\n\
         env_files = [\".env\"]\n\
         \n\
         [egress]\n\
         # Deny-by-default: outbound hosts not listed here (or in [secrets.*.domains]) are blocked.\n\
         allow_all = false\n\
         allow = [\n\
         \x20   \"api.github.com\",\n\
         \x20   \"github.com\",\n\
         \x20   \"raw.githubusercontent.com\",\n\
         \x20   \"registry.npmjs.org\",\n\
         \x20   \"pypi.org\",\n\
         \x20   \"files.pythonhosted.org\",\n\
         \x20   \"index.crates.io\",\n\
         \x20   \"static.crates.io\",\n\
         ]\n\
         deny = []\n\
         \n",
    );

    if detected_keys.is_empty() {
        s.push_str(
            "# Example secret binding (uncomment and customize):\n\
             # [secrets.STRIPE_SECRET_KEY]\n\
             # domains = [\"api.stripe.com\"]\n",
        );
    } else {
        s.push_str("# Detected secret variable bindings (values stay in .env or OS vault):\n");
        for key in detected_keys {
            let domains = guess_domains_for_key(key);
            let dom_list = domains
                .iter()
                .map(|d| format!("\"{d}\""))
                .collect::<Vec<_>>()
                .join(", ");
            s.push_str(&format!("[secrets.{key}]\n"));
            s.push_str(&format!("domains = [{dom_list}]\n\n"));
        }
    }

    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_domain_matches() {
        assert!(domain_matches("api.stripe.com", "api.stripe.com"));
        assert!(domain_matches("API.STRIPE.COM:443", "api.stripe.com"));
        assert_eq!(strip_port("::1"), "::1");
        assert_eq!(strip_port("[::1]:44555"), "::1");
        assert_eq!(strip_port("127.0.0.1:44555"), "127.0.0.1");
        assert!(domain_matches("foo.github.com", "*.github.com"));
        assert!(!domain_matches("github.com", "*.github.com"));
        assert!(!domain_matches("evilgithub.com", "*.github.com"));
        assert!(!domain_matches("api.stripe.com.evil.com", "api.stripe.com"));
    }

    #[test]
    fn test_parse_dotenv() {
        let input = r#"
# comment
export STRIPE_KEY="sk_live_abc123"
SIMPLE=hello # inline comment
SINGLE='literal $val'
EMPTY=
"#;
        let parsed = parse_dotenv(input);
        assert_eq!(parsed.len(), 4);
        assert_eq!(parsed[0], ("STRIPE_KEY".into(), "sk_live_abc123".into()));
        assert_eq!(parsed[1], ("SIMPLE".into(), "hello".into()));
        assert_eq!(parsed[2], ("SINGLE".into(), "literal $val".into()));
        assert_eq!(parsed[3], ("EMPTY".into(), "".into()));
    }

    #[test]
    fn test_allowlist_and_deny_precedence() {
        let mut cfg = VeilConfig::default();
        cfg.egress.allow_all = true;
        cfg.egress.deny = vec!["evil.com".into()];
        assert!(cfg.is_host_allowed("api.github.com"));
        assert!(!cfg.is_host_allowed("evil.com"));
    }

    #[test]
    fn test_smart_secret_detection_leaves_public_flags_alone() {
        let cfg = VeilConfig::default();
        assert!(!cfg.should_blind_dotenv_entry("NODE_ENV", "development"));
        assert!(!cfg.should_blind_dotenv_entry("PORT", "3000"));
        assert!(!cfg.should_blind_dotenv_entry("PUBLIC_MODE", "dev"));
        assert!(!cfg.should_blind_dotenv_entry("NEXT_PUBLIC_APP_URL", "https://example.com"));
        assert!(cfg.should_blind_dotenv_entry("STRIPE_SECRET_KEY", "anything_here"));
        // Even with a harmless variable name, secret-shaped values are caught!
        assert!(cfg.should_blind_dotenv_entry("FOO", "sk_live_abc123456789"));
        assert!(
            cfg.should_blind_dotenv_entry("MY_CONN", "postgres://admin:secret@db.local:5432/app")
        );
        assert!(cfg.should_blind_dotenv_entry("CUSTOM_AUTH", "ghp_1234567890abcdef1234567890"));
        assert!(cfg.should_blind_dotenv_entry("MY_JWT", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc"));
    }

    #[test]
    fn test_public_keys_override_and_mask_all() {
        let mut cfg = VeilConfig::default();
        cfg.sandbox.public_keys = vec!["STRIPE_PUBLIC_TOKEN".into()];
        assert!(!cfg.should_blind_dotenv_entry("STRIPE_PUBLIC_TOKEN", "pk_live_1234567890"));

        cfg.sandbox.mask_all_env_keys = true;
        assert!(cfg.should_blind_dotenv_entry("CUSTOM_FLAG", "yes"));
        // explicit public_keys still wins over mask_all_env_keys
        assert!(!cfg.should_blind_dotenv_entry("STRIPE_PUBLIC_TOKEN", "pk_live_1234567890"));
    }

    #[test]
    fn test_merge_no_proxy_preserves_existing_without_duplicates() {
        let merged = merge_no_proxy(Some("internal.corp, LOCALHOST, 10.0.0.1"));
        assert!(merged.contains("localhost"));
        assert!(merged.contains("127.0.0.1"));
        assert!(merged.contains("::1"));
        assert!(merged.contains("*.local"));
        assert!(merged.contains("internal.corp"));
        assert!(merged.contains("10.0.0.1"));
        assert_eq!(
            merged
                .split(',')
                .filter(|x| x.eq_ignore_ascii_case("localhost"))
                .count(),
            1
        );
    }

    #[test]
    fn test_agent_presets_match_paths_and_extensions() {
        let p = agent_preset_for_command(r"C:\Users\dev\AppData\Local\claude.EXE").unwrap();
        assert_eq!(p.name, "claude");
        assert!(p.allow_hosts.contains(&"api.anthropic.com"));

        let p = agent_preset_for_command("/usr/local/bin/codex").unwrap();
        assert_eq!(p.name, "codex");
        assert!(p.allow_hosts.contains(&"api.openai.com"));
        assert!(p.allow_hosts.contains(&"chatgpt.com"));

        let cur = agent_preset_for_command("cursor.exe").unwrap();
        assert!(cur.allow_hosts.contains(&"api2.cursor.sh"));
        assert!(cur.passthrough_hosts.contains(&"api3.cursor.sh"));

        let ws = agent_preset_for_command("windsurf").unwrap();
        assert!(ws.allow_hosts.contains(&"inference.codeium.com"));

        assert!(agent_preset_for_command("vscode").is_some());
        assert!(agent_preset_for_command("antigravity").is_some());
        assert!(agent_preset_for_command("gemini").is_some());
        assert!(agent_preset_for_command("qwen").is_some());
        assert!(agent_preset_for_command("curl").is_none());
    }
}
