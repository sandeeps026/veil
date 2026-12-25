use anyhow::{anyhow, Result};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
mod policy;
#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
mod unix;
#[cfg(windows)]
mod windows;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxMode {
    Job,
    LowIl,
    AppContainer,
    None,
}

impl SandboxMode {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "job" | "default" => Ok(Self::Job),
            "low-il" | "low_il" | "lowil" => Ok(Self::LowIl),
            "appcontainer" | "app-container" | "strict" => Ok(Self::AppContainer),
            "none" | "off" => Ok(Self::None),
            other => Err(anyhow!(
                "unknown sandbox mode '{other}': expected job | low-il | appcontainer | none"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Job => "job",
            Self::LowIl => "low-il",
            Self::AppContainer => "appcontainer",
            Self::None => "none",
        }
    }
}

#[derive(Debug, Clone)]
pub struct SpawnSpec {
    pub mode: SandboxMode,
    pub cwd: PathBuf,
    pub program: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    #[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
    pub max_memory_mb: Option<u64>,
    #[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
    pub max_processes: Option<u32>,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub deny_paths: Vec<PathBuf>,
    #[cfg_attr(windows, allow(dead_code))]
    pub extra_read_paths: Vec<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct CapabilityReport {
    pub os_name: String,
    pub job_objects: bool,
    pub low_il: bool,
    pub appcontainer: bool,
    pub note: String,
}

#[derive(Debug, Clone)]
pub struct SensitivePathFinding {
    pub label: &'static str,
    pub path: PathBuf,
    pub exists: bool,
}

pub fn probe_capabilities() -> CapabilityReport {
    #[cfg(windows)]
    {
        windows::probe_capabilities()
    }
    #[cfg(target_os = "macos")]
    {
        macos::probe_capabilities()
    }
    #[cfg(target_os = "linux")]
    {
        linux::probe_capabilities()
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        unix::probe_capabilities()
    }
}

pub fn spawn_and_wait(spec: &SpawnSpec) -> Result<i32> {
    #[cfg(windows)]
    {
        windows::spawn_and_wait(spec)
    }
    #[cfg(target_os = "macos")]
    {
        macos::spawn_and_wait(spec)
    }
    #[cfg(target_os = "linux")]
    {
        linux::spawn_and_wait(spec)
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        unix::spawn_and_wait(spec)
    }
}

/// Detect common high-value credential & agent-auth files on the host machine.
pub fn scan_sensitive_paths(cwd: &Path) -> Vec<SensitivePathFinding> {
    let mut out = Vec::new();
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from);

    if let Some(h) = home {
        let checks: &[(&'static str, &[&str])] = &[
            ("SSH private keys", &[".ssh"]),
            ("AWS credentials", &[".aws", "credentials"]),
            ("Kubernetes config", &[".kube", "config"]),
            ("GPG keyring", &[".gnupg"]),
            ("Claude Code credentials", &[".claude", ".credentials.json"]),
            ("Codex CLI auth", &[".codex", "auth.json"]),
            (
                "Gemini CLI config",
                &[".config", "gemini-api", "config.yaml"],
            ),
            (
                "OpenCode auth",
                &[".local", "share", "opencode", "auth.json"],
            ),
            ("Qwen CLI config", &[".qwen"]),
            ("Codeium/Windsurf data", &[".codeium"]),
            ("npm auth token", &[".npmrc"]),
            ("PyPI credentials", &[".pypirc"]),
            ("Git credentials", &[".git-credentials"]),
            ("Docker config", &[".docker", "config.json"]),
        ];
        for (label, parts) in checks {
            let mut p = h.clone();
            for part in *parts {
                p.push(part);
            }
            out.push(SensitivePathFinding {
                label,
                exists: p.exists(),
                path: p,
            });
        }
    }

    let dotenv = cwd.join(".env");
    if dotenv.exists() {
        out.push(SensitivePathFinding {
            label: "Workspace .env",
            exists: true,
            path: dotenv,
        });
    }
    let dotenv_local = cwd.join(".env.local");
    if dotenv_local.exists() {
        out.push(SensitivePathFinding {
            label: "Workspace .env.local",
            exists: true,
            path: dotenv_local,
        });
    }

    out
}

/// Build a single Windows-style command line argument quoting string.
#[cfg(windows)]
pub fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '\r', '"']) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}
