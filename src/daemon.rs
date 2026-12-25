use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use crate::audit::{now_ms, AuditLogger};
use crate::blind::{BlindEngine, SecretEntry};
use crate::ca::VeilCa;
use crate::config::{
    all_preset_hosts, default_veil_home, guess_domains_for_key, looks_sensitive_env_name,
    VeilConfig,
};
use crate::proxy::{ProxyOptions, VeilProxy};
use crate::vault;

pub const DEFAULT_PROXY_PORT: u16 = 41990;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonState {
    pub pid: u32,
    pub port: u16,
    pub started_at_ms: u64,
}

impl DaemonState {
    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }
}

pub fn state_path() -> PathBuf {
    default_veil_home().join("proxy.json")
}

pub fn load_state() -> Option<DaemonState> {
    let raw = fs::read_to_string(state_path()).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn is_listening(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok()
}

pub fn status() -> Option<DaemonState> {
    let st = load_state()?;
    if is_listening(st.port) {
        Some(st)
    } else {
        None
    }
}

pub fn start_background(port: u16, allow_all_hosts: bool) -> Result<DaemonState> {
    if let Some(existing) = status() {
        return Ok(existing);
    }

    let exe = std::env::current_exe().context("failed to resolve current veil binary path")?;
    let mut cmd = Command::new(exe);
    cmd.args(["proxy", "serve", "--port", &port.to_string()]);
    if allow_all_hosts {
        cmd.arg("--allow-all-hosts");
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
    }

    let child = cmd.spawn().context("failed to spawn veil proxy daemon")?;
    let pid = child.id();

    // Wait up to 3s for loopback listener to become ready.
    for _ in 0..30 {
        if is_listening(port) {
            let st = DaemonState {
                pid,
                port,
                started_at_ms: now_ms(),
            };
            save_state(&st)?;
            return Ok(st);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(anyhow!(
        "veil proxy daemon did not start listening on 127.0.0.1:{port} within 3s"
    ))
}

pub fn stop() -> Result<bool> {
    let Some(st) = load_state() else {
        return Ok(false);
    };
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/PID", &st.pid.to_string(), "/F"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(not(windows))]
    {
        let _ = Command::new("kill")
            .args(["-TERM", &st.pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = fs::remove_file(state_path());
    Ok(true)
}

pub async fn serve_foreground(port: u16, allow_all_hosts: bool) -> Result<()> {
    let mut cfg = VeilConfig::default();
    if allow_all_hosts {
        cfg.egress.allow_all = true;
    }
    let (preset_allow, preset_pass) = all_preset_hosts();
    for h in preset_allow {
        if !cfg.egress.allow.iter().any(|x| x.eq_ignore_ascii_case(&h)) {
            cfg.egress.allow.push(h);
        }
    }
    for h in preset_pass {
        if !cfg
            .egress
            .passthrough
            .iter()
            .any(|x| x.eq_ignore_ascii_case(&h))
        {
            cfg.egress.passthrough.push(h);
        }
    }

    // Load secrets from OS vault and sensitive host env vars.
    let mut entries = Vec::new();
    let mut seen = BTreeMap::<String, bool>::new();
    if let Ok(keys) = vault::list() {
        for key in keys {
            if let Ok(Some(val)) = vault::get(&key) {
                if !val.is_empty() {
                    entries.push(SecretEntry {
                        env_name: key.clone(),
                        placeholder: BlindEngine::generate_placeholder(),
                        real_value: val,
                        allowed_domains: guess_domains_for_key(&key),
                        source: "vault".to_string(),
                    });
                    seen.insert(key, true);
                }
            }
        }
    }
    for (key, val) in std::env::vars() {
        if seen.contains_key(&key) || val.len() < 6 || !looks_sensitive_env_name(&key) {
            continue;
        }
        entries.push(SecretEntry {
            env_name: key.clone(),
            placeholder: BlindEngine::generate_placeholder(),
            real_value: val,
            allowed_domains: guess_domains_for_key(&key),
            source: "host_env".to_string(),
        });
    }

    let ca = Arc::new(VeilCa::load_persistent_or_ephemeral()?);
    let session_id = format!("daemon-{}", now_ms());
    let audit = AuditLogger::open(None, session_id)?;
    let bind_addr = SocketAddr::from(([127, 0, 0, 1], port));
    let proxy = VeilProxy::start(ProxyOptions {
        config: cfg,
        blind: BlindEngine::from_entries(entries),
        audit: audit.clone(),
        ca,
        host_overrides: HashMap::new(),
        extra_roots: Vec::new(),
        bind_addr: Some(bind_addr),
    })
    .await?;

    let st = DaemonState {
        pid: std::process::id(),
        port: proxy.addr().port(),
        started_at_ms: now_ms(),
    };
    save_state(&st)?;
    audit.record(
        "daemon_start",
        None,
        None,
        Some(&format!("listening on {}", proxy.url())),
        false,
    );

    let _ = tokio::signal::ctrl_c().await;
    proxy.shutdown();
    let _ = fs::remove_file(state_path());
    Ok(())
}

fn save_state(st: &DaemonState) -> Result<()> {
    let p = state_path();
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&p, serde_json::to_vec_pretty(st)?)?;
    Ok(())
}
