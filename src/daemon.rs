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
    instance: u64,
    allow_all_hosts: bool,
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

fn active(st: &DaemonState) -> bool {
    let file = default_veil_home().join(format!("daemon-{:016x}.lock", st.instance));
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(file)
        .is_ok_and(|f| matches!(f.try_lock(), Err(std::fs::TryLockError::WouldBlock)))
}
pub fn status() -> Option<DaemonState> {
    load_state().filter(|st| active(st) && is_listening(st.port))
}

pub fn start_background(port: u16, allow_all_hosts: bool) -> Result<DaemonState> {
    let _tx = crate::storage::lock("daemon-control.lock")?;
    anyhow::ensure!(port != 0, "choose a nonzero proxy port");
    if let Some(st) = status() {
        anyhow::ensure!(
            st.port == port && st.allow_all_hosts == allow_all_hosts,
            "existing proxy at {} has different settings. Stop it before changing port or policy",
            st.url()
        );
        return Ok(st);
    }
    anyhow::ensure!(
        !is_listening(port),
        "port {port} already occupied. Choose --port or stop the previous proxy first"
    );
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

    let mut child = cmd.spawn().context("failed to spawn veil proxy daemon")?;
    for _ in 0..100 {
        if let Some(exit) = child.try_wait()? {
            anyhow::bail!(
                "daemon exited ({exit}). Run veil proxy serve --port {port} for diagnostics"
            );
        }
        if let Some(st) = status().filter(|st| st.pid == child.id() && st.port == port) {
            return Ok(st);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
    anyhow::bail!("daemon startup timed out")
}

pub fn stop() -> Result<bool> {
    let _tx = crate::storage::lock("daemon-control.lock")?;
    let Some(st) = load_state().filter(active) else {
        return Ok(false);
    };
    // Only the instance holding this lease can acknowledge the request. Never signal a cached PID.
    let request = default_veil_home().join(format!("stop-{:016x}", st.instance));
    crate::storage::replace(&request, b"stop")?;
    for _ in 0..100 {
        if !active(&st) {
            return Ok(true);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    anyhow::bail!("proxy did not acknowledge shutdown")
}

pub async fn serve_foreground(port: u16, allow_all_hosts: bool) -> Result<()> {
    let _exclusive = crate::storage::try_lock("daemon-service.lock")?;
    let global_cfg = default_veil_home().join("veil.toml");
    let mut cfg = if global_cfg.is_file() {
        VeilConfig::load_file(&global_cfg)?
    } else {
        VeilConfig::default()
    };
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

    crate::control::apply(&mut cfg, "proxy", false, false)?;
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
                        allowed_domains: cfg
                            .secrets
                            .get(&key)
                            .filter(|r| !r.domains.is_empty())
                            .map(|r| r.domains.clone())
                            .unwrap_or_else(|| guess_domains_for_key(&key)),
                        source: "vault".to_string(),
                    });
                    seen.insert(key, true);
                }
            }
        }
    }
    for (key, val) in std::env::vars() {
        if seen.contains_key(&key)
            || val.is_empty()
            || (!cfg.custom_sensitive(&key) && (val.len() < 6 || !looks_sensitive_env_name(&key)))
        {
            continue;
        }
        entries.push(SecretEntry {
            env_name: key.clone(),
            placeholder: BlindEngine::generate_placeholder(),
            real_value: val,
            allowed_domains: cfg
                .secrets
                .get(&key)
                .filter(|r| !r.domains.is_empty())
                .map(|r| r.domains.clone())
                .unwrap_or_else(|| guess_domains_for_key(&key)),
            source: "host_env".to_string(),
        });
    }

    let ca = Arc::new(VeilCa::load_persistent_or_ephemeral()?);
    let session_id = format!("daemon-{}", now_ms());
    let audit = AuditLogger::open(cfg.audit.path.as_deref(), session_id)?;
    let bind_addr = SocketAddr::from(([127, 0, 0, 1], port));
    let proxy = VeilProxy::start(ProxyOptions {
        config: cfg,
        blind: BlindEngine::try_from_entries(entries)?,
        audit: audit.clone(),
        ca,
        host_overrides: HashMap::new(),
        extra_roots: Vec::new(),
        bind_addr: Some(bind_addr),
    })
    .await?;

    let instance = rand::random::<u64>();
    let name = format!("daemon-{instance:016x}.lock");
    let lease = crate::storage::lock(&name)?;
    let request = default_veil_home().join(format!("stop-{instance:016x}"));
    let st = DaemonState {
        instance,
        allow_all_hosts,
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

    tokio::select! {
        res=tokio::signal::ctrl_c()=>{res?;},
        _=async{while !request.exists(){tokio::time::sleep(Duration::from_millis(100)).await}}=>{}
    }
    let _ = fs::remove_file(request);
    proxy.shutdown();
    let _ = fs::remove_file(state_path());
    drop(lease);
    let _ = fs::remove_file(default_veil_home().join(name));
    Ok(())
}

fn save_state(st: &DaemonState) -> Result<()> {
    let p = state_path();
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent)?;
    }
    crate::storage::replace(&p, &serde_json::to_vec_pretty(st)?)?;
    Ok(())
}

/// Register user-level login autostart for `veil proxy start` (zero admin privileges required).
pub fn install_autostart(port: u16) -> Result<String> {
    let exe = std::env::current_exe().context("failed to resolve veil binary path")?;
    #[cfg(windows)]
    {
        let value = format!(
            "\"{}\" --portable \"{}\" proxy start --port {port}",
            exe.display(),
            default_veil_home().display()
        );
        let out = Command::new("reg")
            .args([
                "add",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "/v",
                "veil-proxy",
                "/t",
                "REG_SZ",
                "/d",
                &value,
                "/f",
            ])
            .output()
            .context("failed to update HKCU Run registry key")?;
        if !out.status.success() {
            return Err(anyhow!(
                "reg add failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok("registered HKCU\\...\\Run\\veil-proxy".to_string())
    }
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or_else(|| anyhow!("HOME is not set"))?;
        let dir = home.join("Library").join("LaunchAgents");
        fs::create_dir_all(&dir)?;
        let plist = dir.join("dev.veil.proxy.plist");
        let content = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>dev.veil.proxy</string>
  <key>ProgramArguments</key><array>
    <string>{}</string><string>--portable</string><string>{}</string><string>proxy</string><string>start</string><string>--port</string><string>{port}</string>
  </array>
  <key>RunAtLoad</key><true/>
</dict></plist>
"#,
            exe.to_string_lossy()
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;"),
            default_veil_home()
                .to_string_lossy()
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
        );
        crate::storage::replace(&plist, content.as_bytes())?;
        Ok(format!("wrote {}", plist.display()))
    }
    #[cfg(target_os = "linux")]
    {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or_else(|| anyhow!("HOME is not set"))?;
        let dir = home.join(".config").join("autostart");
        fs::create_dir_all(&dir)?;
        let desktop = dir.join("veil-proxy.desktop");
        let escape = |path: &std::path::Path| {
            path.to_string_lossy()
                .replace('\\', "\\\\\\\\")
                .replace('"', "\\\"")
                .replace('%', "%%")
                .replace('$', "\\$")
                .replace('\x60', "\\\x60")
        };
        let content = format!(
            "[Desktop Entry]\nType=Application\nName=veil proxy\nExec=\"{}\" --portable \"{}\" proxy start --port {port}\nX-GNOME-Autostart-enabled=true\n",
            escape(&exe),escape(&default_veil_home())
        );
        crate::storage::replace(&desktop, content.as_bytes())?;
        Ok(format!("wrote {}", desktop.display()))
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        let _ = (exe, port);
        Err(anyhow!("autostart not implemented on this OS"))
    }
}

/// Remove user-level login autostart entry.
pub fn remove_autostart() -> Result<Option<String>> {
    #[cfg(windows)]
    {
        let out = Command::new("reg")
            .args([
                "delete",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "/v",
                "veil-proxy",
                "/f",
            ])
            .output();
        if out.is_ok_and(|o| o.status.success()) {
            return Ok(Some("removed HKCU\\...\\Run\\veil-proxy".to_string()));
        }
        Ok(None)
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            let plist = home
                .join("Library")
                .join("LaunchAgents")
                .join("dev.veil.proxy.plist");
            if plist.is_file() {
                let _ = fs::remove_file(&plist);
                return Ok(Some(format!("removed {}", plist.display())));
            }
        }
        Ok(None)
    }
    #[cfg(target_os = "linux")]
    {
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            let desktop = home
                .join(".config")
                .join("autostart")
                .join("veil-proxy.desktop");
            if desktop.is_file() {
                let _ = fs::remove_file(&desktop);
                return Ok(Some(format!("removed {}", desktop.display())));
            }
        }
        Ok(None)
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        Ok(None)
    }
}

pub fn is_autostart_enabled() -> bool {
    #[cfg(windows)]
    {
        Command::new("reg")
            .args([
                "query",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "/v",
                "veil-proxy",
            ])
            .output()
            .is_ok_and(|o| o.status.success())
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME").is_some_and(|h| {
            PathBuf::from(h)
                .join("Library")
                .join("LaunchAgents")
                .join("dev.veil.proxy.plist")
                .is_file()
        })
    }
    #[cfg(target_os = "linux")]
    {
        std::env::var_os("HOME").is_some_and(|h| {
            PathBuf::from(h)
                .join(".config")
                .join("autostart")
                .join("veil-proxy.desktop")
                .is_file()
        })
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn daemon_identity_requires_live_instance_lease() {
        let st = DaemonState {
            instance: 42,
            pid: std::process::id(),
            port: 0,
            started_at_ms: 0,
            allow_all_hosts: false,
        };
        let lease = crate::storage::lock("daemon-000000000000002a.lock").unwrap();
        assert!(active(&st));
        drop(lease);
        assert!(!active(&st));
    }
}
