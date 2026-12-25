use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::default_veil_home;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub ts_ms: u64,
    pub session_id: String,
    pub event: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default)]
    pub blocked: bool,
}

#[derive(Debug, Default, Clone)]
pub struct SessionCounters {
    pub secrets_blinded: usize,
    pub requests_allowed: usize,
    pub requests_blocked: usize,
    pub secrets_injected: usize,
    pub exfil_blocked: usize,
    pub responses_scrubbed: usize,
}

#[derive(Clone)]
pub struct AuditLogger {
    path: PathBuf,
    session_id: String,
    lock: Arc<Mutex<SessionCounters>>,
    persist: bool,
}

impl AuditLogger {
    pub fn open(custom_path: Option<&Path>, session_id: String) -> Result<Self> {
        let path = match custom_path {
            Some(p) => p.to_path_buf(),
            None => default_veil_home().join("audit.jsonl"),
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create audit dir {}", parent.display()))?;
        }
        Ok(Self {
            path,
            session_id,
            lock: Arc::new(Mutex::new(SessionCounters::default())),
            persist: true,
        })
    }

    pub fn in_memory(session_id: String) -> Self {
        Self {
            path: default_veil_home().join("audit.jsonl"),
            session_id,
            lock: Arc::new(Mutex::new(SessionCounters::default())),
            persist: false,
        }
    }

    #[allow(dead_code)]
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn counters(&self) -> SessionCounters {
        self.lock.lock().expect("audit lock").clone()
    }

    pub fn record(
        &self,
        event: &str,
        host: Option<&str>,
        secret_name: Option<&str>,
        detail: Option<&str>,
        blocked: bool,
    ) {
        let mut c = self.lock.lock().expect("audit lock");
        match event {
            "secret_blinded" => c.secrets_blinded += 1,
            "request_allowed" => c.requests_allowed += 1,
            "request_blocked" => c.requests_blocked += 1,
            "secret_injected" => c.secrets_injected += 1,
            "exfil_blocked" | "raw_secret_exfil" => {
                c.exfil_blocked += 1;
                c.requests_blocked += 1;
            }
            "response_scrubbed" => c.responses_scrubbed += 1,
            _ => {}
        }
        drop(c);

        if !self.persist {
            return;
        }

        let rec = AuditEvent {
            ts_ms: now_ms(),
            session_id: self.session_id.clone(),
            event: event.to_string(),
            host: host.map(str::to_string),
            secret_name: secret_name.map(str::to_string),
            detail: detail.map(str::to_string),
            blocked,
        };
        if let Ok(line) = serde_json::to_string(&rec) {
            if let Ok(mut f) = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)
            {
                let _ = writeln!(f, "{line}");
            }
        }
    }
}

pub fn read_recent(
    path: Option<&Path>,
    tail: usize,
    blocked_only: bool,
) -> Result<Vec<AuditEvent>> {
    let path = match path {
        Some(p) => p.to_path_buf(),
        None => default_veil_home().join("audit.jsonl"),
    };
    if !path.exists() {
        return Ok(Vec::new());
    }
    let content = fs::read_to_string(&path)
        .with_context(|| format!("failed to read audit log {}", path.display()))?;
    let mut events: Vec<AuditEvent> = content
        .lines()
        .filter_map(|line| serde_json::from_str::<AuditEvent>(line).ok())
        .filter(|e| !blocked_only || e.blocked)
        .collect();
    if events.len() > tail {
        events.drain(0..events.len() - tail);
    }
    Ok(events)
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
