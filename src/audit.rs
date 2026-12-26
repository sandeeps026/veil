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
        let result = (|| -> Result<()> {
            let mut line = serde_json::to_vec(&rec)?;
            line.push(b'\n');
            let mut options = OpenOptions::new();
            options.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut f = options.open(&self.path)?;
            f.write_all(&line)?;
            Ok(())
        })();
        if let Err(e) = result {
            eprintln!(
                "veil: unable to append audit log {}: {e}",
                self.path.display()
            );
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
    read_until(&path, tail, blocked_only, u64::MAX)
}
/// Follow mode must resume at the start of any incomplete JSONL record.
pub fn complete_end(path: &Path) -> Result<u64> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = match fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e.into()),
    };
    let mut pos = file.metadata()?.len();
    let mut block = [0u8; 4096];
    while pos > 0 {
        let n = pos.min(block.len() as u64) as usize;
        pos -= n as u64;
        file.seek(SeekFrom::Start(pos))?;
        file.read_exact(&mut block[..n])?;
        if let Some(index) = block[..n].iter().rposition(|b| *b == b'\n') {
            return Ok(pos + index as u64 + 1);
        }
    }
    Ok(0)
}
pub fn read_until(
    path: &Path,
    tail: usize,
    blocked_only: bool,
    end: u64,
) -> Result<Vec<AuditEvent>> {
    use std::io::{Read, Seek, SeekFrom};
    if tail == 0 || !path.try_exists()? {
        return Ok(vec![]);
    }
    let mut file =
        fs::File::open(path).with_context(|| format!("cannot read {}", path.display()))?;
    let mut pos = file.metadata()?.len().min(end);
    let mut events = vec![];
    let mut line = Vec::new();
    let mut block = vec![0u8; 64 * 1024];
    // Scan from the tail so dashboard refresh cost does not grow with the audit history.
    'blocks: while pos != 0 {
        let len = pos.min(block.len() as u64) as usize;
        pos -= len as u64;
        file.seek(SeekFrom::Start(pos))?;
        file.read_exact(&mut block[..len])?;
        for byte in block[..len].iter().rev() {
            if *byte != b'\n' {
                line.push(*byte);
                continue;
            }
            line.reverse();
            if let Ok(event) = serde_json::from_slice::<AuditEvent>(&line) {
                if !blocked_only || event.blocked {
                    events.push(event);
                    if events.len() == tail {
                        break 'blocks;
                    }
                }
            }
            line.clear();
        }
    }
    if events.len() < tail && !line.is_empty() {
        line.reverse();
        if let Ok(event) = serde_json::from_slice::<AuditEvent>(&line) {
            if !blocked_only || event.blocked {
                events.push(event)
            }
        }
    }
    events.reverse();
    Ok(events)
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reverse_tail_preserves_order_across_blocks() {
        let log = AuditLogger::open(None, "session".into()).unwrap();
        log.record("first", None, None, None, true);
        log.record("large", None, None, Some(&"x".repeat(70000)), true);
        let mid = fs::metadata(log.path()).unwrap().len();
        log.record("last", None, None, None, false);
        assert_eq!(read_recent(None, 1, false).unwrap()[0].event, "last");
        assert_eq!(read_recent(None, 1, true).unwrap()[0].event, "large");
        let records = read_until(log.path(), 5, false, mid).unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].event, "first");
    }
    #[test]
    fn follow_resumes_at_partial_record_boundary() {
        let log = AuditLogger::open(None, "follow".into()).unwrap();
        assert_eq!(complete_end(log.path()).unwrap(), 0);
        log.record("first", None, None, None, true);
        let end = fs::metadata(log.path()).unwrap().len();
        let mut file = OpenOptions::new().append(true).open(log.path()).unwrap();
        let start = format!(
            r#"{{"ts_ms":1,"session_id":"demo","event":"next","detail":"{}"#,
            "x".repeat(9000)
        );
        file.write_all(start.as_bytes()).unwrap();
        assert_eq!(complete_end(log.path()).unwrap(), end);
        assert_eq!(read_until(log.path(), 5, true, end).unwrap().len(), 1);
        file.write_all(b"\",\"blocked\":true}\r\n").unwrap();
        assert_eq!(
            complete_end(log.path()).unwrap(),
            file.metadata().unwrap().len()
        );
        let rows = read_recent(None, 5, true).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1].event, "next");
    }
}
