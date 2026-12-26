//! Local control plane. Never serialize command arguments, environment values or audit details.
use crate::{
    audit, ca,
    config::{default_veil_home, VeilConfig},
    daemon, env_mask, gui, storage,
};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct AgentPolicy {
    pub allow: Vec<String>,
    pub deny: Vec<String>,
    pub mode: Option<String>,
    pub offline: bool,
}
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TeamPolicy {
    pub deny: Vec<String>,
    pub allow_only: Option<Vec<String>>,
    pub offline: bool,
    pub require_inspection: bool,
}
pub fn team() -> Result<TeamPolicy> {
    let path = default_veil_home().join("policy.toml");
    if !path.try_exists()? {
        return Ok(TeamPolicy::default());
    }
    toml::from_str(&fs::read_to_string(path)?).context("invalid local policy.toml")
}
pub fn agent_name(program: &str) -> String {
    let base = program
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(program)
        .to_ascii_lowercase();
    [".cmd", ".bat", ".exe"]
        .iter()
        .find_map(|suffix| base.strip_suffix(suffix))
        .unwrap_or(&base)
        .to_owned()
}
pub fn apply(cfg: &mut VeilConfig, agent: &str, strict: bool, offline: bool) -> Result<()> {
    if let Some(p) = cfg.agents.get(&agent_name(agent)) {
        cfg.egress.allow.extend(p.allow.clone());
        cfg.egress.deny.extend(p.deny.clone());
        if let Some(mode) = &p.mode {
            cfg.sandbox.mode = mode.clone()
        }
        cfg.egress.offline |= p.offline;
    }
    let policy = team()?;
    cfg.egress.deny.extend(policy.deny);
    cfg.egress.offline |= offline || policy.offline;
    cfg.egress.ceiling = policy.allow_only;
    if strict || policy.require_inspection {
        cfg.egress.allow_uninspected_streams = false;
        cfg.egress.passthrough.clear();
    }
    if strict {
        cfg.egress.allow_all = false;
        cfg.egress.temporary_grants = false;
        cfg.sandbox.mask_env = true;
        cfg.sandbox.mode = "appcontainer".into();
    }
    Ok(())
}
type Grants = BTreeMap<String, u64>;
pub fn grants() -> Result<Grants> {
    let path = default_veil_home().join("grants.json");
    if !path.try_exists()? {
        return Ok(Grants::new());
    }
    let mut map: Grants = serde_json::from_slice(&fs::read(path)?)?;
    let now = audit::now_ms();
    map.retain(|_, until| *until > now);
    Ok(map)
}
pub fn grant(host: &str, minutes: Option<u32>) -> Result<()> {
    let host = host.to_ascii_lowercase();
    ensure!(
        host.len() <= 253
            && host.split('.').all(|s| !s.is_empty()
                && s.len() <= 63
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')),
        "enter a single DNS host without scheme, port, path or wildcard"
    );
    let _tx = storage::lock("grants.lock")?;
    let mut map = grants()?;
    if let Some(m) = minutes {
        ensure!(
            (1..=1440).contains(&m),
            "duration must be 1 to 1440 minutes"
        );
        map.insert(host, audit::now_ms() + 60_000 * u64::from(m));
    } else {
        map.remove(&host);
    }
    storage::replace(
        &default_veil_home().join("grants.json"),
        &serde_json::to_vec(&map)?,
    )
}
#[derive(Serialize, Deserialize)]
pub struct Session {
    pub agent: String,
    pub mode: String,
    pub started: u64,
    pub pid: u32,
    pub files: usize,
    pub keys: Vec<String>,
}
pub struct Lease {
    dir: PathBuf,
    _file: File,
}
impl Drop for Lease {
    fn drop(&mut self) {
        for name in ["active.json", "active.lock"] {
            let _ = fs::remove_file(self.dir.join(name));
        }
    }
}
pub fn register(dir: &Path, session: Session) -> Result<Lease> {
    let file = File::create_new(dir.join("active.lock"))?;
    file.try_lock()?;
    let lease = Lease {
        dir: dir.into(),
        _file: file,
    };
    storage::replace(&dir.join("active.json"), &serde_json::to_vec(&session)?)?;
    Ok(lease)
}
pub fn sessions() -> Result<Vec<Session>> {
    let root = default_veil_home().join("sessions");
    let mut list = vec![];
    if root.try_exists()? {
        for item in fs::read_dir(root)? {
            let path = item?.path();
            if path.is_symlink() {
                continue;
            }
            if let Ok(f) = File::open(path.join("active.lock")) {
                if matches!(f.try_lock(), Err(std::fs::TryLockError::WouldBlock)) {
                    if let Ok(data) = fs::read(path.join("active.json")) {
                        if let Ok(session) = serde_json::from_slice::<Session>(&data) {
                            list.push(session)
                        }
                    }
                }
            }
        }
    }
    list.sort_by_key(|s| s.started);
    Ok(list)
}

pub fn report(events: &[audit::AuditEvent]) -> Value {
    let count = |kind: &str| events.iter().filter(|e| e.event == kind).count();
    json!({"version":env!("CARGO_PKG_VERSION"),"os":std::env::consts::OS,"events":events.len(),"allowed":count("request_allowed"),"blocked":events.iter().filter(|e|e.blocked).count(),"injected":count("secret_injected"),"scrubbed":count("response_scrubbed")})
}
fn trend(events: &[audit::AuditEvent], now: u64) -> [[usize; 2]; 15] {
    let mut minutes = [[0; 2]; 15];
    for e in events {
        if e.ts_ms > now {
            continue;
        }
        let age = (now - e.ts_ms) / 60000;
        if age < 15 && (e.blocked || e.event == "request_allowed") {
            minutes[14 - age as usize][usize::from(e.blocked)] += 1;
        }
    }
    minutes
}

pub fn snapshot() -> Result<Value> {
    let (cfg, _) = VeilConfig::discover(&std::env::current_dir()?)?;
    let events = audit::read_recent(cfg.audit.path.as_deref(), 1000, false)?;
    let proxy = daemon::status().map(|s| s.url());
    let editors = gui::parse_targets("all")?
        .into_iter()
        .map(|ed| {
            let (installed, address) = gui::editor_status(ed);
            json!({
                "name":ed.name(),
                "installed":installed,
                "connected":ed.backup_path().exists() && proxy.is_some() && address==proxy,
                "managed":ed.backup_path().exists()
            })
        })
        .collect::<Vec<_>>();
    let activity = events
        .iter()
        .rev()
        .take(100)
        .map(|e| json!({"at":e.ts_ms,"event":e.event,"host":e.host,"blocked":e.blocked}))
        .collect::<Vec<_>>();
    Ok(json!({
        "report":report(&events),
        "trend":trend(&events,audit::now_ms()),
        "activity":activity,
        "sessions":sessions()?,
        "mode":cfg.sandbox.mode,
        "keys":cfg.secrets.keys().collect::<Vec<_>>(),
        "proxy":proxy,
        "welcome":!default_veil_home().join("welcome-v1.done").is_file(),
        "agents":crate::protect::detect_installed_agents(),
        "wrappers":crate::protect::has_wrappers().ok(),
        "ca":ca::is_ca_trusted(),
        "days":ca::days_remaining().ok(),
        "pending":env_mask::count_orphans(),
        "editors":editors,
        "grants":grants()?,
        "temporary":cfg.egress.temporary_grants,
        "team":default_veil_home().join("policy.toml").is_file()
    }))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scoped_grants() {
        for h in [
            "",
            "foo/bar",
            "x:10",
            "*.dev",
            "a..b",
            "-bad",
            "example.com.",
        ] {
            assert!(grant(h, Some(5)).is_err())
        }
        for m in [0, 1441] {
            assert!(grant("ok.example", Some(m)).is_err())
        }
        grant("Ok.EXAMPLE", Some(5)).unwrap();
        let mut cfg = VeilConfig::default();
        assert!(!cfg.is_host_allowed("ok.example"));
        cfg.egress.temporary_grants = true;
        assert!(cfg.is_host_allowed("ok.example"));
        assert!(!cfg.is_host_allowed("sub.ok.example"));
        cfg.egress.deny.push("ok.example".into());
        assert!(!cfg.is_host_allowed("ok.example"));
        grant("ok.example", None).unwrap();
        assert!(grants().unwrap().is_empty());
    }
    #[test]
    fn policy_cap_wins_over_allow_all() {
        let root = default_veil_home();
        fs::create_dir_all(&root).unwrap();
        fs::write(
            root.join("policy.toml"),
            "allow_only=['a.test','b.test']\nrequire_inspection=true",
        )
        .unwrap();
        let mut cfg = VeilConfig::default();
        cfg.egress.allow_all = true;
        cfg.agents.insert(
            "tool".into(),
            AgentPolicy {
                deny: vec!["b.test".into()],
                ..Default::default()
            },
        );
        apply(&mut cfg, "C:\\tools\\Tool.EXE", false, false).unwrap();
        assert!(cfg.is_host_allowed("a.test"));
        assert!(!cfg.is_host_allowed("b.test"));
        assert!(!cfg.is_host_allowed("c.test"));
        assert!(!cfg.egress.allow_uninspected_streams);
        cfg.egress.offline = true;
        assert!(!cfg.is_host_allowed("a.test"));
    }
    #[test]
    fn lease_lifetime() {
        let dir = default_veil_home().join("sessions").join("s");
        fs::create_dir_all(&dir).unwrap();
        let lease = register(
            &dir,
            Session {
                agent: "a".into(),
                mode: "job".into(),
                pid: 1,
                started: 1,
                files: 0,
                keys: vec![],
            },
        )
        .unwrap();
        assert_eq!(sessions().unwrap().len(), 1);
        drop(lease);
        assert!(sessions().unwrap().is_empty());
    }
    #[test]
    fn expired_grants_and_denied_fqdn() {
        let root = default_veil_home();
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("grants.json"), r#"{"expired.test":1}"#).unwrap();
        assert!(grants().unwrap().is_empty());
        let mut cfg = VeilConfig::default();
        cfg.egress.deny.push("*.internal.test".into());
        cfg.egress.allow_all = true;
        for host in [
            "a.internal.test.",
            "A.InTeRnAl.TEST:443",
            "b.internal.test.:8080",
        ] {
            assert!(!cfg.is_host_allowed(host));
        }
    }
    #[test]
    fn dashboard_window_filters_future_old_and_local_events() {
        let now = 2_000_000;
        let row = |ts_ms, event: &str, blocked| audit::AuditEvent {
            ts_ms,
            event: event.into(),
            blocked,
            session_id: String::new(),
            host: None,
            secret_name: None,
            detail: None,
        };
        let events = [
            row(now, "session_start", false),
            row(now, "request_allowed", false),
            row(now - 899999, "request_blocked", true),
            row(now - 900000, "request_blocked", true),
            row(now + 1, "request_allowed", false),
        ];
        let data = trend(&events, now);
        assert_eq!(data[14], [1, 0]);
        assert_eq!(data[0], [0, 1]);
        assert_eq!(data.iter().flatten().sum::<usize>(), 2);
    }
}
