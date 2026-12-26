use crate::storage::{lock, replace as atomic_replace};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::default_veil_home;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Holder {
    pub session_id: String,
    pub pid: u32,
    #[serde(default)]
    pub lease: Option<u64>,
}

impl Holder {
    fn live(&self) -> bool {
        let Some(id) = self.lease else {
            return is_pid_alive(self.pid);
        };
        match fs::File::open(lease_path(id)) {
            Ok(file) => file.try_lock().is_err(),
            Err(e) => e.kind() != std::io::ErrorKind::NotFound,
        }
    }
}
fn lease_path(id: u64) -> PathBuf {
    default_veil_home().join(format!("session-{id:016x}.lock"))
}
struct Lease {
    file: Option<fs::File>,
    id: u64,
}
impl Lease {
    fn new() -> Result<Self> {
        let id = rand::random::<u64>();
        let file = Some(lock(&format!("session-{id:016x}.lock"))?);
        Ok(Self { file, id })
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        drop(self.file.take());
        let _ = fs::remove_file(lease_path(self.id));
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedLockManifest {
    // Legacy readers must reject encrypted records instead of restoring ciphertext.
    #[serde(rename = "source_path", alias = "original_path")]
    pub original_path: PathBuf,
    pub backup_file: PathBuf,
    #[serde(default)]
    pub backup_digest: Option<Vec<u8>>,
    #[serde(default)]
    pub encrypted: bool,
    pub placeholders: BTreeMap<String, String>,
    pub masked_keys: Vec<String>,
    pub holders: Vec<Holder>,
}

/// Legacy single-session backup entry kept so `veil recover` restores older manifests too.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupEntry {
    pub original_path: PathBuf,
    pub backup_file: PathBuf,
    pub masked_keys: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupManifest {
    pub session_id: String,
    pub pid: u32,
    pub entries: Vec<BackupEntry>,
}

#[derive(Clone)]
struct ActiveLock {
    lock_dir: PathBuf,
}

fn load_manifest(dir: &Path) -> Result<SharedLockManifest> {
    let m: SharedLockManifest = serde_json::from_slice(&fs::read(dir.join("lock.json"))?)
        .with_context(|| {
            format!(
                "invalid recovery record in {}. Backup retained",
                dir.display()
            )
        })?;
    anyhow::ensure!(
        m.backup_file == dir.join("original.bak")
            && dir == shared_backups_root().join(path_hash_hex(&m.original_path)),
        "invalid backup paths in {}",
        dir.display()
    );
    Ok(m)
}

fn read_original(m: &SharedLockManifest) -> Result<Vec<u8>> {
    let stored = fs::read(&m.backup_file).context("cannot read original .env backup")?;
    let original = if m.encrypted || crate::sealed::encrypted(&stored) {
        crate::sealed::open(&format!("dotenv:{}", m.original_path.display()), &stored)?.to_vec()
    } else {
        stored
    };
    if let Some(expected) = &m.backup_digest {
        anyhow::ensure!(
            expected.as_slice() == ring::digest::digest(&ring::digest::SHA256, &original).as_ref(),
            "backup checksum mismatch at {}. Files left intact",
            m.backup_file.display()
        );
    }
    Ok(original)
}
pub fn export_pending(destination: &Path) -> Result<usize> {
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let _tx = lock("env.lock")?;
    let shared = shared_backups_root();
    if !shared.try_exists()? {
        return Ok(0);
    }
    let mut exported = 0;
    for item in fs::read_dir(shared)? {
        let dir = item?.path();
        if !dir.join("lock.json").try_exists()? {
            continue;
        }
        let m = load_manifest(&dir)?;
        if m.holders.iter().any(Holder::live) {
            continue;
        }
        let original = zeroize::Zeroizing::new(read_original(&m)?);
        if exported == 0 {
            let builder = fs::DirBuilder::new();
            #[cfg(unix)]
            let mut builder = builder;
            #[cfg(unix)]
            builder.mode(0o700);
            builder
                .create(destination)
                .context("choose a new, private export directory")?;
        }
        let path = destination.join(format!("original-{}.env", path_hash_hex(&m.original_path)));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut f = opts.open(&path)?;
        f.write_all(&original)?;
        f.sync_all()?;
        println!("{} -> {}", m.original_path.display(), path.display());
        exported += 1;
    }
    Ok(exported)
}
fn check_current(m: &SharedLockManifest) -> Result<Vec<u8>> {
    let original = read_original(m)?;
    let (masked, keys) = mask_dotenv_content(std::str::from_utf8(&original)?, &m.placeholders);
    anyhow::ensure!(keys == m.masked_keys, "inconsistent .env recovery metadata");
    if m.holders.is_empty() && !m.original_path.try_exists()? {
        return Ok(original);
    }
    let current = fs::read(&m.original_path).with_context(|| {
        format!(
            "cannot read {}, original retained at {}",
            m.original_path.display(),
            m.backup_file.display()
        )
    })?;
    anyhow::ensure!(
        current == masked.as_bytes() || (m.holders.is_empty() && current == original),
        "{} changed outside Veil. Resolve changes before recovery. Original retained at {}",
        m.original_path.display(),
        m.backup_file.display()
    );
    Ok(original)
}

fn finish_restore(dir: &Path, m: &SharedLockManifest) -> Result<()> {
    let original = check_current(m)?;
    if !m.original_path.try_exists()? || fs::read(&m.original_path)? != original {
        atomic_replace(&m.original_path, &original)?;
    }
    anyhow::ensure!(
        fs::read(&m.original_path)? == original,
        "restoration verification failed, backup retained"
    );
    fs::remove_file(dir.join("lock.json"))?;
    fs::remove_file(&m.backup_file)?;
    let _ = fs::remove_dir(dir);
    Ok(())
}

// The caller holds the same transaction lock through discovery and mask installation.
pub fn original_text(path: &Path) -> Result<String> {
    let canon = fs::canonicalize(path)?;
    let dir = shared_backups_root().join(path_hash_hex(&canon));
    let text = if dir.join("lock.json").try_exists()? {
        let mut m = load_manifest(&dir)?;
        anyhow::ensure!(m.original_path == canon, "backup path mismatch");
        m.holders.retain(Holder::live);
        String::from_utf8(check_current(&m)?)?
    } else {
        fs::read_to_string(path)
            .with_context(|| format!("cannot read {} as UTF-8", path.display()))?
    };
    for (i, line) in text.lines().enumerate() {
        let line = line.trim_start();
        if line.starts_with('#') {
            continue;
        }
        if let Some((_, rhs)) = line.split_once('=') {
            let v = rhs.trim_start();
            if let Some(quote @ ('\'' | '"')) = v.chars().next() {
                let inner = &v[1..];
                let end = if quote == '\'' {
                    inner.find(quote)
                } else {
                    find_closing_quote(inner, quote)
                };
                anyhow::ensure!(
                    end.is_some_and(|n| {
                        let rest = inner[n + 1..].trim();
                        rest.is_empty() || rest.starts_with('#')
                    }),
                    "unsupported multiline or malformed value at {}:{}",
                    path.display(),
                    i + 1
                );
            }
        }
    }
    Ok(text)
}

// Normal interrupts are handled by the foreground waiter. Forced shutdown leaves
// a recovery record and the OS releases the instance lease automatically.

/// Format-preserving, **refcounted** `.env` virtual masking guard.
///
/// Safe for **parallel sessions** in the same directory:
/// - Session 1 backs up exact raw bytes to `~/.veil/backups/shared/<hash>/original.bak`,
///   records its placeholders + PID in `lock.json`, and atomically swaps in the masked `.env`.
/// - Session 2 joins the existing live lock, **reusing the exact same placeholders** so its
///   proxy injects real secrets seamlessly too.
/// - Closing Session 1 leaves `.env` masked while Session 2 is still alive.
/// - Closing the last live session restores exact original bytes and deletes the lock dir.
pub struct EnvMaskGuard {
    session_id: String,
    locks: Vec<ActiveLock>,
    _lease: Lease,
    /// Placeholders that were adopted from an already-active parallel session (key -> placeholder).
    adopted_placeholders: BTreeMap<String, String>,
    masked_key_total: usize,
    restored: bool,
}

impl EnvMaskGuard {
    pub fn apply(
        session_id: &str,
        env_files: &[PathBuf],
        placeholders: &BTreeMap<String, String>,
    ) -> Result<Option<Self>> {
        if env_files.is_empty() {
            return Ok(None);
        }

        let shared_root = shared_backups_root();
        let mut locks: Vec<ActiveLock> = Vec::new();
        let mut adopted_placeholders = BTreeMap::new();
        let mut masked_key_total = 0;
        let lease = Lease::new()?;
        let holder = Holder {
            lease: Some(lease.id),
            session_id: session_id.into(),
            pid: std::process::id(),
        };
        let result = (|| -> Result<()> {
            // Join existing files first, so new files receive the same per-key tokens.
            let mut pending = Vec::new();
            for path in env_files {
                let canon = fs::canonicalize(path)?;
                let dir = shared_root.join(path_hash_hex(&canon));
                let mp = dir.join("lock.json");
                if mp.try_exists()? {
                    let mut m = load_manifest(&dir)?;
                    anyhow::ensure!(m.original_path == canon, "backup path mismatch");
                    m.holders.retain(Holder::live);
                    if m.holders.is_empty() {
                        finish_restore(&dir, &m)?;
                    } else {
                        let raw = check_current(&m)?;
                        let (_, keys) =
                            mask_dotenv_content(std::str::from_utf8(&raw)?, placeholders);
                        anyhow::ensure!(
                            keys == m.masked_keys,
                            "incompatible masking policy in another active session"
                        );
                        for (k, v) in &m.placeholders {
                            if let Some(old) = adopted_placeholders.insert(k.clone(), v.clone()) {
                                anyhow::ensure!(
                                    old == *v,
                                    "conflicting active placeholders for {k}"
                                );
                            }
                        }
                        m.holders.push(holder.clone());
                        write_json_synced(&mp, &m)?;
                        masked_key_total += keys.len();
                        locks.push(ActiveLock { lock_dir: dir });
                        continue;
                    }
                }
                pending.push((canon, dir));
            }
            let mut effective = placeholders.clone();
            effective.extend(adopted_placeholders.clone());
            for (canon, dir) in pending {
                let text = fs::read_to_string(&canon)?;
                let (masked, keys) = mask_dotenv_content(&text, &effective);
                if keys.is_empty() {
                    continue;
                }
                let parsed = crate::config::parse_dotenv(&text);
                let stale = |v: &str| v.starts_with("__VEIL_") && v.ends_with("__");
                if parsed.iter().any(|(k, v)| keys.contains(k) && stale(v)) {
                    if parsed.iter().all(|(k, v)| !keys.contains(k) || stale(v)) {
                        continue;
                    }
                    anyhow::bail!("mixed untracked placeholders in {}", canon.display());
                }
                fs::create_dir_all(&dir)?;
                let backup = dir.join("original.bak");
                anyhow::ensure!(
                    !backup.try_exists()?,
                    "untracked backup at {}. Inspect before retrying",
                    backup.display()
                );
                anyhow::ensure!(
                    !canon.metadata()?.permissions().readonly(),
                    "read-only .env file at {}",
                    canon.display()
                );
                let sealed =
                    crate::sealed::seal(&format!("dotenv:{}", canon.display()), text.as_bytes())?;
                atomic_replace(&backup, &sealed)?;
                let m = SharedLockManifest {
                    original_path: canon.clone(),
                    backup_file: backup,
                    encrypted: true,
                    backup_digest: None,
                    placeholders: keys
                        .iter()
                        .map(|k| (k.clone(), effective[k].clone()))
                        .collect(),
                    masked_keys: keys.clone(),
                    holders: vec![holder.clone()],
                };
                write_json_synced(&dir.join("lock.json"), &m)?;
                locks.push(ActiveLock { lock_dir: dir });
                anyhow::ensure!(
                    fs::read(&canon)? == text.as_bytes(),
                    "{} changed during masking",
                    canon.display()
                );
                atomic_replace(&canon, masked.as_bytes())?;
                masked_key_total += keys.len();
            }
            Ok(())
        })();
        if let Err(e) = result {
            for held in locks.iter().rev() {
                if let Err(err) = release_lock_dir(session_id, &held.lock_dir) {
                    eprintln!("veil: rollback failed: {err:#}");
                }
            }
            return Err(e);
        }
        if locks.is_empty() {
            return Ok(None);
        }

        Ok(Some(Self {
            session_id: session_id.to_string(),
            locks,
            _lease: lease,
            adopted_placeholders,
            masked_key_total,
            restored: false,
        }))
    }

    /// Placeholders adopted from an already-active parallel session on the same `.env`.
    /// Callers should apply these to their `BlindEngine` / child environment so wire injection
    /// matches the masked file on disk.
    pub fn adopted_placeholders(&self) -> &BTreeMap<String, String> {
        &self.adopted_placeholders
    }

    pub fn masked_file_count(&self) -> usize {
        self.locks.len()
    }

    pub fn masked_key_count(&self) -> usize {
        self.masked_key_total
    }

    pub fn restore(mut self) -> Result<usize> {
        let result = self.restore_inner();
        self.restored = true;
        result
    }

    fn restore_inner(&self) -> Result<usize> {
        let _tx = lock("env.lock")?;
        let mut restored_files = 0;
        let mut errors = Vec::new();
        for held in &self.locks {
            match release_lock_dir(&self.session_id, &held.lock_dir) {
                Ok(true) => restored_files += 1,
                Ok(false) => (),
                Err(e) => errors.push(format!("{e:#}")),
            }
        }
        anyhow::ensure!(errors.is_empty(), "{}", errors.join("\n"));
        Ok(restored_files)
    }
}

impl Drop for EnvMaskGuard {
    fn drop(&mut self) {
        if !self.restored {
            let _ = self.restore_inner();
            self.restored = true;
        }
    }
}

/// Remove `session_id` from a shared lock's holder list.
/// Returns `Ok(true)` if this was the last live holder and the original file was restored.
fn release_lock_dir(session_id: &str, lock_dir: &Path) -> Result<bool> {
    let manifest_path = lock_dir.join("lock.json");
    if !manifest_path.try_exists()? {
        return Ok(false);
    }
    let mut manifest = load_manifest(lock_dir)?;
    manifest
        .holders
        .retain(|h| h.session_id != session_id && h.live());

    if !manifest.holders.is_empty() {
        write_json_synced(&manifest_path, &manifest)?;
        return Ok(false);
    }

    finish_restore(lock_dir, &manifest)?;
    Ok(true)
}

/// Restore any orphaned `.env` backups (both shared refcounted locks with dead PIDs
/// and legacy per-session manifests).
pub fn recover_orphans(dry_run: bool) -> Result<Vec<PathBuf>> {
    let _tx = lock("env.lock")?;
    let mut restored_paths = Vec::new();
    let shared = shared_backups_root();
    if shared.try_exists()? {
        for entry in fs::read_dir(&shared)? {
            let dir = entry?.path();
            if !dir.join("lock.json").try_exists()? {
                anyhow::ensure!(
                    !dir.join("original.bak").try_exists()?,
                    "orphaned backup without manifest at {}",
                    dir.display()
                );
                continue;
            }
            let mut m = load_manifest(&dir)?;
            m.holders.retain(Holder::live);
            if m.holders.is_empty() {
                if dry_run {
                    check_current(&m)?;
                } else {
                    finish_restore(&dir, &m)?;
                }
                restored_paths.push(m.original_path);
            }
        }
    }
    // 2. Legacy per-session backups.
    let root = backups_root();
    if root.is_dir() {
        for dir_entry in fs::read_dir(&root)? {
            let dir = dir_entry?.path();
            if !dir.is_dir() || dir.file_name().is_some_and(|n| n == "shared") {
                continue;
            }
            let manifest_path = dir.join("manifest.json");
            if !manifest_path.is_file() {
                continue;
            }
            let manifest: BackupManifest = serde_json::from_slice(&fs::read(&manifest_path)?)
                .context("invalid legacy backup record")?;
            if is_pid_alive(manifest.pid) {
                continue;
            }
            for entry in &manifest.entries {
                anyhow::ensure!(entry.backup_file.is_file(), "missing legacy backup");
                if shared_backups_root()
                    .join(path_hash_hex(&entry.original_path))
                    .join("lock.json")
                    .exists()
                {
                    anyhow::bail!("active shared backup, retry later")
                }
                let orig = fs::read(&entry.backup_file)?;
                if entry.original_path.try_exists()? {
                    let current = fs::read(&entry.original_path)?;
                    let tokens = crate::config::parse_dotenv(std::str::from_utf8(&current)?)
                        .into_iter()
                        .filter(|(k, v)| {
                            entry.masked_keys.contains(k)
                                && v.starts_with("__VEIL_")
                                && v.ends_with("__")
                        })
                        .collect();
                    let (masked, _) = mask_dotenv_content(std::str::from_utf8(&orig)?, &tokens);
                    anyhow::ensure!(
                        current == orig || current == masked.as_bytes(),
                        "legacy .env changed, backup retained at {}",
                        entry.backup_file.display()
                    );
                }
                if !dry_run {
                    atomic_replace(&entry.original_path, &orig)?;
                    anyhow::ensure!(
                        fs::read(&entry.original_path)? == orig,
                        "failed to verify recovery"
                    );
                }
                restored_paths.push(entry.original_path.clone());
            }
            if !dry_run {
                for entry in &manifest.entries {
                    if entry.backup_file.parent() == Some(dir.as_path()) {
                        fs::remove_file(&entry.backup_file)?;
                    }
                }
                fs::remove_file(manifest_path)?;
                let _ = fs::remove_dir(&dir);
            }
        }
    }

    Ok(restored_paths)
}

/// Count orphaned `.env` locks/backups with zero live holder PIDs.
pub fn count_orphans() -> usize {
    let mut count = 0usize;

    let shared = shared_backups_root();
    if shared.is_dir() {
        for dir_entry in fs::read_dir(&shared).ok().into_iter().flatten().flatten() {
            let mp = dir_entry.path().join("lock.json");
            if (mp.exists() || dir_entry.path().join("original.bak").exists())
                && !load_manifest(&dir_entry.path())
                    .is_ok_and(|m| m.holders.iter().any(Holder::live))
            {
                count += 1;
            }
        }
    }

    let root = backups_root();
    if root.is_dir() {
        count += fs::read_dir(&root)
            .ok()
            .into_iter()
            .flatten()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.path().file_name().is_none_or(|n| n != "shared")
                    && e.path().join("manifest.json").is_file()
                    && !fs::read(e.path().join("manifest.json"))
                        .ok()
                        .and_then(|b| serde_json::from_slice::<BackupManifest>(&b).ok())
                        .is_some_and(|m| is_pid_alive(m.pid))
            })
            .count();
    }

    count
}

pub fn count_active_shared_locks() -> usize {
    let shared = shared_backups_root();
    if !shared.is_dir() {
        return 0;
    }
    fs::read_dir(&shared)
        .ok()
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .filter(|e| {
            let mp = e.path().join("lock.json");
            fs::read_to_string(mp)
                .ok()
                .and_then(|r| serde_json::from_str::<SharedLockManifest>(&r).ok())
                .is_some_and(|m| m.holders.iter().any(Holder::live))
        })
        .count()
}

pub fn backups_root() -> PathBuf {
    default_veil_home().join("backups")
}

pub fn shared_backups_root() -> PathBuf {
    backups_root().join("shared")
}

fn path_hash_hex(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let normalized = if cfg!(windows) {
        raw.to_ascii_lowercase()
    } else {
        raw.into_owned()
    };
    // Deterministic FNV-1a 64-bit hash (zero extra dependency).
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in normalized.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{hash:016x}")
}

fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if pid == std::process::id() {
        return true;
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        const STILL_ACTIVE: u32 = 259;
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return false;
            }
            let mut code: u32 = 0;
            let ok = GetExitCodeProcess(h, &mut code);
            CloseHandle(h);
            ok != 0 && code == STILL_ACTIVE
        }
    }
    #[cfg(unix)]
    {
        extern "C" {
            fn kill(pid: std::ffi::c_int, sig: std::ffi::c_int) -> std::ffi::c_int;
        }
        unsafe { kill(pid as std::ffi::c_int, 0) == 0 }
    }
    #[cfg(not(any(windows, unix)))]
    {
        true
    }
}

/// Replace secret values in `.env` content while preserving UTF-8 BOM, comments, blank lines,
/// `export ` prefixes, quotes, inline `# comment` suffixes, and line endings (`\r\n` / `\n`).
pub fn mask_dotenv_content(
    content: &str,
    placeholders: &BTreeMap<String, String>,
) -> (String, Vec<String>) {
    let mut out = String::with_capacity(content.len() + 64);
    let mut masked_keys = Vec::new();

    for (idx, segment) in content.split_inclusive('\n').enumerate() {
        let (line, eol) = if let Some(stripped) = segment.strip_suffix("\r\n") {
            (stripped, "\r\n")
        } else if let Some(stripped) = segment.strip_suffix('\n') {
            (stripped, "\n")
        } else {
            (segment, "")
        };

        let (bom, body) = if idx == 0 {
            if let Some(rest) = line.strip_prefix('\u{feff}') {
                ("\u{feff}", rest)
            } else {
                ("", line)
            }
        } else {
            ("", line)
        };

        let masked_line = mask_dotenv_line(body, placeholders, &mut masked_keys);
        out.push_str(bom);
        out.push_str(&masked_line);
        out.push_str(eol);
    }

    (out, masked_keys)
}

fn mask_dotenv_line(
    line: &str,
    placeholders: &BTreeMap<String, String>,
    masked_keys: &mut Vec<String>,
) -> String {
    let trimmed = line.trim_start();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return line.to_string();
    }

    let leading_len = line.len() - trimmed.len();
    let leading = &line[..leading_len];

    let (export_prefix, body) = if let Some(rest) = trimmed.strip_prefix("export ") {
        let after_ws_len = rest.len() - rest.trim_start().len();
        (&trimmed[..7 + after_ws_len], rest.trim_start())
    } else {
        ("", trimmed)
    };

    let Some(eq_idx) = body.find('=') else {
        return line.to_string();
    };
    let key_part = &body[..eq_idx];
    let key = key_part.trim();
    if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return line.to_string();
    }

    let Some(placeholder) = placeholders.get(key) else {
        return line.to_string();
    };

    let rhs = &body[eq_idx + 1..];
    let rhs_trim_start = rhs.trim_start();
    let rhs_leading = &rhs[..rhs.len() - rhs_trim_start.len()];

    if rhs_trim_start.is_empty() {
        return line.to_string();
    }

    let masked_rhs = if let Some(inner) = rhs_trim_start.strip_prefix('"') {
        if let Some(close_idx) = find_closing_quote(inner, '"') {
            let after = &inner[close_idx + 1..];
            format!("{rhs_leading}\"{placeholder}\"{after}")
        } else {
            format!("{rhs_leading}\"{placeholder}\"")
        }
    } else if let Some(inner) = rhs_trim_start.strip_prefix('\'') {
        if let Some(close_idx) = inner.find('\'') {
            let after = &inner[close_idx + 1..];
            format!("{rhs_leading}'{placeholder}'{after}")
        } else {
            format!("{rhs_leading}'{placeholder}'")
        }
    } else if let Some(comment_idx) = rhs_trim_start.find(" #") {
        let after = &rhs_trim_start[comment_idx..];
        format!("{rhs_leading}{placeholder}{after}")
    } else {
        let trailing_len = rhs_trim_start.len() - rhs_trim_start.trim_end().len();
        let trailing = &rhs_trim_start[rhs_trim_start.len() - trailing_len..];
        format!("{rhs_leading}{placeholder}{trailing}")
    };

    if !masked_keys.iter().any(|k| k == key) {
        masked_keys.push(key.to_string());
    }
    format!("{leading}{export_prefix}{key_part}={masked_rhs}")
}

fn find_closing_quote(s: &str, quote: char) -> Option<usize> {
    let mut escaped = false;
    for (idx, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == quote {
            return Some(idx);
        }
    }
    None
}

fn write_json_synced<T: Serialize>(path: &Path, val: &T) -> Result<()> {
    let json = serde_json::to_vec_pretty(val)?;
    atomic_replace(path, &json)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_dotenv_preserving_format_quotes_comments_and_eol() {
        let raw = "# top comment\r\n\
                   export STRIPE_KEY=\"sk_live_REAL_123\" # live key\r\n\
                   DB_PASS='super_secret_pw'\n\
                   SIMPLE_TOKEN=tok_abc_999\n\
                   PUBLIC_FLAG=true\n\
                   EMPTY_SECRET=\n";
        let map = BTreeMap::from([
            ("STRIPE_KEY".into(), "__VEIL_111111111111__".into()),
            ("DB_PASS".into(), "__VEIL_222222222222__".into()),
            ("SIMPLE_TOKEN".into(), "__VEIL_333333333333__".into()),
            ("EMPTY_SECRET".into(), "__VEIL_444444444444__".into()),
        ]);

        let (masked, keys) = mask_dotenv_content(raw, &map);
        assert_eq!(
            masked,
            "# top comment\r\n\
             export STRIPE_KEY=\"__VEIL_111111111111__\" # live key\r\n\
             DB_PASS='__VEIL_222222222222__'\n\
             SIMPLE_TOKEN=__VEIL_333333333333__\n\
             PUBLIC_FLAG=true\n\
             EMPTY_SECRET=\n"
        );
        assert_eq!(keys, vec!["STRIPE_KEY", "DB_PASS", "SIMPLE_TOKEN"]);
        assert!(!masked.contains("sk_live_REAL_123"));
        assert!(!masked.contains("super_secret_pw"));
        assert!(!masked.contains("tok_abc_999"));
    }

    #[test]
    fn masks_dotenv_with_utf8_bom() {
        let raw = "\u{feff}STRIPE_KEY=\"sk_live_BOM_123\" # note\n";
        let map = BTreeMap::from([("STRIPE_KEY".into(), "__VEIL_bom000000000__".into())]);
        let (masked, keys) = mask_dotenv_content(raw, &map);
        assert_eq!(
            masked,
            "\u{feff}STRIPE_KEY=\"__VEIL_bom000000000__\" # note\n"
        );
        assert_eq!(keys, vec!["STRIPE_KEY"]);
    }

    #[test]
    fn apply_and_restore_round_trips_exact_bytes() {
        let dir = std::env::temp_dir().join(format!("veil_mask_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let env_path = dir.join(".env");
        let original = b"OPENAI_API_KEY=\"sk-real-secret-abcdef\"\nAPP_ENV=dev\n";
        fs::write(&env_path, original).unwrap();

        let map = BTreeMap::from([("OPENAI_API_KEY".into(), "__VEIL_deadbeefcafe__".into())]);
        let guard = EnvMaskGuard::apply("test-session-1", std::slice::from_ref(&env_path), &map)
            .unwrap()
            .expect("guard should apply");
        assert_eq!(guard.masked_file_count(), 1);
        assert_eq!(guard.masked_key_count(), 1);

        let during = fs::read_to_string(&env_path).unwrap();
        assert!(during.contains("__VEIL_deadbeefcafe__"));
        assert!(!during.contains("sk-real-secret-abcdef"));
        assert!(during.contains("APP_ENV=dev"));

        let restored_count = guard.restore().unwrap();
        assert_eq!(restored_count, 1);
        assert_eq!(fs::read(&env_path).unwrap(), original);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parallel_sessions_refcount_and_share_placeholders() {
        let dir = std::env::temp_dir().join(format!("veil_mask_parallel_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let env_path = dir.join(".env");
        let original = b"OPENAI_API_KEY=\"sk-real-parallel-secret\"\n";
        fs::write(&env_path, original).unwrap();

        let map1 = BTreeMap::from([("OPENAI_API_KEY".into(), "__VEIL_session1aaaa__".into())]);
        let map2 = BTreeMap::from([("OPENAI_API_KEY".into(), "__VEIL_session2bbbb__".into())]);

        let g1 = EnvMaskGuard::apply("par-s1", std::slice::from_ref(&env_path), &map1)
            .unwrap()
            .expect("session 1 should mask");
        let g2 = EnvMaskGuard::apply("par-s2", std::slice::from_ref(&env_path), &map2)
            .unwrap()
            .expect("session 2 should join shared lock");

        assert_eq!(original_text(&env_path).unwrap().as_bytes(), original);
        // Session 2 MUST adopt Session 1's exact placeholder so its proxy injects properly.
        assert_eq!(
            g2.adopted_placeholders()
                .get("OPENAI_API_KEY")
                .map(String::as_str),
            Some("__VEIL_session1aaaa__")
        );

        // Session 1 exits while Session 2 is STILL running -> .env MUST stay masked!
        assert_eq!(g1.restore().unwrap(), 0);
        let still_masked = fs::read_to_string(&env_path).unwrap();
        assert!(still_masked.contains("__VEIL_session1aaaa__"));
        assert!(!still_masked.contains("sk-real-parallel-secret"));

        // Session 2 exits (last holder) -> .env MUST be restored byte-for-byte!
        assert_eq!(g2.restore().unwrap(), 1);
        assert_eq!(fs::read(&env_path).unwrap(), original);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn skips_already_masked_file_to_protect_original_backup() {
        let dir = std::env::temp_dir().join(format!("veil_mask_skip_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let env_path = dir.join(".env");
        fs::write(&env_path, "OPENAI_API_KEY=__VEIL_already__\n").unwrap();

        let map = BTreeMap::from([("OPENAI_API_KEY".into(), "__VEIL_newone__".into())]);
        let guard =
            EnvMaskGuard::apply("test-session-2", std::slice::from_ref(&env_path), &map).unwrap();
        assert!(guard.is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn second_file_failure_rolls_back_first() {
        let root = default_veil_home();
        fs::create_dir_all(&root).unwrap();
        let a = root.join("first.env");
        let b = root.join("second.env");
        let raw = "SERVICE_TOKEN=synthetic-test-value\n";
        fs::write(&a, raw).unwrap();
        fs::write(&b, raw).unwrap();
        let dir = shared_backups_root().join(path_hash_hex(&b.canonicalize().unwrap()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("original.bak"), "previous-backup").unwrap();
        let map = BTreeMap::from([("SERVICE_TOKEN".into(), "__VEIL_000000000001__".into())]);
        assert!(EnvMaskGuard::apply("test", &[a.clone(), b.clone()], &map).is_err());
        assert_eq!(fs::read_to_string(a).unwrap(), raw);
        assert_eq!(fs::read_to_string(b).unwrap(), raw);
        assert_eq!(
            fs::read_to_string(dir.join("original.bak")).unwrap(),
            "previous-backup"
        );
        assert!(recover_orphans(false).is_err());
    }
    #[test]
    fn corrupted_manifest_is_reported_and_preserved() {
        let dir = shared_backups_root().join("bad");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("lock.json"), b"{").unwrap();
        fs::write(dir.join("original.bak"), "saved").unwrap();
        assert_eq!(count_orphans(), 1);
        assert!(recover_orphans(false).is_err());
        assert_eq!(
            fs::read_to_string(dir.join("original.bak")).unwrap(),
            "saved"
        );
    }

    #[test]
    fn changed_backup_never_replaces_original() {
        let dir = default_veil_home();
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(".env");
        fs::write(&path, "MY_TOKEN=fixture-original").unwrap();
        let map = BTreeMap::from([("MY_TOKEN".into(), "__VEIL_123456789012__".into())]);
        let guard = EnvMaskGuard::apply("checksum", std::slice::from_ref(&path), &map)
            .unwrap()
            .unwrap();
        let backup = guard.locks[0].lock_dir.join("original.bak");
        fs::write(&backup, "MY_TOKEN=fixture-changed").unwrap();
        assert!(guard.restore().is_err());
        assert_eq!(
            fs::read_to_string(path).unwrap(),
            "MY_TOKEN=__VEIL_123456789012__"
        );
        assert!(backup.exists());
    }
    #[test]
    fn dotenv_layout_and_parser_agree_in_432_combinations() {
        let replacements = BTreeMap::from([("SERVICE_TOKEN".into(), "__VEIL_safe__".into())]);
        let mut checked = 0;
        for bom in ["", "\u{feff}"] {
            for leading in ["", "  ", "\t"] {
                for export in ["", "export ", "export   ", "export \t"] {
                    for quote in ["", "'", "\""] {
                        for comment in ["", " # trailing"] {
                            for eol in ["", "\n", "\r\n"] {
                                let raw=format!("{bom}{leading}{export}SERVICE_TOKEN = {quote}synthetic_secret/123={quote}{comment}{eol}");
                                let expected =
                                    raw.replace("synthetic_secret/123=", "__VEIL_safe__");
                                assert_eq!(
                                    crate::config::parse_dotenv(&raw),
                                    vec![("SERVICE_TOKEN".into(), "synthetic_secret/123=".into())]
                                );
                                let (masked, keys) = mask_dotenv_content(&raw, &replacements);
                                assert_eq!(keys, ["SERVICE_TOKEN"]);
                                assert_eq!(masked, expected);
                                assert_eq!(
                                    crate::config::parse_dotenv(&masked),
                                    vec![("SERVICE_TOKEN".into(), "__VEIL_safe__".into())]
                                );
                                checked += 1;
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(checked, 432);
    }
}
