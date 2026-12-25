use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::sync::{Mutex, OnceLock};

use crate::config::default_veil_home;

#[cfg(windows)]
static ACTIVE_RESTORE_LIST: OnceLock<Mutex<Vec<(PathBuf, PathBuf, PathBuf)>>> = OnceLock::new();
#[cfg(windows)]
static HANDLER_INSTALLED: OnceLock<()> = OnceLock::new();

#[cfg(windows)]
fn active_list() -> &'static Mutex<Vec<(PathBuf, PathBuf, PathBuf)>> {
    ACTIVE_RESTORE_LIST.get_or_init(|| Mutex::new(Vec::new()))
}

#[cfg(windows)]
fn register_active_backup(backup_dir: &Path, original: &Path, backup_file: &Path) {
    ensure_ctrl_handler();
    if let Ok(mut list) = active_list().lock() {
        list.push((
            backup_dir.to_path_buf(),
            original.to_path_buf(),
            backup_file.to_path_buf(),
        ));
    }
}

#[cfg(windows)]
fn unregister_backup_dir(backup_dir: &Path) {
    if let Ok(mut list) = active_list().lock() {
        list.retain(|(d, _, _)| d != backup_dir);
    }
}

#[cfg(windows)]
fn ensure_ctrl_handler() {
    HANDLER_INSTALLED.get_or_init(|| {
        unsafe extern "system" fn handler(_ctrl_type: u32) -> i32 {
            // Restore all active masked `.env` files immediately on Ctrl-C / Ctrl-Break / Close.
            if let Ok(list) = active_list().try_lock() {
                for (backup_dir, orig, bak) in list.iter() {
                    if let Ok(raw) = fs::read(bak) {
                        let _ = atomic_replace(orig, &raw);
                    }
                    let _ = fs::remove_dir_all(backup_dir);
                }
            }
            0 // allow default termination to proceed cleanly
        }
        unsafe {
            let _ = windows_sys::Win32::System::Console::SetConsoleCtrlHandler(Some(handler), 1);
        }
    });
}

#[cfg(not(windows))]
fn register_active_backup(_backup_dir: &Path, _original: &Path, _backup_file: &Path) {}

#[cfg(not(windows))]
fn unregister_backup_dir(_backup_dir: &Path) {}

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

/// Format-preserving `.env` virtual masking guard.
///
/// Replaces secret values in on-disk `.env*` files with session placeholders
/// (`__VEIL_<12-hex>__`) after writing exact raw backups + a recovery manifest
/// under `~/.veil/backups/<session-id>/`. Automatically restores every original
/// file on drop (or explicit `restore()`), and orphaned backups from hard crashes
/// can be restored anytime via `veil recover`.
pub struct EnvMaskGuard {
    backup_dir: PathBuf,
    entries: Vec<BackupEntry>,
    restored: bool,
}

impl EnvMaskGuard {
    pub fn apply(
        session_id: &str,
        env_files: &[PathBuf],
        placeholders: &BTreeMap<String, String>,
    ) -> Result<Option<Self>> {
        if placeholders.is_empty() || env_files.is_empty() {
            return Ok(None);
        }

        let backup_dir = backups_root().join(session_id);
        let mut entries = Vec::new();

        for (idx, path) in env_files.iter().enumerate() {
            if !path.is_file() {
                continue;
            }
            let raw_bytes = fs::read(path)
                .with_context(|| format!("failed to read {} for masking", path.display()))?;
            let raw_text = String::from_utf8_lossy(&raw_bytes);

            // Parallel-session safety: never overwrite a backup with already-masked content.
            if raw_text.contains("__VEIL_") {
                continue;
            }

            let (masked_text, masked_keys) = mask_dotenv_content(&raw_text, placeholders);
            if masked_keys.is_empty() {
                continue;
            }

            if entries.is_empty() {
                fs::create_dir_all(&backup_dir).with_context(|| {
                    format!("failed to create backup dir {}", backup_dir.display())
                })?;
            }

            let backup_file = backup_dir.join(format!("env-{idx}.bak"));
            write_file_synced(&backup_file, &raw_bytes)?;

            entries.push(BackupEntry {
                original_path: path.clone(),
                backup_file: backup_file.clone(),
                masked_keys,
            });
            register_active_backup(&backup_dir, path, &backup_file);

            // Write manifest BEFORE mutating the original `.env` so crash recovery always works.
            let manifest = BackupManifest {
                session_id: session_id.to_string(),
                pid: std::process::id(),
                entries: entries.clone(),
            };
            write_manifest(&backup_dir, &manifest)?;

            atomic_replace(path, masked_text.as_bytes()).with_context(|| {
                // If swapping fails, immediately clean up this entry.
                format!("failed to write masked {}", path.display())
            })?;
        }

        if entries.is_empty() {
            return Ok(None);
        }

        Ok(Some(Self {
            backup_dir,
            entries,
            restored: false,
        }))
    }

    pub fn masked_file_count(&self) -> usize {
        self.entries.len()
    }

    pub fn masked_key_count(&self) -> usize {
        self.entries.iter().map(|e| e.masked_keys.len()).sum()
    }

    pub fn restore(mut self) -> Result<usize> {
        let n = self.restore_inner()?;
        self.restored = true;
        Ok(n)
    }

    fn restore_inner(&self) -> Result<usize> {
        let mut restored = 0usize;
        for entry in &self.entries {
            if entry.backup_file.is_file() {
                let raw = fs::read(&entry.backup_file)?;
                atomic_replace(&entry.original_path, &raw)?;
                restored += 1;
            }
        }
        let _ = fs::remove_dir_all(&self.backup_dir);
        unregister_backup_dir(&self.backup_dir);
        Ok(restored)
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

/// Restore any orphaned `.env` backups left behind after a hard crash / SIGKILL.
pub fn recover_orphans() -> Result<Vec<PathBuf>> {
    let root = backups_root();
    if !root.is_dir() {
        return Ok(Vec::new());
    }
    let mut restored_paths = Vec::new();
    for dir_entry in fs::read_dir(&root)? {
        let dir_entry = dir_entry?;
        let dir = dir_entry.path();
        if !dir.is_dir() {
            continue;
        }
        let manifest_path = dir.join("manifest.json");
        if !manifest_path.is_file() {
            continue;
        }
        let raw_manifest = match fs::read_to_string(&manifest_path) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let manifest: BackupManifest = match serde_json::from_str(&raw_manifest) {
            Ok(m) => m,
            Err(_) => continue,
        };
        for entry in &manifest.entries {
            if entry.backup_file.is_file() {
                let orig = fs::read(&entry.backup_file)?;
                atomic_replace(&entry.original_path, &orig)?;
                restored_paths.push(entry.original_path.clone());
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }
    Ok(restored_paths)
}

/// Return count of pending orphaned backup manifests (for warning banners).
pub fn count_orphans() -> usize {
    let root = backups_root();
    if !root.is_dir() {
        return 0;
    }
    fs::read_dir(&root)
        .ok()
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().join("manifest.json").is_file())
        .count()
}

pub fn backups_root() -> PathBuf {
    default_veil_home().join("backups")
}

/// Replace secret values in `.env` content while preserving comments, blank lines,
/// `export ` prefixes, quotes, inline `# comment` suffixes, and line endings (`\r\n` / `\n`).
pub fn mask_dotenv_content(
    content: &str,
    placeholders: &BTreeMap<String, String>,
) -> (String, Vec<String>) {
    let mut out = String::with_capacity(content.len() + 64);
    let mut masked_keys = Vec::new();

    for segment in content.split_inclusive('\n') {
        let (line, eol) = if let Some(stripped) = segment.strip_suffix("\r\n") {
            (stripped, "\r\n")
        } else if let Some(stripped) = segment.strip_suffix('\n') {
            (stripped, "\n")
        } else {
            (segment, "")
        };

        let masked_line = mask_dotenv_line(line, placeholders, &mut masked_keys);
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

    // Preserve quotes and trailing inline comments cleanly.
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

fn write_manifest(backup_dir: &Path, manifest: &BackupManifest) -> Result<()> {
    let path = backup_dir.join("manifest.json");
    let json = serde_json::to_vec_pretty(manifest)?;
    write_file_synced(&path, &json)
}

fn write_file_synced(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f =
        File::create(path).with_context(|| format!("failed to create {}", path.display()))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

fn atomic_replace(target: &Path, bytes: &[u8]) -> Result<()> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let fname = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "env".into());
    let tmp = parent.join(format!(".{fname}.veil-tmp-{}", std::process::id()));
    write_file_synced(&tmp, bytes)?;

    if let Err(_e) = fs::rename(&tmp, target) {
        // Brief retry for Windows antivirus/indexer transient locks.
        std::thread::sleep(std::time::Duration::from_millis(25));
        if let Err(e2) = fs::rename(&tmp, target) {
            let _ = fs::remove_file(&tmp);
            return Err(e2)
                .with_context(|| format!("failed to atomically replace {}", target.display()));
        }
    }
    Ok(())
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
}
