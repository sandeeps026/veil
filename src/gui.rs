use anyhow::{Context, Result};
use serde_json::{json, Map, Value};
use std::fs;
use std::path::{Path, PathBuf};

use crate::ca::is_ca_trusted;
use crate::config::default_veil_home;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuiEditor {
    Cursor,
    Windsurf,
    VsCode,
}

impl GuiEditor {
    pub fn name(self) -> &'static str {
        match self {
            Self::Cursor => "cursor",
            Self::Windsurf => "windsurf",
            Self::VsCode => "vscode",
        }
    }

    pub fn dir_name(self) -> &'static str {
        match self {
            Self::Cursor => "Cursor",
            Self::Windsurf => "Windsurf",
            Self::VsCode => "Code",
        }
    }

    pub fn settings_path(self) -> Option<PathBuf> {
        let base = editor_config_root()?;
        Some(
            base.join(self.dir_name())
                .join("User")
                .join("settings.json"),
        )
    }

    pub fn backup_path(self) -> PathBuf {
        default_veil_home()
            .join("gui-backups")
            .join(format!("{}-settings.json.bak", self.name()))
    }
}

pub fn parse_targets(target: &str) -> Result<Vec<GuiEditor>> {
    match target.trim().to_ascii_lowercase().as_str() {
        "all" => Ok(vec![
            GuiEditor::Cursor,
            GuiEditor::Windsurf,
            GuiEditor::VsCode,
        ]),
        "cursor" => Ok(vec![GuiEditor::Cursor]),
        "windsurf" => Ok(vec![GuiEditor::Windsurf]),
        "vscode" | "code" => Ok(vec![GuiEditor::VsCode]),
        other => Err(anyhow::anyhow!(
            "unknown GUI editor '{other}': expected cursor | windsurf | vscode | all"
        )),
    }
}

pub fn configure_editor(editor: GuiEditor, proxy_url: &str) -> Result<Option<PathBuf>> {
    let Some(path) = editor.settings_path() else {
        return Ok(None);
    };
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if !parent.parent().is_some_and(|p| p.exists()) {
        // Editor is not installed on this machine — skip gracefully.
        return Ok(None);
    }

    fs::create_dir_all(parent)?;
    let original = if path.is_file() {
        fs::read_to_string(&path)?
    } else {
        "{}\n".to_string()
    };

    // Save backup once before first veil patch so restore brings back exact original file.
    let backup = editor.backup_path();
    if !backup.is_file() {
        if let Some(bp) = backup.parent() {
            fs::create_dir_all(bp)?;
        }
        fs::write(&backup, &original)?;
    }

    let strict_ssl = is_ca_trusted();
    let patched = patch_settings_json(&original, editor, proxy_url, strict_ssl)
        .with_context(|| format!("failed to patch {}", path.display()))?;
    fs::write(&path, patched)?;
    Ok(Some(path))
}

pub fn restore_editor(editor: GuiEditor) -> Result<Option<PathBuf>> {
    let Some(path) = editor.settings_path() else {
        return Ok(None);
    };
    let backup = editor.backup_path();
    if backup.is_file() {
        let raw = fs::read_to_string(&backup)?;
        fs::write(&path, raw)?;
        let _ = fs::remove_file(&backup);
        return Ok(Some(path));
    }
    if path.is_file() {
        let raw = fs::read_to_string(&path)?;
        let (cleaned, changed) = strip_veil_keys(&raw)?;
        if changed {
            fs::write(&path, cleaned)?;
            return Ok(Some(path));
        }
    }
    Ok(None)
}

pub fn editor_status(editor: GuiEditor) -> (bool, Option<String>) {
    let Some(path) = editor.settings_path() else {
        return (false, None);
    };
    let installed = path
        .parent()
        .and_then(|p| p.parent())
        .is_some_and(|p| p.exists());
    if !installed || !path.is_file() {
        return (installed, None);
    }
    let Ok(raw) = fs::read_to_string(&path) else {
        return (installed, None);
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return (installed, None);
    };
    let proxy = val
        .get("http.proxy")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    (installed, proxy)
}

pub fn patch_settings_json(
    raw: &str,
    editor: GuiEditor,
    proxy_url: &str,
    strict_ssl: bool,
) -> Result<String> {
    let trimmed = raw.trim();
    let mut obj: Map<String, Value> = if trimmed.is_empty() {
        Map::new()
    } else {
        serde_json::from_str::<Value>(trimmed)
            .context("settings.json is not strict JSON (remove comments/trailing commas first)")?
            .as_object()
            .cloned()
            .unwrap_or_default()
    };

    obj.insert("http.proxy".into(), json!(proxy_url));
    obj.insert("http.proxySupport".into(), json!("override"));
    obj.insert("http.proxyStrictSSL".into(), json!(strict_ssl));
    obj.insert(
        "http.proxyBypassList".into(),
        json!(["localhost", "127.0.0.1", "::1", "*.local"]),
    );
    if editor == GuiEditor::Cursor {
        // Avoids HTTP/2 buffering issues behind HTTPS proxies in Cursor.
        obj.insert("cursor.general.disableHttp2".into(), json!(true));
    }

    Ok(format!(
        "{}\n",
        serde_json::to_string_pretty(&Value::Object(obj))?
    ))
}

pub fn strip_veil_keys(raw: &str) -> Result<(String, bool)> {
    let mut obj = serde_json::from_str::<Value>(raw)
        .context("failed to parse settings.json")?
        .as_object()
        .cloned()
        .unwrap_or_default();
    let mut changed = false;
    for key in [
        "http.proxy",
        "http.proxySupport",
        "http.proxyStrictSSL",
        "http.proxyBypassList",
        "cursor.general.disableHttp2",
    ] {
        if obj.remove(key).is_some() {
            changed = true;
        }
    }
    Ok((
        format!("{}\n", serde_json::to_string_pretty(&Value::Object(obj))?),
        changed,
    ))
}

fn editor_config_root() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA").map(PathBuf::from)
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME")
            .map(|h| PathBuf::from(h).join("Library").join("Application Support"))
    }
    #[cfg(target_os = "linux")]
    {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patch_and_strip_settings_json_preserves_user_keys() {
        let orig = r#"{"editor.fontSize": 14, "workbench.colorTheme": "Default Dark+"}"#;
        let patched =
            patch_settings_json(orig, GuiEditor::Cursor, "http://127.0.0.1:41990", true).unwrap();
        let val: Value = serde_json::from_str(&patched).unwrap();
        assert_eq!(val["editor.fontSize"], 14);
        assert_eq!(val["http.proxy"], "http://127.0.0.1:41990");
        assert_eq!(val["http.proxyStrictSSL"], true);
        assert_eq!(val["cursor.general.disableHttp2"], true);

        let (cleaned, changed) = strip_veil_keys(&patched).unwrap();
        assert!(changed);
        let val2: Value = serde_json::from_str(&cleaned).unwrap();
        assert_eq!(val2["editor.fontSize"], 14);
        assert!(val2.get("http.proxy").is_none());
        assert!(val2.get("cursor.general.disableHttp2").is_none());
    }
}
