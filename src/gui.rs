use crate::{jsonc, storage};
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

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
        let root = default_veil_home().join("gui-backups");
        let old = root.join(format!("{}-settings.json.bak", self.name()));
        let sealed = root.join(format!("{}-settings.json.sealed", self.name()));
        if !sealed.exists() && old.exists() {
            old
        } else {
            sealed
        }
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

pub fn preflight(editors: &[GuiEditor]) -> Result<bool> {
    let mut any = false;
    for ed in editors {
        if let Some(path) = ed.settings_path() {
            if path
                .parent()
                .and_then(Path::parent)
                .is_some_and(Path::is_dir)
            {
                any = true;
                if path.try_exists()? {
                    anyhow::ensure!(
                        !path.is_symlink() && !path.metadata()?.permissions().readonly(),
                        "cannot safely update {}",
                        path.display()
                    );
                    patch_settings_json(
                        &fs::read_to_string(path)?,
                        *ed,
                        "http://127.0.0.1:41990",
                        true,
                    )?;
                }
            }
        }
    }
    Ok(any)
}
pub fn any_managed_editor() -> bool {
    [GuiEditor::Cursor, GuiEditor::Windsurf, GuiEditor::VsCode]
        .iter()
        .any(|ed| ed.backup_path().exists())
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

    let backup = editor.backup_path();
    let applied = backup.with_extension("applied");
    let base = if backup.try_exists()? && applied.try_exists()? {
        restore_settings(
            &original,
            &crate::sealed::read_settings(&backup)?,
            &crate::sealed::read_settings(&applied)?,
            editor,
        )?
    } else {
        original.clone()
    };
    let patched = patch_settings_json(&original, editor, proxy_url, true)
        .with_context(|| format!("failed to patch {}", path.display()))?;
    if !backup.try_exists()? || applied.try_exists()? {
        crate::sealed::save_settings(&backup, &base)?;
    }
    crate::sealed::save_settings(&applied, &patched)?;
    anyhow::ensure!(
        !path.try_exists()? || fs::read_to_string(&path)? == original,
        "{} changed during setup, retry",
        path.display()
    );
    storage::replace(&path, patched.as_bytes())?;
    Ok(Some(path))
}

const MANAGED: [&str; 5] = [
    "http.proxy",
    "http.proxySupport",
    "http.proxyStrictSSL",
    "http.proxyBypassList",
    "cursor.general.disableHttp2",
];

fn restore_settings(
    current: &str,
    original: &str,
    applied: &str,
    editor: GuiEditor,
) -> Result<String> {
    if current == applied {
        return Ok(original.into());
    }
    let before = jsonc::object(original)?;
    let now = jsonc::object(current)?;
    let expected = jsonc::object(applied)?;
    let mut out = current.to_owned();
    for key in MANAGED {
        if key.starts_with("cursor.") && editor != GuiEditor::Cursor {
            continue;
        }
        if now.get(key) == expected.get(key) && before.get(key) != now.get(key) {
            out = jsonc::edit(&out, key, before.get(key))?;
        }
    }
    Ok(out)
}

pub fn restore_editor(editor: GuiEditor) -> Result<Option<PathBuf>> {
    let Some(path) = editor.settings_path() else {
        return Ok(None);
    };
    let backup = editor.backup_path();
    if !backup.try_exists()? {
        return Ok(None);
    }
    let original = crate::sealed::read_settings(&backup)?;
    let applied = backup.with_extension("applied");
    let cleaned = if path.try_exists()? {
        let current = fs::read_to_string(&path)?;
        let base = if applied.try_exists()? {
            crate::sealed::read_settings(&applied)?
        } else {
            // Legacy backups did not record the applied proxy port.
            let map = jsonc::object(&current)?;
            let url = map
                .get("http.proxy")
                .and_then(Value::as_str)
                .filter(|v| v.starts_with("http://127.0.0.1:"))
                .context("cannot identify legacy Veil proxy. Original backup retained")?;
            patch_settings_json(
                &original,
                editor,
                url,
                map.get("http.proxyStrictSSL")
                    .and_then(Value::as_bool)
                    .unwrap_or(true),
            )?
        };
        restore_settings(&current, &original, &base, editor)?
    } else {
        original
    };
    storage::replace(&path, cleaned.as_bytes())?;
    fs::remove_file(backup)?;
    if applied.exists() {
        fs::remove_file(applied)?;
    }
    Ok(Some(path))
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
    let clean = strip_jsonc(&raw);
    let Ok(val) = serde_json::from_str::<Value>(&clean) else {
        return (installed, None);
    };
    let proxy = val
        .get("http.proxy")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    (installed, proxy)
}

/// Strip JSONC (`//` line comments, `/* ... */` block comments, and trailing commas before
/// `}` or `]`) while leaving string contents such as `"http://127.0.0.1:41990"` untouched.
pub fn strip_jsonc(input: &str) -> String {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let chars: Vec<char> = input.chars().collect();
    let mut no_comments = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut in_string = false;
    let mut escaped = false;

    while i < chars.len() {
        let ch = chars[i];
        if in_string {
            no_comments.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }

        if ch == '"' {
            in_string = true;
            no_comments.push(ch);
            i += 1;
            continue;
        }

        // Line comment `// ...`
        if ch == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            i += 2;
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }

        // Block comment `/* ... */`
        if ch == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                if chars[i] == '\n' {
                    no_comments.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(chars.len());
            continue;
        }

        no_comments.push(ch);
        i += 1;
    }

    // Second pass: drop trailing commas before `}` or `]` outside strings.
    let chars2: Vec<char> = no_comments.chars().collect();
    let mut out = String::with_capacity(no_comments.len());
    let mut j = 0usize;
    let mut in_str = false;
    let mut esc = false;

    while j < chars2.len() {
        let ch = chars2[j];
        if in_str {
            out.push(ch);
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            j += 1;
            continue;
        }
        if ch == '"' {
            in_str = true;
            out.push(ch);
            j += 1;
            continue;
        }
        if ch == ',' {
            let mut k = j + 1;
            while k < chars2.len() && chars2[k].is_whitespace() {
                k += 1;
            }
            if k < chars2.len() && (chars2[k] == '}' || chars2[k] == ']') {
                j += 1;
                continue;
            }
        }
        out.push(ch);
        j += 1;
    }

    out
}

pub fn patch_settings_json(
    raw: &str,
    editor: GuiEditor,
    proxy_url: &str,
    strict_ssl: bool,
) -> Result<String> {
    let mut out = raw.to_string();
    for (key, v) in [
        ("http.proxy", json!(proxy_url)),
        ("http.proxySupport", json!("override")),
        ("http.proxyStrictSSL", json!(strict_ssl)),
        (
            "http.proxyBypassList",
            json!(["localhost", "127.0.0.1", "::1", "*.local"]),
        ),
    ] {
        out = jsonc::edit(&out, key, Some(&v))?;
    }
    if editor == GuiEditor::Cursor {
        out = jsonc::edit(&out, "cursor.general.disableHttp2", Some(&json!(true)))?;
    }
    Ok(out)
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
        let val: Value = serde_json::from_str(&strip_jsonc(&patched)).unwrap();
        assert_eq!(val["editor.fontSize"], 14);
        assert_eq!(val["http.proxy"], "http://127.0.0.1:41990");
        assert_eq!(val["http.proxyStrictSSL"], true);
        assert_eq!(val["cursor.general.disableHttp2"], true);

        let cleaned = restore_settings(&patched, orig, &patched, GuiEditor::Cursor).unwrap();

        let val2: Value = serde_json::from_str(&cleaned).unwrap();
        assert_eq!(val2["editor.fontSize"], 14);
        assert!(val2.get("http.proxy").is_none());
        assert!(val2.get("cursor.general.disableHttp2").is_none());
    }

    #[test]
    fn jsonc_comments_urls_and_trailing_commas_are_handled_cleanly() {
        let jsonc = r#"{
            // user comment
            "editor.fontSize": 13,
            "my.url": "https://example.com/path/*keep*/",
            /* multi-line
               comment */
            "arr": [1, 2, 3,],
        }"#;
        let patched =
            patch_settings_json(jsonc, GuiEditor::VsCode, "http://127.0.0.1:41990", false).unwrap();
        let val: Value = serde_json::from_str(&strip_jsonc(&patched)).unwrap();
        assert!(patched.contains("// user comment"));
        assert_eq!(val["editor.fontSize"], 13);
        assert_eq!(val["my.url"], "https://example.com/path/*keep*/");
        assert_eq!(val["arr"], json!([1, 2, 3]));
        assert_eq!(val["http.proxy"], "http://127.0.0.1:41990");
        assert_eq!(val["http.proxyStrictSSL"], false);
        assert!(val.get("cursor.general.disableHttp2").is_none());
    }

    #[test]
    fn jsonc_handles_utf8_bom() {
        let bom_jsonc = "\u{feff}// header\n{\"editor.tabSize\": 2,}";
        let patched =
            patch_settings_json(bom_jsonc, GuiEditor::VsCode, "http://127.0.0.1:41990", true)
                .unwrap();
        let val: Value = serde_json::from_str(&strip_jsonc(&patched)).unwrap();
        assert!(patched.starts_with("\u{feff}// header"));
        assert_eq!(val["editor.tabSize"], 2);
        assert_eq!(val["http.proxy"], "http://127.0.0.1:41990");
    }
}
