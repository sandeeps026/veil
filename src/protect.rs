use anyhow::{Context, Result};
use std::fs;
use std::path::PathBuf;

const START_MARKER: &str = "# >>> veil auto-protect >>>";
const END_MARKER: &str = "# <<< veil auto-protect <<<";

pub const SUPPORTED_AGENTS: &[&str] = &[
    "claude", "codex", "gemini", "aider", "opencode", "goose", "qwen", "copilot", "cline", "roo",
    "continue", "cn",
];

pub struct ProtectReport {
    pub agents: Vec<String>,
    pub profiles_updated: Vec<PathBuf>,
}

/// Detect which supported coding agents are installed on PATH.
pub fn detect_installed_agents() -> Vec<String> {
    let mut found = Vec::new();
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    for agent in SUPPORTED_AGENTS {
        if exists_on_path(&path_var, agent) {
            found.push((*agent).to_string());
        }
    }
    found
}

fn exists_on_path(path_var: &std::ffi::OsStr, name: &str) -> bool {
    #[cfg(windows)]
    let candidates = [
        format!("{name}.exe"),
        format!("{name}.cmd"),
        format!("{name}.bat"),
        name.to_string(),
    ];
    #[cfg(not(windows))]
    let candidates = [name.to_string()];

    for dir in std::env::split_paths(path_var) {
        for cand in &candidates {
            if dir.join(cand).is_file() {
                return true;
            }
        }
    }
    false
}

/// Install shell wrapper functions so typing plain `claude` / `codex` / etc.
/// runs automatically through `veil`. 100% idempotent and reversible via `veil unprotect`.
pub fn install_wrappers(requested_agents: &[String]) -> Result<ProtectReport> {
    set_wrappers(requested_agents, None)
}

/// The desktop installation is intentionally independent of the shell's PATH.
pub fn enable_desktop_agents(agents: &[String]) -> Result<()> {
    let installed = detect_installed_agents();
    anyhow::ensure!(
        !agents.is_empty() && agents.iter().all(|name| installed.contains(name)),
        "choose installed agents"
    );
    let exe = std::env::current_exe()?;
    let path = exe.to_str().context("Veil location must be valid UTF-8")?;
    #[cfg(windows)]
    let path = path.strip_prefix(r"\\?\").unwrap_or(path);
    anyhow::ensure!(!path.contains(['\r', '\n']), "invalid executable path");
    set_wrappers(agents, Some(path))?;
    Ok(())
}
pub fn has_wrappers() -> Result<bool> {
    for (path, _) in shell_profile_paths() {
        if path.try_exists()? && fs::read_to_string(path)?.contains(START_MARKER) {
            return Ok(true);
        }
    }
    Ok(false)
}
fn set_wrappers(requested_agents: &[String], executable: Option<&str>) -> Result<ProtectReport> {
    let _tx = crate::storage::lock("profiles.lock")?;
    if executable.is_some() {
        anyhow::ensure!(
            !has_wrappers()?,
            "existing Veil commands found. No changes made"
        );
    }
    let agents = if requested_agents.is_empty() {
        let detected = detect_installed_agents();
        if detected.is_empty() {
            // Fall back to the top 3 so users can install agents later and be covered immediately.
            vec!["claude".into(), "codex".into(), "gemini".into()]
        } else {
            detected
        }
    } else {
        requested_agents.to_vec()
    };

    let mut agents = agents;
    agents.sort();
    agents.dedup();
    anyhow::ensure!(
        agents.iter().all(|name| !name.is_empty()
            && name != "veil"
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')),
        "invalid or recursive agent wrapper name"
    );
    let targets = shell_profile_paths();
    let mut updated = Vec::new();
    let mut changes = Vec::new();

    for (path, is_powershell) in targets {
        let block = if let Some(path) = executable {
            let invocation = if is_powershell {
                format!("& '{}'", path.replace('\'', "''"))
            } else {
                format!("'{}'", path.replace('\'', "'\"'\"'"))
            };
            render_block(&agents, is_powershell).replace("{ veil ", &format!("{{ {invocation} "))
        } else {
            render_block(&agents, is_powershell)
        };
        anyhow::ensure!(
            !path.is_symlink(),
            "refusing a symbolic link for a shell profile"
        );
        let existing = if path.is_file() {
            fs::read_to_string(&path)
                .with_context(|| format!("failed to read profile {}", path.display()))?
        } else {
            String::new()
        };
        anyhow::ensure!(
            existing.matches(START_MARKER).count() == existing.matches(END_MARKER).count()
                && existing.matches(START_MARKER).count() <= 1,
            "ambiguous Veil wrapper in {}, file left unchanged",
            path.display()
        );
        let next = upsert_fenced_block(&existing, &block);
        changes.push((path, existing, next));
    }
    for (path, existing, next) in changes {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create dir {}", parent.display()))?;
        }
        anyhow::ensure!(
            if path.try_exists()? {
                fs::read_to_string(&path)? == existing
            } else {
                existing.is_empty()
            },
            "profile changed during setup"
        );
        crate::storage::replace(&path, next.as_bytes())
            .with_context(|| format!("failed to write profile {}", path.display()))?;
        updated.push(path);
    }

    Ok(ProtectReport {
        agents,
        profiles_updated: updated,
    })
}

/// Remove the `veil auto-protect` block cleanly from shell profiles.
pub fn remove_wrappers() -> Result<Vec<PathBuf>> {
    let _tx = crate::storage::lock("profiles.lock")?;
    let mut modified = Vec::new();
    for (path, _) in shell_profile_paths() {
        if !path.is_file() {
            continue;
        }
        let existing = fs::read_to_string(&path)?;
        let (next, changed) = remove_fenced_block(&existing);
        if changed {
            crate::storage::replace(&path, next.as_bytes())?;
            modified.push(path);
        }
    }
    Ok(modified)
}

fn shell_profile_paths() -> Vec<(PathBuf, bool)> {
    #[cfg(windows)]
    {
        let mut out = Vec::new();
        if let Some(home) = std::env::var_os("USERPROFILE") {
            let docs = PathBuf::from(home).join("Documents");
            // Update both Windows PowerShell 5.1 and PowerShell 7+ profiles.
            out.push((
                docs.join("WindowsPowerShell")
                    .join("Microsoft.PowerShell_profile.ps1"),
                true,
            ));
            out.push((
                docs.join("PowerShell")
                    .join("Microsoft.PowerShell_profile.ps1"),
                true,
            ));
        }
        out
    }
    #[cfg(not(windows))]
    {
        let mut out = Vec::new();
        if let Some(home) = std::env::var_os("HOME") {
            let h = PathBuf::from(home);
            let zshrc = h.join(".zshrc");
            let bashrc = h.join(".bashrc");
            let shell = std::env::var("SHELL").unwrap_or_default();
            if zshrc.exists() || shell.contains("zsh") {
                out.push((zshrc, false));
            }
            if bashrc.exists() || shell.contains("bash") || out.is_empty() {
                out.push((bashrc, false));
            }
        }
        out
    }
}

pub fn render_block(agents: &[String], is_powershell: bool) -> String {
    let mut lines = Vec::with_capacity(agents.len() + 2);
    lines.push(START_MARKER.to_string());
    for agent in agents {
        if !agent
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            continue;
        }
        if is_powershell {
            lines.push(format!("function {agent} {{ veil {agent} @args }}"));
        } else {
            lines.push(format!("{agent}() {{ veil {agent} \"$@\"; }}"));
        }
    }
    lines.push(END_MARKER.to_string());
    lines.join("\n")
}

pub fn upsert_fenced_block(existing: &str, block: &str) -> String {
    let (without, _) = remove_fenced_block(existing);
    let eol = if existing.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let sep = if without.is_empty() || without.ends_with('\n') {
        ""
    } else {
        eol
    };
    let block = block.replace('\n', eol);
    format!("{without}{sep}{block}{eol}")
}

pub fn remove_fenced_block(existing: &str) -> (String, bool) {
    let Some(start) = existing.find(START_MARKER) else {
        return (existing.to_string(), false);
    };
    let Some(end_rel) = existing[start..].find(END_MARKER) else {
        return (existing.to_string(), false);
    };
    let mut end = start + end_rel + END_MARKER.len();
    if existing[end..].starts_with("\r\n") {
        end += 2;
    } else if existing[end..].starts_with('\n') {
        end += 1;
    }
    (format!("{}{}", &existing[..start], &existing[end..]), true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upsert_and_remove_powershell_block_is_idempotent() {
        let initial = "Set-Alias ll Get-ChildItem\n";
        let block = render_block(&["claude".into(), "codex".into()], true);
        let once = upsert_fenced_block(initial, &block);
        assert!(once.contains("Set-Alias ll Get-ChildItem"));
        assert!(once.contains("function claude { veil claude @args }"));
        assert!(once.contains("function codex { veil codex @args }"));

        // Running protect a second time replaces in place without duplicating.
        let twice = upsert_fenced_block(&once, &block);
        assert_eq!(twice.matches(START_MARKER).count(), 1);
        assert_eq!(twice, once);

        let (removed, changed) = remove_fenced_block(&twice);
        assert!(changed);
        assert_eq!(removed, initial);
    }

    #[test]
    fn renders_posix_functions_cleanly() {
        let block = render_block(&["claude".into()], false);
        assert!(block.contains("claude() { veil claude \"$@\"; }"));
    }
}
