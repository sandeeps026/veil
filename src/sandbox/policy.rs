use std::path::{Path, PathBuf};

use super::SandboxMode;

/// Common sensitive credential paths (relative to `$HOME`) denied on macOS & Linux.
pub const SENSITIVE_HOME_SUBPATHS: &[&str] = &[
    ".ssh",
    ".aws",
    ".kube",
    ".gnupg",
    ".claude/.credentials.json",
    ".codex/auth.json",
    ".config/gemini-api/config.yaml",
    ".local/share/opencode/auth.json",
    ".qwen",
    ".codeium",
    ".npmrc",
    ".pypirc",
    ".git-credentials",
    ".docker/config.json",
];

pub const MACOS_EXTRA_DENY_SUBPATHS: &[&str] = &[
    "Library/Keychains",
    "Library/Application Support/Google/Chrome",
    "Library/Application Support/BraveSoftware",
    "Library/Application Support/Microsoft Edge",
    "Library/Application Support/Arc",
];

/// Generate a macOS Seatbelt (`sandbox-exec -p`) SBPL policy string.
///
/// - `Job` / `LowIl`: allows normal reads except sensitive credential paths; in `LowIl`,
///   blocks writes outside `cwd`, `/tmp`, `/private/tmp`, and `/dev`.
/// - `AppContainer` (strict): blocks writes outside `cwd` + temp dirs, denies reads on all
///   sensitive credential paths, and restricts outbound networking to localhost (the `veil` proxy).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn generate_seatbelt_profile(
    mode: SandboxMode,
    cwd: &Path,
    home: Option<&Path>,
    extra_deny_paths: &[PathBuf],
    extra_read_paths: &[PathBuf],
    allow_external_net: bool,
) -> String {
    let mut rules = Vec::new();
    rules.push("(version 1)".to_string());
    rules.push("(allow default)".to_string());

    // Always deny read+write access to well-known credential locations in non-none modes.
    if mode != SandboxMode::None {
        if let Some(h) = home {
            for rel in SENSITIVE_HOME_SUBPATHS
                .iter()
                .chain(MACOS_EXTRA_DENY_SUBPATHS.iter())
            {
                let full = h.join(rel);
                rules.push(sbpl_deny_rw(&full));
            }
        }
        for p in extra_deny_paths {
            rules.push(sbpl_deny_rw(p));
        }
        // Always allow reading veil's ephemeral session CA cert so HTTPS interception works.
        for p in extra_read_paths {
            let escaped = escape_sbpl(&p.to_string_lossy());
            rules.push(format!("(allow file-read* (subpath \"{escaped}\"))"));
        }
    }

    // Write confinement for low-il and strict (appcontainer) modes.
    if matches!(mode, SandboxMode::LowIl | SandboxMode::AppContainer) {
        rules.push("(deny file-write* (subpath \"/\"))".to_string());
        rules.push(format!(
            "(allow file-write* (subpath \"{}\"))",
            escape_sbpl(&cwd.to_string_lossy())
        ));
        for tmp in ["/tmp", "/private/tmp", "/dev", "/private/var/folders"] {
            rules.push(format!("(allow file-write* (subpath \"{tmp}\"))"));
        }
    }

    // Strict mode forces outbound traffic through localhost (veil proxy) unless overridden.
    if mode == SandboxMode::AppContainer && !allow_external_net {
        rules.push("(deny network-outbound)".to_string());
        rules.push("(allow network-outbound (remote ip \"localhost:*\"))".to_string());
        rules.push("(allow network-outbound (remote ip \"127.0.0.1:*\"))".to_string());
        rules.push("(allow network-outbound (remote unix-socket))".to_string());
    }

    rules.join("\n")
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct LinuxLandlockPlan {
    pub read_exec_paths: Vec<PathBuf>,
    pub read_write_paths: Vec<PathBuf>,
}

/// Build the Linux Landlock allowlist plan for `cwd`.
///
/// - `AppContainer` (strict): allowlists system dirs (`/usr`, `/lib`, `/lib64`, `/bin`, `/sbin`,
///   `/etc`, `/proc`, `/dev`) as read-only/exec and ONLY `cwd` + temp dirs as read-write.
///   Because `$HOME` is NOT granted, `~/.ssh`, `~/.aws`, `~/.claude/.credentials.json`, etc.
///   are kernel-denied for both read and write!
/// - `LowIl`: grants read-only on `/` and read-write ONLY on `cwd` + temp dirs (No-Write-Up).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn build_linux_landlock_plan(
    mode: SandboxMode,
    cwd: &Path,
    extra_read_paths: &[PathBuf],
) -> LinuxLandlockPlan {
    let rw = vec![
        cwd.to_path_buf(),
        PathBuf::from("/tmp"),
        PathBuf::from("/var/tmp"),
        PathBuf::from("/dev"),
    ];
    let mut rx = match mode {
        SandboxMode::AppContainer => vec![
            PathBuf::from("/usr"),
            PathBuf::from("/lib"),
            PathBuf::from("/lib64"),
            PathBuf::from("/bin"),
            PathBuf::from("/sbin"),
            PathBuf::from("/etc"),
            PathBuf::from("/proc"),
            PathBuf::from("/sys"),
        ],
        _ => vec![PathBuf::from("/")],
    };
    for p in extra_read_paths {
        if !rx.contains(p) {
            rx.push(p.clone());
        }
    }
    LinuxLandlockPlan {
        read_exec_paths: rx,
        read_write_paths: rw,
    }
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn sbpl_deny_rw(path: &Path) -> String {
    let escaped = escape_sbpl(&path.to_string_lossy());
    format!("(deny file-read* file-write* (subpath \"{escaped}\"))")
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn escape_sbpl(s: &str) -> String {
    s.replace('\\', "/").replace('"', "\\\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seatbelt_strict_profile_denies_secrets_writes_and_direct_net() {
        let profile = generate_seatbelt_profile(
            SandboxMode::AppContainer,
            Path::new("/Users/dev/project"),
            Some(Path::new("/Users/dev")),
            &[PathBuf::from("/Users/dev/custom.secret")],
            &[PathBuf::from("/Users/dev/.veil/sessions/s-1")],
            false,
        );
        assert!(profile.contains("(version 1)"));
        assert!(profile.contains("(deny file-read* file-write* (subpath \"/Users/dev/.ssh\"))"));
        assert!(profile.contains(
            "(deny file-read* file-write* (subpath \"/Users/dev/.claude/.credentials.json\"))"
        ));
        assert!(profile
            .contains("(deny file-read* file-write* (subpath \"/Users/dev/Library/Keychains\"))"));
        assert!(profile
            .contains("(deny file-read* file-write* (subpath \"/Users/dev/custom.secret\"))"));
        assert!(profile.contains("(allow file-read* (subpath \"/Users/dev/.veil/sessions/s-1\"))"));
        assert!(profile.contains("(deny file-write* (subpath \"/\"))"));
        assert!(profile.contains("(allow file-write* (subpath \"/Users/dev/project\"))"));
        assert!(profile.contains("(deny network-outbound)"));
        assert!(profile.contains("(allow network-outbound (remote ip \"127.0.0.1:*\"))"));
    }

    #[test]
    fn seatbelt_low_il_keeps_network_and_confines_writes() {
        let profile = generate_seatbelt_profile(
            SandboxMode::LowIl,
            Path::new("/Users/dev/app"),
            Some(Path::new("/Users/dev")),
            &[],
            &[],
            true,
        );
        assert!(profile.contains("(deny file-write* (subpath \"/\"))"));
        assert!(profile.contains("(allow file-write* (subpath \"/Users/dev/app\"))"));
        assert!(!profile.contains("(deny network-outbound)"));
    }

    #[test]
    fn linux_landlock_strict_omits_root_read_grant_but_allows_session_ca() {
        let ca_dir = PathBuf::from("/home/dev/.veil/sessions/s-1");
        let strict = build_linux_landlock_plan(
            SandboxMode::AppContainer,
            Path::new("/srv/app"),
            std::slice::from_ref(&ca_dir),
        );
        assert!(!strict.read_exec_paths.contains(&PathBuf::from("/")));
        assert!(strict.read_exec_paths.contains(&PathBuf::from("/usr")));
        assert!(strict.read_exec_paths.contains(&ca_dir));
        assert!(strict.read_write_paths.contains(&PathBuf::from("/srv/app")));

        let low = build_linux_landlock_plan(SandboxMode::LowIl, Path::new("/srv/app"), &[]);
        assert!(low.read_exec_paths.contains(&PathBuf::from("/")));
        assert!(low.read_write_paths.contains(&PathBuf::from("/srv/app")));
    }
}
