//! Signed releases and one-step local rollback.
use crate::{sealed, storage};
use anyhow::{ensure, Context, Result};
use std::{fs, path::Path, process::Command};
const REPO: &str = "sandeeps026/veil";
const WORKFLOW: &str = "sandeeps026/veil/.github/workflows/release.yml";

fn asset() -> Result<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "x86_64") => Ok("veil-windows-x86_64.exe"),
        ("macos", "x86_64") => Ok("veil-macos-x86_64"),
        ("macos", "aarch64") => Ok("veil-macos-arm64"),
        ("linux", "x86_64") => Ok("veil-linux-x86_64"),
        ("linux", "aarch64") => Ok("veil-linux-aarch64"),
        _ => anyhow::bail!("no signed build for this platform"),
    }
}
fn version(s: &str) -> Result<[u64; 3]> {
    let parts = s
        .strip_prefix('v')
        .unwrap_or(s)
        .split('.')
        .map(|v| {
            ensure!(
                !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit()),
                "expected vMAJOR.MINOR.PATCH"
            );
            Ok(v.parse::<u64>()?)
        })
        .collect::<Result<Vec<_>>>()?;
    parts
        .try_into()
        .map_err(|_| anyhow::anyhow!("expected vMAJOR.MINOR.PATCH"))
}
fn gh(cmd: &mut Command) -> Result<String> {
    let out = cmd
        .env("GH_PROMPT_DISABLED", "1")
        .output()
        .context("install GitHub CLI to verify releases")?;
    ensure!(
        out.status.success(),
        "GitHub CLI failed during {}. The current binary is unchanged",
        cmd.get_args()
            .take(2)
            .map(|v| v.to_string_lossy())
            .collect::<Vec<_>>()
            .join(" ")
    );
    Ok(String::from_utf8_lossy(&out.stdout).trim().into())
}
pub fn run(check: bool, requested: Option<String>) -> Result<()> {
    let current = version(env!("CARGO_PKG_VERSION"))?;
    let tag = match requested {
        Some(t) => t,
        None => gh(Command::new("gh").args([
            "release", "view", "--repo", REPO, "--json", "tagName", "--jq", ".tagName",
        ]))?,
    };
    let next = version(&tag)?;
    ensure!(
        tag.starts_with('v'),
        "expected a release tag beginning with v"
    );
    if next <= current {
        println!("Already up to date ({}).", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    println!("Available release {tag}");
    if check {
        return Ok(());
    }
    let _tx = storage::try_lock("update.lock")?;
    check_idle()?;
    let exe = std::env::current_exe()?;
    let stage = exe
        .parent()
        .context("missing installation directory")?
        .join(format!(".veil-stage-{:032x}", rand::random::<u128>()));
    let name = asset()?;
    let path = stage.join(name);
    fs::create_dir(&stage)?;
    let result = (|| -> Result<()> {
        gh(Command::new("gh")
            .args([
                "release",
                "download",
                &tag,
                "--repo",
                REPO,
                "--pattern",
                name,
                "--dir",
            ])
            .arg(&stage))?;
        ensure!(
            path.is_file() && !path.is_symlink(),
            "invalid staged binary"
        );
        let before = hash(&path)?;
        gh(Command::new("gh")
            .args(["attestation", "verify"])
            .arg(&path)
            .args([
                "--repo",
                REPO,
                "--signer-workflow",
                WORKFLOW,
                "--source-ref",
                &format!("refs/tags/{tag}"),
                "--deny-self-hosted-runners",
            ]))?;
        ensure!(before == hash(&path)?, "staged file changed");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
        }
        let out = Command::new(&path).arg("--version").output()?;
        ensure!(
            out.status.success()
                && String::from_utf8_lossy(&out.stdout).trim() == format!("veil {}", &tag[1..]),
            "release version mismatch"
        );
        install(&exe, &path)?;
        println!("Installed {tag}. Run veil rollback to restore the previous build.");
        Ok(())
    })();
    let _ = fs::remove_file(path);
    let _ = fs::remove_dir(stage);
    result
}
fn check_idle() -> Result<()> {
    ensure!(
        crate::daemon::status().is_none()
            && crate::control::sessions()?.is_empty()
            && crate::env_mask::count_active_shared_locks() == 0
            && crate::env_mask::count_orphans() == 0,
        "stop the proxy and close sessions or recover pending files first"
    );
    Ok(())
}
fn hash(path: &Path) -> Result<Vec<u8>> {
    Ok(
        ring::digest::digest(&ring::digest::SHA256, &fs::read(path)?)
            .as_ref()
            .to_vec(),
    )
}
fn install(exe: &Path, candidate: &Path) -> Result<()> {
    let backup = exe.with_extension("previous");
    let receipt = exe.with_extension("previous.receipt");
    ensure!(
        !backup.is_symlink() && !receipt.is_symlink(),
        "unsafe backup path"
    );
    if backup.try_exists()? {
        verify_previous(&backup, &receipt)?;
    }
    let proof = sealed::seal("previous-veil", &hash(exe)?)?;
    let old = exe.with_extension(format!("old-{:016x}", rand::random::<u64>()));
    fs::rename(exe, &old).context("cannot move current executable")?;
    if let Err(e) = fs::rename(candidate, exe) {
        fs::rename(&old, exe).with_context(|| format!("restore {} manually", old.display()))?;
        return Err(e.into());
    }
    fs::rename(&old, &backup)
        .with_context(|| format!("updated, previous build retained at {}", old.display()))?;
    storage::replace(&receipt, &proof)?;
    Ok(())
}
fn verify_previous(backup: &Path, receipt: &Path) -> Result<()> {
    ensure!(
        backup.is_file() && !backup.is_symlink(),
        "no previous Veil build available"
    );
    let digest = sealed::open("previous-veil", &fs::read(receipt)?)?;
    ensure!(
        *digest == hash(backup)?,
        "previous build failed integrity check"
    );
    Ok(())
}
pub fn rollback() -> Result<()> {
    let _tx = storage::try_lock("update.lock")?;
    check_idle()?;
    let exe = std::env::current_exe()?;
    verify_previous(
        &exe.with_extension("previous"),
        &exe.with_extension("previous.receipt"),
    )?;
    install(&exe, &exe.with_extension("previous"))?;
    println!("Restored previous Veil build.");
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_invalid_versions() {
        for bad in ["v0", "1..3", "--repo", "v1.2.3-beta", "v1.2.3/alt"] {
            assert!(version(bad).is_err());
        }
        assert!(version("v1.10.1").unwrap() > version("1.9.9").unwrap());
    }
    #[test]
    fn local_switch_roundtrip_detects_modified_previous() {
        let root = crate::config::default_veil_home();
        fs::create_dir_all(&root).unwrap();
        let exe = root.join("veil.exe");
        let new = root.join("candidate");
        let previous = exe.with_extension("previous");
        let receipt = exe.with_extension("previous.receipt");
        fs::write(&exe, b"old version").unwrap();
        fs::write(&new, b"new version").unwrap();
        install(&exe, &new).unwrap();
        verify_previous(&previous, &receipt).unwrap();
        install(&exe, &previous).unwrap();
        assert_eq!(fs::read(&exe).unwrap(), b"old version");
        fs::write(&previous, b"corrupt").unwrap();
        assert!(verify_previous(&previous, &receipt).is_err());
    }
}
