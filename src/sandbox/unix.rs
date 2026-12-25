use super::{CapabilityReport, SandboxMode, SpawnSpec};
use anyhow::{anyhow, Result};

pub fn probe_capabilities() -> CapabilityReport {
    CapabilityReport {
        os_name: std::env::consts::OS.to_string(),
        job_objects: false,
        low_il: false,
        appcontainer: false,
        note: "Windows native sandbox active on Windows; macOS Seatbelt / Linux Landlock backends are next on the roadmap.".to_string(),
    }
}

pub fn spawn_and_wait(spec: &SpawnSpec) -> Result<i32> {
    if spec.mode != SandboxMode::None {
        eprintln!(
            "veil: sandbox mode '{}' not yet implemented on {}; continuing with credential blinding + proxy only.",
            spec.mode.as_str(),
            std::env::consts::OS
        );
    }
    let status = std::process::Command::new(&spec.program)
        .args(&spec.args)
        .current_dir(&spec.cwd)
        .env_clear()
        .envs(&spec.env)
        .status()
        .map_err(|e| anyhow!("failed to spawn '{}': {e}", spec.program))?;
    Ok(status.code().unwrap_or(1))
}
