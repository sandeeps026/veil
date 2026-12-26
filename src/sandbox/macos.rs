use anyhow::{anyhow, Result};
use std::path::{Path, PathBuf};
use std::process::Command;

use super::policy::generate_seatbelt_profile;
use super::{CapabilityReport, SandboxMode, SpawnSpec};

const SANDBOX_EXEC_PATH: &str = "/usr/bin/sandbox-exec";

pub fn probe_capabilities() -> CapabilityReport {
    let seatbelt_ok = Path::new(SANDBOX_EXEC_PATH).is_file();
    CapabilityReport {
        os_name: "macos".to_string(),
        job_objects: true, // process-group cleanup supported
        low_il: seatbelt_ok,
        appcontainer: seatbelt_ok,
        note: "macOS Seatbelt (/usr/bin/sandbox-exec): job denies credential paths, low-il restricts writes | appcontainer adds localhost-only network egress".to_string(),
    }
}

pub fn spawn_and_wait(spec: &SpawnSpec) -> Result<i32> {
    if spec.mode != SandboxMode::None && !Path::new(SANDBOX_EXEC_PATH).is_file() {
        return Err(anyhow!("sandbox-exec unavailable. No command started. Use --sandbox none only if you accept proxy-only protection."));
    }
    if spec.mode == SandboxMode::None {
        let status = Command::new(&spec.program)
            .args(&spec.args)
            .current_dir(&spec.cwd)
            .env_clear()
            .envs(&spec.env)
            .status()
            .map_err(|e| anyhow!("failed to spawn '{}': {e}", spec.program))?;
        return Ok(status.code().unwrap_or(1));
    }

    let home = std::env::var_os("HOME").map(PathBuf::from);
    // In `appcontainer` mode, lock outbound network to localhost so traffic must use veil's proxy.
    let allow_external_net = spec.mode != SandboxMode::AppContainer;
    let profile = generate_seatbelt_profile(
        spec.mode,
        &spec.cwd,
        home.as_deref(),
        &spec.deny_paths,
        &spec.extra_read_paths,
        allow_external_net,
    );

    let status = Command::new(SANDBOX_EXEC_PATH)
        .arg("-p")
        .arg(&profile)
        .arg(&spec.program)
        .args(&spec.args)
        .current_dir(&spec.cwd)
        .env_clear()
        .envs(&spec.env)
        .status()
        .map_err(|e| anyhow!("failed to launch sandbox-exec for '{}': {e}", spec.program))?;
    Ok(status.code().unwrap_or(1))
}
