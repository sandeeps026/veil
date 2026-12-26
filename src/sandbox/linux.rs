use anyhow::{anyhow, Result};
use std::ffi::{c_char, c_int, c_long, CString};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

use super::policy::build_linux_landlock_plan;
use super::{CapabilityReport, SandboxMode, SpawnSpec};

// Linux syscall numbers (identical on x86_64 and aarch64).
const SYS_LANDLOCK_CREATE_RULESET: c_long = 444;
const SYS_LANDLOCK_ADD_RULE: c_long = 445;
const SYS_LANDLOCK_RESTRICT_SELF: c_long = 446;

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

// Landlock FS access rights (ABI v1+).
const ACCESS_FS_EXECUTE: u64 = 1 << 0;
const ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
const ACCESS_FS_READ_FILE: u64 = 1 << 2;
const ACCESS_FS_READ_DIR: u64 = 1 << 3;
const ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
const ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
const ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
const ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
const ACCESS_FS_MAKE_REG: u64 = 1 << 8;
const ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
const ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
const ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
const ACCESS_FS_MAKE_SYM: u64 = 1 << 12;

const HANDLED_ACCESS_V1: u64 = ACCESS_FS_EXECUTE
    | ACCESS_FS_WRITE_FILE
    | ACCESS_FS_READ_FILE
    | ACCESS_FS_READ_DIR
    | ACCESS_FS_REMOVE_DIR
    | ACCESS_FS_REMOVE_FILE
    | ACCESS_FS_MAKE_CHAR
    | ACCESS_FS_MAKE_DIR
    | ACCESS_FS_MAKE_REG
    | ACCESS_FS_MAKE_SOCK
    | ACCESS_FS_MAKE_FIFO
    | ACCESS_FS_MAKE_BLOCK
    | ACCESS_FS_MAKE_SYM;

const READ_EXEC_DIR_ACCESS: u64 = ACCESS_FS_EXECUTE | ACCESS_FS_READ_FILE | ACCESS_FS_READ_DIR;
const READ_EXEC_FILE_ACCESS: u64 = ACCESS_FS_EXECUTE | ACCESS_FS_READ_FILE;
const RW_FILE_ACCESS: u64 = ACCESS_FS_EXECUTE | ACCESS_FS_READ_FILE | ACCESS_FS_WRITE_FILE;

const PR_SET_NO_NEW_PRIVS: c_int = 38;
const O_PATH: c_int = 0o10000000;
const O_CLOEXEC: c_int = 0o2000000;
const RLIMIT_AS: c_int = 9;
const RLIMIT_NPROC: c_int = 6;

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
}

#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: c_int,
}

#[repr(C)]
struct RLimit {
    rlim_cur: u64,
    rlim_max: u64,
}

extern "C" {
    fn syscall(num: c_long, ...) -> c_long;
    fn prctl(option: c_int, ...) -> c_int;
    fn open(path: *const c_char, flags: c_int, ...) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn setrlimit(resource: c_int, rlim: *const RLimit) -> c_int;
}

pub fn landlock_abi_version() -> Option<c_long> {
    let ver = unsafe {
        syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<LandlockRulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if ver >= 1 {
        Some(ver)
    } else {
        None
    }
}

pub fn probe_capabilities() -> CapabilityReport {
    let abi = landlock_abi_version();
    let ok = abi.is_some();
    let note = match abi {
        Some(v) => format!(
            "Linux Landlock LSM ABI v{v} + PR_SET_NO_NEW_PRIVS + rlimits (low-il = no-write-up outside cwd/tmp, appcontainer = strict read/write allowlist omitting $HOME)"
        ),
        None => "Landlock not supported by this kernel (< 5.13 or disabled); blinding + proxy + rlimits still active.".to_string(),
    };
    CapabilityReport {
        os_name: "linux".to_string(),
        job_objects: true, // setrlimit supported
        low_il: ok,
        appcontainer: ok,
        note,
    }
}

pub fn spawn_and_wait(spec: &SpawnSpec) -> Result<i32> {
    let mode = spec.mode;
    if matches!(mode, SandboxMode::AppContainer | SandboxMode::LowIl)
        && landlock_abi_version().is_none()
    {
        return Err(anyhow!("Linux Landlock is unavailable. No command started. Choose --sandbox job for process limits and proxy routing only."));
    }
    let plan = build_linux_landlock_plan(mode, &spec.cwd, &spec.extra_read_paths);
    let max_mem = spec.max_memory_mb;
    let max_procs = spec.max_processes;

    let mut cmd = Command::new(&spec.program);
    cmd.args(&spec.args)
        .current_dir(&spec.cwd)
        .env_clear()
        .envs(&spec.env);

    if mode != SandboxMode::None {
        unsafe {
            cmd.pre_exec(move || {
                if let Some(mb) = max_mem {
                    let bytes = mb.saturating_mul(1024 * 1024);
                    let rl = RLimit {
                        rlim_cur: bytes,
                        rlim_max: bytes,
                    };
                    if setrlimit(RLIMIT_AS, &rl) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                if let Some(procs) = max_procs {
                    let rl = RLimit {
                        rlim_cur: procs as u64,
                        rlim_max: procs as u64,
                    };
                    if setrlimit(RLIMIT_NPROC, &rl) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }

                // Always drop privilege escalation.
                if prctl(PR_SET_NO_NEW_PRIVS, 1u64, 0u64, 0u64, 0u64) != 0 {
                    return Err(std::io::Error::last_os_error());
                }

                if matches!(mode, SandboxMode::LowIl | SandboxMode::AppContainer) {
                    apply_landlock(&plan)?;
                }
                Ok(())
            });
        }
    }

    let status = cmd
        .status()
        .map_err(|e| anyhow!("failed to spawn '{}': {e}", spec.program))?;
    Ok(status.code().unwrap_or(1))
}

unsafe fn apply_landlock(plan: &super::policy::LinuxLandlockPlan) -> std::io::Result<()> {
    if landlock_abi_version().is_none() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Landlock unavailable, requested sandbox cannot be applied",
        ));
    }

    let attr = LandlockRulesetAttr {
        handled_access_fs: HANDLED_ACCESS_V1,
    };
    let ruleset_fd = syscall(
        SYS_LANDLOCK_CREATE_RULESET,
        &attr as *const _,
        std::mem::size_of::<LandlockRulesetAttr>(),
        0u32,
    ) as i32;
    if ruleset_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }

    for p in &plan.read_exec_paths {
        let access = if p.is_dir() {
            READ_EXEC_DIR_ACCESS
        } else {
            READ_EXEC_FILE_ACCESS
        };
        if let Err(e) = add_path_rule(ruleset_fd, p, access) {
            close(ruleset_fd);
            return Err(e);
        }
    }
    for p in &plan.read_write_paths {
        let access = if p.is_dir() {
            HANDLED_ACCESS_V1
        } else {
            RW_FILE_ACCESS
        };
        if let Err(e) = add_path_rule(ruleset_fd, p, access) {
            close(ruleset_fd);
            return Err(e);
        }
    }

    let rc = syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32);
    close(ruleset_fd);
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

unsafe fn add_path_rule(ruleset_fd: i32, path: &Path, access: u64) -> std::io::Result<()> {
    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return Err(std::io::ErrorKind::InvalidInput.into());
    };
    let fd = open(cpath.as_ptr(), O_PATH | O_CLOEXEC);
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        return if err.kind() == std::io::ErrorKind::NotFound {
            Ok(())
        } else {
            Err(err)
        };
    }
    let rule = LandlockPathBeneathAttr {
        allowed_access: access,
        parent_fd: fd,
    };
    let result = syscall(
        SYS_LANDLOCK_ADD_RULE,
        ruleset_fd,
        LANDLOCK_RULE_PATH_BENEATH,
        &rule as *const _,
        0u32,
    );
    let err = std::io::Error::last_os_error();
    close(fd);
    if result == 0 {
        Ok(())
    } else {
        Err(err)
    }
}
