use anyhow::{anyhow, Result};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;
use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_ALREADY_EXISTS, HANDLE, INVALID_HANDLE_VALUE, S_OK, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSidToSidW, GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW,
    EXPLICIT_ACCESS_W, GRANT_ACCESS, NO_MULTIPLE_TRUSTEE, REVOKE_ACCESS, SE_FILE_OBJECT,
    TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    DuplicateTokenEx, FreeSid, GetLengthSid, SecurityImpersonation, SetTokenInformation,
    TokenIntegrityLevel, ACL, DACL_SECURITY_INFORMATION, SECURITY_CAPABILITIES,
    TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_MANDATORY_LABEL,
    TOKEN_QUERY,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, CreateProcessW, DeleteProcThreadAttributeList, GetCurrentProcess,
    GetExitCodeProcess, InitializeProcThreadAttributeList, OpenProcessToken, ResumeThread,
    UpdateProcThreadAttribute, WaitForSingleObject, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT,
    EXTENDED_STARTUPINFO_PRESENT, INFINITE, PROCESS_INFORMATION,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, STARTUPINFOEXW, STARTUPINFOW,
};

use super::{quote_windows_arg, CapabilityReport, SandboxMode, SpawnSpec};

const SE_GROUP_INTEGRITY: u32 = 0x0000_0020;
const APPCONTAINER_NAME: &str = "veil.sandbox.v1";
const APPCONTAINER_DISPLAY: &str = "veil AI Agent Sandbox";
const APPCONTAINER_DESC: &str = "Isolated AppContainer sandbox managed by veil";
const FILE_ALL_GENERIC: u32 = 0x1000_0000 | 0x2000_0000 | 0x4000_0000 | 0x8000_0000;
const CONTAINER_INHERIT_ACE: u32 = 0x2;
const OBJECT_INHERIT_ACE: u32 = 0x1;

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

pub fn probe_capabilities() -> CapabilityReport {
    let job_ok = unsafe {
        let h = CreateJobObjectW(ptr::null(), ptr::null());
        if !h.is_null() {
            CloseHandle(h);
            true
        } else {
            false
        }
    };

    let ac_ok = unsafe {
        let name = to_wide(APPCONTAINER_NAME);
        let mut sid = ptr::null_mut();
        let hr = DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &mut sid);
        if hr == S_OK && !sid.is_null() {
            FreeSid(sid);
            true
        } else {
            false
        }
    };

    let low_il_ok = unsafe {
        let mut tok: HANDLE = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &mut tok) != 0 {
            CloseHandle(tok);
            true
        } else {
            false
        }
    };

    CapabilityReport {
        os_name: "windows".to_string(),
        job_objects: job_ok,
        low_il: low_il_ok,
        appcontainer: ac_ok,
        note: "job = kill-on-close + resource caps | low-il = kernel no-write-up | appcontainer = restricted token with workspace access".to_string(),
    }
}

pub fn spawn_and_wait(spec: &SpawnSpec) -> Result<i32> {
    if spec.mode == SandboxMode::None {
        return spawn_plain(spec);
    }

    let job = create_job_object(spec.max_memory_mb, spec.max_processes)?;

    match spec.mode {
        SandboxMode::Job => spawn_in_job(spec, &job),
        SandboxMode::LowIl => spawn_low_il(spec, &job),
        SandboxMode::AppContainer => spawn_appcontainer(spec, &job),
        SandboxMode::None => unreachable!(),
    }
}

fn spawn_plain(spec: &SpawnSpec) -> Result<i32> {
    let mut cmd = std::process::Command::new(&spec.program);
    cmd.args(&spec.args)
        .current_dir(&spec.cwd)
        .env_clear()
        .envs(&spec.env);
    let status = cmd
        .status()
        .map_err(|e| anyhow!("failed to spawn '{}': {e}", spec.program))?;
    Ok(status.code().unwrap_or(1))
}

fn create_job_object(
    max_memory_mb: Option<u64>,
    max_processes: Option<u32>,
) -> Result<OwnedHandle> {
    let h = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    if h.is_null() {
        return Err(anyhow!(
            "CreateJobObjectW failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    let mut flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if let Some(mb) = max_memory_mb {
        flags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
        info.JobMemoryLimit = (mb as usize).saturating_mul(1024 * 1024);
    }
    if let Some(procs) = max_processes {
        flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        info.BasicLimitInformation.ActiveProcessLimit = procs;
    }
    info.BasicLimitInformation.LimitFlags = flags;

    let ok = unsafe {
        SetInformationJobObject(
            h,
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const _,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if ok == 0 {
        unsafe { CloseHandle(h) };
        return Err(anyhow!(
            "SetInformationJobObject failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(OwnedHandle(h))
}

fn start_in_job(job: &OwnedHandle, pi: &PROCESS_INFORMATION) -> Result<()> {
    unsafe {
        if AssignProcessToJobObject(job.0, pi.hProcess) == 0 || ResumeThread(pi.hThread) == u32::MAX
        {
            let err = std::io::Error::last_os_error();
            windows_sys::Win32::System::Threading::TerminateProcess(pi.hProcess, 1);
            return Err(anyhow!(
                "failed to attach or resume sandboxed process: {err}"
            ));
        }
    }
    Ok(())
}

fn spawn_in_job(spec: &SpawnSpec, job: &OwnedHandle) -> Result<i32> {
    let mut cmdline = build_cmdline(&spec.program, &spec.args);
    let env_block = build_env_block(&spec.env);
    let cwd = to_wide(&spec.cwd.to_string_lossy());
    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    let ok = unsafe {
        CreateProcessW(
            ptr::null(),
            cmdline.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            1, // inherit stdio handles
            CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED,
            env_block.as_ptr() as *const _,
            cwd.as_ptr(),
            &si,
            &mut pi,
        )
    };
    if ok == 0 {
        return Err(anyhow!(
            "CreateProcessW failed for '{}': {}",
            spec.program,
            std::io::Error::last_os_error()
        ));
    }

    let _proc_h = OwnedHandle(pi.hProcess);
    let _thr_h = OwnedHandle(pi.hThread);
    start_in_job(job, &pi)?;
    wait_for_exit(pi.hProcess)
}

fn spawn_low_il(spec: &SpawnSpec, job: &OwnedHandle) -> Result<i32> {
    let mut cur_token: HANDLE = ptr::null_mut();
    let ok = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE | TOKEN_ADJUST_DEFAULT | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY,
            &mut cur_token,
        )
    };
    if ok == 0 {
        return Err(anyhow!(
            "OpenProcessToken failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let _cur = OwnedHandle(cur_token);

    let mut dup_token: HANDLE = ptr::null_mut();
    let ok = unsafe {
        DuplicateTokenEx(
            cur_token,
            TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT,
            ptr::null(),
            SecurityImpersonation,
            1, // TokenPrimary
            &mut dup_token,
        )
    };
    if ok == 0 {
        return Err(anyhow!(
            "DuplicateTokenEx failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let _dup = OwnedHandle(dup_token);

    // S-1-16-4096 = Low Mandatory Integrity Level.
    let mut sid_ptr = ptr::null_mut();
    let sid_str = to_wide("S-1-16-4096");
    if unsafe { ConvertStringSidToSidW(sid_str.as_ptr(), &mut sid_ptr) } == 0 {
        return Err(anyhow!(
            "ConvertStringSidToSidW failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    let mut tml: TOKEN_MANDATORY_LABEL = unsafe { std::mem::zeroed() };
    tml.Label.Attributes = SE_GROUP_INTEGRITY;
    tml.Label.Sid = sid_ptr;

    let sid_len = unsafe { GetLengthSid(sid_ptr) };
    let size = std::mem::size_of::<TOKEN_MANDATORY_LABEL>() as u32 + sid_len;
    let set_ok = unsafe {
        SetTokenInformation(
            dup_token,
            TokenIntegrityLevel,
            &tml as *const _ as *const _,
            size,
        )
    };
    unsafe { LocalFree(sid_ptr as _) };
    if set_ok == 0 {
        return Err(anyhow!(
            "SetTokenInformation(TokenIntegrityLevel) failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    let mut cmdline = build_cmdline(&spec.program, &spec.args);
    let env_block = build_env_block(&spec.env);
    let cwd = to_wide(&spec.cwd.to_string_lossy());
    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    let ok = unsafe {
        CreateProcessAsUserW(
            dup_token,
            ptr::null(),
            cmdline.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            1,
            CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED,
            env_block.as_ptr() as *const _,
            cwd.as_ptr(),
            &si,
            &mut pi,
        )
    };
    if ok == 0 {
        return Err(anyhow!(
            "CreateProcessAsUserW (low-il) failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    let _proc_h = OwnedHandle(pi.hProcess);
    let _thr_h = OwnedHandle(pi.hThread);
    start_in_job(job, &pi)?;
    wait_for_exit(pi.hProcess)
}

fn spawn_appcontainer(spec: &SpawnSpec, job: &OwnedHandle) -> Result<i32> {
    let ac_sid = ensure_appcontainer_sid()?;

    // Temporarily grant the AppContainer SID access ONLY to the working directory,
    // and revoke it automatically when this scope exits.
    let acl_guard = grant_workspace_access(&spec.cwd, ac_sid.0, FILE_ALL_GENERIC);
    anyhow::ensure!(
        acl_guard.applied,
        "failed to grant AppContainer workspace access"
    );
    let mut extra = Vec::new();
    for path in &spec.extra_read_paths {
        let guard = grant_workspace_access(path, ac_sid.0, 0x8000_0000);
        anyhow::ensure!(guard.applied, "failed to grant session certificate access");
        extra.push(guard);
    }

    let mut attr_size: usize = 0;
    unsafe {
        InitializeProcThreadAttributeList(ptr::null_mut(), 1, 0, &mut attr_size);
    }
    let mut attr_buf = vec![0u8; attr_size];
    let attr_list = attr_buf.as_mut_ptr() as *mut _;
    if unsafe { InitializeProcThreadAttributeList(attr_list, 1, 0, &mut attr_size) } == 0 {
        return Err(anyhow!(
            "InitializeProcThreadAttributeList failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    let mut sec_caps: SECURITY_CAPABILITIES = unsafe { std::mem::zeroed() };
    sec_caps.AppContainerSid = ac_sid.0;
    sec_caps.Capabilities = ptr::null_mut();
    sec_caps.CapabilityCount = 0;

    let upd_ok = unsafe {
        UpdateProcThreadAttribute(
            attr_list,
            0,
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
            &mut sec_caps as *mut _ as *mut _,
            std::mem::size_of::<SECURITY_CAPABILITIES>(),
            ptr::null_mut(),
            ptr::null(),
        )
    };
    if upd_ok == 0 {
        unsafe { DeleteProcThreadAttributeList(attr_list) };
        return Err(anyhow!(
            "UpdateProcThreadAttribute(SECURITY_CAPABILITIES) failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    let mut cmdline = build_cmdline(&spec.program, &spec.args);
    let env_block = build_env_block(&spec.env);
    let cwd = to_wide(&spec.cwd.to_string_lossy());
    let mut si_ex: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    si_ex.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    si_ex.lpAttributeList = attr_list;
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    let ok = unsafe {
        CreateProcessW(
            ptr::null(),
            cmdline.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED,
            env_block.as_ptr() as *const _,
            cwd.as_ptr(),
            &si_ex.StartupInfo,
            &mut pi,
        )
    };
    unsafe { DeleteProcThreadAttributeList(attr_list) };
    if ok == 0 {
        return Err(anyhow!(
            "CreateProcessW (appcontainer) failed for '{}': {}",
            spec.program,
            std::io::Error::last_os_error()
        ));
    }

    let _proc_h = OwnedHandle(pi.hProcess);
    let _thr_h = OwnedHandle(pi.hThread);
    start_in_job(job, &pi)?;
    wait_for_exit(pi.hProcess)
}

struct OwnedSid(*mut std::ffi::c_void);

impl Drop for OwnedSid {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { FreeSid(self.0) };
        }
    }
}

fn ensure_appcontainer_sid() -> Result<OwnedSid> {
    let name = to_wide(APPCONTAINER_NAME);
    let display = to_wide(APPCONTAINER_DISPLAY);
    let desc = to_wide(APPCONTAINER_DESC);
    let mut sid = ptr::null_mut();

    let hr = unsafe {
        CreateAppContainerProfile(
            name.as_ptr(),
            display.as_ptr(),
            desc.as_ptr(),
            ptr::null(),
            0,
            &mut sid,
        )
    };
    // HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS) = 0x800700B7
    const HR_ALREADY_EXISTS: i32 = 0x8007_0000u32 as i32 | ERROR_ALREADY_EXISTS as i32;
    if hr == HR_ALREADY_EXISTS || (hr != S_OK && sid.is_null()) {
        let hr2 = unsafe { DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &mut sid) };
        if hr2 != S_OK || sid.is_null() {
            return Err(anyhow!(
                "failed to create or derive AppContainer SID (hr=0x{hr:08x}, hr2=0x{hr2:08x})"
            ));
        }
    }
    Ok(OwnedSid(sid))
}

struct AclGuard {
    path_wide: Vec<u16>,
    sid: *mut std::ffi::c_void,
    applied: bool,
}

impl Drop for AclGuard {
    fn drop(&mut self) {
        if !self.applied {
            return;
        }
        unsafe {
            let mut old_dacl: *mut ACL = ptr::null_mut();
            let mut sd: *mut std::ffi::c_void = ptr::null_mut();
            if GetNamedSecurityInfoW(
                self.path_wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut old_dacl,
                ptr::null_mut(),
                &mut sd,
            ) != 0
            {
                return;
            }
            let mut ea: EXPLICIT_ACCESS_W = std::mem::zeroed();
            ea.grfAccessPermissions = FILE_ALL_GENERIC;
            ea.grfAccessMode = REVOKE_ACCESS;
            ea.grfInheritance = CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE;
            ea.Trustee = TRUSTEE_W {
                pMultipleTrustee: ptr::null_mut(),
                MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_UNKNOWN,
                ptstrName: self.sid as *mut u16,
            };
            let mut new_acl: *mut ACL = ptr::null_mut();
            if SetEntriesInAclW(1, &ea, old_dacl, &mut new_acl) == 0 && !new_acl.is_null() {
                let _ = SetNamedSecurityInfoW(
                    self.path_wide.as_ptr() as *mut u16,
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    new_acl,
                    ptr::null(),
                );
                LocalFree(new_acl as _);
            }
            if !sd.is_null() {
                LocalFree(sd as _);
            }
        }
    }
}

fn grant_workspace_access(path: &Path, sid: *mut std::ffi::c_void, rights: u32) -> AclGuard {
    let path_wide = to_wide(&path.to_string_lossy());
    let mut applied = false;
    unsafe {
        let mut old_dacl: *mut ACL = ptr::null_mut();
        let mut sd: *mut std::ffi::c_void = ptr::null_mut();
        if GetNamedSecurityInfoW(
            path_wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut old_dacl,
            ptr::null_mut(),
            &mut sd,
        ) == 0
        {
            let mut ea: EXPLICIT_ACCESS_W = std::mem::zeroed();
            ea.grfAccessPermissions = rights;
            ea.grfAccessMode = GRANT_ACCESS;
            ea.grfInheritance = CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE;
            ea.Trustee = TRUSTEE_W {
                pMultipleTrustee: ptr::null_mut(),
                MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_UNKNOWN,
                ptstrName: sid as *mut u16,
            };
            let mut new_acl: *mut ACL = ptr::null_mut();
            if SetEntriesInAclW(1, &ea, old_dacl, &mut new_acl) == 0 && !new_acl.is_null() {
                if SetNamedSecurityInfoW(
                    path_wide.as_ptr() as *mut u16,
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    new_acl,
                    ptr::null(),
                ) == 0
                {
                    applied = true;
                }
                LocalFree(new_acl as _);
            }
            if !sd.is_null() {
                LocalFree(sd as _);
            }
        }
    }
    AclGuard {
        path_wide,
        sid,
        applied,
    }
}

fn wait_for_exit(process: HANDLE) -> Result<i32> {
    let w = unsafe { WaitForSingleObject(process, INFINITE) };
    if w != WAIT_OBJECT_0 {
        return Err(anyhow!(
            "WaitForSingleObject failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut code: u32 = 1;
    if unsafe { GetExitCodeProcess(process, &mut code) } == 0 {
        return Err(anyhow!(
            "GetExitCodeProcess failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(code as i32)
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn build_cmdline(program: &str, args: &[String]) -> Vec<u16> {
    let mut parts = Vec::with_capacity(1 + args.len());
    parts.push(quote_windows_arg(program));
    for a in args {
        parts.push(quote_windows_arg(a));
    }
    to_wide(&parts.join(" "))
}

fn build_env_block(env: &BTreeMap<String, String>) -> Vec<u16> {
    let mut block = Vec::new();
    let mut vars = env.iter().collect::<Vec<_>>();
    vars.sort_by_cached_key(|(k, _)| k.to_uppercase());
    for (k, v) in vars {
        let entry = format!("{k}={v}");
        block.extend(OsStr::new(&entry).encode_wide());
        block.push(0);
    }
    block.push(0);
    block
}
