use anyhow::{anyhow, Result};

#[cfg(windows)]
mod platform {
    use anyhow::{anyhow, Result};
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use windows_sys::Win32::Security::Credentials::{
        CredDeleteW, CredEnumerateW, CredFree, CredReadW, CredWriteW, CREDENTIALW,
        CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
    };

    const PREFIX: &str = "veil:";

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    fn target_name(key: &str) -> String {
        format!("{PREFIX}{key}")
    }

    pub fn set(key: &str, value: &str) -> Result<()> {
        let target = to_wide(&target_name(key));
        let user = to_wide("veil");
        let mut blob = zeroize::Zeroizing::new(value.as_bytes().to_vec());

        let cred = CREDENTIALW {
            Flags: 0,
            Type: CRED_TYPE_GENERIC,
            TargetName: target.as_ptr() as *mut u16,
            Comment: ptr::null_mut(),
            LastWritten: unsafe { std::mem::zeroed() },
            CredentialBlobSize: blob.len() as u32,
            CredentialBlob: blob.as_mut_ptr(),
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            AttributeCount: 0,
            Attributes: ptr::null_mut(),
            TargetAlias: ptr::null_mut(),
            UserName: user.as_ptr() as *mut u16,
        };

        let ok = unsafe { CredWriteW(&cred, 0) };
        if ok == 0 {
            return Err(anyhow!(
                "Windows Credential Manager CredWriteW failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    pub fn get(key: &str) -> Result<Option<String>> {
        let target = to_wide(&target_name(key));
        let mut cred_ptr: *mut CREDENTIALW = ptr::null_mut();
        let ok = unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred_ptr) };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            // ERROR_NOT_FOUND = 1168
            if err.raw_os_error() == Some(1168) {
                return Ok(None);
            }
            return Err(anyhow!("CredReadW failed: {err}"));
        }
        let val = unsafe {
            let cred = &*cred_ptr;
            let bytes =
                std::slice::from_raw_parts(cred.CredentialBlob, cred.CredentialBlobSize as usize);
            let s = String::from_utf8_lossy(bytes).into_owned();
            CredFree(cred_ptr as *const _);
            s
        };
        Ok(Some(val))
    }

    pub fn delete(key: &str) -> Result<bool> {
        let target = to_wide(&target_name(key));
        let ok = unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(1168) {
                return Ok(false);
            }
            return Err(anyhow!("CredDeleteW failed: {err}"));
        }
        Ok(true)
    }

    pub fn list() -> Result<Vec<String>> {
        let filter = to_wide(&format!("{PREFIX}*"));
        let mut count: u32 = 0;
        let mut creds_ptr: *mut *mut CREDENTIALW = ptr::null_mut();
        let ok = unsafe { CredEnumerateW(filter.as_ptr(), 0, &mut count, &mut creds_ptr) };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(1168) {
                return Ok(Vec::new());
            }
            return Err(anyhow!("CredEnumerateW failed: {err}"));
        }
        let mut names = Vec::with_capacity(count as usize);
        unsafe {
            let slice = std::slice::from_raw_parts(creds_ptr, count as usize);
            for &ptr in slice {
                if ptr.is_null() {
                    continue;
                }
                let mut len = 0usize;
                let t = (*ptr).TargetName;
                while *t.add(len) != 0 {
                    len += 1;
                }
                let wide = std::slice::from_raw_parts(t, len);
                let full = String::from_utf16_lossy(wide);
                if let Some(stripped) = full.strip_prefix(PREFIX) {
                    names.push(stripped.to_string());
                }
            }
            CredFree(creds_ptr as *const _);
        }
        names.sort();
        Ok(names)
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use anyhow::{anyhow, Result};
    use std::io::Write;
    use std::process::{Command, Stdio};

    const SERVICE: &str = "veil";

    pub fn set(key: &str, value: &str) -> Result<()> {
        // Use `security -i` so the secret value is passed over stdin, never in argv/ps.
        anyhow::ensure!(
            !value.contains(['\n', '\r']),
            "multiline credentials unsupported by this Keychain adapter"
        );
        let escaped_val = value.replace('\\', "\\\\").replace('"', "\\\"");
        let cmd_line =
            format!("add-generic-password -U -s \"{SERVICE}\" -a \"{key}\" -w \"{escaped_val}\"\n");
        let mut child = Command::new("/usr/bin/security")
            .arg("-i")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| anyhow!("failed to invoke /usr/bin/security: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(cmd_line.as_bytes())?;
        }
        let out = child.wait_with_output()?;
        if !out.status.success() {
            return Err(anyhow!("macOS Keychain storage failed ({})", out.status));
        }
        Ok(())
    }

    pub fn get(key: &str) -> Result<Option<String>> {
        let out = Command::new("/usr/bin/security")
            .args(["find-generic-password", "-s", SERVICE, "-a", key, "-w"])
            .output()
            .map_err(|e| anyhow!("failed to invoke /usr/bin/security: {e}"))?;
        if !out.status.success() {
            // Exit status 44 = errSecItemNotFound
            if out.status.code() == Some(44) {
                return Ok(None);
            }
            return Err(anyhow!("macOS Keychain lookup failed ({})", out.status));
        }
        let s = String::from_utf8_lossy(&out.stdout)
            .trim_end_matches(&['\r', '\n'][..])
            .to_string();
        Ok(Some(s))
    }

    pub fn delete(key: &str) -> Result<bool> {
        let out = Command::new("/usr/bin/security")
            .args(["delete-generic-password", "-s", SERVICE, "-a", key])
            .output()
            .map_err(|e| anyhow!("failed to invoke /usr/bin/security: {e}"))?;
        if !out.status.success() {
            if out.status.code() == Some(44) {
                return Ok(false);
            }
            return Err(anyhow!(
                "macOS Keychain delete-generic-password failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(true)
    }

    pub fn list() -> Result<Vec<String>> {
        let out = Command::new("/usr/bin/security")
            .arg("dump-keychain")
            .output()
            .map_err(|e| anyhow!("failed to invoke /usr/bin/security: {e}"))?;
        if !out.status.success() {
            return Err(anyhow!("macOS Keychain listing failed ({})", out.status));
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let mut keys = Vec::new();
        let mut in_veil_entry = false;
        let mut current_acct: Option<String> = None;

        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("keychain:") || trimmed.starts_with("class:") {
                if in_veil_entry {
                    if let Some(a) = current_acct.take() {
                        if !keys.contains(&a) {
                            keys.push(a);
                        }
                    }
                }
                in_veil_entry = false;
                current_acct = None;
            } else if trimmed.contains("\"svce\"<blob>=\"veil\"") {
                in_veil_entry = true;
            } else if let Some(rest) = trimmed.strip_prefix("\"acct\"<blob>=\"") {
                if let Some(acct) = rest.strip_suffix('"') {
                    current_acct = Some(acct.to_string());
                }
            }
        }
        if in_veil_entry {
            if let Some(a) = current_acct {
                if !keys.contains(&a) {
                    keys.push(a);
                }
            }
        }
        keys.sort();
        Ok(keys)
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use anyhow::{anyhow, Result};
    use std::io::Write;
    use std::process::{Command, Stdio};

    const SERVICE: &str = "veil";

    pub fn set(key: &str, value: &str) -> Result<()> {
        let label = format!("veil:{key}");
        let mut child = Command::new("secret-tool")
            .args(["store", "--label", &label, "service", SERVICE, "key", key])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| anyhow!("failed to invoke secret-tool (install libsecret-tools): {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(value.as_bytes())?;
        }
        let out = child.wait_with_output()?;
        if !out.status.success() {
            return Err(anyhow!(
                "secret-tool store failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(())
    }

    pub fn get(key: &str) -> Result<Option<String>> {
        let out = Command::new("secret-tool")
            .args(["lookup", "service", SERVICE, "key", key])
            .output();
        let out = out.map_err(|e| anyhow!("cannot run secret-tool: {e}"))?;
        if !out.status.success() && !out.stderr.is_empty() {
            return Err(anyhow!("Secret Service lookup failed ({})", out.status));
        }
        if !out.status.success() || out.stdout.is_empty() {
            return Ok(None);
        }
        let s = String::from_utf8_lossy(&out.stdout)
            .trim_end_matches(&['\r', '\n'][..])
            .to_string();
        Ok(Some(s))
    }

    pub fn delete(key: &str) -> Result<bool> {
        let out = Command::new("secret-tool")
            .args(["clear", "service", SERVICE, "key", key])
            .output()
            .map_err(|e| anyhow!("failed to invoke secret-tool: {e}"))?;
        Ok(out.status.success())
    }

    pub fn list() -> Result<Vec<String>> {
        let out = Command::new("secret-tool")
            .args(["search", "--all", "service", SERVICE])
            .output();
        let out = out.map_err(|e| anyhow!("credential service unavailable: {e}"))?;
        if !out.status.success() && !out.stderr.is_empty() {
            return Err(anyhow!("credential service failed ({})", out.status));
        }
        let text = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let mut keys = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("attribute.key = ") {
                let k = rest.trim().to_string();
                if !k.is_empty() && !keys.contains(&k) {
                    keys.push(k);
                }
            }
        }
        keys.sort();
        Ok(keys)
    }
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
mod platform {
    use anyhow::{anyhow, Result};

    pub fn set(_key: &str, _value: &str) -> Result<()> {
        Err(anyhow!("OS credential vault not implemented on this OS"))
    }

    pub fn get(_key: &str) -> Result<Option<String>> {
        Ok(None)
    }

    pub fn delete(_key: &str) -> Result<bool> {
        Err(anyhow!("OS credential vault not implemented on this OS"))
    }

    pub fn list() -> Result<Vec<String>> {
        Ok(Vec::new())
    }
}

pub fn set(key: &str, value: &str) -> Result<()> {
    validate_key(key)?;
    platform::set(key, value)
}

pub fn get(key: &str) -> Result<Option<String>> {
    validate_key(key)?;
    platform::get(key)
}

pub fn delete(key: &str) -> Result<bool> {
    validate_key(key)?;
    platform::delete(key)
}

pub fn list() -> Result<Vec<String>> {
    platform::list()
}

fn validate_key(key: &str) -> Result<()> {
    if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(anyhow!(
            "invalid secret key '{key}': use ASCII letters, digits, and underscores"
        ));
    }
    Ok(())
}
