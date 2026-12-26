//! Versioned, purpose-bound local storage. Never retry a failed decrypt as plaintext.
use anyhow::{ensure, Context, Result};
use zeroize::Zeroizing;

const PREFIX: &[u8] = b"VEIL\0SEALED\x01";
pub fn encrypted(data: &[u8]) -> bool {
    data.starts_with(PREFIX)
}

pub fn seal(label: &str, bytes: &[u8]) -> Result<Vec<u8>> {
    let mut record = PREFIX.to_vec();
    record.extend(platform::transform(label, bytes, true)?);
    // Recovery must work before the caller replaces the source file.
    ensure!(
        open(label, &record)?.as_slice() == bytes,
        "could not verify encrypted storage"
    );
    Ok(record)
}
pub fn open(label: &str, record: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let sealed = record
        .strip_prefix(PREFIX)
        .context("missing or invalid encrypted file header")?;
    let bytes = platform::transform(label, sealed, false)
        .context("could not open encrypted data. Check the account and Veil home")?;
    Ok(Zeroizing::new(bytes))
}
pub fn read_settings(path: &std::path::Path) -> Result<String> {
    let bytes = std::fs::read(path)?;
    if encrypted(&bytes) || path.extension().is_some_and(|ext| ext == "sealed") {
        Ok(
            std::str::from_utf8(&open(&format!("settings:{}", path.display()), &bytes)?)?
                .to_owned(),
        )
    } else {
        Ok(String::from_utf8(bytes)?)
    }
}
pub fn save_settings(path: &std::path::Path, text: &str) -> Result<()> {
    crate::storage::replace(
        path,
        &seal(&format!("settings:{}", path.display()), text.as_bytes())?,
    )
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{
            CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        },
    };
    use zeroize::Zeroize;
    fn blob(bytes: &[u8]) -> Result<CRYPT_INTEGER_BLOB> {
        Ok(CRYPT_INTEGER_BLOB {
            cbData: bytes.len().try_into()?,
            pbData: bytes.as_ptr().cast_mut(),
        })
    }
    pub(super) fn transform(label: &str, bytes: &[u8], encrypt: bool) -> Result<Vec<u8>> {
        let input = blob(bytes)?;
        let entropy = blob(label.as_bytes())?;
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: null_mut(),
        };
        // DPAPI allocates the result with LocalAlloc. Scope is the current
        // Windows user, with user prompts disabled even for background jobs.
        unsafe {
            let ok = if encrypt {
                CryptProtectData(
                    &input,
                    null(),
                    &entropy,
                    null(),
                    null(),
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut output,
                )
            } else {
                CryptUnprotectData(
                    &input,
                    null_mut(),
                    &entropy,
                    null(),
                    null(),
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut output,
                )
            };
            if ok == 0 {
                return Err(std::io::Error::last_os_error())
                    .context("Windows DPAPI operation failed");
            }
            if output.pbData.is_null() {
                ensure!(output.cbData == 0, "invalid DPAPI response");
                return Ok(Vec::new());
            }
            let data = std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
            let copy = data.to_vec();
            data.zeroize();
            LocalFree(output.pbData.cast());
            Ok(copy)
        }
    }
}

#[cfg(unix)]
mod platform {
    use super::*;
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
    use std::{fs, os::unix::fs::MetadataExt};
    fn key(create: bool) -> Result<LessSafeKey> {
        let _tx = crate::storage::lock("keys.lock")?;
        let path = crate::config::default_veil_home().join("local.key");
        ensure!(!path.is_symlink(), "refusing symlink for local key");
        if create && !path.try_exists()? {
            let bytes = Zeroizing::new(rand::random::<[u8; 32]>());
            crate::storage::replace(&path, &bytes[..])?;
        }
        let metadata = fs::metadata(&path)
            .context("missing local.key, restore the original key to recover data")?;
        ensure!(
            metadata.is_file()
                && metadata.mode() & 0o077 == 0
                && metadata.uid() == unsafe { libc::geteuid() },
            "local.key must belong to this user and have mode 0600"
        );
        let material = Zeroizing::new(fs::read(path)?);
        Ok(LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, &material)
                .map_err(|_| anyhow::anyhow!("invalid local.key"))?,
        ))
    }
    pub(super) fn transform(label: &str, bytes: &[u8], encrypt: bool) -> Result<Vec<u8>> {
        let key = key(encrypt)?;
        let aad = Aad::from(label.as_bytes());
        if encrypt {
            let nonce = rand::random::<[u8; 12]>();
            let mut buf = bytes.to_vec();
            key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), aad, &mut buf)
                .map_err(|_| anyhow::anyhow!("cannot seal record"))?;
            Ok([nonce.as_slice(), &buf].concat())
        } else {
            ensure!(bytes.len() >= 28, "truncated protected record");
            let (nonce, body) = bytes.split_at(12);
            let mut data = Zeroizing::new(body.to_vec());
            let plaintext = key
                .open_in_place(
                    Nonce::try_assume_unique_for_key(nonce)
                        .map_err(|_| anyhow::anyhow!("invalid nonce"))?,
                    aad,
                    &mut data,
                )
                .map_err(|_| anyhow::anyhow!("authentication failed"))?;
            Ok(plaintext.to_vec())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn protected_data_is_randomized_and_bound_to_context() {
        let value = b"synthetic backup for tests";
        let mut sealed = seal("fixture", value).unwrap();
        assert_ne!(sealed, seal("fixture", value).unwrap());
        assert!(!sealed.windows(value.len()).any(|p| p == value));
        assert!(open("wrong", &sealed).is_err());
        *sealed.last_mut().unwrap() ^= 1;
        assert!(open("fixture", &sealed).is_err());
        assert!(open("fixture", value).is_err());
    }
}
