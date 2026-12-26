use anyhow::{anyhow, Context, Result};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use crate::config::default_veil_home;

const MAX_CACHED_HOSTS: usize = 256;
pub const ROOT_CA_CN: &str = "veil Local Root CA";

/// Shared pure-Rust (`ring`) TLS crypto provider so builds stay single-binary on Windows MSVC
/// without requiring CMake/NASM for aws-lc-rs.
#[allow(deprecated)]
pub fn tls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub fn persistent_ca_dir() -> PathBuf {
    default_veil_home().join("ca")
}

pub fn persistent_ca_cert_path() -> PathBuf {
    persistent_ca_dir().join("veil-root-ca.pem")
}

pub fn persistent_ca_key_path() -> PathBuf {
    persistent_ca_dir().join("veil-root-ca.key")
}

/// Ephemeral or persistent local Root CA used by `veil`'s domain-locked HTTPS proxy.
pub struct VeilCa {
    ca_cert: Certificate,
    ca_key: KeyPair,
    ca_cert_pem: String,
    #[cfg_attr(not(test), allow(dead_code))]
    is_persistent: bool,
    cache: Mutex<HashMap<String, Arc<ServerConfig>>>,
}

impl VeilCa {
    /// Load the persistent user Root CA from `~/.veil/ca/` if it exists; otherwise generate
    /// a fresh ephemeral in-memory Root CA (zero persistence, zero system-store edits).
    pub fn load_persistent_or_ephemeral() -> Result<Self> {
        let cert_path = persistent_ca_cert_path();
        let key_path = persistent_ca_key_path();
        let _tx = crate::storage::lock("ca.lock")?;
        if cert_path.try_exists()? || key_path.try_exists()? {
            return Self::load_persistent(&cert_path, &key_path);
        }
        Self::generate_ephemeral()
    }

    /// Generate a fresh in-memory Root CA (zero persistence, zero system-store edits).
    pub fn generate_ephemeral() -> Result<Self> {
        let (ca_cert, ca_key, ca_cert_pem) = generate_ca_pair("veil Local Ephemeral CA")?;
        Ok(Self {
            ca_cert,
            ca_key,
            ca_cert_pem,
            is_persistent: false,
            cache: Mutex::new(HashMap::new()),
        })
    }

    /// Load or create the persistent user Root CA at `~/.veil/ca/`.
    pub fn load_or_create_persistent() -> Result<(Self, PathBuf)> {
        let cert_path = persistent_ca_cert_path();
        let key_path = persistent_ca_key_path();
        let _tx = crate::storage::lock("ca.lock")?;
        if cert_path.try_exists()? || key_path.try_exists()? {
            let ca = Self::load_persistent(&cert_path, &key_path)?;
            return Ok((ca, cert_path));
        }

        let dir = persistent_ca_dir();
        fs::create_dir_all(&dir)
            .with_context(|| format!("failed to create CA dir {}", dir.display()))?;
        let (ca_cert, ca_key, ca_cert_pem) = generate_ca_pair(ROOT_CA_CN)?;
        let pem = zeroize::Zeroizing::new(ca_key.serialize_pem());
        let protected = crate::sealed::seal("ca-private-key", pem.as_bytes())?;
        crate::storage::replace(&key_path, &protected)?;
        if let Err(e) = crate::storage::replace(&cert_path, ca_cert_pem.as_bytes()) {
            if !cert_path.exists() {
                let _ = fs::remove_file(&key_path);
            }
            return Err(e);
        }
        Ok((
            Self {
                ca_cert,
                ca_key,
                ca_cert_pem,
                is_persistent: true,
                cache: Mutex::new(HashMap::new()),
            },
            cert_path,
        ))
    }

    fn load_persistent(cert: &Path, key: &Path) -> Result<Self> {
        anyhow::ensure!(
            key.is_file() && !key.is_symlink() && cert.is_file() && !cert.is_symlink(),
            "incomplete or unsafe CA files. Resolve before continuing"
        );
        let ca = Self::load_from_files(cert, key)?;
        let old = zeroize::Zeroizing::new(fs::read(key)?);
        if !crate::sealed::encrypted(&old) {
            // Migrate only after validating the public/private pair.
            crate::storage::replace(key, &crate::sealed::seal("ca-private-key", &old)?)?;
        }
        Ok(ca)
    }

    pub fn load_from_files(cert_path: &Path, key_path: &Path) -> Result<Self> {
        let cert_pem = fs::read_to_string(cert_path)
            .with_context(|| format!("failed to read CA cert {}", cert_path.display()))?;
        let stored = zeroize::Zeroizing::new(fs::read(key_path)?);
        let bytes = if crate::sealed::encrypted(&stored) {
            crate::sealed::open("ca-private-key", &stored)?
        } else {
            stored
        };
        let ca_key = KeyPair::from_pem(std::str::from_utf8(&bytes)?)
            .context("failed to parse CA private key PEM")?;
        let der = certificate_der(&cert_pem)?;
        let (_, cert) = x509_parser::parse_x509_certificate(&der)
            .map_err(|_| anyhow!("invalid CA certificate"))?;
        anyhow::ensure!(
            cert.validity().is_valid() && cert.is_ca(),
            "CA is expired, not yet valid or missing CA constraints"
        );
        anyhow::ensure!(
            cert.public_key().raw == ca_key.public_key_der(),
            "CA key does not match saved certificate"
        );
        let params = CertificateParams::from_ca_cert_pem(&cert_pem)
            .context("failed to parse CA certificate PEM")?;
        let ca_cert = params
            .self_signed(&ca_key)
            .context("failed to reconstruct CA certificate from keypair")?;
        Ok(Self {
            ca_cert,
            ca_key,
            ca_cert_pem: cert_pem,
            is_persistent: true,
            cache: Mutex::new(HashMap::new()),
        })
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn is_persistent(&self) -> bool {
        self.is_persistent
    }

    #[allow(dead_code)]
    pub fn cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    pub fn cert_der(&self) -> CertificateDer<'static> {
        CertificateDer::from(self.ca_cert.der().to_vec())
    }

    /// Write a combined CA bundle containing an existing bundle (if provided) plus this CA cert.
    pub fn write_combined_bundle(&self, path: &Path, existing_bundle: Option<&Path>) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut combined = String::new();
        if let Some(existing) = existing_bundle {
            if let Ok(content) = fs::read_to_string(existing) {
                combined.push_str(&content);
                if !combined.ends_with('\n') {
                    combined.push('\n');
                }
            }
        }
        combined.push_str(&self.ca_cert_pem);
        fs::write(path, combined)
            .with_context(|| format!("failed to write CA bundle to {}", path.display()))
    }

    /// Mint (or return cached) TLS `ServerConfig` for a target hostname.
    pub fn server_config_for_host(&self, host: &str) -> Result<Arc<ServerConfig>> {
        let key_name = host.to_ascii_lowercase();
        if let Some(cached) = self.cache.lock().expect("ca cache").get(&key_name) {
            return Ok(Arc::clone(cached));
        }

        let san = if let Ok(ip) = key_name.parse::<IpAddr>() {
            vec![rcgen::SanType::IpAddress(ip)]
        } else {
            vec![rcgen::SanType::DnsName(
                key_name
                    .clone()
                    .try_into()
                    .with_context(|| format!("invalid DNS name for leaf cert: {key_name}"))?,
            )]
        };

        let mut params = CertificateParams::default();
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::minutes(5);
        params.not_after = now + time::Duration::days(30);
        params.subject_alt_names = san;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, key_name.clone());
        params.distinguished_name = dn;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

        let leaf_key = KeyPair::generate().context("failed to generate leaf keypair")?;
        let leaf_cert = params
            .signed_by(&leaf_key, &self.ca_cert, &self.ca_key)
            .context("failed to sign leaf cert")?;

        let cert_chain = vec![
            CertificateDer::from(leaf_cert.der().to_vec()),
            CertificateDer::from(self.ca_cert.der().to_vec()),
        ];
        let priv_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

        let mut cfg = ServerConfig::builder_with_provider(tls_provider())
            .with_safe_default_protocol_versions()
            .context("failed to set TLS protocol versions")?
            .with_no_client_auth()
            .with_single_cert(cert_chain, priv_key)
            .context("failed to build leaf rustls ServerConfig")?;
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let cfg = Arc::new(cfg);

        let mut cache = self.cache.lock().expect("ca cache");
        if cache.len() >= MAX_CACHED_HOSTS {
            cache.clear();
        }
        cache.insert(key_name, Arc::clone(&cfg));
        Ok(cfg)
    }
}

fn generate_ca_pair(cn: &str) -> Result<(Certificate, KeyPair, String)> {
    let mut params = CertificateParams::default();
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::minutes(5);
    params.not_after = now + time::Duration::days(1825);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    dn.push(DnType::OrganizationName, "veil");
    params.distinguished_name = dn;
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];

    let ca_key = KeyPair::generate().context("failed to generate CA keypair")?;
    let ca_cert = params
        .self_signed(&ca_key)
        .context("failed to self-sign CA")?;
    let ca_cert_pem = ca_cert.pem();
    Ok((ca_cert, ca_key, ca_cert_pem))
}

pub fn days_remaining() -> Result<i64> {
    let der = certificate_der(&fs::read_to_string(persistent_ca_cert_path())?)?;
    let (_, cert) =
        x509_parser::parse_x509_certificate(&der).map_err(|_| anyhow!("invalid CA certificate"))?;
    Ok(
        (cert.validity().not_after.timestamp() - (crate::audit::now_ms() / 1000) as i64)
            .div_euclid(86400),
    )
}
fn certificate_der(pem: &str) -> Result<Vec<u8>> {
    let (_, p) = x509_parser::pem::parse_x509_pem(pem.as_bytes())
        .map_err(|_| anyhow!("cannot parse CA PEM"))?;
    Ok(p.contents)
}

#[cfg(any(windows, target_os = "macos"))]
fn thumbprint() -> Result<String> {
    use ring::digest::{digest, SHA1_FOR_LEGACY_USE_ONLY};
    let der = certificate_der(&fs::read_to_string(persistent_ca_cert_path())?)?;
    // The native store APIs identify certificates by this thumbprint.
    Ok(digest(&SHA1_FOR_LEGACY_USE_ONLY, &der)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect())
}

pub fn is_ca_trusted() -> bool {
    #[cfg(any(windows, target_os = "macos"))]
    let Ok(id) = thumbprint() else {
        return false;
    };
    #[cfg(windows)]
    {
        Command::new("certutil")
            .args(["-user", "-verifystore", "Root", &id])
            .output()
            .is_ok_and(|o| o.status.success())
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("/usr/bin/security")
            .args(["find-certificate", "-a", "-Z", "-c", ROOT_CA_CN])
            .output()
            .is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).contains(&id))
            && Command::new("/usr/bin/security")
                .args(["verify-cert", "-c"])
                .arg(persistent_ca_cert_path())
                .output()
                .is_ok_and(|o| o.status.success())
    }
    #[cfg(target_os = "linux")]
    {
        let Ok(cert) = fs::read(persistent_ca_cert_path()) else {
            return false;
        };
        [
            "/usr/local/share/ca-certificates/veil-root-ca.crt",
            "/etc/pki/ca-trust/source/anchors/veil-root-ca.crt",
        ]
        .iter()
        .any(|p| fs::read(p).is_ok_and(|v| v == cert))
            && Command::new("openssl")
                .arg("verify")
                .arg(persistent_ca_cert_path())
                .output()
                .is_ok_and(|o| o.status.success())
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        false
    }
}

/// Install the persistent Root CA into the user trust store so Electron/Chromium GUI apps
/// (Cursor, Windsurf, VS Code, Antigravity) trust `veil`'s proxy with zero TLS errors.
pub fn install_ca_in_trust_store(cert_path: &Path) -> Result<String> {
    #[cfg(windows)]
    {
        let out = Command::new("certutil")
            .args(["-user", "-addstore", "Root"])
            .arg(cert_path)
            .output()
            .context("failed to run certutil")?;
        if !out.status.success() {
            return Err(anyhow!(
                "certutil failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok("Installed into Windows CurrentUser\\Root trust store.".to_string())
    }
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var("HOME").unwrap_or_default();
        let keychain = format!("{home}/Library/Keychains/login.keychain-db");
        let out = Command::new("/usr/bin/security")
            .args(["add-trusted-cert", "-r", "trustRoot", "-k", &keychain])
            .arg(cert_path)
            .output()
            .context("failed to run /usr/bin/security")?;
        if !out.status.success() {
            return Err(anyhow!(
                "security add-trusted-cert failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok("Installed into macOS login keychain (trusted root).".to_string())
    }
    #[cfg(target_os = "linux")]
    {
        let dest = Path::new("/usr/local/share/ca-certificates/veil-root-ca.crt");
        anyhow::ensure!(
            !dest.exists() || fs::read(dest)? == fs::read(cert_path)?,
            "different CA already exists at {}",
            dest.display()
        );
        if fs::copy(cert_path, dest).is_ok() {
            let status = Command::new("update-ca-certificates").status();
            if status.is_ok_and(|s| s.success()) {
                return Ok("Installed into Linux system trust store.".to_string());
            }
        }
        Err(anyhow!(
            "Root privileges are required on Linux. Run:\n  sudo cp {} /usr/local/share/ca-certificates/veil-root-ca.crt && sudo update-ca-certificates",
            cert_path.display()
        ))
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        let _ = cert_path;
        Err(anyhow!(
            "automatic CA trust install not implemented on this OS"
        ))
    }
}

/// Remove `veil Local Root CA` from the user trust store and delete `~/.veil/ca/`.
pub fn uninstall_ca() -> Result<String> {
    let _tx = crate::storage::lock("ca.lock")?;
    anyhow::ensure!(
        crate::control::sessions()?.is_empty()
            && crate::daemon::status().is_none()
            && !crate::gui::any_managed_editor(),
        "close sessions and disable editor integration before removing the CA"
    );
    remove_managed_ca()
}
/// Stage and verify a replacement before removing the previous trust entry.
pub fn renew() -> Result<()> {
    let _tx = crate::storage::lock("ca.lock")?;
    anyhow::ensure!(
        crate::control::sessions()?.is_empty()
            && crate::daemon::status().is_none()
            && !crate::gui::any_managed_editor(),
        "close sessions and disable editor integration before renewing"
    );
    let dir = persistent_ca_dir();
    anyhow::ensure!(
        !dir.is_symlink()
            && persistent_ca_cert_path().is_file()
            && persistent_ca_key_path().is_file(),
        "expected existing CA files. Use veil ca init for a new CA"
    );
    let stage = default_veil_home().join(format!("ca-stage-{:032x}", rand::random::<u128>()));
    fs::create_dir(&stage)?;
    let cert = stage.join("veil-root-ca.pem");
    let key = stage.join("veil-root-ca.key");
    let prepared = (|| -> Result<()> {
        let (_, keypair, pem) = generate_ca_pair(ROOT_CA_CN)?;
        let private = zeroize::Zeroizing::new(keypair.serialize_pem());
        crate::storage::replace(
            &key,
            &crate::sealed::seal("ca-private-key", private.as_bytes())?,
        )?;
        crate::storage::replace(&cert, pem.as_bytes())?;
        VeilCa::load_from_files(&cert, &key)?;
        anyhow::ensure!(
            fs::read_dir(&dir)?.count() == 2,
            "unexpected CA directory contents. Resolve before renewing"
        );
        remove_managed_ca()?;
        Ok(())
    })();
    if let Err(e) = prepared {
        let _ = fs::remove_file(&key);
        let _ = fs::remove_file(&cert);
        let _ = fs::remove_dir(&stage);
        return Err(e);
    }
    fs::rename(&stage, &dir).with_context(|| {
        format!(
            "verified replacement retained in {}. Move it to {}",
            stage.display(),
            dir.display()
        )
    })?;
    Ok(())
}
fn remove_managed_ca() -> Result<String> {
    let cert = persistent_ca_cert_path();
    if !cert.try_exists()? {
        return Ok("No local CA certificate. No files or trust settings changed.".into());
    }
    #[cfg(windows)]
    {
        let id = thumbprint()?;
        let present = Command::new("certutil")
            .args(["-user", "-store", "Root", &id])
            .output()?;
        if present.status.success() {
            let out = Command::new("certutil")
                .args(["-user", "-delstore", "Root", &id])
                .output()?;
            anyhow::ensure!(
                out.status.success() && !is_ca_trusted(),
                "CA removal failed, local files retained"
            );
        } else {
            anyhow::ensure!(
                Command::new("certutil")
                    .args(["-user", "-store", "Root"])
                    .output()?
                    .status
                    .success(),
                "cannot inspect trust store"
            );
        }
    }
    #[cfg(target_os = "macos")]
    {
        let id = thumbprint()?;
        let keychain =
            PathBuf::from(std::env::var("HOME")?).join("Library/Keychains/login.keychain-db");
        let list = Command::new("/usr/bin/security")
            .args(["find-certificate", "-a", "-Z"])
            .arg(&keychain)
            .output()?;
        anyhow::ensure!(list.status.success(), "cannot inspect login keychain");
        if String::from_utf8_lossy(&list.stdout).contains(&id) {
            let out = Command::new("/usr/bin/security")
                .args(["delete-certificate", "-t", "-Z", &id])
                .arg(keychain)
                .output()?;
            anyhow::ensure!(out.status.success(), "cannot remove CA from login keychain");
        }
    }
    #[cfg(target_os = "linux")]
    {
        for (dest, tool) in [
            (
                "/usr/local/share/ca-certificates/veil-root-ca.crt",
                "update-ca-certificates",
            ),
            (
                "/etc/pki/ca-trust/source/anchors/veil-root-ca.crt",
                "update-ca-trust",
            ),
        ] {
            if Path::new(dest).try_exists()? && fs::read(dest)? == fs::read(&cert)? {
                fs::remove_file(dest)?;
                if !Command::new(tool).status().is_ok_and(|s| s.success()) {
                    fs::copy(&cert, dest)?;
                    anyhow::bail!("failed to refresh CA store")
                }
            }
        }
    }
    let key = persistent_ca_key_path();
    if key.try_exists()? {
        fs::remove_file(key)?;
    }
    fs::remove_file(cert)?;
    let _ = fs::remove_dir(persistent_ca_dir());
    Ok("Removed local Veil CA files and matching managed trust entry.".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persistent_ca_saves_and_reloads_cleanly() {
        let dir = std::env::temp_dir().join(format!("veil_ca_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("root.pem");
        let key_path = dir.join("root.key");

        let (ca_cert, ca_key, cert_pem) = generate_ca_pair(ROOT_CA_CN).unwrap();
        fs::write(&cert_path, &cert_pem).unwrap();
        fs::write(&key_path, ca_key.serialize_pem()).unwrap();
        let _ = ca_cert;

        let loaded = VeilCa::load_from_files(&cert_path, &key_path).unwrap();
        assert!(loaded.is_persistent());
        // Verify leaf cert minted by the reloaded CA chains directly to the original saved PEM.
        let leaf_cfg = loaded.server_config_for_host("api.example.com").unwrap();
        assert!(!leaf_cfg.alpn_protocols.is_empty());
        assert_eq!(loaded.cert_pem(), cert_pem);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn persistent_key_is_sealed_and_can_be_reloaded() {
        let (one, _) = VeilCa::load_or_create_persistent().unwrap();
        let stored = fs::read(persistent_ca_key_path()).unwrap();
        assert!(crate::sealed::encrypted(&stored));
        let two = VeilCa::load_persistent_or_ephemeral().unwrap();
        assert_eq!(one.cert_pem(), two.cert_pem());
    }

    #[test]
    fn rejects_mismatched_key_without_overwriting_it() {
        let dir = default_veil_home();
        fs::create_dir_all(&dir).unwrap();
        let cert = dir.join("test.pem");
        let key = dir.join("test.key");
        let (_, _, pem) = generate_ca_pair(ROOT_CA_CN).unwrap();
        let other = KeyPair::generate().unwrap().serialize_pem();
        fs::write(&cert, pem).unwrap();
        fs::write(&key, &other).unwrap();
        assert!(VeilCa::load_from_files(&cert, &key).is_err());
        assert_eq!(fs::read_to_string(key).unwrap(), other);
    }
}
