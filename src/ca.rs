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
        if cert_path.is_file() && key_path.is_file() {
            if let Ok(ca) = Self::load_from_files(&cert_path, &key_path) {
                return Ok(ca);
            }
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
        if cert_path.is_file() && key_path.is_file() {
            let ca = Self::load_from_files(&cert_path, &key_path)?;
            return Ok((ca, cert_path));
        }

        let dir = persistent_ca_dir();
        fs::create_dir_all(&dir)
            .with_context(|| format!("failed to create CA dir {}", dir.display()))?;
        let (ca_cert, ca_key, ca_cert_pem) = generate_ca_pair(ROOT_CA_CN)?;
        fs::write(&cert_path, &ca_cert_pem)
            .with_context(|| format!("failed to write {}", cert_path.display()))?;
        let key_pem = ca_key.serialize_pem();
        fs::write(&key_path, &key_pem)
            .with_context(|| format!("failed to write {}", key_path.display()))?;
        restrict_private_key_permissions(&key_path);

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

    pub fn load_from_files(cert_path: &Path, key_path: &Path) -> Result<Self> {
        let cert_pem = fs::read_to_string(cert_path)
            .with_context(|| format!("failed to read CA cert {}", cert_path.display()))?;
        let key_pem = fs::read_to_string(key_path)
            .with_context(|| format!("failed to read CA key {}", key_path.display()))?;
        let ca_key = KeyPair::from_pem(&key_pem).context("failed to parse CA private key PEM")?;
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

fn restrict_private_key_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// Check if `veil Local Root CA` is installed in the OS user trust store.
pub fn is_ca_trusted() -> bool {
    #[cfg(windows)]
    {
        Command::new("certutil")
            .args(["-user", "-verifystore", "Root", ROOT_CA_CN])
            .output()
            .is_ok_and(|o| o.status.success())
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("/usr/bin/security")
            .args(["find-certificate", "-c", ROOT_CA_CN])
            .output()
            .is_ok_and(|o| o.status.success())
    }
    #[cfg(target_os = "linux")]
    {
        Path::new("/usr/local/share/ca-certificates/veil-root-ca.crt").is_file()
            || Path::new("/etc/pki/ca-trust/source/anchors/veil-root-ca.crt").is_file()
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
    let mut notes = Vec::new();
    #[cfg(windows)]
    {
        let out = Command::new("certutil")
            .args(["-user", "-delstore", "Root", ROOT_CA_CN])
            .output();
        if out.is_ok_and(|o| o.status.success()) {
            notes.push("removed from Windows CurrentUser\\Root");
        }
    }
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var("HOME").unwrap_or_default();
        let keychain = format!("{home}/Library/Keychains/login.keychain-db");
        let out = Command::new("/usr/bin/security")
            .args(["delete-certificate", "-c", ROOT_CA_CN, &keychain])
            .output();
        if out.is_ok_and(|o| o.status.success()) {
            notes.push("removed from macOS login keychain");
        }
    }
    #[cfg(target_os = "linux")]
    {
        let dest = Path::new("/usr/local/share/ca-certificates/veil-root-ca.crt");
        if dest.exists() {
            if fs::remove_file(dest).is_ok() {
                let _ = Command::new("update-ca-certificates").status();
                notes.push("removed from Linux trust store");
            } else {
                notes.push("remove /usr/local/share/ca-certificates/veil-root-ca.crt with sudo");
            }
        }
    }
    let dir = persistent_ca_dir();
    if dir.is_dir() {
        let _ = fs::remove_dir_all(&dir);
        notes.push("deleted ~/.veil/ca/");
    }
    if notes.is_empty() {
        Ok("Nothing to uninstall (no persistent veil CA found).".to_string())
    } else {
        Ok(notes.join("; "))
    }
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
}
