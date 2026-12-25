use anyhow::{Context, Result};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};

const MAX_CACHED_HOSTS: usize = 256;

/// Shared pure-Rust (`ring`) TLS crypto provider so builds stay single-binary on Windows MSVC
/// without requiring CMake/NASM for aws-lc-rs.
#[allow(deprecated)]
pub fn tls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Ephemeral or persistent local Root CA used by `veil`'s domain-locked HTTPS proxy.
pub struct VeilCa {
    ca_cert: Certificate,
    ca_key: KeyPair,
    ca_cert_pem: String,
    cache: Mutex<HashMap<String, Arc<ServerConfig>>>,
}

impl VeilCa {
    /// Generate a fresh in-memory Root CA (zero persistence, zero system-store edits).
    pub fn generate_ephemeral() -> Result<Self> {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "veil Local Ephemeral CA");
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
            .context("failed to self-sign ephemeral CA")?;
        let ca_cert_pem = ca_cert.pem();

        Ok(Self {
            ca_cert,
            ca_key,
            ca_cert_pem,
            cache: Mutex::new(HashMap::new()),
        })
    }

    #[allow(dead_code)]
    pub fn cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    pub fn cert_der(&self) -> CertificateDer<'static> {
        CertificateDer::from(self.ca_cert.der().to_vec())
    }

    /// Write this CA cert (optionally bundled with system roots or standalone) to `path`.
    #[allow(dead_code)]
    pub fn write_pem(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, &self.ca_cert_pem)
            .with_context(|| format!("failed to write CA cert to {}", path.display()))
    }

    /// Write a combined CA bundle containing Mozilla/webpki roots (if provided via PEM or system)
    /// plus this session CA, so clients like `curl`, `python`/`requests`, and `git` trust both
    /// real public sites and `veil`-intercepted hosts seamlessly.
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
