//! X.509 PKI primitives used by the certificate manager.
//!
//! The implementation is ported from FOIMS `foims-x509-management` and
//! adapted to OpenVPN-UI's configurable PKI layout (`<ov_config_path>/pki`).
//! It is a pure library: no EasyRSA shell scripts are involved.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, Utc};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
    IsCa, Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose, RevocationReason, RevokedCertParams,
    SanType, SerialNumber, CertificateRevocationListParams,
};
use serde::Serialize;
use ::time::{Duration, OffsetDateTime};
use x509_parser::certificate::X509Certificate;

/// Certificate usage in OpenVPN-UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LeafPurpose {
    Server,
    Client,
    Admin,
}

impl LeafPurpose {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "server" => Some(Self::Server),
            "client" => Some(Self::Client),
            "admin" | "ui" => Some(Self::Admin),
            _ => None,
        }
    }

    fn eku(self) -> ExtendedKeyUsagePurpose {
        match self {
            Self::Server | Self::Admin => ExtendedKeyUsagePurpose::ServerAuth,
            Self::Client => ExtendedKeyUsagePurpose::ClientAuth,
        }
    }
}

/// Parsed certificate metadata.
#[derive(Debug, Clone, Default, Serialize)]
pub struct CertMeta {
    pub subject_cn: Option<String>,
    pub issuer_cn: Option<String>,
    pub not_before: Option<DateTime<Utc>>,
    pub not_after: Option<DateTime<Utc>>,
    pub serial: String,
    pub is_ca: bool,
}

/// Paths of the OpenVPN PKI under `<ov_config_path>/pki`.
#[derive(Debug, Clone)]
pub struct PkiPaths {
    pub root: PathBuf,
}

impl PkiPaths {
    pub fn new(ov_config_path: &str) -> Self {
        Self {
            root: PathBuf::from(ov_config_path).join("pki"),
        }
    }

    pub fn ca_cert(&self) -> PathBuf {
        self.root.join("ca.crt")
    }

    pub fn ca_key(&self) -> PathBuf {
        self.root.join("private").join("ca.key")
    }

    pub fn issued_dir(&self) -> PathBuf {
        self.root.join("issued")
    }

    pub fn private_dir(&self) -> PathBuf {
        self.root.join("private")
    }

    pub fn index(&self) -> PathBuf {
        self.root.join("index.txt")
    }

    pub fn crl(&self) -> PathBuf {
        self.root.join("crl.pem")
    }

    pub fn ta_key(&self) -> PathBuf {
        self.root.join("ta.key")
    }

    pub fn dh_pem(&self) -> PathBuf {
        self.root.join("dh.pem")
    }

    pub fn server_cert(&self) -> PathBuf {
        self.issued_dir().join("server.crt")
    }

    pub fn server_key(&self) -> PathBuf {
        self.private_dir().join("server.key")
    }

    pub fn client_cert(&self, name: &str) -> PathBuf {
        self.issued_dir().join(format!("{name}.crt"))
    }

    pub fn client_key(&self, name: &str) -> PathBuf {
        self.private_dir().join(format!("{name}.key"))
    }

    pub fn admin_cert(&self) -> PathBuf {
        self.root.join("admin.crt")
    }

    pub fn admin_key(&self) -> PathBuf {
        self.private_dir().join("admin.key")
    }
}

/// CA generation request.
#[derive(Debug, Clone)]
pub struct CaRequest {
    pub common_name: String,
    pub organization: Option<String>,
    pub organizational_unit: Option<String>,
    pub country: Option<String>,
    pub state: Option<String>,
    pub locality: Option<String>,
    pub validity_days: i64,
}

/// Leaf generation request.
#[derive(Debug, Clone)]
pub struct LeafRequest {
    pub common_name: String,
    pub organization: Option<String>,
    pub organizational_unit: Option<String>,
    pub country: Option<String>,
    pub state: Option<String>,
    pub locality: Option<String>,
    pub validity_days: i64,
    pub subject_alt_names: Vec<String>,
    pub purpose: LeafPurpose,
}

/// Generated leaf material (not yet written).
#[derive(Debug, Clone)]
pub struct GeneratedLeaf {
    pub cert_pem: String,
    pub key_pem: String,
    pub serial: String,
    pub not_after: DateTime<Utc>,
}

/// Parse the first certificate block in PEM data.
pub fn first_certificate_der(pem_bytes: &[u8]) -> Result<Vec<u8>> {
    let blocks = ::pem::parse_many(pem_bytes).map_err(|e| anyhow!("invalid PEM: {e}"))?;
    let block = blocks
        .into_iter()
        .find(|block| block.tag() == "CERTIFICATE")
        .ok_or_else(|| anyhow!("no CERTIFICATE block found"))?;
    Ok(block.contents().to_vec())
}

pub fn parse_certificate_der(der: &[u8]) -> Result<X509Certificate<'_>> {
    let (_, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|e| anyhow!("invalid X.509 certificate: {e}"))?;
    Ok(cert)
}

/// Parse certificate metadata from PEM.
pub fn parse_cert_meta(pem_bytes: &[u8]) -> Option<CertMeta> {
    let der = first_certificate_der(pem_bytes).ok()?;
    let cert = parse_certificate_der(&der).ok()?;
    Some(meta_from_cert(&cert))
}

fn meta_from_cert(cert: &X509Certificate<'_>) -> CertMeta {
    let subject_cn = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|attr| attr.as_str().ok())
        .map(str::to_string);
    let issuer_cn = cert
        .issuer()
        .iter_common_name()
        .next()
        .and_then(|attr| attr.as_str().ok())
        .map(str::to_string);
    let not_before = DateTime::from_timestamp(cert.tbs_certificate.validity.not_before.timestamp(), 0);
    let not_after = DateTime::from_timestamp(cert.tbs_certificate.validity.not_after.timestamp(), 0);
    let serial = cert
        .raw_serial_as_string()
        .replace(':', "")
        .to_ascii_uppercase();
    let is_ca = cert
        .basic_constraints()
        .ok()
        .flatten()
        .is_some_and(|extension| extension.value.ca);
    CertMeta {
        subject_cn,
        issuer_cn,
        not_before,
        not_after,
        serial,
        is_ca,
    }
}

fn build_dn(
    common_name: &str,
    organization: Option<&str>,
    organizational_unit: Option<&str>,
    country: Option<&str>,
    state: Option<&str>,
    locality: Option<&str>,
) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    let fields = [
        (DnType::CommonName, Some(common_name)),
        (DnType::OrganizationName, organization),
        (DnType::OrganizationalUnitName, organizational_unit),
        (DnType::CountryName, country),
        (DnType::StateOrProvinceName, state),
        (DnType::LocalityName, locality),
    ];
    for (dn_type, value) in fields {
        if let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) {
            dn.push(dn_type, value);
        }
    }
    dn
}

fn validate_dn_fields(
    common_name: &str,
    organization: Option<&str>,
    organizational_unit: Option<&str>,
    country: Option<&str>,
    state: Option<&str>,
    locality: Option<&str>,
) -> Result<()> {
    let cn_len = common_name.trim().chars().count();
    if cn_len == 0 {
        bail!("common name is required");
    }
    if cn_len > 64 {
        bail!("common name must be at most 64 characters");
    }
    for (label, value) in [
        ("organization", organization),
        ("organizational unit", organizational_unit),
        ("state", state),
        ("locality", locality),
    ] {
        if value.is_some_and(|value| value.trim().chars().count() > 64) {
            bail!("{label} must be at most 64 characters");
        }
    }
    if let Some(country) = country {
        let trimmed = country.trim();
        if !trimmed.is_empty() && trimmed.len() != 2 {
            bail!("country must be a 2-letter code");
        }
    }
    Ok(())
}

/// Validate that a certificate is a CA and (optionally) that its key matches.
pub fn validate_ca(cert_pem: &[u8], key_pem: Option<&str>) -> Result<()> {
    let der = first_certificate_der(cert_pem)?;
    let cert = parse_certificate_der(&der)?;
    let is_ca = cert
        .basic_constraints()
        .map_err(|_| anyhow!("invalid CA basic constraints"))?
        .is_some_and(|extension| extension.value.ca);
    if !is_ca {
        bail!("certificate is not a CA");
    }
    let now = Utc::now().timestamp();
    let validity = &cert.tbs_certificate.validity;
    if validity.not_before.timestamp() > now || validity.not_after.timestamp() < now {
        bail!("CA certificate is expired or not yet valid");
    }
    if let Some(key_pem) = key_pem {
        ensure_key_matches(&cert, key_pem)?;
    }
    Ok(())
}

fn pkcs1_rsa_to_pkcs8_pem(key_pem: &str) -> Result<String> {
    let block = ::pem::parse(key_pem).map_err(|e| anyhow!("invalid private key PEM: {e}"))?;
    if block.tag() != "RSA PRIVATE KEY" {
        bail!("unsupported legacy private key PEM type: {}", block.tag());
    }
    let rsa_oid = pkcs8::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
    let algorithm = pkcs8::AlgorithmIdentifierRef {
        oid: rsa_oid,
        parameters: Some(pkcs8::der::asn1::AnyRef::NULL),
    };
    let key_octets = pkcs8::der::asn1::OctetStringRef::new(block.contents())
        .map_err(|e| anyhow!("unable to wrap PKCS#1 key: {e}"))?;
    let info = pkcs8::PrivateKeyInfoRef::new(algorithm, &key_octets);
    let der = pkcs8::der::Encode::to_der(&info)
        .map_err(|e| anyhow!("unable to encode PKCS#8 key: {e}"))?;
    Ok(::pem::encode(&::pem::Pem::new("PRIVATE KEY", der)))
}

fn parse_key_pair(key_pem: &str) -> Result<KeyPair> {
    if let Ok(key_pair) = KeyPair::from_pem(key_pem) {
        return Ok(key_pair);
    }
    // Legacy EasyRSA/OpenSSL installations may still store PKCS#1 RSA keys.
    // Wrap them into PKCS#8 in-process (no external openssl binary).
    if key_pem.contains("BEGIN RSA PRIVATE KEY") {
        let converted = pkcs1_rsa_to_pkcs8_pem(key_pem)?;
        if let Ok(key_pair) = KeyPair::from_pem(&converted) {
            return Ok(key_pair);
        }
    }
    bail!("unable to parse private key (encrypted keys are not supported here)")
}

fn ensure_key_matches(cert: &X509Certificate<'_>, key_pem: &str) -> Result<()> {
    let key_pair = parse_key_pair(key_pem)?;
    let cert_key: &[u8] = cert
        .tbs_certificate
        .subject_pki
        .subject_public_key
        .data
        .as_ref();
    if cert_key != key_pair.public_key_raw() {
        bail!("private key does not match certificate public key");
    }
    Ok(())
}

/// Validate an imported leaf certificate against the current CA.
pub fn validate_imported_cert(
    cert_pem: &[u8],
    key_pem: &str,
    ca_cert_pem: &[u8],
    purpose: LeafPurpose,
) -> Result<CertMeta> {
    let der = first_certificate_der(cert_pem)?;
    let leaf = parse_certificate_der(&der)?;
    let ca_der = first_certificate_der(ca_cert_pem)?;
    let ca = parse_certificate_der(&ca_der)?;

    let now = Utc::now().timestamp();
    let validity = &leaf.tbs_certificate.validity;
    if validity.not_before.timestamp() > now || validity.not_after.timestamp() < now {
        bail!("certificate is expired or not yet valid");
    }
    if leaf.basic_constraints().ok().flatten().is_some_and(|ext| ext.value.ca) {
        bail!("a CA certificate cannot be imported as a leaf certificate");
    }
    if leaf.issuer() != ca.subject() {
        bail!("certificate issuer does not match the current CA");
    }
    leaf.verify_signature(Some(ca.public_key()))
        .map_err(|_| anyhow!("certificate signature is not valid for the current CA"))?;
    ensure_key_matches(&leaf, key_pem)?;

    let eku = leaf
        .extended_key_usage()
        .map_err(|_| anyhow!("invalid extended key usage extension"))?
        .map(|extension| extension.value);
    let matches = match (purpose, eku) {
        (_, None) => true,
        (LeafPurpose::Client, Some(eku)) => eku.client_auth || eku.any,
        (LeafPurpose::Server | LeafPurpose::Admin, Some(eku)) => eku.server_auth || eku.any,
    };
    if !matches {
        bail!("certificate extended key usage does not match the selected purpose");
    }
    Ok(meta_from_cert(&leaf))
}

fn random_serial() -> String {
    let value = uuid::Uuid::new_v4().simple().to_string().to_ascii_uppercase();
    value[..16].to_string()
}

pub fn serial_bytes(serial_hex: &str) -> Option<Vec<u8>> {
    let mut hex = serial_hex
        .trim()
        .replace(':', "")
        .replace(' ', "")
        .to_ascii_uppercase();
    if hex.is_empty() || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    if hex.len() % 2 == 1 {
        hex.insert(0, '0');
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().chunks(2) {
        let text = std::str::from_utf8(pair).ok()?;
        bytes.push(u8::from_str_radix(text, 16).ok()?);
    }
    while bytes.len() > 1 && bytes.first() == Some(&0) {
        bytes.remove(0);
    }
    Some(bytes)
}

pub fn format_index_time(value: DateTime<Utc>) -> String {
    value.format("%y%m%d%H%M%SZ").to_string()
}

fn write_atomic(path: &Path, contents: &[u8], mode: u32) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("unable to create directory {}", parent.display()))?;
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow!("invalid target path {}", path.display()))?;
    let temp = path.with_file_name(format!(".{file_name}.{}.tmp", uuid::Uuid::new_v4()));
    let result = (|| -> Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true).mode(mode);
        let mut file = options
            .open(&temp)
            .with_context(|| format!("unable to create temporary file {}", temp.display()))?;
        file.write_all(contents)?;
        file.sync_all()?;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        fs::rename(&temp, path)
            .with_context(|| format!("unable to replace {}", path.display()))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

pub fn write_cert_file(path: &Path, contents: &[u8]) -> Result<()> {
    write_atomic(path, contents, 0o644)
}

/// Encrypt an unencrypted PKCS#8 PEM private key using PBES2
/// (scrypt + AES-256-CBC, OpenSSL 3 / OpenVPN compatible).
fn encrypt_private_key_pem(contents: &str, passphrase: &str) -> Result<String> {
    let (label, document) = pkcs8::SecretDocument::from_pem(contents)
        .map_err(|e| anyhow!("invalid private key PEM: {e}"))?;
    if label != "PRIVATE KEY" {
        bail!("expected an unencrypted PKCS#8 PRIVATE KEY PEM, got {label}");
    }
    let info = pkcs8::PrivateKeyInfoRef::try_from(document.as_bytes())
        .map_err(|e| anyhow!("invalid PKCS#8 private key: {e}"))?;
    let encrypted = info
        .encrypt(passphrase.as_bytes())
        .map_err(|e| anyhow!("unable to encrypt private key: {e}"))?;
    let pem = encrypted
        .to_pem("ENCRYPTED PRIVATE KEY", pkcs8::LineEnding::LF)
        .map_err(|e| anyhow!("unable to encode encrypted private key: {e}"))?;
    Ok(pem.to_string())
}

/// Write a private key with 0600 permissions. If `passphrase` is non-empty,
/// the PKCS#8 PEM is encrypted in-process with RustCrypto `pkcs8`/`pkcs5`.
pub fn write_key_file(path: &Path, contents: &str, passphrase: Option<&str>) -> Result<()> {
    let passphrase = passphrase.unwrap_or("").trim();
    if passphrase.is_empty() {
        return write_atomic(path, contents.as_bytes(), 0o600);
    }
    let encrypted = encrypt_private_key_pem(contents, passphrase)?;
    write_atomic(path, encrypted.as_bytes(), 0o600)
}

fn load_ca(paths: &PkiPaths) -> Result<(String, String)> {
    let cert = fs::read_to_string(paths.ca_cert()).with_context(|| {
        format!("CA certificate not found at {}", paths.ca_cert().display())
    })?;
    let key = fs::read_to_string(paths.ca_key())
        .with_context(|| format!("CA private key not found at {}", paths.ca_key().display()))?;
    Ok((cert, key))
}

fn issuer_from_ca(cert_pem: &str, key_pem: &str) -> Result<Issuer<'static, KeyPair>> {
    let key = parse_key_pair(key_pem)?;
    Issuer::from_ca_cert_pem(cert_pem, key)
        .map_err(|e| anyhow!("unable to construct CA issuer: {e}"))
}

/// Generate a self-signed root CA into `<pki>/ca.crt` and `<pki>/private/ca.key`.
pub fn generate_ca(paths: &PkiPaths, req: &CaRequest) -> Result<()> {
    validate_dn_fields(
        &req.common_name,
        req.organization.as_deref(),
        req.organizational_unit.as_deref(),
        req.country.as_deref(),
        req.state.as_deref(),
        req.locality.as_deref(),
    )?;
    if paths.ca_cert().exists() || paths.ca_key().exists() {
        bail!("CA already exists; delete the PKI before generating a new CA");
    }
    let days = req.validity_days.clamp(1, 36500);
    let key = KeyPair::generate().map_err(|e| anyhow!("unable to generate CA key: {e}"))?;
    let now = OffsetDateTime::now_utc();
    let mut params = CertificateParams::default();
    params.not_before = now;
    params.not_after = now + Duration::days(days);
    params.distinguished_name = build_dn(
        &req.common_name,
        req.organization.as_deref(),
        req.organizational_unit.as_deref(),
        req.country.as_deref(),
        req.state.as_deref(),
        req.locality.as_deref(),
    );
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
    ];
    let serial = random_serial();
    let bytes = serial_bytes(&serial).unwrap_or_else(|| vec![1]);
    params.serial_number = Some(SerialNumber::from_slice(&bytes));
    let cert = params
        .self_signed(&key)
        .map_err(|e| anyhow!("unable to generate CA certificate: {e}"))?;
    fs::create_dir_all(paths.private_dir())?;
    write_cert_file(&paths.ca_cert(), cert.pem().as_bytes())?;
    write_key_file(&paths.ca_key(), &key.serialize_pem(), None)?;
    Ok(())
}

/// Import an existing CA certificate and key.
pub fn import_ca(paths: &PkiPaths, cert_pem: &[u8], key_pem: &str) -> Result<()> {
    if cert_pem.is_empty() || key_pem.trim().is_empty() {
        bail!("CA certificate and private key are required");
    }
    validate_ca(cert_pem, Some(key_pem))?;
    fs::create_dir_all(paths.private_dir())?;
    write_cert_file(&paths.ca_cert(), cert_pem)?;
    write_key_file(&paths.ca_key(), key_pem, None)?;
    Ok(())
}

fn parse_san(entry: &str) -> Option<SanType> {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        return Some(SanType::IpAddress(ip));
    }
    if let Ok(dns) = trimmed.try_into() {
        return Some(SanType::DnsName(dns));
    }
    None
}

/// Generate and sign a leaf certificate. Returns PEM material only; the
/// caller decides where to write it (OpenVPN PKI vs admin certificate).
pub fn generate_leaf(paths: &PkiPaths, req: &LeafRequest) -> Result<GeneratedLeaf> {
    validate_dn_fields(
        &req.common_name,
        req.organization.as_deref(),
        req.organizational_unit.as_deref(),
        req.country.as_deref(),
        req.state.as_deref(),
        req.locality.as_deref(),
    )?;
    let (ca_cert, ca_key) = load_ca(paths)?;
    let ca_meta = parse_cert_meta(ca_cert.as_bytes())
        .ok_or_else(|| anyhow!("unable to parse CA certificate"))?;
    let now = Utc::now();
    let ca_remaining = ca_meta
        .not_after
        .map(|not_after| (not_after - now).num_days())
        .unwrap_or(3650);
    if ca_remaining < 1 {
        bail!("CA certificate is expired or expires within one day");
    }
    let days = req.validity_days.clamp(1, 36500).min(ca_remaining);

    let key = KeyPair::generate().map_err(|e| anyhow!("unable to generate leaf key: {e}"))?;
    let now_time = OffsetDateTime::now_utc();
    let mut params = CertificateParams::default();
    params.not_before = now_time;
    params.not_after = now_time + Duration::days(days);
    params.distinguished_name = build_dn(
        &req.common_name,
        req.organization.as_deref(),
        req.organizational_unit.as_deref(),
        req.country.as_deref(),
        req.state.as_deref(),
        req.locality.as_deref(),
    );
    let mut sans = Vec::new();
    for entry in &req.subject_alt_names {
        if let Some(san) = parse_san(entry) {
            if !sans.contains(&san) {
                sans.push(san);
            }
        }
    }
    if sans.is_empty() {
        if let Some(san) = parse_san(&req.common_name) {
            sans.push(san);
        }
    }
    params.subject_alt_names = sans;
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![req.purpose.eku()];
    let serial = random_serial();
    let bytes = serial_bytes(&serial).unwrap_or_else(|| vec![1]);
    params.serial_number = Some(SerialNumber::from_slice(&bytes));
    let issuer = issuer_from_ca(&ca_cert, &ca_key)?;
    let cert = params
        .signed_by(&key, &issuer)
        .map_err(|e| anyhow!("unable to sign leaf certificate: {e}"))?;
    let cert_pem = cert.pem();
    let meta = parse_cert_meta(cert_pem.as_bytes())
        .ok_or_else(|| anyhow!("unable to parse generated certificate"))?;
    Ok(GeneratedLeaf {
        cert_pem,
        key_pem: key.serialize_pem(),
        serial: meta.serial.to_ascii_uppercase(),
        not_after: meta.not_after.unwrap_or_else(Utc::now),
    })
}

/// Generate a CRL signed by the current CA for the given revoked serials.
pub fn generate_crl(
    paths: &PkiPaths,
    revoked: &[(String, DateTime<Utc>)],
    validity_days: i64,
) -> Result<String> {
    let (ca_cert, ca_key) = load_ca(paths)?;
    let issuer = issuer_from_ca(&ca_cert, &ca_key)?;
    let now = OffsetDateTime::now_utc();
    let days = validity_days.clamp(1, 3650);
    let mut revoked_certs = Vec::new();
    for (serial, time) in revoked {
        let Some(bytes) = serial_bytes(serial) else {
            continue;
        };
        let revocation_time = OffsetDateTime::from_unix_timestamp(time.timestamp())
            .unwrap_or(now);
        revoked_certs.push(RevokedCertParams {
            serial_number: SerialNumber::from_slice(&bytes),
            revocation_time,
            reason_code: Some(RevocationReason::Unspecified),
            invalidity_date: None,
        });
    }
    let params = CertificateRevocationListParams {
        this_update: now,
        next_update: now + Duration::days(days),
        crl_number: SerialNumber::from_slice(&now.unix_timestamp().to_be_bytes()),
        issuing_distribution_point: None,
        revoked_certs,
        key_identifier_method: KeyIdMethod::Sha256,
    };
    let crl = params
        .signed_by(&issuer)
        .map_err(|e| anyhow!("unable to generate CRL: {e}"))?;
    crl.pem().map_err(|e| anyhow!("unable to encode CRL: {e}"))
}

pub fn write_crl(paths: &PkiPaths, pem: &str) -> Result<()> {
    write_cert_file(&paths.crl(), pem.as_bytes())
}

/// Generate an OpenVPN static key (2048 bit) in the format expected by
/// `tls-crypt` / `tls-auth`.
pub fn generate_ta_key() -> String {
    let mut bytes = Vec::with_capacity(256);
    while bytes.len() < 256 {
        bytes.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
    }
    let mut out = String::from("#\n# 2048 bit OpenVPN static key\n#\n");
    out.push_str("-----BEGIN OpenVPN Static key V1-----\n");
    for chunk in bytes.chunks(16) {
        let line: String = chunk.iter().map(|b| format!("{b:02x}")).collect();
        out.push_str(&line);
        out.push('\n');
    }
    out.push_str("-----END OpenVPN Static key V1-----\n");
    out
}

pub fn write_ta_key(paths: &PkiPaths, contents: &str) -> Result<()> {
    write_atomic(&paths.ta_key(), contents.as_bytes(), 0o600)
}

/// Built-in 2048-bit DH parameters for legacy OpenVPN configs that still use
/// `dh pki/dh.pem`. New configs default to `dh none` (ECDHE).
const BUILTIN_DH_PARAMS: &str = "-----BEGIN DH PARAMETERS-----\n\
MIIBDAKCAQEAiWFhhkV74DItn4k9W8YPz/80ep6qZuYCJrHBtDSFzofAI2uD0nOz\n\
1Ky4x8mlzbtVaKP7CSv3d3Hj24zSeG2wgaLVWtV8qsImSG0okwqG+SaFTiuI12M6\n\
13zFVxJZCle518cqDoCGhg0FwW7WK//S1JwQJn5ty14Wb8Joif3wY+XhDcQIsZ/R\n\
b+yUaa9YnqGVZLLmrTpJHlQ89Mv6PuTVUDJGcxyYPsdFa1cvf3GI6pCkUxwwHPRZ\n\
s10yy0gLfk82a6kNQ53z/XBAVGw2fgePUGgX0P4rp/A+JL8RyB13gc8UrsSY8nH3\n\
ePy7j/pISs1+IRzDB6tatsXr73y7xa3c/wIBAgICAOE=\n\
-----END DH PARAMETERS-----\n";

/// Write built-in 2048-bit DH parameters without external tools.
pub fn generate_dh_params(paths: &PkiPaths) -> Result<()> {
    write_atomic(&paths.dh_pem(), BUILTIN_DH_PARAMS.as_bytes(), 0o644)
}

/// Parse the current CA certificate metadata.
pub fn ca_meta(paths: &PkiPaths) -> Option<CertMeta> {
    let data = fs::read(paths.ca_cert()).ok()?;
    parse_cert_meta(&data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_paths() -> PkiPaths {
        let base = std::env::temp_dir().join(format!("openvpn-ui-pki-test-{}", uuid::Uuid::new_v4()));
        PkiPaths::new(base.to_str().unwrap())
    }

    fn test_ca(paths: &PkiPaths) {
        generate_ca(
            paths,
            &CaRequest {
                common_name: "Test CA".into(),
                organization: Some("Test Org".into()),
                organizational_unit: Some("Test OU".into()),
                country: Some("UA".into()),
                state: Some("KY".into()),
                locality: Some("Kyiv".into()),
                validity_days: 365,
            },
        )
        .unwrap();
    }

    #[test]
    fn ca_leaf_import_and_crl_roundtrip() {
        let paths = temp_paths();
        test_ca(&paths);
        let ca_pem = fs::read(paths.ca_cert()).unwrap();
        let meta = parse_cert_meta(&ca_pem).unwrap();
        assert!(meta.is_ca);
        assert_eq!(meta.subject_cn.as_deref(), Some("Test CA"));

        let leaf = generate_leaf(
            &paths,
            &LeafRequest {
                common_name: "alice".into(),
                organization: Some("Test Org".into()),
                organizational_unit: None,
                country: Some("UA".into()),
                state: None,
                locality: None,
                validity_days: 30,
                subject_alt_names: vec!["alice.example.com".into()],
                purpose: LeafPurpose::Client,
            },
        )
        .unwrap();
        let leaf_meta = parse_cert_meta(leaf.cert_pem.as_bytes()).unwrap();
        assert_eq!(leaf_meta.subject_cn.as_deref(), Some("alice"));
        assert_eq!(leaf_meta.serial, leaf.serial);
        validate_imported_cert(
            leaf.cert_pem.as_bytes(),
            &leaf.key_pem,
            &ca_pem,
            LeafPurpose::Client,
        )
        .unwrap();

        let crl_pem = generate_crl(&paths, &[(leaf.serial.clone(), Utc::now())], 30).unwrap();
        assert!(crl_pem.contains("BEGIN X509 CRL"));
        assert!(crl_pem.contains("END X509 CRL"));
        let block = ::pem::parse(&crl_pem).unwrap();
        let (_, crl) = x509_parser::parse_x509_crl(block.contents()).unwrap();
        let revoked_serials: Vec<Vec<u8>> = crl
            .iter_revoked_certificates()
            .map(|entry| entry.serial().to_bytes_be())
            .collect();
        assert_eq!(revoked_serials, vec![serial_bytes(&leaf.serial).unwrap()]);
        write_crl(&paths, &crl_pem).unwrap();
        assert!(paths.crl().exists());

        let key_path = paths.client_key("alice");
        write_key_file(&key_path, &leaf.key_pem, Some("secret-pass")).unwrap();
        let encrypted = fs::read_to_string(&key_path).unwrap();
        assert!(encrypted.contains("ENCRYPTED PRIVATE KEY"));
        assert!(!encrypted.contains("BEGIN PRIVATE KEY-----"));
    }

    #[test]
    fn ta_key_has_openvpn_format() {
        let key = generate_ta_key();
        assert!(key.contains("BEGIN OpenVPN Static key V1"));
        assert!(key.contains("END OpenVPN Static key V1"));
        let hex_lines: Vec<&str> = key
            .lines()
            .filter(|line| line.len() == 32 && line.chars().all(|c| c.is_ascii_hexdigit()))
            .collect();
        assert_eq!(hex_lines.len(), 16);
    }
}
