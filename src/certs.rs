//! Certificate lifecycle management implemented in Rust.
//!
//! The PKI lives under `<ov_config_path>/pki` using the layout OpenVPN
//! expects: `ca.crt`, `private/ca.key`, `issued/<name>.crt`,
//! `private/<name>.key`, `crl.pem`, `ta.key`, `dh.pem` and an
//! EasyRSA-compatible `index.txt` (kept for UI/history compatibility).

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Duration, NaiveDateTime, TimeZone, Utc};
use fast_qr::convert::Builder as _;
use serde::Serialize;
use tokio::sync::Mutex;

use crate::conftpl;
use crate::db;
use crate::models::{Cert, Details, EasyRSAConfig, Settings};
use crate::pki::{self, CaRequest, LeafPurpose, LeafRequest, PkiPaths};
use crate::scripts;
use crate::state::AppState;

/// Serialize PKI mutations so concurrent requests cannot corrupt the index,
/// CRL or certificate/key pairs.
static PKI_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

pub fn validate_name(name: &str) -> bool {
    !name.is_empty()
        && name != "server"
        && name != "admin"
        && !name.contains(char::is_whitespace)
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && !name.contains('\0')
}

pub struct CreateCertParams {
    pub name: String,
    pub static_ip: String,
    pub passphrase: String,
    pub expire_days: String,
    pub email: String,
    pub country: String,
    pub province: String,
    pub city: String,
    pub org: String,
    pub org_unit: String,
    pub tfa_name: String,
    pub tfa_issuer: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CaView {
    pub available: bool,
    pub has_key: bool,
    pub subject_cn: Option<String>,
    pub issuer_cn: Option<String>,
    pub not_before: Option<DateTime<Utc>>,
    pub not_after: Option<DateTime<Utc>>,
    pub days_remaining: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Inventory {
    pub certificates: Vec<Cert>,
    pub ca: CaView,
}

#[derive(Debug, Clone)]
struct IndexEntry {
    status: String,
    expiration: String,
    revocation: String,
    serial: String,
    file_name: String,
    raw_details: String,
    details: Details,
}

fn settings_of(state: &AppState) -> Settings {
    state.settings()
}

async fn easyrsa_config(state: &AppState) -> EasyRSAConfig {
    db::get_easyrsa_config(&state.db)
        .await
        .ok()
        .flatten()
        .unwrap_or_else(db::fallback_easyrsa_config)
}

fn paths_of(settings: &Settings) -> PkiPaths {
    PkiPaths::new(&settings.ov_config_path)
}

fn parse_index_time(value: &str) -> Option<DateTime<Utc>> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    NaiveDateTime::parse_from_str(value, "%y%m%d%H%M%SZ")
        .ok()
        .map(|naive| Utc.from_utc_datetime(&naive))
}

fn parse_details(raw: &str) -> Details {
    let mut details = Details::default();
    for part in raw.trim().split('/') {
        let Some((key, value)) = part.split_once('=') else {
            continue;
        };
        match key {
            "name" => details.name = value.to_string(),
            "CN" => details.cn = value.to_string(),
            "C" => details.country = value.to_string(),
            "ST" => details.state = value.to_string(),
            "L" => details.city = value.to_string(),
            "O" => details.organisation = value.to_string(),
            "OU" => details.organisation_unit = value.to_string(),
            "emailAddress" => details.email = value.to_string(),
            "LocalIP" => details.local_ip = value.to_string(),
            "2FAName" => details.tfa_name = value.to_string(),
            _ => {}
        }
    }
    details
}

fn sanitize_detail(value: &str) -> String {
    value.trim().replace('/', " ")
}

fn details_to_raw(details: &Details) -> String {
    let mut out = String::new();
    let fields = [
        ("CN", details.cn.as_str()),
        ("C", details.country.as_str()),
        ("ST", details.state.as_str()),
        ("L", details.city.as_str()),
        ("O", details.organisation.as_str()),
        ("OU", details.organisation_unit.as_str()),
        ("emailAddress", details.email.as_str()),
        ("name", details.name.as_str()),
        ("LocalIP", details.local_ip.as_str()),
        ("2FAName", details.tfa_name.as_str()),
    ];
    for (key, value) in fields {
        let value = sanitize_detail(value);
        if !value.is_empty() {
            out.push('/');
            out.push_str(key);
            out.push('=');
            out.push_str(&value);
        }
    }
    if out.is_empty() {
        format!("/CN={}", sanitize_detail(&details.cn))
    } else {
        out
    }
}

fn read_index(paths: &PkiPaths) -> Result<Vec<IndexEntry>> {
    let path = paths.index();
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err).with_context(|| format!("unable to read {}", path.display())),
    };
    let mut entries = Vec::new();
    for line in text.lines() {
        let line = line.trim_matches(['\r', '\n']);
        if line.trim().is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() != 6 {
            tracing::warn!(line, "skipping malformed index.txt line");
            continue;
        }
        let raw_details = fields[5].to_string();
        entries.push(IndexEntry {
            status: fields[0].to_string(),
            expiration: fields[1].to_string(),
            revocation: fields[2].to_string(),
            serial: fields[3].to_ascii_uppercase(),
            file_name: fields[4].to_string(),
            details: parse_details(&raw_details),
            raw_details,
        });
    }
    Ok(entries)
}

fn write_index(paths: &PkiPaths, entries: &[IndexEntry]) -> Result<()> {
    let mut text = String::new();
    for entry in entries {
        let raw_details = if entry.raw_details.is_empty() {
            details_to_raw(&entry.details)
        } else {
            entry.raw_details.clone()
        };
        text.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\n",
            entry.status, entry.expiration, entry.revocation, entry.serial, entry.file_name, raw_details
        ));
    }
    pki::write_cert_file(&paths.index(), text.as_bytes())
}

fn build_entry(
    status: &str,
    expiration: DateTime<Utc>,
    revocation: Option<DateTime<Utc>>,
    serial: String,
    details: Details,
) -> IndexEntry {
    let raw_details = details_to_raw(&details);
    IndexEntry {
        status: status.to_string(),
        expiration: pki::format_index_time(expiration),
        revocation: revocation
            .map(pki::format_index_time)
            .unwrap_or_default(),
        serial,
        file_name: "unknown".to_string(),
        raw_details,
        details,
    }
}

fn append_revoked_list(paths: &PkiPaths, serial: &str, time: DateTime<Utc>) -> Result<()> {
    let path = paths.root.join("revoked.list");
    let mut text = std::fs::read_to_string(&path).unwrap_or_default();
    if !text.ends_with('\n') && !text.is_empty() {
        text.push('\n');
    }
    text.push_str(&format!("{}\t{}\n", serial.to_ascii_uppercase(), time.timestamp()));
    pki::write_cert_file(&path, text.as_bytes())
}

fn revoked_pairs(paths: &PkiPaths, entries: &[IndexEntry]) -> Result<Vec<(String, DateTime<Utc>)>> {
    let mut seen = HashSet::new();
    let mut revoked = Vec::new();
    for entry in entries {
        if entry.status == "R" {
            let serial = entry.serial.to_ascii_uppercase();
            if seen.insert(serial.clone()) {
                let time = parse_index_time(&entry.revocation).unwrap_or_else(Utc::now);
                revoked.push((serial, time));
            }
        }
    }
    let list_path = paths.root.join("revoked.list");
    if let Ok(text) = std::fs::read_to_string(&list_path) {
        for line in text.lines() {
            let Some((serial, time)) = line.split_once('\t') else {
                continue;
            };
            let serial = serial.trim().to_ascii_uppercase();
            if serial.is_empty() || !seen.insert(serial.clone()) {
                continue;
            }
            let time = time
                .trim()
                .parse::<i64>()
                .ok()
                .and_then(|ts| DateTime::from_timestamp(ts, 0))
                .unwrap_or_else(Utc::now);
            revoked.push((serial, time));
        }
    }
    Ok(revoked)
}

fn regenerate_crl(paths: &PkiPaths, entries: &[IndexEntry], crl_days: i64) -> Result<()> {
    if !paths.ca_cert().exists() || !paths.ca_key().exists() {
        return Ok(());
    }
    let revoked = revoked_pairs(paths, entries)?;
    let pem = pki::generate_crl(paths, &revoked, crl_days)?;
    pki::write_crl(paths, &pem)
}

fn ca_view(paths: &PkiPaths) -> CaView {
    let available = paths.ca_cert().exists();
    let has_key = paths.ca_key().exists();
    let meta = pki::ca_meta(paths);
    let days_remaining = meta
        .as_ref()
        .and_then(|meta| meta.not_after)
        .map(|not_after| (not_after - Utc::now()).num_days());
    CaView {
        available,
        has_key,
        subject_cn: meta.as_ref().and_then(|meta| meta.subject_cn.clone()),
        issuer_cn: meta.as_ref().and_then(|meta| meta.issuer_cn.clone()),
        not_before: meta.as_ref().and_then(|meta| meta.not_before),
        not_after: meta.as_ref().and_then(|meta| meta.not_after),
        days_remaining,
    }
}

fn cert_from_entry(entry: &IndexEntry, purpose: &str, has_qr: bool) -> Cert {
    let expiration_t = parse_index_time(&entry.expiration);
    let revocation_t = parse_index_time(&entry.revocation);
    let now = Utc::now();
    let days_remaining = expiration_t.map(|time| (time - now).num_days());
    let is_expired = days_remaining.is_some_and(|days| days < 0);
    let is_expiring = entry.status == "V"
        && expiration_t.is_some_and(|time| now + Duration::days(30) > time);
    Cert {
        entry_type: entry.status.clone(),
        expiration: entry.expiration.clone(),
        expiration_t,
        is_expiring,
        revocation: entry.revocation.clone(),
        revocation_t,
        serial: entry.serial.clone(),
        file_name: entry.file_name.clone(),
        details: entry.details.clone(),
        purpose: purpose.to_string(),
        days_remaining,
        is_expired,
        has_qr,
    }
}

fn cert_from_meta(
    meta: &pki::CertMeta,
    name: &str,
    purpose: &str,
    status: &str,
    revocation_t: Option<DateTime<Utc>>,
) -> Cert {
    let now = Utc::now();
    let days_remaining = meta.not_after.map(|time| (time - now).num_days());
    let is_expired = days_remaining.is_some_and(|days| days < 0);
    let is_expiring = status == "V"
        && meta
            .not_after
            .is_some_and(|time| now + Duration::days(30) > time);
    Cert {
        entry_type: status.to_string(),
        expiration: meta
            .not_after
            .map(pki::format_index_time)
            .unwrap_or_default(),
        expiration_t: meta.not_after,
        is_expiring,
        revocation: revocation_t.map(pki::format_index_time).unwrap_or_default(),
        revocation_t,
        serial: meta.serial.clone(),
        file_name: "unknown".to_string(),
        details: Details {
            name: name.to_string(),
            cn: meta.subject_cn.clone().unwrap_or_else(|| name.to_string()),
            ..Default::default()
        },
        purpose: purpose.to_string(),
        days_remaining,
        is_expired,
        has_qr: false,
    }
}

/// Build the certificate inventory shown on the certificates page.
pub async fn inventory(state: &AppState) -> Result<Inventory> {
    let settings = settings_of(state);
    let paths = paths_of(&settings);
    let entries = read_index(&paths)?;
    let mut certificates = Vec::new();

    for entry in &entries {
        let cn = entry.details.cn.trim();
        let name = entry.details.name.trim();
        if cn.eq_ignore_ascii_case("server") || name.eq_ignore_ascii_case("server") {
            continue;
        }
        let has_qr = !entry.details.name.trim().is_empty()
            && (Path::new(&settings.ov_config_path)
                .join("clients")
                .join(format!("{}.svg", entry.details.name.trim()))
                .exists()
                || Path::new(&settings.ov_config_path)
                    .join("clients")
                    .join(format!("{}.png", entry.details.name.trim()))
                    .exists());
        certificates.push(cert_from_entry(entry, "client", has_qr));
    }

    if let Ok(data) = std::fs::read(paths.server_cert()) {
        if let Some(meta) = pki::parse_cert_meta(&data) {
            let server_entry = entries.iter().find(|entry| {
                entry.status == "V"
                    && (entry.details.cn.eq_ignore_ascii_case("server")
                        || entry.details.name.eq_ignore_ascii_case("server"))
            });
            let mut row = cert_from_meta(&meta, "server", "server", "V", None);
            if let Some(entry) = server_entry {
                row.serial = entry.serial.clone();
                row.expiration = entry.expiration.clone();
                row.expiration_t = parse_index_time(&entry.expiration).or(row.expiration_t);
            }
            certificates.insert(0, row);
        }
    }

    if let Ok(data) = std::fs::read(paths.admin_cert()) {
        if let Some(meta) = pki::parse_cert_meta(&data) {
            let name = meta.subject_cn.clone().unwrap_or_else(|| "admin".to_string());
            certificates.insert(0, cert_from_meta(&meta, &name, "admin", "V", None));
        }
    }

    Ok(Inventory {
        certificates,
        ca: ca_view(&paths),
    })
}

fn effective(value: &str, fallback: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

fn parse_days(value: &str, fallback: i64) -> i64 {
    value
        .trim()
        .parse::<i64>()
        .ok()
        .filter(|days| *days > 0)
        .unwrap_or(fallback)
        .clamp(1, 36500)
}

fn base32_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn setup_two_factor(
    state: &AppState,
    settings: &Settings,
    name: &str,
    tfa_name: &str,
    tfa_issuer: &str,
) {
    let tfa_name = tfa_name.trim();
    if tfa_name.is_empty() || tfa_name.eq_ignore_ascii_case("none") {
        return;
    }
    let clients_dir = Path::new(&settings.ov_config_path).join("clients");
    if let Err(err) = std::fs::create_dir_all(&clients_dir) {
        tracing::warn!(%err, "unable to create clients directory for 2FA");
        return;
    }
    let userhash = uuid::Uuid::new_v4().simple().to_string()[..30].to_string();
    let hex_bytes: Vec<u8> = userhash
        .as_bytes()
        .chunks(2)
        .filter_map(|pair| std::str::from_utf8(pair).ok())
        .filter_map(|pair| u8::from_str_radix(pair, 16).ok())
        .collect();
    let base32 = base32_encode(&hex_bytes);
    let issuer = if tfa_issuer.trim().is_empty() {
        "MFA%20OpenVPN-UI"
    } else {
        tfa_issuer.trim()
    };
    let qr_string = format!("otpauth://totp/{issuer}:{tfa_name}?secret={base32}");
    let secrets = clients_dir.join("oath.secrets");
    let mut content = std::fs::read_to_string(&secrets).unwrap_or_default();
    if !content.is_empty() && !content.ends_with('\n') {
        content.push('\n');
    }
    content.push_str(&format!("{tfa_name}:{userhash}\n"));
    if let Err(err) = std::fs::write(&secrets, content) {
        tracing::warn!(%err, "unable to update oath.secrets");
    }
    let _ = std::fs::remove_file(clients_dir.join(format!("{name}.png")));
    let qr = match fast_qr::QRBuilder::new(qr_string).build() {
        Ok(qr) => qr,
        Err(err) => {
            tracing::warn!(%err, name, "unable to build 2FA QR code");
            return;
        }
    };
    let svg = fast_qr::convert::svg::SvgBuilder::default()
        .margin(2)
        .to_str(&qr);
    let svg_path = clients_dir.join(format!("{name}.svg"));
    if let Err(err) = std::fs::write(&svg_path, svg) {
        tracing::warn!(%err, path = %svg_path.display(), "unable to write 2FA QR SVG");
    }
    let _ = state;
}

fn remove_two_factor(settings: &Settings, name: &str, tfa_name: &str) {
    let clients_dir = Path::new(&settings.ov_config_path).join("clients");
    let _ = std::fs::remove_file(clients_dir.join(format!("{name}.svg")));
    let _ = std::fs::remove_file(clients_dir.join(format!("{name}.png")));
    let tfa_name = tfa_name.trim();
    if tfa_name.is_empty() || tfa_name.eq_ignore_ascii_case("none") {
        return;
    }
    let secrets = clients_dir.join("oath.secrets");
    if let Ok(content) = std::fs::read_to_string(&secrets) {
        let filtered: Vec<&str> = content
            .lines()
            .filter(|line| !line.starts_with(&format!("{tfa_name}:")))
            .collect();
        let mut out = filtered.join("\n");
        if !out.is_empty() {
            out.push('\n');
        }
        let _ = std::fs::write(&secrets, out);
    }
}

fn write_static_ip(settings: &Settings, name: &str, static_ip: &str) -> Result<()> {
    let ip = static_ip.trim();
    if ip.is_empty() {
        return Ok(());
    }
    let path = Path::new(&settings.ov_config_path)
        .join("staticclients")
        .join(name);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&path, format!("ifconfig-push {ip} 255.255.255.0\n"))
        .with_context(|| format!("unable to write {}", path.display()))?;
    Ok(())
}

fn generate_client_inner(
    state: &AppState,
    settings: &Settings,
    cfg: &EasyRSAConfig,
    paths: &PkiPaths,
    name: &str,
    params: &CreateCertParams,
    entries: &mut Vec<IndexEntry>,
) -> Result<IndexEntry> {
    let expire_days = parse_days(&params.expire_days, cfg.easy_rsa_cert_expire);
    let local_ip = if params.static_ip.trim().is_empty() {
        "dynamic.pool".to_string()
    } else {
        params.static_ip.trim().to_string()
    };
    let tfa_name = if params.tfa_name.trim().is_empty() {
        "none".to_string()
    } else {
        params.tfa_name.trim().to_string()
    };
    let details = Details {
        name: name.to_string(),
        cn: name.to_string(),
        country: effective(&params.country, &cfg.easy_rsa_req_country),
        state: effective(&params.province, &cfg.easy_rsa_req_province),
        city: effective(&params.city, &cfg.easy_rsa_req_city),
        organisation: effective(&params.org, &cfg.easy_rsa_req_org),
        organisation_unit: effective(&params.org_unit, &cfg.easy_rsa_req_ou),
        email: effective(&params.email, &cfg.easy_rsa_req_email),
        local_ip,
        tfa_name,
    };
    let request = LeafRequest {
        common_name: name.to_string(),
        organization: Some(details.organisation.clone()),
        organizational_unit: Some(details.organisation_unit.clone()),
        country: Some(details.country.clone()),
        state: Some(details.state.clone()),
        locality: Some(details.city.clone()),
        validity_days: expire_days,
        subject_alt_names: Vec::new(),
        purpose: LeafPurpose::Client,
    };
    let generated = pki::generate_leaf(paths, &request)?;
    let serial = generated.serial.replace(':', "").to_ascii_uppercase();
    pki::write_cert_file(&paths.client_cert(name), generated.cert_pem.as_bytes())?;
    let passphrase = params.passphrase.trim();
    pki::write_key_file(
        &paths.client_key(name),
        &generated.key_pem,
        if passphrase.is_empty() {
            None
        } else {
            Some(passphrase)
        },
    )?;
    let entry = build_entry(
        "V",
        generated.not_after,
        None,
        serial,
        details.clone(),
    );
    entries.push(entry.clone());
    write_index(paths, entries)?;
    write_static_ip(settings, name, &params.static_ip)?;
    setup_two_factor(state, settings, name, &details.tfa_name, &params.tfa_issuer);
    Ok(entry)
}

pub async fn create_certificate(state: &AppState, params: &CreateCertParams) -> Result<()> {
    let _guard = PKI_LOCK.lock().await;
    if !validate_name(&params.name) {
        bail!("invalid certificate name");
    }
    let settings = settings_of(state);
    let cfg = easyrsa_config(state).await;
    let paths = paths_of(&settings);
    let mut entries = read_index(&paths)?;
    if entries.iter().any(|entry| {
        entry.details.name.trim() == params.name || entry.details.cn.trim() == params.name
    }) {
        bail!(
            "There is already a valid or invalid certificate for the name \"{}\"",
            params.name
        );
    }
    generate_client_inner(state, &settings, &cfg, &paths, &params.name, params, &mut entries)?;
    save_client_config(state, &params.name).await?;
    Ok(())
}

pub async fn revoke_certificate(state: &AppState, name: &str, serial: &str, _tfa_name: &str) -> Result<()> {
    let _guard = PKI_LOCK.lock().await;
    if !validate_name(name) {
        bail!("invalid certificate name");
    }
    let settings = settings_of(state);
    let cfg = easyrsa_config(state).await;
    let paths = paths_of(&settings);
    let mut entries = read_index(&paths)?;
    let now = Utc::now();
    let target = entries.iter_mut().find(|entry| {
        entry.serial.eq_ignore_ascii_case(serial.trim())
            && (entry.details.name.trim() == name || entry.details.cn.trim() == name)
    });
    let Some(entry) = target else {
        bail!("certificate not found in index");
    };
    if entry.status != "V" {
        bail!("certificate is already revoked");
    }
    entry.status = "R".to_string();
    entry.revocation = pki::format_index_time(now);
    let serial = entry.serial.clone();
    write_index(&paths, &entries)?;
    append_revoked_list(&paths, &serial, now)?;
    regenerate_crl(&paths, &entries, cfg.easy_rsa_crl_days)?;
    Ok(())
}

pub async fn renew_certificate(
    state: &AppState,
    name: &str,
    local_ip: &str,
    serial: &str,
    tfa_name: &str,
) -> Result<()> {
    let _guard = PKI_LOCK.lock().await;
    if !validate_name(name) {
        bail!("invalid certificate name");
    }
    let settings = settings_of(state);
    let cfg = easyrsa_config(state).await;
    let paths = paths_of(&settings);
    let mut entries = read_index(&paths)?;
    let Some(index) = entries.iter().position(|entry| {
        entry.status == "V"
            && entry.serial.eq_ignore_ascii_case(serial.trim())
            && (entry.details.name.trim() == name || entry.details.cn.trim() == name)
    }) else {
        bail!("valid certificate not found in index");
    };
    let mut old_details = entries[index].details.clone();
    if !local_ip.trim().is_empty() && !local_ip.trim().eq_ignore_ascii_case("dynamic.pool") {
        old_details.local_ip = local_ip.trim().to_string();
    }
    if !tfa_name.trim().is_empty() {
        old_details.tfa_name = tfa_name.trim().to_string();
    }
    let now = Utc::now();
    entries[index].status = "R".to_string();
    entries[index].revocation = pki::format_index_time(now);
    let old_serial = entries[index].serial.clone();
    let expire_days = cfg.easy_rsa_cert_expire.clamp(1, 36500);
    let request = LeafRequest {
        common_name: name.to_string(),
        organization: Some(old_details.organisation.clone()),
        organizational_unit: Some(old_details.organisation_unit.clone()),
        country: Some(old_details.country.clone()),
        state: Some(old_details.state.clone()),
        locality: Some(old_details.city.clone()),
        validity_days: expire_days,
        subject_alt_names: Vec::new(),
        purpose: LeafPurpose::Client,
    };
    let generated = pki::generate_leaf(&paths, &request)?;
    pki::write_cert_file(&paths.client_cert(name), generated.cert_pem.as_bytes())?;
    pki::write_key_file(&paths.client_key(name), &generated.key_pem, None)?;
    let entry = build_entry(
        "V",
        generated.not_after,
        None,
        generated.serial.replace(':', "").to_ascii_uppercase(),
        old_details.clone(),
    );
    entries.push(entry);
    write_index(&paths, &entries)?;
    append_revoked_list(&paths, &old_serial, now)?;
    if !old_details.local_ip.trim().is_empty()
        && !old_details.local_ip.trim().eq_ignore_ascii_case("dynamic.pool")
    {
        write_static_ip(&settings, name, &old_details.local_ip)?;
    }
    if let Err(err) = save_client_config(state, name).await {
        tracing::warn!(%err, name, "unable to regenerate client config after renew");
    }
    regenerate_crl(&paths, &entries, cfg.easy_rsa_crl_days)?;
    Ok(())
}

pub async fn burn_certificate(state: &AppState, cn: &str, serial: &str, tfa_name: &str) -> Result<()> {
    let _guard = PKI_LOCK.lock().await;
    if !validate_name(cn) {
        bail!("invalid certificate name");
    }
    let settings = settings_of(state);
    let paths = paths_of(&settings);
    let mut entries = read_index(&paths)?;
    let Some(position) = entries.iter().position(|entry| {
        entry.serial.eq_ignore_ascii_case(serial.trim())
            && (entry.details.cn.trim() == cn || entry.details.name.trim() == cn)
    }) else {
        bail!("certificate not found in index");
    };
    if entries[position].status == "V" {
        bail!("revoke the certificate before deleting it");
    }
    let details = entries[position].details.clone();
    let name = if details.name.trim().is_empty() {
        cn.to_string()
    } else {
        details.name.trim().to_string()
    };
    entries.remove(position);
    write_index(&paths, &entries)?;
    let still_valid = entries.iter().any(|entry| {
        entry.status == "V"
            && (entry.details.name.trim() == name || entry.details.cn.trim() == name)
    });
    if still_valid {
        if let Err(err) = save_client_config(state, &name).await {
            tracing::warn!(%err, name, "unable to regenerate client config after burn");
        }
        return Ok(());
    }
    let _ = std::fs::remove_file(paths.client_cert(&name));
    let _ = std::fs::remove_file(paths.client_key(&name));
    let clients_dir = Path::new(&settings.ov_config_path).join("clients");
    let _ = std::fs::remove_file(clients_dir.join(format!("{name}.ovpn")));
    let tfa = if details.tfa_name.trim().is_empty() {
        tfa_name
    } else {
        details.tfa_name.trim()
    };
    remove_two_factor(&settings, &name, tfa);
    let _ = std::fs::remove_file(
        Path::new(&settings.ov_config_path)
            .join("staticclients")
            .join(&name),
    );
    Ok(())
}

/// Render the per-client `.ovpn` file and return its path.
pub async fn save_client_config(state: &AppState, name: &str) -> Result<PathBuf> {
    if !validate_name(name) {
        bail!("invalid certificate name");
    }
    let settings = settings_of(state);
    let paths = paths_of(&settings);
    let ov_path = PathBuf::from(&settings.ov_config_path);

    let mut cfg = db::get_client_config(&state.db)
        .await?
        .unwrap_or_else(db::fallback_client_config);

    cfg.ca = std::fs::read_to_string(paths.ca_cert())
        .with_context(|| format!("unable to read {}", paths.ca_cert().display()))?;
    cfg.ta = std::fs::read_to_string(paths.ta_key())
        .with_context(|| format!("unable to read {}", paths.ta_key().display()))?;
    cfg.cert = std::fs::read_to_string(paths.client_cert(name))
        .with_context(|| format!("unable to read certificate for {name}"))?;
    cfg.key = std::fs::read_to_string(paths.client_key(name))
        .with_context(|| format!("unable to read private key for {name}"))?;

    let server_cfg = db::get_ov_config(&state.db)
        .await?
        .unwrap_or_else(|| db::fallback_ov_config(&state.config));
    cfg.port = server_cfg.port;

    let tpl = state.config.config_dir.join("openvpn-client-config.tpl");
    let dest = ov_path.join("clients").join(format!("{name}.ovpn"));
    conftpl::save_config_template(&tpl, &cfg, &dest)?;
    Ok(dest)
}

pub async fn restart_server() -> Result<()> {
    scripts::run_script("restart.sh", &[], &[]).await
}

pub async fn restart_container(name: &str) -> Result<()> {
    scripts::run_script("restart.sh", &[name.to_string()], &[]).await
}

fn ca_request(cfg: &EasyRSAConfig, common_name: &str, validity_days: i64) -> CaRequest {
    CaRequest {
        common_name: common_name.to_string(),
        organization: Some(cfg.easy_rsa_req_org.clone()),
        organizational_unit: Some(cfg.easy_rsa_req_ou.clone()),
        country: Some(cfg.easy_rsa_req_country.clone()),
        state: Some(cfg.easy_rsa_req_province.clone()),
        locality: Some(cfg.easy_rsa_req_city.clone()),
        validity_days,
    }
}

pub async fn generate_ca(state: &AppState, common_name: &str, validity_days: i64) -> Result<()> {
    let _guard = PKI_LOCK.lock().await;
    let settings = settings_of(state);
    let cfg = easyrsa_config(state).await;
    let paths = paths_of(&settings);
    let name = if common_name.trim().is_empty() {
        "OpenVPN-UI CA"
    } else {
        common_name.trim()
    };
    let days = if validity_days > 0 {
        validity_days
    } else {
        cfg.easy_rsa_ca_expire
    };
    let request = ca_request(&cfg, name, days);
    pki::generate_ca(&paths, &request)?;
    let entries = read_index(&paths)?;
    regenerate_crl(&paths, &entries, cfg.easy_rsa_crl_days)?;
    Ok(())
}

pub async fn import_ca(state: &AppState, cert_pem: &[u8], key_pem: &str) -> Result<()> {
    let _guard = PKI_LOCK.lock().await;
    let settings = settings_of(state);
    let cfg = easyrsa_config(state).await;
    let paths = paths_of(&settings);
    pki::import_ca(&paths, cert_pem, key_pem)?;
    let entries = read_index(&paths)?;
    regenerate_crl(&paths, &entries, cfg.easy_rsa_crl_days)?;
    Ok(())
}

fn generate_server_inner(
    settings: &Settings,
    cfg: &EasyRSAConfig,
    paths: &PkiPaths,
    entries: &mut Vec<IndexEntry>,
) -> Result<()> {
    if !paths.ca_cert().exists() || !paths.ca_key().exists() {
        bail!("CA is not initialized");
    }
    let now = Utc::now();
    let old_serial = entries
        .iter()
        .find(|entry| entry.details.cn.eq_ignore_ascii_case("server") && entry.status == "V")
        .map(|entry| entry.serial.clone());
    let request = LeafRequest {
        common_name: "server".to_string(),
        organization: Some(cfg.easy_rsa_req_org.clone()),
        organizational_unit: Some(cfg.easy_rsa_req_ou.clone()),
        country: Some(cfg.easy_rsa_req_country.clone()),
        state: Some(cfg.easy_rsa_req_province.clone()),
        locality: Some(cfg.easy_rsa_req_city.clone()),
        validity_days: cfg.easy_rsa_cert_expire.clamp(1, 36500),
        subject_alt_names: vec!["server".to_string()],
        purpose: LeafPurpose::Server,
    };
    let generated = pki::generate_leaf(paths, &request)?;
    pki::write_cert_file(&paths.server_cert(), generated.cert_pem.as_bytes())?;
    pki::write_key_file(&paths.server_key(), &generated.key_pem, None)?;
    entries.retain(|entry| {
        !(entry.details.cn.eq_ignore_ascii_case("server")
            || entry.details.name.eq_ignore_ascii_case("server"))
    });
    let details = Details {
        name: "server".to_string(),
        cn: "server".to_string(),
        country: effective(&cfg.easy_rsa_req_country, ""),
        state: effective(&cfg.easy_rsa_req_province, ""),
        city: effective(&cfg.easy_rsa_req_city, ""),
        organisation: effective(&cfg.easy_rsa_req_org, ""),
        organisation_unit: effective(&cfg.easy_rsa_req_ou, ""),
        email: effective(&cfg.easy_rsa_req_email, ""),
        local_ip: String::new(),
        tfa_name: String::new(),
    };
    entries.push(build_entry(
        "V",
        generated.not_after,
        None,
        generated.serial.replace(':', "").to_ascii_uppercase(),
        details,
    ));
    write_index(paths, entries)?;
    if let Some(serial) = old_serial {
        append_revoked_list(paths, &serial, now)?;
    }
    let _ = settings;
    Ok(())
}

pub async fn generate_server(state: &AppState) -> Result<()> {
    let _guard = PKI_LOCK.lock().await;
    let settings = settings_of(state);
    let cfg = easyrsa_config(state).await;
    let paths = paths_of(&settings);
    let mut entries = read_index(&paths)?;
    generate_server_inner(&settings, &cfg, &paths, &mut entries)
}

pub async fn generate_admin(
    state: &AppState,
    common_name: &str,
    subject_alt_names: &str,
    validity_days: i64,
) -> Result<()> {
    let _guard = PKI_LOCK.lock().await;
    let settings = settings_of(state);
    let cfg = easyrsa_config(state).await;
    let paths = paths_of(&settings);
    if !paths.ca_cert().exists() || !paths.ca_key().exists() {
        bail!("CA is not initialized");
    }
    let name = if common_name.trim().is_empty() {
        "openvpn-ui"
    } else {
        common_name.trim()
    };
    let sans: Vec<String> = subject_alt_names
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .collect();
    let days = if validity_days > 0 {
        validity_days
    } else {
        cfg.easy_rsa_cert_expire
    };
    let request = LeafRequest {
        common_name: name.to_string(),
        organization: Some(cfg.easy_rsa_req_org.clone()),
        organizational_unit: Some(cfg.easy_rsa_req_ou.clone()),
        country: Some(cfg.easy_rsa_req_country.clone()),
        state: Some(cfg.easy_rsa_req_province.clone()),
        locality: Some(cfg.easy_rsa_req_city.clone()),
        validity_days: days,
        subject_alt_names: sans,
        purpose: LeafPurpose::Admin,
    };
    let generated = pki::generate_leaf(&paths, &request)?;
    pki::write_cert_file(&paths.admin_cert(), generated.cert_pem.as_bytes())?;
    pki::write_key_file(&paths.admin_key(), &generated.key_pem, None)?;
    Ok(())
}

pub async fn delete_admin(state: &AppState) -> Result<()> {
    let _guard = PKI_LOCK.lock().await;
    let settings = settings_of(state);
    let paths = paths_of(&settings);
    let _ = std::fs::remove_file(paths.admin_cert());
    let _ = std::fs::remove_file(paths.admin_key());
    Ok(())
}

pub async fn import_certificate(
    state: &AppState,
    purpose: LeafPurpose,
    name: &str,
    cert_pem: &[u8],
    key_pem: &str,
) -> Result<()> {
    let _guard = PKI_LOCK.lock().await;
    let settings = settings_of(state);
    let paths = paths_of(&settings);
    let ca_pem = std::fs::read(paths.ca_cert())
        .with_context(|| format!("CA certificate not found at {}", paths.ca_cert().display()))?;
    let meta = pki::validate_imported_cert(cert_pem, key_pem, &ca_pem, purpose)?;
    let cert_pem = cert_pem.to_vec();
    match purpose {
        LeafPurpose::Admin => {
            pki::write_cert_file(&paths.admin_cert(), &cert_pem)?;
            pki::write_key_file(&paths.admin_key(), key_pem, None)?;
        }
        LeafPurpose::Server => {
            let mut entries = read_index(&paths)?;
            pki::write_cert_file(&paths.server_cert(), &cert_pem)?;
            pki::write_key_file(&paths.server_key(), key_pem, None)?;
            entries.retain(|entry| {
                !(entry.details.cn.eq_ignore_ascii_case("server")
                    || entry.details.name.eq_ignore_ascii_case("server"))
            });
            let details = Details {
                name: "server".to_string(),
                cn: "server".to_string(),
                ..Default::default()
            };
            entries.push(build_entry(
                "V",
                meta.not_after.unwrap_or_else(Utc::now),
                None,
                meta.serial.clone(),
                details,
            ));
            write_index(&paths, &entries)?;
        }
        LeafPurpose::Client => {
            let name = if name.trim().is_empty() {
                meta.subject_cn.clone().unwrap_or_default()
            } else {
                name.trim().to_string()
            };
            if !validate_name(&name) {
                bail!("invalid certificate name");
            }
            let mut entries = read_index(&paths)?;
            if entries.iter().any(|entry| {
                entry.details.name.trim() == name || entry.details.cn.trim() == name
            }) {
                bail!("certificate with this name already exists");
            }
            pki::write_cert_file(&paths.client_cert(&name), &cert_pem)?;
            pki::write_key_file(&paths.client_key(&name), key_pem, None)?;
            let details = Details {
                name: name.clone(),
                cn: meta.subject_cn.clone().unwrap_or_else(|| name.clone()),
                ..Default::default()
            };
            entries.push(build_entry(
                "V",
                meta.not_after.unwrap_or_else(Utc::now),
                None,
                meta.serial.clone(),
                details,
            ));
            write_index(&paths, &entries)?;
            if let Err(err) = save_client_config(state, &name).await {
                tracing::warn!(%err, name, "unable to generate client config after import");
            }
        }
    }
    Ok(())
}

pub async fn ca_cert_pem(state: &AppState) -> Result<Vec<u8>> {
    let settings = settings_of(state);
    let paths = paths_of(&settings);
    std::fs::read(paths.ca_cert()).with_context(|| format!("CA certificate not found at {}", paths.ca_cert().display()))
}

pub async fn admin_cert_pem(state: &AppState) -> Result<Vec<u8>> {
    let settings = settings_of(state);
    let paths = paths_of(&settings);
    std::fs::read(paths.admin_cert())
        .with_context(|| format!("admin certificate not found at {}", paths.admin_cert().display()))
}

pub async fn server_cert_pem(state: &AppState) -> Result<Vec<u8>> {
    let settings = settings_of(state);
    let paths = paths_of(&settings);
    std::fs::read(paths.server_cert())
        .with_context(|| format!("server certificate not found at {}", paths.server_cert().display()))
}

/// Maintenance initialization actions.
pub async fn pki_init(state: &AppState, action: &str) -> Result<()> {
    let _guard = PKI_LOCK.lock().await;
    let settings = settings_of(state);
    let cfg = easyrsa_config(state).await;
    let paths = paths_of(&settings);
    match action {
        "copy_vars" => Ok(()),
        "init-pki" => {
            std::fs::create_dir_all(paths.issued_dir())?;
            std::fs::create_dir_all(paths.private_dir())?;
            if !paths.index().exists() {
                pki::write_cert_file(&paths.index(), b"")?;
            }
            Ok(())
        }
        "build_ca" => {
            if paths.ca_cert().exists() || paths.ca_key().exists() {
                bail!("CA already exists");
            }
            let request = ca_request(&cfg, "OpenVPN-UI CA", cfg.easy_rsa_ca_expire);
            pki::generate_ca(&paths, &request)?;
            let entries = read_index(&paths)?;
            regenerate_crl(&paths, &entries, cfg.easy_rsa_crl_days)
        }
        "gen_req" | "build_server" => {
            let mut entries = read_index(&paths)?;
            generate_server_inner(&settings, &cfg, &paths, &mut entries)
        }
        "gen_dh" => pki::generate_dh_params(&paths),
        "gen_ta" => {
            let key = pki::generate_ta_key();
            pki::write_ta_key(&paths, &key)
        }
        "gen_crl" => {
            let entries = read_index(&paths)?;
            regenerate_crl(&paths, &entries, cfg.easy_rsa_crl_days)
        }
        "init_all" => {
            std::fs::create_dir_all(paths.issued_dir())?;
            std::fs::create_dir_all(paths.private_dir())?;
            if !paths.index().exists() {
                pki::write_cert_file(&paths.index(), b"")?;
            }
            if !paths.ca_cert().exists() || !paths.ca_key().exists() {
                let request = ca_request(&cfg, "OpenVPN-UI CA", cfg.easy_rsa_ca_expire);
                pki::generate_ca(&paths, &request)?;
            }
            let mut entries = read_index(&paths)?;
            if !paths.server_cert().exists() || !paths.server_key().exists() {
                generate_server_inner(&settings, &cfg, &paths, &mut entries)?;
            }
            if !paths.ta_key().exists() {
                let key = pki::generate_ta_key();
                pki::write_ta_key(&paths, &key)?;
            }
            if !paths.dh_pem().exists() {
                pki::generate_dh_params(&paths)?;
            }
            let entries = read_index(&paths)?;
            regenerate_crl(&paths, &entries, cfg.easy_rsa_crl_days)
        }
        other => bail!("unknown PKI action: {other}"),
    }
}

fn remove_dir_contents(dir: &Path) -> Result<()> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err.into()),
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            let _ = std::fs::remove_dir_all(path);
        } else {
            let _ = std::fs::remove_file(path);
        }
    }
    Ok(())
}

fn remove_glob(dir: &Path, suffix: &str) -> Result<()> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err.into()),
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file()
            && path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.ends_with(suffix))
        {
            let _ = std::fs::remove_file(path);
        }
    }
    Ok(())
}

/// Maintenance removal actions.
pub async fn delete_pki(state: &AppState, action: &str) -> Result<()> {
    let _guard = PKI_LOCK.lock().await;
    let settings = settings_of(state);
    let paths = paths_of(&settings);
    let clients = Path::new(&settings.ov_config_path).join("clients");
    let static_clients = Path::new(&settings.ov_config_path).join("staticclients");
    match action {
        "remove_pki" => remove_dir_contents(&paths.root),
        "remove_ovpn" => remove_glob(&clients, ".ovpn"),
        "remove_static_clients" => remove_dir_contents(&static_clients),
        "remove_ovpn_db" => {
            let db_path = Path::new(&settings.ov_config_path).join("db").join("data.db");
            if db_path.exists() {
                std::fs::remove_file(db_path)?;
            }
            Ok(())
        }
        "remove_all" => {
            remove_dir_contents(&paths.root)?;
            remove_glob(&clients, ".ovpn")?;
            remove_dir_contents(&static_clients)
        }
        other => bail!("unknown PKI delete action: {other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::RwLock;
    use crate::auth::SessionStore;
    use crate::config::AppConfig;
    use crate::state::GoogleConfig;

    async fn test_state() -> (AppState, PathBuf) {
        let temp = std::env::temp_dir().join(format!("openvpn-ui-certs-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&temp).unwrap();
        let db_path = temp.join("data.db");
        let pool = db::connect(db_path.to_str().unwrap()).await.unwrap();
        let config = AppConfig::load("conf").unwrap();
        let mut settings = db::fallback_settings(&config);
        settings.ov_config_path = temp.join("openvpn").to_str().unwrap().to_string();
        db::insert_default_settings(&pool, &settings).await.unwrap();
        db::insert_easyrsa_config(&pool, &db::fallback_easyrsa_config())
            .await
            .unwrap();
        db::insert_client_config(&pool, &db::fallback_client_config())
            .await
            .unwrap();
        let templates = crate::render::build_templates(std::path::Path::new("views")).unwrap();
        let state = AppState {
            db: pool,
            config,
            global: RwLock::new(settings),
            sessions: SessionStore::new(),
            templates,
            google: GoogleConfig {
                client_id: String::new(),
                client_secret: String::new(),
                redirect_url: String::new(),
                allowed_domains: Vec::new(),
            },
        };
        (state, temp)
    }

    fn client_params(name: &str) -> CreateCertParams {
        CreateCertParams {
            name: name.to_string(),
            static_ip: "10.8.0.5".to_string(),
            passphrase: String::new(),
            expire_days: "30".to_string(),
            email: "alice@example.com".to_string(),
            country: "UA".to_string(),
            province: "KY".to_string(),
            city: "Kyiv".to_string(),
            org: "Test Org".to_string(),
            org_unit: "Test OU".to_string(),
            tfa_name: String::new(),
            tfa_issuer: String::new(),
        }
    }

    #[tokio::test]
    async fn full_pki_lifecycle() {
        let (state, temp) = test_state().await;
        let state = &state;
        let settings = state.settings();
        let paths = PkiPaths::new(&settings.ov_config_path);

        pki_init(state, "init-pki").await.unwrap();
        pki_init(state, "build_ca").await.unwrap();
        pki_init(state, "gen_req").await.unwrap();
        pki_init(state, "gen_ta").await.unwrap();
        pki_init(state, "gen_crl").await.unwrap();
        assert!(paths.ca_cert().exists());
        assert!(paths.ca_key().exists());
        assert!(paths.server_cert().exists());
        assert!(paths.ta_key().exists());
        assert!(paths.crl().exists());

        create_certificate(state, &client_params("alice")).await.unwrap();
        assert!(paths.client_cert("alice").exists());
        assert!(paths.client_key("alice").exists());
        assert!(Path::new(&settings.ov_config_path)
            .join("clients/alice.ovpn")
            .exists());
        assert!(Path::new(&settings.ov_config_path)
            .join("staticclients/alice")
            .exists());

        let inv = inventory(state).await.unwrap();
        assert!(inv.ca.available);
        assert!(inv.ca.has_key);
        assert_eq!(
            inv
                .certificates
                .iter()
                .filter(|cert| cert.purpose == "client")
                .count(),
            1
        );
        assert!(inv.certificates.iter().any(|cert| cert.purpose == "server"));

        let serial = inv
            .certificates
            .iter()
            .find(|cert| cert.purpose == "client")
            .unwrap()
            .serial
            .clone();
        revoke_certificate(state, "alice", &serial, "").await.unwrap();
        let inv = inventory(state).await.unwrap();
        let alice = inv
            .certificates
            .iter()
            .find(|cert| cert.purpose == "client")
            .unwrap();
        assert_eq!(alice.entry_type, "R");
        let crl = std::fs::read_to_string(paths.crl()).unwrap();
        assert!(crl.contains("BEGIN X509 CRL"));

        burn_certificate(state, "alice", &serial, "").await.unwrap();
        assert!(!paths.client_cert("alice").exists());
        assert!(!paths.client_key("alice").exists());

        create_certificate(state, &client_params("bob")).await.unwrap();
        let inv = inventory(state).await.unwrap();
        let bob_serial = inv
            .certificates
            .iter()
            .find(|cert| cert.purpose == "client" && cert.details.name == "bob")
            .unwrap()
            .serial
            .clone();
        renew_certificate(state, "bob", "10.8.0.5", &bob_serial, "").await.unwrap();
        let inv = inventory(state).await.unwrap();
        let bob_entries: Vec<_> = inv
            .certificates
            .iter()
            .filter(|cert| cert.purpose == "client" && cert.details.name == "bob")
            .collect();
        assert_eq!(bob_entries.len(), 2);
        assert!(bob_entries.iter().any(|cert| cert.entry_type == "R"));
        assert!(bob_entries.iter().any(|cert| cert.entry_type == "V"));
        assert!(Path::new(&settings.ov_config_path)
            .join("clients/bob.ovpn")
            .exists());

        generate_admin(state, "openvpn-ui", "vpn.example.com", 30)
            .await
            .unwrap();
        assert!(paths.admin_cert().exists());
        let inv = inventory(state).await.unwrap();
        assert!(inv.certificates.iter().any(|cert| cert.purpose == "admin"));
        delete_admin(state).await.unwrap();
        assert!(!paths.admin_cert().exists());

        delete_pki(state, "remove_pki").await.unwrap();
        assert!(!paths.ca_cert().exists());
        pki_init(state, "init_all").await.unwrap();
        assert!(paths.ca_cert().exists());
        assert!(paths.server_cert().exists());
        assert!(paths.ta_key().exists());
        assert!(paths.dh_pem().exists());
        assert!(paths.crl().exists());

        let _ = std::fs::remove_dir_all(temp);
    }
}
