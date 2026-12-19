//! Certificate index parsing and EasyRSA script orchestration.

use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use chrono::{DateTime, Duration, NaiveDateTime, TimeZone, Utc};

use crate::models::{Cert, Details};
use crate::state::AppState;
use crate::{conftpl, db, scripts};

pub fn validate_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains(char::is_whitespace)
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && !name.contains('\0')
}

pub fn read_certs(path: &Path) -> Result<Vec<Cert>> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("unable to read certificate index {}", path.display()))?;
    let mut certs = Vec::new();
    for line in text.lines() {
        let line = line.trim_matches(['\r', '\n']);
        if line.trim().is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() != 6 {
            return Err(anyhow!(
                "incorrect number of fields in index line (expected 6, found {})",
                fields.len()
            ));
        }
        let expiration_t = parse_index_time(fields[1]);
        let revocation_t = if fields[2].is_empty() {
            None
        } else {
            parse_index_time(fields[2])
        };
        let now = Utc::now();
        let is_expiring = expiration_t
            .map(|t| now + Duration::days(30) > t)
            .unwrap_or(false);
        certs.push(Cert {
            entry_type: fields[0].to_string(),
            expiration: fields[1].to_string(),
            expiration_t,
            is_expiring,
            revocation: fields[2].to_string(),
            revocation_t,
            serial: fields[3].to_string(),
            file_name: fields[4].to_string(),
            details: parse_details(fields[5]),
        });
    }
    Ok(certs)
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

pub async fn create_certificate(state: &AppState, params: &CreateCertParams) -> Result<()> {
    if !validate_name(&params.name) {
        return Err(anyhow!("invalid certificate name"));
    }
    let settings = state.settings();
    let path = Path::new(&settings.ov_config_path).join("pki/index.txt");
    let certs = read_certs(&path).unwrap_or_default();
    if certs.iter().any(|v| v.details.name == params.name) {
        return Err(anyhow!(
            "There is already a valid or invalid certificate for the name \"{}\"",
            params.name
        ));
    }

    let have_ip = !params.static_ip.is_empty();
    let has_pass = !params.passphrase.is_empty();
    let static_ip = if have_ip {
        params.static_ip.clone()
    } else {
        "dynamic.pool".to_string()
    };

    let envs = vec![
        ("KEY_NAME", params.name.clone()),
        ("TFA_NAME", params.tfa_name.clone()),
        ("TFA_ISSUER", params.tfa_issuer.clone()),
        ("EASYRSA_CERT_EXPIRE", params.expire_days.clone()),
        ("EASYRSA_REQ_EMAIL", params.email.clone()),
        ("EASYRSA_REQ_COUNTRY", params.country.clone()),
        ("EASYRSA_REQ_PROVINCE", params.province.clone()),
        ("EASYRSA_REQ_CITY", params.city.clone()),
        ("EASYRSA_REQ_ORG", params.org.clone()),
        ("EASYRSA_REQ_OU", params.org_unit.clone()),
    ];

    let mut args = vec![params.name.clone(), static_ip.clone()];
    if has_pass {
        args.push(params.passphrase.clone());
    }
    scripts::run_script("genclient.sh", &args, &envs).await?;

    if have_ip {
        // Mirrors the original behaviour: the server reads static reservations
        // from its client-config-dir.
        let path = PathBuf::from("/etc/openvpn/staticclients").join(&params.name);
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::write(
            &path,
            format!("ifconfig-push {} 255.255.255.0\n", params.static_ip),
        )
        .with_context(|| format!("unable to write static client file {}", path.display()))?;
    }
    Ok(())
}

pub async fn revoke_certificate(name: &str, serial: &str, tfa_name: &str) -> Result<()> {
    if !validate_name(name) {
        return Err(anyhow!("invalid certificate name"));
    }
    let envs = vec![
        ("KEY_NAME", name.to_string()),
        ("TFA_NAME", tfa_name.to_string()),
    ];
    scripts::run_script("revoke.sh", &[name.to_string(), serial.to_string()], &envs).await
}

pub async fn renew_certificate(
    name: &str,
    local_ip: &str,
    serial: &str,
    tfa_name: &str,
) -> Result<()> {
    if !validate_name(name) {
        return Err(anyhow!("invalid certificate name"));
    }
    let envs = vec![
        ("KEY_NAME", name.to_string()),
        ("TFA_NAME", tfa_name.to_string()),
    ];
    scripts::run_script(
        "renew.sh",
        &[name.to_string(), local_ip.to_string(), serial.to_string()],
        &envs,
    )
    .await
}

pub async fn burn_certificate(cn: &str, serial: &str, tfa_name: &str) -> Result<()> {
    if !validate_name(cn) {
        return Err(anyhow!("invalid certificate name"));
    }
    let envs = vec![("TFA_NAME", tfa_name.to_string())];
    scripts::run_script("rmcert.sh", &[cn.to_string(), serial.to_string()], &envs).await
}

pub async fn restart_server() -> Result<()> {
    scripts::run_script("restart.sh", &[], &[]).await
}

pub async fn delete_pki(name: &str) -> Result<()> {
    scripts::run_script("remove.sh", &[name.to_string()], &[]).await
}

pub async fn init_pki(name: &str) -> Result<()> {
    scripts::run_script("generate_ca_and_server_certs.sh", &[name.to_string()], &[]).await
}

pub async fn restart_container(name: &str) -> Result<()> {
    scripts::run_script("restart.sh", &[name.to_string()], &[]).await
}

/// Render the per-client `.ovpn` file and return its path.
pub async fn save_client_config(state: &AppState, name: &str) -> Result<PathBuf> {
    if !validate_name(name) {
        return Err(anyhow!("invalid certificate name"));
    }
    let settings = state.settings();
    let ov_path = PathBuf::from(&settings.ov_config_path);
    let pki = ov_path.join("pki");

    let mut cfg = db::get_client_config(&state.db)
        .await?
        .unwrap_or_else(db::fallback_client_config);

    cfg.ca =
        std::fs::read_to_string(pki.join("ca.crt")).with_context(|| "unable to read pki/ca.crt")?;
    cfg.ta =
        std::fs::read_to_string(pki.join("ta.key")).with_context(|| "unable to read pki/ta.key")?;
    cfg.cert = std::fs::read_to_string(pki.join("issued").join(format!("{name}.crt")))
        .with_context(|| format!("unable to read certificate for {name}"))?;
    cfg.key = std::fs::read_to_string(pki.join("private").join(format!("{name}.key")))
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
