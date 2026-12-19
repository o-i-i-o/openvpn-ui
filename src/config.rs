//! Minimal INI parser for `conf/app.conf`.
//!
//! The original Go application used Beego's INI reader.  The file format is
//! very small (a flat list of `key = value` pairs), so a dedicated dependency
//! is not necessary.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

#[derive(Debug, Clone)]
pub struct AppConfig {
    values: HashMap<String, String>,
    pub config_dir: PathBuf,
}

impl AppConfig {
    pub fn load(config_dir: impl AsRef<Path>) -> Result<Self> {
        let config_dir = config_dir.as_ref().to_path_buf();
        let file = config_dir.join("app.conf");
        let text = std::fs::read_to_string(&file)
            .with_context(|| format!("unable to read config file {}", file.display()))?;

        let mut values = HashMap::new();
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let key = key.trim().to_ascii_lowercase();
            let value = unquote(value.trim());
            values.insert(key, value);
        }

        Ok(Self { values, config_dir })
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.values
            .get(&key.to_ascii_lowercase())
            .map(String::as_str)
    }

    pub fn get_or(&self, key: &str, default: &str) -> String {
        self.get(key).unwrap_or(default).to_string()
    }

    pub fn get_bool(&self, key: &str, default: bool) -> bool {
        self.get(key)
            .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
            .unwrap_or(default)
    }

    pub fn http_port(&self) -> u16 {
        self.get("httpport")
            .and_then(|v| v.parse().ok())
            .unwrap_or(8080)
    }

    pub fn db_path(&self) -> String {
        self.get_or("dbpath", "./db/data.db")
    }

    pub fn auth_type(&self) -> String {
        self.get_or("authtype", "password").to_ascii_lowercase()
    }

    pub fn ovpn_path(&self) -> String {
        self.get_or("openvpnpath", "./openvpn")
    }

    pub fn easyrsa_path(&self) -> String {
        self.get_or("easyrsapath", "./easy-rsa")
    }

    pub fn mi_address(&self) -> String {
        self.get_or("openvpnmanagementaddress", "openvpn:2080")
    }

    pub fn mi_network(&self) -> String {
        self.get_or("openvpnmanagementnetwork", "tcp")
    }

    pub fn ldap_address(&self) -> Option<String> {
        self.get("ldapaddress").map(str::to_string)
    }

    pub fn ldap_bind_dn(&self) -> Option<String> {
        self.get("ldapbinddn").map(str::to_string)
    }

    pub fn ldap_transport(&self) -> String {
        self.get_or("ldaptransport", "plain")
    }

    pub fn ldap_insecure(&self) -> bool {
        self.get_bool("ldapinsecureskipverify", false)
    }

    pub fn views_dir(&self) -> PathBuf {
        std::env::var_os("OPENVPN_UI_VIEWS")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("views"))
    }
}

fn unquote(value: &str) -> String {
    let value = value.trim();
    if value.len() >= 2 {
        let bytes = value.as_bytes();
        if (bytes[0] == b'"' && bytes[value.len() - 1] == b'"')
            || (bytes[0] == b'\'' && bytes[value.len() - 1] == b'\'')
        {
            return value[1..value.len() - 1].to_string();
        }
    }
    value.to_string()
}
