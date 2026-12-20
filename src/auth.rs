//! Authentication, password hashing and server-side sessions.

use std::collections::HashMap;
use std::sync::RwLock;

use anyhow::{anyhow, Result};
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::Argon2;
use chrono::{Duration, Utc};
use serde_json::Value;
use uuid::Uuid;

use crate::models::{Flash, User};

pub fn hash_password(password: &str) -> Result<String> {
    let argon2 = Argon2::default();
    let hash = argon2
        .hash_password(password.as_bytes())
        .map_err(|e| anyhow!("unable to hash password: {e}"))?;
    Ok(hash.to_string())
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    if hash.starts_with("$argon2") {
        Argon2::default()
            .verify_password(password.as_bytes(), hash)
            .is_ok()
    } else if hash.starts_with("$2a$") || hash.starts_with("$2b$") || hash.starts_with("$2y$") {
        bcrypt::verify(password, hash).unwrap_or(false)
    } else {
        false
    }
}

#[derive(Debug, Clone)]
pub struct Session {
    pub user_id: Option<i64>,
    pub flash: Vec<Flash>,
    pub oauth_state: Option<String>,
    pub expires: chrono::DateTime<Utc>,
}

#[derive(Default)]
pub struct SessionStore {
    inner: RwLock<HashMap<String, Session>>,
}

impl SessionStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn new_session() -> Session {
        Session {
            user_id: None,
            flash: Vec::new(),
            oauth_state: None,
            expires: Utc::now() + Duration::days(7),
        }
    }

    /// Return the existing valid token, or create a fresh anonymous session.
    pub fn ensure(&self, token: Option<&str>) -> String {
        if let Some(token) = token {
            let guard = self.inner.read().unwrap();
            if let Some(session) = guard.get(token) {
                if session.expires > Utc::now() {
                    return token.to_string();
                }
            }
        }
        let token = Uuid::new_v4().to_string();
        let mut guard = self.inner.write().unwrap();
        if guard.len() > 1024 {
            let now = Utc::now();
            guard.retain(|_, s| s.expires > now);
        }
        guard.insert(token.clone(), Self::new_session());
        token
    }

    pub fn user_id(&self, token: &str) -> Option<i64> {
        self.inner
            .read()
            .unwrap()
            .get(token)
            .filter(|s| s.expires > Utc::now())
            .and_then(|s| s.user_id)
    }

    pub fn set_user(&self, token: &str, user_id: Option<i64>) {
        let mut guard = self.inner.write().unwrap();
        if let Some(session) = guard.get_mut(token) {
            session.user_id = user_id;
            session.expires = Utc::now() + Duration::days(7);
        }
    }

    pub fn push_flash(&self, token: &str, kind: &str, key: &str, args: Vec<String>) {
        let mut guard = self.inner.write().unwrap();
        if let Some(session) = guard.get_mut(token) {
            session.flash.push(Flash {
                kind: kind.to_string(),
                key: key.to_string(),
                args,
                message: String::new(),
            });
        }
    }

    pub fn push_flash_message(&self, token: &str, kind: &str, message: impl Into<String>) {
        let mut guard = self.inner.write().unwrap();
        if let Some(session) = guard.get_mut(token) {
            session.flash.push(Flash {
                kind: kind.to_string(),
                key: String::new(),
                args: Vec::new(),
                message: message.into(),
            });
        }
    }

    pub fn take_flash(&self, token: &str) -> Option<Flash> {
        let mut guard = self.inner.write().unwrap();
        let session = guard.get_mut(token)?;
        if session.flash.is_empty() {
            None
        } else {
            Some(session.flash.remove(0))
        }
    }

    pub fn set_oauth_state(&self, token: &str, state: Option<String>) {
        let mut guard = self.inner.write().unwrap();
        if let Some(session) = guard.get_mut(token) {
            session.oauth_state = state;
        }
    }

    pub fn take_oauth_state(&self, token: &str) -> Option<String> {
        let mut guard = self.inner.write().unwrap();
        guard.get_mut(token).and_then(|s| s.oauth_state.take())
    }
}

/// Turn a flash message into its localized string.
pub fn localize_flash(mut flash: Flash, locale: &str) -> Flash {
    if flash.message.is_empty() && !flash.key.is_empty() {
        let args: Vec<Value> = flash
            .args
            .iter()
            .map(|a| Value::String(a.clone()))
            .collect();
        flash.message = crate::i18n::translate(locale, &flash.key, &args);
    }
    flash
}

/// Web UI authentication settings only override app.conf after they have been
/// explicitly saved from the Authentication page.
async fn db_auth_overrides_enabled(state: &crate::state::AppState) -> bool {
    crate::db::get_config_value(&state.db, "auth.db_override", "false").await == "true"
}

/// Authenticate against the configured backend (`password` or `ldap`).
pub async fn authenticate(
    state: &crate::state::AppState,
    login: &str,
    password: &str,
) -> Result<User> {
    let auth_type = if db_auth_overrides_enabled(state).await {
        crate::db::get_config_value(
            &state.db,
            "auth.module.type",
            &state.config.auth_type(),
        )
        .await
    } else {
        state.config.auth_type()
    }
    .to_ascii_lowercase();
    if auth_type == "ldap" {
        authenticate_ldap(state, login, password).await
    } else {
        authenticate_simple(state, login, password).await
    }
}

async fn authenticate_simple(
    state: &crate::state::AppState,
    login: &str,
    password: &str,
) -> Result<User> {
    let user = crate::db::get_user_by_login(&state.db, login)
        .await?
        .ok_or_else(|| anyhow!("invalid login or password"))?;
    if user.id < 1 {
        return Err(anyhow!("invalid login or password"));
    }
    let password = password.to_string();
    let hash = user.password.clone();
    let valid = tokio::task::spawn_blocking(move || verify_password(&password, &hash))
        .await
        .unwrap_or(false);
    if valid {
        Ok(user)
    } else {
        Err(anyhow!("invalid login or password"))
    }
}

async fn authenticate_ldap(
    state: &crate::state::AppState,
    login: &str,
    password: &str,
) -> Result<User> {
    use ldap3::{LdapConnAsync, LdapConnSettings};

    let overrides = db_auth_overrides_enabled(state).await;
    let address = if overrides {
        let value = crate::db::get_config_value(&state.db, "auth.ldap.address", "").await;
        if value.is_empty() {
            state.config.ldap_address().unwrap_or_default()
        } else {
            value
        }
    } else {
        state.config.ldap_address().unwrap_or_default()
    };
    if address.is_empty() {
        return Err(anyhow!("LDAP address is not configured"));
    }
    let transport = if overrides {
        let value = crate::db::get_config_value(
            &state.db,
            "auth.ldap.transport",
            &state.config.ldap_transport(),
        )
        .await;
        if value.is_empty() {
            state.config.ldap_transport()
        } else {
            value
        }
    } else {
        state.config.ldap_transport()
    };
    let scheme = if transport == "tls" { "ldaps" } else { "ldap" };
    let url = format!("{scheme}://{address}");

    let mut settings = LdapConnSettings::new();
    if transport == "starttls" {
        settings = settings.set_starttls(true);
    }
    let insecure = if overrides {
        crate::db::get_config_value(&state.db, "auth.ldap.insecure", "false").await == "true"
    } else {
        state.config.ldap_insecure()
    };
    if insecure {
        settings = settings.set_no_tls_verify(true);
    }

    let (conn, mut ldap) = LdapConnAsync::with_settings(settings, &url)
        .await
        .map_err(|e| anyhow!("LDAP connection failed: {e}"))?;
    ldap3::drive!(conn);

    let bind_template = if overrides {
        let value = crate::db::get_config_value(&state.db, "auth.ldap.bind_dn", "").await;
        if value.is_empty() {
            state.config.ldap_bind_dn().unwrap_or_default()
        } else {
            value
        }
    } else {
        state.config.ldap_bind_dn().unwrap_or_default()
    };
    let bind_dn = if bind_template.contains("%s") {
        bind_template.replacen("%s", login, 1)
    } else {
        bind_template
    };

    let bind_result = ldap.simple_bind(&bind_dn, password).await;
    let _ = ldap.unbind().await;
    let result = bind_result.map_err(|e| anyhow!("LDAP bind failed: {e}"))?;
    if result.rc != 0 {
        return Err(anyhow!("invalid login or password"));
    }

    if let Some(user) = crate::db::get_user_by_login(&state.db, login).await? {
        Ok(user)
    } else {
        let user = User {
            login: login.to_string(),
            name: login.to_string(),
            email: format!("{login}@localhost"),
            allowed: true,
            ..Default::default()
        };
        let id = crate::db::insert_user(&state.db, &user).await?;
        Ok(User { id, ..user })
    }
}
