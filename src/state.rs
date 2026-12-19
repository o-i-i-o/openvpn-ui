//! Global application state shared by all request handlers.

use std::sync::RwLock;

use minijinja::Environment;
use sqlx::SqlitePool;

use crate::auth::SessionStore;
use crate::config::AppConfig;
use crate::models::Settings;

#[derive(Debug, Clone)]
pub struct GoogleConfig {
    pub client_id: String,
    pub client_secret: String,
    pub redirect_url: String,
    pub allowed_domains: Vec<String>,
}

impl GoogleConfig {
    pub fn from_env() -> Self {
        let allowed_domains = std::env::var("ALLOWED_DOMAINS")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        Self {
            client_id: std::env::var("GOOGLE_CLIENT_ID").unwrap_or_default(),
            client_secret: std::env::var("GOOGLE_CLIENT_SECRET").unwrap_or_default(),
            redirect_url: std::env::var("GOOGLE_REDIRECT_URL").unwrap_or_default(),
            allowed_domains,
        }
    }
}

pub struct AppState {
    pub db: SqlitePool,
    pub config: AppConfig,
    pub global: RwLock<Settings>,
    pub sessions: SessionStore,
    pub templates: Environment<'static>,
    pub google: GoogleConfig,
}

impl AppState {
    pub fn settings(&self) -> Settings {
        self.global.read().unwrap().clone()
    }

    pub fn set_settings(&self, settings: Settings) {
        *self.global.write().unwrap() = settings;
    }
}
