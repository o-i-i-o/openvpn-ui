//! OpenVPN UI — Rust backend entry point.

mod auth;
mod certs;
mod config;
mod conftpl;
mod db;
mod handlers;
mod i18n;
mod mi;
mod models;
mod pki;
mod render;
mod scripts;
mod state;
mod sysinfo;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use anyhow::{anyhow, Context, Result};
use axum::extract::DefaultBodyLimit;
use axum::routing::{get, post};
use axum::Router;
use tower_http::compression::CompressionLayer;
use tower_http::services::ServeDir;
use tower_http::trace::TraceLayer;
use tracing_subscriber::EnvFilter;

use crate::config::AppConfig;
use crate::state::{AppState, GoogleConfig};

rust_i18n::i18n!("locales", fallback = "en");

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let config_dir = parse_config_dir();
    let config_file = config_dir.join("app.conf");
    println!("Config file: {}", config_file.display());
    let config = AppConfig::load(&config_dir)?;

    let pool = db::connect(&config.db_path()).await?;
    let settings = init_settings(&pool, &config).await?;
    init_admin(&pool).await?;
    init_ov_config(&pool, &config_dir, &settings, &config).await?;
    init_client_config(&pool, &config_dir, &settings, &config).await?;
    init_easyrsa_config(&pool, &config_dir, &settings, &config).await?;

    let views_dir = config.views_dir();
    let templates = render::build_templates(&views_dir)?;
    let google = GoogleConfig::from_env();

    let state = Arc::new(AppState {
        db: pool,
        config,
        global: RwLock::new(settings),
        sessions: auth::SessionStore::new(),
        templates,
        google,
    });

    let app = build_router(state.clone());
    let addr = SocketAddr::from(([0, 0, 0, 0], state.config.http_port()));
    tracing::info!(%addr, "OpenVPN UI listening");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

fn parse_config_dir() -> PathBuf {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "-config" || arg == "--config" {
            if let Some(value) = args.next() {
                return PathBuf::from(value);
            }
        } else if let Some(value) = arg.strip_prefix("-config=") {
            return PathBuf::from(value);
        } else if let Some(value) = arg.strip_prefix("--config=") {
            return PathBuf::from(value);
        }
    }
    PathBuf::from("conf")
}

async fn init_settings(pool: &sqlx::SqlitePool, config: &AppConfig) -> Result<models::Settings> {
    if let Some(settings) = db::get_settings(pool).await? {
        return Ok(settings);
    }
    let settings = db::fallback_settings(config);
    db::insert_default_settings(pool, &settings).await?;
    db::get_settings(pool)
        .await?
        .ok_or_else(|| anyhow!("unable to load default settings"))
}

async fn init_admin(pool: &sqlx::SqlitePool) -> Result<()> {
    if db::get_user_by_name(pool, "Administrator").await?.is_some() {
        return Ok(());
    }
    let login = std::env::var("OPENVPN_ADMIN_USERNAME").unwrap_or_default();
    let password = std::env::var("OPENVPN_ADMIN_PASSWORD").unwrap_or_default();
    let hash = auth::hash_password(&password).unwrap_or_default();
    let user = models::User {
        login,
        is_admin: true,
        name: "Administrator".into(),
        email: "root@localhost".into(),
        password: hash,
        ..Default::default()
    };
    db::insert_user(pool, &user).await?;
    tracing::info!("Default admin account created");
    Ok(())
}

async fn write_missing_template(
    tpl_path: &Path,
    context: &impl serde::Serialize,
    dest: &Path,
) -> Result<()> {
    if !dest.exists() {
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if tpl_path.exists() {
            conftpl::save_config_template(tpl_path, context, dest)
                .with_context(|| format!("unable to write {}", dest.display()))?;
        } else {
            tracing::warn!(path = %tpl_path.display(), "config template missing; skipping");
        }
    }
    Ok(())
}

async fn init_ov_config(
    pool: &sqlx::SqlitePool,
    config_dir: &Path,
    settings: &models::Settings,
    config: &AppConfig,
) -> Result<()> {
    if db::get_ov_config(pool).await?.is_none() {
        db::insert_ov_config(pool, &db::fallback_ov_config(config)).await?;
    }
    if let Some(cfg) = db::get_ov_config(pool).await? {
        let dest = PathBuf::from(&settings.ov_config_path).join("server.conf");
        write_missing_template(&config_dir.join("openvpn-server-config.tpl"), &cfg, &dest).await?;
    }
    Ok(())
}

async fn init_client_config(
    pool: &sqlx::SqlitePool,
    config_dir: &Path,
    settings: &models::Settings,
    _config: &AppConfig,
) -> Result<()> {
    if db::get_client_config(pool).await?.is_none() {
        db::insert_client_config(pool, &db::fallback_client_config()).await?;
    }
    if let Some(cfg) = db::get_client_config(pool).await? {
        let dest = PathBuf::from(&settings.ov_config_path).join("config/client.conf");
        write_missing_template(&config_dir.join("openvpn-client-config.tpl"), &cfg, &dest).await?;
    }
    Ok(())
}

async fn init_easyrsa_config(
    pool: &sqlx::SqlitePool,
    _config_dir: &Path,
    _settings: &models::Settings,
    _config: &AppConfig,
) -> Result<()> {
    if db::get_easyrsa_config(pool).await?.is_none() {
        db::insert_easyrsa_config(pool, &db::fallback_easyrsa_config()).await?;
    }
    Ok(())
}

fn build_router(state: Arc<AppState>) -> Router {
    let api = Router::new()
        .route(
            "/api/v1/session",
            get(handlers::api_session_get).delete(handlers::api_session_kill),
        )
        .route("/api/v1/sysload", get(handlers::api_sysload))
        .route(
            "/api/v1/signal",
            post(handlers::api_signal).delete(handlers::api_signal),
        )
        .route(
            "/signal",
            post(handlers::api_signal).delete(handlers::api_signal),
        );

    Router::new()
        .route("/", get(handlers::index))
        .route(
            "/login",
            get(handlers::login_get).post(handlers::login_post),
        )
        .route("/logout", get(handlers::logout))
        .route("/auth/google", get(handlers::google_login))
        .route("/auth/google/callback", get(handlers::google_callback))
        .route(
            "/profile",
            get(handlers::profile_get).post(handlers::profile_post),
        )
        .route("/profile/create", post(handlers::profile_create))
        .route("/profile/delete/{key}", get(handlers::profile_delete))
        .route("/profile/edit/{key}", post(handlers::profile_edit))
        .route(
            "/settings",
            get(handlers::settings_get).post(handlers::settings_post),
        )
        .route(
            "/ov/config",
            get(handlers::ov_config_get).post(handlers::ov_config_post),
        )
        .route("/ov/config/edit", post(handlers::ov_config_edit))
        .route(
            "/ov/clientconfig",
            get(handlers::ov_client_get).post(handlers::ov_client_post),
        )
        .route("/ov/clientconfig/edit", post(handlers::ov_client_edit))
        .route(
            "/easyrsa/config",
            get(handlers::easyrsa_get).post(handlers::easyrsa_post),
        )
        .route("/dangerzone", get(handlers::danger_get))
        .route("/logs", get(handlers::logs_get))
        .route("/certificates", get(handlers::certificates_get))
        .route(
            "/users",
            get(handlers::users_get).post(handlers::users_post),
        )
        .route("/users/import", post(handlers::users_import))
        .route(
            "/certificates/server/download",
            get(handlers::certificates_server_download),
        )
        .route(
            "/certificates/ca/generate",
            post(handlers::certificates_ca_generate),
        )
        .route(
            "/certificates/ca/import",
            post(handlers::certificates_ca_import),
        )
        .route(
            "/certificates/ca/download",
            get(handlers::certificates_ca_download),
        )
        .route(
            "/certificates/server/generate",
            post(handlers::certificates_server_generate),
        )
        .route(
            "/certificates/admin/generate",
            post(handlers::certificates_admin_generate),
        )
        .route(
            "/certificates/admin/delete",
            post(handlers::certificates_admin_delete),
        )
        .route(
            "/certificates/admin/download",
            get(handlers::certificates_admin_download),
        )
        .route(
            "/certificates/import",
            post(handlers::certificates_import),
        )
        .route(
            "/certificates/restart",
            get(handlers::certificates_restart).post(handlers::certificates_restart),
        )
        .route(
            "/certificates/revoke/{key}/{serial}/{tfaname}",
            get(handlers::certificates_revoke),
        )
        .route(
            "/certificates/burn/{key}/{serial}/{tfaname}",
            get(handlers::certificates_burn),
        )
        .route(
            "/certificates/renew/{key}/{localip}/{serial}/{tfaname}",
            get(handlers::certificates_renew),
        )
        .route("/certificates/{key}", get(handlers::certificates_download))
        .route(
            "/displayimage/{imageName}",
            get(handlers::certificates_image),
        )
        .route("/pki/delete/{key}", get(handlers::pki_delete))
        .route("/pki/init/{key}", get(handlers::pki_init))
        .route("/container/restart/{key}", get(handlers::container_restart))
        .route("/language/{locale}", get(handlers::set_language))
        .merge(api)
        .nest_service("/static", ServeDir::new("static"))
        .nest_service("/swagger", ServeDir::new("swagger"))
        .layer(DefaultBodyLimit::max(4 * 1024 * 1024))
        .layer(CompressionLayer::new().gzip(true))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
        .fallback(|| async { (axum::http::StatusCode::NOT_FOUND, "Not Found") })
}
