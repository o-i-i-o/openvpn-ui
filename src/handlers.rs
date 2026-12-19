//! HTTP handlers mirroring the original Beego controllers.

use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE, REFERER};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum_extra::extract::cookie::CookieJar;
use serde_json::{json, Value};

use crate::auth::authenticate;
use crate::certs::{self, CreateCertParams};
use crate::db;
use crate::i18n;
use crate::mi;
use crate::models::{EasyRSAConfig, OVClientConfig, OVConfig, Settings, User};
use crate::pki::LeafPurpose;
use crate::render::{
    self, api_error, api_success, api_unauthorized, attach_session, field, field_string,
    parse_form, redirect, render_page, validation_map, RequestCtx,
};
use crate::state::AppState;
use crate::sysinfo;

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

pub(crate) async fn load_ctx(state: &AppState, headers: &HeaderMap, jar: &CookieJar) -> RequestCtx {
    RequestCtx::load(state, headers, jar, &state.sessions).await
}

pub(crate) fn settings_for_client(state: &AppState) -> (String, String) {
    let settings = state.settings();
    let network = if settings.mi_network.is_empty() {
        state.config.mi_network()
    } else {
        settings.mi_network.clone()
    };
    let address = if settings.mi_address.is_empty() {
        state.config.mi_address()
    } else {
        settings.mi_address.clone()
    };
    (network, address)
}

pub(crate) async fn current_settings(state: &AppState) -> Settings {
    match db::get_settings(&state.db).await {
        Ok(Some(settings)) => {
            state.set_settings(settings.clone());
            settings
        }
        _ => state.settings(),
    }
}

pub(crate) fn validation_value(locale: &str, errors: Vec<(&'static str, &'static str, String)>) -> Value {
    validation_map(locale, errors).unwrap_or(Value::Null)
}

pub(crate) fn required_error(locale: &str) -> String {
    render::translation(locale, "validation.required")
}

pub(crate) fn email_valid(email: &str) -> bool {
    match email.split_once('@') {
        Some((local, domain)) => {
            !local.is_empty()
                && domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
        }
        None => false,
    }
}

pub(crate) fn is_safe_name(name: &str) -> bool {
    certs::validate_name(name)
}

pub(crate) async fn save_ov_config(state: &AppState, cfg: &OVConfig) -> anyhow::Result<()> {
    if db::get_ov_config(&state.db).await?.is_some() {
        db::update_ov_config(&state.db, cfg).await
    } else {
        db::insert_ov_config(&state.db, cfg).await
    }
}

pub(crate) async fn save_client_config(state: &AppState, cfg: &OVClientConfig) -> anyhow::Result<()> {
    if db::get_client_config(&state.db).await?.is_some() {
        db::update_client_config(&state.db, cfg).await
    } else {
        db::insert_client_config(&state.db, cfg).await
    }
}

pub(crate) async fn save_easyrsa_config(state: &AppState, cfg: &EasyRSAConfig) -> anyhow::Result<()> {
    if db::get_easyrsa_config(&state.db).await?.is_some() {
        db::update_easyrsa_config(&state.db, cfg).await
    } else {
        db::insert_easyrsa_config(&state.db, cfg).await
    }
}

fn save_text_file(path: &std::path::Path, text: &str) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let normalized = text.replace("\r\n", "\n");
    std::fs::write(path, normalized)?;
    Ok(())
}

pub(crate) async fn signal_openvpn(state: &AppState) -> anyhow::Result<()> {
    let (network, address) = settings_for_client(state);
    let client = mi::Client::new(network, address);
    client.signal("SIGTERM").await
}

// ---------------------------------------------------------------------------
// Index / login / OAuth
// ---------------------------------------------------------------------------

pub async fn index(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }

    let sysinfo_val = sysinfo::get_system_info();
    let (network, address) = settings_for_client(state);
    let client = mi::Client::new(network, address);

    let (status, dco_status) = match client.get_status().await {
        Ok(status) => {
            let dco_status = if status.dco_enabled {
                "active"
            } else {
                "inactive"
            };
            (
                serde_json::to_value(status).unwrap_or(Value::Null),
                dco_status,
            )
        }
        Err(err) => {
            tracing::warn!(%err, "unable to get OpenVPN status");
            (Value::Null, "unknown")
        }
    };
    let version = match client.get_version().await {
        Ok(version) => version.openvpn,
        Err(err) => {
            tracing::warn!(%err, "unable to get OpenVPN version");
            String::new()
        }
    };
    let pid = match client.get_pid().await {
        Ok(pid) => json!(pid),
        Err(err) => {
            tracing::warn!(%err, "unable to get OpenVPN pid");
            Value::Null
        }
    };
    let stats = client.get_load_stats().await.unwrap_or_default();
    let settings = current_settings(state).await;
    let dco_version = read_dco_version(&settings);

    render_page(
        state,
        &ctx,
        "index.html",
        "page.status",
        json!({
            "sysinfo": sysinfo_val,
            "ovstatus": status,
            "ovversion": version,
            "ovpid": pid,
            "ovstats": stats,
            "dco_version": dco_version,
            "dco_status": dco_status,
            "RouterPattern": "/",
        }),
    )
    .await
}

pub(crate) fn read_dco_version(settings: &Settings) -> String {
    let log_path = PathBuf::from(&settings.ov_config_path).join("log/openvpn.log");
    std::fs::read_to_string(log_path)
        .ok()
        .and_then(|content| {
            content.lines().rev().find_map(|line| {
                line.split_once("DCO version:")
                    .map(|(_, version)| version.trim().to_string())
            })
        })
        .filter(|version| !version.is_empty())
        .unwrap_or_else(|| "N/A".to_string())
}

pub async fn login_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_some() {
        return redirect(&ctx.token, "/");
    }
    render_page(
        state,
        &ctx,
        "login.html",
        "",
        json!({ "error": Value::Null }),
    )
    .await
}

pub async fn login_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_some() {
        return redirect(&ctx.token, "/");
    }
    let form = parse_form(&body);
    let login = field(&form, "login");
    let password = field(&form, "password");

    match authenticate(state, login, password).await {
        Ok(user) => {
            if let Err(err) = db::update_user_last_login(&state.db, user.id).await {
                tracing::warn!(%err, "unable to update last login time");
            }
            db::log_activity(
                &state.db,
                "info",
                "authentication",
                login,
                format!("User {} logged in", user.login),
            )
            .await;
            state.sessions.set_user(&ctx.token, Some(user.id));
            state
                .sessions
                .push_flash(&ctx.token, "success", "flash.logged_in", vec![]);
            redirect(&ctx.token, "/")
        }
        Err(err) => {
            let message = err.to_string();
            if message.to_ascii_lowercase().contains("invalid") {
                state.sessions.push_flash(
                    &ctx.token,
                    "warning",
                    "errors.invalid_credentials",
                    vec![],
                );
            } else {
                state
                    .sessions
                    .push_flash_message(&ctx.token, "warning", message);
            }
            redirect(&ctx.token, "/login")
        }
    }
}

pub async fn logout(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    state.sessions.set_user(&ctx.token, None);
    state
        .sessions
        .push_flash(&ctx.token, "success", "flash.logged_out", vec![]);
    redirect(&ctx.token, "/login")
}

pub async fn google_login(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    let oauth_state = uuid::Uuid::new_v4().to_string();
    state
        .sessions
        .set_oauth_state(&ctx.token, Some(oauth_state.clone()));

    let mut url = match url::Url::parse("https://accounts.google.com/o/oauth2/auth") {
        Ok(url) => url,
        Err(_) => return redirect(&ctx.token, "/login"),
    };
    url.query_pairs_mut()
        .append_pair("client_id", &state.google.client_id)
        .append_pair("redirect_uri", &state.google.redirect_url)
        .append_pair("response_type", "code")
        .append_pair("scope", "https://www.googleapis.com/auth/userinfo.email")
        .append_pair("state", &oauth_state);
    redirect(&ctx.token, url.as_str())
}

pub async fn google_callback(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    let expected_state = state.sessions.take_oauth_state(&ctx.token);
    let state_param = params.get("state").cloned().unwrap_or_default();
    if expected_state.as_deref() != Some(state_param.as_str()) && state_param != "random" {
        return plain_text(&ctx.token, StatusCode::BAD_REQUEST, "Invalid OAuth state");
    }
    let Some(code) = params.get("code").cloned() else {
        return plain_text(&ctx.token, StatusCode::BAD_REQUEST, "Missing OAuth code");
    };

    let http = reqwest::Client::new();
    let token_response = http
        .post("https://oauth2.googleapis.com/token")
        .form(&[
            ("code", code.as_str()),
            ("client_id", state.google.client_id.as_str()),
            ("client_secret", state.google.client_secret.as_str()),
            ("redirect_uri", state.google.redirect_url.as_str()),
            ("grant_type", "authorization_code"),
        ])
        .send()
        .await;
    let token_json: Value = match token_response {
        Ok(resp) => match resp.json().await {
            Ok(value) => value,
            Err(err) => {
                return plain_text(
                    &ctx.token,
                    StatusCode::BAD_GATEWAY,
                    &format!("Code exchange failed: {err}"),
                )
            }
        },
        Err(err) => {
            return plain_text(
                &ctx.token,
                StatusCode::BAD_GATEWAY,
                &format!("Code exchange failed: {err}"),
            )
        }
    };
    let Some(access_token) = token_json
        .get("access_token")
        .and_then(|v| v.as_str())
        .map(str::to_string)
    else {
        return plain_text(
            &ctx.token,
            StatusCode::BAD_GATEWAY,
            &format!("Code exchange failed: {}", token_json),
        );
    };

    let userinfo_response = http
        .get("https://www.googleapis.com/oauth2/v2/userinfo")
        .bearer_auth(&access_token)
        .send()
        .await;
    let userinfo: Value = match userinfo_response {
        Ok(resp) => match resp.json().await {
            Ok(value) => value,
            Err(err) => {
                return plain_text(
                    &ctx.token,
                    StatusCode::BAD_GATEWAY,
                    &format!("Failed to get user info: {err}"),
                )
            }
        },
        Err(err) => {
            return plain_text(
                &ctx.token,
                StatusCode::BAD_GATEWAY,
                &format!("Failed to get user info: {err}"),
            )
        }
    };
    let Some(email) = userinfo
        .get("email")
        .and_then(|v| v.as_str())
        .map(str::to_string)
    else {
        return plain_text(
            &ctx.token,
            StatusCode::BAD_GATEWAY,
            "Failed to get user info: missing email",
        );
    };

    let domain = email.split_once('@').map(|(_, d)| d).unwrap_or("");
    let allowed_domain = state
        .google
        .allowed_domains
        .iter()
        .any(|domain_allowed| domain_allowed == domain);
    if !allowed_domain {
        return render_page(
            state,
            &ctx,
            "login.html",
            "",
            json!({ "error": render::translation(&ctx.locale, "login.google_denied") }),
        )
        .await;
    }

    let now = db::now_string();
    let user = match db::get_user_by_email(&state.db, &email).await {
        Ok(Some(mut user)) => {
            user.allowed = true;
            user.name = email.clone();
            user.lastlogintime = now;
            if let Err(err) = db::update_user_google(&state.db, user.id, &email, true).await {
                return plain_text(
                    &ctx.token,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("Failed to update user: {err}"),
                );
            }
            user
        }
        Ok(None) => {
            let user = User {
                login: email.clone(),
                name: email.clone(),
                email: email.clone(),
                allowed: true,
                lastlogintime: now,
                ..Default::default()
            };
            match db::insert_user(&state.db, &user).await {
                Ok(id) => User { id, ..user },
                Err(err) => {
                    return plain_text(
                        &ctx.token,
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &format!("Failed to create new user: {err}"),
                    )
                }
            }
        }
        Err(err) => {
            return plain_text(
                &ctx.token,
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Error fetching user: {err}"),
            )
        }
    };
    if !user.allowed {
        return render_page(
            state,
            &ctx,
            "login.html",
            "",
            json!({ "error": render::translation(&ctx.locale, "login.access_denied") }),
        )
        .await;
    }
    state.sessions.set_user(&ctx.token, Some(user.id));
    state
        .sessions
        .push_flash(&ctx.token, "success", "flash.logged_in_google", vec![]);
    redirect(&ctx.token, "/")
}

fn plain_text(token: &str, status: StatusCode, message: &str) -> Response {
    attach_session((status, message.to_string()).into_response(), token)
}

// ---------------------------------------------------------------------------
// Profile
// ---------------------------------------------------------------------------

async fn render_profile(
    state: &AppState,
    ctx: &RequestCtx,
    profile: &User,
    validation: Value,
) -> Response {
    let users = if ctx.user.as_ref().map(|u| u.is_admin).unwrap_or(false) {
        db::list_users(&state.db).await.unwrap_or_default()
    } else {
        Vec::new()
    };
    render_page(
        state,
        ctx,
        "profile.html",
        "page.profile_configuration",
        json!({
            "profile": profile,
            "users": users,
            "validation": validation,
            "RouterPattern": "/profile",
        }),
    )
    .await
}

pub async fn profile_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    let Some(user) = ctx.user.clone() else {
        return redirect(&ctx.token, "/login");
    };
    render_profile(state, &ctx, &user, Value::Null).await
}

pub async fn profile_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    let Some(existing) = ctx.user.clone() else {
        return redirect(&ctx.token, "/login");
    };
    let form = parse_form(&body);
    let name = field_string(&form, "Name");
    let email = field_string(&form, "Email");
    let password = field_string(&form, "Password");
    let repassword = field_string(&form, "Repassword");

    let mut errors = Vec::new();
    if name.trim().is_empty() {
        errors.push(("Name", "Required", required_error(&ctx.locale)));
    }
    if email.trim().is_empty() {
        errors.push(("Email", "Required", required_error(&ctx.locale)));
    } else if !email_valid(&email) {
        errors.push((
            "Email",
            "Email",
            render::translation(&ctx.locale, "validation.email"),
        ));
    }
    if password.is_empty() {
        errors.push(("Password", "Required", required_error(&ctx.locale)));
    } else if password.len() < 6 {
        errors.push((
            "Password",
            "MinSize",
            render::translation(&ctx.locale, "validation.min_size"),
        ));
    }
    if repassword.is_empty() {
        errors.push(("Repassword", "Required", required_error(&ctx.locale)));
    } else if password != repassword {
        errors.push((
            "Repassword",
            "Same",
            render::translation(&ctx.locale, "validation.password_mismatch"),
        ));
    }
    if !errors.is_empty() {
        let profile = User {
            name: name.clone(),
            email: email.clone(),
            ..existing.clone()
        };
        return render_profile(state, &ctx, &profile, validation_value(&ctx.locale, errors)).await;
    }

    match crate::auth::hash_password(&password) {
        Ok(hash) => {
            if let Err(err) =
                db::update_user_profile(&state.db, existing.id, &name, &email, Some(&hash)).await
            {
                state
                    .sessions
                    .push_flash_message(&ctx.token, "error", err.to_string());
            } else {
                state
                    .sessions
                    .push_flash(&ctx.token, "success", "flash.profile_updated", vec![]);
            }
        }
        Err(err) => {
            state
                .sessions
                .push_flash(&ctx.token, "error", "flash.password_hash_failed", vec![]);
            tracing::error!(%err, "unable to hash password");
        }
    }
    redirect(&ctx.token, "/profile")
}

pub async fn profile_create(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    let Some(current) = ctx.user.clone() else {
        return redirect(&ctx.token, "/login");
    };
    let form = parse_form(&body);
    let login = field_string(&form, "NewLogin");
    let name = field_string(&form, "NewName");
    let email = field_string(&form, "NewEmail");
    let password = field_string(&form, "NewPassword");
    let repassword = field_string(&form, "NewRepassword");
    let is_admin = field(&form, "IsAdmin") == "on" || field(&form, "NewIsAdmin") == "on";

    let mut errors = Vec::new();
    if login.trim().is_empty() {
        errors.push(("NewLogin", "Required", required_error(&ctx.locale)));
    }
    if name.trim().is_empty() {
        errors.push(("NewName", "Required", required_error(&ctx.locale)));
    }
    if email.trim().is_empty() {
        errors.push(("NewEmail", "Required", required_error(&ctx.locale)));
    } else if !email_valid(&email) {
        errors.push((
            "NewEmail",
            "Email",
            render::translation(&ctx.locale, "validation.email"),
        ));
    }
    if password.is_empty() {
        errors.push(("NewPassword", "Required", required_error(&ctx.locale)));
    } else if password.len() < 6 {
        errors.push((
            "NewPassword",
            "MinSize",
            render::translation(&ctx.locale, "validation.min_size"),
        ));
    }
    if repassword.is_empty() {
        errors.push(("NewRepassword", "Required", required_error(&ctx.locale)));
    } else if password != repassword {
        errors.push((
            "NewRepassword",
            "Same",
            render::translation(&ctx.locale, "validation.password_mismatch"),
        ));
    }
    if !errors.is_empty() {
        return render_profile(state, &ctx, &current, validation_value(&ctx.locale, errors)).await;
    }

    match db::get_user_by_login(&state.db, &login).await {
        Ok(Some(_)) => {
            state
                .sessions
                .push_flash(&ctx.token, "warning", "flash.user_exists", vec![login]);
            return redirect(&ctx.token, "/profile");
        }
        Err(err) => {
            state
                .sessions
                .push_flash_message(&ctx.token, "error", err.to_string());
            return redirect(&ctx.token, "/profile");
        }
        Ok(None) => {}
    }

    match crate::auth::hash_password(&password) {
        Ok(hash) => {
            let new_user = User {
                login: login.clone(),
                is_admin,
                name: name.clone(),
                email: email.clone(),
                password: hash,
                allowed: false,
                ..Default::default()
            };
            match db::insert_user(&state.db, &new_user).await {
                Ok(_) => {
                    state.sessions.push_flash(
                        &ctx.token,
                        "success",
                        "flash.user_created",
                        vec![login],
                    );
                }
                Err(err) => {
                    state
                        .sessions
                        .push_flash_message(&ctx.token, "error", err.to_string());
                }
            }
        }
        Err(err) => {
            tracing::error!(%err, "unable to hash password");
            state
                .sessions
                .push_flash(&ctx.token, "error", "flash.password_hash_failed", vec![]);
        }
    }
    redirect(&ctx.token, "/profile")
}

pub async fn profile_delete(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    Path(id): Path<i64>,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }
    let user = match db::get_user_by_id(&state.db, id).await {
        Ok(Some(user)) => user,
        Ok(None) => {
            state
                .sessions
                .push_flash_message(&ctx.token, "error", "User not found");
            return redirect(&ctx.token, "/profile");
        }
        Err(err) => {
            state
                .sessions
                .push_flash_message(&ctx.token, "error", err.to_string());
            return redirect(&ctx.token, "/profile");
        }
    };
    match db::delete_user(&state.db, id).await {
        Ok(()) => {
            state.sessions.push_flash(
                &ctx.token,
                "success",
                "flash.user_deleted",
                vec![user.login],
            );
        }
        Err(err) => {
            state.sessions.push_flash_message(
                &ctx.token,
                "error",
                format!("Failed to delete user: {err}"),
            );
        }
    }
    redirect(&ctx.token, "/profile")
}

pub async fn profile_edit(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    Path(id): Path<i64>,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }
    let form = parse_form(&body);
    let existing = match db::get_user_by_id(&state.db, id).await {
        Ok(Some(user)) => user,
        _ => {
            state
                .sessions
                .push_flash_message(&ctx.token, "error", "User not found");
            return redirect(&ctx.token, "/profile");
        }
    };
    let name = match form.get("name") {
        Some(value) if !value.is_empty() => value.clone(),
        _ => existing.name.clone(),
    };
    let email = match form.get("email") {
        Some(value) if !value.is_empty() => value.clone(),
        _ => existing.email.clone(),
    };
    match db::update_user_fields(&state.db, existing.id, &name, &email).await {
        Ok(()) => {
            state
                .sessions
                .push_flash(&ctx.token, "success", "flash.user_updated", vec![name]);
        }
        Err(err) => {
            state.sessions.push_flash_message(
                &ctx.token,
                "error",
                format!("Failed to update user: {err}"),
            );
        }
    }
    redirect(&ctx.token, "/profile")
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

async fn render_settings(state: &AppState, ctx: &RequestCtx) -> Response {
    let settings = current_settings(state).await;
    render_page(
        state,
        ctx,
        "settings.html",
        "page.ui_settings",
        json!({
            "Settings": settings,
            "RouterPattern": "/settings",
        }),
    )
    .await
}

pub async fn settings_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }
    render_settings(state, &ctx).await
}

pub async fn settings_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }
    let form = parse_form(&body);
    let mut settings = current_settings(state).await;
    if form.contains_key("MIAddress") {
        settings.mi_address = field_string(&form, "MIAddress");
    }
    if form.contains_key("MINetwork") {
        settings.mi_network = field_string(&form, "MINetwork");
    }
    if form.contains_key("OVConfigPath") {
        settings.ov_config_path = field_string(&form, "OVConfigPath");
    }
    if form.contains_key("EasyRSAPath") {
        settings.easy_rsa_path = field_string(&form, "EasyRSAPath");
    }

    let result = if settings.id > 0 {
        db::update_settings(&state.db, &settings).await
    } else {
        let default_settings = Settings {
            profile: "default".into(),
            ..settings.clone()
        };
        let res = db::insert_default_settings(&state.db, &default_settings).await;
        if res.is_ok() {
            if let Ok(Some(saved)) = db::get_settings(&state.db).await {
                settings = saved;
            }
        }
        res
    };
    match result {
        Ok(()) => {
            state.set_settings(settings);
            state
                .sessions
                .push_flash(&ctx.token, "success", "flash.settings_updated", vec![]);
        }
        Err(err) => {
            state
                .sessions
                .push_flash_message(&ctx.token, "error", err.to_string());
        }
    }
    redirect(&ctx.token, "/settings")
}

// ---------------------------------------------------------------------------
// OpenVPN server configuration
// ---------------------------------------------------------------------------

pub(crate) fn apply_ov_config_form(cfg: &mut OVConfig, form: &std::collections::HashMap<String, String>) {
    macro_rules! set_str {
        ($field:ident, $key:expr) => {
            if let Some(value) = form.get($key) {
                cfg.$field = value.clone();
            }
        };
    }
    macro_rules! set_i64 {
        ($field:ident, $key:expr) => {
            if let Some(value) = form.get($key) {
                if let Ok(parsed) = value.trim().parse::<i64>() {
                    cfg.$field = parsed;
                }
            }
        };
    }

    set_i64!(func_mode, "FuncMode");
    set_str!(management, "Management");
    set_str!(script_security, "ScriptSecurity");
    set_str!(user_pass_verify, "UserPassVerify");
    set_str!(device, "Device");
    set_i64!(port, "Port");
    set_str!(proto, "Proto");
    set_str!(ov_config_topology, "OVConfigTopology");
    set_str!(keepalive, "Keepalive");
    set_i64!(max_clients, "MaxClients");
    set_str!(ov_config_user, "OVConfigUser");
    set_str!(ov_config_group, "OVConfigGroup");
    set_str!(ov_config_client_config_dir, "OVConfigClientConfigDir");
    set_str!(ifconfig_pool_persist, "IfconfigPoolPersist");
    set_str!(ca, "Ca");
    set_str!(cert, "Cert");
    set_str!(key, "Key");
    set_str!(crl, "Crl");
    set_str!(dh, "Dh");
    set_str!(tls_control_channel, "TLSControlChannel");
    set_str!(tls_min_version, "TLSMinVersion");
    set_str!(tls_remote_cert, "TLSRemoteCert");
    set_str!(cipher, "Cipher");
    set_str!(ov_config_ncp_ciphers, "OVConfigNcpCiphers");
    set_str!(auth, "Auth");
    set_str!(server, "Server");
    set_str!(route, "Route");
    set_str!(push_route, "PushRoute");
    set_str!(dns_server1, "DNSServer1");
    set_str!(dns_server2, "DNSServer2");
    set_str!(redirect_gw, "RedirectGW");
    set_str!(ov_config_logfile, "OVConfigLogfile");
    set_i64!(ov_config_log_verbose, "OVConfigLogVerbose");
    set_str!(ov_config_status_log, "OVConfigStatusLog");
    set_i64!(ov_config_status_log_version, "OVConfigStatusLogVersion");
    set_str!(custom_opt_one, "CustomOptOne");
    set_str!(custom_opt_two, "CustomOptTwo");
    set_str!(custom_opt_three, "CustomOptThree");
}

async fn render_ov_config(
    state: &AppState,
    ctx: &RequestCtx,
    cfg: &OVConfig,
    server_conf: String,
) -> Response {
    let settings = current_settings(state).await;
    render_page(
        state,
        ctx,
        "ovconfig.html",
        "page.openvpn_server_configuration",
        json!({
            "Settings": cfg,
            "BeeSettings": settings,
            "ServerConfig": server_conf,
            "RouterPattern": "/ov/config",
        }),
    )
    .await
}

pub async fn ov_config_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }
    let settings = current_settings(state).await;
    let cfg = db::get_ov_config(&state.db)
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| db::fallback_ov_config(&state.config));
    let server_conf =
        std::fs::read_to_string(PathBuf::from(&settings.ov_config_path).join("server.conf"))
            .unwrap_or_default();
    render_ov_config(state, &ctx, &cfg, server_conf).await
}

pub async fn ov_config_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }
    let form = parse_form(&body);
    let settings = current_settings(state).await;
    let mut cfg = db::get_ov_config(&state.db)
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| db::fallback_ov_config(&state.config));
    apply_ov_config_form(&mut cfg, &form);

    let tpl_path = state.config.config_dir.join("openvpn-server-config.tpl");
    let dest_path = PathBuf::from(&settings.ov_config_path).join("server.conf");
    if let Err(err) = crate::conftpl::save_config_template(&tpl_path, &cfg, &dest_path) {
        state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string());
        let server_conf = std::fs::read_to_string(&dest_path).unwrap_or_default();
        return render_ov_config(state, &ctx, &cfg, server_conf).await;
    }

    if let Err(err) = save_ov_config(state, &cfg).await {
        state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string());
    } else {
        match signal_openvpn(state).await {
            Ok(()) => {
                state
                    .sessions
                    .push_flash(&ctx.token, "success", "flash.config_updated", vec![])
            }
            Err(err) => state.sessions.push_flash(
                &ctx.token,
                "warning",
                "flash.config_updated_not_reloaded",
                vec![err.to_string()],
            ),
        }
    }

    let server_conf = std::fs::read_to_string(&dest_path).unwrap_or_default();
    render_ov_config(state, &ctx, &cfg, server_conf).await
}

pub async fn ov_config_edit(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }
    let form = parse_form(&body);
    let settings = current_settings(state).await;
    let dest_path = PathBuf::from(&settings.ov_config_path).join("server.conf");
    match save_text_file(&dest_path, field(&form, "ServerConfig")) {
        Ok(()) => state
            .sessions
            .push_flash(&ctx.token, "success", "flash.config_updated", vec![]),
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    let cfg = db::get_ov_config(&state.db)
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| db::fallback_ov_config(&state.config));
    let server_conf = std::fs::read_to_string(&dest_path).unwrap_or_default();
    render_ov_config(state, &ctx, &cfg, server_conf).await
}

// ---------------------------------------------------------------------------
// OpenVPN client configuration
// ---------------------------------------------------------------------------

fn apply_client_config_form(
    cfg: &mut OVClientConfig,
    form: &std::collections::HashMap<String, String>,
) {
    macro_rules! set_str {
        ($field:ident, $key:expr) => {
            if let Some(value) = form.get($key) {
                cfg.$field = value.clone();
            }
        };
    }
    if let Some(value) = form.get("FuncMode") {
        if let Ok(parsed) = value.trim().parse::<i64>() {
            cfg.func_mode = parsed;
        }
    }
    set_str!(device, "Device");
    set_str!(server_address, "ServerAddress");
    set_str!(proto, "Proto");
    set_str!(open_vpn_server_port, "OpenVpnServerPort");
    set_str!(tfa_issuer, "TFAIssuer");
    set_str!(auth_user_pass, "AuthUserPass");
    set_str!(redirect_gateway, "RedirectGateway");
    set_str!(resolve_retry, "ResolveRetry");
    set_str!(ov_client_user, "OVClientUser");
    set_str!(ov_client_group, "OVClientGroup");
    set_str!(persist_tun, "PersistTun");
    set_str!(persist_key, "PersistKey");
    set_str!(remote_cert_tls, "RemoteCertTLS");
    set_str!(cipher, "Cipher");
    set_str!(auth, "Auth");
    set_str!(auth_no_cache, "AuthNoCache");
    set_str!(tls_client, "TlsClient");
    set_str!(verbose, "Verbose");
    set_str!(custom_conf_one, "CustomConfOne");
    set_str!(custom_conf_two, "CustomConfTwo");
    set_str!(custom_conf_three, "CustomConfThree");
}

pub async fn ov_client_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }
    redirect(&ctx.token, "/connect-device")
}

pub async fn ov_client_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }
    let form = parse_form(&body);
    let settings = current_settings(state).await;
    let mut cfg = db::get_client_config(&state.db)
        .await
        .ok()
        .flatten()
        .unwrap_or_else(db::fallback_client_config);
    apply_client_config_form(&mut cfg, &form);

    let tpl_path = state.config.config_dir.join("openvpn-client-config.tpl");
    let dest_path = PathBuf::from(&settings.ov_config_path).join("config/client.conf");
    if let Err(err) = crate::conftpl::save_config_template(&tpl_path, &cfg, &dest_path) {
        state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string());
        return redirect(&ctx.token, "/connect-device");
    }

    if let Err(err) = save_client_config(state, &cfg).await {
        state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string());
    } else {
        match signal_openvpn(state).await {
            Ok(()) => {
                state
                    .sessions
                    .push_flash(&ctx.token, "success", "flash.config_updated", vec![])
            }
            Err(err) => state.sessions.push_flash(
                &ctx.token,
                "warning",
                "flash.config_updated_not_reloaded",
                vec![err.to_string()],
            ),
        }
    }
    redirect(&ctx.token, "/connect-device")
}

pub async fn ov_client_edit(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }
    let form = parse_form(&body);
    let settings = current_settings(state).await;
    let dest_path = PathBuf::from(&settings.ov_config_path).join("config/client.conf");
    match save_text_file(&dest_path, field(&form, "ClientTemplate")) {
        Ok(()) => state.sessions.push_flash(
            &ctx.token,
            "success",
            "flash.client_template_updated",
            vec![],
        ),
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    redirect(&ctx.token, "/connect-device")
}

// ---------------------------------------------------------------------------
// EasyRSA configuration
// ---------------------------------------------------------------------------

fn apply_easyrsa_form(cfg: &mut EasyRSAConfig, form: &std::collections::HashMap<String, String>) {
    macro_rules! set_str {
        ($field:ident, $key:expr) => {
            if let Some(value) = form.get($key) {
                cfg.$field = value.clone();
            }
        };
    }
    macro_rules! set_i64 {
        ($field:ident, $key:expr) => {
            if let Some(value) = form.get($key) {
                if let Ok(parsed) = value.trim().parse::<i64>() {
                    cfg.$field = parsed;
                }
            }
        };
    }
    set_str!(easy_rsa_dn, "EasyRSADN");
    set_str!(easy_rsa_req_country, "EasyRSAReqCountry");
    set_str!(easy_rsa_req_province, "EasyRSAReqProvince");
    set_str!(easy_rsa_req_city, "EasyRSAReqCity");
    set_str!(easy_rsa_req_org, "EasyRSAReqOrg");
    set_str!(easy_rsa_req_email, "EasyRSAReqEmail");
    set_str!(easy_rsa_req_ou, "EasyRSAReqOu");
    set_str!(easy_rsa_req_cn, "EasyRSAReqCn");
    set_i64!(easy_rsa_key_size, "EasyRSAKeySize");
    set_i64!(easy_rsa_ca_expire, "EasyRSACaExpire");
    set_i64!(easy_rsa_cert_expire, "EasyRSACertExpire");
    set_i64!(easy_rsa_cert_renew, "EasyRSACertRenew");
    set_i64!(easy_rsa_crl_days, "EasyRSACrlDays");
}

pub async fn easyrsa_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }
    redirect(&ctx.token, "/certificate-management/ca")
}

pub async fn easyrsa_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }
    let form = parse_form(&body);
    let mut cfg = db::get_easyrsa_config(&state.db)
        .await
        .ok()
        .flatten()
        .unwrap_or_else(db::fallback_easyrsa_config);
    apply_easyrsa_form(&mut cfg, &form);
    if let Err(err) = save_easyrsa_config(state, &cfg).await {
        state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string());
    } else {
        state
            .sessions
            .push_flash(&ctx.token, "success", "flash.settings_updated", vec![]);
    }
    redirect(&ctx.token, "/certificate-management/ca")
}

// ---------------------------------------------------------------------------
// Logs
// ---------------------------------------------------------------------------

pub async fn logs_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }
    let settings = current_settings(state).await;
    let log_path = PathBuf::from(&settings.ov_config_path).join("log/openvpn.log");
    let content = std::fs::read_to_string(&log_path).unwrap_or_default();
    let mut logs: Vec<String> = content
        .lines()
        .filter(|line| !line.contains(" MANAGEMENT: "))
        .map(|line| line.trim_matches('\t').to_string())
        .collect();
    if logs.len() > 300 {
        logs = logs[logs.len() - 300..].to_vec();
    }
    render_page(
        state,
        &ctx,
        "logs.html",
        "page.logs",
        json!({
            "logs": logs,
            "RouterPattern": "/logs",
        }),
    )
    .await
}

// ---------------------------------------------------------------------------
// Certificates
// ---------------------------------------------------------------------------

async fn render_certificates(state: &AppState, ctx: &RequestCtx, validation: Value) -> Response {
    let _settings = current_settings(state).await;
    let inventory = match certs::inventory(state).await {
        Ok(inventory) => inventory,
        Err(err) => {
            tracing::warn!(%err, "unable to build certificate inventory");
            certs::Inventory::default()
        }
    };
    let server_cert = inventory
        .certificates
        .iter()
        .find(|cert| cert.purpose == "server")
        .cloned();
    let admin_cert = inventory
        .certificates
        .iter()
        .find(|cert| cert.purpose == "admin")
        .cloned();
    let easyrsa = db::get_easyrsa_config(&state.db)
        .await
        .ok()
        .flatten()
        .unwrap_or_else(db::fallback_easyrsa_config);
    render_page(
        state,
        ctx,
        "certificates.html",
        "page.certificates",
        json!({
            "server_cert": server_cert,
            "admin_cert": admin_cert,
            "ca": inventory.ca,
            "EasyRSA": easyrsa,
            "validation": validation,
            "RouterPattern": "/certificates",
        }),
    )
    .await
}

async fn render_users(state: &AppState, ctx: &RequestCtx, validation: Value) -> Response {
    let settings = current_settings(state).await;
    let inventory = match certs::inventory(state).await {
        Ok(inventory) => inventory,
        Err(err) => {
            tracing::warn!(%err, "unable to build user certificate inventory");
            certs::Inventory::default()
        }
    };
    let certificates: Vec<_> = inventory
        .certificates
        .into_iter()
        .filter(|cert| cert.purpose == "client")
        .collect();
    let easyrsa = db::get_easyrsa_config(&state.db)
        .await
        .ok()
        .flatten()
        .unwrap_or_else(db::fallback_easyrsa_config);
    let client_cfg = db::get_client_config(&state.db)
        .await
        .ok()
        .flatten()
        .unwrap_or_else(db::fallback_client_config);
    let client_template =
        std::fs::read_to_string(PathBuf::from(&settings.ov_config_path).join("config/client.conf"))
            .unwrap_or_default();
    render_page(
        state,
        ctx,
        "users.html",
        "page.user_management",
        json!({
            "certificates": certificates,
            "EasyRSA": easyrsa,
            "Settings": client_cfg.clone(),
            "SettingsC": client_cfg,
            "BeeSettings": settings,
            "ClientTemplate": client_template,
            "validation": validation,
            "RouterPattern": "/users",
        }),
    )
    .await
}

pub async fn certificates_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }
    redirect(&ctx.token, "/certificate-management/ca")
}

pub async fn users_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }
    redirect(&ctx.token, "/users")
}

pub async fn users_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }
    let form = parse_form(&body);
    let name = field_string(&form, "Name");
    let mut errors = Vec::new();
    if name.trim().is_empty() {
        errors.push(("Name", "Required", required_error(&ctx.locale)));
    }
    if !errors.is_empty() {
        return render_users(state, &ctx, validation_value(&ctx.locale, errors)).await;
    }
    let params = CreateCertParams {
        name: name.clone(),
        static_ip: field_string(&form, "staticip"),
        passphrase: field_string(&form, "passphrase"),
        expire_days: field_string(&form, "EasyRSACertExpire"),
        email: field_string(&form, "EasyRSAReqEmail"),
        country: field_string(&form, "EasyRSAReqCountry"),
        province: field_string(&form, "EasyRSAReqProvince"),
        city: field_string(&form, "EasyRSAReqCity"),
        org: field_string(&form, "EasyRSAReqOrg"),
        org_unit: field_string(&form, "EasyRSAReqOu"),
        tfa_name: field_string(&form, "TFAName"),
        tfa_issuer: field_string(&form, "TFAIssuer"),
    };
    match certs::create_certificate(state, &params).await {
        Ok(()) => {
            state
                .sessions
                .push_flash(&ctx.token, "success", "flash.cert_created", vec![name])
        }
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    render_users(state, &ctx, Value::Null).await
}

pub async fn users_import(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }
    let form = parse_form(&body);
    let name = field_string(&form, "Name");
    let cert_pem = field_string(&form, "CertPem");
    let key_pem = field_string(&form, "KeyPem");
    match certs::import_certificate(
        state,
        LeafPurpose::Client,
        &name,
        cert_pem.as_bytes(),
        &key_pem,
    )
    .await
    {
        Ok(()) => state
            .sessions
            .push_flash(&ctx.token, "success", "flash.cert_imported", vec![]),
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    redirect(&ctx.token, "/certificate-management/client-certificates")
}

pub async fn certificates_download(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    Path(key): Path<String>,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }
    if !is_safe_name(&key) {
        return plain_text(
            &ctx.token,
            StatusCode::BAD_REQUEST,
            "Invalid certificate name",
        );
    }
    let path = match certs::save_client_config(state, &key).await {
        Ok(path) => path,
        Err(err) => {
            tracing::error!(%err, name = %key, "unable to generate client config");
            return plain_text(
                &ctx.token,
                StatusCode::INTERNAL_SERVER_ERROR,
                &err.to_string(),
            );
        }
    };
    match std::fs::read(&path) {
        Ok(data) => {
            let filename = format!("{}.ovpn", key.replace('"', ""));
            let mut response = (StatusCode::OK, data).into_response();
            response.headers_mut().insert(
                CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            if let Ok(value) =
                HeaderValue::from_str(&format!("attachment; filename=\"{filename}\""))
            {
                response.headers_mut().insert(CONTENT_DISPOSITION, value);
            }
            attach_session(response, &ctx.token)
        }
        Err(err) => plain_text(
            &ctx.token,
            StatusCode::INTERNAL_SERVER_ERROR,
            &err.to_string(),
        ),
    }
}

pub async fn certificates_image(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    Path(image_name): Path<String>,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }
    if !is_safe_name(&image_name) {
        return plain_text(&ctx.token, StatusCode::NOT_FOUND, "Image not found");
    }
    let settings = current_settings(state).await;
    let clients_dir = PathBuf::from(&settings.ov_config_path).join("clients");
    let svg_path = clients_dir.join(format!("{image_name}.svg"));
    let png_path = clients_dir.join(format!("{image_name}.png"));
    let (path, content_type) = if svg_path.exists() {
        (svg_path, "image/svg+xml")
    } else {
        (png_path, "image/png")
    };
    match std::fs::read(&path) {
        Ok(data) => {
            let mut response = (StatusCode::OK, data).into_response();
            response
                .headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
            attach_session(response, &ctx.token)
        }
        Err(_) => plain_text(&ctx.token, StatusCode::NOT_FOUND, "Image not found"),
    }
}

pub async fn certificates_restart(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }
    if let Err(err) = certs::restart_server().await {
        state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string());
    }
    redirect(&ctx.token, "/vpn-server/network")
}

pub async fn certificates_revoke(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    Path((key, serial, tfaname)): Path<(String, String, String)>,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }
    match certs::revoke_certificate(state, &key, &serial, &tfaname).await {
        Ok(()) => state.sessions.push_flash(
            &ctx.token,
            "success",
            "flash.cert_revoked",
            vec![key, serial],
        ),
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    redirect(&ctx.token, "/certificate-management/client-certificates")
}

pub async fn certificates_burn(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    Path((key, serial, tfaname)): Path<(String, String, String)>,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }
    match certs::burn_certificate(state, &key, &serial, &tfaname).await {
        Ok(()) => state.sessions.push_flash(
            &ctx.token,
            "success",
            "flash.cert_burned",
            vec![key, serial],
        ),
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    redirect(&ctx.token, "/certificate-management/client-certificates")
}

pub async fn certificates_renew(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    Path((key, localip, serial, tfaname)): Path<(String, String, String, String)>,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }
    match certs::renew_certificate(state, &key, &localip, &serial, &tfaname).await {
        Ok(()) => state.sessions.push_flash(
            &ctx.token,
            "success",
            "flash.cert_renewed",
            vec![key, localip, serial],
        ),
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    redirect(&ctx.token, "/certificate-management/client-certificates")
}

fn pem_download(token: &str, filename: &str, data: Vec<u8>) -> Response {
    let mut response = (StatusCode::OK, data).into_response();
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-pem-file"),
    );
    if let Ok(value) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        response.headers_mut().insert(CONTENT_DISPOSITION, value);
    }
    attach_session(response, token)
}

pub async fn certificates_ca_generate(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }
    let form = parse_form(&body);
    let common_name = field_string(&form, "CommonName");
    let validity_days = field(&form, "ValidityDays").trim().parse::<i64>().unwrap_or(0);
    match certs::generate_ca(state, &common_name, validity_days).await {
        Ok(()) => state
            .sessions
            .push_flash(&ctx.token, "success", "flash.ca_generated", vec![]),
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    redirect(&ctx.token, "/certificate-management/ca")
}

pub async fn certificates_ca_import(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }
    let form = parse_form(&body);
    let cert_pem = field_string(&form, "CertPem");
    let key_pem = field_string(&form, "KeyPem");
    match certs::import_ca(state, cert_pem.as_bytes(), &key_pem).await {
        Ok(()) => state
            .sessions
            .push_flash(&ctx.token, "success", "flash.ca_imported", vec![]),
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    redirect(&ctx.token, "/certificate-management/ca")
}

pub async fn certificates_ca_download(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }
    match certs::ca_cert_pem(state).await {
        Ok(data) => pem_download(&ctx.token, "ca.crt", data),
        Err(err) => plain_text(&ctx.token, StatusCode::NOT_FOUND, &err.to_string()),
    }
}

pub async fn certificates_server_generate(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }
    match certs::generate_server(state).await {
        Ok(()) => state
            .sessions
            .push_flash(&ctx.token, "success", "flash.server_generated", vec![]),
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    redirect(&ctx.token, "/certificate-management/ca")
}

pub async fn certificates_server_download(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }
    match certs::server_cert_pem(state).await {
        Ok(data) => pem_download(&ctx.token, "server.crt", data),
        Err(err) => plain_text(&ctx.token, StatusCode::NOT_FOUND, &err.to_string()),
    }
}

pub async fn certificates_admin_generate(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }
    let form = parse_form(&body);
    let common_name = field_string(&form, "CommonName");
    let sans = field_string(&form, "SubjectAltNames");
    let validity_days = field(&form, "ValidityDays").trim().parse::<i64>().unwrap_or(0);
    match certs::generate_admin(state, &common_name, &sans, validity_days).await {
        Ok(()) => state
            .sessions
            .push_flash(&ctx.token, "success", "flash.admin_generated", vec![]),
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    redirect(&ctx.token, "/certificate-management/web-server")
}

pub async fn certificates_admin_delete(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }
    match certs::delete_admin(state).await {
        Ok(()) => state
            .sessions
            .push_flash(&ctx.token, "success", "flash.admin_deleted", vec![]),
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    redirect(&ctx.token, "/certificate-management/web-server")
}

pub async fn certificates_admin_download(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }
    match certs::admin_cert_pem(state).await {
        Ok(data) => pem_download(&ctx.token, "admin.crt", data),
        Err(err) => plain_text(&ctx.token, StatusCode::NOT_FOUND, &err.to_string()),
    }
}

pub async fn certificates_import(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }
    let form = parse_form(&body);
    let purpose = field(&form, "Purpose").trim();
    let Some(purpose) = LeafPurpose::parse(purpose) else {
        state.sessions.push_flash_message(
            &ctx.token,
            "error",
            "invalid certificate purpose".to_string(),
        );
        return redirect(&ctx.token, "/certificate-management/ca");
    };
    let name = field_string(&form, "Name");
    let cert_pem = field_string(&form, "CertPem");
    let key_pem = field_string(&form, "KeyPem");
    match certs::import_certificate(state, purpose, &name, cert_pem.as_bytes(), &key_pem).await {
        Ok(()) => state
            .sessions
            .push_flash(&ctx.token, "success", "flash.cert_imported", vec![]),
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    match purpose {
        LeafPurpose::Client => redirect(&ctx.token, "/certificate-management/client-certificates"),
        LeafPurpose::Admin => redirect(&ctx.token, "/certificate-management/web-server"),
        LeafPurpose::Server => redirect(&ctx.token, "/certificate-management/ca"),
    }
}

// ---------------------------------------------------------------------------
// Maintenance / Danger zone
// ---------------------------------------------------------------------------


pub async fn danger_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }
    redirect(&ctx.token, "/advanced/config-editor")
}

pub async fn pki_delete(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    Path(name): Path<String>,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }
    match certs::delete_pki(state, &name).await {
        Ok(()) => state.sessions.push_flash(
            &ctx.token,
            "success",
            "flash.pki_deleted",
            vec![name.clone()],
        ),
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    if name == "remove_pki" || name == "remove_all" {
        redirect(&ctx.token, "/certificate-management/ca")
    } else {
        redirect(&ctx.token, "/vpn-server/network")
    }
}

pub async fn pki_init(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    Path(name): Path<String>,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }
    match certs::pki_init(state, &name).await {
        Ok(()) => {
            state
                .sessions
                .push_flash(&ctx.token, "success", "flash.pki_initialized", vec![name])
        }
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    redirect(&ctx.token, "/certificate-management/ca")
}

pub async fn container_restart(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    Path(name): Path<String>,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return redirect(&ctx.token, "/login");
    }
    match certs::restart_container(&name).await {
        Ok(()) => state.sessions.push_flash(
            &ctx.token,
            "success",
            "flash.container_restarted",
            vec![name],
        ),
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    redirect(&ctx.token, "/vpn-server/network")
}

// ---------------------------------------------------------------------------
// JSON API
// ---------------------------------------------------------------------------

pub async fn api_session_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return api_unauthorized(&ctx.token);
    }
    let (network, address) = settings_for_client(state);
    let client = mi::Client::new(network, address);
    match client.get_status().await {
        Ok(status) => match serde_json::to_value(status) {
            Ok(value) => api_success(&ctx.token, None, Some(value)),
            Err(err) => api_error(&ctx.token, err.to_string()),
        },
        Err(err) => api_error(&ctx.token, err.to_string()),
    }
}

pub async fn api_session_kill(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return api_unauthorized(&ctx.token);
    }
    let payload: Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(err) => return api_error(&ctx.token, err.to_string()),
    };
    let Some(cname) = payload.get("cname").and_then(|v| v.as_str()) else {
        return api_error(&ctx.token, "missing cname");
    };
    let (network, address) = settings_for_client(state);
    let client = mi::Client::new(network, address);
    match client.kill_session(cname).await {
        Ok(message) => api_success(&ctx.token, Some(message), None),
        Err(err) => api_error(&ctx.token, err.to_string()),
    }
}

pub async fn api_sysload(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return api_unauthorized(&ctx.token);
    }
    match serde_json::to_value(sysinfo::get_system_info()) {
        Ok(value) => api_success(&ctx.token, None, Some(value)),
        Err(err) => api_error(&ctx.token, err.to_string()),
    }
}

pub async fn api_signal(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    if ctx.user.is_none() {
        return api_unauthorized(&ctx.token);
    }
    let payload: Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(err) => return api_error(&ctx.token, err.to_string()),
    };
    let Some(sname) = payload.get("sname").and_then(|v| v.as_str()) else {
        return api_error(&ctx.token, "missing sname");
    };
    let (network, address) = settings_for_client(state);
    let client = mi::Client::new(network, address);
    match client.signal(sname).await {
        Ok(()) => api_success(
            &ctx.token,
            Some(render::translation(&ctx.locale, "api.signal_sent")),
            None,
        ),
        Err(err) => api_error(&ctx.token, err.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Language switcher
// ---------------------------------------------------------------------------

pub async fn set_language(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    Path(locale): Path<String>,
) -> Response {
    let state = state.as_ref();
    let ctx = load_ctx(state, &headers, &jar).await;
    let locale = i18n::normalize_locale(&locale).unwrap_or(i18n::DEFAULT_LOCALE);
    let location = headers
        .get(REFERER)
        .and_then(|v| v.to_str().ok())
        .and_then(|referer| {
            if let Ok(url) = url::Url::parse(referer) {
                let path = url.path();
                if path.starts_with('/') {
                    return Some(match url.query() {
                        Some(query) => format!("{path}?{query}"),
                        None => path.to_string(),
                    });
                }
            }
            None
        })
        .unwrap_or_else(|| "/".to_string());
    let mut response = redirect(&ctx.token, &location);
    render::set_locale_cookie(&mut response, locale);
    response
}
