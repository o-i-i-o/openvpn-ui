//! OpenVPN Access Server style administration handlers.
//!
//! These handlers implement the business domains exposed by the openvpnas
//! admin UI: Status, VPN Server, Connect a Device, Users, Groups, Access
//! Controls, Connection Policies, Authentication, Certificate Management and
//! Advanced tools.  All state is kept in the local SQLite database and the
//! OpenVPN management interface.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use axum_extra::extract::cookie::CookieJar;
use serde_json::{json, Value};

use crate::certs::{self, CreateCertParams};
use crate::db;
use crate::handlers;
use crate::mi;
use crate::models::{AccessRule, ConnectionPolicy, Group, OVConfig, User};
use crate::render::{
    field, field_string, parse_form, redirect, render_page, validation_map, RequestCtx,
};
use crate::state::AppState;
use crate::sysinfo;

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

async fn ctx_or_login(
    state: &AppState,
    headers: &HeaderMap,
    jar: &CookieJar,
) -> Result<RequestCtx, Response> {
    let ctx = handlers::load_ctx(state, headers, jar).await;
    if ctx.user.is_none() {
        return Err(redirect(&ctx.token, "/login"));
    }
    Ok(ctx)
}

fn checked(form: &HashMap<String, String>, key: &str) -> bool {
    matches!(
        form.get(key).map(String::as_str),
        Some("on" | "true" | "1" | "yes" | "checked")
    )
}

fn form_i64(form: &HashMap<String, String>, key: &str, default: i64) -> i64 {
    form.get(key)
        .and_then(|v| v.trim().parse::<i64>().ok())
        .unwrap_or(default)
}

fn username(ctx: &RequestCtx) -> String {
    ctx.user
        .as_ref()
        .map(|u| {
            if u.login.is_empty() {
                u.name.clone()
            } else {
                u.login.clone()
            }
        })
        .unwrap_or_default()
}

async fn log_action(state: &AppState, ctx: &RequestCtx, level: &str, category: &str, message: String) {
    db::log_activity(&state.db, level, category, &username(ctx), message).await;
}

async fn load_ov_config(state: &AppState) -> OVConfig {
    db::get_ov_config(&state.db)
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| db::fallback_ov_config(&state.config))
}

async fn save_ov_and_reload(state: &AppState, cfg: &OVConfig) -> anyhow::Result<Option<String>> {
    let settings = handlers::current_settings(state).await;
    let tpl_path = state.config.config_dir.join("openvpn-server-config.tpl");
    let dest_path = PathBuf::from(&settings.ov_config_path).join("server.conf");
    crate::conftpl::save_config_template(&tpl_path, cfg, &dest_path)?;
    handlers::save_ov_config(state, cfg).await?;
    match handlers::signal_openvpn(state).await {
        Ok(()) => Ok(None),
        Err(err) => {
            tracing::warn!(%err, "unable to signal OpenVPN after configuration update");
            Ok(Some(err.to_string()))
        }
    }
}

fn push_config_flash(state: &AppState, ctx: &RequestCtx, signal_err: Option<String>) {
    match signal_err {
        Some(err) => state.sessions.push_flash(
            &ctx.token,
            "warning",
            "flash.config_updated_not_reloaded",
            vec![err],
        ),
        None => state
            .sessions
            .push_flash(&ctx.token, "success", "flash.config_updated", vec![]),
    }
}

async fn config_map(state: &AppState) -> HashMap<String, String> {
    db::get_config_map(&state.db).await.unwrap_or_default()
}

fn config_json(map: &HashMap<String, String>) -> Value {
    serde_json::to_value(map).unwrap_or(Value::Null)
}

async fn inventory_or_default(state: &AppState) -> certs::Inventory {
    match certs::inventory(state).await {
        Ok(inventory) => inventory,
        Err(err) => {
            tracing::warn!(%err, "unable to build certificate inventory");
            certs::Inventory::default()
        }
    }
}

// ---------------------------------------------------------------------------
// Status
// ---------------------------------------------------------------------------

pub async fn status_overview(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let sysinfo_val = sysinfo::get_system_info();
    let (network, address) = handlers::settings_for_client(state);
    let client = mi::Client::new(network, address);

    let (status_val, online, dco_status) = match client.get_status().await {
        Ok(status) => {
            let dco = if status.dco_enabled {
                "active"
            } else {
                "inactive"
            };
            (
                serde_json::to_value(&status).unwrap_or(Value::Null),
                true,
                dco,
            )
        }
        Err(err) => {
            tracing::warn!(%err, "unable to get OpenVPN status");
            (Value::Null, false, "unknown")
        }
    };
    let version = client
        .get_version()
        .await
        .map(|v| v.openvpn)
        .unwrap_or_default();
    let pid = client.get_pid().await.ok();
    let stats = client.get_load_stats().await.unwrap_or_default();
    let settings = handlers::current_settings(state).await;
    let dco_version = handlers::read_dco_version(&settings);
    let activity = db::list_activity(&state.db, 10).await.unwrap_or_default();
    let config = config_map(state).await;

    render_page(
        state,
        &ctx,
        "status.html",
        "Status Overview",
        json!({
            "sysinfo": sysinfo_val,
            "ovstatus": status_val,
            "ovversion": version,
            "ovpid": pid,
            "ovstats": stats,
            "dco_version": dco_version,
            "dco_status": dco_status,
            "online": online,
            "activity": activity,
            "config": config_json(&config),
            "RouterPattern": "/status",
        }),
    )
    .await
}

pub async fn status_connections(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let (network, address) = handlers::settings_for_client(state);
    let client = mi::Client::new(network, address);
    let (status_val, online) = match client.get_status().await {
        Ok(status) => (
            serde_json::to_value(&status).unwrap_or(Value::Null),
            true,
        ),
        Err(err) => {
            tracing::warn!(%err, "unable to get OpenVPN status");
            (Value::Null, false)
        }
    };
    let stats = client.get_load_stats().await.unwrap_or_default();
    render_page(
        state,
        &ctx,
        "status_connections.html",
        "Active Connections",
        json!({
            "ovstatus": status_val,
            "ovstats": stats,
            "online": online,
            "RouterPattern": "/status/connections",
        }),
    )
    .await
}

pub async fn status_connection_kill(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let form = parse_form(&body);
    let cname = field_string(&form, "cname");
    if cname.is_empty() {
        state
            .sessions
            .push_flash_message(&ctx.token, "error", "Missing client name");
        return redirect(&ctx.token, "/status/connections");
    }
    let (network, address) = handlers::settings_for_client(state);
    let client = mi::Client::new(network, address);
    match client.kill_session(&cname).await {
        Ok(message) => {
            state.sessions.push_flash_message(
                &ctx.token,
                "success",
                format!("Disconnected {}: {}", cname, message),
            );
            log_action(
                state,
                &ctx,
                "info",
                "connections",
                format!("Disconnected client {}", cname),
            )
            .await;
        }
        Err(err) => state.sessions.push_flash_message(
            &ctx.token,
            "error",
            format!("Unable to disconnect {}: {}", cname, err),
        ),
    }
    redirect(&ctx.token, "/status/connections")
}

pub async fn status_activity(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let activity = db::list_activity(&state.db, 200).await.unwrap_or_default();
    render_page(
        state,
        &ctx,
        "status_activity.html",
        "Activity Log",
        json!({
            "activity": activity,
            "RouterPattern": "/status/activity",
        }),
    )
    .await
}

// ---------------------------------------------------------------------------
// VPN Server
// ---------------------------------------------------------------------------

async fn render_vpn_page(state: &AppState, ctx: &RequestCtx, tab: &str) -> Response {
    let cfg = load_ov_config(state).await;
    let settings = handlers::current_settings(state).await;
    let server_conf = std::fs::read_to_string(
        PathBuf::from(&settings.ov_config_path).join("server.conf"),
    )
    .unwrap_or_default();
    let config = config_map(state).await;
    let dco_version = handlers::read_dco_version(&settings);
    let pattern = format!("/vpn-server/{}", tab);
    render_page(
        state,
        ctx,
        "vpn_server.html",
        "VPN Server",
        json!({
            "Settings": cfg,
            "server_conf": server_conf,
            "config": config_json(&config),
            "dco_version": dco_version,
            "tab": tab,
            "RouterPattern": pattern,
        }),
    )
    .await
}

pub async fn vpn_network_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    render_vpn_page(state, &ctx, "network").await
}

pub async fn vpn_network_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let form = parse_form(&body);
    let mut cfg = load_ov_config(state).await;
    handlers::apply_ov_config_form(&mut cfg, &form);
    let result = save_ov_and_reload(state, &cfg).await;
    match result {
        Ok(signal_err) => {
            push_config_flash(state, &ctx, signal_err);
            log_action(
                state,
                &ctx,
                "info",
                "vpn",
                "Updated network settings".to_string(),
            )
            .await;
        }
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    redirect(&ctx.token, "/vpn-server/network")
}

pub async fn vpn_subnets_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    render_vpn_page(state, &ctx, "subnets").await
}

pub async fn vpn_subnets_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let form = parse_form(&body);
    let mut cfg = load_ov_config(state).await;
    handlers::apply_ov_config_form(&mut cfg, &form);
    match save_ov_and_reload(state, &cfg).await {
        Ok(signal_err) => {
            push_config_flash(state, &ctx, signal_err);
            log_action(
                state,
                &ctx,
                "info",
                "vpn",
                "Updated subnet and routing settings".to_string(),
            )
            .await;
        }
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    redirect(&ctx.token, "/vpn-server/subnets")
}

pub async fn vpn_security_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    render_vpn_page(state, &ctx, "security").await
}

pub async fn vpn_security_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let form = parse_form(&body);
    let mut cfg = load_ov_config(state).await;
    handlers::apply_ov_config_form(&mut cfg, &form);
    match save_ov_and_reload(state, &cfg).await {
        Ok(signal_err) => {
            push_config_flash(state, &ctx, signal_err);
            log_action(
                state,
                &ctx,
                "info",
                "vpn",
                "Updated security and encryption settings".to_string(),
            )
            .await;
        }
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    redirect(&ctx.token, "/vpn-server/security")
}

pub async fn vpn_dco_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    render_vpn_page(state, &ctx, "dco").await
}

pub async fn vpn_dco_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let form = parse_form(&body);
    let enable = checked(&form, "DcoEnable");
    let force = checked(&form, "DcoForce");
    let result = async {
        db::set_config_value(&state.db, "vpn.server.dco.enable", if enable { "true" } else { "false" })
            .await?;
        db::set_config_value(&state.db, "vpn.server.dco.force", if force { "true" } else { "false" })
            .await?;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    match result {
        Ok(()) => {
            state
                .sessions
                .push_flash(&ctx.token, "success", "flash.settings_updated", vec![]);
            log_action(
                state,
                &ctx,
                "info",
                "vpn",
                format!("Updated DCO settings: enable={} force={}", enable, force),
            )
            .await;
        }
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    redirect(&ctx.token, "/vpn-server/dco")
}

pub async fn vpn_advanced_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    render_vpn_page(state, &ctx, "advanced").await
}

pub async fn vpn_advanced_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let form = parse_form(&body);
    let mut cfg = load_ov_config(state).await;
    handlers::apply_ov_config_form(&mut cfg, &form);
    if let Some(value) = form.get("StatusLogInterval") {
        let _ = db::set_config_value(&state.db, "vpn.server.status.log_interval", value).await;
    }
    match save_ov_and_reload(state, &cfg).await {
        Ok(signal_err) => {
            push_config_flash(state, &ctx, signal_err);
            log_action(
                state,
                &ctx,
                "info",
                "vpn",
                "Updated advanced VPN server settings".to_string(),
            )
            .await;
        }
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    redirect(&ctx.token, "/vpn-server/advanced")
}

// ---------------------------------------------------------------------------
// Connect a Device
// ---------------------------------------------------------------------------

pub async fn connect_device_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let settings = handlers::current_settings(state).await;
    let server_cfg = load_ov_config(state).await;
    let client_cfg = db::get_client_config(&state.db)
        .await
        .ok()
        .flatten()
        .unwrap_or_else(db::fallback_client_config);
    let client_template = std::fs::read_to_string(
        PathBuf::from(&settings.ov_config_path).join("config/client.conf"),
    )
    .unwrap_or_default();
    let inventory = inventory_or_default(state).await;
    let certificates: Vec<_> = inventory
        .certificates
        .into_iter()
        .filter(|cert| cert.purpose == "client")
        .collect();
    let config = config_map(state).await;
    render_page(
        state,
        &ctx,
        "connect_device.html",
        "Connect a Device",
        json!({
            "Settings": client_cfg,
            "Server": server_cfg,
            "certificates": certificates,
            "ClientTemplate": client_template,
            "config": config_json(&config),
            "RouterPattern": "/connect-device",
        }),
    )
    .await
}

// ---------------------------------------------------------------------------
// Users
// ---------------------------------------------------------------------------

async fn render_user_form(
    state: &AppState,
    ctx: &RequestCtx,
    user: &User,
    is_new: bool,
    validation: Value,
) -> Response {
    let groups = db::list_groups(&state.db).await.unwrap_or_default();
    let policies = db::list_policies(&state.db).await.unwrap_or_default();
    let inventory = inventory_or_default(state).await;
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
    render_page(
        state,
        ctx,
        "user_form.html",
        if is_new { "Create User" } else { "Edit User" },
        json!({
            "user": user,
            "is_new": is_new,
            "groups": groups,
            "policies": policies,
            "certificates": certificates,
            "EasyRSA": easyrsa,
            "validation": validation,
            "RouterPattern": if is_new { "/users/new".to_string() } else { format!("/users/{}", user.id) },
        }),
    )
    .await
}

pub async fn users_list(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let users = db::list_users(&state.db).await.unwrap_or_default();
    let groups = db::list_groups(&state.db).await.unwrap_or_default();
    let policies = db::list_policies(&state.db).await.unwrap_or_default();
    let inventory = inventory_or_default(state).await;
    let certificates: Vec<_> = inventory
        .certificates
        .into_iter()
        .filter(|cert| cert.purpose == "client")
        .collect();
    render_page(
        state,
        &ctx,
        "users_list.html",
        "Users",
        json!({
            "users": users,
            "groups": groups,
            "policies": policies,
            "certificates": certificates,
            "RouterPattern": "/users",
        }),
    )
    .await
}

pub async fn user_new_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let user = User {
        allowed: true,
        ..Default::default()
    };
    render_user_form(state, &ctx, &user, true, Value::Null).await
}

pub async fn user_create_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let form = parse_form(&body);
    let login = field_string(&form, "Login").trim().to_string();
    let name = field_string(&form, "Name").trim().to_string();
    let email = field_string(&form, "Email").trim().to_string();
    let password = field_string(&form, "Password");
    let repassword = field_string(&form, "Repassword");

    let mut errors = Vec::new();
    if login.is_empty() {
        errors.push(("Login", "Required", handlers::required_error(&ctx.locale)));
    }
    if name.is_empty() {
        errors.push(("Name", "Required", handlers::required_error(&ctx.locale)));
    }
    if email.is_empty() {
        errors.push(("Email", "Required", handlers::required_error(&ctx.locale)));
    } else if !handlers::email_valid(&email) {
        errors.push((
            "Email",
            "Email",
            crate::render::translation(&ctx.locale, "validation.email"),
        ));
    }
    if password.is_empty() {
        errors.push(("Password", "Required", handlers::required_error(&ctx.locale)));
    } else if password.len() < 6 {
        errors.push((
            "Password",
            "MinSize",
            crate::render::translation(&ctx.locale, "validation.min_size"),
        ));
    }
    if password != repassword {
        errors.push((
            "Repassword",
            "Same",
            crate::render::translation(&ctx.locale, "validation.password_mismatch"),
        ));
    }

    let user = User {
        login: login.clone(),
        name: name.clone(),
        email: email.clone(),
        is_admin: checked(&form, "IsAdmin"),
        allowed: checked(&form, "Allowed"),
        mfa_enabled: checked(&form, "MfaEnabled"),
        autologin: checked(&form, "Autologin"),
        locked: checked(&form, "Locked"),
        group_id: form_i64(&form, "GroupId", 0),
        policy_id: form_i64(&form, "PolicyId", 0),
        description: field_string(&form, "Description"),
        ..Default::default()
    };

    if errors.is_empty() {
        match db::get_user_by_login(&state.db, &login).await {
            Ok(Some(_)) => errors.push(("Login", "Unique", "Login already exists".to_string())),
            Err(err) => {
                state
                    .sessions
                    .push_flash_message(&ctx.token, "error", err.to_string());
                return redirect(&ctx.token, "/users");
            }
            Ok(None) => {}
        }
    }
    if !errors.is_empty() {
        let validation = validation_map(&ctx.locale, errors).unwrap_or(Value::Null);
        return render_user_form(state, &ctx, &user, true, validation).await;
    }

    match crate::auth::hash_password(&password) {
        Ok(hash) => {
            let mut new_user = user;
            new_user.password = hash;
            match db::insert_user(&state.db, &new_user).await {
                Ok(_) => {
                    state.sessions.push_flash(
                        &ctx.token,
                        "success",
                        "flash.user_created",
                        vec![login.clone()],
                    );
                    log_action(
                        state,
                        &ctx,
                        "info",
                        "users",
                        format!("Created user {}", login),
                    )
                    .await;
                }
                Err(err) => state
                    .sessions
                    .push_flash_message(&ctx.token, "error", err.to_string()),
            }
        }
        Err(err) => {
            tracing::error!(%err, "unable to hash password");
            state
                .sessions
                .push_flash(&ctx.token, "error", "flash.password_hash_failed", vec![]);
        }
    }
    redirect(&ctx.token, "/users")
}

pub async fn user_edit_get(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let Some(user) = db::get_user_by_id(&state.db, id).await.ok().flatten() else {
        state
            .sessions
            .push_flash_message(&ctx.token, "error", "User not found");
        return redirect(&ctx.token, "/users");
    };
    render_user_form(state, &ctx, &user, false, Value::Null).await
}

pub async fn user_update_post(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let Some(existing) = db::get_user_by_id(&state.db, id).await.ok().flatten() else {
        state
            .sessions
            .push_flash_message(&ctx.token, "error", "User not found");
        return redirect(&ctx.token, "/users");
    };
    let form = parse_form(&body);
    let login = field_string(&form, "Login").trim().to_string();
    let name = field_string(&form, "Name").trim().to_string();
    let email = field_string(&form, "Email").trim().to_string();
    let password = field_string(&form, "Password");
    let repassword = field_string(&form, "Repassword");

    let mut errors = Vec::new();
    if login.is_empty() {
        errors.push(("Login", "Required", handlers::required_error(&ctx.locale)));
    }
    if name.is_empty() {
        errors.push(("Name", "Required", handlers::required_error(&ctx.locale)));
    }
    if email.is_empty() {
        errors.push(("Email", "Required", handlers::required_error(&ctx.locale)));
    } else if !handlers::email_valid(&email) {
        errors.push((
            "Email",
            "Email",
            crate::render::translation(&ctx.locale, "validation.email"),
        ));
    }
    if !password.is_empty() {
        if password.len() < 6 {
            errors.push((
                "Password",
                "MinSize",
                crate::render::translation(&ctx.locale, "validation.min_size"),
            ));
        }
        if password != repassword {
            errors.push((
                "Repassword",
                "Same",
                crate::render::translation(&ctx.locale, "validation.password_mismatch"),
            ));
        }
    }

    let updated = User {
        id: existing.id,
        login: login.clone(),
        name: name.clone(),
        email: email.clone(),
        password: existing.password.clone(),
        is_admin: checked(&form, "IsAdmin"),
        allowed: checked(&form, "Allowed"),
        mfa_enabled: checked(&form, "MfaEnabled"),
        autologin: checked(&form, "Autologin"),
        locked: checked(&form, "Locked"),
        group_id: form_i64(&form, "GroupId", 0),
        policy_id: form_i64(&form, "PolicyId", 0),
        description: field_string(&form, "Description"),
        mfa_secret: existing.mfa_secret.clone(),
        cert_cn: existing.cert_cn.clone(),
        ..existing.clone()
    };

    if errors.is_empty() && login != existing.login {
        if let Ok(Some(_)) = db::get_user_by_login(&state.db, &login).await {
            errors.push(("Login", "Unique", "Login already exists".to_string()));
        }
    }
    if !errors.is_empty() {
        let validation = validation_map(&ctx.locale, errors).unwrap_or(Value::Null);
        return render_user_form(state, &ctx, &updated, false, validation).await;
    }

    let password_hash = if password.is_empty() {
        None
    } else {
        match crate::auth::hash_password(&password) {
            Ok(hash) => Some(hash),
            Err(err) => {
                tracing::error!(%err, "unable to hash password");
                state
                    .sessions
                    .push_flash(&ctx.token, "error", "flash.password_hash_failed", vec![]);
                return redirect(&ctx.token, &format!("/users/{}", existing.id));
            }
        }
    };

    match db::update_user_admin(&state.db, &updated, password_hash.as_deref()).await {
        Ok(()) => {
            state
                .sessions
                .push_flash(&ctx.token, "success", "flash.user_updated", vec![name]);
            log_action(
                state,
                &ctx,
                "info",
                "users",
                format!("Updated user {}", login),
            )
            .await;
        }
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    redirect(&ctx.token, &format!("/users/{}", existing.id))
}

pub async fn user_delete_post(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let login = db::get_user_by_id(&state.db, id)
        .await
        .ok()
        .flatten()
        .map(|u| u.login)
        .unwrap_or_default();
    match db::delete_user(&state.db, id).await {
        Ok(()) => {
            state.sessions.push_flash(
                &ctx.token,
                "success",
                "flash.user_deleted",
                vec![login.clone()],
            );
            log_action(
                state,
                &ctx,
                "info",
                "users",
                format!("Deleted user {}", login),
            )
            .await;
        }
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    redirect(&ctx.token, "/users")
}

pub async fn user_certificate_post(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let Some(user) = db::get_user_by_id(&state.db, id).await.ok().flatten() else {
        state
            .sessions
            .push_flash_message(&ctx.token, "error", "User not found");
        return redirect(&ctx.token, "/users");
    };
    let form = parse_form(&body);
    let easyrsa = db::get_easyrsa_config(&state.db)
        .await
        .ok()
        .flatten()
        .unwrap_or_else(db::fallback_easyrsa_config);
    let cert_name = {
        let value = field_string(&form, "CertName");
        if value.trim().is_empty() {
            if user.cert_cn.is_empty() {
                user.login.clone()
            } else {
                user.cert_cn.clone()
            }
        } else {
            value.trim().to_string()
        }
    };
    if !certs::validate_name(&cert_name) {
        state.sessions.push_flash_message(
            &ctx.token,
            "error",
            "Invalid certificate name",
        );
        return redirect(&ctx.token, &format!("/users/{}", user.id));
    }
    let params = CreateCertParams {
        name: cert_name.clone(),
        static_ip: field_string(&form, "StaticIP"),
        passphrase: field_string(&form, "Passphrase"),
        expire_days: if field_string(&form, "ExpireDays").is_empty() {
            easyrsa.easy_rsa_cert_expire.to_string()
        } else {
            field_string(&form, "ExpireDays")
        },
        email: if user.email.is_empty() {
            easyrsa.easy_rsa_req_email.clone()
        } else {
            user.email.clone()
        },
        country: easyrsa.easy_rsa_req_country.clone(),
        province: easyrsa.easy_rsa_req_province.clone(),
        city: easyrsa.easy_rsa_req_city.clone(),
        org: easyrsa.easy_rsa_req_org.clone(),
        org_unit: easyrsa.easy_rsa_req_ou.clone(),
        tfa_name: field_string(&form, "TFAName"),
        tfa_issuer: easyrsa.easy_rsa_req_cn.clone(),
    };
    match certs::create_certificate(state, &params).await {
        Ok(()) => {
            let _ = db::set_user_cert_cn(&state.db, user.id, &cert_name).await;
            state
                .sessions
                .push_flash(&ctx.token, "success", "flash.cert_created", vec![cert_name.clone()]);
            log_action(
                state,
                &ctx,
                "info",
                "certificates",
                format!("Created client certificate {} for user {}", cert_name, user.login),
            )
            .await;
        }
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    redirect(&ctx.token, &format!("/users/{}", user.id))
}

// ---------------------------------------------------------------------------
// Groups
// ---------------------------------------------------------------------------

pub async fn groups_list(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let groups = db::list_groups(&state.db).await.unwrap_or_default();
    let users = db::list_users(&state.db).await.unwrap_or_default();
    render_page(
        state,
        &ctx,
        "groups_list.html",
        "Groups",
        json!({
            "groups": groups,
            "users": users,
            "RouterPattern": "/groups",
        }),
    )
    .await
}

pub async fn group_create_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let form = parse_form(&body);
    let name = field_string(&form, "Name").trim().to_string();
    if name.is_empty() {
        state.sessions.push_flash_message(
            &ctx.token,
            "error",
            handlers::required_error(&ctx.locale),
        );
        return redirect(&ctx.token, "/groups");
    }
    match db::get_group_by_name(&state.db, &name).await {
        Ok(Some(_)) => {
            state
                .sessions
                .push_flash_message(&ctx.token, "error", "Group already exists");
            return redirect(&ctx.token, "/groups");
        }
        Err(err) => {
            state
                .sessions
                .push_flash_message(&ctx.token, "error", err.to_string());
            return redirect(&ctx.token, "/groups");
        }
        Ok(None) => {}
    }
    let group = Group {
        name: name.clone(),
        description: field_string(&form, "Description"),
        admin: checked(&form, "Admin"),
        locked: checked(&form, "Locked"),
        ..Default::default()
    };
    match db::insert_group(&state.db, &group).await {
        Ok(_) => {
            state.sessions.push_flash(
                &ctx.token,
                "success",
                "Group created",
                vec![],
            );
            log_action(
                state,
                &ctx,
                "info",
                "groups",
                format!("Created group {}", name),
            )
            .await;
        }
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    redirect(&ctx.token, "/groups")
}

async fn render_group_form(
    state: &AppState,
    ctx: &RequestCtx,
    group: &Group,
    is_new: bool,
) -> Response {
    let users = db::list_users(&state.db).await.unwrap_or_default();
    let members: Vec<_> = users
        .iter()
        .filter(|u| u.group_id == group.id)
        .cloned()
        .collect();
    render_page(
        state,
        ctx,
        "group_form.html",
        if is_new { "Create Group" } else { "Edit Group" },
        json!({
            "group": group,
            "members": members,
            "is_new": is_new,
            "RouterPattern": if is_new { "/groups".to_string() } else { format!("/groups/{}", group.id) },
        }),
    )
    .await
}

pub async fn group_new_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    render_group_form(state, &ctx, &Group::default(), true).await
}

pub async fn group_edit_get(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let Some(group) = db::get_group(&state.db, id).await.ok().flatten() else {
        state
            .sessions
            .push_flash_message(&ctx.token, "error", "Group not found");
        return redirect(&ctx.token, "/groups");
    };
    render_group_form(state, &ctx, &group, false).await
}

pub async fn group_update_post(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let Some(existing) = db::get_group(&state.db, id).await.ok().flatten() else {
        state
            .sessions
            .push_flash_message(&ctx.token, "error", "Group not found");
        return redirect(&ctx.token, "/groups");
    };
    let form = parse_form(&body);
    let name = field_string(&form, "Name").trim().to_string();
    if name.is_empty() {
        state.sessions.push_flash_message(
            &ctx.token,
            "error",
            handlers::required_error(&ctx.locale),
        );
        return redirect(&ctx.token, &format!("/groups/{}", existing.id));
    }
    let group = Group {
        id: existing.id,
        name: name.clone(),
        description: field_string(&form, "Description"),
        admin: checked(&form, "Admin"),
        locked: checked(&form, "Locked"),
        ..existing
    };
    match db::update_group(&state.db, &group).await {
        Ok(()) => {
            state
                .sessions
                .push_flash(&ctx.token, "success", "Group updated", vec![]);
            log_action(
                state,
                &ctx,
                "info",
                "groups",
                format!("Updated group {}", name),
            )
            .await;
        }
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    redirect(&ctx.token, &format!("/groups/{}", id))
}

pub async fn group_delete_post(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let name = db::get_group(&state.db, id)
        .await
        .ok()
        .flatten()
        .map(|g| g.name)
        .unwrap_or_default();
    match db::delete_group(&state.db, id).await {
        Ok(()) => {
            state
                .sessions
                .push_flash(&ctx.token, "success", "Group deleted", vec![]);
            log_action(
                state,
                &ctx,
                "info",
                "groups",
                format!("Deleted group {}", name),
            )
            .await;
        }
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    redirect(&ctx.token, "/groups")
}

// ---------------------------------------------------------------------------
// Access Controls
// ---------------------------------------------------------------------------

async fn render_access_page(state: &AppState, ctx: &RequestCtx, tab: &str) -> Response {
    let rules = match tab {
        "access-rules" => db::list_access_rules(&state.db, "group_user")
            .await
            .unwrap_or_default(),
        "global-rules" => db::list_access_rules(&state.db, "global")
            .await
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    let groups = db::list_groups(&state.db).await.unwrap_or_default();
    let users = db::list_users(&state.db).await.unwrap_or_default();
    let config = config_map(state).await;
    let pattern = format!("/access-controls/{}", tab);
    render_page(
        state,
        ctx,
        "access_controls.html",
        "Access Controls",
        json!({
            "tab": tab,
            "rules": rules,
            "groups": groups,
            "users": users,
            "config": config_json(&config),
            "RouterPattern": pattern,
        }),
    )
    .await
}

pub async fn access_rules_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    render_access_page(state, &ctx, "access-rules").await
}

pub async fn global_rules_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    render_access_page(state, &ctx, "global-rules").await
}

pub async fn intergroup_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    render_access_page(state, &ctx, "intergroup").await
}

pub async fn internet_dns_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    render_access_page(state, &ctx, "internet-dns").await
}

pub async fn interclient_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    render_access_page(state, &ctx, "interclient").await
}

fn safe_return(form: &HashMap<String, String>, default: &str) -> String {
    let value = field_string(form, "Return");
    if value.starts_with("/access-controls/") {
        value
    } else {
        default.to_string()
    }
}

pub async fn access_rule_create(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let form = parse_form(&body);
    let scope = field(&form, "Scope").trim();
    let scope = if scope == "global" { "global" } else { "group_user" };
    let default_return = if scope == "global" {
        "/access-controls/global-rules"
    } else {
        "/access-controls/access-rules"
    };
    let rule = AccessRule {
        name: {
            let name = field_string(&form, "Name").trim().to_string();
            if name.is_empty() {
                format!("Rule {}", db::now_string())
            } else {
                name
            }
        },
        description: field_string(&form, "Description"),
        scope: scope.to_string(),
        rule_type: field_string(&form, "RuleType"),
        source_type: field_string(&form, "SourceType"),
        source_value: field_string(&form, "SourceValue"),
        target_type: field_string(&form, "TargetType"),
        target_value: field_string(&form, "TargetValue"),
        service: field_string(&form, "Service"),
        port_range: field_string(&form, "PortRange"),
        enabled: checked(&form, "Enabled"),
        priority: form_i64(&form, "Priority", 100),
        ..Default::default()
    };
    match db::insert_access_rule(&state.db, &rule).await {
        Ok(_) => {
            state
                .sessions
                .push_flash(&ctx.token, "success", "Access rule created", vec![]);
            log_action(
                state,
                &ctx,
                "info",
                "access",
                format!("Created access rule {}", rule.name),
            )
            .await;
        }
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    redirect(&ctx.token, &safe_return(&form, default_return))
}

pub async fn access_rule_delete(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let form = parse_form(&body);
    match db::delete_access_rule(&state.db, id).await {
        Ok(()) => {
            state
                .sessions
                .push_flash(&ctx.token, "success", "Access rule deleted", vec![]);
            log_action(
                state,
                &ctx,
                "info",
                "access",
                format!("Deleted access rule #{}", id),
            )
            .await;
        }
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    redirect(
        &ctx.token,
        &safe_return(&form, "/access-controls/access-rules"),
    )
}

pub async fn access_rule_toggle(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let form = parse_form(&body);
    match db::toggle_access_rule(&state.db, id).await {
        Ok(()) => {
            state
                .sessions
                .push_flash(&ctx.token, "success", "Access rule updated", vec![]);
            log_action(
                state,
                &ctx,
                "info",
                "access",
                format!("Toggled access rule #{}", id),
            )
            .await;
        }
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    redirect(
        &ctx.token,
        &safe_return(&form, "/access-controls/access-rules"),
    )
}

pub async fn access_control_settings(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let form = parse_form(&body);
    let tab = field_string(&form, "Tab");
    let bool_keys: &[&str] = &[
        "intergroup.allow",
        "internet.redirect",
        "internet.block_outside_dns",
        "internet.block_web",
        "interclient.enable",
    ];
    let keys: &[&str] = match tab.as_str() {
        "intergroup" => &["intergroup.allow", "intergroup.rules"],
        "internet-dns" => &[
            "internet.redirect",
            "internet.dns1",
            "internet.dns2",
            "internet.block_outside_dns",
            "internet.block_web",
        ],
        "interclient" => &["interclient.enable", "interclient.deny_groups"],
        _ => &[],
    };
    let mut result = Ok(());
    for key in keys {
        let value = if bool_keys.contains(key) {
            if checked(&form, key) {
                "true".to_string()
            } else {
                "false".to_string()
            }
        } else {
            field_string(&form, key)
        };
        if let Err(err) = db::set_config_value(&state.db, key, &value).await {
            result = Err(err);
            break;
        }
    }
    match result {
        Ok(()) => {
            state
                .sessions
                .push_flash(&ctx.token, "success", "flash.settings_updated", vec![]);
            log_action(
                state,
                &ctx,
                "info",
                "access",
                format!("Updated access control settings ({})", tab),
            )
            .await;
        }
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    redirect(&ctx.token, &format!("/access-controls/{}", tab))
}

// ---------------------------------------------------------------------------
// Connection Policies
// ---------------------------------------------------------------------------

pub async fn policies_list(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let policies = db::list_policies(&state.db).await.unwrap_or_default();
    let users = db::list_users(&state.db).await.unwrap_or_default();
    render_page(
        state,
        &ctx,
        "policies_list.html",
        "Connection Policies",
        json!({
            "policies": policies,
            "users": users,
            "RouterPattern": "/connection-policies",
        }),
    )
    .await
}

async fn render_policy_form(
    state: &AppState,
    ctx: &RequestCtx,
    policy: &ConnectionPolicy,
    is_new: bool,
) -> Response {
    render_page(
        state,
        ctx,
        "policy_form.html",
        if is_new {
            "Create Connection Policy"
        } else {
            "Edit Connection Policy"
        },
        json!({
            "policy": policy,
            "is_new": is_new,
            "RouterPattern": if is_new {
                "/connection-policies/new".to_string()
            } else {
                format!("/connection-policies/{}", policy.id)
            },
        }),
    )
    .await
}

pub async fn policy_new_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let policy = ConnectionPolicy {
        redirect_internet: true,
        ..Default::default()
    };
    render_policy_form(state, &ctx, &policy, true).await
}

pub async fn policy_create_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let form = parse_form(&body);
    let name = field_string(&form, "Name").trim().to_string();
    if name.is_empty() {
        state.sessions.push_flash_message(
            &ctx.token,
            "error",
            handlers::required_error(&ctx.locale),
        );
        return redirect(&ctx.token, "/connection-policies/new");
    }
    let policy = ConnectionPolicy {
        name: name.clone(),
        description: field_string(&form, "Description"),
        allow_access: field_string(&form, "AllowAccess"),
        deny_access: field_string(&form, "DenyAccess"),
        redirect_internet: checked(&form, "RedirectInternet"),
        dns_servers: field_string(&form, "DnsServers"),
        interclient: checked(&form, "Interclient"),
        ..Default::default()
    };
    match db::insert_policy(&state.db, &policy).await {
        Ok(_) => {
            state
                .sessions
                .push_flash(&ctx.token, "success", "Connection policy created", vec![]);
            log_action(
                state,
                &ctx,
                "info",
                "policies",
                format!("Created connection policy {}", name),
            )
            .await;
            redirect(&ctx.token, "/connection-policies")
        }
        Err(err) => {
            state
                .sessions
                .push_flash_message(&ctx.token, "error", err.to_string());
            redirect(&ctx.token, "/connection-policies/new")
        }
    }
}

pub async fn policy_edit_get(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let Some(policy) = db::get_policy(&state.db, id).await.ok().flatten() else {
        state
            .sessions
            .push_flash_message(&ctx.token, "error", "Connection policy not found");
        return redirect(&ctx.token, "/connection-policies");
    };
    render_policy_form(state, &ctx, &policy, false).await
}

pub async fn policy_update_post(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let Some(existing) = db::get_policy(&state.db, id).await.ok().flatten() else {
        state
            .sessions
            .push_flash_message(&ctx.token, "error", "Connection policy not found");
        return redirect(&ctx.token, "/connection-policies");
    };
    let form = parse_form(&body);
    let name = field_string(&form, "Name").trim().to_string();
    if name.is_empty() {
        state.sessions.push_flash_message(
            &ctx.token,
            "error",
            handlers::required_error(&ctx.locale),
        );
        return redirect(&ctx.token, &format!("/connection-policies/{}", existing.id));
    }
    let policy = ConnectionPolicy {
        id: existing.id,
        name: name.clone(),
        description: field_string(&form, "Description"),
        allow_access: field_string(&form, "AllowAccess"),
        deny_access: field_string(&form, "DenyAccess"),
        redirect_internet: checked(&form, "RedirectInternet"),
        dns_servers: field_string(&form, "DnsServers"),
        interclient: checked(&form, "Interclient"),
        ..existing
    };
    match db::update_policy(&state.db, &policy).await {
        Ok(()) => {
            state
                .sessions
                .push_flash(&ctx.token, "success", "Connection policy updated", vec![]);
            log_action(
                state,
                &ctx,
                "info",
                "policies",
                format!("Updated connection policy {}", name),
            )
            .await;
        }
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    redirect(&ctx.token, &format!("/connection-policies/{}", id))
}

pub async fn policy_delete_post(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    match db::delete_policy(&state.db, id).await {
        Ok(()) => {
            state
                .sessions
                .push_flash(&ctx.token, "success", "Connection policy deleted", vec![]);
            log_action(
                state,
                &ctx,
                "info",
                "policies",
                format!("Deleted connection policy #{}", id),
            )
            .await;
        }
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    redirect(&ctx.token, "/connection-policies")
}

// ---------------------------------------------------------------------------
// Authentication
// ---------------------------------------------------------------------------

pub async fn authentication_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let tab = params
        .get("tab")
        .cloned()
        .filter(|t| matches!(t.as_str(), "general" | "local" | "ldap" | "radius" | "saml"))
        .unwrap_or_else(|| "general".to_string());
    let mut config = config_map(state).await;
    if config.get("auth.db_override").map(String::as_str) != Some("true") {
        config.insert("auth.module.type".into(), state.config.auth_type());
        if let Some(address) = state.config.ldap_address() {
            config.insert("auth.ldap.address".into(), address);
        }
        config.insert("auth.ldap.transport".into(), state.config.ldap_transport());
        if let Some(bind_dn) = state.config.ldap_bind_dn() {
            config.insert("auth.ldap.bind_dn".into(), bind_dn);
        }
        config.insert(
            "auth.ldap.insecure".into(),
            if state.config.ldap_insecure() {
                "true".into()
            } else {
                "false".into()
            },
        );
    }
    render_page(
        state,
        &ctx,
        "authentication.html",
        "Authentication",
        json!({
            "tab": tab,
            "config": config_json(&config),
            "RouterPattern": "/authentication",
        }),
    )
    .await
}

pub async fn authentication_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let form = parse_form(&body);
    let tab = field_string(&form, "Tab");
    let bool_keys: &[&str] = &["auth.mfa.require", "auth.local.allow_autologin", "auth.ldap.insecure"];
    let keys: &[&str] = match tab.as_str() {
        "local" => &["auth.local.allow_autologin"],
        "ldap" => &[
            "auth.ldap.address",
            "auth.ldap.bind_dn",
            "auth.ldap.transport",
            "auth.ldap.insecure",
        ],
        "radius" => &["auth.radius.server", "auth.radius.secret"],
        "saml" => &["auth.saml.idp_url", "auth.saml.entity_id"],
        _ => &["auth.module.type", "auth.mfa.require", "auth.local.allow_autologin"],
    };
    let mut result = Ok(());
    for key in keys {
        let value = if bool_keys.contains(key) {
            if checked(&form, key) {
                "true".to_string()
            } else {
                "false".to_string()
            }
        } else {
            field_string(&form, key)
        };
        if let Err(err) = db::set_config_value(&state.db, key, &value).await {
            result = Err(err);
            break;
        }
    }
    if result.is_ok() {
        result = db::set_config_value(&state.db, "auth.db_override", "true").await;
    }
    match result {
        Ok(()) => {
            state
                .sessions
                .push_flash(&ctx.token, "success", "flash.settings_updated", vec![]);
            log_action(
                state,
                &ctx,
                "info",
                "authentication",
                format!("Updated authentication settings ({})", tab),
            )
            .await;
        }
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    redirect(
        &ctx.token,
        &format!("/authentication?tab={}", if tab.is_empty() { "general" } else { &tab }),
    )
}

// ---------------------------------------------------------------------------
// Certificate Management
// ---------------------------------------------------------------------------

async fn render_cert_management(state: &AppState, ctx: &RequestCtx, tab: &str) -> Response {
    let inventory = inventory_or_default(state).await;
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
    let client_certs: Vec<_> = inventory
        .certificates
        .iter()
        .filter(|cert| cert.purpose == "client")
        .cloned()
        .collect();
    let easyrsa = db::get_easyrsa_config(&state.db)
        .await
        .ok()
        .flatten()
        .unwrap_or_else(db::fallback_easyrsa_config);
    let config = config_map(state).await;
    let pattern = match tab {
        "web" => "/certificate-management/web-server",
        "client" => "/certificate-management/client-certificates",
        _ => "/certificate-management/ca",
    };
    render_page(
        state,
        ctx,
        "certificate_management.html",
        "Certificate Management",
        json!({
            "tab": tab,
            "server_cert": server_cert,
            "admin_cert": admin_cert,
            "ca": inventory.ca,
            "certificates": client_certs,
            "EasyRSA": easyrsa,
            "config": config_json(&config),
            "RouterPattern": pattern,
        }),
    )
    .await
}

pub async fn cert_web_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    render_cert_management(state, &ctx, "web").await
}

pub async fn cert_ca_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    render_cert_management(state, &ctx, "ca").await
}

pub async fn cert_client_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    render_cert_management(state, &ctx, "client").await
}

pub async fn client_cert_create_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let form = parse_form(&body);
    let name = field_string(&form, "Name").trim().to_string();
    if name.is_empty() {
        state.sessions.push_flash_message(
            &ctx.token,
            "error",
            handlers::required_error(&ctx.locale),
        );
        return redirect(&ctx.token, "/certificate-management/client-certificates");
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
                .push_flash(&ctx.token, "success", "flash.cert_created", vec![name.clone()]);
            log_action(
                state,
                &ctx,
                "info",
                "certificates",
                format!("Created client certificate {}", name),
            )
            .await;
        }
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    redirect(&ctx.token, "/certificate-management/client-certificates")
}

// ---------------------------------------------------------------------------
// Advanced
// ---------------------------------------------------------------------------

async fn render_advanced_page(
    state: &AppState,
    ctx: &RequestCtx,
    tab: &str,
    extra: Value,
) -> Response {
    let settings = handlers::current_settings(state).await;
    let cfg = load_ov_config(state).await;
    let server_conf = std::fs::read_to_string(
        PathBuf::from(&settings.ov_config_path).join("server.conf"),
    )
    .unwrap_or_default();
    let config = config_map(state).await;
    let pattern = match tab {
        "directives" => "/advanced/directives",
        "web-service" => "/advanced/web-service-settings",
        "report" => "/advanced/report",
        _ => "/advanced/config-editor",
    };
    let mut context = json!({
        "Settings": cfg,
        "BeeSettings": settings,
        "server_conf": server_conf,
        "config": config_json(&config),
        "tab": tab,
        "RouterPattern": pattern,
    });
    if let (Some(target), Some(source)) = (context.as_object_mut(), extra.as_object()) {
        for (key, value) in source {
            target.insert(key.clone(), value.clone());
        }
    }
    render_page(state, ctx, "advanced.html", "Advanced", context).await
}

pub async fn advanced_config_editor_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    render_advanced_page(state, &ctx, "config-editor", json!({})).await
}

pub async fn advanced_config_editor_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let form = parse_form(&body);
    let settings = handlers::current_settings(state).await;
    let dest_path = PathBuf::from(&settings.ov_config_path).join("server.conf");
    if let Some(parent) = dest_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let content = field_string(&form, "ServerConfig").replace("\r\n", "\n");
    match std::fs::write(&dest_path, content) {
        Ok(()) => {
            state
                .sessions
                .push_flash(&ctx.token, "success", "flash.config_updated", vec![]);
            log_action(
                state,
                &ctx,
                "info",
                "advanced",
                "Edited server.conf from the config editor".to_string(),
            )
            .await;
        }
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    redirect(&ctx.token, "/advanced/config-editor")
}

pub async fn advanced_directives_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    render_advanced_page(state, &ctx, "directives", json!({})).await
}

pub async fn advanced_directives_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let form = parse_form(&body);
    let mut cfg = load_ov_config(state).await;
    handlers::apply_ov_config_form(&mut cfg, &form);
    match save_ov_and_reload(state, &cfg).await {
        Ok(signal_err) => {
            push_config_flash(state, &ctx, signal_err);
            log_action(
                state,
                &ctx,
                "info",
                "advanced",
                "Updated OpenVPN directives".to_string(),
            )
            .await;
        }
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    redirect(&ctx.token, "/advanced/directives")
}

pub async fn advanced_web_service_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    render_advanced_page(state, &ctx, "web-service", json!({})).await
}

pub async fn advanced_web_service_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
    body: Bytes,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let form = parse_form(&body);
    let mut settings = handlers::current_settings(state).await;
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
    let settings_result = if settings.id > 0 {
        db::update_settings(&state.db, &settings).await
    } else {
        let default_settings = crate::models::Settings {
            profile: "default".into(),
            ..settings.clone()
        };
        db::insert_default_settings(&state.db, &default_settings).await
    };
    let mut result = settings_result;
    if result.is_ok() {
        if let Ok(Some(saved)) = db::get_settings(&state.db).await {
            settings = saved;
        }
        state.set_settings(settings);
        let keys = [
            "admin_ui.https.port",
            "cs.https.port",
            "web.ui.title",
            "web.ui.theme",
        ];
        for key in keys {
            if !form.contains_key(key) {
                continue;
            }
            if let Err(err) = db::set_config_value(&state.db, key, &field_string(&form, key)).await {
                result = Err(err);
                break;
            }
        }
    }
    match result {
        Ok(()) => {
            state
                .sessions
                .push_flash(&ctx.token, "success", "flash.settings_updated", vec![]);
            log_action(
                state,
                &ctx,
                "info",
                "advanced",
                "Updated web service settings".to_string(),
            )
            .await;
        }
        Err(err) => state
            .sessions
            .push_flash_message(&ctx.token, "error", err.to_string()),
    }
    redirect(&ctx.token, "/advanced/web-service-settings")
}

pub async fn advanced_report_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    let sysinfo_val = sysinfo::get_system_info();
    let (network, address) = handlers::settings_for_client(state);
    let client = mi::Client::new(network, address);
    let version = client
        .get_version()
        .await
        .map(|v| serde_json::to_value(v).unwrap_or(Value::Null))
        .unwrap_or(Value::Null);
    let status_val = client
        .get_status()
        .await
        .map(|s| serde_json::to_value(s).unwrap_or(Value::Null))
        .unwrap_or(Value::Null);
    let easyrsa = db::get_easyrsa_config(&state.db)
        .await
        .ok()
        .flatten()
        .unwrap_or_else(db::fallback_easyrsa_config);
    let activity = db::list_activity(&state.db, 20).await.unwrap_or_default();
    let config_items = db::list_config_items(&state.db).await.unwrap_or_default();
    let settings = handlers::current_settings(state).await;
    let log_path = PathBuf::from(&settings.ov_config_path).join("log/openvpn.log");
    let log_content = std::fs::read_to_string(&log_path).unwrap_or_default();
    let logs: Vec<String> = log_content
        .lines()
        .filter(|line| !line.contains(" MANAGEMENT: "))
        .rev()
        .take(80)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .map(str::to_string)
        .collect();
    render_advanced_page(
        state,
        &ctx,
        "report",
        json!({
            "sysinfo": sysinfo_val,
            "ovversion": version,
            "ovstatus": status_val,
            "EasyRSA": easyrsa,
            "activity": activity,
            "config_items": config_items,
            "logs": logs,
        }),
    )
    .await
}

// ---------------------------------------------------------------------------
// Legacy redirects
// ---------------------------------------------------------------------------

pub async fn redirect_vpn_server(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    redirect(&ctx.token, "/vpn-server/network")
}

pub async fn redirect_advanced(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let state = state.as_ref();
    let ctx = match ctx_or_login(state, &headers, &jar).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };
    redirect(&ctx.token, "/advanced/config-editor")
}
