//! Template rendering, request/session helpers and HTTP response utilities.

use std::collections::HashMap;

use axum::body::Bytes;
use axum::http::header::{ACCEPT_LANGUAGE, LOCATION, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use chrono::{DateTime, NaiveDateTime, TimeZone, Utc};
use minijinja::value::{Rest, Value as JinjaValue};
use minijinja::{Environment, State};
use serde_json::{json, Map, Value};

use crate::auth::{localize_flash, SessionStore};
use crate::i18n;
use crate::models::User;
use crate::state::AppState;

pub const SESSION_COOKIE: &str = "openvpn_ui_session";
pub const LOCALE_COOKIE: &str = "locale";

pub fn build_templates(views_dir: &std::path::Path) -> anyhow::Result<Environment<'static>> {
    let mut env = Environment::new();
    env.set_loader(minijinja::path_loader(views_dir));
    env.set_undefined_behavior(minijinja::UndefinedBehavior::Lenient);
    env.set_auto_escape_callback(|name| {
        if name.ends_with(".html") || name.ends_with(".htm") {
            minijinja::AutoEscape::Html
        } else {
            minijinja::AutoEscape::None
        }
    });
    env.add_function("t", translate_fn);
    env.add_function("field_error_exist", field_error_exist);
    env.add_function("field_error_message", field_error_message);
    env.add_function("printkb", printkb);
    env.add_function("printmb", printmb);
    env.add_function("printmbold", printmb_old);
    env.add_function("printgb", printgb);
    env.add_function("percent", percent);
    env.add_function("dateformat", dateformat_fn);
    env.add_filter("dateformat", dateformat);
    Ok(env)
}

fn translate_fn(state: &State, key: String, args: Rest<JinjaValue>) -> String {
    let locale = state
        .lookup("locale")
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| i18n::DEFAULT_LOCALE.to_string());
    let args: Vec<Value> = args
        .0
        .iter()
        .map(|arg| {
            Value::String(
                arg.as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| arg.to_string()),
            )
        })
        .collect();
    i18n::translate(&locale, &key, &args)
}

fn field_error_exist(validation: JinjaValue, key: String) -> bool {
    if validation.is_undefined() || validation.is_none() {
        return false;
    }
    match validation.get_item(&JinjaValue::from(key)) {
        Ok(value) => !(value.is_undefined() || value.is_none()),
        Err(_) => false,
    }
}

fn field_error_message(validation: JinjaValue, key: String) -> JinjaValue {
    if validation.is_undefined() || validation.is_none() {
        return JinjaValue::from_serialize(json!({}));
    }
    match validation.get_item(&JinjaValue::from(key)) {
        Ok(value) if !(value.is_undefined() || value.is_none()) => value,
        _ => JinjaValue::from_serialize(json!({})),
    }
}

fn value_to_i64(value: &JinjaValue) -> i64 {
    if let Some(v) = value.as_i64() {
        return v;
    }
    if let Some(v) = value.as_usize() {
        return v as i64;
    }
    if let Some(s) = value.as_str() {
        if let Ok(v) = s.parse::<i64>() {
            return v;
        }
        if let Ok(v) = s.parse::<f64>() {
            return v as i64;
        }
        return 0;
    }
    value
        .to_string()
        .parse::<f64>()
        .map(|v| v as i64)
        .unwrap_or(0)
}

fn value_to_u64(value: &JinjaValue) -> u64 {
    value_to_i64(value).max(0) as u64
}

fn format_number(n: i64, sep: char) -> String {
    let negative = n < 0;
    let digits = n.unsigned_abs().to_string();
    let mut out = String::new();
    if negative {
        out.push('-');
    }
    let len = digits.len();
    for (idx, ch) in digits.chars().enumerate() {
        if idx > 0 && (len - idx) % 3 == 0 {
            out.push(sep);
        }
        out.push(ch);
    }
    out
}

fn printkb(value: JinjaValue) -> String {
    format_number((value_to_u64(&value) / 1024) as i64, '\u{00A0}')
}

fn printmb(value: JinjaValue) -> String {
    format_number((value_to_u64(&value) / 1024 / 1024) as i64, '\u{00A0}')
}

fn printmb_old(value: JinjaValue) -> String {
    format_number((value_to_u64(&value) / 1024 / 1024) as i64, ' ')
}

fn printgb(value: JinjaValue) -> String {
    format_number((value_to_u64(&value) / 1024 / 1024 / 1024) as i64, ' ')
}

fn percent(x: JinjaValue, y: JinjaValue) -> String {
    let x = value_to_u64(&x);
    let y = value_to_u64(&y);
    if x == 0 || y == 0 {
        "0".to_string()
    } else {
        let p = ((x as f64 / y as f64) * 100.0) as i64;
        p.to_string()
    }
}

fn dateformat(value: JinjaValue, fmt: Option<String>) -> String {
    if value.is_undefined() || value.is_none() {
        return String::new();
    }
    let raw = value
        .as_str()
        .map(str::to_string)
        .unwrap_or_else(|| value.to_string());
    if raw.is_empty() {
        return String::new();
    }
    let output_fmt = match fmt.as_deref() {
        Some(f) if f.contains("15:04:05") => "%Y-%m-%d %H:%M:%S",
        _ => "%Y-%m-%d %H:%M",
    };
    let dt = parse_datetime(&raw);
    if let Some(dt) = dt {
        return dt.format(output_fmt).to_string();
    }
    // Fall back to trimming a date/time string into a readable shape.
    let cleaned = raw.replace('T', " ");
    if cleaned.len() >= 16 {
        cleaned[..16].to_string()
    } else {
        cleaned
    }
}

fn dateformat_fn(value: JinjaValue, fmt: Option<String>) -> String {
    dateformat(value, fmt)
}

fn parse_datetime(raw: &str) -> Option<DateTime<Utc>> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        return Some(dt.with_timezone(&Utc));
    }
    for fmt in [
        "%Y-%m-%d %H:%M:%S%.f%:z",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
    ] {
        if let Ok(dt) = NaiveDateTime::parse_from_str(raw, fmt) {
            return Some(Utc.from_utc_datetime(&dt));
        }
        if let Ok(dt) = DateTime::parse_from_str(raw, fmt) {
            return Some(dt.with_timezone(&Utc));
        }
    }
    None
}

pub struct RequestCtx {
    pub token: String,
    pub user: Option<User>,
    pub locale: String,
}

impl RequestCtx {
    pub async fn load(
        state: &AppState,
        headers: &HeaderMap,
        jar: &CookieJar,
        sessions: &SessionStore,
    ) -> Self {
        let locale = i18n::resolve_locale(
            jar.get(LOCALE_COOKIE).map(|c| c.value()),
            headers.get(ACCEPT_LANGUAGE).and_then(|v| v.to_str().ok()),
        );
        let token = sessions.ensure(jar.get(SESSION_COOKIE).map(|c| c.value()));
        let user = if let Some(uid) = sessions.user_id(&token) {
            match crate::db::get_user_by_id(&state.db, uid).await {
                Ok(Some(user)) => Some(user),
                _ => {
                    sessions.set_user(&token, None);
                    None
                }
            }
        } else {
            None
        };
        Self {
            token,
            user,
            locale,
        }
    }
}

pub fn attach_session(mut response: Response, token: &str) -> Response {
    let cookie = Cookie::build((SESSION_COOKIE, token.to_string()))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .build();
    if let Ok(value) = HeaderValue::from_str(&cookie.to_string()) {
        response.headers_mut().append(SET_COOKIE, value);
    }
    response
}

pub fn set_locale_cookie(response: &mut Response, locale: &str) {
    let cookie = Cookie::build((LOCALE_COOKIE, locale.to_string()))
        .path("/")
        .same_site(SameSite::Lax)
        .build();
    if let Ok(value) = HeaderValue::from_str(&cookie.to_string()) {
        response.headers_mut().append(SET_COOKIE, value);
    }
}

pub fn redirect(token: &str, location: &str) -> Response {
    let mut response = StatusCode::FOUND.into_response();
    if let Ok(value) = HeaderValue::from_str(location) {
        response.headers_mut().insert(LOCATION, value);
    }
    attach_session(response, token)
}

pub fn html_response(token: &str, body: String) -> Response {
    (
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
        body,
    )
        .into_response()
        .pipe(|response| attach_session(response, token))
}

pub fn json_response(token: &str, status: StatusCode, body: Value) -> Response {
    let mut response = (status, axum::Json(body)).into_response();
    response = attach_session(response, token);
    response
}

pub fn api_success(token: &str, message: Option<String>, data: Option<Value>) -> Response {
    let mut object = Map::new();
    object.insert("status".to_string(), Value::String("success".to_string()));
    if let Some(message) = message {
        object.insert("message".to_string(), Value::String(message));
    }
    if let Some(data) = data {
        object.insert("data".to_string(), data);
    }
    json_response(token, StatusCode::OK, Value::Object(object))
}

pub fn api_error(token: &str, message: impl Into<String>) -> Response {
    json_response(
        token,
        StatusCode::BAD_REQUEST,
        json!({"status": "error", "message": message.into()}),
    )
}

pub fn api_unauthorized(token: &str) -> Response {
    api_error(token, "You are not authorized")
}

pub fn parse_form(body: &Bytes) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for (key, value) in url::form_urlencoded::parse(body) {
        map.insert(key.to_string(), value.to_string());
    }
    map
}

pub fn field<'a>(form: &'a HashMap<String, String>, key: &str) -> &'a str {
    form.get(key).map(String::as_str).unwrap_or("")
}

pub fn field_string(form: &HashMap<String, String>, key: &str) -> String {
    field(form, key).to_string()
}

pub fn flash_context(state: &AppState, ctx: &RequestCtx) -> Value {
    match state.sessions.take_flash(&ctx.token) {
        Some(flash) => {
            let flash = localize_flash(flash, &ctx.locale);
            let mut map = Map::new();
            map.insert(flash.kind, Value::String(flash.message));
            Value::Object(map)
        }
        None => Value::Null,
    }
}

pub async fn render_page(
    state: &AppState,
    ctx: &RequestCtx,
    template: &str,
    title_key: &str,
    mut context: Value,
) -> Response {
    if !context.is_object() {
        context = json!({});
    }
    let object = context.as_object_mut().expect("context object");
    object.insert("locale".to_string(), Value::String(ctx.locale.clone()));
    object.insert("locales".to_string(), i18n::available_locales());
    object.insert("js_strings".to_string(), i18n::js_strings(&ctx.locale));
    object.insert("IsLogin".to_string(), Value::Bool(ctx.user.is_some()));
    object.insert(
        "Userinfo".to_string(),
        serde_json::to_value(&ctx.user).unwrap_or(Value::Null),
    );
    object.insert(
        "breadcrumbs".to_string(),
        json!({
            "Title": if title_key.is_empty() { String::new() } else { i18n::translate(&ctx.locale, title_key, &[]) },
            "Subtitle": ""
        }),
    );
    object.insert("flash".to_string(), flash_context(state, ctx));

    match state.templates.get_template(template) {
        Ok(tpl) => match tpl.render(&context) {
            Ok(html) => html_response(&ctx.token, html),
            Err(err) => {
                tracing::error!(%err, template, "template render error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Template error: {err}"),
                )
                    .into_response()
                    .pipe(|response| attach_session(response, &ctx.token))
            }
        },
        Err(err) => {
            tracing::error!(%err, template, "template load error");
            (StatusCode::NOT_FOUND, format!("Template not found: {err}"))
                .into_response()
                .pipe(|response| attach_session(response, &ctx.token))
        }
    }
}

// Small extension to make response chaining concise.
trait Pipe: Sized {
    fn pipe<R>(self, f: impl FnOnce(Self) -> R) -> R {
        f(self)
    }
}
impl<T> Pipe for T {}

/// Build a validation error map: field -> rule -> localized message.
pub fn validation_map(locale: &str, errors: Vec<(&str, &str, String)>) -> Option<Value> {
    if errors.is_empty() {
        return None;
    }
    let mut fields = Map::new();
    for (field, rule, message) in errors {
        let entry = fields
            .entry(field.to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Value::Object(rules) = entry {
            rules.insert(rule.to_string(), Value::String(message));
        }
    }
    let _ = locale;
    Some(Value::Object(fields))
}

pub fn translation(locale: &str, key: &str) -> String {
    i18n::translate(locale, key, &[])
}
