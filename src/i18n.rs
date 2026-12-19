//! Internationalization helpers built on top of `rust-i18n`.

use serde_json::{Map, Value};

pub const DEFAULT_LOCALE: &str = "en";

pub const SUPPORTED_LOCALES: &[(&str, &str)] = &[("en", "English"), ("zh-CN", "简体中文")];

/// Strings that are also needed by browser-side JavaScript.
const JS_KEYS: &[&str] = &[
    "common.light",
    "common.dark",
    "common.confirm_save",
    "common.confirm_save_manual",
    "common.confirm_remove_pki",
    "common.confirm_remove_ovpn",
    "common.confirm_remove_static",
    "common.confirm_remove_all",
    "common.confirm_remove_db",
    "common.confirm_copy_vars",
    "common.confirm_gen_crl",
    "common.confirm_init_pki",
    "common.confirm_build_ca",
    "common.confirm_build_server",
    "common.confirm_gen_dh",
    "common.confirm_gen_ta",
    "common.confirm_init_all",
    "common.confirm_delete_user",
    "certs.email_subject",
    "certs.email_body",
    "certs.email_greeting",
    "certs.email_intro",
    "certs.email_name",
    "certs.email_tfa",
    "certs.email_registered",
    "certs.email_closing",
    "certs.email_signature",
];

/// Normalize any locale tag (`zh`, `zh_CN`, `zh-Hans`, `en-US`, ...) to one of
/// the supported locale identifiers.
pub fn normalize_locale(input: &str) -> Option<&'static str> {
    let lower = input.trim().replace('_', "-").to_ascii_lowercase();
    if lower == "zh" || lower.starts_with("zh-") {
        Some("zh-CN")
    } else if lower == "en" || lower.starts_with("en-") {
        Some("en")
    } else {
        None
    }
}

/// Resolve the locale for a request: explicit cookie, then `Accept-Language`.
pub fn resolve_locale(cookie: Option<&str>, accept_language: Option<&str>) -> String {
    if let Some(locale) = cookie.and_then(normalize_locale) {
        return locale.to_string();
    }
    if let Some(header) = accept_language {
        for part in header.split(',') {
            let tag = part.split(';').next().unwrap_or("").trim();
            if let Some(locale) = normalize_locale(tag) {
                return locale.to_string();
            }
        }
    }
    DEFAULT_LOCALE.to_string()
}

pub fn translate_args(locale: &str, key: &str, args: &[Value]) -> String {
    let mut text = rust_i18n::t!(key, locale = locale).to_string();
    for (index, arg) in args.iter().enumerate() {
        let value = match arg {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        text = text.replace(&format!("%{{{index}}}"), &value);
    }
    text
}

pub fn translate(locale: &str, key: &str, args: &[Value]) -> String {
    translate_args(locale, key, args)
}

pub fn js_strings(locale: &str) -> Value {
    let mut map = Map::new();
    for key in JS_KEYS {
        let value = translate(locale, key, &[]);
        map.insert((*key).to_string(), Value::String(value));
    }
    Value::Object(map)
}

pub fn available_locales() -> Value {
    Value::Array(
        SUPPORTED_LOCALES
            .iter()
            .map(|(code, label)| {
                serde_json::json!({
                    "code": code,
                    "label": label,
                })
            })
            .collect(),
    )
}
