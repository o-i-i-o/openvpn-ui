//! Rendering of the OpenVPN / EasyRSA configuration templates in `conf/`.

use std::path::Path;

use anyhow::{Context, Result};
use minijinja::Environment;
use serde::Serialize;

/// Convert legacy Go template dot-field expressions (`{{ .Field }}`) into
/// minijinja expressions (`{{ Field }}`).
///
/// Keep this transformation deliberately small: the bundled `conf/*.tpl`
/// files only interpolate scalar/string fields.  Dotted sub-paths such as
/// `{{ .Settings.Profile }}` remain valid because only the leading dot is
/// removed.
fn preprocess_legacy_template(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    let mut rest = source;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 2..];
        if let Some(end) = after_open.find("}}") {
            let inner = &after_open[..end];
            let leading_ws_len = inner.len() - inner.trim_start().len();
            let (leading_ws, body) = inner.split_at(leading_ws_len);
            let body = if let Some(stripped) = body.strip_prefix('.') {
                if stripped
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                {
                    stripped
                } else {
                    body
                }
            } else {
                body
            };
            out.push_str("{{");
            out.push_str(leading_ws);
            out.push_str(body);
            out.push_str("}}");
            rest = &after_open[end + 2..];
        } else {
            out.push_str(&rest[start..]);
            rest = "";
        }
    }
    out.push_str(rest);
    out
}

pub fn render_config_template(tpl_path: &Path, context: &impl Serialize) -> Result<String> {
    let source = std::fs::read_to_string(tpl_path)
        .with_context(|| format!("unable to read template {}", tpl_path.display()))?;
    let source = preprocess_legacy_template(&source);
    let mut env = Environment::new();
    env.set_undefined_behavior(minijinja::UndefinedBehavior::Lenient);
    let value = serde_json::to_value(context)?;
    env.render_str(&source, value)
        .with_context(|| format!("unable to render template {}", tpl_path.display()))
}

pub fn save_config_template(
    tpl_path: &Path,
    context: &impl Serialize,
    dest_path: &Path,
) -> Result<()> {
    let rendered = render_config_template(tpl_path, context)?;
    if let Some(parent) = dest_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("unable to create directory {}", parent.display()))?;
    }
    std::fs::write(dest_path, rendered)
        .with_context(|| format!("unable to write {}", dest_path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_legacy_dot_expressions() {
        let src = "dev {{ .Device }}\nremote {{ .ServerAddress }} {{.Port}}\n";
        assert_eq!(
            preprocess_legacy_template(src),
            "dev {{ Device }}\nremote {{ ServerAddress }} {{Port}}\n"
        );
    }

    #[test]
    fn leaves_non_field_expressions_untouched() {
        let src = "{{ foo }} {{ . }} {{ .5 }}";
        assert_eq!(preprocess_legacy_template(src), src);
    }
}
