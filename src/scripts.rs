//! Helpers around the shell scripts shipped with the OpenVPN-UI container.
//!
//! The scripts live in `/opt/scripts` and read `../openvpn-ui/conf/app.conf`
//! relative to their working directory, therefore we execute them from there.

use std::path::PathBuf;

use anyhow::{anyhow, Context, Result};
use tokio::process::Command;

pub fn scripts_dir() -> PathBuf {
    std::env::var_os("OPENVPN_UI_SCRIPTS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/opt/scripts"))
}

pub async fn run_script(script: &str, args: &[String], envs: &[(&str, String)]) -> Result<()> {
    let dir = scripts_dir();
    let script_path = dir.join(script);
    let mut command = Command::new("bash");
    command.arg(&script_path);
    for arg in args {
        command.arg(arg);
    }
    for (key, value) in envs {
        command.env(key, value);
    }
    command.current_dir(&dir);

    let output = command
        .output()
        .await
        .with_context(|| format!("unable to execute {}", script_path.display()))?;
    if !output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(anyhow!(
            "{} failed (exit {}): {}{}",
            script,
            output.status.code().unwrap_or(-1),
            stdout.trim(),
            if stderr.trim().is_empty() {
                String::new()
            } else {
                format!(" {}", stderr.trim())
            }
        ));
    }
    Ok(())
}
