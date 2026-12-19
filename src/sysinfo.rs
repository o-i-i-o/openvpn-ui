//! Linux system information helpers (mirrors the fields exposed by gosigar).

use chrono::Local;

use crate::models::{LoadAvg, Memory, Swap, SysInfo};

pub fn get_system_info() -> SysInfo {
    let mut info = SysInfo {
        arch: std::env::consts::ARCH.to_string(),
        os: std::env::consts::OS.to_string(),
        current_time: Some(Local::now()),
        ..Default::default()
    };

    if let Ok(uptime) = read_uptime() {
        info.uptime = uptime;
        info.uptime_s = format_uptime(uptime);
    }

    if let Ok(content) = std::fs::read_to_string("/proc/meminfo") {
        let mut total = 0u64;
        let mut free = 0u64;
        let mut swap_total = 0u64;
        let mut swap_free = 0u64;
        let mut available: Option<u64> = None;
        let mut buffers = 0u64;
        let mut cached = 0u64;
        for line in content.lines() {
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let kb: u64 = value
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let bytes = kb * 1024;
            match key {
                "MemTotal" => total = bytes,
                "MemFree" => free = bytes,
                "MemAvailable" => available = Some(bytes),
                "Buffers" => buffers = bytes,
                "Cached" => cached = bytes,
                "SwapTotal" => swap_total = bytes,
                "SwapFree" => swap_free = bytes,
                _ => {}
            }
        }
        let actual_free = available.unwrap_or(free + buffers + cached);
        info.memory = Memory {
            total,
            free,
            used: total.saturating_sub(free),
            available: actual_free,
        };
        info.swap = Swap {
            total: swap_total,
            free: swap_free,
            used: swap_total.saturating_sub(swap_free),
        };
    }

    if let Ok(content) = std::fs::read_to_string("/proc/loadavg") {
        let fields: Vec<&str> = content.split_whitespace().collect();
        if fields.len() >= 3 {
            info.load_avg = LoadAvg {
                one: fields[0].parse::<f64>().unwrap_or(0.0).round_to(2),
                five: fields[1].parse::<f64>().unwrap_or(0.0).round_to(2),
                fifteen: fields[2].parse::<f64>().unwrap_or(0.0).round_to(2),
            };
        }
    }

    if let Ok(content) = std::fs::read_to_string("/proc/stat") {
        info.cpu_count = content
            .lines()
            .filter(|line| line.starts_with("cpu") && line.as_bytes().get(3) != Some(&b' '))
            .count();
    }

    info
}

trait Round2 {
    fn round_to(self, digits: i32) -> f64;
}

impl Round2 for f64 {
    fn round_to(self, digits: i32) -> f64 {
        let factor = 10f64.powi(digits);
        (self * factor).round() / factor
    }
}

fn read_uptime() -> std::io::Result<u64> {
    let content = std::fs::read_to_string("/proc/uptime")?;
    let seconds = content
        .split_whitespace()
        .next()
        .and_then(|v| v.parse::<f64>().ok())
        .unwrap_or(0.0);
    Ok(seconds as u64)
}

fn format_uptime(total_seconds: u64) -> String {
    let days = total_seconds / (60 * 60 * 24);
    let minutes = total_seconds / 60;
    let hours = (minutes / 60) % 24;
    let minutes = minutes % 60;
    if days != 0 {
        let plural = if days > 1 { "s" } else { "" };
        format!("{days} day{plural}, {hours:2}:{minutes:02}")
    } else {
        format!("{hours:2}:{minutes:02}")
    }
}
