//! Async client for the OpenVPN management interface.

use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UnixStream};

use crate::models::{LoadStats, OVClient, RoutingPath, Status, Version};

trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct Client {
    pub network: String,
    pub address: String,
}

impl Client {
    pub fn new(network: impl Into<String>, address: impl Into<String>) -> Self {
        Self {
            network: network.into(),
            address: address.into(),
        }
    }

    async fn execute(&self, command: &str) -> Result<String> {
        let address = self.address.clone();
        let network = self.network.clone();
        let command = command.to_string();
        tokio::time::timeout(TIMEOUT, async move {
            let stream: Box<dyn AsyncStream> = if network == "unix" {
                match UnixStream::connect(&address).await {
                    Ok(s) => Box::new(s),
                    Err(e) if address.starts_with('/') && !address.ends_with(".sock") => {
                        // Allow a bare socket path that does not end in `.sock`.
                        return Err(anyhow!(
                            "unable to connect to management interface {address}: {e}"
                        ));
                    }
                    Err(e) => {
                        return Err(anyhow!(
                            "unable to connect to management interface {address}: {e}"
                        ))
                    }
                }
            } else {
                let s = TcpStream::connect(&address).await.with_context(|| {
                    format!("unable to connect to management interface {address}")
                })?;
                Box::new(s)
            };

            let mut reader = BufReader::new(stream);
            // The welcome banner ends with a newline.
            let mut banner = String::new();
            reader.read_line(&mut banner).await?;

            {
                let writer = reader.get_mut();
                writer.write_all(command.as_bytes()).await?;
                writer.write_all(b"\n").await?;
                writer.flush().await?;
            }

            let mut response = String::new();
            loop {
                let mut line = String::new();
                let read = reader.read_line(&mut line).await?;
                if read == 0 {
                    break;
                }
                response.push_str(&line);
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if trimmed.starts_with("END")
                    || trimmed.starts_with("SUCCESS:")
                    || trimmed.starts_with("ERROR:")
                {
                    break;
                }
            }
            Ok::<String, anyhow::Error>(response)
        })
        .await
        .map_err(|_| anyhow!("management interface timed out"))?
    }

    pub async fn get_pid(&self) -> Result<i64> {
        let response = self.execute("pid").await?;
        let line = response.trim();
        let value = line
            .strip_prefix("SUCCESS: pid=")
            .ok_or_else(|| anyhow!("bad pid response: {line}"))?;
        value
            .trim()
            .parse::<i64>()
            .map_err(|e| anyhow!("bad pid value: {e}"))
    }

    pub async fn get_version(&self) -> Result<Version> {
        let response = self.execute("version").await?;
        let mut version = Version::default();
        for line in response.lines() {
            let line = line.trim();
            if let Some(v) = line.strip_prefix("OpenVPN Version: ") {
                version.openvpn = v.to_string();
            } else if let Some(v) = line.strip_prefix("Management Version: ") {
                version.management = v.to_string();
            } else if line.starts_with("ERROR:") {
                return Err(anyhow!("bad version response: {line}"));
            }
        }
        if version.openvpn.is_empty() && version.management.is_empty() {
            return Err(anyhow!("empty version response"));
        }
        Ok(version)
    }

    pub async fn get_status(&self) -> Result<Status> {
        let response = self.execute("status 2").await?;
        let mut status = Status::default();
        for line in response.lines() {
            let line = line.trim();
            if line.is_empty() || line == "END" {
                continue;
            }
            if line.starts_with("ERROR:") {
                return Err(anyhow!("bad status response: {line}"));
            }
            let fields: Vec<&str> = line.split(',').collect();
            match fields[0] {
                "TITLE" if fields.len() > 1 => status.title = fields[1].to_string(),
                "TIME" if fields.len() > 1 => status.time = fields[1].to_string(),
                "GLOBAL_STATS" if fields.len() > 2 && fields[1] == "dco_enabled" => {
                    status.dco_enabled = fields[2].trim() == "1";
                }
                "ROUTING_TABLE" if fields.len() > 3 => {
                    status.routing_table.push(RoutingPath {
                        virtual_address: fields[1].to_string(),
                        common_name: fields[2].to_string(),
                        real_address: fields[3].to_string(),
                    });
                }
                "CLIENT_LIST" if fields.len() > 9 => {
                    let username = if fields[9] == "UNDEF" {
                        String::new()
                    } else {
                        fields[9].to_string()
                    };
                    status.client_list.push(OVClient {
                        common_name: fields[1].to_string(),
                        real_address: fields[2].to_string(),
                        virtual_address: fields[3].to_string(),
                        bytes_received: fields[5].parse().unwrap_or(0),
                        bytes_sent: fields[6].parse().unwrap_or(0),
                        connected_since: fields[7].to_string(),
                        username,
                    });
                }
                _ => {}
            }
        }
        Ok(status)
    }

    pub async fn get_load_stats(&self) -> Result<LoadStats> {
        let response = self.execute("load-stats").await?;
        let line = response.trim();
        let data = line
            .strip_prefix("SUCCESS: ")
            .ok_or_else(|| anyhow!("bad load-stats response: {line}"))?;
        let mut stats = LoadStats::default();
        for element in data.split(',') {
            let Some((key, value)) = element.split_once('=') else {
                continue;
            };
            let value = value.parse::<i64>().unwrap_or(-1);
            match key {
                "nclients" => stats.n_clients = value,
                "bytesin" => stats.bytes_in = value,
                "bytesout" => stats.bytes_out = value,
                _ => {}
            }
        }
        Ok(stats)
    }

    pub async fn kill_session(&self, cname: &str) -> Result<String> {
        let response = self.execute(&format!("kill {cname}")).await?;
        let line = response.trim();
        if let Some(message) = line.strip_prefix("SUCCESS: ") {
            Ok(message.to_string())
        } else {
            Err(anyhow!("{line}"))
        }
    }

    pub async fn signal(&self, signal: &str) -> Result<()> {
        let response = self.execute(&format!("signal {signal}")).await?;
        let line = response.trim();
        if line.starts_with("SUCCESS:") {
            Ok(())
        } else {
            Err(anyhow!("bad signal response: {line}"))
        }
    }
}
