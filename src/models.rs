//! Data models shared by the database layer, handlers and templates.

use chrono::{DateTime, Local, Utc};
use serde::Serialize;

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct User {
    pub id: i64,
    pub login: String,
    pub is_admin: bool,
    pub name: String,
    pub email: String,
    #[serde(skip_serializing)]
    pub password: String,
    pub lastlogintime: String,
    pub created: String,
    pub updated: String,
    pub allowed: bool,
    pub mfa_enabled: bool,
    pub autologin: bool,
    pub group_id: i64,
    pub policy_id: i64,
    pub description: String,
    pub locked: bool,
    #[serde(skip_serializing)]
    pub mfa_secret: String,
    pub cert_cn: String,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Group {
    pub id: i64,
    pub name: String,
    pub description: String,
    pub admin: bool,
    pub locked: bool,
    pub created: String,
    pub updated: String,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct AccessRule {
    pub id: i64,
    pub name: String,
    pub description: String,
    pub scope: String,
    pub rule_type: String,
    pub source_type: String,
    pub source_value: String,
    pub target_type: String,
    pub target_value: String,
    pub service: String,
    pub port_range: String,
    pub enabled: bool,
    pub priority: i64,
    pub created: String,
    pub updated: String,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct ConnectionPolicy {
    pub id: i64,
    pub name: String,
    pub description: String,
    pub allow_access: String,
    pub deny_access: String,
    pub redirect_internet: bool,
    pub dns_servers: String,
    pub interclient: bool,
    pub created: String,
    pub updated: String,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct ConfigItem {
    pub key: String,
    pub value: String,
    pub category: String,
    pub label: String,
    pub description: String,
    pub value_type: String,
    pub updated: String,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct ActivityEntry {
    pub id: i64,
    pub timestamp: String,
    pub level: String,
    pub category: String,
    pub username: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Settings {
    pub id: i64,
    pub profile: String,
    #[serde(rename = "MIAddress")]
    pub mi_address: String,
    #[serde(rename = "MINetwork")]
    pub mi_network: String,
    #[serde(rename = "OVConfigPath")]
    pub ov_config_path: String,
    #[serde(rename = "EasyRSAPath")]
    pub easy_rsa_path: String,
    pub created: String,
    pub updated: String,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct OVConfig {
    pub id: i64,
    pub profile: String,
    pub func_mode: i64,
    pub management: String,
    pub script_security: String,
    pub user_pass_verify: String,
    pub device: String,
    pub port: i64,
    pub proto: String,
    #[serde(rename = "OVConfigTopology")]
    pub ov_config_topology: String,
    pub keepalive: String,
    pub max_clients: i64,
    #[serde(rename = "OVConfigUser")]
    pub ov_config_user: String,
    #[serde(rename = "OVConfigGroup")]
    pub ov_config_group: String,
    #[serde(rename = "OVConfigClientConfigDir")]
    pub ov_config_client_config_dir: String,
    pub ifconfig_pool_persist: String,
    pub ca: String,
    pub cert: String,
    pub key: String,
    pub crl: String,
    pub dh: String,
    #[serde(rename = "TLSControlChannel")]
    pub tls_control_channel: String,
    #[serde(rename = "TLSMinVersion")]
    pub tls_min_version: String,
    #[serde(rename = "TLSRemoteCert")]
    pub tls_remote_cert: String,
    pub cipher: String,
    #[serde(rename = "OVConfigNcpCiphers")]
    pub ov_config_ncp_ciphers: String,
    pub auth: String,
    pub server: String,
    pub route: String,
    pub push_route: String,
    #[serde(rename = "DNSServer1")]
    pub dns_server1: String,
    #[serde(rename = "DNSServer2")]
    pub dns_server2: String,
    #[serde(rename = "RedirectGW")]
    pub redirect_gw: String,
    #[serde(rename = "OVConfigLogfile")]
    pub ov_config_logfile: String,
    #[serde(rename = "OVConfigLogVerbose")]
    pub ov_config_log_verbose: i64,
    #[serde(rename = "OVConfigStatusLog")]
    pub ov_config_status_log: String,
    #[serde(rename = "OVConfigStatusLogVersion")]
    pub ov_config_status_log_version: i64,
    pub custom_opt_one: String,
    pub custom_opt_two: String,
    pub custom_opt_three: String,
}

impl OVConfig {
    pub fn defaults() -> Self {
        Self {
            id: 0,
            profile: "default".into(),
            func_mode: 0,
            management: String::new(),
            script_security: String::new(),
            user_pass_verify: String::new(),
            device: "tun".into(),
            port: 1194,
            proto: "udp".into(),
            ov_config_topology: "subnet".into(),
            keepalive: "10 120".into(),
            max_clients: 100,
            ov_config_user: "nobody".into(),
            ov_config_group: "nogroup".into(),
            ov_config_client_config_dir: "/etc/openvpn/staticclients".into(),
            ifconfig_pool_persist: "pki/ipp.txt".into(),
            ca: "pki/ca.crt".into(),
            cert: "pki/issued/server.crt".into(),
            key: "pki/private/server.key".into(),
            crl: "pki/crl.pem".into(),
            dh: "none".into(),
            tls_control_channel: "tls-crypt pki/ta.key".into(),
            tls_min_version: "tls-version-min 1.2".into(),
            tls_remote_cert: "remote-cert-tls client".into(),
            cipher: "AES-256-GCM".into(),
            ov_config_ncp_ciphers: "AES-256-GCM:AES-192-GCM:AES-128-GCM".into(),
            auth: "SHA512".into(),
            server: "server 10.0.70.0 255.255.255.0".into(),
            route: "route 10.0.71.0 255.255.255.0".into(),
            push_route: "push \"route 10.0.60.0 255.255.255.0\"".into(),
            dns_server1: "push \"dhcp-option DNS 8.8.8.8\"".into(),
            dns_server2: "push \"dhcp-option DNS 1.0.0.1\"".into(),
            redirect_gw: "push \"redirect-gateway def1 bypass-dhcp\"".into(),
            ov_config_logfile: "/var/log/openvpn/openvpn.log".into(),
            ov_config_log_verbose: 3,
            ov_config_status_log: "/var/log/openvpn/openvpn-status.log".into(),
            ov_config_status_log_version: 2,
            custom_opt_one: "# Custom Option One".into(),
            custom_opt_two: "# Custom Option Two\n# client-to-client".into(),
            custom_opt_three: "# Custom Option Three\n# push \"route 0.0.0.0 255.255.255.255 net_gateway\"\n# push block-outside-dns".into(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct OVClientConfig {
    pub id: i64,
    pub profile: String,
    pub func_mode: i64,
    pub device: String,
    pub server_address: String,
    pub port: i64,
    pub resolve_retry: String,
    #[serde(rename = "OVClientUser")]
    pub ov_client_user: String,
    #[serde(rename = "OVClientGroup")]
    pub ov_client_group: String,
    pub persist_tun: String,
    pub persist_key: String,
    #[serde(rename = "RemoteCertTLS")]
    pub remote_cert_tls: String,
    pub open_vpn_server_port: String,
    pub proto: String,
    pub ca: String,
    pub cert: String,
    pub key: String,
    pub ta: String,
    pub cipher: String,
    pub redirect_gateway: String,
    pub auth: String,
    pub auth_no_cache: String,
    pub tls_client: String,
    pub verbose: String,
    pub auth_user_pass: String,
    #[serde(rename = "TFAIssuer")]
    pub tfa_issuer: String,
    pub custom_conf_one: String,
    pub custom_conf_two: String,
    pub custom_conf_three: String,
}

impl OVClientConfig {
    pub fn defaults() -> Self {
        Self {
            id: 0,
            profile: "default".into(),
            func_mode: 0,
            device: "tun".into(),
            server_address: "127.0.0.1".into(),
            port: 1194,
            resolve_retry: "resolv-retry infinite".into(),
            ov_client_user: "nobody".into(),
            ov_client_group: "nogroup".into(),
            persist_tun: "persist-tun".into(),
            persist_key: "persist-key".into(),
            remote_cert_tls: "remote-cert-tls server".into(),
            open_vpn_server_port: "1194".into(),
            proto: "udp".into(),
            ca: String::new(),
            cert: String::new(),
            key: String::new(),
            ta: String::new(),
            cipher: "AES-256-GCM".into(),
            redirect_gateway: "redirect-gateway def1".into(),
            auth: "SHA512".into(),
            auth_no_cache: "auth-nocache".into(),
            tls_client: "tls-client".into(),
            verbose: "3".into(),
            auth_user_pass: String::new(),
            tfa_issuer: "MFA%20OpenVPN-UI".into(),
            custom_conf_one: "#Custom Option One".into(),
            custom_conf_two: "#Custom Option Two".into(),
            custom_conf_three: "#Custom Option Three".into(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct EasyRSAConfig {
    pub id: i64,
    pub profile: String,
    #[serde(rename = "EasyRSADN")]
    pub easy_rsa_dn: String,
    #[serde(rename = "EasyRSAReqCountry")]
    pub easy_rsa_req_country: String,
    #[serde(rename = "EasyRSAReqProvince")]
    pub easy_rsa_req_province: String,
    #[serde(rename = "EasyRSAReqCity")]
    pub easy_rsa_req_city: String,
    #[serde(rename = "EasyRSAReqOrg")]
    pub easy_rsa_req_org: String,
    #[serde(rename = "EasyRSAReqEmail")]
    pub easy_rsa_req_email: String,
    #[serde(rename = "EasyRSAReqOu")]
    pub easy_rsa_req_ou: String,
    #[serde(rename = "EasyRSAReqCn")]
    pub easy_rsa_req_cn: String,
    #[serde(rename = "EasyRSAKeySize")]
    pub easy_rsa_key_size: i64,
    #[serde(rename = "EasyRSACaExpire")]
    pub easy_rsa_ca_expire: i64,
    #[serde(rename = "EasyRSACertExpire")]
    pub easy_rsa_cert_expire: i64,
    #[serde(rename = "EasyRSACertRenew")]
    pub easy_rsa_cert_renew: i64,
    #[serde(rename = "EasyRSACrlDays")]
    pub easy_rsa_crl_days: i64,
}

impl EasyRSAConfig {
    pub fn defaults() -> Self {
        Self {
            id: 0,
            profile: "default".into(),
            easy_rsa_dn: "org".into(),
            easy_rsa_req_country: "UA".into(),
            easy_rsa_req_province: "KY".into(),
            easy_rsa_req_city: "Kyiv".into(),
            easy_rsa_req_org: "SweetHome".into(),
            easy_rsa_req_email: "sweet@home.net".into(),
            easy_rsa_req_ou: "MyOrganizationalUnit".into(),
            easy_rsa_req_cn: "server".into(),
            easy_rsa_key_size: 2048,
            easy_rsa_ca_expire: 3650,
            easy_rsa_cert_expire: 825,
            easy_rsa_cert_renew: 30,
            easy_rsa_crl_days: 180,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Cert {
    pub entry_type: String,
    pub expiration: String,
    pub expiration_t: Option<DateTime<Utc>>,
    pub is_expiring: bool,
    pub revocation: String,
    pub revocation_t: Option<DateTime<Utc>>,
    pub serial: String,
    pub file_name: String,
    pub details: Details,
    pub purpose: String,
    pub days_remaining: Option<i64>,
    pub is_expired: bool,
    pub has_qr: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Details {
    pub name: String,
    #[serde(rename = "CN")]
    pub cn: String,
    pub country: String,
    pub state: String,
    pub city: String,
    pub organisation: String,
    pub organisation_unit: String,
    pub email: String,
    #[serde(rename = "LocalIP")]
    pub local_ip: String,
    #[serde(rename = "TFAName")]
    pub tfa_name: String,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Memory {
    pub total: u64,
    pub used: u64,
    pub free: u64,
    pub available: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Swap {
    pub total: u64,
    pub used: u64,
    pub free: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct LoadAvg {
    pub one: f64,
    pub five: f64,
    pub fifteen: f64,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct SysInfo {
    pub memory: Memory,
    pub swap: Swap,
    pub uptime: u64,
    pub uptime_s: String,
    pub load_avg: LoadAvg,
    pub cpu_count: usize,
    pub arch: String,
    pub os: String,
    pub current_time: Option<DateTime<Local>>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct OVClient {
    pub common_name: String,
    pub real_address: String,
    pub virtual_address: String,
    pub bytes_received: u64,
    pub bytes_sent: u64,
    pub connected_since: String,
    pub username: String,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct RoutingPath {
    pub virtual_address: String,
    pub common_name: String,
    pub real_address: String,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Status {
    pub title: String,
    pub time: String,
    pub client_list: Vec<OVClient>,
    pub routing_table: Vec<RoutingPath>,
    pub dco_enabled: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct LoadStats {
    pub n_clients: i64,
    pub bytes_in: i64,
    pub bytes_out: i64,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Version {
    #[serde(rename = "OpenVPN")]
    pub openvpn: String,
    pub management: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Flash {
    pub kind: String,
    pub key: String,
    pub args: Vec<String>,
    pub message: String,
}
