use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum CoreKind {
    #[default]
    SingBox,
    Xray,
}

impl CoreKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            CoreKind::SingBox => "sing-box",
            CoreKind::Xray => "xray",
        }
    }

    pub fn from_str_loose(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "xray" | "xray-core" => CoreKind::Xray,
            _ => CoreKind::SingBox,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoreCapabilities {
    pub kind: CoreKind,
    pub version: String,
    pub vless: bool,
    pub reality: bool,
    pub vision: bool,
    pub xhttp: bool,
    pub hysteria2: bool,
    pub tuic: bool,
    pub wireguard: bool,
    pub tun: bool,
    pub clash_api: bool,
    pub tls_fragment: bool,
    pub automatic_failover: bool,
}

impl CoreCapabilities {
    pub fn for_core(kind: CoreKind, version: &str) -> Self {
        let minor = parse_semver_minor(version);
        match kind {
            CoreKind::SingBox => {
                // sing-box added native outbound TLS fragment in 1.12.0; 1.11.x uses Xray or lacks tls fragment
                let has_native_fragment = minor.map(|(maj, min)| maj > 1 || (maj == 1 && min >= 12)).unwrap_or(false);
                Self {
                    kind,
                    version: version.to_string(),
                    vless: true,
                    reality: true,
                    vision: true,
                    xhttp: false,
                    hysteria2: true,
                    tuic: true,
                    wireguard: true,
                    tun: true,
                    clash_api: true,
                    tls_fragment: has_native_fragment,
                    automatic_failover: true,
                }
            }
            CoreKind::Xray => Self {
                kind,
                version: version.to_string(),
                vless: true,
                reality: true,
                vision: true,
                xhttp: true,
                hysteria2: false,
                tuic: false,
                wireguard: false,
                tun: false,
                clash_api: false,
                tls_fragment: true,
                automatic_failover: true,
            },
        }
    }

    pub fn supports_profile(
        &self,
        protocol: &str,
        outbound: &Value,
        requires_xray: bool,
        dpi_fragment: bool,
    ) -> Result<(), String> {
        let proto = protocol.trim().to_ascii_lowercase();
        let transport_type = outbound
            .get("transport")
            .and_then(|t| t.get("type"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();

        if proto == "hysteria2" || proto == "hy2" {
            if !self.hysteria2 {
                return Err(format!("{} does not support Hysteria2", self.kind.as_str()));
            }
        } else if proto == "tuic" {
            if !self.tuic {
                return Err(format!("{} does not support TUIC", self.kind.as_str()));
            }
        } else if proto == "wireguard" || proto == "wg" {
            if !self.wireguard {
                return Err(format!("{} does not support WireGuard", self.kind.as_str()));
            }
        }

        if (transport_type == "xhttp" || transport_type == "splithttp" || requires_xray) && !self.xhttp {
            return Err(format!("{} does not support XHTTP/splithttp transport", self.kind.as_str()));
        }

        if dpi_fragment && !self.tls_fragment {
            return Err(format!(
                "{} ({}) does not support native TLS Fragment",
                self.kind.as_str(),
                self.version
            ));
        }

        Ok(())
    }
}

fn parse_semver_minor(version: &str) -> Option<(u32, u32)> {
    for token in version.split(|c: char| !c.is_ascii_digit() && c != '.') {
        let mut parts = token.split('.').filter(|s| !s.is_empty());
        if let (Some(maj_s), Some(min_s)) = (parts.next(), parts.next()) {
            if let (Ok(maj), Ok(min)) = (maj_s.parse::<u32>(), min_s.parse::<u32>()) {
                return Some((maj, min));
            }
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum AiStatus {
    #[default]
    Unknown,
    Clean,
    Warn,
    Blocked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerProfile {
    pub id: i64,
    pub group_id: i64,
    pub name: String,
    #[serde(rename = "type")]
    pub protocol: String,
    pub address: String,
    pub port: u16,
    #[serde(default)]
    pub raw_uri: String,
    #[serde(default)]
    pub singbox_outbound: Value,
    #[serde(default)]
    pub sni: String,
    #[serde(default)]
    pub insecure: bool,
    #[serde(default)]
    pub country: String,
    #[serde(default)]
    pub country_verified: bool,
    #[serde(default)]
    pub latency: Option<i64>,
    #[serde(default)]
    pub download_bps: u64,
    #[serde(default)]
    pub upload_bps: u64,
    #[serde(default)]
    pub ip_out: String,
    #[serde(default)]
    pub asn: String,
    #[serde(default)]
    pub ai_status: AiStatus,
    #[serde(default)]
    pub ai_trust_score: Option<u8>,
    #[serde(default)]
    pub ai_checked_at: Option<i64>,
    #[serde(default)]
    pub quarantined: bool,
    #[serde(default)]
    pub added_at: i64,
    #[serde(default)]
    pub original_address: String,
    #[serde(default)]
    pub up_mbps: Option<u32>,
    #[serde(default)]
    pub down_mbps: Option<u32>,
    #[serde(default)]
    pub requires_xray: bool,
    #[serde(default)]
    pub rtt_median_ms: Option<i64>,
    #[serde(default)]
    pub jitter_ms: Option<i64>,
    #[serde(default)]
    pub score: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerGroup {
    pub id: i64,
    pub name: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub updated_at: i64,
    #[serde(default)]
    pub is_builtin: bool,
    #[serde(default)]
    pub source_id: Option<String>,
    #[serde(default)]
    pub smart_filtered: bool,
    #[serde(default)]
    pub strict_tls: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BuiltinSource {
    pub id: String,
    pub name: String,
    pub desc: String,
    pub url: String,
    #[serde(default, skip_serializing)]
    pub fallback_urls: Vec<String>,
    pub tier: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeakGuardConfig {
    #[serde(default = "default_true")]
    pub force_doh: bool,
    #[serde(default = "default_doh_url")]
    pub doh_url: String,
    #[serde(default = "default_true")]
    pub block_ipv6: bool,
    #[serde(default = "default_true")]
    pub block_ads_trackers: bool,
    #[serde(default)]
    pub kill_switch_strict: bool,
    #[serde(default)]
    pub dpi_bypass_fragment: bool,
    #[serde(default = "default_fragment_length")]
    pub fragment_length: String,
    #[serde(default = "default_fragment_interval")]
    pub fragment_interval: String,
}

fn default_true() -> bool {
    true
}

fn default_doh_url() -> String {
    "https://1.1.1.1/dns-query".to_string()
}

fn default_fragment_length() -> String {
    "100-200".to_string()
}

fn default_fragment_interval() -> String {
    "10-20".to_string()
}

impl Default for LeakGuardConfig {
    fn default() -> Self {
        Self {
            force_doh: true,
            doh_url: default_doh_url(),
            block_ipv6: true,
            block_ads_trackers: true,
            kill_switch_strict: false,
            dpi_bypass_fragment: false,
            fragment_length: default_fragment_length(),
            fragment_interval: default_fragment_interval(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppPreferences {
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default)]
    pub core_kind: CoreKind,
    #[serde(default = "default_true")]
    pub auto_failover: bool,
    #[serde(default = "default_true")]
    pub smart_filter_default: bool,
    #[serde(default)]
    pub strict_tls_default: bool,
    #[serde(default)]
    pub leak_guard: LeakGuardConfig,
    #[serde(default = "default_routing_mode")]
    pub routing_mode: String,
    #[serde(default)]
    pub multiplex_enabled: bool,
    #[serde(default)]
    pub relay_bridge_profile_id: Option<i64>,
    #[serde(default)]
    pub tun_mtu: Option<u16>,
    #[serde(default = "default_failover_mode")]
    pub failover_mode: String,
}

fn default_mode() -> String {
    "proxy".to_string()
}

fn default_routing_mode() -> String {
    "global".to_string()
}

fn default_failover_mode() -> String {
    "graceful".to_string()
}

pub fn normalize_routing_mode(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "smart_bypass" | "smart-bypass" | "bypass" => "smart_bypass".to_string(),
        "ai_only" | "ai-only" | "ai" => "ai_only".to_string(),
        _ => "global".to_string(),
    }
}

pub fn normalize_failover_mode(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "aggressive" | "fast" | "immediate" => "aggressive".to_string(),
        _ => "graceful".to_string(),
    }
}

impl Default for AppPreferences {
    fn default() -> Self {
        Self {
            mode: default_mode(),
            core_kind: CoreKind::SingBox,
            auto_failover: true,
            smart_filter_default: true,
            strict_tls_default: false,
            leak_guard: LeakGuardConfig::default(),
            routing_mode: default_routing_mode(),
            multiplex_enabled: false,
            relay_bridge_profile_id: None,
            tun_mtu: None,
            failover_mode: default_failover_mode(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedState {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default = "default_next_id")]
    pub next_profile_id: i64,
    #[serde(default = "default_next_group_id")]
    pub next_group_id: i64,
    #[serde(default)]
    pub selected_profile_id: Option<i64>,
    #[serde(default)]
    pub preferences: AppPreferences,
    #[serde(default)]
    pub groups: Vec<ServerGroup>,
    #[serde(default)]
    pub profiles: Vec<ServerProfile>,
}

fn default_schema_version() -> u32 {
    2
}

fn default_next_id() -> i64 {
    1
}

fn default_next_group_id() -> i64 {
    2
}

impl Default for PersistedState {
    fn default() -> Self {
        Self {
            schema_version: 2,
            next_profile_id: 1,
            next_group_id: 2,
            selected_profile_id: None,
            preferences: AppPreferences::default(),
            groups: vec![ServerGroup {
                id: 1,
                name: "Personal".to_string(),
                url: String::new(),
                updated_at: 0,
                is_builtin: false,
                source_id: None,
                smart_filtered: false,
                strict_tls: false,
            }],
            profiles: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyBackup {
    pub active_by_sutemi: bool,
    pub proxy_enable: u32,
    pub proxy_server: String,
    pub proxy_override: String,
    pub auto_config_url: String,
    pub saved_at: i64,
    pub pid: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct EngineMeta {
    pub phase: String,
    pub message: String,
    pub core_kind: CoreKind,
    pub core_version: String,
    pub singbox_available: bool,
    pub xray_available: bool,
    pub wintun_available: bool,
    pub core_path: String,
    #[serde(default)]
    pub is_preview: bool,
    #[serde(default)]
    pub is_admin: bool,
    #[serde(default)]
    pub helper_service_installed: bool,
    #[serde(default)]
    pub helper_service_running: bool,
    #[serde(default)]
    pub wfp_killswitch_active: bool,
    #[serde(default)]
    pub wfp_emergency_lock: bool,
    #[serde(default)]
    pub xray_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct TunnelStatus {
    pub state: String,
    pub running_id: Option<i64>,
    pub version: String,
    pub tun_active: bool,
    pub tun_conflict: Option<String>,
    pub degraded: Option<String>,
    pub failover_count: u32,
    pub last_failover_reason: Option<String>,
    pub connected_since: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SmartSubMeta {
    pub url: String,
    pub updated_at: i64,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FullSnapshot {
    pub engine: EngineMeta,
    pub status: TunnelStatus,
    pub mode: String,
    pub system_proxy_active: bool,
    pub proxy_endpoint: String,
    pub clash_api_endpoint: String,
    pub preferences: AppPreferences,
    pub groups: Vec<ServerGroup>,
    pub profiles: Vec<ServerProfile>,
    pub builtin_sources: Vec<BuiltinSource>,
    pub smart_subs: HashMap<String, SmartSubMeta>,
    pub selected_profile_id: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub import_summary: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct LiveStats {
    pub connected: bool,
    pub running_id: Option<i64>,
    pub down_bps: u64,
    pub up_bps: u64,
    pub total_down_bytes: u64,
    pub total_up_bytes: u64,
    pub active_connections: usize,
    pub latency_ms: Option<i64>,
    pub failover_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LatencyProgressEvent {
    pub kind: String,
    pub scanning: bool,
    pub single: bool,
    pub cancelled: bool,
    pub total: usize,
    pub done: usize,
    pub online_count: usize,
    pub label: String,
    #[serde(default)]
    pub active_ids: Vec<i64>,
    #[serde(default)]
    pub target_ids: Vec<i64>,
    #[serde(default)]
    pub delta_completed: HashMap<String, i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FailoverEvent {
    pub from_id: i64,
    pub from_name: String,
    pub to_id: i64,
    pub to_name: String,
    pub reason: String,
    pub switch_ms: u64,
    pub timestamp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiServiceCheck {
    pub id: String,
    pub name: String,
    pub status: String,
    pub http_code: Option<u16>,
    pub latency_ms: Option<u64>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiCheckReport {
    pub tested_profile_id: Option<i64>,
    pub exit_ip: String,
    pub country: String,
    pub country_name: String,
    pub asn: String,
    pub isp: String,
    pub trust_score: u8,
    pub max_score: u8,
    pub ai_status: AiStatus,
    pub quarantined: bool,
    pub download_mbps: Option<f64>,
    pub services: Vec<AiServiceCheck>,
    pub checked_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DoctorCheckItem {
    pub id: String,
    pub title: String,
    pub status: String,
    pub summary: String,
    pub detail: String,
    pub latency_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkDoctorReport {
    pub checked_at: i64,
    pub overall: String,
    pub isp_fingerprint: String,
    pub recommended_strict_tls: bool,
    pub recommended_mode: String,
    pub recommended_core: CoreKind,
    pub recommended_actions: Vec<String>,
    pub stuck_proxy_detected: bool,
    #[serde(default)]
    pub recommended_dpi_fragment: bool,
    #[serde(default)]
    pub recommended_tun_mtu: Option<u16>,
    pub checks: Vec<DoctorCheckItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpeedMeasureResult {
    pub download_mbps: f64,
    pub bytes: u64,
    pub elapsed_ms: u64,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowsProxyInspection {
    pub enabled: bool,
    pub server: String,
    pub override_list: String,
    pub auto_config_url: String,
    pub stuck_loopback: bool,
    pub stale_backup_present: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn core_capabilities_matrix_enforces_protocol_limits() {
        let sb_111 = CoreCapabilities::for_core(CoreKind::SingBox, "sing-box version 1.11.15");
        assert!(sb_111.hysteria2);
        assert!(sb_111.tuic);
        assert!(sb_111.wireguard);
        assert!(!sb_111.xhttp);
        assert!(!sb_111.tls_fragment);
        assert!(sb_111.supports_profile("wireguard", &json!({}), false, false).is_ok());
        assert!(sb_111.supports_profile("vless", &json!({"transport":{"type":"xhttp"}}), true, false).is_err());

        let sb_112 = CoreCapabilities::for_core(CoreKind::SingBox, "sing-box version 1.12.0");
        assert!(sb_112.tls_fragment);

        let xray = CoreCapabilities::for_core(CoreKind::Xray, "Xray 25.1.1");
        assert!(xray.xhttp);
        assert!(xray.tls_fragment);
        assert!(!xray.hysteria2);
        assert!(!xray.wireguard);
        assert!(xray.supports_profile("wireguard", &json!({}), false, false).is_err());
        assert!(xray.supports_profile("vless", &json!({"transport":{"type":"xhttp"}}), true, true).is_ok());
    }
}
