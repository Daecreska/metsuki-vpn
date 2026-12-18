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
}

fn default_mode() -> String {
    "proxy".to_string()
}

fn default_routing_mode() -> String {
    "global".to_string()
}

pub fn normalize_routing_mode(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "smart_bypass" | "smart-bypass" | "bypass" => "smart_bypass".to_string(),
        "ai_only" | "ai-only" | "ai" => "ai_only".to_string(),
        _ => "global".to_string(),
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
