use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

pub const API_ADDR: &str = "127.0.0.1:9095";
pub const DEFAULT_PROXY_ENDPOINT_FALLBACK: &str = "127.0.0.1:2080";

pub const SCAN_CONCURRENCY: usize = 24;
pub const SCAN_TIMEOUT_MS: u64 = 3500;
pub const MAX_PING_MS: i64 = 2200;
pub const TCP_FAST_MS: i64 = 250;
pub const REAL_TEST_URL: &str = "https://www.gstatic.com/generate_204";
pub const SMART_IMPORT_LIMIT: usize = 120;
pub const AUTO_PRUNE_TEST_LIMIT: usize = 160;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BuiltinSource {
    pub id: String,
    pub name: String,
    pub desc: String,
    pub url: String,
}

pub fn builtin_sources() -> Vec<BuiltinSource> {
    vec![
        BuiltinSource {
            id: "radikal-top100".to_string(),
            name: "Raydikalx Top 100 (15m)".to_string(),
            desc: "100 fastest 3x HTTP-verified nodes (every 15 min)".to_string(),
            url: "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/top100.txt".to_string(),
        },
        BuiltinSource {
            id: "radikal-fast".to_string(),
            name: "Raydikalx Fast <800ms (15m)".to_string(),
            desc: "750+ fast verified nodes <800ms (every 15 min)".to_string(),
            url: "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/fast/configs.txt".to_string(),
        },
        BuiltinSource {
            id: "radikal-secure".to_string(),
            name: "Raydikalx Secure TLS (15m)".to_string(),
            desc: "1000+ verified Reality/TLS nodes (every 15 min)".to_string(),
            url: "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/secure/configs.txt".to_string(),
        },
        BuiltinSource {
            id: "openray-top100".to_string(),
            name: "OpenRay Top 100 (1h)".to_string(),
            desc: "Top 100 Xray/sing-box checked nodes (hourly)".to_string(),
            url: "https://raw.githubusercontent.com/sakha1370/OpenRay/refs/heads/main/output/main_top100_checked.txt".to_string(),
        },
        BuiltinSource {
            id: "openray-valid".to_string(),
            name: "OpenRay Global Valid (1h)".to_string(),
            desc: "Full Xray-verified global pool (hourly)".to_string(),
            url: "https://raw.githubusercontent.com/sakha1370/OpenRay/refs/heads/main/output/all_valid_proxies.txt".to_string(),
        },
        BuiltinSource {
            id: "delta-vless".to_string(),
            name: "Delta Xray-Tested VLESS".to_string(),
            desc: "700+ Xray-validated VLESS & Reality nodes".to_string(),
            url: "https://raw.githubusercontent.com/Delta-Kronecker/V2ray-Config/refs/heads/main/config/protocols/vless.txt".to_string(),
        },
        BuiltinSource {
            id: "igareck-black-all".to_string(),
            name: "Igareck Black SS+All (RU)".to_string(),
            desc: "Most resilient multi-protocol mix for Russia (2-4h)".to_string(),
            url: "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_SS%2BAll_RUS.txt".to_string(),
        },
        BuiltinSource {
            id: "igareck-black-vless".to_string(),
            name: "Igareck Black VLESS (RU)".to_string(),
            desc: "Full VLESS list tested in Russia (2-4h)".to_string(),
            url: "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_VLESS_RUS.txt".to_string(),
        },
    ]
}

pub fn default_proxy_endpoint() -> String {
    std::env::var("SUTEMI_SYSTEM_PROXY")
        .or_else(|_| std::env::var("THRONE_SYSTEM_PROXY"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_PROXY_ENDPOINT_FALLBACK.to_string())
}

pub fn is_connected_state(state: &str) -> bool {
    matches!(state.to_ascii_lowercase().as_str(), "running" | "connected" | "started")
}

pub fn is_finished_job_state(state: &str) -> bool {
    matches!(
        state.to_ascii_lowercase().as_str(),
        "done" | "finished" | "completed" | "succeeded" | "failed" | "error" | "cancelled" | "canceled"
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineState {
    pub phase: String,
    pub message: String,
}

impl Default for EngineState {
    fn default() -> Self {
        Self {
            phase: "starting".to_string(),
            message: "Starting Sutemi engine...".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NormalizedStatus {
    pub state: String,
    pub running_id: Option<i64>,
    pub running_name: String,
    pub tun: bool,
    pub version: String,
    pub tun_conflict: String,
    pub degraded: String,
    pub capabilities: Option<Value>,
    pub inbound: Option<Value>,
}

impl Default for NormalizedStatus {
    fn default() -> Self {
        Self {
            state: "stopped".to_string(),
            running_id: None,
            running_name: String::new(),
            tun: false,
            version: String::new(),
            tun_conflict: String::new(),
            degraded: String::new(),
            capabilities: None,
            inbound: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NormalizedGroup {
    pub id: i64,
    pub name: String,
    pub url: String,
    pub archive: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NormalizedProfile {
    pub id: i64,
    pub group_id: i64,
    pub name: String,
    #[serde(rename = "type")]
    pub profile_type: String,
    pub address: String,
    pub port: Option<u16>,
    pub latency: Option<i64>,
    pub latency_at: i64,
    pub download_bps: i64,
    pub upload_bps: i64,
    pub country: String,
    pub country_verified: bool,
    pub ip_out: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SmartSubMeta {
    pub url: String,
    pub name: String,
    pub updated_at: u64,
    pub raw_count: usize,
    pub kept_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FullSnapshot {
    pub engine: EngineState,
    pub status: NormalizedStatus,
    pub groups: Vec<NormalizedGroup>,
    pub profiles: Vec<NormalizedProfile>,
    pub mode: String,
    pub system_proxy_active: bool,
    pub proxy_endpoint: String,
    pub builtin_sources: Vec<BuiltinSource>,
    pub smart_subs: HashMap<String, SmartSubMeta>,
    pub logs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportResponse {
    #[serde(flatten)]
    pub snapshot: FullSnapshot,
    pub import_summary: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct LatencyProgressPayload {
    pub kind: String,
    pub scanning: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cancelled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub single: Option<bool>,
    pub total: usize,
    pub done: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub online_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phase_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_ids: Option<Vec<i64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_ids: Option<Vec<i64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delta_completed: Option<HashMap<String, i64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delta_profiles: Option<HashMap<String, Value>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct LiveStats {
    pub download_bps: i64,
    pub upload_bps: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MeasureSpeedResult {
    pub profile_id: i64,
    pub speed_mbps: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceCheckStatus {
    pub status: String,
    pub ms: u64,
    pub reason: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiServicesMap {
    pub gemini: ServiceCheckStatus,
    pub aistudio: ServiceCheckStatus,
    pub chatgpt: ServiceCheckStatus,
    pub claude: ServiceCheckStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiCheckResult {
    pub check_completed: bool,
    pub ok: bool,
    pub network_reachable: bool,
    pub accessible_services: usize,
    pub warn_services: usize,
    pub blocked_services: usize,
    pub unknown_services: usize,
    pub profile_id: Option<i64>,
    pub exit_ip: String,
    pub country: String,
    pub colo: String,
    pub speed_mbps: Option<f64>,
    pub checked_at: u64,
    pub services: AiServicesMap,
}

#[derive(Debug, Clone)]
pub struct PruneStats {
    pub total_tested: usize,
    pub passed_ids: Vec<i64>,
    pub failed_ids: Vec<i64>,
    pub unknown_ids: Vec<i64>,
    pub kept_count: usize,
    pub removed_count: usize,
    pub unknown_count: usize,
    pub skipped_too_many: bool,
}

#[derive(Debug, Clone)]
pub struct SmartImportResult {
    pub fallback_to_raw: bool,
    pub group_id: i64,
    pub raw_count: usize,
    pub alive_tcp_count: usize,
    pub kept_count: usize,
    pub removed_count: usize,
    pub unknown_count: usize,
}

#[derive(Debug, Clone)]
pub struct ProxyMeta {
    pub line: String,
    pub proto: String,
    pub host: String,
    pub port: u16,
    pub is_udp: bool,
    pub country: String,
    pub name: String,
    pub score: i32,
    pub dedup_key: String,
}

#[derive(Debug, Clone)]
pub struct CuratedResult {
    pub lines: Vec<String>,
    pub total_raw: usize,
    pub parsed_count: usize,
    pub alive_tcp_count: usize,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportPayload {
    pub text: Value,
    #[serde(default)]
    pub group_id: Option<Value>,
    #[serde(default)]
    pub smart_filter: Option<bool>,
    #[serde(default)]
    pub strict_tls: Option<bool>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BuiltinArg {
    pub source_id: Option<String>,
    #[serde(default)]
    pub smart_filter: Option<bool>,
    #[serde(default)]
    pub strict_tls: Option<bool>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ScanPayload {
    #[serde(default)]
    pub group_id: Option<Value>,
    #[serde(default)]
    pub profile_ids: Option<Value>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CheckAiPayload {
    #[serde(default)]
    pub with_speed: Option<bool>,
}

pub fn parse_positive_id(value: &Value, label: &str) -> Result<i64, String> {
    if value.is_boolean() || value.is_null() {
        return Err(format!("Invalid {label}"));
    }
    let num = match value {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                trimmed.parse::<f64>().ok()
            }
        }
        _ => None,
    };
    match num {
        Some(n) if n.is_finite() && n.fract() == 0.0 && n > 0.0 && n <= (i64::MAX as f64) => {
            Ok(n as i64)
        }
        _ => Err(format!("Invalid {label}")),
    }
}

pub fn parse_group_id(value: Option<&Value>, allow_null: bool) -> Result<Option<i64>, String> {
    match value {
        None | Some(Value::Null) => {
            if allow_null {
                Ok(None)
            } else {
                Err("Invalid group ID".to_string())
            }
        }
        Some(Value::String(s)) if s.trim().is_empty() => {
            if allow_null {
                Ok(None)
            } else {
                Err("Invalid group ID".to_string())
            }
        }
        Some(v) => {
            if v.is_boolean() {
                return Err("Invalid group ID".to_string());
            }
            let num = match v {
                Value::Number(n) => n.as_f64(),
                Value::String(s) => s.trim().parse::<f64>().ok(),
                _ => None,
            };
            match num {
                Some(n) if n.is_finite() && n.fract() == 0.0 && n >= 0.0 && n <= (i64::MAX as f64) => {
                    Ok(Some(n as i64))
                }
                _ => Err("Invalid group ID".to_string()),
            }
        }
    }
}

pub fn parse_scan_payload(payload: Option<Value>) -> Result<(Option<i64>, Option<Vec<i64>>), String> {
    let Some(val) = payload else {
        return Ok((None, None));
    };
    if val.is_null() {
        return Ok((None, None));
    }
    let obj = val.as_object().ok_or_else(|| "Invalid scan payload".to_string())?;
    let group_id = parse_group_id(obj.get("groupId"), true)?;
    let profile_ids = match obj.get("profileIds") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let arr = v.as_array().ok_or_else(|| "Invalid profileIds list".to_string())?;
            if arr.len() > 50_000 {
                return Err("Too many profile IDs".to_string());
            }
            let mut ids = Vec::with_capacity(arr.len());
            for item in arr {
                ids.push(parse_positive_id(item, "profile ID")?);
            }
            Some(ids)
        }
    };
    Ok((group_id, profile_ids))
}

pub fn to_finite_int(val: Option<&Value>) -> Option<i64> {
    let v = val?;
    match v {
        Value::Null | Value::Bool(_) => None,
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Some(i)
            } else {
                n.as_f64().filter(|f| f.is_finite()).map(|f| f.trunc() as i64)
            }
        }
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                t.parse::<f64>().ok().filter(|f| f.is_finite()).map(|f| f.trunc() as i64)
            }
        }
        _ => None,
    }
}

pub fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[allow(dead_code)]
pub fn dedup_positive_ids(ids: &[i64]) -> Vec<i64> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for &id in ids {
        if id > 0 && seen.insert(id) {
            out.push(id);
        }
    }
    out
}
