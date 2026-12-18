use crate::country::{country_tier_score, detect_country_from_label};
use crate::types::{AiStatus, ServerProfile};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::Utc;
use fancy_regex::Regex;
use once_cell::sync::Lazy;
use serde_json::{json, Map, Value};
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use url::Url;

pub const MAX_FAST_PING_MS: i64 = 200;
pub const ADAPTIVE_FALLBACK_MAX_MS: i64 = 320;
pub const ADAPTIVE_MIN_FAST_COUNT: usize = 15;
pub const UNFILTERED_MAX_MS: i64 = 500;
pub const TCP_PREFILTER_TIMEOUT_MS: u64 = 850;
const MAX_NODES_PER_SUBNET_24: usize = 2;
const MAX_NODES_PER_IMPORT: usize = 4000;
const STAGE1_TCP_PROBE_POOL: usize = 900;
pub const STAGE2_VERIFY_CAP: usize = 240;
pub const FINAL_MAX_KEEP: usize = 200;

#[derive(Debug, Clone)]
pub struct ParsedNode {
    pub name: String,
    pub protocol: String,
    pub address: String,
    pub port: u16,
    pub raw_uri: String,
    pub singbox_outbound: Value,
    pub sni: String,
    pub insecure: bool,
    pub dedup_key: String,
    pub country: String,
    pub up_mbps: Option<u32>,
    pub down_mbps: Option<u32>,
    pub requires_xray: bool,
}

pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || ((v6.segments()[0] & 0xfe00) == 0xfc00)
                || ((v6.segments()[0] & 0xffc0) == 0xfe80)
        }
    }
}

pub fn is_decoy_host(host: &str) -> bool {
    let trimmed = host
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    matches!(
        trimmed.as_str(),
        "chat.openai.com" | "chatgpt.com" | "speedtest.net" | "www.speedtest.net" | "google.com" | "www.google.com"
    ) || trimmed.ends_with(".speedtest.net")
        || trimmed.ends_with(".chatgpt.com")
        || trimmed.ends_with(".openai.com")
}

pub fn is_cdn_front_ip(host: &str) -> bool {
    let trimmed = host.trim().trim_matches(|c| c == '[' || c == ']');
    let Ok(ip) = trimmed.parse::<Ipv4Addr>() else {
        return false;
    };
    let o = ip.octets();
    (o[0] == 104 && (16..=31).contains(&o[1]))
        || (o[0] == 172 && (64..=71).contains(&o[1]))
        || (o[0] == 162 && (158..=159).contains(&o[1]))
}

pub fn subnet_24_key(host: &str) -> Option<String> {
    let trimmed = host.trim().trim_matches(|c| c == '[' || c == ']');
    let ip = trimmed.parse::<Ipv4Addr>().ok()?;
    let o = ip.octets();
    Some(format!("{}.{}.{}", o[0], o[1], o[2]))
}

pub fn sync_country_prefix_in_name(name: &str, new_cc: &str) -> String {
    let cc = new_cc.trim().to_ascii_uppercase();
    if cc.is_empty() || cc == "WW" || cc.len() != 2 || !cc.chars().all(|c| c.is_ascii_alphabetic()) {
        return name.to_string();
    }
    let trimmed = name.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 4
        && bytes[0] == b'['
        && bytes[3] == b']'
        && bytes[1].is_ascii_alphabetic()
        && bytes[2].is_ascii_alphabetic()
    {
        let rest = trimmed[4..].trim_start();
        if rest.is_empty() {
            format!("[{cc}]")
        } else {
            format!("[{cc}] {rest}")
        }
    } else if trimmed.is_empty() {
        format!("[{cc}]")
    } else {
        format!("[{cc}] {trimmed}")
    }
}

pub fn is_blocked_host(host: &str) -> bool {
    let trimmed = host.trim().trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
    if trimmed.is_empty()
        || trimmed == "localhost"
        || trimmed.ends_with(".local")
        || trimmed.ends_with(".internal")
        || trimmed.ends_with(".localhost")
        || trimmed == "metadata.google.internal"
    {
        return true;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return is_blocked_ip(ip);
    }
    false
}

pub fn decode_base64_loose(input: &str) -> Option<String> {
    let clean: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.len() < 4 {
        return None;
    }
    let decoded = STANDARD
        .decode(&clean)
        .or_else(|_| STANDARD_NO_PAD.decode(&clean))
        .or_else(|_| URL_SAFE.decode(&clean))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&clean))
        .ok()?;
    String::from_utf8(decoded).ok()
}

fn percent_decode(raw: &str) -> String {
    let mut out = Vec::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let h1 = (bytes[i + 1] as char).to_digit(16);
            let h2 = (bytes[i + 2] as char).to_digit(16);
            if let (Some(a), Some(b)) = (h1, h2) {
                out.push(((a << 4) | b) as u8);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).trim().to_string()
}

fn query_map(url: &Url) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for (k, v) in url.query_pairs() {
        map.insert(k.to_ascii_lowercase(), v.to_string());
    }
    map
}

static SPAM_STRIP_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)https?://\S+|t\.me/\S+|@\S+|[\u0600-\u06FF\u0750-\u077F\u08A0-\u08FF\uFB50-\uFDFF\uFE70-\uFEFF]+|\[(?:openray|bl|raydikalx|delta|igareck|rus)\]|\b(?:openray|raydikalx|0xradikal|delta-kronecker|igareck|black_vless_rus|black_ss\+all_rus|telegram|channel)\b").unwrap()
});
static CODE_TAG_ONLY_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)^(?:[a-z]{2}(?:[-_\s]*\d+)?|[0-9a-f]{4,10}|\d+)$").unwrap()
});

fn is_meaningful_label_char(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(c, ' ' | ',' | '.' | '-' | '_' | ':' | '/' | '(' | ')' | '\'')
        || ('\u{0400}'..='\u{04FF}').contains(&c)
        || ('\u{00C0}'..='\u{024F}').contains(&c)
}

fn clean_name_and_country(raw: Option<&str>, proto: &str, host: &str) -> (String, String) {
    let decoded = raw
        .map(percent_decode)
        .unwrap_or_default()
        .replace(['\r', '\n', '\t'], " ");
    let country = detect_country_from_label(&decoded, host);

    let mut strip_target = decoded.as_str().trim();
    let sb = strip_target.as_bytes();
    if sb.len() >= 4
        && sb[0] == b'['
        && sb[3] == b']'
        && sb[1].is_ascii_alphabetic()
        && sb[2].is_ascii_alphabetic()
    {
        strip_target = strip_target[4..].trim_start();
    }
    for prefix in [
        "VLESS-REALITY",
        "VLESS",
        "VMESS",
        "TROJAN",
        "HY2",
        "TUIC",
        "SS",
        proto,
    ] {
        if strip_target.len() > prefix.len() {
            if let Some(head) = strip_target.get(..prefix.len()) {
                if head.eq_ignore_ascii_case(prefix) {
                    if let Some(tail) = strip_target.get(prefix.len()..) {
                        let rest = tail.trim_start();
                        if rest.starts_with('·') || rest.starts_with('-') || rest.starts_with('|') {
                            let mut chars = rest.chars();
                            chars.next();
                            strip_target = chars.as_str().trim_start();
                            break;
                        }
                    }
                }
            }
        }
    }

    let without_spam = SPAM_STRIP_RE.replace_all(strip_target, " ");
    let filtered: String = without_spam
        .chars()
        .map(|c| if is_meaningful_label_char(c) { c } else { ' ' })
        .collect();
    let collapsed = filtered.split_whitespace().collect::<Vec<_>>().join(" ");
    let trimmed = collapsed
        .trim_matches(|c: char| !c.is_alphanumeric() && c != ')')
        .trim();

    let mut useful = trimmed.to_string();
    if country != "WW" {
        let lower = useful.to_ascii_lowercase();
        let cc_low = country.to_ascii_lowercase();
        if lower.starts_with(&format!("{cc_low} ")) || lower.starts_with(&format!("{cc_low}-")) {
            if let Some(tail) = useful.get(cc_low.len()..) {
                useful = tail
                    .trim_start_matches([' ', '-', ':', '·', '|'])
                    .trim()
                    .to_string();
            }
        }
    }

    let is_junk = useful.chars().filter(|c| c.is_alphanumeric()).count() < 2
        || CODE_TAG_ONLY_RE.is_match(&useful).unwrap_or(false);

    let label = if is_junk {
        if country != "WW" {
            format!("[{country}] {proto} · {host}")
        } else {
            format!("{proto} · {host}")
        }
    } else {
        let short_label: String = useful.chars().take(52).collect();
        if country != "WW" {
            format!("[{country}] {proto} · {short_label}")
        } else {
            format!("{proto} · {short_label}")
        }
    };

    (label, country)
}

fn parse_url_loose(uri: &str) -> Option<Url> {
    if let Ok(u) = Url::parse(uri) {
        return Some(u);
    }
    let (head, frag) = match uri.split_once('#') {
        Some((a, b)) => (a, Some(b)),
        None => (uri, None),
    };
    let fixed_head = head.replace(' ', "%20");
    let rebuilt = match frag {
        Some(f) => format!("{fixed_head}#{f}"),
        None => fixed_head,
    };
    Url::parse(&rebuilt).ok()
}

pub fn is_valid_uuid(raw: &str) -> bool {
    let s = raw.trim();
    if s.len() == 32 {
        return s.chars().all(|c| c.is_ascii_hexdigit());
    }
    if s.len() == 36 {
        for (i, c) in s.chars().enumerate() {
            if matches!(i, 8 | 13 | 18 | 23) {
                if c != '-' {
                    return false;
                }
            } else if !c.is_ascii_hexdigit() {
                return false;
            }
        }
        return true;
    }
    false
}

fn parse_mbps_param(raw: &str) -> Option<u32> {
    let cleaned = raw
        .trim()
        .to_ascii_lowercase()
        .replace("mbps", "")
        .replace("mb/s", "")
        .replace('m', "")
        .trim()
        .to_string();
    cleaned.parse::<u32>().ok().filter(|&v| v > 0)
}

fn parse_hy2_server_ports(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in raw.split([',', ';']) {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((a, b)) = p.split_once('-').or_else(|| p.split_once(':')) {
            if let (Ok(start), Ok(end)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                if start > 0 && end >= start {
                    out.push(format!("{start}:{end}"));
                }
            }
        } else if let Ok(single) = p.parse::<u16>() {
            if single > 0 {
                out.push(format!("{single}:{single}"));
            }
        }
    }
    out
}

fn build_transport_ext(
    net_type: &str,
    path: &str,
    host: &str,
    service_name: &str,
    xhttp_mode: &str,
    xhttp_extra: Option<Value>,
) -> Result<(Option<Value>, bool), ()> {
    match net_type.trim().to_ascii_lowercase().as_str() {
        "" | "tcp" | "raw" | "none" => Ok((None, false)),
        "ws" | "websocket" => {
            let mut obj = Map::new();
            obj.insert("type".into(), json!("ws"));
            if !path.is_empty() {
                obj.insert("path".into(), json!(path));
            }
            if !host.is_empty() {
                obj.insert("headers".into(), json!({ "Host": host }));
            }
            Ok((Some(Value::Object(obj)), false))
        }
        "grpc" => {
            let mut obj = Map::new();
            obj.insert("type".into(), json!("grpc"));
            if !service_name.is_empty() {
                obj.insert("service_name".into(), json!(service_name));
            } else if !path.is_empty() {
                obj.insert("service_name".into(), json!(path.trim_start_matches('/')));
            }
            Ok((Some(Value::Object(obj)), false))
        }
        "httpupgrade" => {
            let mut obj = Map::new();
            obj.insert("type".into(), json!("httpupgrade"));
            if !path.is_empty() {
                obj.insert("path".into(), json!(path));
            }
            if !host.is_empty() {
                obj.insert("host".into(), json!(host));
            }
            Ok((Some(Value::Object(obj)), false))
        }
        "h2" | "http" => {
            let mut obj = Map::new();
            obj.insert("type".into(), json!("http"));
            if !path.is_empty() {
                obj.insert("path".into(), json!(path));
            }
            if !host.is_empty() {
                obj.insert("host".into(), json!([host]));
            }
            Ok((Some(Value::Object(obj)), false))
        }
        "xhttp" | "splithttp" => {
            let mut obj = Map::new();
            obj.insert("type".into(), json!("xhttp"));
            let mode_norm = match xhttp_mode.trim().to_ascii_lowercase().as_str() {
                "stream-one" | "stream-up" | "packet-up" | "auto" => {
                    xhttp_mode.trim().to_ascii_lowercase()
                }
                _ => "auto".to_string(),
            };
            obj.insert("mode".into(), json!(mode_norm));
            if !path.is_empty() {
                obj.insert("path".into(), json!(path));
            }
            if !host.is_empty() {
                obj.insert("host".into(), json!(host));
            }
            if let Some(extra) = xhttp_extra {
                if extra.is_object() {
                    obj.insert("extra".into(), extra);
                }
            }
            Ok((Some(Value::Object(obj)), true))
        }
        // KCP / QUIC-transport / unknown transports remain rejected cleanly
        _ => Err(()),
    }
}

fn build_transport(
    net_type: &str,
    path: &str,
    host: &str,
    service_name: &str,
) -> Result<(Option<Value>, bool), ()> {
    build_transport_ext(net_type, path, host, service_name, "", None)
}

fn parse_vless(uri: &str) -> Option<ParsedNode> {
    let url = parse_url_loose(uri)?;
    let uuid = percent_decode(url.username());
    let host = url.host_str()?.trim_matches(|c| c == '[' || c == ']').to_string();
    let port = url.port().unwrap_or(443);
    if port == 0 || !is_valid_uuid(&uuid) || host.is_empty() || is_blocked_host(&host) {
        return None;
    }

    let q = query_map(&url);
    let encryption = q
        .get("encryption")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "none".into());
    if !encryption.is_empty() && encryption != "none" {
        return None;
    }

    let security = q
        .get("security")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "none".into());
    let net_type = q
        .get("type")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "tcp".into());
    let sni = q
        .get("sni")
        .or_else(|| q.get("servername"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| host.clone());
    let fp = crate::config_builder::normalize_utls_fingerprint(
        q.get("fp").map(|s| s.as_str()).unwrap_or("chrome"),
    );
    let raw_flow = q.get("flow").map(|s| s.trim().to_ascii_lowercase()).unwrap_or_default();
    let pbk = q.get("pbk").map(|s| s.trim().to_string()).unwrap_or_default();
    let sid = crate::config_builder::sanitize_reality_short_id(
        q.get("sid").map(|s| s.as_str()).unwrap_or(""),
    );
    let alpn_raw = q.get("alpn").cloned().unwrap_or_default();
    let insecure = matches!(
        q.get("allowinsecure")
            .or_else(|| q.get("insecure"))
            .map(|s| s.as_str()),
        Some("1" | "true" | "yes")
    );
    let mut path = q.get("path").map(|s| percent_decode(s)).unwrap_or_default();
    let mut ws_host = q.get("host").map(|s| percent_decode(s)).unwrap_or_default();
    let svc_name = q.get("servicename").map(|s| percent_decode(s)).unwrap_or_default();
    let mut xhttp_mode = q.get("mode").map(|s| percent_decode(s)).unwrap_or_default();
    let mut xhttp_extra: Option<Value> = None;
    if let Some(extra_raw) = q.get("extra") {
        let extra_dec = percent_decode(extra_raw);
        if let Ok(extra_json) = serde_json::from_str::<Value>(&extra_dec) {
            if path.is_empty() {
                if let Some(p) = extra_json.get("path").and_then(|v| v.as_str()) {
                    path = p.to_string();
                }
            }
            if ws_host.is_empty() {
                if let Some(h) = extra_json.get("host").and_then(|v| v.as_str()) {
                    ws_host = h.to_string();
                }
            }
            if xhttp_mode.is_empty() {
                if let Some(m) = extra_json.get("mode").and_then(|v| v.as_str()) {
                    xhttp_mode = m.to_string();
                }
            }
            xhttp_extra = Some(extra_json);
        }
    }

    if security == "reality" && pbk.is_empty() {
        return None;
    }

    let (transport, requires_xray) =
        build_transport_ext(&net_type, &path, &ws_host, &svc_name, &xhttp_mode, xhttp_extra).ok()?;

    let mut out = Map::new();
    out.insert("type".into(), json!("vless"));
    out.insert("server".into(), json!(host));
    out.insert("server_port".into(), json!(port));
    out.insert("uuid".into(), json!(uuid));
    if (security == "tls" || security == "reality")
        && transport.is_none()
        && (raw_flow == "xtls-rprx-vision" || raw_flow == "xtls-rprx-vision-udp443")
    {
        out.insert("flow".into(), json!("xtls-rprx-vision"));
    }
    out.insert("packet_encoding".into(), json!("xudp"));

    if security == "tls" || security == "reality" {
        let mut tls = Map::new();
        tls.insert("enabled".into(), json!(true));
        if !sni.is_empty() {
            tls.insert("server_name".into(), json!(sni));
        }
        if insecure && security != "reality" {
            tls.insert("insecure".into(), json!(true));
        }
        tls.insert("utls".into(), json!({ "enabled": true, "fingerprint": fp }));
        if !alpn_raw.is_empty() {
            let alpns: Vec<String> = alpn_raw
                .split(',')
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .collect();
            if !alpns.is_empty() {
                tls.insert("alpn".into(), json!(alpns));
            }
        }
        if security == "reality" {
            tls.insert(
                "reality".into(),
                json!({
                    "enabled": true,
                    "public_key": pbk,
                    "short_id": sid
                }),
            );
        }
        out.insert("tls".into(), Value::Object(tls));
    }

    if let Some(tr) = transport {
        out.insert("transport".into(), tr);
    }

    let proto_label = if security == "reality" { "VLESS-REALITY" } else { "VLESS" };
    let (name, country) = clean_name_and_country(url.fragment(), proto_label, &host);

    Some(ParsedNode {
        name,
        protocol: proto_label.to_string(),
        address: host.clone(),
        port,
        raw_uri: uri.to_string(),
        singbox_outbound: Value::Object(out),
        sni,
        insecure,
        dedup_key: format!("vless|{host}|{port}|{uuid}|{security}|{net_type}"),
        country,
        up_mbps: None,
        down_mbps: None,
        requires_xray,
    })
}

fn parse_vmess(uri: &str) -> Option<ParsedNode> {
    let rest = uri.strip_prefix("vmess://")?.trim();
    let (before_frag, frag_opt) = match rest.split_once('#') {
        Some((a, b)) => (a, Some(b)),
        None => (rest, None),
    };
    let (encoded_part, query_opt) = match before_frag.split_once('?') {
        Some((a, b)) => (a.trim(), Some(b)),
        None => (before_frag.trim(), None),
    };

    if let Some(decoded) = decode_base64_loose(encoded_part) {
        if let Ok(v) = serde_json::from_str::<Value>(&decoded) {
            let host = v.get("add").and_then(|x| x.as_str())?.trim().to_string();
            let port: u16 = match v.get("port") {
                Some(Value::Number(n)) => n.as_u64()? as u16,
                Some(Value::String(s)) => s.trim().parse().ok()?,
                _ => return None,
            };
            let uuid = v.get("id").and_then(|x| x.as_str())?.trim().to_string();
            if port == 0 || host.is_empty() || !is_valid_uuid(&uuid) || is_blocked_host(&host) {
                return None;
            }

            let aid: u16 = match v.get("aid") {
                Some(Value::Number(n)) => n.as_u64().unwrap_or(0) as u16,
                Some(Value::String(s)) => s.trim().parse().unwrap_or(0),
                _ => 0,
            };
            let security = v
                .get("scy")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("auto")
                .to_string();
            let net_type = v.get("net").and_then(|x| x.as_str()).unwrap_or("tcp").to_string();
            let path = v.get("path").and_then(|x| x.as_str()).unwrap_or("").to_string();
            let ws_host = v.get("host").and_then(|x| x.as_str()).unwrap_or("").to_string();
            let tls_flag = v.get("tls").and_then(|x| x.as_str()).unwrap_or("").to_ascii_lowercase();
            let sni = v
                .get("sni")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .or_else(|| (!ws_host.is_empty()).then_some(ws_host.as_str()))
                .unwrap_or(&host)
                .to_string();

            let mut fp = v.get("fp").and_then(|x| x.as_str()).unwrap_or("").to_string();
            if fp.is_empty() {
                if let Some(q_str) = query_opt {
                    for pair in q_str.split('&') {
                        if let Some((k, val)) = pair.split_once('=') {
                            if k.eq_ignore_ascii_case("fp") && !val.trim().is_empty() {
                                fp = val.trim().to_string();
                            }
                        }
                    }
                }
            }
            if fp.is_empty() {
                fp = "chrome".to_string();
            }

            let ps = v.get("ps").and_then(|x| x.as_str()).or(frag_opt);

            let mut out = Map::new();
            out.insert("type".into(), json!("vmess"));
            out.insert("server".into(), json!(host));
            out.insert("server_port".into(), json!(port));
            out.insert("uuid".into(), json!(uuid));
            out.insert("alter_id".into(), json!(aid));
            out.insert("security".into(), json!(security));

            if tls_flag == "tls" || tls_flag == "true" || tls_flag == "1" {
                let mut tls = Map::new();
                tls.insert("enabled".into(), json!(true));
                tls.insert("server_name".into(), json!(sni));
                if !fp.is_empty() {
                    tls.insert("utls".into(), json!({ "enabled": true, "fingerprint": fp }));
                }
                out.insert("tls".into(), Value::Object(tls));
            }

            let (tr_opt, requires_xray) = build_transport(&net_type, &path, &ws_host, "").ok()?;
            if let Some(tr) = tr_opt {
                out.insert("transport".into(), tr);
            }

            let (name, country) = clean_name_and_country(ps, "VMESS", &host);

            return Some(ParsedNode {
                name,
                protocol: "VMESS".to_string(),
                address: host.clone(),
                port,
                raw_uri: uri.to_string(),
                singbox_outbound: Value::Object(out),
                sni,
                insecure: false,
                dedup_key: format!("vmess|{host}|{port}|{uuid}|{net_type}"),
                country,
                up_mbps: None,
                down_mbps: None,
                requires_xray,
            });
        }
    }

    // Fallback: URL-style vmess://uuid@host:port?...#remark
    let url = parse_url_loose(uri)?;
    let uuid = percent_decode(url.username());
    let host = url.host_str()?.trim_matches(|c| c == '[' || c == ']').to_string();
    let port = url.port().unwrap_or(443);
    if port == 0 || !is_valid_uuid(&uuid) || host.is_empty() || is_blocked_host(&host) {
        return None;
    }
    let q = query_map(&url);
    let net_type = q.get("type").cloned().unwrap_or_else(|| "tcp".into());
    let security = q.get("security").cloned().unwrap_or_default();
    let sni = q.get("sni").cloned().unwrap_or_else(|| host.clone());
    let path = q.get("path").map(|s| percent_decode(s)).unwrap_or_default();
    let ws_host = q.get("host").map(|s| percent_decode(s)).unwrap_or_default();
    let fp = q.get("fp").cloned().unwrap_or_else(|| "chrome".into());
    let mut out = Map::new();
    out.insert("type".into(), json!("vmess"));
    out.insert("server".into(), json!(host));
    out.insert("server_port".into(), json!(port));
    out.insert("uuid".into(), json!(uuid));
    out.insert("alter_id".into(), json!(0));
    out.insert("security".into(), json!("auto"));
    if security.eq_ignore_ascii_case("tls") {
        out.insert(
            "tls".into(),
            json!({
                "enabled": true,
                "server_name": sni,
                "utls": { "enabled": true, "fingerprint": fp }
            }),
        );
    }
    let (tr_opt, requires_xray) = build_transport(&net_type, &path, &ws_host, "").ok()?;
    if let Some(tr) = tr_opt {
        out.insert("transport".into(), tr);
    }
    let (name, country) = clean_name_and_country(url.fragment(), "VMESS", &host);
    Some(ParsedNode {
        name,
        protocol: "VMESS".to_string(),
        address: host.clone(),
        port,
        raw_uri: uri.to_string(),
        singbox_outbound: Value::Object(out),
        sni,
        insecure: false,
        dedup_key: format!("vmess|{host}|{port}|{uuid}|{net_type}"),
        country,
        up_mbps: None,
        down_mbps: None,
        requires_xray,
    })
}

fn parse_trojan(uri: &str) -> Option<ParsedNode> {
    let url = parse_url_loose(uri)?;
    let password = percent_decode(url.username());
    let host = url.host_str()?.trim_matches(|c| c == '[' || c == ']').to_string();
    let port = url.port().unwrap_or(443);
    if port == 0 || password.is_empty() || host.is_empty() || is_blocked_host(&host) {
        return None;
    }

    let q = query_map(&url);
    let sni = q
        .get("sni")
        .or_else(|| q.get("peer"))
        .cloned()
        .unwrap_or_else(|| host.clone());
    let fp = q.get("fp").cloned().unwrap_or_else(|| "chrome".into());
    let net_type = q.get("type").cloned().unwrap_or_else(|| "tcp".into());
    let path = q.get("path").map(|s| percent_decode(s)).unwrap_or_default();
    let ws_host = q.get("host").map(|s| percent_decode(s)).unwrap_or_default();
    let svc_name = q.get("servicename").map(|s| percent_decode(s)).unwrap_or_default();
    let insecure = matches!(
        q.get("allowinsecure")
            .or_else(|| q.get("insecure"))
            .map(|s| s.as_str()),
        Some("1" | "true" | "yes")
    );

    let mut tls = Map::new();
    tls.insert("enabled".into(), json!(true));
    tls.insert("server_name".into(), json!(sni));
    if insecure {
        tls.insert("insecure".into(), json!(true));
    }
    if !fp.is_empty() {
        tls.insert("utls".into(), json!({ "enabled": true, "fingerprint": fp }));
    }

    let mut out = Map::new();
    out.insert("type".into(), json!("trojan"));
    out.insert("server".into(), json!(host));
    out.insert("server_port".into(), json!(port));
    out.insert("password".into(), json!(password));
    out.insert("tls".into(), Value::Object(tls));

    let xhttp_mode = q.get("mode").map(|s| percent_decode(s)).unwrap_or_default();
    let xhttp_extra = q.get("extra").and_then(|raw| {
        let dec = percent_decode(raw);
        serde_json::from_str::<Value>(&dec).ok()
    });
    let (tr_opt, requires_xray) =
        build_transport_ext(&net_type, &path, &ws_host, &svc_name, &xhttp_mode, xhttp_extra).ok()?;
    if let Some(tr) = tr_opt {
        out.insert("transport".into(), tr);
    }

    let (name, country) = clean_name_and_country(url.fragment(), "TROJAN", &host);

    Some(ParsedNode {
        name,
        protocol: "TROJAN".to_string(),
        address: host.clone(),
        port,
        raw_uri: uri.to_string(),
        singbox_outbound: Value::Object(out),
        sni,
        insecure,
        dedup_key: format!("trojan|{host}|{port}|{password}|{net_type}"),
        country,
        up_mbps: None,
        down_mbps: None,
        requires_xray,
    })
}

fn supported_ss_method(method: &str) -> bool {
    matches!(
        method.to_ascii_lowercase().as_str(),
        "aes-128-gcm"
            | "aes-192-gcm"
            | "aes-256-gcm"
            | "chacha20-ietf-poly1305"
            | "xchacha20-ietf-poly1305"
            | "2022-blake3-aes-128-gcm"
            | "2022-blake3-aes-256-gcm"
            | "2022-blake3-chacha20-poly1305"
            | "none"
    )
}

fn parse_shadowsocks(uri: &str) -> Option<ParsedNode> {
    let rest = uri.strip_prefix("ss://")?;
    let (main_part, fragment) = match rest.split_once('#') {
        Some((a, b)) => (a, Some(b)),
        None => (rest, None),
    };
    let (main_no_query, query_opt) = match main_part.split_once('?') {
        Some((a, b)) => (a, Some(b)),
        None => (main_part, None),
    };

    if let Some(qs) = query_opt {
        for pair in qs.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k.trim().eq_ignore_ascii_case("plugin") {
                    let plugin_val = percent_decode(v);
                    if !plugin_val.is_empty() && !plugin_val.eq_ignore_ascii_case("none") {
                        return None;
                    }
                }
            }
        }
    }

    let (method, password, host, port) = if let Some((user_info, host_port)) = main_no_query.rsplit_once('@') {
        let decoded_auth = if user_info.contains(':') {
            percent_decode(user_info)
        } else {
            decode_base64_loose(&percent_decode(user_info))?
        };
        let (m, p) = decoded_auth.split_once(':')?;
        let hp_clean = host_port.trim().trim_end_matches('/');
        let parsed_hp = Url::parse(&format!("http://{hp_clean}")).ok()?;
        let h = parsed_hp.host_str()?.trim_matches(|c| c == '[' || c == ']').to_string();
        let pt = parsed_hp.port()?;
        (m.trim().to_string(), p.to_string(), h, pt)
    } else {
        let decoded = decode_base64_loose(main_no_query.trim().trim_end_matches('/'))?;
        let (auth, host_port) = decoded.rsplit_once('@')?;
        let (m, p) = auth.split_once(':')?;
        let hp_clean = host_port.trim().trim_end_matches('/');
        let parsed_hp = Url::parse(&format!("http://{hp_clean}")).ok()?;
        let h = parsed_hp.host_str()?.trim_matches(|c| c == '[' || c == ']').to_string();
        let pt = parsed_hp.port()?;
        (m.trim().to_string(), p.to_string(), h, pt)
    };

    let method = if method.eq_ignore_ascii_case("chacha20-poly1305") {
        "chacha20-ietf-poly1305".to_string()
    } else {
        method
    };

    if port == 0 || host.is_empty() || is_blocked_host(&host) || !supported_ss_method(&method) {
        return None;
    }

    let out = json!({
        "type": "shadowsocks",
        "server": host,
        "server_port": port,
        "method": method,
        "password": password
    });

    let (name, country) = clean_name_and_country(fragment, "SS", &host);

    Some(ParsedNode {
        name,
        protocol: "SS".to_string(),
        address: host.clone(),
        port,
        raw_uri: uri.to_string(),
        singbox_outbound: out,
        sni: String::new(),
        insecure: false,
        dedup_key: format!("ss|{host}|{port}|{method}|{password}"),
        country,
        up_mbps: None,
        down_mbps: None,
        requires_xray: false,
    })
}

fn parse_hysteria2(uri: &str) -> Option<ParsedNode> {
    let normalized = if let Some(rest) = uri.strip_prefix("hy2://") {
        format!("hysteria2://{rest}")
    } else {
        uri.to_string()
    };
    let url = parse_url_loose(&normalized)?;
    let host = url.host_str()?.trim_matches(|c| c == '[' || c == ']').to_string();
    let port = url.port().unwrap_or(443);
    if port == 0 || host.is_empty() || is_blocked_host(&host) {
        return None;
    }

    let password = if let Some(pass) = url.password() {
        format!("{}:{}", percent_decode(url.username()), percent_decode(pass))
    } else {
        percent_decode(url.username())
    };
    if password.is_empty() {
        return None;
    }

    let q = query_map(&url);
    let sni = q.get("sni").cloned().unwrap_or_else(|| host.clone());
    let insecure = matches!(
        q.get("insecure")
            .or_else(|| q.get("allowinsecure"))
            .map(|s| s.as_str()),
        Some("1" | "true" | "yes")
    );
    let obfs = q.get("obfs").cloned().unwrap_or_default();
    let obfs_pass = q.get("obfs-password").cloned().unwrap_or_default();
    let up_mbps = q
        .get("upmbps")
        .or_else(|| q.get("up"))
        .and_then(|s| parse_mbps_param(s));
    let down_mbps = q
        .get("downmbps")
        .or_else(|| q.get("down"))
        .and_then(|s| parse_mbps_param(s));
    let server_ports = q
        .get("mport")
        .map(|s| parse_hy2_server_ports(&percent_decode(s)))
        .unwrap_or_default();
    let hop_interval = q
        .get("hop_interval")
        .or_else(|| q.get("hopinterval"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let mut tls = Map::new();
    tls.insert("enabled".into(), json!(true));
    tls.insert("server_name".into(), json!(sni));
    if insecure {
        tls.insert("insecure".into(), json!(true));
    }

    let mut out = Map::new();
    out.insert("type".into(), json!("hysteria2"));
    out.insert("server".into(), json!(host));
    out.insert("server_port".into(), json!(port));
    if !server_ports.is_empty() {
        out.insert("server_ports".into(), json!(server_ports));
        if let Some(hi) = hop_interval {
            let formatted = if hi.chars().all(|c| c.is_ascii_digit()) {
                format!("{hi}s")
            } else {
                hi
            };
            out.insert("hop_interval".into(), json!(formatted));
        }
    }
    if let Some(up) = up_mbps {
        out.insert("up_mbps".into(), json!(up));
    }
    if let Some(down) = down_mbps {
        out.insert("down_mbps".into(), json!(down));
    }
    out.insert("password".into(), json!(password));
    out.insert("tls".into(), Value::Object(tls));
    if obfs.eq_ignore_ascii_case("salamander") && !obfs_pass.is_empty() {
        out.insert(
            "obfs".into(),
            json!({ "type": "salamander", "password": obfs_pass }),
        );
    }

    let (name, country) = clean_name_and_country(url.fragment(), "HY2", &host);

    Some(ParsedNode {
        name,
        protocol: "HY2".to_string(),
        address: host.clone(),
        port,
        raw_uri: uri.to_string(),
        singbox_outbound: Value::Object(out),
        sni,
        insecure,
        dedup_key: format!("hy2|{host}|{port}|{password}"),
        country,
        up_mbps,
        down_mbps,
        requires_xray: false,
    })
}

fn parse_tuic(uri: &str) -> Option<ParsedNode> {
    let url = parse_url_loose(uri)?;
    let uuid = percent_decode(url.username());
    let password = url.password().map(percent_decode).unwrap_or_default();
    let host = url.host_str()?.trim_matches(|c| c == '[' || c == ']').to_string();
    let port = url.port().unwrap_or(443);
    if port == 0 || !is_valid_uuid(&uuid) || host.is_empty() || is_blocked_host(&host) {
        return None;
    }

    let q = query_map(&url);
    let sni = q.get("sni").cloned().unwrap_or_else(|| host.clone());
    let cc = q
        .get("congestion_control")
        .cloned()
        .unwrap_or_else(|| "bbr".into());
    let udp_mode = q
        .get("udp_relay_mode")
        .cloned()
        .unwrap_or_else(|| "native".into());
    let insecure = matches!(
        q.get("allow_insecure")
            .or_else(|| q.get("insecure"))
            .map(|s| s.as_str()),
        Some("1" | "true" | "yes")
    );
    let alpn_raw = q.get("alpn").cloned().unwrap_or_else(|| "h3".into());
    let alpns: Vec<String> = alpn_raw
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let mut tls = Map::new();
    tls.insert("enabled".into(), json!(true));
    tls.insert("server_name".into(), json!(sni));
    if insecure {
        tls.insert("insecure".into(), json!(true));
    }
    if !alpns.is_empty() {
        tls.insert("alpn".into(), json!(alpns));
    }

    let out = json!({
        "type": "tuic",
        "server": host,
        "server_port": port,
        "uuid": uuid,
        "password": password,
        "congestion_control": cc,
        "udp_relay_mode": udp_mode,
        "tls": Value::Object(tls)
    });

    let (name, country) = clean_name_and_country(url.fragment(), "TUIC", &host);

    Some(ParsedNode {
        name,
        protocol: "TUIC".to_string(),
        address: host.clone(),
        port,
        raw_uri: uri.to_string(),
        singbox_outbound: out,
        sni,
        insecure,
        dedup_key: format!("tuic|{host}|{port}|{uuid}"),
        country,
        up_mbps: None,
        down_mbps: None,
        requires_xray: false,
    })
}

fn clamp_wireguard_mtu(raw: u64) -> u16 {
    (raw as u16).clamp(1280, 1420)
}

fn parse_wireguard_reserved(raw: &str) -> Option<[u8; 3]> {
    let trimmed = raw.trim().trim_matches(|c| c == '[' || c == ']');
    if trimmed.is_empty() {
        return None;
    }
    let parts: Vec<&str> = trimmed
        .split([',', ' ', ';'])
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if parts.len() == 3 {
        if let (Ok(a), Ok(b), Ok(c)) = (
            parts[0].parse::<u8>(),
            parts[1].parse::<u8>(),
            parts[2].parse::<u8>(),
        ) {
            return Some([a, b, c]);
        }
    }
    let decoded = STANDARD
        .decode(trimmed)
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
        .ok()?;
    if decoded.len() == 3 {
        Some([decoded[0], decoded[1], decoded[2]])
    } else {
        None
    }
}

fn normalize_wg_local_addresses(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for item in raw.split([',', ';']) {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.contains('/') {
            out.push(trimmed.to_string());
        } else if trimmed.contains(':') {
            out.push(format!("{trimmed}/128"));
        } else {
            out.push(format!("{trimmed}/32"));
        }
    }
    if out.is_empty() {
        out.push("10.0.0.2/32".to_string());
    }
    out
}

fn parse_wg_endpoint(raw: &str) -> Option<(String, u16)> {
    let clean = raw.trim();
    if clean.is_empty() {
        return None;
    }
    let url = Url::parse(&format!("http://{clean}")).ok()?;
    let host = url.host_str()?.trim_matches(|c| c == '[' || c == ']').to_string();
    let port = url.port()?;
    if port == 0 || host.is_empty() || is_blocked_host(&host) {
        return None;
    }
    Some((host, port))
}

#[allow(clippy::too_many_arguments)]
fn build_wireguard_node(
    host: String,
    port: u16,
    private_key: String,
    peer_public_key: String,
    local_addresses: Vec<String>,
    preshared_key: String,
    reserved: Option<[u8; 3]>,
    mtu: Option<u16>,
    raw_label: Option<&str>,
    raw_uri: String,
) -> Option<ParsedNode> {
    if port == 0
        || host.is_empty()
        || is_blocked_host(&host)
        || private_key.trim().is_empty()
        || peer_public_key.trim().is_empty()
    {
        return None;
    }
    let safe_mtu = mtu.map(|m| m.clamp(1280, 1420)).unwrap_or(1408);
    let mut out = Map::new();
    out.insert("type".into(), json!("wireguard"));
    out.insert("server".into(), json!(host));
    out.insert("server_port".into(), json!(port));
    out.insert("local_address".into(), json!(local_addresses));
    out.insert("private_key".into(), json!(private_key.trim()));
    out.insert("peer_public_key".into(), json!(peer_public_key.trim()));
    if !preshared_key.trim().is_empty() {
        out.insert("pre_shared_key".into(), json!(preshared_key.trim()));
    }
    if let Some(res) = reserved {
        out.insert("reserved".into(), json!(res));
    }
    out.insert("mtu".into(), json!(safe_mtu));

    let (name, country) = clean_name_and_country(raw_label, "WIREGUARD", &host);
    Some(ParsedNode {
        name,
        protocol: "WIREGUARD".to_string(),
        address: host.clone(),
        port,
        raw_uri,
        singbox_outbound: Value::Object(out),
        sni: String::new(),
        insecure: false,
        dedup_key: format!("wireguard|{host}|{port}|{}", peer_public_key.trim()),
        country,
        up_mbps: None,
        down_mbps: None,
        requires_xray: false,
    })
}

fn parse_wireguard_uri(uri: &str) -> Option<ParsedNode> {
    let url = parse_url_loose(uri)?;
    let host = url.host_str()?.trim_matches(|c| c == '[' || c == ']').to_string();
    let port = url.port().unwrap_or(51820);
    let q = query_map(&url);

    let private_key = q
        .get("privatekey")
        .or_else(|| q.get("private_key"))
        .or_else(|| q.get("secretkey"))
        .map(|s| percent_decode(s))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| percent_decode(url.username()));
    let peer_public_key = q
        .get("publickey")
        .or_else(|| q.get("public_key"))
        .or_else(|| q.get("peer_public_key"))
        .or_else(|| q.get("pbk"))
        .map(|s| percent_decode(s))
        .unwrap_or_default();
    let psk = q
        .get("psk")
        .or_else(|| q.get("presharedkey"))
        .or_else(|| q.get("pre_shared_key"))
        .map(|s| percent_decode(s))
        .unwrap_or_default();
    let local_raw = q
        .get("address")
        .or_else(|| q.get("local_address"))
        .or_else(|| q.get("ip"))
        .map(|s| percent_decode(s))
        .unwrap_or_default();
    let reserved = q
        .get("reserved")
        .or_else(|| q.get("client_id"))
        .and_then(|s| parse_wireguard_reserved(&percent_decode(s)));
    let mtu = q
        .get("mtu")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(clamp_wireguard_mtu);

    build_wireguard_node(
        host,
        port,
        private_key,
        peer_public_key,
        normalize_wg_local_addresses(&local_raw),
        psk,
        reserved,
        mtu,
        url.fragment(),
        uri.to_string(),
    )
}

pub fn parse_wireguard_ini(text: &str) -> Vec<ParsedNode> {
    let mut nodes = Vec::new();
    let mut section = String::new();
    let mut private_key = String::new();
    let mut address = String::new();
    let mut mtu: Option<u16> = None;
    let mut peer_public_key = String::new();
    let mut preshared_key = String::new();
    let mut endpoint = String::new();
    let mut reserved: Option<[u8; 3]> = None;
    let mut raw_label: Option<String> = None;

    let flush_peer = |nodes: &mut Vec<ParsedNode>,
                      private_key: &str,
                      address: &str,
                      mtu: Option<u16>,
                      peer_public_key: &mut String,
                      preshared_key: &mut String,
                      endpoint: &mut String,
                      reserved: &mut Option<[u8; 3]>,
                      raw_label: &Option<String>| {
        if !peer_public_key.is_empty() && !endpoint.is_empty() && !private_key.is_empty() {
            if let Some((host, port)) = parse_wg_endpoint(endpoint) {
                if let Some(node) = build_wireguard_node(
                    host,
                    port,
                    private_key.to_string(),
                    peer_public_key.clone(),
                    normalize_wg_local_addresses(address),
                    preshared_key.clone(),
                    *reserved,
                    mtu,
                    raw_label.as_deref(),
                    String::new(),
                ) {
                    nodes.push(node);
                }
            }
        }
        peer_public_key.clear();
        preshared_key.clear();
        endpoint.clear();
        *reserved = None;
    };

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(comment) = trimmed.strip_prefix('#').or_else(|| trimmed.strip_prefix(';')) {
            let c = comment.trim();
            if raw_label.is_none() && !c.is_empty() && !c.contains('=') {
                raw_label = Some(c.to_string());
            }
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let next_sec = trimmed[1..trimmed.len() - 1].trim().to_ascii_lowercase();
            if next_sec == "peer" || next_sec == "interface" {
                flush_peer(
                    &mut nodes,
                    &private_key,
                    &address,
                    mtu,
                    &mut peer_public_key,
                    &mut preshared_key,
                    &mut endpoint,
                    &mut reserved,
                    &raw_label,
                );
            }
            if next_sec == "interface" {
                private_key.clear();
                address.clear();
                mtu = None;
            }
            section = next_sec;
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.split(['#', ';']).next().unwrap_or(v).trim();
        match (section.as_str(), key.as_str()) {
            ("interface", "privatekey") => private_key = val.to_string(),
            ("interface", "address") => address = val.to_string(),
            ("interface", "mtu") => {
                mtu = val.parse::<u64>().ok().map(clamp_wireguard_mtu);
            }
            ("peer", "publickey") => peer_public_key = val.to_string(),
            ("peer", "presharedkey") => preshared_key = val.to_string(),
            ("peer", "endpoint") => endpoint = val.to_string(),
            ("peer", "reserved") | ("peer", "clientid") => {
                reserved = parse_wireguard_reserved(val);
            }
            _ => {}
        }
    }

    flush_peer(
        &mut nodes,
        &private_key,
        &address,
        mtu,
        &mut peer_public_key,
        &mut preshared_key,
        &mut endpoint,
        &mut reserved,
        &raw_label,
    );

    nodes
}

pub fn parse_single_uri(raw: &str) -> Option<ParsedNode> {
    let line = raw.trim();
    if line.is_empty() {
        return None;
    }
    let lower = line.to_ascii_lowercase();
    if lower.starts_with("vless://") {
        parse_vless(line)
    } else if lower.starts_with("vmess://") {
        parse_vmess(line)
    } else if lower.starts_with("trojan://") {
        parse_trojan(line)
    } else if lower.starts_with("ss://") {
        parse_shadowsocks(line)
    } else if lower.starts_with("hy2://") || lower.starts_with("hysteria2://") {
        parse_hysteria2(line)
    } else if lower.starts_with("tuic://") {
        parse_tuic(line)
    } else if lower.starts_with("wg://") || lower.starts_with("wireguard://") {
        parse_wireguard_uri(line)
    } else {
        None
    }
}

fn parse_singbox_json_outbounds(text: &str) -> Vec<ParsedNode> {
    let val: Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };
    let arr = match val.get("outbounds").and_then(|o| o.as_array()) {
        Some(a) => a,
        None => return Vec::new(),
    };
    let mut nodes = Vec::new();
    for item in arr {
        let Some(obj) = item.as_object() else { continue };
        let Some(kind) = obj.get("type").and_then(|t| t.as_str()) else { continue };
        let proto = match kind {
            "vless" => "VLESS",
            "vmess" => "VMESS",
            "trojan" => "TROJAN",
            "shadowsocks" => "SS",
            "hysteria2" => "HY2",
            "tuic" => "TUIC",
            "wireguard" => "WIREGUARD",
            _ => continue,
        };
        let Some(server) = obj.get("server").and_then(|s| s.as_str()) else { continue };
        let Some(port) = obj.get("server_port").and_then(|p| p.as_u64()).map(|p| p as u16) else { continue };
        if port == 0 || is_blocked_host(server) {
            continue;
        }
        if matches!(kind, "vless" | "vmess" | "tuic") {
            let uuid = obj.get("uuid").and_then(|u| u.as_str()).unwrap_or("");
            if !is_valid_uuid(uuid) {
                continue;
            }
        }
        if kind == "wireguard" {
            let priv_k = obj.get("private_key").and_then(|v| v.as_str()).unwrap_or("").trim();
            let pub_k = obj.get("peer_public_key").and_then(|v| v.as_str()).unwrap_or("").trim();
            if priv_k.is_empty() || pub_k.is_empty() {
                continue;
            }
        }
        let mut is_reality = false;
        if let Some(reality) = obj.get("tls").and_then(|t| t.get("reality")).and_then(|r| r.as_object()) {
            if reality.get("enabled").and_then(|b| b.as_bool()).unwrap_or(false) {
                let pbk = reality.get("public_key").and_then(|s| s.as_str()).unwrap_or("").trim();
                if pbk.is_empty() {
                    continue;
                }
                is_reality = true;
            }
        }
        let proto = if kind == "vless" && is_reality {
            "VLESS-REALITY"
        } else {
            proto
        };
        let mut requires_xray = false;
        let mut cleaned = obj.clone();
        if kind == "shadowsocks" {
            if let Some(plugin) = obj.get("plugin").and_then(|v| v.as_str()) {
                let trimmed = plugin.trim();
                if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("none") {
                    continue;
                }
            }
            cleaned.remove("plugin");
            cleaned.remove("plugin_opts");
        }
        let mut transport_type = String::new();
        if let Some(tr) = cleaned.get_mut("transport").and_then(|v| v.as_object_mut()) {
            if let Some(tr_type) = tr.get("type").and_then(|v| v.as_str()).map(|s| s.to_ascii_lowercase()) {
                if !matches!(
                    tr_type.as_str(),
                    "ws" | "grpc" | "httpupgrade" | "http" | "xhttp" | "splithttp"
                ) {
                    continue;
                }
                if tr_type == "splithttp" {
                    tr.insert("type".into(), json!("xhttp"));
                    transport_type = "xhttp".to_string();
                } else {
                    transport_type = tr_type.clone();
                }
                if tr_type == "xhttp" || tr_type == "splithttp" {
                    requires_xray = true;
                }
            }
        }
        let up_mbps = obj
            .get("up_mbps")
            .and_then(|v| v.as_u64())
            .map(|n| n as u32)
            .filter(|&n| n > 0);
        let down_mbps = obj
            .get("down_mbps")
            .and_then(|v| v.as_u64())
            .map(|n| n as u32)
            .filter(|&n| n > 0);
        let tag = obj.get("tag").and_then(|t| t.as_str());
        let (name, country) = clean_name_and_country(tag, proto, server);
        let sni = obj
            .get("tls")
            .and_then(|t| t.get("server_name"))
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string();
        let insecure = obj
            .get("tls")
            .and_then(|t| t.get("insecure"))
            .and_then(|b| b.as_bool())
            .unwrap_or(false);
        let auth_key = match kind {
            "vless" | "vmess" | "tuic" => obj
                .get("uuid")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            "shadowsocks" => format!(
                "{}:{}",
                obj.get("method").and_then(|v| v.as_str()).unwrap_or(""),
                obj.get("password").and_then(|v| v.as_str()).unwrap_or("")
            ),
            "trojan" | "hysteria2" => obj
                .get("password")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            "wireguard" => format!(
                "{}:{}",
                obj.get("private_key").and_then(|v| v.as_str()).unwrap_or(""),
                obj.get("peer_public_key").and_then(|v| v.as_str()).unwrap_or("")
            ),
            _ => String::new(),
        };
        let reality_flag = if is_reality { "reality" } else { "" };
        cleaned.remove("tag");
        nodes.push(ParsedNode {
            name,
            protocol: proto.to_string(),
            address: server.to_string(),
            port,
            raw_uri: String::new(),
            singbox_outbound: Value::Object(cleaned),
            sni: sni.clone(),
            insecure,
            dedup_key: format!("{kind}|{server}|{port}|{auth_key}|{transport_type}|{sni}|{reality_flag}"),
            country,
            up_mbps,
            down_mbps,
            requires_xray,
        });
    }
    nodes
}

fn parse_clash_yaml(text: &str) -> Vec<ParsedNode> {
    let val: serde_yaml::Value = match serde_yaml::from_str(text) {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };
    let Some(proxies) = val.get("proxies").and_then(|p| p.as_sequence()) else {
        return Vec::new();
    };
    let mut nodes = Vec::new();
    for item in proxies {
        let Some(map) = item.as_mapping() else { continue };
        let get_str = |k: &str| -> Option<String> {
            map.get(serde_yaml::Value::String(k.to_string())).and_then(|v| match v {
                serde_yaml::Value::String(s) => Some(s.clone()),
                serde_yaml::Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
        };
        let get_bool = |k: &str| -> bool {
            map.get(serde_yaml::Value::String(k.to_string()))
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        };
        let Some(kind) = get_str("type").map(|s| s.to_ascii_lowercase()) else { continue };
        let Some(server) = get_str("server") else { continue };
        let Some(port) = get_str("port").and_then(|s| s.parse::<u16>().ok()) else { continue };
        if port == 0 || is_blocked_host(&server) {
            continue;
        }
        let network = get_str("network").unwrap_or_else(|| "tcp".into());
        let net_low = network.trim().to_ascii_lowercase();
        if !matches!(
            net_low.as_str(),
            "tcp" | "raw" | "ws" | "websocket" | "grpc" | "h2" | "http" | "httpupgrade" | "xhttp" | "splithttp"
        ) {
            continue;
        }

        let yaml_str = |m: &serde_yaml::Mapping, key: &str| -> Option<String> {
            m.get(serde_yaml::Value::String(key.to_string())).and_then(|v| match v {
                serde_yaml::Value::String(s) => Some(s.clone()),
                serde_yaml::Value::Number(n) => Some(n.to_string()),
                serde_yaml::Value::Sequence(seq) => seq.first().and_then(|x| x.as_str().map(|s| s.to_string())),
                _ => None,
            })
        };

        let mut tr_path = String::new();
        let mut tr_host = String::new();
        let mut tr_svc = String::new();
        let mut tr_mode = String::new();
        match net_low.as_str() {
            "ws" | "websocket" | "httpupgrade" => {
                if let Some(wo) = map
                    .get(serde_yaml::Value::String("ws-opts".into()))
                    .and_then(|v| v.as_mapping())
                {
                    tr_path = yaml_str(wo, "path").unwrap_or_default();
                    tr_host = wo
                        .get(serde_yaml::Value::String("headers".into()))
                        .and_then(|h| h.as_mapping())
                        .and_then(|hm| {
                            yaml_str(hm, "Host").or_else(|| yaml_str(hm, "host"))
                        })
                        .or_else(|| yaml_str(wo, "host"))
                        .unwrap_or_default();
                }
            }
            "xhttp" | "splithttp" => {
                if let Some(xo) = map
                    .get(serde_yaml::Value::String("xhttp-opts".into()))
                    .or_else(|| map.get(serde_yaml::Value::String("splithttp-opts".into())))
                    .and_then(|v| v.as_mapping())
                {
                    tr_path = yaml_str(xo, "path").unwrap_or_default();
                    tr_host = yaml_str(xo, "host").unwrap_or_default();
                    tr_mode = yaml_str(xo, "mode").unwrap_or_default();
                }
            }
            "grpc" => {
                if let Some(go) = map
                    .get(serde_yaml::Value::String("grpc-opts".into()))
                    .and_then(|v| v.as_mapping())
                {
                    tr_svc = yaml_str(go, "grpc-service-name")
                        .or_else(|| yaml_str(go, "service-name"))
                        .unwrap_or_default();
                }
            }
            "h2" | "http" => {
                if let Some(ho) = map
                    .get(serde_yaml::Value::String("h2-opts".into()))
                    .or_else(|| map.get(serde_yaml::Value::String("http-opts".into())))
                    .and_then(|v| v.as_mapping())
                {
                    tr_path = yaml_str(ho, "path").unwrap_or_default();
                    tr_host = yaml_str(ho, "host")
                        .or_else(|| {
                            ho.get(serde_yaml::Value::String("headers".into()))
                                .and_then(|h| h.as_mapping())
                                .and_then(|hm| yaml_str(hm, "Host").or_else(|| yaml_str(hm, "host")))
                        })
                        .unwrap_or_default();
                }
            }
            _ => {}
        }

        let (transport, requires_xray) = match build_transport_ext(&net_low, &tr_path, &tr_host, &tr_svc, &tr_mode, None) {
            Ok(tr) => tr,
            Err(()) => continue,
        };

        let raw_name = get_str("name");
        let sni = get_str("servername")
            .or_else(|| get_str("sni"))
            .unwrap_or_else(|| server.clone());
        let insecure = get_bool("skip-cert-verify");

        let (proto, out, auth_key) = match kind.as_str() {
            "vless" => {
                let Some(uuid) = get_str("uuid") else { continue };
                if !is_valid_uuid(&uuid) {
                    continue;
                }
                let mut o = Map::new();
                o.insert("type".into(), json!("vless"));
                o.insert("server".into(), json!(server));
                o.insert("server_port".into(), json!(port));
                o.insert("uuid".into(), json!(uuid));
                if transport.is_none() {
                    if let Some(flow) = get_str("flow") {
                        if !flow.is_empty() {
                            o.insert("flow".into(), json!(flow));
                        }
                    }
                }
                let mut is_reality = false;
                if get_bool("tls") {
                    let mut tls = Map::new();
                    tls.insert("enabled".into(), json!(true));
                    tls.insert("server_name".into(), json!(sni));
                    if insecure {
                        tls.insert("insecure".into(), json!(true));
                    }
                    if let Some(ro) = map.get(serde_yaml::Value::String("reality-opts".into())).and_then(|v| v.as_mapping()) {
                        let pbk = ro.get(serde_yaml::Value::String("public-key".into())).and_then(|v| v.as_str()).unwrap_or("").trim();
                        let sid = ro.get(serde_yaml::Value::String("short-id".into())).and_then(|v| v.as_str()).unwrap_or("");
                        if pbk.is_empty() {
                            continue;
                        }
                        is_reality = true;
                        tls.insert("reality".into(), json!({ "enabled": true, "public_key": pbk, "short_id": crate::config_builder::sanitize_reality_short_id(sid) }));
                        tls.insert("utls".into(), json!({ "enabled": true, "fingerprint": crate::config_builder::normalize_utls_fingerprint(&get_str("client-fingerprint").unwrap_or_else(|| "chrome".into())) }));
                    }
                    o.insert("tls".into(), Value::Object(tls));
                }
                if let Some(tr) = transport {
                    o.insert("transport".into(), tr);
                }
                let label = if is_reality { "VLESS-REALITY" } else { "VLESS" };
                (label, Value::Object(o), uuid)
            }
            "trojan" => {
                let Some(password) = get_str("password") else { continue };
                let mut o = Map::new();
                o.insert("type".into(), json!("trojan"));
                o.insert("server".into(), json!(server));
                o.insert("server_port".into(), json!(port));
                o.insert("password".into(), json!(password));
                o.insert(
                    "tls".into(),
                    json!({ "enabled": true, "server_name": sni, "insecure": insecure }),
                );
                if let Some(tr) = transport {
                    o.insert("transport".into(), tr);
                }
                ("TROJAN", Value::Object(o), password)
            }
            "ss" => {
                if let Some(plugin) = get_str("plugin") {
                    let trimmed = plugin.trim();
                    if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("none") {
                        continue;
                    }
                }
                let Some(method) = get_str("cipher") else { continue };
                let Some(password) = get_str("password") else { continue };
                if !supported_ss_method(&method) {
                    continue;
                }
                let o = json!({
                    "type": "shadowsocks",
                    "server": server,
                    "server_port": port,
                    "method": method,
                    "password": password
                });
                ("SS", o, format!("{method}:{password}"))
            }
            "hysteria2" => {
                let Some(password) = get_str("password") else { continue };
                let mut o = Map::new();
                o.insert("type".into(), json!("hysteria2"));
                o.insert("server".into(), json!(server));
                o.insert("server_port".into(), json!(port));
                o.insert("password".into(), json!(password));
                o.insert("tls".into(), json!({ "enabled": true, "server_name": sni, "insecure": insecure }));
                if let Some(up) = get_str("up").and_then(|s| parse_mbps_param(&s)) {
                    o.insert("up_mbps".into(), json!(up));
                }
                if let Some(down) = get_str("down").and_then(|s| parse_mbps_param(&s)) {
                    o.insert("down_mbps".into(), json!(down));
                }
                ("HY2", Value::Object(o), password)
            }
            "tuic" => {
                let Some(uuid) = get_str("uuid") else { continue };
                if !is_valid_uuid(&uuid) {
                    continue;
                }
                let password = get_str("password").unwrap_or_default();
                let cc = get_str("congestion-controller")
                    .or_else(|| get_str("congestion_control"))
                    .unwrap_or_else(|| "bbr".into());
                let udp_mode = get_str("udp-relay-mode")
                    .or_else(|| get_str("udp_relay_mode"))
                    .unwrap_or_else(|| "native".into());
                let mut tls = Map::new();
                tls.insert("enabled".into(), json!(true));
                tls.insert("server_name".into(), json!(sni));
                if insecure {
                    tls.insert("insecure".into(), json!(true));
                }
                let alpns: Vec<String> = match map.get(serde_yaml::Value::String("alpn".into())) {
                    Some(serde_yaml::Value::Sequence(seq)) => seq
                        .iter()
                        .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                        .filter(|s| !s.is_empty())
                        .collect(),
                    Some(serde_yaml::Value::String(s)) => s
                        .split(',')
                        .map(|p| p.trim().to_string())
                        .filter(|p| !p.is_empty())
                        .collect(),
                    _ => vec!["h3".to_string()],
                };
                if !alpns.is_empty() {
                    tls.insert("alpn".into(), json!(alpns));
                }
                let o = json!({
                    "type": "tuic",
                    "server": server,
                    "server_port": port,
                    "uuid": uuid,
                    "password": password,
                    "congestion_control": cc,
                    "udp_relay_mode": udp_mode,
                    "tls": Value::Object(tls)
                });
                ("TUIC", o, uuid)
            }
            "vmess" => {
                let Some(uuid) = get_str("uuid") else { continue };
                if !is_valid_uuid(&uuid) {
                    continue;
                }
                let mut o = Map::new();
                o.insert("type".into(), json!("vmess"));
                o.insert("server".into(), json!(server));
                o.insert("server_port".into(), json!(port));
                o.insert("uuid".into(), json!(uuid));
                o.insert("security".into(), json!(get_str("cipher").unwrap_or_else(|| "auto".into())));
                if get_bool("tls") {
                    o.insert("tls".into(), json!({ "enabled": true, "server_name": sni, "insecure": insecure }));
                }
                if let Some(tr) = transport {
                    o.insert("transport".into(), tr);
                }
                ("VMESS", Value::Object(o), uuid)
            }
            "wireguard" => {
                let Some(private_key) = get_str("private-key").or_else(|| get_str("private_key")) else {
                    continue;
                };
                let Some(peer_public_key) = get_str("public-key").or_else(|| get_str("peer_public_key")) else {
                    continue;
                };
                let mut local_addrs = Vec::new();
                if let Some(ip4) = get_str("ip") {
                    local_addrs.extend(normalize_wg_local_addresses(&ip4));
                }
                if let Some(ip6) = get_str("ipv6") {
                    for addr in normalize_wg_local_addresses(&ip6) {
                        if !local_addrs.contains(&addr) {
                            local_addrs.push(addr);
                        }
                    }
                }
                if local_addrs.is_empty() {
                    local_addrs.push("10.0.0.2/32".to_string());
                }
                let mut o = Map::new();
                o.insert("type".into(), json!("wireguard"));
                o.insert("server".into(), json!(server));
                o.insert("server_port".into(), json!(port));
                o.insert("local_address".into(), json!(local_addrs));
                o.insert("private_key".into(), json!(private_key.trim()));
                o.insert("peer_public_key".into(), json!(peer_public_key.trim()));
                if let Some(psk) = get_str("preshared-key").or_else(|| get_str("pre-shared-key")) {
                    if !psk.trim().is_empty() {
                        o.insert("pre_shared_key".into(), json!(psk.trim()));
                    }
                }
                let mtu_val = get_str("mtu")
                    .and_then(|s| s.parse::<u64>().ok())
                    .map(clamp_wireguard_mtu)
                    .unwrap_or(1408);
                o.insert("mtu".into(), json!(mtu_val));
                if let Some(res_seq) = map
                    .get(serde_yaml::Value::String("reserved".into()))
                    .and_then(|v| v.as_sequence())
                {
                    let bytes: Vec<u8> = res_seq
                        .iter()
                        .filter_map(|n| n.as_u64().and_then(|v| u8::try_from(v).ok()))
                        .collect();
                    if bytes.len() == 3 {
                        o.insert("reserved".into(), json!(bytes));
                    }
                } else if let Some(res_str) = get_str("reserved") {
                    if let Some(bytes) = parse_wireguard_reserved(&res_str) {
                        o.insert("reserved".into(), json!(bytes));
                    }
                }
                ("WIREGUARD", Value::Object(o), peer_public_key)
            }
            _ => continue,
        };

        let up_mbps = out
            .get("up_mbps")
            .and_then(|v| v.as_u64())
            .map(|n| n as u32)
            .filter(|&n| n > 0);
        let down_mbps = out
            .get("down_mbps")
            .and_then(|v| v.as_u64())
            .map(|n| n as u32)
            .filter(|&n| n > 0);

        let (name, country) = clean_name_and_country(raw_name.as_deref(), proto, &server);
        nodes.push(ParsedNode {
            name,
            protocol: proto.to_string(),
            address: server.clone(),
            port,
            raw_uri: String::new(),
            singbox_outbound: out,
            sni,
            insecure,
            dedup_key: format!("{kind}|{server}|{port}|{auth_key}|{net_low}"),
            country,
            up_mbps,
            down_mbps,
            requires_xray,
        });
    }
    nodes
}

pub fn parse_subscription_payload(raw_text: &str) -> Vec<ParsedNode> {
    let trimmed = raw_text.trim().trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    let mut parsed = Vec::new();

    // Strip # comment lines when checking for JSON, YAML, or Base64 body
    let non_comment_body: String = trimmed
        .lines()
        .filter(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with('#')
        })
        .collect::<Vec<_>>()
        .join("\n");
    let body_trimmed = non_comment_body.trim();

    if body_trimmed.starts_with('{') {
        parsed = parse_singbox_json_outbounds(body_trimmed);
    }

    if parsed.is_empty() && body_trimmed.contains("proxies:") {
        parsed = parse_clash_yaml(body_trimmed);
    }

    if parsed.is_empty()
        && (body_trimmed.to_ascii_lowercase().contains("[interface]")
            && body_trimmed.to_ascii_lowercase().contains("[peer]"))
    {
        parsed = parse_wireguard_ini(trimmed);
    }

    if parsed.is_empty() {
        let mut text_to_scan = non_comment_body.clone();
        let has_scheme = text_to_scan.contains("://");
        if !has_scheme {
            if let Some(decoded) = decode_base64_loose(&text_to_scan) {
                let dec_trimmed = decoded.trim().trim_start_matches('\u{feff}').trim();
                if dec_trimmed.starts_with('{') {
                    parsed = parse_singbox_json_outbounds(dec_trimmed);
                } else if dec_trimmed.contains("proxies:") {
                    parsed = parse_clash_yaml(dec_trimmed);
                } else if dec_trimmed.to_ascii_lowercase().contains("[interface]")
                    && dec_trimmed.to_ascii_lowercase().contains("[peer]")
                {
                    parsed = parse_wireguard_ini(dec_trimmed);
                } else if dec_trimmed.contains("://") {
                    text_to_scan = dec_trimmed.to_string();
                }
            }
        }
        if parsed.is_empty() {
            for line in text_to_scan.lines() {
                let candidate = line.trim().trim_start_matches("- ").trim();
                if candidate.is_empty() || candidate.starts_with('#') {
                    continue;
                }
                if let Some(node) = parse_single_uri(candidate) {
                    parsed.push(node);
                    if parsed.len() >= MAX_NODES_PER_IMPORT {
                        break;
                    }
                }
            }
        }
    }

    let mut seen = HashSet::new();
    parsed
        .into_iter()
        .filter(|n| !is_decoy_host(&n.address) && seen.insert(n.dedup_key.clone()))
        .collect()
}

pub fn is_udp_quic_protocol(protocol: &str) -> bool {
    matches!(
        protocol.trim().to_ascii_uppercase().as_str(),
        "HY2" | "HYSTERIA2" | "TUIC" | "WIREGUARD" | "WG"
    )
}

fn node_priority_score(n: &ParsedNode) -> i32 {
    let mut score = country_tier_score(&n.country);
    match n.protocol.as_str() {
        "VLESS-REALITY" => score += 36,
        "VLESS" => score += 26,
        "HY2" => score += 24,
        "WIREGUARD" => score += 22,
        "TUIC" => score += 20,
        "TROJAN" => score += 18,
        "SS" => score += 12,
        "VMESS" => score += 8,
        _ => {}
    }
    if n.insecure {
        score -= 15;
    }
    score
}

/// Stage 1: Transport-aware pre-filter & fast TCP socket check (850 ms).
/// - For TCP transports (`VLESS`, `VMESS`, `TROJAN`, `SS`), runs fast 850ms `TcpStream::connect`.
/// - For UDP/QUIC protocols (`HY2`, `TUIC`, `WIREGUARD`), skips TCP probing (which fails on pure UDP
///   ports) and preserves a dedicated priority quota directly for Stage 2 real core verification.
/// - Enforces strict TLS filter, decoy host rejection, and IPv4 /24 subnet deduplication.
pub async fn pre_filter_tcp_candidates(
    nodes: Vec<ParsedNode>,
    strict_tls: bool,
    max_candidates: usize,
    cancel: &CancellationToken,
) -> (Vec<(ParsedNode, i64)>, usize) {
    let total_raw = nodes.len();
    let mut filtered: Vec<ParsedNode> = nodes
        .into_iter()
        .filter(|n| !(strict_tls && n.insecure) && !is_decoy_host(&n.address))
        .collect();

    if filtered.is_empty() || cancel.is_cancelled() || max_candidates == 0 {
        return (Vec::new(), total_raw);
    }

    // Prioritize direct (non-CDN-front) high-tier protocols when picking /24 subnet representatives
    filtered.sort_by_key(|n| (is_cdn_front_ip(&n.address), Reverse(node_priority_score(n))));

    let mut subnet_counts: HashMap<String, usize> = HashMap::new();
    let mut deduped = Vec::with_capacity(filtered.len().min(STAGE1_TCP_PROBE_POOL));
    for n in filtered {
        if let Some(sub) = subnet_24_key(&n.address) {
            let count = subnet_counts.entry(sub).or_insert(0);
            if *count >= MAX_NODES_PER_SUBNET_24 {
                continue;
            }
            *count += 1;
        }
        deduped.push(n);
        if deduped.len() >= STAGE1_TCP_PROBE_POOL {
            break;
        }
    }

    let mut udp_nodes: Vec<ParsedNode> = Vec::new();
    let mut tcp_nodes: Vec<ParsedNode> = Vec::new();
    for node in deduped {
        if is_udp_quic_protocol(&node.protocol) {
            udp_nodes.push(node);
        } else {
            tcp_nodes.push(node);
        }
    }

    let sem = Arc::new(Semaphore::new(32));
    let mut handles = Vec::with_capacity(tcp_nodes.len());

    for node in tcp_nodes {
        let permit_sem = Arc::clone(&sem);
        let tok = cancel.clone();
        handles.push(tokio::spawn(async move {
            if tok.is_cancelled() {
                return None;
            }
            let _permit = permit_sem.acquire_owned().await.ok()?;
            if tok.is_cancelled() {
                return None;
            }
            let started = Instant::now();
            let res = tokio::select! {
                _ = tok.cancelled() => return None,
                r = timeout(
                    Duration::from_millis(TCP_PREFILTER_TIMEOUT_MS),
                    TcpStream::connect((node.address.as_str(), node.port)),
                ) => r,
            };
            match res {
                Ok(Ok(_stream)) => {
                    let ms = started.elapsed().as_millis().max(1) as i64;
                    let is_cdn = is_cdn_front_ip(&node.address);
                    Some((node, ms, is_cdn))
                }
                _ => None,
            }
        }));
    }

    let mut tcp_alive = Vec::new();
    for h in handles {
        if let Ok(Some(item)) = h.await {
            tcp_alive.push(item);
        }
    }

    // Direct non-CDN TCP nodes go first into Stage 2; CDN fronts come after and only pass real core check.
    tcp_alive.sort_by(|a, b| {
        a.2.cmp(&b.2)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| node_priority_score(&b.0).cmp(&node_priority_score(&a.0)))
    });

    udp_nodes.sort_by(|a, b| {
        is_cdn_front_ip(&a.address)
            .cmp(&is_cdn_front_ip(&b.address))
            .then_with(|| node_priority_score(b).cmp(&node_priority_score(a)))
    });

    let udp_quota = if udp_nodes.is_empty() {
        0
    } else {
        ((max_candidates * 30) / 100)
            .max(1)
            .min(max_candidates)
    };
    let mut udp_take = udp_nodes.len().min(udp_quota);
    let tcp_take = tcp_alive
        .len()
        .min(max_candidates.saturating_sub(udp_take));
    let remaining_slots = max_candidates.saturating_sub(udp_take + tcp_take);
    if remaining_slots > 0 && udp_take < udp_nodes.len() {
        udp_take = (udp_take + remaining_slots).min(udp_nodes.len());
    }

    let mut kept = Vec::with_capacity(udp_take + tcp_take);
    for (n, tcp_ms, _) in tcp_alive.into_iter().take(tcp_take) {
        kept.push((n, tcp_ms));
    }
    for n in udp_nodes.into_iter().take(udp_take) {
        // TCP check skipped for UDP/QUIC; real handshake + auth RTT will be measured in Stage 2
        kept.push((n, 0));
    }
    kept.sort_by(|a, b| {
        is_cdn_front_ip(&a.0.address)
            .cmp(&is_cdn_front_ip(&b.0.address))
            .then_with(|| node_priority_score(&b.0).cmp(&node_priority_score(&a.0)))
    });

    (kept, total_raw)
}

pub fn into_server_profile(id: i64, group_id: i64, node: ParsedNode, tcp_hint_ms: Option<i64>) -> ServerProfile {
    ServerProfile {
        id,
        group_id,
        name: node.name,
        protocol: node.protocol,
        address: node.address,
        port: node.port,
        raw_uri: node.raw_uri,
        singbox_outbound: node.singbox_outbound,
        sni: node.sni,
        insecure: node.insecure,
        country: node.country,
        country_verified: false,
        latency: tcp_hint_ms.filter(|&v| v > 0),
        download_bps: 0,
        upload_bps: 0,
        ip_out: String::new(),
        asn: String::new(),
        ai_status: AiStatus::Unknown,
        ai_trust_score: None,
        ai_checked_at: None,
        quarantined: false,
        added_at: Utc::now().timestamp_millis(),
        original_address: String::new(),
        up_mbps: node.up_mbps,
        down_mbps: node.down_mbps,
        requires_xray: node.requires_xray,
        rtt_median_ms: None,
        jitter_ms: None,
        score: None,
    }
}

pub fn profile_dedup_key(profile: &ServerProfile) -> String {
    let ob = profile.singbox_outbound.as_object();
    let kind = ob
        .and_then(|o| o.get("type"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| profile.protocol.to_ascii_lowercase());
    let host = profile
        .address
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .to_ascii_lowercase();
    let auth = ob
        .and_then(|o| {
            o.get("uuid")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .or_else(|| {
                    o.get("peer_public_key")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                })
                .or_else(|| {
                    let pass = o.get("password").and_then(|v| v.as_str())?;
                    if kind == "shadowsocks" {
                        let method = o.get("method").and_then(|v| v.as_str()).unwrap_or("");
                        Some(format!("{method}:{pass}"))
                    } else {
                        Some(pass.to_string())
                    }
                })
        })
        .unwrap_or_default();
    let net = ob
        .and_then(|o| o.get("transport"))
        .and_then(|t| t.get("type"))
        .and_then(|v| v.as_str())
        .unwrap_or("tcp")
        .to_ascii_lowercase();
    let tr_detail = ob
        .and_then(|o| o.get("transport"))
        .and_then(|t| {
            t.get("path")
                .or_else(|| t.get("service_name"))
                .and_then(|v| v.as_str())
        })
        .unwrap_or("");
    let sni = profile.sni.trim().to_ascii_lowercase();
    format!("{kind}|{host}|{}|{auth}|{net}|{tr_detail}|{sni}", profile.port)
}

/// Re-validates and sanitizes persisted profiles loaded from legacy `state.json`.
/// Returns `false` if the profile has port 0, blocked/decoy host, invalid UUID, or unsupported transport.
pub fn sanitize_profile_legacy(profile: &mut ServerProfile) -> bool {
    if profile.port == 0 || is_blocked_host(&profile.address) || is_decoy_host(&profile.address) {
        return false;
    }

    if !profile.raw_uri.trim().is_empty() {
        let lower = profile.raw_uri.trim().to_ascii_lowercase();
        if lower.starts_with("vless://")
            || lower.starts_with("vmess://")
            || lower.starts_with("trojan://")
            || lower.starts_with("ss://")
            || lower.starts_with("hy2://")
            || lower.starts_with("hysteria2://")
            || lower.starts_with("tuic://")
            || lower.starts_with("wg://")
            || lower.starts_with("wireguard://")
        {
            match parse_single_uri(&profile.raw_uri) {
                Some(parsed) => {
                    let preserved_cdn_ip = if !profile.original_address.trim().is_empty()
                        && !profile.address.trim().is_empty()
                        && profile.address != profile.original_address
                    {
                        Some(profile.address.clone())
                    } else {
                        None
                    };
                    profile.singbox_outbound = parsed.singbox_outbound;
                    if let Some(ip) = preserved_cdn_ip {
                        if let Some(obj) = profile.singbox_outbound.as_object_mut() {
                            obj.insert("server".into(), json!(ip));
                        }
                    }
                    profile.sni = parsed.sni;
                    profile.insecure = parsed.insecure;
                    if profile.up_mbps.is_none() {
                        profile.up_mbps = parsed.up_mbps;
                    }
                    if profile.down_mbps.is_none() {
                        profile.down_mbps = parsed.down_mbps;
                    }
                    profile.requires_xray = parsed.requires_xray;
                }
                None => return false,
            }
        }
    }

    let Some(obj) = profile.singbox_outbound.as_object_mut() else {
        return false;
    };
    let kind = obj
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if matches!(kind.as_str(), "vless" | "vmess" | "tuic") {
        let uuid = obj.get("uuid").and_then(|u| u.as_str()).unwrap_or("");
        if !is_valid_uuid(uuid) {
            return false;
        }
    }
    if let Some(tr) = obj.get_mut("transport").and_then(|t| t.as_object_mut()) {
        if let Some(tr_type) = tr.get("type").and_then(|v| v.as_str()).map(|s| s.to_ascii_lowercase()) {
            if !matches!(
                tr_type.as_str(),
                "ws" | "grpc" | "httpupgrade" | "http" | "xhttp" | "splithttp"
            ) {
                return false;
            }
            if tr_type == "splithttp" {
                tr.insert("type".into(), json!("xhttp"));
            }
            if tr_type == "xhttp" || tr_type == "splithttp" {
                profile.requires_xray = true;
            }
        }
    }
    crate::config_builder::sanitize_singbox_outbound(obj, false);

    let proto_label = if !profile.protocol.trim().is_empty() {
        profile.protocol.trim().to_string()
    } else {
        match kind.as_str() {
            "vless" => "VLESS".to_string(),
            "vmess" => "VMESS".to_string(),
            "trojan" => "TROJAN".to_string(),
            "shadowsocks" => "SS".to_string(),
            "hysteria2" => "HY2".to_string(),
            "tuic" => "TUIC".to_string(),
            "wireguard" => "WIREGUARD".to_string(),
            _ => "PROXY".to_string(),
        }
    };
    let (cleaned_name, detected_country) =
        clean_name_and_country(Some(&profile.name), &proto_label, &profile.address);

    if profile.country_verified && !profile.country.trim().is_empty() && profile.country != "WW" {
        profile.name = sync_country_prefix_in_name(&cleaned_name, &profile.country);
    } else if detected_country != "WW" {
        profile.country = detected_country;
        profile.name = cleaned_name;
    } else if !profile.country.trim().is_empty() && profile.country != "WW" {
        profile.name = sync_country_prefix_in_name(&cleaned_name, &profile.country);
    } else {
        profile.country = "WW".to_string();
        profile.name = cleaned_name;
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_zero_port_and_bad_uuid_and_invalid_transport() {
        assert!(parse_single_uri("vless://not-a-uuid@1.2.3.4:443?security=tls#test").is_none());
        assert!(parse_single_uri(
            "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:0?security=tls#zero"
        )
        .is_none());
        assert!(parse_single_uri(
            "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=reality&pbk=abc&type=kcp#kcp"
        )
        .is_none());
    }

    #[test]
    fn parses_xhttp_with_extra_and_hy2_brutal_params() {
        let xhttp = parse_single_uri(
            "vless://11111111-1111-1111-1111-111111111111@edge.example.com:443?security=reality&pbk=pub123&type=xhttp&mode=packet-up&path=%2Fsplit&extra=%7B%22xmux%22%3A%7B%22maxConcurrency%22%3A%228-16%22%7D%7D#NL%20XHTTP"
        )
        .expect("valid vless xhttp");
        assert!(xhttp.requires_xray);
        assert_eq!(xhttp.singbox_outbound["transport"]["type"], "xhttp");
        assert_eq!(xhttp.singbox_outbound["transport"]["mode"], "packet-up");
        assert_eq!(xhttp.singbox_outbound["transport"]["path"], "/split");
        assert_eq!(xhttp.singbox_outbound["transport"]["extra"]["xmux"]["maxConcurrency"], "8-16");

        let vless = parse_single_uri(
            "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=reality&sni=example.com&pbk=pub123&sid=a1b2&flow=xtls-rprx-vision-udp443#DE%20Fast"
        ).expect("valid vless reality");
        assert_eq!(vless.protocol, "VLESS-REALITY");
        assert_eq!(vless.country, "DE");
        assert!(!vless.requires_xray);
        assert_eq!(
            vless.singbox_outbound.get("flow").and_then(|v| v.as_str()),
            Some("xtls-rprx-vision")
        );

        let hy2 = parse_single_uri(
            "hy2://secret@8.8.8.8:8443?sni=cdn.example.com&upmbps=120&downmbps=300&mport=20000-20500#FI%20Nordic"
        )
        .expect("valid hy2");
        assert_eq!(hy2.protocol, "HY2");
        assert_eq!(hy2.country, "FI");
        assert_eq!(hy2.up_mbps, Some(120));
        assert_eq!(hy2.down_mbps, Some(300));
        assert_eq!(hy2.singbox_outbound["up_mbps"], 120);
        assert_eq!(hy2.singbox_outbound["down_mbps"], 300);
        assert_eq!(hy2.singbox_outbound["server_ports"][0], "20000:20500");
    }

    #[test]
    fn shadowsocks_rejects_external_plugin_uris() {
        assert!(parse_single_uri(
            "ss://aes-256-gcm:pass@1.2.3.4:443/?plugin=v2ray-plugin%3Btls#PluginSS"
        )
        .is_none());
        assert!(parse_single_uri("ss://aes-256-gcm:pass@1.2.3.4:443#PlainSS").is_some());
    }

    #[test]
    fn clash_yaml_extracts_transports_and_rejects_bad_nodes() {
        let yaml = r#"
proxies:
  - name: BadZeroPort
    type: vless
    server: 1.2.3.4
    port: 0
    uuid: 11111111-1111-1111-1111-111111111111
  - name: BadEmptyReality
    type: vless
    server: 1.2.3.4
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    reality-opts:
      public-key: ""
  - name: GoodWsVless
    type: vless
    server: 9.8.7.6
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    network: ws
    ws-opts:
      path: /ws-edge
      headers:
        Host: cdn.example.com
  - name: GoodGrpcTrojan
    type: trojan
    server: 5.6.7.8
    port: 443
    password: pass
    network: grpc
    grpc-opts:
      grpc-service-name: tun-svc
"#;
        let nodes = parse_clash_yaml(yaml);
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].singbox_outbound["transport"]["type"], "ws");
        assert_eq!(nodes[0].singbox_outbound["transport"]["path"], "/ws-edge");
        assert_eq!(
            nodes[0].singbox_outbound["transport"]["headers"]["Host"],
            "cdn.example.com"
        );
        assert_eq!(nodes[1].singbox_outbound["transport"]["type"], "grpc");
        assert_eq!(
            nodes[1].singbox_outbound["transport"]["service_name"],
            "tun-svc"
        );
    }

    #[test]
    fn sanitize_legacy_cleans_name_idempotently_and_keeps_verified_country() {
        let parsed = parse_single_uri(
            "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=tls#t.me/spam%20DE%20Frankfurt"
        )
        .unwrap();
        let mut prof = into_server_profile(1, 1, parsed, Some(50));
        prof.name = "t.me/spamchannel Amsterdam Exit".into();
        prof.country = "NL".into();
        prof.country_verified = true;

        assert!(sanitize_profile_legacy(&mut prof));
        assert_eq!(prof.country, "NL");
        assert!(prof.name.starts_with("[NL] VLESS · Amsterdam Exit"));
        let once = prof.name.clone();
        assert!(sanitize_profile_legacy(&mut prof));
        assert_eq!(prof.name, once);
    }

    #[tokio::test]
    async fn pre_filter_tcp_candidates_keeps_hy2_and_tuic_without_tcp() {
        let hy2 = parse_single_uri("hy2://secret@8.8.4.4:1#DE%20HY2").unwrap();
        let tuic = parse_single_uri(
            "tuic://11111111-1111-1111-1111-111111111111:pass@8.8.8.8:1#FI%20TUIC",
        )
        .unwrap();
        let wg = parse_single_uri(
            "wg://8.8.4.2:51820?privatekey=priv123=&publickey=pub123=&address=10.0.0.2/32#NL%20WG",
        )
        .unwrap();
        let cancel = CancellationToken::new();
        let (kept, total) = pre_filter_tcp_candidates(vec![hy2, tuic, wg], false, 10, &cancel).await;
        assert_eq!(total, 3);
        assert_eq!(kept.len(), 3);
        assert!(kept.iter().any(|(n, _)| n.protocol == "HY2"));
        assert!(kept.iter().any(|(n, _)| n.protocol == "TUIC"));
        assert!(kept.iter().any(|(n, _)| n.protocol == "WIREGUARD"));
    }

    #[test]
    fn parses_wireguard_ini_and_uri_with_reserved_and_mtu() {
        let ini = r#"
# DE Cloudflare Edge
[Interface]
PrivateKey = cHJpdmF0ZWtleQ==
Address = 172.16.0.2/32, fd01::2/128
MTU = 1480

[Peer]
PublicKey = cHVibGlja2V5
PresharedKey = cHNrMTIz
Endpoint = 162.159.192.1:2408
Reserved = 12, 34, 56
"#;
        let nodes = parse_subscription_payload(ini);
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].protocol, "WIREGUARD");
        assert_eq!(nodes[0].singbox_outbound["type"], "wireguard");
        assert_eq!(nodes[0].singbox_outbound["server_port"], 2408);
        assert_eq!(nodes[0].singbox_outbound["mtu"], 1420);
        assert_eq!(nodes[0].singbox_outbound["reserved"], json!([12, 34, 56]));
        assert_eq!(
            nodes[0].singbox_outbound["local_address"],
            json!(["172.16.0.2/32", "fd01::2/128"])
        );

        let wg_uri = parse_single_uri(
            "wg://privKeyVal@9.9.9.9:51820?publickey=pubKeyVal&address=10.10.0.2/32&mtu=1380&reserved=AQID#FI%20WG"
        ).expect("valid wg uri");
        assert_eq!(wg_uri.protocol, "WIREGUARD");
        assert_eq!(wg_uri.country, "FI");
        assert_eq!(wg_uri.singbox_outbound["mtu"], 1380);
        assert_eq!(wg_uri.singbox_outbound["reserved"], json!([1, 2, 3]));
    }

    #[test]
    fn sanitizes_emoji_and_cyrillic_prefixed_legacy_profiles_without_panicking() {
        for raw_name in [
            "🇩🇪 Germany Fast",
            "🚀 Turbo Node",
            "🇷🇺 Москва-1",
            "[DE] 🇩🇪 Frankfurt",
            "⚡ Fast",
        ] {
            let mut prof = into_server_profile(
                1,
                1,
                parse_single_uri("vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=tls#Test").unwrap(),
                Some(42),
            );
            prof.name = raw_name.to_string();
            assert!(sanitize_profile_legacy(&mut prof));
            assert!(!prof.name.is_empty());
        }
    }
}
