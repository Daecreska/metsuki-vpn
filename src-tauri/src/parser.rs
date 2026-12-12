use crate::country::{country_tier_score, detect_country_from_label, BLOCKED_AI_COUNTRIES};
use crate::types::{AiStatus, ServerProfile};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::Utc;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use url::Url;

const MAX_NODES_PER_IMPORT: usize = 4000;
const SMART_FILTER_KEEP: usize = 120;
const SMART_FILTER_PROBE_POOL: usize = 320;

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

fn clean_name(raw: Option<&str>, proto: &str, host: &str, port: u16) -> String {
    let candidate = raw
        .map(percent_decode)
        .unwrap_or_default()
        .replace(['\r', '\n', '\t'], " ");
    let trimmed = candidate.trim();
    if trimmed.is_empty() {
        format!("{proto} {host}:{port}")
    } else {
        trimmed.chars().take(96).collect()
    }
}

fn build_transport(
    net_type: &str,
    path: &str,
    host: &str,
    service_name: &str,
) -> Option<Value> {
    match net_type.to_ascii_lowercase().as_str() {
        "ws" | "websocket" => {
            let mut obj = Map::new();
            obj.insert("type".into(), json!("ws"));
            if !path.is_empty() {
                obj.insert("path".into(), json!(path));
            }
            if !host.is_empty() {
                obj.insert("headers".into(), json!({ "Host": host }));
            }
            Some(Value::Object(obj))
        }
        "grpc" => {
            let mut obj = Map::new();
            obj.insert("type".into(), json!("grpc"));
            if !service_name.is_empty() {
                obj.insert("service_name".into(), json!(service_name));
            } else if !path.is_empty() {
                obj.insert("service_name".into(), json!(path.trim_start_matches('/')));
            }
            Some(Value::Object(obj))
        }
        "httpupgrade" | "xhttp" => {
            let mut obj = Map::new();
            obj.insert("type".into(), json!("httpupgrade"));
            if !path.is_empty() {
                obj.insert("path".into(), json!(path));
            }
            if !host.is_empty() {
                obj.insert("host".into(), json!(host));
            }
            Some(Value::Object(obj))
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
            Some(Value::Object(obj))
        }
        _ => None,
    }
}

fn parse_vless(uri: &str) -> Option<ParsedNode> {
    let url = Url::parse(uri).ok()?;
    let uuid = percent_decode(url.username());
    let host = url.host_str()?.trim_matches(|c| c == '[' || c == ']').to_string();
    let port = url.port().unwrap_or(443);
    if uuid.is_empty() || host.is_empty() || is_blocked_host(&host) {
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
    let path = q.get("path").map(|s| percent_decode(s)).unwrap_or_default();
    let ws_host = q.get("host").map(|s| percent_decode(s)).unwrap_or_default();
    let svc_name = q.get("servicename").map(|s| percent_decode(s)).unwrap_or_default();

    if security == "reality" && pbk.is_empty() {
        return None;
    }

    let transport = build_transport(&net_type, &path, &ws_host, &svc_name);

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
    let name = clean_name(url.fragment(), proto_label, &host, port);
    let country = detect_country_from_label(&name, &host);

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
    })
}

fn parse_vmess(uri: &str) -> Option<ParsedNode> {
    let encoded = uri.strip_prefix("vmess://")?.trim();
    let decoded = decode_base64_loose(encoded)?;
    let v: Value = serde_json::from_str(&decoded).ok()?;

    let host = v.get("add").and_then(|x| x.as_str())?.trim().to_string();
    let port: u16 = match v.get("port") {
        Some(Value::Number(n)) => n.as_u64()? as u16,
        Some(Value::String(s)) => s.trim().parse().ok()?,
        _ => return None,
    };
    let uuid = v.get("id").and_then(|x| x.as_str())?.trim().to_string();
    if host.is_empty() || uuid.is_empty() || is_blocked_host(&host) {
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
    let fp = v.get("fp").and_then(|x| x.as_str()).unwrap_or("chrome").to_string();
    let ps = v.get("ps").and_then(|x| x.as_str());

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

    if let Some(tr) = build_transport(&net_type, &path, &ws_host, "") {
        out.insert("transport".into(), tr);
    }

    let name = clean_name(ps, "VMESS", &host, port);
    let country = detect_country_from_label(&name, &host);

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
    })
}

fn parse_trojan(uri: &str) -> Option<ParsedNode> {
    let url = Url::parse(uri).ok()?;
    let password = percent_decode(url.username());
    let host = url.host_str()?.trim_matches(|c| c == '[' || c == ']').to_string();
    let port = url.port().unwrap_or(443);
    if password.is_empty() || host.is_empty() || is_blocked_host(&host) {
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

    if let Some(tr) = build_transport(&net_type, &path, &ws_host, &svc_name) {
        out.insert("transport".into(), tr);
    }

    let name = clean_name(url.fragment(), "TROJAN", &host, port);
    let country = detect_country_from_label(&name, &host);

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
    let main_no_query = main_part.split('?').next().unwrap_or(main_part);

    let (method, password, host, port) = if let Some((user_info, host_port)) = main_no_query.rsplit_once('@') {
        let decoded_auth = if user_info.contains(':') {
            percent_decode(user_info)
        } else {
            decode_base64_loose(user_info)?
        };
        let (m, p) = decoded_auth.split_once(':')?;
        let parsed_hp = Url::parse(&format!("http://{host_port}")).ok()?;
        let h = parsed_hp.host_str()?.trim_matches(|c| c == '[' || c == ']').to_string();
        let pt = parsed_hp.port()?;
        (m.trim().to_string(), p.to_string(), h, pt)
    } else {
        let decoded = decode_base64_loose(main_no_query)?;
        let (auth, host_port) = decoded.rsplit_once('@')?;
        let (m, p) = auth.split_once(':')?;
        let parsed_hp = Url::parse(&format!("http://{host_port}")).ok()?;
        let h = parsed_hp.host_str()?.trim_matches(|c| c == '[' || c == ']').to_string();
        let pt = parsed_hp.port()?;
        (m.trim().to_string(), p.to_string(), h, pt)
    };

    let method = if method.eq_ignore_ascii_case("chacha20-poly1305") {
        "chacha20-ietf-poly1305".to_string()
    } else {
        method
    };

    if host.is_empty() || is_blocked_host(&host) || !supported_ss_method(&method) {
        return None;
    }

    let out = json!({
        "type": "shadowsocks",
        "server": host,
        "server_port": port,
        "method": method,
        "password": password
    });

    let name = clean_name(fragment, "SS", &host, port);
    let country = detect_country_from_label(&name, &host);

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
    })
}

fn parse_hysteria2(uri: &str) -> Option<ParsedNode> {
    let normalized = if let Some(rest) = uri.strip_prefix("hy2://") {
        format!("hysteria2://{rest}")
    } else {
        uri.to_string()
    };
    let url = Url::parse(&normalized).ok()?;
    let host = url.host_str()?.trim_matches(|c| c == '[' || c == ']').to_string();
    let port = url.port().unwrap_or(443);
    if host.is_empty() || is_blocked_host(&host) {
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
    out.insert("password".into(), json!(password));
    out.insert("tls".into(), Value::Object(tls));
    if obfs.eq_ignore_ascii_case("salamander") && !obfs_pass.is_empty() {
        out.insert(
            "obfs".into(),
            json!({ "type": "salamander", "password": obfs_pass }),
        );
    }

    let name = clean_name(url.fragment(), "HY2", &host, port);
    let country = detect_country_from_label(&name, &host);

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
    })
}

fn parse_tuic(uri: &str) -> Option<ParsedNode> {
    let url = Url::parse(uri).ok()?;
    let uuid = percent_decode(url.username());
    let password = url.password().map(percent_decode).unwrap_or_default();
    let host = url.host_str()?.trim_matches(|c| c == '[' || c == ']').to_string();
    let port = url.port().unwrap_or(443);
    if uuid.is_empty() || host.is_empty() || is_blocked_host(&host) {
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

    let name = clean_name(url.fragment(), "TUIC", &host, port);
    let country = detect_country_from_label(&name, &host);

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
    })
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
            _ => continue,
        };
        let Some(server) = obj.get("server").and_then(|s| s.as_str()) else { continue };
        let Some(port) = obj.get("server_port").and_then(|p| p.as_u64()).map(|p| p as u16) else { continue };
        if is_blocked_host(server) {
            continue;
        }
        let tag = obj.get("tag").and_then(|t| t.as_str());
        let name = clean_name(tag, proto, server, port);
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
        let mut cleaned = obj.clone();
        cleaned.remove("tag");
        let country = detect_country_from_label(&name, server);
        nodes.push(ParsedNode {
            name,
            protocol: proto.to_string(),
            address: server.to_string(),
            port,
            raw_uri: String::new(),
            singbox_outbound: Value::Object(cleaned),
            sni,
            insecure,
            dedup_key: format!("{kind}|{server}|{port}|{}", tag.unwrap_or("")),
            country,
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
        if is_blocked_host(&server) {
            continue;
        }
        let raw_name = get_str("name");
        let sni = get_str("servername")
            .or_else(|| get_str("sni"))
            .unwrap_or_else(|| server.clone());
        let insecure = get_bool("skip-cert-verify");

        let (proto, out, auth_key) = match kind.as_str() {
            "vless" => {
                let Some(uuid) = get_str("uuid") else { continue };
                let mut o = Map::new();
                o.insert("type".into(), json!("vless"));
                o.insert("server".into(), json!(server));
                o.insert("server_port".into(), json!(port));
                o.insert("uuid".into(), json!(uuid));
                if let Some(flow) = get_str("flow") {
                    if !flow.is_empty() {
                        o.insert("flow".into(), json!(flow));
                    }
                }
                if get_bool("tls") {
                    let mut tls = Map::new();
                    tls.insert("enabled".into(), json!(true));
                    tls.insert("server_name".into(), json!(sni));
                    if insecure {
                        tls.insert("insecure".into(), json!(true));
                    }
                    if let Some(ro) = map.get(serde_yaml::Value::String("reality-opts".into())).and_then(|v| v.as_mapping()) {
                        let pbk = ro.get(serde_yaml::Value::String("public-key".into())).and_then(|v| v.as_str()).unwrap_or("");
                        let sid = ro.get(serde_yaml::Value::String("short-id".into())).and_then(|v| v.as_str()).unwrap_or("");
                        if !pbk.is_empty() {
                            tls.insert("reality".into(), json!({ "enabled": true, "public_key": pbk, "short_id": sid }));
                            tls.insert("utls".into(), json!({ "enabled": true, "fingerprint": get_str("client-fingerprint").unwrap_or_else(|| "chrome".into()) }));
                        }
                    }
                    o.insert("tls".into(), Value::Object(tls));
                }
                ("VLESS", Value::Object(o), uuid)
            }
            "trojan" => {
                let Some(password) = get_str("password") else { continue };
                let o = json!({
                    "type": "trojan",
                    "server": server,
                    "server_port": port,
                    "password": password,
                    "tls": { "enabled": true, "server_name": sni, "insecure": insecure }
                });
                ("TROJAN", o, password)
            }
            "ss" => {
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
                let o = json!({
                    "type": "hysteria2",
                    "server": server,
                    "server_port": port,
                    "password": password,
                    "tls": { "enabled": true, "server_name": sni, "insecure": insecure }
                });
                ("HY2", o, password)
            }
            "vmess" => {
                let Some(uuid) = get_str("uuid") else { continue };
                let mut o = Map::new();
                o.insert("type".into(), json!("vmess"));
                o.insert("server".into(), json!(server));
                o.insert("server_port".into(), json!(port));
                o.insert("uuid".into(), json!(uuid));
                o.insert("security".into(), json!(get_str("cipher").unwrap_or_else(|| "auto".into())));
                if get_bool("tls") {
                    o.insert("tls".into(), json!({ "enabled": true, "server_name": sni, "insecure": insecure }));
                }
                ("VMESS", Value::Object(o), uuid)
            }
            _ => continue,
        };

        let name = clean_name(raw_name.as_deref(), proto, &server, port);
        let country = detect_country_from_label(&name, &server);
        nodes.push(ParsedNode {
            name,
            protocol: proto.to_string(),
            address: server.clone(),
            port,
            raw_uri: String::new(),
            singbox_outbound: out,
            sni,
            insecure,
            dedup_key: format!("{kind}|{server}|{port}|{auth_key}"),
            country,
        });
    }
    nodes
}

pub fn parse_subscription_payload(raw_text: &str) -> Vec<ParsedNode> {
    let trimmed = raw_text.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    let mut parsed = Vec::new();

    if trimmed.starts_with('{') {
        parsed = parse_singbox_json_outbounds(trimmed);
    }

    if parsed.is_empty() && trimmed.contains("proxies:") {
        parsed = parse_clash_yaml(trimmed);
    }

    if parsed.is_empty() {
        let mut text_to_scan = trimmed.to_string();
        let has_scheme = text_to_scan.contains("://");
        if !has_scheme {
            if let Some(decoded) = decode_base64_loose(&text_to_scan) {
                if decoded.contains("://") {
                    text_to_scan = decoded;
                } else if decoded.contains("proxies:") {
                    parsed = parse_clash_yaml(&decoded);
                } else if decoded.trim_start().starts_with('{') {
                    parsed = parse_singbox_json_outbounds(&decoded);
                }
            }
        }
        if parsed.is_empty() {
            for line in text_to_scan.lines() {
                let candidate = line.trim();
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
        .filter(|n| seen.insert(n.dedup_key.clone()))
        .collect()
}

fn node_priority_score(n: &ParsedNode) -> i32 {
    let mut score = country_tier_score(&n.country);
    match n.protocol.as_str() {
        "VLESS-REALITY" => score += 36,
        "VLESS" => score += 26,
        "HY2" => score += 24,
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

/// Filters & TCP-pre-probes parsed nodes in parallel using Tokio so dead/blocked relays never bloat the client.
pub async fn smart_filter_nodes(
    nodes: Vec<ParsedNode>,
    smart_filter: bool,
    strict_tls: bool,
) -> (Vec<(ParsedNode, Option<i64>)>, usize) {
    let total_raw = nodes.len();
    let mut candidates: Vec<ParsedNode> = nodes
        .into_iter()
        .filter(|n| {
            if strict_tls && n.insecure {
                return false;
            }
            if smart_filter && BLOCKED_AI_COUNTRIES.contains(n.country.as_str()) {
                return false;
            }
            true
        })
        .collect();

    if !smart_filter || candidates.len() <= 24 {
        return (candidates.into_iter().map(|n| (n, None)).collect(), total_raw);
    }

    candidates.sort_by(|a, b| node_priority_score(b).cmp(&node_priority_score(a)));
    candidates.truncate(SMART_FILTER_PROBE_POOL);

    let sem = Arc::new(Semaphore::new(48));
    let mut handles = Vec::with_capacity(candidates.len());

    for node in candidates {
        let permit_sem = Arc::clone(&sem);
        handles.push(tokio::spawn(async move {
            let _permit = permit_sem.acquire_owned().await.ok()?;
            // UDP-only protocols (HY2/TUIC) cannot be TCP-probed reliably; pass them through with priority score
            if matches!(node.protocol.as_str(), "HY2" | "TUIC") {
                return Some((node, None, 180i64));
            }
            let target = format!("{}:{}", node.address, node.port);
            let started = Instant::now();
            match timeout(Duration::from_millis(1400), TcpStream::connect(&target)).await {
                Ok(Ok(_stream)) => {
                    let ms = started.elapsed().as_millis().max(1) as i64;
                    Some((node, Some(ms), ms))
                }
                _ => None,
            }
        }));
    }

    let mut alive = Vec::new();
    for h in handles {
        if let Ok(Some(item)) = h.await {
            alive.push(item);
        }
    }

    alive.sort_by(|a, b| {
        let sa = node_priority_score(&a.0) * 5 - a.2 as i32;
        let sb = node_priority_score(&b.0) * 5 - b.2 as i32;
        sb.cmp(&sa)
    });
    alive.truncate(SMART_FILTER_KEEP);

    let kept = alive.into_iter().map(|(n, ms, _)| (n, ms)).collect();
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
        latency: tcp_hint_ms,
        download_bps: 0,
        upload_bps: 0,
        ip_out: String::new(),
        asn: String::new(),
        ai_status: AiStatus::Unknown,
        ai_trust_score: None,
        ai_checked_at: None,
        quarantined: false,
        added_at: Utc::now().timestamp_millis(),
    }
}
