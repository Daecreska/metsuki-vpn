use crate::country::{country_tier_score, detect_country_from_label, BLOCKED_AI_COUNTRIES};
use crate::types::{CuratedResult, ProxyMeta, SMART_IMPORT_LIMIT, TCP_FAST_MS};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use fancy_regex::Regex;
use once_cell::sync::Lazy;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::{lookup_host, TcpStream};
use tokio::sync::{Mutex, Notify, Semaphore};
use url::Url;

static SHARE_PROTO_LINE_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)^(?:vless|vmess|trojan|ss|hy2|hysteria2|tuic)://").unwrap());
static SHARE_PROTO_ANY_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)(?:vless|vmess|trojan|ss|hy2|hysteria2|tuic)://").unwrap());
static CLASH_SINGBOX_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?m)^\s*(?:proxies:|outbounds:|mixed-port:|port:)").unwrap());
static PROTO_PREFIX_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)^(vless|vmess|trojan|ss|hy2|hysteria2|tuic)://").unwrap());
static NON_CANONICAL_IP_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)^(?:0x[0-9a-f]+|0[0-7]+|\d+)(?:\.(?:0x[0-9a-f]+|0[0-7]+|\d+)){0,3}$").unwrap()
});
static FALLBACK_URI_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)^[a-z0-9]+://[^@]*@(\[[^\]]+\]|[^:/?#]+):(\d+)").unwrap());
static DIGITS_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\d+").unwrap());

pub fn decode_base64_safe(input: &str) -> String {
    let mut clean: String = input
        .trim()
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    if clean.is_empty() {
        return String::new();
    }
    match clean.len() % 4 {
        2 => clean.push_str("=="),
        3 => clean.push('='),
        1 => return String::new(),
        _ => {}
    }
    match STANDARD.decode(clean.as_bytes()) {
        Ok(bytes) => String::from_utf8(bytes).unwrap_or_default(),
        Err(_) => String::new(),
    }
}

pub fn is_private_or_invalid_ipv4_octets(a: u8, b: u8, c: u8, _d: u8) -> bool {
    if a == 0 || a == 10 || a == 127 {
        return true;
    }
    if a == 100 && (64..=127).contains(&b) {
        return true;
    }
    if a == 169 && b == 254 {
        return true;
    }
    if a == 172 && (16..=31).contains(&b) {
        return true;
    }
    if a == 192 && b == 168 {
        return true;
    }
    if a == 192 && b == 0 {
        return true;
    }
    if a == 192 && b == 88 && c == 99 {
        return true;
    }
    if a == 198 && (b == 18 || b == 19) {
        return true;
    }
    if a == 198 && b == 51 && c == 100 {
        return true;
    }
    if a == 203 && b == 0 && c == 113 {
        return true;
    }
    if a >= 224 {
        return true;
    }
    false
}

pub fn is_private_or_invalid_ipv6_segments(g: [u16; 8]) -> bool {
    // ::ffff:0:0/96 (IPv4-mapped)
    if g[0] == 0 && g[1] == 0 && g[2] == 0 && g[3] == 0 && g[4] == 0 && g[5] == 0xffff {
        return is_private_or_invalid_ipv4_octets(
            (g[6] >> 8) as u8,
            (g[6] & 0xff) as u8,
            (g[7] >> 8) as u8,
            (g[7] & 0xff) as u8,
        );
    }
    // ::ffff:0:0:0/96 (IPv4-translated)
    if g[0] == 0 && g[1] == 0 && g[2] == 0 && g[3] == 0 && g[4] == 0xffff && g[5] == 0 {
        return is_private_or_invalid_ipv4_octets(
            (g[6] >> 8) as u8,
            (g[6] & 0xff) as u8,
            (g[7] >> 8) as u8,
            (g[7] & 0xff) as u8,
        );
    }
    // ::/96 (IPv4-compatible, :: and ::1)
    if g[0] == 0 && g[1] == 0 && g[2] == 0 && g[3] == 0 && g[4] == 0 && g[5] == 0 {
        if g[6] == 0 && g[7] <= 1 {
            return true;
        }
        return is_private_or_invalid_ipv4_octets(
            (g[6] >> 8) as u8,
            (g[6] & 0xff) as u8,
            (g[7] >> 8) as u8,
            (g[7] & 0xff) as u8,
        );
    }
    // Allow only Global Unicast 2000::/3
    if (g[0] & 0xe000) != 0x2000 {
        return true;
    }
    // Block Teredo 2001::/32, Benchmarking 2001:2::/48, Documentation 2001:db8::/32
    if g[0] == 0x2001 && (g[1] == 0x0000 || g[1] == 0x0db8 || (g[1] == 0x0002 && g[2] == 0x0000)) {
        return true;
    }
    // 6to4 2002::/16 — check embedded IPv4
    if g[0] == 0x2002 {
        return is_private_or_invalid_ipv4_octets(
            (g[1] >> 8) as u8,
            (g[1] & 0xff) as u8,
            (g[2] >> 8) as u8,
            (g[2] & 0xff) as u8,
        );
    }
    false
}

pub fn is_private_or_invalid_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            is_private_or_invalid_ipv4_octets(a, b, c, d)
        }
        IpAddr::V6(v6) => is_private_or_invalid_ipv6_segments(v6.segments()),
    }
}

pub fn is_private_or_invalid_host(host: &str) -> bool {
    let h = host
        .trim()
        .to_ascii_lowercase()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_string();

    if h.is_empty()
        || h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".internal")
        || h.contains('%')
    {
        return true;
    }

    if let Ok(v4) = h.parse::<Ipv4Addr>() {
        let [a, b, c, d] = v4.octets();
        return is_private_or_invalid_ipv4_octets(a, b, c, d);
    }

    if h.contains(':') {
        return match h.parse::<Ipv6Addr>() {
            Ok(v6) => is_private_or_invalid_ipv6_segments(v6.segments()),
            Err(_) => true,
        };
    }

    if NON_CANONICAL_IP_RE.is_match(&h).unwrap_or(false) {
        return true;
    }

    false
}

/// Returns `None` if body is a Clash/sing-box YAML/JSON config that should be passed raw to Throne,
/// or `Some(lines)` for share links (plain or Base64-encoded).
pub fn extract_share_link_lines_from_body(body_text: &str) -> Option<Vec<String>> {
    let trimmed = body_text.trim();
    if trimmed.is_empty() {
        return Some(Vec::new());
    }
    if CLASH_SINGBOX_RE.is_match(trimmed).unwrap_or(false) {
        return None;
    }

    let text: std::borrow::Cow<'_, str> = if !SHARE_PROTO_ANY_RE.is_match(trimmed).unwrap_or(false)
    {
        let decoded = decode_base64_safe(trimmed);
        if !decoded.is_empty() && SHARE_PROTO_ANY_RE.is_match(&decoded).unwrap_or(false) {
            std::borrow::Cow::Owned(decoded)
        } else {
            std::borrow::Cow::Borrowed(trimmed)
        }
    } else {
        std::borrow::Cow::Borrowed(trimmed)
    };

    let lines = text
        .lines()
        .map(|l| l.trim())
        .filter(|l| SHARE_PROTO_LINE_RE.is_match(l).unwrap_or(false))
        .map(|l| l.to_string())
        .collect();
    Some(lines)
}

fn percent_decode_lossy(input: &str) -> String {
    url::form_urlencoded::parse(input.as_bytes())
        .map(|(k, v)| {
            if v.is_empty() {
                k.into_owned()
            } else {
                format!("{k}={v}")
            }
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn decode_fragment(raw: &str) -> String {
    // Decode %XX sequences safely without turning '+' into space like form_urlencoded does
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| raw.to_string())
}

fn is_true_flag(val: Option<&Value>) -> bool {
    match val {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_i64() == Some(1) || n.as_f64() == Some(1.0),
        Some(Value::String(s)) => {
            let t = s.trim();
            t == "1" || t.eq_ignore_ascii_case("true")
        }
        _ => false,
    }
}

pub fn extract_proxy_meta(raw_line: &str, strict_tls: bool) -> Option<ProxyMeta> {
    let line = raw_line.trim().replace("&amp;", "&");
    if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
        return None;
    }

    let proto_caps = PROTO_PREFIX_RE.captures(&line).ok()??;
    let proto = proto_caps.get(1)?.as_str().to_ascii_lowercase();

    let mut host = String::new();
    let mut port: u16 = 0;
    let mut name = String::new();
    let mut security = String::new();
    let mut sni = String::new();
    let mut path_val = String::new();
    let mut allow_insecure = false;

    if proto == "vmess" {
        let body_and_hash = &line["vmess://".len()..];
        let (raw_b64, frag) = match body_and_hash.find('#') {
            Some(idx) => (&body_and_hash[..idx], Some(&body_and_hash[idx + 1..])),
            None => (body_and_hash, None),
        };
        if let Some(f) = frag {
            name = decode_fragment(f);
        }

        if raw_b64.contains('@') {
            let u = Url::parse(&line).ok()?;
            host = u
                .host_str()
                .unwrap_or("")
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_string();
            port = u.port().unwrap_or(0);
            if name.is_empty() {
                if let Some(f) = u.fragment() {
                    name = decode_fragment(f);
                }
            }
            let params: HashMap<String, String> = u
                .query_pairs()
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
            security = params
                .get("security")
                .or_else(|| params.get("tls"))
                .cloned()
                .unwrap_or_default()
                .to_ascii_lowercase();
            sni = params
                .get("sni")
                .or_else(|| params.get("host"))
                .cloned()
                .unwrap_or_default()
                .to_ascii_lowercase();
            path_val = params.get("path").cloned().unwrap_or_default();
            let insec = params
                .get("allowInsecure")
                .or_else(|| params.get("insecure"))
                .map(|s| s.as_str())
                .unwrap_or("");
            allow_insecure = insec == "1" || insec.eq_ignore_ascii_case("true");
        } else {
            let decoded = decode_base64_safe(raw_b64);
            if decoded.is_empty() {
                return None;
            }
            let cfg: Value = serde_json::from_str(&decoded).ok()?;
            host = cfg
                .get("add")
                .or_else(|| cfg.get("host_ip"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_string();
            port = match cfg.get("port") {
                Some(Value::Number(n)) => n.as_u64().and_then(|p| u16::try_from(p).ok()).unwrap_or(0),
                Some(Value::String(s)) => s.trim().parse::<u16>().unwrap_or(0),
                _ => 0,
            };
            if let Some(ps) = cfg.get("ps").and_then(|v| v.as_str()) {
                if !ps.is_empty() {
                    name = ps.to_string();
                }
            }
            security = cfg
                .get("tls")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            sni = cfg
                .get("sni")
                .or_else(|| cfg.get("host"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            path_val = cfg
                .get("path")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            allow_insecure = is_true_flag(cfg.get("allowInsecure")) || is_true_flag(cfg.get("insecure"));
        }
    } else if proto == "ss" {
        let rest = &line["ss://".len()..];
        let (no_hash, frag) = match rest.find('#') {
            Some(idx) => (&rest[..idx], Some(&rest[idx + 1..])),
            None => (rest, None),
        };
        if let Some(f) = frag {
            name = decode_fragment(f);
        }
        let main_part = match no_hash.find('?') {
            Some(idx) => &no_hash[..idx],
            None => no_hash,
        };
        let mut host_port = if let Some(at_idx) = main_part.rfind('@') {
            main_part[at_idx + 1..].to_string()
        } else {
            let decoded = decode_base64_safe(main_part);
            if let Some(at_idx) = decoded.rfind('@') {
                decoded[at_idx + 1..].to_string()
            } else {
                String::new()
            }
        };
        host_port = host_port.trim_end_matches('/').to_string();
        if host_port.starts_with('[') {
            if let Some(close_idx) = host_port.find(']') {
                host = host_port[1..close_idx].to_string();
                let after = &host_port[close_idx + 1..];
                if let Some(p_str) = after.strip_prefix(':') {
                    port = p_str.parse::<u16>().unwrap_or(0);
                }
            }
        } else if let Some(colon_idx) = host_port.rfind(':') {
            host = host_port[..colon_idx].to_string();
            port = host_port[colon_idx + 1..].parse::<u16>().unwrap_or(0);
        }
    } else if let Ok(u) = Url::parse(&line) {
        host = u
            .host_str()
            .unwrap_or("")
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        port = u.port().unwrap_or(0);
        let params: HashMap<String, String> = u
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        if port == 0 && (proto == "hy2" || proto == "hysteria2") {
            let mport = params.get("mport").map(|s| s.as_str()).unwrap_or("");
            if let Ok(Some(m)) = DIGITS_RE.find(mport) {
                port = m.as_str().parse::<u16>().unwrap_or(443);
            } else {
                port = 443;
            }
        }
        if let Some(f) = u.fragment() {
            name = decode_fragment(f);
        }
        security = params
            .get("security")
            .cloned()
            .unwrap_or_default()
            .to_ascii_lowercase();
        sni = params
            .get("sni")
            .or_else(|| params.get("peer"))
            .or_else(|| params.get("host"))
            .cloned()
            .unwrap_or_default()
            .to_ascii_lowercase();
        path_val = params
            .get("path")
            .or_else(|| params.get("serviceName"))
            .cloned()
            .unwrap_or_default();
        let insec = params
            .get("allowInsecure")
            .or_else(|| params.get("insecure"))
            .map(|s| s.as_str())
            .unwrap_or("");
        allow_insecure = insec == "1" || insec.eq_ignore_ascii_case("true");
    } else {
        let (no_hash, frag) = match line.find('#') {
            Some(idx) => (&line[..idx], Some(&line[idx + 1..])),
            None => (line.as_str(), None),
        };
        if let Some(f) = frag {
            name = f.to_string();
        }
        let caps = FALLBACK_URI_RE.captures(no_hash).ok()??;
        host = caps
            .get(1)?
            .as_str()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        port = caps.get(2)?.as_str().parse::<u16>().unwrap_or(0);
    }

    let _ = percent_decode_lossy; // keep module clean without unused helpers if optimized

    if host.is_empty() || port < 1 {
        return None;
    }
    if is_private_or_invalid_host(&host) {
        return None;
    }

    let host_lower = host.to_ascii_lowercase();
    if host_lower.ends_with(".ru")
        || host_lower.ends_with(".by")
        || host_lower.ends_with(".cn")
        || host_lower.ends_with(".ir")
        || host_lower.ends_with(".kp")
    {
        return None;
    }

    let country = detect_country_from_label(&name, &host);
    if BLOCKED_AI_COUNTRIES.contains(country.as_str()) {
        return None;
    }

    let is_udp = matches!(proto.as_str(), "hy2" | "hysteria2" | "tuic");
    if allow_insecure && (strict_tls || !is_udp) {
        return None;
    }

    let mut score: i32 = match proto.as_str() {
        "vless" => {
            if security == "reality" {
                55
            } else if security == "tls" {
                38
            } else {
                12
            }
        }
        "hy2" | "hysteria2" => 36,
        "tuic" => 34,
        "trojan" => 28,
        "vmess" => {
            if security == "tls" {
                20
            } else {
                8
            }
        }
        "ss" => 2,
        _ => 0,
    };

    if allow_insecure {
        score -= 22;
    }

    score += country_tier_score(&country);

    if matches!(port, 443 | 8443 | 2053 | 2083 | 2087 | 2096) {
        score += 6;
    }

    let dedup_key = format!("{proto}|{host_lower}|{port}|{sni}|{path_val}");
    let display_name = if name.is_empty() {
        format!("{host}:{port}")
    } else {
        name
    };

    Some(ProxyMeta {
        line,
        proto,
        host,
        port,
        is_udp,
        country,
        name: display_name,
        score,
        dedup_key,
    })
}

#[derive(Debug, Clone, Default)]
struct ResolvedIps {
    ipv4: Option<IpAddr>,
    ipv6: Option<IpAddr>,
}

async fn resolve_host_ips(host: &str, timeout_ms: u64) -> ResolvedIps {
    let clean = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    if clean.is_empty() {
        return ResolvedIps::default();
    }

    if let Ok(ip) = clean.parse::<IpAddr>() {
        if is_private_or_invalid_ip(ip) {
            return ResolvedIps::default();
        }
        return match ip {
            IpAddr::V4(_) => ResolvedIps {
                ipv4: Some(ip),
                ipv6: None,
            },
            IpAddr::V6(_) => ResolvedIps {
                ipv4: None,
                ipv6: Some(ip),
            },
        };
    }

    let res = tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        lookup_host((clean.as_str(), 443u16)),
    )
    .await;

    let mut out = ResolvedIps::default();
    if let Ok(Ok(addrs)) = res {
        for sa in addrs {
            let ip = sa.ip();
            if is_private_or_invalid_ip(ip) {
                continue;
            }
            match ip {
                IpAddr::V4(_) if out.ipv4.is_none() => out.ipv4 = Some(ip),
                IpAddr::V6(_) if out.ipv6.is_none() => out.ipv6 = Some(ip),
                _ => {}
            }
            if out.ipv4.is_some() && out.ipv6.is_some() {
                break;
            }
        }
    }
    out
}

enum CacheEntry {
    InFlight(Arc<Notify>),
    Done(ResolvedIps),
}

async fn get_cached_ips(
    cache: &Arc<Mutex<HashMap<String, CacheEntry>>>,
    host: &str,
    timeout_ms: u64,
) -> ResolvedIps {
    let key = host.to_ascii_lowercase();
    let notify = {
        let mut guard = cache.lock().await;
        match guard.get(&key) {
            Some(CacheEntry::Done(ips)) => return ips.clone(),
            Some(CacheEntry::InFlight(n)) => Some(n.clone()),
            None => {
                let n = Arc::new(Notify::new());
                guard.insert(key.clone(), CacheEntry::InFlight(n));
                None
            }
        }
    };

    if let Some(n) = notify {
        n.notified().await;
        let guard = cache.lock().await;
        return match guard.get(&key) {
            Some(CacheEntry::Done(ips)) => ips.clone(),
            _ => ResolvedIps::default(),
        };
    }

    let resolved = resolve_host_ips(host, timeout_ms).await;
    let notify_to_wake = {
        let mut guard = cache.lock().await;
        let prev = guard.insert(key, CacheEntry::Done(resolved.clone()));
        match prev {
            Some(CacheEntry::InFlight(n)) => Some(n),
            _ => None,
        }
    };
    if let Some(n) = notify_to_wake {
        n.notify_waiters();
    }
    resolved
}

async fn probe_tcp_once(ip: IpAddr, port: u16, timeout_ms: u64) -> i64 {
    let started = Instant::now();
    let addr = SocketAddr::new(ip, port);
    match tokio::time::timeout(Duration::from_millis(timeout_ms), TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => {
            drop(stream);
            started.elapsed().as_millis().max(1) as i64
        }
        _ => -1,
    }
}

pub async fn curate_links_list(
    raw_lines: &[String],
    max_keep: usize,
    strict_tls: bool,
    tun_active: bool,
) -> CuratedResult {
    let max_keep = if max_keep == 0 { SMART_IMPORT_LIMIT } else { max_keep };
    let mut seen = HashSet::new();
    let mut parsed = Vec::new();

    for raw in raw_lines {
        if let Some(meta) = extract_proxy_meta(raw, strict_tls) {
            if seen.insert(meta.dedup_key.clone()) {
                parsed.push(meta);
            }
        }
    }

    if parsed.is_empty() {
        return CuratedResult {
            lines: Vec::new(),
            total_raw: raw_lines.len(),
            parsed_count: 0,
            alive_tcp_count: 0,
        };
    }

    parsed.sort_by(|a, b| b.score.cmp(&a.score));

    let max_probe_tcp = if tun_active { 350 } else { 1200 };
    let mut tcp_candidates = Vec::new();
    let mut udp_candidates = Vec::new();

    for item in parsed.iter() {
        if item.is_udp {
            if udp_candidates.len() < 25 {
                udp_candidates.push(item.clone());
            }
        } else if tcp_candidates.len() < max_probe_tcp {
            tcp_candidates.push(item.clone());
        }
    }

    let concurrency = if tun_active { 25 } else { 45 };
    let sem = Arc::new(Semaphore::new(concurrency));
    let dns_cache = Arc::new(Mutex::new(HashMap::new()));
    let mut handles = Vec::with_capacity(tcp_candidates.len());

    for item in tcp_candidates {
        let sem_c = sem.clone();
        let cache_c = dns_cache.clone();
        handles.push(tokio::spawn(async move {
            let _permit = sem_c.acquire().await.ok();
            let ips = get_cached_ips(&cache_c, &item.host, 1500).await;
            let mut rtt = match ips.ipv4 {
                Some(ip) => probe_tcp_once(ip, item.port, 1800).await,
                None => -1,
            };
            if rtt < 0 {
                if let Some(ip) = ips.ipv6 {
                    rtt = probe_tcp_once(ip, item.port, 1800).await;
                }
            }
            (item, rtt)
        }));
    }

    let mut alive_tcp: Vec<(ProxyMeta, i64)> = Vec::new();
    for h in handles {
        if let Ok((item, rtt)) = h.await {
            if rtt > 0 {
                alive_tcp.push((item, rtt));
            }
        }
    }

    let alive_tcp_count = alive_tcp.len();
    let fast_tcp: Vec<(ProxyMeta, i64)> = alive_tcp
        .iter()
        .filter(|(_, rtt)| *rtt <= TCP_FAST_MS)
        .cloned()
        .collect();

    let mut pool_tcp = if fast_tcp.len() >= 15 {
        fast_tcp
    } else {
        alive_tcp
    };

    pool_tcp.sort_by(|(a, rtt_a), (b, rtt_b)| {
        let sa = (a.score as f64) - (*rtt_a as f64) * 0.35;
        let sb = (b.score as f64) - (*rtt_b as f64) * 0.35;
        sb.partial_cmp(&sa).unwrap_or(std::cmp::Ordering::Equal)
    });

    let mut selected: Vec<ProxyMeta> = Vec::new();
    let mut ip_counts: HashMap<String, usize> = HashMap::new();
    let udp_reserve = udp_candidates.len().min(12);
    let tcp_quota = max_keep.saturating_sub(udp_reserve).max(20);

    for (item, _) in pool_tcp {
        if selected.len() >= tcp_quota {
            break;
        }
        let ip_key = item.host.to_ascii_lowercase();
        let c = ip_counts.get(&ip_key).copied().unwrap_or(0);
        if c >= 4 {
            continue;
        }
        ip_counts.insert(ip_key, c + 1);
        selected.push(item);
    }

    let mut udp_handles = Vec::with_capacity(udp_candidates.len());
    for item in udp_candidates {
        let cache_c = dns_cache.clone();
        udp_handles.push(tokio::spawn(async move {
            let ips = get_cached_ips(&cache_c, &item.host, 800).await;
            let resolved_ip = ips.ipv4.or(ips.ipv6);
            match resolved_ip {
                Some(ip) if !is_private_or_invalid_ip(ip) => Some(item),
                _ => None,
            }
        }));
    }

    for h in udp_handles {
        if selected.len() >= max_keep {
            break;
        }
        if let Ok(Some(item)) = h.await {
            let ip_key = item.host.to_ascii_lowercase();
            let c = ip_counts.get(&ip_key).copied().unwrap_or(0);
            if c >= 3 {
                continue;
            }
            ip_counts.insert(ip_key, c + 1);
            selected.push(item);
        }
    }

    CuratedResult {
        lines: selected.into_iter().map(|x| x.line).collect(),
        total_raw: raw_lines.len(),
        parsed_count: parsed.len(),
        alive_tcp_count,
    }
}

pub async fn resolve_safe_external_url(target_url: &str) -> Result<(Url, Vec<SocketAddr>), String> {
    let parsed_url = Url::parse(target_url).map_err(|_| format!("Invalid URL: {target_url}"))?;
    let scheme = parsed_url.scheme();
    if scheme != "https" && scheme != "http" {
        return Err(format!("Unsupported URL protocol: {scheme}:"));
    }

    let raw_host = parsed_url
        .host_str()
        .ok_or_else(|| format!("Invalid URL: {target_url}"))?;
    let host = raw_host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    if is_private_or_invalid_host(&host) {
        return Err(format!("Blocked access to local/private host: {host}"));
    }

    let port = parsed_url
        .port_or_known_default()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });

    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_private_or_invalid_ip(ip) {
            return Err(format!("Blocked access to local/private host: {host}"));
        }
        return Ok((parsed_url, vec![SocketAddr::new(ip, port)]));
    }

    let addrs = lookup_host((host.as_str(), port))
        .await
        .map_err(|_| format!("Failed to resolve host: {host}"))?
        .collect::<Vec<_>>();

    if addrs.is_empty() {
        return Err(format!("Failed to resolve host: {host}"));
    }

    for sa in &addrs {
        if is_private_or_invalid_ip(sa.ip()) {
            return Err(format!(
                "Blocked redirect/DNS to local/private IP: {}",
                sa.ip()
            ));
        }
    }

    Ok((parsed_url, addrs))
}
