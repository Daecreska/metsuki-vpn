use crate::country::country_tier_score;
use crate::parser::is_cdn_front_ip;
use crate::types::{normalize_routing_mode, AppPreferences, ServerProfile};
use serde_json::{json, Map, Value};
use std::collections::HashSet;
use std::net::IpAddr;

pub const TAG_MAIN_TUNNEL: &str = "Main-Tunnel";
pub const TAG_DIRECT: &str = "direct";
pub const TAG_BLOCK: &str = "block";

pub const AI_DOMAINS: &[&str] = &[
    "openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "auth0.openai.com",
    "anthropic.com",
    "claude.ai",
    "claude.com",
    "gemini.google.com",
    "gemini.gstatic.com",
    "aistudio.google.com",
    "deepmind.google",
    "generativelanguage.googleapis.com",
    "googleapis.com",
    "accounts.google.com",
    "googleusercontent.com",
    "challenges.cloudflare.com",
    "sora.com",
    "ai.google.dev",
    "perplexity.ai",
    "cursor.sh",
    "api.cursor.sh",
    "copilot.microsoft.com",
    "huggingface.co",
    "x.ai",
    "grok.com",
];

pub const TUN_ROUTE_EXCLUDE_CIDRS: &[&str] = &[
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "fc00::/7",
    "fe80::/10",
];

pub const SMART_BYPASS_DOMAIN_SUFFIXES: &[&str] = &[".ru", ".by", ".kz", ".local"];

pub const HEAVY_GAME_TORRENT_PROCESSES: &[&str] = &[
    "steam.exe",
    "steamwebhelper.exe",
    "EpicGamesLauncher.exe",
    "Battle.net.exe",
    "qbittorrent.exe",
    "utorrent.exe",
];

const AD_TRACKER_DOMAINS: &[&str] = &[
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "adservice.google.com",
    "adnxs.com",
    "taboola.com",
    "outbrain.com",
    "scorecardresearch.com",
    "mc.yandex.ru",
    "an.yandex.ru",
    "ads.vk.com",
    "telemetry.microsoft.com",
    "vortex.data.microsoft.com",
    "watson.telemetry.microsoft.com",
    "app-measurement.com",
    "branch.io",
    "adjust.com",
    "appsflyer.com",
    "criteo.com",
    "pubmatic.com",
    "rubiconproject.com",
];

pub fn parse_semver_pair(version_str: &str) -> Option<(u32, u32)> {
    let mut best: Option<(u32, u32)> = None;
    for token in version_str.split(|c: char| !(c.is_ascii_digit() || c == '.')) {
        let trimmed = token.trim_matches('.');
        if trimmed.is_empty() || !trimmed.contains('.') {
            continue;
        }
        let mut parts = trimmed.split('.');
        let Ok(major) = parts.next()?.parse::<u32>() else {
            continue;
        };
        let Ok(minor) = parts.next()?.parse::<u32>() else {
            continue;
        };
        best = Some((major, minor));
        break;
    }
    best
}

pub fn singbox_supports_tls_fragment(version_str: &str) -> bool {
    matches!(
        parse_semver_pair(version_str),
        Some((major, minor)) if major > 1 || (major == 1 && minor >= 12)
    )
}

pub fn singbox_uses_auto_stack(version_str: &str) -> bool {
    matches!(
        parse_semver_pair(version_str),
        Some((major, minor)) if major > 1 || (major == 1 && minor >= 13)
    )
}

/// Chooses the sing-box TUN stack (`"mixed"` when explicitly preferred and supported, else `"gvisor"`).
pub fn resolve_tun_stack(version_str: &str, prefer_mixed: bool) -> &'static str {
    if prefer_mixed && !singbox_uses_auto_stack(version_str) {
        "mixed"
    } else {
        "gvisor"
    }
}

/// Prepares a sing-box 1.13+ `endpoints` WireGuard entry from a legacy WireGuard outbound object.
pub fn wireguard_outbound_to_endpoint_1_13(outbound: &Value) -> Option<Value> {
    let obj = outbound.as_object()?;
    if obj.get("type").and_then(|v| v.as_str()) != Some("wireguard") {
        return None;
    }
    let server = obj.get("server")?.as_str()?;
    let port = obj.get("server_port")?.as_u64()? as u16;
    let peer_pub = obj.get("peer_public_key")?.as_str()?;
    let mut peer = Map::new();
    peer.insert("address".into(), json!(server));
    peer.insert("port".into(), json!(port));
    peer.insert("public_key".into(), json!(peer_pub));
    if let Some(psk) = obj.get("pre_shared_key") {
        peer.insert("pre_shared_key".into(), psk.clone());
    }
    if let Some(res) = obj.get("reserved") {
        peer.insert("reserved".into(), res.clone());
    }
    peer.insert("allowed_ips".into(), json!(["0.0.0.0/0", "::/0"]));

    let mut ep = Map::new();
    ep.insert("type".into(), json!("wireguard"));
    if let Some(tag) = obj.get("tag") {
        ep.insert("tag".into(), tag.clone());
    }
    if let Some(addr) = obj.get("local_address") {
        ep.insert("address".into(), addr.clone());
    }
    if let Some(priv_k) = obj.get("private_key") {
        ep.insert("private_key".into(), priv_k.clone());
    }
    if let Some(mtu) = obj.get("mtu") {
        ep.insert("mtu".into(), mtu.clone());
    }
    ep.insert("peers".into(), json!([Value::Object(peer)]));
    Some(Value::Object(ep))
}

pub fn singbox_uses_new_dns(version_str: &str) -> bool {
    matches!(
        parse_semver_pair(version_str),
        Some((major, minor)) if major > 1 || (major == 1 && minor >= 14)
    )
}

pub fn xray_major_version(version_str: &str) -> Option<u32> {
    parse_semver_pair(version_str).map(|(major, _)| major)
}

pub fn node_tag(id: i64) -> String {
    format!("node-{id}")
}

fn node_latency_sort(p: &ServerProfile) -> i64 {
    match p.latency {
        Some(ms) if ms > 0 => ms,
        Some(ms) if ms < 0 => 90_000,
        _ => 30_000,
    }
}

fn is_xhttp_profile(profile: &ServerProfile) -> bool {
    profile.requires_xray
        || profile
            .singbox_outbound
            .get("transport")
            .and_then(|t| t.get("type"))
            .and_then(|v| v.as_str())
            .map(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "xhttp" | "splithttp"))
            .unwrap_or(false)
}

/// Builds a compact outbound pool starting with the active server plus the healthiest standby backups
/// so fast automatic failover can switch tunnels via Clash API without restarting the core.
pub fn compute_standby_pool(
    profiles: &[ServerProfile],
    primary_id: i64,
) -> (Vec<i64>, Vec<ServerProfile>) {
    let mut pool: Vec<ServerProfile> = Vec::new();
    let mut seen = HashSet::new();

    let primary = profiles.iter().find(|p| p.id == primary_id);
    let allow_xhttp = primary.map(is_xhttp_profile).unwrap_or(false);

    if let Some(p) = primary {
        seen.insert(p.id);
        pool.push(p.clone());
    }

    let mut rest: Vec<&ServerProfile> = profiles
        .iter()
        .filter(|p| !seen.contains(&p.id) && (allow_xhttp || !is_xhttp_profile(p)))
        .collect();
    rest.sort_by_key(|p| {
        let lat = node_latency_sort(p);
        let tier_bonus = country_tier_score(&p.country) as i64 * 2;
        let cdn_penalty = if is_cdn_front_ip(&p.address) { 80 } else { 0 };
        lat + cdn_penalty - tier_bonus
    });

    for p in rest {
        if pool.len() >= 5 {
            break;
        }
        seen.insert(p.id);
        pool.push(p.clone());
    }

    let mut standby_ids: Vec<i64> = pool
        .iter()
        .skip(1)
        .filter(|p| p.latency.map(|l| l > 0).unwrap_or(false))
        .take(4)
        .map(|p| p.id)
        .collect();

    if standby_ids.len() < 2 {
        for p in pool.iter().skip(1) {
            if standby_ids.len() >= 4 {
                break;
            }
            if !standby_ids.contains(&p.id) && p.latency.is_none() {
                standby_ids.push(p.id);
            }
        }
    }

    (standby_ids, pool)
}

pub fn normalize_utls_fingerprint(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "firefox" => "firefox",
        "edge" => "edge",
        "safari" => "safari",
        "360" => "360",
        "qq" => "qq",
        "ios" => "ios",
        "android" => "android",
        "random" => "random",
        "randomized" => "randomized",
        _ => "chrome",
    }
}

pub fn sanitize_reality_short_id(raw: &str) -> String {
    let hex: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .take(16)
        .collect();
    if hex.len() % 2 == 1 {
        hex[..hex.len() - 1].to_string()
    } else {
        hex
    }
}

/// Sanitizes any outbound object (including profiles previously saved in state.json)
/// so sing-box v1.11 never rejects the entire configuration due to malformed URI parameters.
pub fn sanitize_singbox_outbound(obj: &mut Map<String, Value>, strict_tls: bool) {
    let kind = obj
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let has_transport = obj.get("transport").and_then(|v| v.as_object()).is_some();

    // 1. Sanitize TLS / uTLS / Reality
    let mut tls_enabled = false;
    if let Some(tls) = obj.get_mut("tls").and_then(|v| v.as_object_mut()) {
        tls_enabled = tls.get("enabled").and_then(|b| b.as_bool()).unwrap_or(false);
        if strict_tls {
            tls.insert("insecure".into(), json!(false));
        }

        let mut remove_alpn = false;
        if let Some(alpn_arr) = tls.get_mut("alpn").and_then(|v| v.as_array_mut()) {
            alpn_arr.retain(|v| v.as_str().map(|s| !s.trim().is_empty()).unwrap_or(false));
            if alpn_arr.is_empty() {
                remove_alpn = true;
            }
        }
        if remove_alpn {
            tls.remove("alpn");
        }

        let reality_enabled = tls
            .get("reality")
            .and_then(|r| r.as_object())
            .and_then(|r| r.get("enabled"))
            .and_then(|b| b.as_bool())
            .unwrap_or(false);

        if reality_enabled {
            let valid_pbk = tls
                .get("reality")
                .and_then(|r| r.get("public_key"))
                .and_then(|s| s.as_str())
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
            if !valid_pbk {
                tls.remove("reality");
            } else {
                if let Some(reality) = tls.get_mut("reality").and_then(|r| r.as_object_mut()) {
                    let raw_sid = reality
                        .get("short_id")
                        .and_then(|s| s.as_str())
                        .unwrap_or("")
                        .to_string();
                    reality.insert("short_id".into(), json!(sanitize_reality_short_id(&raw_sid)));
                }
                let existing_fp = tls
                    .get("utls")
                    .and_then(|u| u.get("fingerprint"))
                    .and_then(|s| s.as_str())
                    .unwrap_or("chrome")
                    .to_string();
                tls.insert(
                    "utls".into(),
                    json!({
                        "enabled": true,
                        "fingerprint": normalize_utls_fingerprint(&existing_fp)
                    }),
                );
                tls.remove("insecure");
            }
        } else if let Some(utls) = tls.get_mut("utls").and_then(|u| u.as_object_mut()) {
            let existing_fp = utls
                .get("fingerprint")
                .and_then(|s| s.as_str())
                .unwrap_or("chrome")
                .to_string();
            utls.insert(
                "fingerprint".into(),
                json!(normalize_utls_fingerprint(&existing_fp)),
            );
        }
    }

    // 2. Tune gRPC keepalive parameters if gRPC transport is present
    if let Some(tr) = obj.get_mut("transport").and_then(|v| v.as_object_mut()) {
        if tr
            .get("type")
            .and_then(|v| v.as_str())
            .map(|s| s.eq_ignore_ascii_case("grpc"))
            .unwrap_or(false)
        {
            tr.entry("idle_timeout").or_insert_with(|| json!("15s"));
            tr.entry("ping_timeout").or_insert_with(|| json!("15s"));
            tr.entry("permit_without_stream").or_insert_with(|| json!(true));
        }
    }

    // 3. Protocol-specific fixes
    match kind.as_str() {
        "vless" => {
            if let Some(flow_raw) = obj
                .get("flow")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
            {
                let flow_low = flow_raw.to_ascii_lowercase();
                if tls_enabled
                    && !has_transport
                    && (flow_low == "xtls-rprx-vision" || flow_low == "xtls-rprx-vision-udp443")
                {
                    obj.insert("flow".into(), json!("xtls-rprx-vision"));
                } else {
                    obj.remove("flow");
                }
            }
        }
        "shadowsocks" => {
            if let Some(method) = obj
                .get("method")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
            {
                if method == "chacha20-poly1305" {
                    obj.insert("method".into(), json!("chacha20-ietf-poly1305"));
                }
            }
        }
        "vmess" => {
            let valid = matches!(
                obj.get("security")
                    .and_then(|v| v.as_str())
                    .unwrap_or("auto")
                    .to_ascii_lowercase()
                    .as_str(),
                "auto" | "none" | "zero" | "aes-128-gcm" | "chacha20-poly1305" | "aes-128-cfb"
            );
            if !valid {
                obj.insert("security".into(), json!("auto"));
            }
        }
        "hysteria2" => {
            let keep_up = obj
                .get("up_mbps")
                .and_then(|v| v.as_u64())
                .filter(|&n| n > 0);
            match keep_up {
                Some(v) => {
                    obj.insert("up_mbps".into(), json!(v));
                }
                None => {
                    obj.remove("up_mbps");
                }
            }
            let keep_down = obj
                .get("down_mbps")
                .and_then(|v| v.as_u64())
                .filter(|&n| n > 0);
            match keep_down {
                Some(v) => {
                    obj.insert("down_mbps".into(), json!(v));
                }
                None => {
                    obj.remove("down_mbps");
                }
            }
        }
        "wireguard" => {
            if let Some(mtu_val) = obj.get("mtu").and_then(|v| v.as_u64()) {
                obj.insert("mtu".into(), json!((mtu_val as u16).clamp(1280, 1420)));
            } else {
                obj.insert("mtu".into(), json!(1408));
            }
            obj.remove("tls");
            obj.remove("multiplex");
        }
        _ => {}
    }
}

pub fn adaptive_wireguard_mtu(raw_mtu: Option<u64>, tun_mtu: Option<u16>) -> u16 {
    let base = raw_mtu.map(|m| (m as u16).clamp(1280, 1420)).unwrap_or(1408);
    match tun_mtu.filter(|&m| (1280..=1500).contains(&m)) {
        // Leave headroom (~80 bytes for outer UDP/IPv4/WG framing) if user caps small link MTU
        Some(tm) if tm < 1500 => (tm.saturating_sub(80)).clamp(1280, base),
        _ => base,
    }
}

pub fn prepare_outbound(profile: &ServerProfile, strict_tls: bool) -> Value {
    prepare_outbound_with_opts(profile, strict_tls, false, false, "")
}

pub fn prepare_outbound_with_opts(
    profile: &ServerProfile,
    strict_tls: bool,
    multiplex_enabled: bool,
    dpi_fragment: bool,
    singbox_version: &str,
) -> Value {
    let mut obj = match profile.singbox_outbound.as_object() {
        Some(m) => m.clone(),
        None => Map::new(),
    };
    obj.insert("tag".into(), json!(node_tag(profile.id)));

    if let Some(up) = profile.up_mbps.filter(|&v| v > 0) {
        obj.insert("up_mbps".into(), json!(up));
    }
    if let Some(down) = profile.down_mbps.filter(|&v| v > 0) {
        obj.insert("down_mbps".into(), json!(down));
    }

    sanitize_singbox_outbound(&mut obj, strict_tls);

    let kind = obj
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if kind == "wireguard" {
        let raw_mtu = obj.get("mtu").and_then(|v| v.as_u64());
        obj.insert("mtu".into(), json!(adaptive_wireguard_mtu(raw_mtu, None)));
    }
    let has_flow = obj
        .get("flow")
        .and_then(|v| v.as_str())
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let net_type = obj
        .get("transport")
        .and_then(|t| t.get("type"))
        .and_then(|v| v.as_str())
        .unwrap_or("tcp")
        .to_ascii_lowercase();

    let mux_allowed = multiplex_enabled
        && matches!(kind.as_str(), "vless" | "vmess" | "trojan" | "shadowsocks")
        && !has_flow
        && net_type != "xhttp"
        && net_type != "splithttp";

    if mux_allowed {
        obj.insert(
            "multiplex".into(),
            json!({
                "enabled": true,
                "protocol": "h2mux",
                "max_connections": 2,
                "min_streams": 4,
                "padding": false
            }),
        );
    } else {
        obj.remove("multiplex");
    }

    let allow_singbox_frag = dpi_fragment && singbox_supports_tls_fragment(singbox_version);
    if let Some(tls) = obj.get_mut("tls").and_then(|v| v.as_object_mut()) {
        let is_reality = tls
            .get("reality")
            .and_then(|r| r.get("enabled"))
            .and_then(|b| b.as_bool())
            .unwrap_or(false);
        if allow_singbox_frag
            && !is_reality
            && tls.get("enabled").and_then(|b| b.as_bool()).unwrap_or(false)
        {
            tls.insert("fragment".into(), json!(true));
            tls.insert("fragment_fallback_delay".into(), json!("500ms"));
        } else {
            tls.remove("fragment");
            tls.remove("fragment_fallback_delay");
            tls.remove("tls_fragment");
        }
    }

    Value::Object(obj)
}

fn append_singbox_routing_rules(
    route_rules: &mut Vec<Value>,
    dns_rules: &mut Vec<Value>,
    prefs: &AppPreferences,
    tun_enabled: bool,
) -> (&'static str, &'static str) {
    let routing_mode = normalize_routing_mode(&prefs.routing_mode);
    match routing_mode.as_str() {
        "smart_bypass" => {
            dns_rules.push(json!({
                "domain_suffix": SMART_BYPASS_DOMAIN_SUFFIXES,
                "server": "dns-bootstrap"
            }));
            route_rules.push(json!({
                "domain_suffix": SMART_BYPASS_DOMAIN_SUFFIXES,
                "outbound": TAG_DIRECT
            }));
            if tun_enabled {
                route_rules.push(json!({
                    "process_name": HEAVY_GAME_TORRENT_PROCESSES,
                    "outbound": TAG_DIRECT
                }));
            }
            (TAG_MAIN_TUNNEL, "dns-remote")
        }
        "ai_only" => {
            dns_rules.push(json!({
                "domain_suffix": AI_DOMAINS,
                "server": "dns-remote"
            }));
            route_rules.push(json!({
                "domain_suffix": AI_DOMAINS,
                "outbound": TAG_MAIN_TUNNEL
            }));
            (TAG_DIRECT, "dns-bootstrap")
        }
        _ => (TAG_MAIN_TUNNEL, "dns-remote"),
    }
}

pub fn build_singbox_config(
    profiles: &[ServerProfile],
    primary_id: i64,
    prefs: &AppPreferences,
    mixed_port: u16,
    clash_port: u16,
    clash_secret: &str,
    tun_enabled: bool,
) -> Result<(Value, Vec<i64>), String> {
    build_singbox_config_with_opts(
        profiles,
        primary_id,
        prefs,
        mixed_port,
        clash_port,
        clash_secret,
        tun_enabled,
        "1.11.15",
    )
}

/// Builds a clean, high-performance sing-box configuration strictly compatible with the active core version:
/// - Never emits 1.12+ fields (e.g., `fragment`) when running on `sing-box 1.11.x`.
/// - Uses `"stack": "gvisor"` + safe clamped MTU (`prefs.tun_mtu` clamped `1280..=1500`, default `1400`) on Windows sing-box 1.11.x TUN.
/// - Supports Relay Bridge chaining (`detour`), Smart Bypass / AI-Only routing, Opt-In Mux, and Leak Guard.
#[allow(clippy::too_many_arguments)]
pub fn build_singbox_config_with_opts(
    profiles: &[ServerProfile],
    primary_id: i64,
    prefs: &AppPreferences,
    mixed_port: u16,
    clash_port: u16,
    clash_secret: &str,
    tun_enabled: bool,
    singbox_version: &str,
) -> Result<(Value, Vec<i64>), String> {
    let (mut standby_ids, mut pool) = compute_standby_pool(profiles, primary_id);
    if pool.is_empty() {
        return Err("No valid server profile available to build sing-box configuration".into());
    }
    if is_xhttp_profile(&pool[0]) {
        return Err(
            "Selected XHTTP profile requires Xray core or Xray-TUN bridge".into(),
        );
    }

    let bridge_profile = prefs
        .relay_bridge_profile_id
        .and_then(|bid| {
            if bid == primary_id {
                None
            } else {
                profiles
                    .iter()
                    .find(|p| p.id == bid && !is_xhttp_profile(p))
            }
        });

    if let Some(bridge) = bridge_profile {
        standby_ids.retain(|&id| id != bridge.id);
        pool.retain(|p| p.id != bridge.id);
    }

    let all_node_tags: Vec<String> = pool.iter().map(|p| node_tag(p.id)).collect();
    let main_default = all_node_tags[0].clone();

    let interrupt_exist = crate::types::normalize_failover_mode(&prefs.failover_mode) == "aggressive";
    let extra_bridge_cap = usize::from(bridge_profile.is_some());
    let mut outbounds: Vec<Value> = Vec::with_capacity(pool.len() + 2 + extra_bridge_cap);
    outbounds.push(json!({
        "type": "selector",
        "tag": TAG_MAIN_TUNNEL,
        "outbounds": all_node_tags,
        "default": main_default,
        "interrupt_exist_connections": interrupt_exist
    }));

    for p in &pool {
        let mut val = prepare_outbound_with_opts(
            p,
            prefs.strict_tls_default,
            prefs.multiplex_enabled,
            prefs.leak_guard.dpi_bypass_fragment,
            singbox_version,
        );
        if let Some(obj) = val.as_object_mut() {
            if obj.get("type").and_then(|v| v.as_str()) == Some("wireguard") {
                let raw_mtu = obj.get("mtu").and_then(|v| v.as_u64());
                obj.insert("mtu".into(), json!(adaptive_wireguard_mtu(raw_mtu, prefs.tun_mtu)));
            }
            if let Some(bridge) = bridge_profile {
                if p.id != bridge.id {
                    obj.insert("detour".into(), json!(node_tag(bridge.id)));
                }
            }
        }
        outbounds.push(val);
    }

    if let Some(bridge) = bridge_profile {
        let mut b_val = prepare_outbound_with_opts(
            bridge,
            prefs.strict_tls_default,
            false,
            prefs.leak_guard.dpi_bypass_fragment,
            singbox_version,
        );
        if let Some(obj) = b_val.as_object_mut() {
            obj.remove("detour");
        }
        outbounds.push(b_val);
    }

    outbounds.push(json!({ "type": "direct", "tag": TAG_DIRECT }));

    let mut inbounds: Vec<Value> = vec![json!({
        "type": "mixed",
        "tag": "mixed-in",
        "listen": "127.0.0.1",
        "listen_port": mixed_port
    })];

    if tun_enabled {
        let mtu = prefs
            .tun_mtu
            .map(|m| m.clamp(1280, 1500))
            .unwrap_or(1400);
        let mut tun = Map::new();
        tun.insert("type".into(), json!("tun"));
        tun.insert("tag".into(), json!("tun-in"));
        tun.insert("interface_name".into(), json!("sutemi-tun0"));
        tun.insert("address".into(), json!(["172.19.0.1/30"]));
        tun.insert("mtu".into(), json!(mtu));
        tun.insert("auto_route".into(), json!(true));
        tun.insert("strict_route".into(), json!(true));
        tun.insert("route_exclude_address".into(), json!(TUN_ROUTE_EXCLUDE_CIDRS));
        if !singbox_uses_auto_stack(singbox_version) {
            tun.insert("stack".into(), json!(resolve_tun_stack(singbox_version, false)));
        }
        inbounds.push(Value::Object(tun));
    }

    let dns_strategy = if prefs.leak_guard.block_ipv6 {
        "ipv4_only"
    } else {
        "prefer_ipv4"
    };
    let remote_doh = if prefs.leak_guard.force_doh {
        if prefs.leak_guard.doh_url.trim().is_empty() {
            "https://1.1.1.1/dns-query"
        } else {
            prefs.leak_guard.doh_url.trim()
        }
    } else {
        "1.1.1.1"
    };

    let mut proxy_domains: Vec<String> = Vec::new();
    let mut domain_seen: HashSet<String> = HashSet::new();
    for p in pool.iter().chain(bridge_profile) {
        let host = p.address.trim().trim_matches(|c| c == '[' || c == ']');
        if !host.is_empty()
            && host.parse::<IpAddr>().is_err()
            && domain_seen.insert(host.to_string())
        {
            proxy_domains.push(host.to_string());
        }
    }

    let mut dns_rules: Vec<Value> = Vec::new();
    if !proxy_domains.is_empty() {
        dns_rules.push(json!({
            "domain": proxy_domains,
            "server": "dns-bootstrap"
        }));
    }

    let mut route_rules: Vec<Value> = vec![
        json!({ "action": "sniff" }),
        json!({ "protocol": "dns", "action": "hijack-dns" }),
        json!({ "ip_is_private": true, "outbound": TAG_DIRECT }),
    ];

    if prefs.leak_guard.block_ipv6 {
        route_rules.push(json!({
            "ip_cidr": ["::/0"],
            "action": "reject"
        }));
    }

    if prefs.leak_guard.block_ads_trackers {
        route_rules.push(json!({
            "domain_suffix": AD_TRACKER_DOMAINS,
            "action": "reject"
        }));
    }

    let (route_final, dns_final) =
        append_singbox_routing_rules(&mut route_rules, &mut dns_rules, prefs, tun_enabled);

    let dns = build_singbox_dns_block(
        remote_doh,
        dns_strategy,
        dns_rules,
        dns_final,
        prefs.leak_guard.block_ads_trackers,
        singbox_version,
    );

    let config = json!({
        "log": {
            "level": "info",
            "timestamp": true,
            "disable_color": true
        },
        "dns": dns,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "auto_detect_interface": true,
            "final": route_final,
            "rules": route_rules
        },
        "experimental": {
            "clash_api": {
                "external_controller": format!("127.0.0.1:{clash_port}"),
                "secret": clash_secret
            }
        }
    });

    Ok((config, standby_ids))
}

pub fn build_probe_dns_server(singbox_version: &str) -> Value {
    if singbox_uses_new_dns(singbox_version) {
        json!({ "tag": "dns-local", "type": "local" })
    } else {
        json!({ "tag": "dns-local", "address": "local", "detour": TAG_DIRECT })
    }
}

fn build_singbox_dns_block(
    remote_doh: &str,
    dns_strategy: &str,
    mut dns_rules: Vec<Value>,
    dns_final: &str,
    block_ads_trackers: bool,
    singbox_version: &str,
) -> Value {
    if singbox_uses_new_dns(singbox_version) {
        if block_ads_trackers {
            dns_rules.insert(
                0,
                json!({
                    "domain_suffix": AD_TRACKER_DOMAINS,
                    "action": "predefined",
                    "rcode": "NOERROR"
                }),
            );
        }
        let remote_server = if let Ok(parsed) = url::Url::parse(remote_doh) {
            if let Some(host) = parsed.host_str() {
                let path = if parsed.path().is_empty() {
                    "/dns-query"
                } else {
                    parsed.path()
                };
                let mut srv = Map::new();
                srv.insert("tag".into(), json!("dns-remote"));
                srv.insert(
                    "type".into(),
                    json!(if parsed.scheme() == "tls" { "tls" } else { "https" }),
                );
                srv.insert("server".into(), json!(host));
                srv.insert(
                    "server_port".into(),
                    json!(parsed.port_or_known_default().unwrap_or(443)),
                );
                srv.insert("domain_resolver".into(), json!("dns-bootstrap"));
                srv.insert("detour".into(), json!(TAG_MAIN_TUNNEL));
                if parsed.scheme() == "https" {
                    srv.insert("path".into(), json!(path));
                }
                Value::Object(srv)
            } else {
                json!({
                    "tag": "dns-remote",
                    "type": "udp",
                    "server": remote_doh,
                    "detour": TAG_MAIN_TUNNEL
                })
            }
        } else {
            json!({
                "tag": "dns-remote",
                "type": "udp",
                "server": remote_doh,
                "detour": TAG_MAIN_TUNNEL
            })
        };
        json!({
            "servers": [
                remote_server,
                {
                    "tag": "dns-bootstrap",
                    "type": "local"
                }
            ],
            "rules": dns_rules,
            "final": dns_final,
            "strategy": dns_strategy,
            "independent_cache": true
        })
    } else {
        if block_ads_trackers {
            dns_rules.insert(
                0,
                json!({
                    "domain_suffix": AD_TRACKER_DOMAINS,
                    "server": "dns-block",
                    "disable_cache": true
                }),
            );
        }
        json!({
            "servers": [
                {
                    "tag": "dns-remote",
                    "address": remote_doh,
                    "address_resolver": "dns-bootstrap",
                    "strategy": dns_strategy,
                    "detour": TAG_MAIN_TUNNEL
                },
                {
                    "tag": "dns-bootstrap",
                    "address": "local",
                    "detour": TAG_DIRECT
                },
                {
                    "tag": "dns-block",
                    "address": "rcode://success"
                }
            ],
            "rules": dns_rules,
            "final": dns_final,
            "strategy": dns_strategy,
            "independent_cache": true
        })
    }
}

/// Builds a lightweight sing-box 1.11+ config solely for real Clash-API latency probing
/// and optional speed racing (when `mixed_port` is provided).
pub fn build_probe_singbox_config(
    profiles: &[ServerProfile],
    clash_port: u16,
    clash_secret: &str,
) -> Value {
    build_probe_singbox_config_with_opts(profiles, None, clash_port, clash_secret, "1.11.15")
}

pub fn build_probe_singbox_config_with_mixed(
    profiles: &[ServerProfile],
    mixed_port: Option<u16>,
    clash_port: u16,
    clash_secret: &str,
) -> Value {
    build_probe_singbox_config_with_opts(profiles, mixed_port, clash_port, clash_secret, "1.11.15")
}

pub fn build_probe_singbox_config_with_opts(
    profiles: &[ServerProfile],
    mixed_port: Option<u16>,
    clash_port: u16,
    clash_secret: &str,
    singbox_version: &str,
) -> Value {
    let probe_nodes: Vec<&ServerProfile> = profiles
        .iter()
        .filter(|p| !is_xhttp_profile(p))
        .collect();
    let mut outbounds: Vec<Value> = Vec::with_capacity(probe_nodes.len() + 2);
    let mut selector_tags: Vec<String> = Vec::with_capacity(probe_nodes.len());

    if let Some(mp) = mixed_port {
        let tags: Vec<String> = probe_nodes.iter().map(|p| node_tag(p.id)).collect();
        if let Some(first) = tags.first().cloned() {
            outbounds.push(json!({
                "type": "selector",
                "tag": "Probe-Select",
                "outbounds": tags,
                "default": first,
                "interrupt_exist_connections": true
            }));
        }
        selector_tags = tags;
        let _ = mp;
    }

    for p in &probe_nodes {
        outbounds.push(prepare_outbound(p, false));
    }
    outbounds.push(json!({ "type": "direct", "tag": TAG_DIRECT }));

    let mut inbounds: Vec<Value> = Vec::new();
    let mut route_final = TAG_DIRECT.to_string();
    if let Some(mp) = mixed_port {
        if !selector_tags.is_empty() {
            inbounds.push(json!({
                "type": "mixed",
                "tag": "probe-in",
                "listen": "127.0.0.1",
                "listen_port": mp
            }));
            route_final = "Probe-Select".to_string();
        }
    }

    json!({
        "log": { "level": "warn", "timestamp": false, "disable_color": true },
        "dns": {
            "servers": [build_probe_dns_server(singbox_version)],
            "strategy": "ipv4_only"
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "auto_detect_interface": true,
            "final": route_final
        },
        "experimental": {
            "clash_api": {
                "external_controller": format!("127.0.0.1:{clash_port}"),
                "secret": clash_secret
            }
        }
    })
}

/// Builds a companion sing-box TUN Bridge config (`tun-in` -> local Xray SOCKS5 inbound)
/// so XHTTP / TLS-fragment Xray profiles work transparently in full System-wide TUN mode.
#[allow(clippy::too_many_arguments)]
pub fn build_xray_tun_bridge_singbox_config(
    primary: &ServerProfile,
    bridge: Option<&ServerProfile>,
    prefs: &AppPreferences,
    xray_socks_port: u16,
    mixed_port: u16,
    clash_port: u16,
    clash_secret: &str,
    singbox_version: &str,
) -> Value {
    let mtu = prefs
        .tun_mtu
        .map(|m| m.clamp(1280, 1500))
        .unwrap_or(1400);
    let mut tun = Map::new();
    tun.insert("type".into(), json!("tun"));
    tun.insert("tag".into(), json!("tun-in"));
    tun.insert("interface_name".into(), json!("sutemi-tun0"));
    tun.insert("address".into(), json!(["172.19.0.1/30"]));
    tun.insert("mtu".into(), json!(mtu));
    tun.insert("auto_route".into(), json!(true));
    tun.insert("strict_route".into(), json!(true));
    tun.insert("route_exclude_address".into(), json!(TUN_ROUTE_EXCLUDE_CIDRS));
    if !singbox_uses_auto_stack(singbox_version) {
        tun.insert("stack".into(), json!(resolve_tun_stack(singbox_version, false)));
    }

    let inbounds = vec![
        json!({
            "type": "mixed",
            "tag": "mixed-in",
            "listen": "127.0.0.1",
            "listen_port": mixed_port
        }),
        Value::Object(tun),
    ];

    let outbounds = vec![
        json!({
            "type": "selector",
            "tag": TAG_MAIN_TUNNEL,
            "outbounds": ["xray-bridge"],
            "default": "xray-bridge",
            "interrupt_exist_connections": false
        }),
        json!({
            "type": "socks",
            "tag": "xray-bridge",
            "server": "127.0.0.1",
            "server_port": xray_socks_port
        }),
        json!({ "type": "direct", "tag": TAG_DIRECT }),
    ];

    let dns_strategy = if prefs.leak_guard.block_ipv6 {
        "ipv4_only"
    } else {
        "prefer_ipv4"
    };
    let remote_doh = if prefs.leak_guard.force_doh {
        if prefs.leak_guard.doh_url.trim().is_empty() {
            "https://1.1.1.1/dns-query"
        } else {
            prefs.leak_guard.doh_url.trim()
        }
    } else {
        "1.1.1.1"
    };

    let mut proxy_domains = Vec::new();
    let mut seen = HashSet::new();
    for p in std::iter::once(primary).chain(bridge) {
        let host = p.address.trim().trim_matches(|c| c == '[' || c == ']');
        if !host.is_empty() && host.parse::<IpAddr>().is_err() && seen.insert(host.to_string()) {
            proxy_domains.push(host.to_string());
        }
    }

    let mut dns_rules = Vec::new();
    if !proxy_domains.is_empty() {
        dns_rules.push(json!({
            "domain": proxy_domains,
            "server": "dns-bootstrap"
        }));
    }

    let mut route_rules = vec![
        json!({ "action": "sniff" }),
        json!({ "protocol": "dns", "action": "hijack-dns" }),
        json!({ "process_name": ["xray.exe", "xray"], "outbound": TAG_DIRECT }),
        json!({ "ip_is_private": true, "outbound": TAG_DIRECT }),
    ];
    if prefs.leak_guard.block_ipv6 {
        route_rules.push(json!({
            "ip_cidr": ["::/0"],
            "action": "reject"
        }));
    }
    if prefs.leak_guard.block_ads_trackers {
        route_rules.push(json!({
            "domain_suffix": AD_TRACKER_DOMAINS,
            "action": "reject"
        }));
    }
    let (route_final, dns_final) =
        append_singbox_routing_rules(&mut route_rules, &mut dns_rules, prefs, true);

    let dns = build_singbox_dns_block(
        remote_doh,
        dns_strategy,
        dns_rules,
        dns_final,
        prefs.leak_guard.block_ads_trackers,
        singbox_version,
    );

    json!({
        "log": { "level": "info", "timestamp": true, "disable_color": true },
        "dns": dns,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "auto_detect_interface": true,
            "final": route_final,
            "rules": route_rules
        },
        "experimental": {
            "clash_api": {
                "external_controller": format!("127.0.0.1:{clash_port}"),
                "secret": clash_secret
            }
        }
    })
}

fn build_xray_outbound_for_profile(
    profile: &ServerProfile,
    tag: &str,
    prefs: &AppPreferences,
    dialer_proxy: Option<&str>,
    xray_version: &str,
) -> Result<Value, String> {
    let sb = profile
        .singbox_outbound
        .as_object()
        .ok_or_else(|| "Invalid outbound configuration for Xray".to_string())?;
    let kind = sb.get("type").and_then(|v| v.as_str()).unwrap_or("");

    let mut stream_settings = Map::new();
    let net_raw = sb
        .get("transport")
        .and_then(|t| t.get("type"))
        .and_then(|v| v.as_str())
        .unwrap_or("tcp");
    let net_lower = net_raw.to_ascii_lowercase();
    let net = match net_lower.as_str() {
        "splithttp" => "xhttp",
        "h2" | "http" => "h2",
        "websocket" => "ws",
        "" => "tcp",
        other => other,
    };
    stream_settings.insert("network".into(), json!(net));

    if net == "ws" {
        let path = sb
            .get("transport")
            .and_then(|t| t.get("path"))
            .and_then(|v| v.as_str())
            .unwrap_or("/");
        let host = sb
            .get("transport")
            .and_then(|t| t.get("headers"))
            .and_then(|h| h.get("Host"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let mut ws = Map::new();
        ws.insert("path".into(), json!(path));
        if !host.is_empty() {
            ws.insert("headers".into(), json!({ "Host": host }));
        }
        stream_settings.insert("wsSettings".into(), Value::Object(ws));
    } else if net == "grpc" {
        let svc = sb
            .get("transport")
            .and_then(|t| t.get("service_name"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        stream_settings.insert(
            "grpcSettings".into(),
            json!({
                "serviceName": svc,
                "initial_windows_size": 2097152,
                "idle_timeout": 60,
                "health_check_timeout": 20,
                "permit_without_stream": true
            }),
        );
    } else if net == "httpupgrade" {
        let path = sb
            .get("transport")
            .and_then(|t| t.get("path"))
            .and_then(|v| v.as_str())
            .unwrap_or("/");
        let host = sb
            .get("transport")
            .and_then(|t| t.get("host"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let mut hu = Map::new();
        hu.insert("path".into(), json!(path));
        if !host.is_empty() {
            hu.insert("host".into(), json!(host));
        }
        stream_settings.insert("httpupgradeSettings".into(), Value::Object(hu));
    } else if net == "h2" {
        let path = sb
            .get("transport")
            .and_then(|t| t.get("path"))
            .and_then(|v| v.as_str())
            .unwrap_or("/");
        let hosts = sb
            .get("transport")
            .and_then(|t| t.get("host"))
            .cloned()
            .unwrap_or_else(|| json!([]));
        stream_settings.insert(
            "httpSettings".into(),
            json!({
                "path": path,
                "host": hosts
            }),
        );
    } else if net == "xhttp" {
        let tr = sb.get("transport").and_then(|t| t.as_object());
        let path = tr
            .and_then(|t| t.get("path"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("/");
        let host = tr
            .and_then(|t| t.get("host"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let mode = tr
            .and_then(|t| t.get("mode"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("auto");
        let mut xh = Map::new();
        xh.insert("path".into(), json!(path));
        xh.insert("mode".into(), json!(mode));
        if !host.is_empty() {
            xh.insert("host".into(), json!(host));
        }
        if let Some(extra) = tr.and_then(|t| t.get("extra")).filter(|v| v.is_object()) {
            xh.insert("extra".into(), extra.clone());
        }
        stream_settings.insert("xhttpSettings".into(), Value::Object(xh));
    }

    if let Some(dp) = dialer_proxy {
        stream_settings.insert(
            "sockopt".into(),
            json!({
                "dialerProxy": dp
            }),
        );
    }

    let xray_v26_plus = xray_major_version(xray_version).map(|m| m >= 26).unwrap_or(false);

    if let Some(tls) = sb.get("tls").and_then(|v| v.as_object()) {
        if tls.get("enabled").and_then(|b| b.as_bool()).unwrap_or(false) {
            let sni = tls
                .get("server_name")
                .and_then(|s| s.as_str())
                .unwrap_or(&profile.address);
            let fp = tls
                .get("utls")
                .and_then(|u| u.get("fingerprint"))
                .and_then(|s| s.as_str())
                .unwrap_or("chrome");
            if let Some(reality) = tls.get("reality").and_then(|r| r.as_object()) {
                if reality
                    .get("enabled")
                    .and_then(|b| b.as_bool())
                    .unwrap_or(false)
                {
                    stream_settings.insert("security".into(), json!("reality"));
                    stream_settings.insert(
                        "realitySettings".into(),
                        json!({
                            "serverName": sni,
                            "fingerprint": fp,
                            "publicKey": reality.get("public_key").and_then(|s| s.as_str()).unwrap_or(""),
                            "shortId": reality.get("short_id").and_then(|s| s.as_str()).unwrap_or("")
                        }),
                    );
                }
            } else {
                let allow_insecure = !prefs.strict_tls_default
                    && tls.get("insecure").and_then(|b| b.as_bool()).unwrap_or(false);
                let mut tls_obj = Map::new();
                tls_obj.insert("serverName".into(), json!(sni));
                tls_obj.insert("fingerprint".into(), json!(fp));
                if !xray_v26_plus {
                    tls_obj.insert("allowInsecure".into(), json!(allow_insecure));
                }
                if let Some(alpn) = tls.get("alpn").and_then(|v| v.as_array()) {
                    if !alpn.is_empty() {
                        tls_obj.insert("alpn".into(), Value::Array(alpn.clone()));
                    }
                }
                stream_settings.insert("security".into(), json!("tls"));
                stream_settings.insert("tlsSettings".into(), Value::Object(tls_obj));
            }
        }
    }

    let flow_str = sb.get("flow").and_then(|v| v.as_str()).unwrap_or("");
    let mux_allowed = prefs.multiplex_enabled
        && matches!(kind, "vless" | "vmess" | "trojan" | "shadowsocks")
        && flow_str.is_empty()
        && net != "xhttp";

    let mut out = match kind {
        "vless" => {
            let uuid = sb.get("uuid").and_then(|v| v.as_str()).unwrap_or("");
            let mut obj = Map::new();
            obj.insert("tag".into(), json!(tag));
            obj.insert("protocol".into(), json!("vless"));
            obj.insert(
                "settings".into(),
                json!({
                    "vnext": [{
                        "address": profile.address,
                        "port": profile.port,
                        "users": [{
                            "id": uuid,
                            "encryption": "none",
                            "flow": flow_str
                        }]
                    }]
                }),
            );
            obj.insert("streamSettings".into(), Value::Object(stream_settings));
            obj
        }
        "vmess" => {
            let uuid = sb.get("uuid").and_then(|v| v.as_str()).unwrap_or("");
            let scy = sb.get("security").and_then(|v| v.as_str()).unwrap_or("auto");
            let mut obj = Map::new();
            obj.insert("tag".into(), json!(tag));
            obj.insert("protocol".into(), json!("vmess"));
            obj.insert(
                "settings".into(),
                json!({
                    "vnext": [{
                        "address": profile.address,
                        "port": profile.port,
                        "users": [{
                            "id": uuid,
                            "security": scy
                        }]
                    }]
                }),
            );
            obj.insert("streamSettings".into(), Value::Object(stream_settings));
            obj
        }
        "trojan" => {
            let password = sb.get("password").and_then(|v| v.as_str()).unwrap_or("");
            let mut obj = Map::new();
            obj.insert("tag".into(), json!(tag));
            obj.insert("protocol".into(), json!("trojan"));
            obj.insert(
                "settings".into(),
                json!({
                    "servers": [{
                        "address": profile.address,
                        "port": profile.port,
                        "password": password
                    }]
                }),
            );
            obj.insert("streamSettings".into(), Value::Object(stream_settings));
            obj
        }
        "shadowsocks" => {
            let method = sb
                .get("method")
                .and_then(|v| v.as_str())
                .unwrap_or("aes-256-gcm");
            let password = sb.get("password").and_then(|v| v.as_str()).unwrap_or("");
            let mut obj = Map::new();
            obj.insert("tag".into(), json!(tag));
            obj.insert("protocol".into(), json!("shadowsocks"));
            obj.insert(
                "settings".into(),
                json!({
                    "servers": [{
                        "address": profile.address,
                        "port": profile.port,
                        "method": method,
                        "password": password
                    }]
                }),
            );
            if let Some(dp) = dialer_proxy {
                obj.insert(
                    "streamSettings".into(),
                    json!({ "network": "tcp", "sockopt": { "dialerProxy": dp } }),
                );
            }
            obj
        }
        other => {
            return Err(format!(
                "Protocol '{other}' requires sing-box core. Switch Core to sing-box for Hysteria2/TUIC/WireGuard."
            ));
        }
    };

    if mux_allowed {
        out.insert("mux".into(), json!({ "enabled": true, "concurrency": 8 }));
    }

    Ok(Value::Object(out))
}

pub fn build_xray_config(
    profile: &ServerProfile,
    prefs: &AppPreferences,
    mixed_port: u16,
) -> Result<Value, String> {
    build_xray_config_with_opts(profile, prefs, mixed_port, None, None, "")
}

/// Builds a clean standalone Xray-core JSON configuration supporting XHTTP (`xhttpSettings` + `extra`),
/// TLS fragmentation (`fragment-out` + `sockopt.dialerProxy`), optional Relay Bridge chaining,
/// optional SOCKS inbound for TUN Bridge mode, and `routing_mode` (`global` | `smart_bypass` | `ai_only`).
pub fn build_xray_config_with_opts(
    profile: &ServerProfile,
    prefs: &AppPreferences,
    mixed_port: u16,
    socks_port: Option<u16>,
    bridge_profile: Option<&ServerProfile>,
    xray_version: &str,
) -> Result<Value, String> {
    let valid_bridge = bridge_profile.filter(|b| b.id != profile.id);
    let dial_target = valid_bridge.unwrap_or(profile);
    let dial_is_reality = dial_target
        .singbox_outbound
        .get("tls")
        .and_then(|t| t.get("reality"))
        .and_then(|r| r.get("enabled"))
        .and_then(|b| b.as_bool())
        .unwrap_or(false);
    let frag_enabled = prefs.leak_guard.dpi_bypass_fragment && !dial_is_reality;
    let frag_tag = if frag_enabled {
        Some("fragment-out")
    } else {
        None
    };

    let main_dialer = if valid_bridge.is_some() {
        Some("bridge-out")
    } else {
        frag_tag
    };

    let main_outbound = build_xray_outbound_for_profile(
        profile,
        TAG_MAIN_TUNNEL,
        prefs,
        main_dialer,
        xray_version,
    )?;

    let direct_domain_strategy = if prefs.leak_guard.block_ipv6 {
        "UseIPv4"
    } else {
        "AsIs"
    };
    let query_strategy = if prefs.leak_guard.block_ipv6 {
        "UseIPv4"
    } else {
        "UseIP"
    };

    let mut outbounds = vec![
        main_outbound,
        json!({
            "tag": TAG_DIRECT,
            "protocol": "freedom",
            "settings": { "domainStrategy": direct_domain_strategy }
        }),
        json!({ "tag": TAG_BLOCK, "protocol": "blackhole" }),
    ];

    if let Some(bridge) = valid_bridge {
        let bridge_out = build_xray_outbound_for_profile(
            bridge,
            "bridge-out",
            prefs,
            frag_tag,
            xray_version,
        )?;
        outbounds.push(bridge_out);
    }

    if frag_enabled {
        let frag_len = if prefs.leak_guard.fragment_length.trim().is_empty() {
            "100-200"
        } else {
            prefs.leak_guard.fragment_length.trim()
        };
        let frag_int = if prefs.leak_guard.fragment_interval.trim().is_empty() {
            "10-20"
        } else {
            prefs.leak_guard.fragment_interval.trim()
        };
        outbounds.push(json!({
            "tag": "fragment-out",
            "protocol": "freedom",
            "settings": {
                "domainStrategy": direct_domain_strategy,
                "fragment": {
                    "packets": "tlshello",
                    "length": frag_len,
                    "interval": frag_int
                }
            }
        }));
    }

    let mut rules: Vec<Value> = vec![json!({
        "type": "field",
        "ip": ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
        "outboundTag": TAG_DIRECT
    })];

    if prefs.leak_guard.block_ipv6 {
        rules.push(json!({
            "type": "field",
            "ip": ["::/0"],
            "outboundTag": TAG_BLOCK
        }));
    }

    if prefs.leak_guard.block_ads_trackers {
        let domains: Vec<String> = AD_TRACKER_DOMAINS
            .iter()
            .map(|d| format!("domain:{d}"))
            .collect();
        rules.push(json!({
            "type": "field",
            "domain": domains,
            "outboundTag": TAG_BLOCK
        }));
    }

    // Place internal DNS module rule BEFORE any routing mode catch-all (e.g. ai_only tcp,udp -> direct)
    rules.push(json!({
        "type": "field",
        "inboundTag": ["dns-module"],
        "outboundTag": TAG_MAIN_TUNNEL
    }));

    match normalize_routing_mode(&prefs.routing_mode).as_str() {
        "smart_bypass" => {
            rules.push(json!({
                "type": "field",
                "domain": ["domain:ru", "domain:by", "domain:kz", "domain:local"],
                "outboundTag": TAG_DIRECT
            }));
        }
        "ai_only" => {
            let ai_domains: Vec<String> =
                AI_DOMAINS.iter().map(|d| format!("domain:{d}")).collect();
            rules.push(json!({
                "type": "field",
                "domain": ai_domains,
                "outboundTag": TAG_MAIN_TUNNEL
            }));
            rules.push(json!({
                "type": "field",
                "network": "tcp,udp",
                "outboundTag": TAG_DIRECT
            }));
        }
        _ => {}
    }

    let primary_dns = if prefs.leak_guard.force_doh {
        let custom = prefs.leak_guard.doh_url.trim();
        if custom.is_empty() {
            "https://1.1.1.1/dns-query"
        } else {
            custom
        }
    } else {
        "1.1.1.1"
    };
    let mut dns_servers: Vec<Value> = vec![json!(primary_dns)];
    if normalize_routing_mode(&prefs.routing_mode) == "smart_bypass" {
        dns_servers.push(json!({
            "address": "localhost",
            "domains": ["domain:ru", "domain:by", "domain:kz", "domain:local"]
        }));
    }
    for p in std::iter::once(profile).chain(valid_bridge) {
        let proxy_host = p.address.trim().trim_matches(|c| c == '[' || c == ']');
        if !proxy_host.is_empty() && proxy_host.parse::<IpAddr>().is_err() {
            dns_servers.push(json!({
                "address": "localhost",
                "domains": [format!("full:{proxy_host}")]
            }));
        }
    }

    let mut inbounds = vec![json!({
        "tag": "http-in",
        "listen": "127.0.0.1",
        "port": mixed_port,
        "protocol": "http",
        "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"] }
    })];
    if let Some(sp) = socks_port {
        inbounds.push(json!({
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "port": sp,
            "protocol": "socks",
            "settings": { "auth": "noauth", "udp": true },
            "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"] }
        }));
    }

    Ok(json!({
        "log": { "loglevel": "warning" },
        "dns": {
            "tag": "dns-module",
            "queryStrategy": query_strategy,
            "servers": dns_servers
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": rules
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::into_server_profile;
    use crate::parser::parse_single_uri;

    #[test]
    fn singbox_111_config_has_no_deprecated_or_112_fields_and_uses_gvisor_mtu1400() {
        let parsed = parse_single_uri(
            "vless://11111111-1111-1111-1111-111111111111@vpn.example.com:443?security=tls&sni=vpn.example.com#DE%20Test"
        ).unwrap();
        let profile = into_server_profile(1, 1, parsed, Some(45));
        let mut prefs = AppPreferences::default();
        prefs.leak_guard.dpi_bypass_fragment = true;
        let (cfg, _) = build_singbox_config_with_opts(
            &[profile],
            1,
            &prefs,
            10808,
            19090,
            "secret",
            true,
            "1.11.15",
        )
        .expect("config built");

        let outbounds = cfg["outbounds"].as_array().unwrap();
        assert!(!outbounds.iter().any(|o| matches!(o["type"].as_str(), Some("block" | "dns"))));
        let node = outbounds.iter().find(|o| o["tag"] == "node-1").unwrap();
        assert!(node["tls"].get("fragment").is_none());

        let inbounds = cfg["inbounds"].as_array().unwrap();
        assert!(inbounds.iter().all(|i| i.get("sniff").is_none()));
        let tun = inbounds.iter().find(|i| i["tag"] == "tun-in").unwrap();
        assert!(tun.get("inet4_address").is_none());
        assert_eq!(tun["address"][0], "172.19.0.1/30");
        assert_eq!(tun["stack"], "gvisor");
        assert_eq!(tun["mtu"], 1400);

        let dns_servers = cfg["dns"]["servers"].as_array().unwrap();
        let bootstrap = dns_servers.iter().find(|s| s["tag"] == "dns-bootstrap").unwrap();
        assert_eq!(bootstrap["address"], "local");
        assert_eq!(bootstrap["detour"], TAG_DIRECT);
        assert!(bootstrap.get("type").is_none());

        let probe_cfg = build_probe_singbox_config(&[], 19090, "sec");
        assert_eq!(probe_cfg["dns"]["servers"][0]["address"], "local");
        assert!(probe_cfg["dns"]["servers"][0].get("type").is_none());

        let dns_rules = cfg["dns"]["rules"].as_array().unwrap();
        assert!(!dns_rules.iter().any(|r| r.get("outbound").is_some()));
        assert!(dns_rules.iter().any(|r| r["domain"] == json!(["vpn.example.com"])));

        let route_rules = cfg["route"]["rules"].as_array().unwrap();
        assert_eq!(route_rules[0]["action"], "sniff");
        assert_eq!(route_rules[1]["action"], "hijack-dns");
        assert!(route_rules.iter().any(|r| r["action"] == "reject"));
    }

    #[test]
    fn multiplex_is_forbidden_on_vision_hy2_tuic_and_xhttp() {
        let vision = into_server_profile(
            1,
            1,
            parse_single_uri("vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=reality&pbk=pub&flow=xtls-rprx-vision#Vision").unwrap(),
            Some(30),
        );
        let ws = into_server_profile(
            2,
            1,
            parse_single_uri("vless://11111111-1111-1111-1111-111111111111@1.2.3.5:443?security=tls&type=ws#WS").unwrap(),
            Some(35),
        );
        let hy2 = into_server_profile(
            3,
            1,
            parse_single_uri("hy2://pass@1.2.3.6:443#HY2").unwrap(),
            Some(40),
        );

        let v_out = prepare_outbound_with_opts(&vision, false, true, false, "1.11.15");
        assert!(v_out.get("multiplex").is_none());

        let ws_out = prepare_outbound_with_opts(&ws, false, true, false, "1.11.15");
        assert_eq!(ws_out["multiplex"]["enabled"], true);
        assert_eq!(ws_out["multiplex"]["protocol"], "h2mux");

        let hy_out = prepare_outbound_with_opts(&hy2, false, true, false, "1.11.15");
        assert!(hy_out.get("multiplex").is_none());
    }

    #[test]
    fn relay_bridge_detour_and_routing_modes_work_without_self_loop() {
        let exit = into_server_profile(
            10,
            1,
            parse_single_uri("vless://11111111-1111-1111-1111-111111111111@exit.example.com:443?security=tls#Exit").unwrap(),
            Some(40),
        );
        let bridge = into_server_profile(
            20,
            1,
            parse_single_uri("trojan://pass@bridge.example.com:443#Bridge").unwrap(),
            Some(25),
        );

        let mut prefs = AppPreferences::default();
        prefs.relay_bridge_profile_id = Some(20);
        prefs.routing_mode = "ai_only".to_string();

        let (cfg, _) = build_singbox_config_with_opts(
            &[exit, bridge],
            10,
            &prefs,
            10808,
            19090,
            "sec",
            true,
            "1.11.15",
        )
        .unwrap();

        let outbounds = cfg["outbounds"].as_array().unwrap();
        let exit_out = outbounds.iter().find(|o| o["tag"] == "node-10").unwrap();
        let bridge_out = outbounds.iter().find(|o| o["tag"] == "node-20").unwrap();
        assert_eq!(exit_out["detour"], "node-20");
        assert!(bridge_out.get("detour").is_none());
        assert_eq!(cfg["route"]["final"], TAG_DIRECT);
        assert_eq!(cfg["dns"]["final"], "dns-bootstrap");
    }

    #[test]
    fn probe_and_xray_configs_respect_xhttp_fragment_and_v26() {
        let parsed = parse_single_uri(
            "vless://11111111-1111-1111-1111-111111111111@vpn.example.com:443?security=tls&type=xhttp&mode=packet-up&path=%2Fsplit#DE%20XHTTP"
        ).unwrap();
        let profile = into_server_profile(1, 1, parsed, Some(45));

        let mut prefs = AppPreferences::default();
        prefs.leak_guard.block_ipv6 = true;
        prefs.leak_guard.dpi_bypass_fragment = true;
        let xcfg = build_xray_config_with_opts(
            &profile,
            &prefs,
            10809,
            Some(10810),
            None,
            "26.2.6",
        )
        .expect("xray config");

        let stream = &xcfg["outbounds"][0]["streamSettings"];
        assert_eq!(stream["network"], "xhttp");
        assert_eq!(stream["xhttpSettings"]["mode"], "packet-up");
        assert_eq!(stream["sockopt"]["dialerProxy"], "fragment-out");
        assert!(stream["tlsSettings"].get("allowInsecure").is_none());
        assert!(xcfg["outbounds"].as_array().unwrap().iter().any(|o| o["tag"] == "fragment-out"));
        assert!(xcfg["inbounds"].as_array().unwrap().iter().any(|i| i["protocol"] == "socks"));

        let bridge_sb = build_xray_tun_bridge_singbox_config(
            &profile,
            None,
            &prefs,
            10810,
            10808,
            19090,
            "sec",
            "1.11.15",
        );
        let rules = bridge_sb["route"]["rules"].as_array().unwrap();
        assert!(rules
            .iter()
            .any(|r| r["process_name"] == json!(["xray.exe", "xray"]) && r["outbound"] == TAG_DIRECT));
    }

    #[test]
    fn standby_pool_skips_dead_nodes_and_prefers_live() {
        let p1 = into_server_profile(1, 1, parse_single_uri("hy2://a@1.1.1.2:443#Main").unwrap(), Some(50));
        let mut p2 = into_server_profile(2, 1, parse_single_uri("hy2://a@1.1.1.3:443#Dead").unwrap(), None);
        p2.latency = Some(-1);
        let p3 = into_server_profile(3, 1, parse_single_uri("hy2://a@1.1.1.4:443#Live").unwrap(), Some(70));
        let p4 = into_server_profile(4, 1, parse_single_uri("hy2://a@1.1.1.5:443#Untested").unwrap(), None);

        let (standbys, _) = compute_standby_pool(&[p1, p2, p3, p4], 1);
        assert_eq!(standbys, vec![3, 4]);
    }

    #[test]
    fn wireguard_uses_adaptive_l3_mtu_and_failover_mode_sets_interrupt_flag() {
        let wg = into_server_profile(
            1,
            1,
            parse_single_uri(
                "wg://privKey@162.159.192.1:2408?publickey=pubKey&address=10.0.0.2/32&mtu=1480#DE%20WG"
            )
            .unwrap(),
            Some(30),
        );

        let mut prefs = AppPreferences {
            failover_mode: "graceful".to_string(),
            ..Default::default()
        };
        let (cfg_graceful, _) = build_singbox_config_with_opts(
            std::slice::from_ref(&wg),
            1,
            &prefs,
            10808,
            19090,
            "sec",
            true,
            "1.11.15",
        )
        .unwrap();
        assert_eq!(cfg_graceful["outbounds"][0]["interrupt_exist_connections"], false);
        assert_eq!(cfg_graceful["inbounds"][1]["mtu"], 1400);
        assert_eq!(cfg_graceful["outbounds"][1]["mtu"], 1420);

        prefs.failover_mode = "aggressive".to_string();
        let (cfg_aggressive, _) = build_singbox_config_with_opts(
            &[wg],
            1,
            &prefs,
            10808,
            19090,
            "sec",
            true,
            "1.11.15",
        )
        .unwrap();
        assert_eq!(cfg_aggressive["outbounds"][0]["interrupt_exist_connections"], true);
    }

    #[test]
    fn xray_ai_only_places_dns_module_rule_before_catch_all_and_skips_reality_fragment() {
        let reality = into_server_profile(
            1,
            1,
            parse_single_uri("vless://11111111-1111-1111-1111-111111111111@vpn.example.com:443?security=reality&pbk=pub123&sid=a1b2&sni=example.com#Reality").unwrap(),
            Some(25),
        );
        let mut prefs = AppPreferences::default();
        prefs.routing_mode = "ai_only".to_string();
        prefs.leak_guard.dpi_bypass_fragment = true;

        let cfg = build_xray_config_with_opts(&reality, &prefs, 10808, None, None, "1.8.24")
            .expect("xray config");
        let rules = cfg["routing"]["rules"].as_array().expect("rules array");
        let dns_idx = rules
            .iter()
            .position(|r| {
                r.get("inboundTag")
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().any(|t| t == "dns-module"))
                    .unwrap_or(false)
            })
            .expect("dns-module rule present");
        let catch_all_idx = rules
            .iter()
            .position(|r| r.get("network").and_then(|v| v.as_str()) == Some("tcp,udp"))
            .expect("ai_only catch-all rule present");
        assert!(dns_idx < catch_all_idx, "dns-module rule must precede catch-all direct rule");

        let outbounds = cfg["outbounds"].as_array().expect("outbounds");
        assert!(!outbounds.iter().any(|o| o["tag"] == "fragment-out"));

        prefs.routing_mode = "smart_bypass".to_string();
        let sb_cfg = build_xray_config_with_opts(&reality, &prefs, 10808, None, None, "1.8.24")
            .expect("smart_bypass xray config");
        let servers = sb_cfg["dns"]["servers"].as_array().expect("dns servers");
        assert!(servers.iter().any(|s| {
            s.get("address").and_then(|v| v.as_str()) == Some("localhost")
                && s.get("domains")
                    .and_then(|d| d.as_array())
                    .map(|a| a.iter().any(|x| x == "domain:ru"))
                    .unwrap_or(false)
        }));
    }

    #[test]
    fn singbox_configs_disable_ansi_log_colors() {
        let vless = into_server_profile(
            1,
            1,
            parse_single_uri("vless://11111111-1111-1111-1111-111111111111@vpn.example.com:443?security=tls&sni=vpn.example.com#TLS").unwrap(),
            Some(30),
        );
        let prefs = AppPreferences::default();
        let (main_cfg, _) = build_singbox_config_with_opts(
            &[vless.clone()],
            1,
            &prefs,
            10808,
            19090,
            "sec",
            false,
            "1.11.15",
        )
        .expect("main config");
        assert_eq!(main_cfg["log"]["disable_color"], true);

        let probe_cfg =
            build_probe_singbox_config_with_opts(&[vless.clone()], Some(10809), 19091, "sec", "1.11.15");
        assert_eq!(probe_cfg["log"]["disable_color"], true);

        let bridge_cfg = build_xray_tun_bridge_singbox_config(
            &vless,
            None,
            &prefs,
            10810,
            10808,
            19092,
            "sec",
            "1.11.15",
        );
        assert_eq!(bridge_cfg["log"]["disable_color"], true);
    }
}
