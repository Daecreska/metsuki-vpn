use crate::country::country_tier_score;
use crate::types::{AppPreferences, ServerProfile};
use serde_json::{json, Map, Value};
use std::collections::HashSet;

pub const TAG_MAIN_TUNNEL: &str = "Main-Tunnel";
pub const TAG_DIRECT: &str = "direct";
pub const TAG_BLOCK: &str = "block";
pub const TAG_DNS_OUT: &str = "dns-out";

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

/// Builds a compact outbound pool starting with the active server plus the healthiest standby backups
/// so silent zero-drop failover can switch tunnels via Clash API without restarting the core.
pub fn compute_standby_pool(
    profiles: &[ServerProfile],
    primary_id: i64,
) -> (Vec<i64>, Vec<ServerProfile>) {
    let mut pool: Vec<ServerProfile> = Vec::new();
    let mut seen = HashSet::new();

    if let Some(primary) = profiles.iter().find(|p| p.id == primary_id) {
        seen.insert(primary.id);
        pool.push(primary.clone());
    }

    let mut rest: Vec<&ServerProfile> = profiles
        .iter()
        .filter(|p| !seen.contains(&p.id))
        .collect();
    rest.sort_by_key(|p| {
        let lat = node_latency_sort(p);
        let tier_bonus = country_tier_score(&p.country) as i64 * 2;
        lat - tier_bonus
    });

    for p in rest {
        if pool.len() >= 12 {
            break;
        }
        seen.insert(p.id);
        pool.push(p.clone());
    }

    let standby_ids: Vec<i64> = pool
        .iter()
        .skip(1)
        .filter(|p| p.latency.map(|l| l > 0).unwrap_or(true))
        .take(2)
        .map(|p| p.id)
        .collect();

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
                // sing-box requires uTLS to be enabled whenever Reality is enabled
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

    // 2. Protocol-specific fixes
    match kind.as_str() {
        "vless" => {
            if let Some(flow_raw) = obj.get("flow").and_then(|v| v.as_str()).map(|s| s.trim().to_string()) {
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
            if let Some(method) = obj.get("method").and_then(|v| v.as_str()).map(|s| s.trim().to_ascii_lowercase()) {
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
        _ => {}
    }
}

pub fn prepare_outbound(profile: &ServerProfile, strict_tls: bool) -> Value {
    let mut obj = match profile.singbox_outbound.as_object() {
        Some(m) => m.clone(),
        None => Map::new(),
    };
    obj.insert("tag".into(), json!(node_tag(profile.id)));
    sanitize_singbox_outbound(&mut obj, strict_tls);
    Value::Object(obj)
}

/// Builds a clean, reliable sing-box configuration:
/// - All traffic routes through the selected active server (`Main-Tunnel`).
/// - Only private/LAN (RFC1918) networks bypass the tunnel (`ip_is_private -> direct`).
/// - Silent standby failover pool remains loaded in `Main-Tunnel` selector for zero-drop recovery.
/// - Leak Guard (DoH inside tunnel, optional IPv6 block, optional Ad/Tracker block) stays active under the hood.
pub fn build_singbox_config(
    profiles: &[ServerProfile],
    primary_id: i64,
    prefs: &AppPreferences,
    mixed_port: u16,
    clash_port: u16,
    clash_secret: &str,
    tun_enabled: bool,
) -> Result<(Value, Vec<i64>), String> {
    let (standby_ids, pool) = compute_standby_pool(profiles, primary_id);
    if pool.is_empty() {
        return Err("No valid server profile available to build sing-box configuration".into());
    }

    let all_node_tags: Vec<String> = pool.iter().map(|p| node_tag(p.id)).collect();
    let main_default = all_node_tags[0].clone();

    let mut outbounds: Vec<Value> = Vec::with_capacity(pool.len() + 4);
    outbounds.push(json!({
        "type": "selector",
        "tag": TAG_MAIN_TUNNEL,
        "outbounds": all_node_tags,
        "default": main_default,
        "interrupt_exist_connections": false
    }));

    for p in &pool {
        outbounds.push(prepare_outbound(p, prefs.strict_tls_default));
    }

    outbounds.push(json!({ "type": "direct", "tag": TAG_DIRECT }));
    outbounds.push(json!({ "type": "block", "tag": TAG_BLOCK }));
    outbounds.push(json!({ "type": "dns", "tag": TAG_DNS_OUT }));

    let mut inbounds: Vec<Value> = vec![json!({
        "type": "mixed",
        "tag": "mixed-in",
        "listen": "127.0.0.1",
        "listen_port": mixed_port,
        "sniff": true,
        "sniff_override_destination": false
    })];

    if tun_enabled {
        inbounds.push(json!({
            "type": "tun",
            "tag": "tun-in",
            "interface_name": "sutemi-tun0",
            "inet4_address": "172.19.0.1/30",
            "mtu": 1400,
            "auto_route": true,
            "strict_route": true,
            "stack": "gvisor",
            "sniff": true,
            "sniff_override_destination": false
        }));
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

    let mut dns_rules: Vec<Value> = vec![json!({
        "outbound": "any",
        "server": "dns-bootstrap"
    })];
    if prefs.leak_guard.block_ads_trackers {
        dns_rules.push(json!({
            "domain_suffix": AD_TRACKER_DOMAINS,
            "server": "dns-block",
            "disable_cache": true
        }));
    }

    let dns = json!({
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
                "address": "1.1.1.1",
                "strategy": "ipv4_only",
                "detour": TAG_DIRECT
            },
            {
                "tag": "dns-block",
                "address": "rcode://success"
            }
        ],
        "rules": dns_rules,
        "final": "dns-remote",
        "strategy": dns_strategy,
        "independent_cache": true
    });

    let mut route_rules: Vec<Value> = vec![
        json!({ "protocol": "dns", "outbound": TAG_DNS_OUT }),
        json!({ "ip_is_private": true, "outbound": TAG_DIRECT }),
    ];

    if prefs.leak_guard.block_ipv6 {
        route_rules.push(json!({
            "ip_cidr": ["::/0"],
            "outbound": TAG_BLOCK
        }));
    }

    if prefs.leak_guard.block_ads_trackers {
        route_rules.push(json!({
            "domain_suffix": AD_TRACKER_DOMAINS,
            "outbound": TAG_BLOCK
        }));
    }

    let config = json!({
        "log": {
            "level": "info",
            "timestamp": true
        },
        "dns": dns,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "auto_detect_interface": true,
            "final": TAG_MAIN_TUNNEL,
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

/// Builds a lightweight sing-box config solely for real Clash-API latency probing of a batch of profiles.
pub fn build_probe_singbox_config(
    profiles: &[ServerProfile],
    clash_port: u16,
    clash_secret: &str,
) -> Value {
    let mut outbounds: Vec<Value> = Vec::with_capacity(profiles.len() + 2);
    for p in profiles {
        outbounds.push(prepare_outbound(p, false));
    }
    outbounds.push(json!({ "type": "direct", "tag": TAG_DIRECT }));

    json!({
        "log": { "level": "warn", "timestamp": false },
        "dns": {
            "servers": [
                { "tag": "dns-direct", "address": "1.1.1.1", "detour": TAG_DIRECT }
            ],
            "strategy": "ipv4_only"
        },
        "inbounds": [],
        "outbounds": outbounds,
        "route": {
            "auto_detect_interface": true,
            "final": TAG_DIRECT
        },
        "experimental": {
            "clash_api": {
                "external_controller": format!("127.0.0.1:{clash_port}"),
                "secret": clash_secret
            }
        }
    })
}

/// Builds a clean standalone Xray-core JSON configuration when the user selects `CoreKind::Xray`.
/// All traffic goes through the selected active server with only LAN/RFC1918 private networks bypassed.
pub fn build_xray_config(
    profile: &ServerProfile,
    prefs: &AppPreferences,
    mixed_port: u16,
) -> Result<Value, String> {
    let sb = profile
        .singbox_outbound
        .as_object()
        .ok_or_else(|| "Invalid outbound configuration for Xray".to_string())?;
    let kind = sb.get("type").and_then(|v| v.as_str()).unwrap_or("");

    let mut stream_settings = Map::new();
    let net = sb
        .get("transport")
        .and_then(|t| t.get("type"))
        .and_then(|v| v.as_str())
        .unwrap_or("tcp");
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
        stream_settings.insert("grpcSettings".into(), json!({ "serviceName": svc }));
    }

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
                if reality.get("enabled").and_then(|b| b.as_bool()).unwrap_or(false) {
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
                stream_settings.insert("security".into(), json!("tls"));
                stream_settings.insert(
                    "tlsSettings".into(),
                    json!({
                        "serverName": sni,
                        "fingerprint": fp,
                        "allowInsecure": allow_insecure
                    }),
                );
            }
        }
    }

    let outbound = match kind {
        "vless" => {
            let uuid = sb.get("uuid").and_then(|v| v.as_str()).unwrap_or("");
            let flow = sb.get("flow").and_then(|v| v.as_str()).unwrap_or("");
            json!({
                "tag": TAG_MAIN_TUNNEL,
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": profile.address,
                        "port": profile.port,
                        "users": [{
                            "id": uuid,
                            "encryption": "none",
                            "flow": flow
                        }]
                    }]
                },
                "streamSettings": Value::Object(stream_settings)
            })
        }
        "vmess" => {
            let uuid = sb.get("uuid").and_then(|v| v.as_str()).unwrap_or("");
            let scy = sb.get("security").and_then(|v| v.as_str()).unwrap_or("auto");
            json!({
                "tag": TAG_MAIN_TUNNEL,
                "protocol": "vmess",
                "settings": {
                    "vnext": [{
                        "address": profile.address,
                        "port": profile.port,
                        "users": [{
                            "id": uuid,
                            "security": scy
                        }]
                    }]
                },
                "streamSettings": Value::Object(stream_settings)
            })
        }
        "trojan" => {
            let password = sb.get("password").and_then(|v| v.as_str()).unwrap_or("");
            json!({
                "tag": TAG_MAIN_TUNNEL,
                "protocol": "trojan",
                "settings": {
                    "servers": [{
                        "address": profile.address,
                        "port": profile.port,
                        "password": password
                    }]
                },
                "streamSettings": Value::Object(stream_settings)
            })
        }
        "shadowsocks" => {
            let method = sb.get("method").and_then(|v| v.as_str()).unwrap_or("aes-256-gcm");
            let password = sb.get("password").and_then(|v| v.as_str()).unwrap_or("");
            json!({
                "tag": TAG_MAIN_TUNNEL,
                "protocol": "shadowsocks",
                "settings": {
                    "servers": [{
                        "address": profile.address,
                        "port": profile.port,
                        "method": method,
                        "password": password
                    }]
                }
            })
        }
        other => {
            return Err(format!(
                "Protocol '{other}' requires sing-box core. Switch Core to sing-box for Hysteria2/TUIC."
            ));
        }
    };

    let mut rules: Vec<Value> = vec![json!({
        "type": "field",
        "ip": ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
        "outboundTag": TAG_DIRECT
    })];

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

    Ok(json!({
        "log": { "loglevel": "warning" },
        "dns": {
            "servers": [
                if prefs.leak_guard.force_doh { "https+local://1.1.1.1/dns-query" } else { "1.1.1.1" }
            ]
        },
        "inbounds": [
            {
                "tag": "http-in",
                "listen": "127.0.0.1",
                "port": mixed_port,
                "protocol": "http",
                "sniffing": { "enabled": true, "destOverride": ["http", "tls"] }
            }
        ],
        "outbounds": [
            outbound,
            { "tag": TAG_DIRECT, "protocol": "freedom" },
            { "tag": TAG_BLOCK, "protocol": "blackhole" }
        ],
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": rules
        }
    }))
}
