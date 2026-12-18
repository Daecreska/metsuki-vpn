use crate::parser::is_cdn_front_ip;
use crate::types::ServerProfile;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CdnIpBenchmark {
    pub ip: String,
    pub rtt_ms: u64,
    pub mbps: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CdnOptimizeReport {
    pub tested_ips: usize,
    pub healthy_ips: usize,
    pub updated_profiles: usize,
    pub best_ips: Vec<CdnIpBenchmark>,
}

/// Curated Cloudflare & Fastly IPv4 Anycast CIDR blocks (embedded static table).
const ANYCAST_CIDRS: &[([u8; 4], u8)] = &[
    // Cloudflare ranges
    ([104, 16, 0, 0], 13),
    ([104, 24, 0, 0], 14),
    ([104, 16, 132, 0], 24),
    ([104, 17, 32, 0], 20),
    ([104, 18, 0, 0], 20),
    ([104, 21, 0, 0], 20),
    ([172, 64, 0, 0], 13),
    ([172, 67, 128, 0], 20),
    ([162, 158, 0, 0], 15),
    ([162, 159, 36, 0], 24),
    ([162, 159, 46, 0], 24),
    ([162, 159, 192, 0], 20),
    ([173, 245, 48, 0], 20),
    ([103, 21, 244, 0], 22),
    ([103, 22, 200, 0], 22),
    ([103, 31, 4, 0], 22),
    ([141, 101, 64, 0], 18),
    ([108, 162, 192, 0], 18),
    ([190, 93, 240, 0], 20),
    ([188, 114, 96, 0], 20),
    ([197, 234, 240, 0], 22),
    ([198, 41, 128, 0], 17),
    ([131, 0, 72, 0], 22),
    // Fastly ranges
    ([151, 101, 1, 0], 24),
    ([151, 101, 65, 0], 24),
    ([151, 101, 129, 0], 24),
    ([151, 101, 193, 0], 24),
    ([199, 232, 0, 0], 16),
    ([23, 235, 32, 0], 20),
    ([43, 249, 72, 0], 22),
    ([103, 244, 50, 0], 24),
    ([103, 245, 222, 0], 23),
    ([103, 245, 224, 0], 24),
    ([104, 156, 80, 0], 20),
    ([140, 248, 64, 0], 18),
    ([140, 248, 128, 0], 17),
    ([146, 75, 0, 0], 17),
    ([157, 52, 64, 0], 18),
    ([167, 82, 0, 0], 17),
    ([167, 82, 128, 0], 20),
    ([167, 82, 160, 0], 20),
    ([167, 82, 224, 0], 20),
    ([172, 111, 64, 0], 18),
    ([185, 31, 16, 0], 22),
    ([199, 27, 72, 0], 21),
];

fn sample_ip_from_cidr(base: [u8; 4], prefix: u8, seed: u64) -> Ipv4Addr {
    let base_u32 = u32::from_be_bytes(base);
    let host_bits = 32u32.saturating_sub(prefix as u32);
    if host_bits <= 1 {
        return Ipv4Addr::from(base_u32);
    }
    let mask = if prefix == 0 {
        0u32
    } else {
        !0u32 << host_bits
    };
    let network = base_u32 & mask;
    let max_hosts = (1u64 << host_bits).saturating_sub(2).max(1);
    let offset = 1u64 + (seed % max_hosts);
    let ip_u32 = network | (offset as u32);
    // Avoid .0 or .255 final octet to sidestep routers/broadcast quirks
    let mut octets = ip_u32.to_be_bytes();
    if octets[3] == 0 {
        octets[3] = 2;
    } else if octets[3] == 255 {
        octets[3] = 254;
    }
    Ipv4Addr::from(octets)
}

pub fn generate_candidate_anycast_ips(target_count: usize) -> Vec<Ipv4Addr> {
    let mut rng = (Utc::now().timestamp_nanos_opt().unwrap_or(1_700_000_000) as u64)
        ^ 0x9E37_79B9_7F4A_7C15;
    let mut ips = Vec::with_capacity(target_count.max(ANYCAST_CIDRS.len()));

    for (idx, &(base, prefix)) in ANYCAST_CIDRS.iter().enumerate() {
        rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407 ^ idx as u64);
        let ip = sample_ip_from_cidr(base, prefix, rng >> 16);
        if !ips.contains(&ip) {
            ips.push(ip);
        }
    }

    // Add a second pass from primary Cloudflare Anycast blocks for extra diversity
    while ips.len() < target_count {
        let idx = (rng as usize) % 23; // Cloudflare blocks
        rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let (base, prefix) = ANYCAST_CIDRS[idx];
        let ip = sample_ip_from_cidr(base, prefix, rng >> 12);
        if !ips.contains(&ip) {
            ips.push(ip);
        }
    }

    ips.truncate(target_count);
    ips
}

pub fn is_cdn_capable_profile(profile: &ServerProfile) -> bool {
    if is_cdn_front_ip(&profile.address) || is_cdn_front_ip(&profile.original_address) {
        return true;
    }
    let Some(obj) = profile.singbox_outbound.as_object() else {
        return false;
    };
    let tls_enabled = obj
        .get("tls")
        .and_then(|t| t.get("enabled"))
        .and_then(|b| b.as_bool())
        .unwrap_or(false);
    let reality_enabled = obj
        .get("tls")
        .and_then(|t| t.get("reality"))
        .and_then(|r| r.get("enabled"))
        .and_then(|b| b.as_bool())
        .unwrap_or(false);
    if !tls_enabled || reality_enabled {
        return false;
    }

    let net = obj
        .get("transport")
        .and_then(|t| t.get("type"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !matches!(net.as_str(), "ws" | "httpupgrade" | "grpc" | "xhttp" | "splithttp") {
        return false;
    }

    let has_host_header = obj
        .get("transport")
        .and_then(|t| {
            t.get("headers")
                .and_then(|h| h.get("Host"))
                .or_else(|| t.get("host"))
        })
        .and_then(|v| v.as_str())
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let has_domain_sni = !profile.sni.trim().is_empty() && profile.sni.parse::<IpAddr>().is_err();

    has_host_header || has_domain_sni
}

async fn probe_single_anycast_ip(ip: Ipv4Addr) -> Option<CdnIpBenchmark> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(1600))
        .connect_timeout(Duration::from_millis(900))
        .resolve("speed.cloudflare.com", SocketAddr::new(IpAddr::V4(ip), 443))
        .build()
        .ok()?;

    let started = Instant::now();
    let resp = client
        .get("https://speed.cloudflare.com/__down?bytes=65536")
        .header("User-Agent", "Sutemi-CDN-Probe/2.0")
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let ttfb_ms = started.elapsed().as_millis().max(1) as u64;
    let body = resp.bytes().await.ok()?;
    let total_secs = started.elapsed().as_secs_f64().max(0.01);
    let mbps = (body.len() as f64 * 8.0) / (total_secs * 1_000_000.0);

    Some(CdnIpBenchmark {
        ip: ip.to_string(),
        rtt_ms: ttfb_ms,
        mbps: (mbps * 100.0).round() / 100.0,
    })
}

pub async fn benchmark_anycast_ips(sample_size: usize) -> Vec<CdnIpBenchmark> {
    let candidates = generate_candidate_anycast_ips(sample_size.clamp(24, 96));
    let sem = Arc::new(Semaphore::new(20));
    let mut handles = Vec::with_capacity(candidates.len());

    for ip in candidates {
        let permit_sem = Arc::clone(&sem);
        handles.push(tokio::spawn(async move {
            let _permit = permit_sem.acquire_owned().await.ok()?;
            probe_single_anycast_ip(ip).await
        }));
    }

    let mut results = Vec::new();
    for h in handles {
        if let Ok(Some(item)) = h.await {
            results.push(item);
        }
    }

    results.sort_by(|a, b| {
        let score_a = a.mbps / (a.rtt_ms as f64 + 25.0);
        let score_b = b.mbps / (b.rtt_ms as f64 + 25.0);
        score_b
            .partial_cmp(&score_a)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.rtt_ms.cmp(&b.rtt_ms))
    });
    results
}

/// Applies optimal CDN Anycast IPs round-robin to CDN-fronted profiles (`ws`/`httpupgrade`/`grpc`/`xhttp` + TLS)
/// while strictly preserving `sni`, `tls.server_name`, and `transport.headers.Host`/`transport.host`.
pub fn apply_optimized_cdn_ips(
    profiles: &mut [ServerProfile],
    best_ips: &[CdnIpBenchmark],
) -> usize {
    if best_ips.is_empty() {
        return 0;
    }
    let mut updated = 0usize;
    let mut idx = 0usize;
    for p in profiles.iter_mut() {
        if !is_cdn_capable_profile(p) {
            continue;
        }
        let chosen = &best_ips[idx % best_ips.len()];
        idx += 1;

        if p.original_address.trim().is_empty() {
            p.original_address = p.address.clone();
        }
        p.address = chosen.ip.clone();
        if let Some(obj) = p.singbox_outbound.as_object_mut() {
            obj.insert("server".into(), json!(chosen.ip));
        }
        updated += 1;
    }
    updated
}

pub fn rollback_cdn_ips(profiles: &mut [ServerProfile]) -> usize {
    let mut restored = 0usize;
    for p in profiles.iter_mut() {
        let orig = p.original_address.trim().to_string();
        if orig.is_empty() {
            continue;
        }
        p.address = orig.clone();
        if let Some(obj) = p.singbox_outbound.as_object_mut() {
            obj.insert("server".into(), json!(orig));
        }
        p.original_address.clear();
        restored += 1;
    }
    restored
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::{into_server_profile, parse_single_uri};

    #[test]
    fn cdn_optimizer_replaces_server_ip_without_altering_sni_or_host() {
        let parsed = parse_single_uri(
            "vless://11111111-1111-1111-1111-111111111111@edge.example.com:443?security=tls&type=ws&host=ws.example.com&sni=ws.example.com&path=%2Fws#DE%20CDN"
        )
        .unwrap();
        let mut profiles = vec![into_server_profile(1, 1, parsed, Some(80))];
        assert!(is_cdn_capable_profile(&profiles[0]));

        let best = vec![CdnIpBenchmark {
            ip: "104.18.12.34".to_string(),
            rtt_ms: 28,
            mbps: 92.5,
        }];
        let changed = apply_optimized_cdn_ips(&mut profiles, &best);
        assert_eq!(changed, 1);
        assert_eq!(profiles[0].original_address, "edge.example.com");
        assert_eq!(profiles[0].address, "104.18.12.34");
        assert_eq!(profiles[0].singbox_outbound["server"], "104.18.12.34");
        assert_eq!(profiles[0].sni, "ws.example.com");
        assert_eq!(profiles[0].singbox_outbound["tls"]["server_name"], "ws.example.com");
        assert_eq!(
            profiles[0].singbox_outbound["transport"]["headers"]["Host"],
            "ws.example.com"
        );

        let rolled_back = rollback_cdn_ips(&mut profiles);
        assert_eq!(rolled_back, 1);
        assert_eq!(profiles[0].address, "edge.example.com");
        assert_eq!(profiles[0].singbox_outbound["server"], "edge.example.com");
        assert!(profiles[0].original_address.is_empty());
    }
}
