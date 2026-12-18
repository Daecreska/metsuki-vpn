use crate::parser::is_cdn_front_ip;
use crate::types::ServerProfile;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CdnProvider {
    Cloudflare,
    Fastly,
    Unknown,
}

fn default_cdn_provider() -> CdnProvider {
    CdnProvider::Cloudflare
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CdnIpBenchmark {
    pub ip: String,
    #[serde(default = "default_cdn_provider")]
    pub provider: CdnProvider,
    pub rtt_ms: u64,
    #[serde(default)]
    pub ttfb_ms: u64,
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

/// Curated Cloudflare IPv4 Anycast CIDR blocks.
const CLOUDFLARE_CIDRS: &[([u8; 4], u8)] = &[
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
];

/// Curated Fastly IPv4 Anycast CIDR blocks.
const FASTLY_CIDRS: &[([u8; 4], u8)] = &[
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

fn ip_in_cidr(ip: Ipv4Addr, base: [u8; 4], prefix: u8) -> bool {
    let host_bits = 32u32.saturating_sub(prefix as u32);
    let mask = if prefix == 0 { 0u32 } else { !0u32 << host_bits };
    (u32::from(ip) & mask) == (u32::from_be_bytes(base) & mask)
}

pub fn classify_ip_cdn_provider(ip: IpAddr) -> CdnProvider {
    let IpAddr::V4(v4) = ip else {
        return CdnProvider::Unknown;
    };
    if CLOUDFLARE_CIDRS
        .iter()
        .any(|&(base, prefix)| ip_in_cidr(v4, base, prefix))
    {
        return CdnProvider::Cloudflare;
    }
    if FASTLY_CIDRS
        .iter()
        .any(|&(base, prefix)| ip_in_cidr(v4, base, prefix))
    {
        return CdnProvider::Fastly;
    }
    CdnProvider::Unknown
}

pub fn classify_host_str_cdn_provider(raw: &str) -> CdnProvider {
    let clean = raw
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if clean.is_empty() {
        return CdnProvider::Unknown;
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return classify_ip_cdn_provider(ip);
    }
    if clean == "cloudflare.com"
        || clean.ends_with(".cloudflare.com")
        || clean.ends_with(".cloudflare.net")
        || clean.ends_with(".workers.dev")
        || clean.ends_with(".pages.dev")
        || clean.ends_with(".trycloudflare.com")
    {
        return CdnProvider::Cloudflare;
    }
    if clean == "fastly.net"
        || clean == "fastly.com"
        || clean.ends_with(".fastly.net")
        || clean.ends_with(".fastlylb.net")
        || clean.ends_with(".global.ssl.fastly.net")
        || clean.ends_with(".fastly.com")
    {
        return CdnProvider::Fastly;
    }
    CdnProvider::Unknown
}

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
    let mut octets = ip_u32.to_be_bytes();
    if octets[3] == 0 {
        octets[3] = 2;
    } else if octets[3] == 255 {
        octets[3] = 254;
    }
    Ipv4Addr::from(octets)
}

fn sample_from_table(
    table: &[([u8; 4], u8)],
    target_count: usize,
    seed_salt: u64,
) -> Vec<Ipv4Addr> {
    if table.is_empty() || target_count == 0 {
        return Vec::new();
    }
    let mut rng = (Utc::now().timestamp_nanos_opt().unwrap_or(1_700_000_000) as u64)
        ^ 0x9E37_79B9_7F4A_7C15
        ^ seed_salt;
    let mut ips = Vec::with_capacity(target_count);

    for (idx, &(base, prefix)) in table.iter().enumerate() {
        if ips.len() >= target_count {
            break;
        }
        rng = rng
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407 ^ idx as u64);
        let ip = sample_ip_from_cidr(base, prefix, rng >> 16);
        if !ips.contains(&ip) {
            ips.push(ip);
        }
    }

    let mut guard = 0usize;
    while ips.len() < target_count && guard < target_count * 6 {
        guard += 1;
        rng = rng
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let idx = (rng as usize) % table.len();
        let (base, prefix) = table[idx];
        let ip = sample_ip_from_cidr(base, prefix, rng >> 12);
        if !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    ips
}

pub fn generate_candidate_anycast_ips_by_provider(
    cf_count: usize,
    fastly_count: usize,
) -> Vec<(CdnProvider, Ipv4Addr)> {
    let cf = sample_from_table(CLOUDFLARE_CIDRS, cf_count, 0xC10D_F1A4);
    let fl = sample_from_table(FASTLY_CIDRS, fastly_count, 0xFA57_1EED);
    let mut out = Vec::with_capacity(cf.len() + fl.len());
    out.extend(cf.into_iter().map(|ip| (CdnProvider::Cloudflare, ip)));
    out.extend(fl.into_iter().map(|ip| (CdnProvider::Fastly, ip)));
    out
}

pub fn generate_candidate_anycast_ips(target_count: usize) -> Vec<Ipv4Addr> {
    let total = target_count.max(1);
    let cf_count = (total * 7 / 10).max(1);
    let fastly_count = total.saturating_sub(cf_count);
    generate_candidate_anycast_ips_by_provider(cf_count, fastly_count)
        .into_iter()
        .map(|(_, ip)| ip)
        .collect()
}

fn extract_transport_host(profile: &ServerProfile) -> Option<String> {
    profile
        .singbox_outbound
        .as_object()
        .and_then(|obj| obj.get("transport"))
        .and_then(|t| {
            t.get("headers")
                .and_then(|h| h.get("Host"))
                .or_else(|| t.get("host"))
        })
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn is_cdn_capable_profile(profile: &ServerProfile) -> bool {
    if is_cdn_front_ip(&profile.address)
        || is_cdn_front_ip(&profile.original_address)
        || detect_profile_cdn_provider_static(profile) != CdnProvider::Unknown
    {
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

    let has_host_header = extract_transport_host(profile).is_some();
    let has_domain_sni = !profile.sni.trim().is_empty() && profile.sni.parse::<IpAddr>().is_err();

    has_host_header || has_domain_sni
}

pub fn detect_profile_cdn_provider_static(profile: &ServerProfile) -> CdnProvider {
    for candidate in [&profile.original_address, &profile.address] {
        let p = classify_host_str_cdn_provider(candidate);
        if p != CdnProvider::Unknown {
            return p;
        }
    }
    let sni_provider = classify_host_str_cdn_provider(&profile.sni);
    if sni_provider != CdnProvider::Unknown {
        return sni_provider;
    }
    if let Some(host_hdr) = extract_transport_host(profile) {
        let hdr_provider = classify_host_str_cdn_provider(&host_hdr);
        if hdr_provider != CdnProvider::Unknown {
            return hdr_provider;
        }
    }
    CdnProvider::Unknown
}

pub fn is_port_compatible_with_cdn(provider: CdnProvider, port: u16) -> bool {
    match provider {
        CdnProvider::Fastly => matches!(port, 80 | 443),
        CdnProvider::Cloudflare => matches!(
            port,
            80 | 8080 | 8880 | 2052 | 2082 | 2086 | 2095 | 443 | 2053 | 2083 | 2087 | 2096 | 8443
        ),
        CdnProvider::Unknown => false,
    }
}

pub async fn resolve_profile_cdn_providers(
    profiles: &[ServerProfile],
) -> HashMap<i64, CdnProvider> {
    let mut map = HashMap::new();
    let mut pending_by_host: HashMap<String, (u16, Vec<i64>)> = HashMap::new();

    for p in profiles {
        if !is_cdn_capable_profile(p) {
            continue;
        }
        let static_guess = detect_profile_cdn_provider_static(p);
        if static_guess != CdnProvider::Unknown {
            map.insert(p.id, static_guess);
            continue;
        }

        let host_candidate = if !p.original_address.trim().is_empty() {
            p.original_address.trim().to_string()
        } else {
            p.address.trim().to_string()
        };
        let lookup_host_str = if host_candidate.parse::<IpAddr>().is_err() && !host_candidate.is_empty()
        {
            host_candidate
        } else if !p.sni.trim().is_empty() && p.sni.trim().parse::<IpAddr>().is_err() {
            p.sni.trim().to_string()
        } else if let Some(h) = extract_transport_host(p).filter(|h| h.parse::<IpAddr>().is_err()) {
            h
        } else {
            map.insert(p.id, CdnProvider::Unknown);
            continue;
        };

        let key = lookup_host_str.to_ascii_lowercase();
        pending_by_host
            .entry(key)
            .or_insert_with(|| (p.port, Vec::new()))
            .1
            .push(p.id);
    }

    if !pending_by_host.is_empty() {
        let sem = Arc::new(Semaphore::new(16));
        let mut join_set = tokio::task::JoinSet::new();
        for (host, (port, ids)) in pending_by_host {
            let permit_sem = Arc::clone(&sem);
            join_set.spawn(async move {
                let _permit = permit_sem.acquire_owned().await.ok();
                let resolved_provider = match tokio::time::timeout(
                    Duration::from_millis(1400),
                    tokio::net::lookup_host((host.as_str(), port.max(443))),
                )
                .await
                {
                    Ok(Ok(addrs)) => addrs
                        .map(|sa| classify_ip_cdn_provider(sa.ip()))
                        .find(|&prov| prov != CdnProvider::Unknown)
                        .unwrap_or(CdnProvider::Unknown),
                    _ => CdnProvider::Unknown,
                };
                (ids, resolved_provider)
            });
        }
        while let Some(Ok((ids, prov))) = join_set.join_next().await {
            for id in ids {
                map.insert(id, prov);
            }
        }
    }

    map
}

async fn probe_provider_anycast_ip(provider: CdnProvider, ip: Ipv4Addr) -> Option<CdnIpBenchmark> {
    if classify_ip_cdn_provider(IpAddr::V4(ip)) != provider {
        return None;
    }

    let (host, url) = match provider {
        CdnProvider::Cloudflare => (
            "speed.cloudflare.com",
            "https://speed.cloudflare.com/__down?bytes=262144",
        ),
        CdnProvider::Fastly => (
            "fastly.jsdelivr.net",
            "https://fastly.jsdelivr.net/npm/jquery@3.7.1/dist/jquery.min.js",
        ),
        CdnProvider::Unknown => return None,
    };

    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(5000))
        .connect_timeout(Duration::from_millis(900))
        .resolve(host, SocketAddr::new(IpAddr::V4(ip), 443))
        .build()
        .ok()?;

    let req_started = Instant::now();
    let mut resp = client
        .get(url)
        .header("User-Agent", "Sutemi-CDN-Probe/2.0")
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let ttfb_ms = req_started.elapsed().as_millis().max(1) as u64;
    let transfer_started = Instant::now();
    let deadline = transfer_started + Duration::from_millis(4500);
    let mut total_bytes: usize = 0;
    while Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(rem, resp.chunk()).await {
            Ok(Ok(Some(chunk))) => total_bytes += chunk.len(),
            _ => break,
        }
    }
    if total_bytes < 4096 {
        return None;
    }
    let transfer_secs = transfer_started.elapsed().as_secs_f64().max(0.015);
    let mbps = (total_bytes as f64 * 8.0) / (transfer_secs * 1_000_000.0);

    Some(CdnIpBenchmark {
        ip: ip.to_string(),
        provider,
        rtt_ms: ttfb_ms,
        ttfb_ms,
        mbps: (mbps * 100.0).round() / 100.0,
    })
}

pub async fn benchmark_anycast_ips(sample_size: usize) -> Vec<CdnIpBenchmark> {
    let clamped = sample_size.clamp(24, 96);
    let cf_count = (clamped * 7 / 10).max(16);
    let fastly_count = clamped.saturating_sub(cf_count).max(8);
    let candidates = generate_candidate_anycast_ips_by_provider(cf_count, fastly_count);
    let sem = Arc::new(Semaphore::new(20));
    let mut handles = Vec::with_capacity(candidates.len());

    for (provider, ip) in candidates {
        let permit_sem = Arc::clone(&sem);
        handles.push(tokio::spawn(async move {
            let _permit = permit_sem.acquire_owned().await.ok()?;
            probe_provider_anycast_ip(provider, ip).await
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

/// Applies optimal CDN Anycast IPs round-robin strictly matching each profile's detected CDN provider
/// (Cloudflare -> Cloudflare IP, Fastly -> Fastly IP; Unknown non-CDN hosts are left untouched)
/// while preserving `sni`, `tls.server_name`, and `transport.headers.Host`/`transport.host`.
pub fn apply_optimized_cdn_ips_with_providers(
    profiles: &mut [ServerProfile],
    best_ips: &[CdnIpBenchmark],
    detected_providers: &HashMap<i64, CdnProvider>,
) -> usize {
    if best_ips.is_empty() {
        return 0;
    }

    let cf_ips: Vec<&CdnIpBenchmark> = best_ips
        .iter()
        .filter(|b| b.provider == CdnProvider::Cloudflare)
        .collect();
    let fastly_ips: Vec<&CdnIpBenchmark> = best_ips
        .iter()
        .filter(|b| b.provider == CdnProvider::Fastly)
        .collect();

    let mut updated = 0usize;
    let mut cf_idx = 0usize;
    let mut fastly_idx = 0usize;

    for p in profiles.iter_mut() {
        if !is_cdn_capable_profile(p) {
            continue;
        }
        let provider = detected_providers
            .get(&p.id)
            .copied()
            .filter(|&prov| prov != CdnProvider::Unknown)
            .unwrap_or_else(|| detect_profile_cdn_provider_static(p));

        if !is_port_compatible_with_cdn(provider, p.port) {
            continue;
        }

        let chosen = match provider {
            CdnProvider::Cloudflare => {
                if cf_ips.is_empty() {
                    continue;
                }
                let item = cf_ips[cf_idx % cf_ips.len()];
                cf_idx += 1;
                item
            }
            CdnProvider::Fastly => {
                if fastly_ips.is_empty() {
                    continue;
                }
                let item = fastly_ips[fastly_idx % fastly_ips.len()];
                fastly_idx += 1;
                item
            }
            CdnProvider::Unknown => continue,
        };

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

pub fn apply_optimized_cdn_ips(
    profiles: &mut [ServerProfile],
    best_ips: &[CdnIpBenchmark],
) -> usize {
    apply_optimized_cdn_ips_with_providers(profiles, best_ips, &HashMap::new())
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
    fn cdn_optimizer_matches_provider_and_preserves_sni_host_and_direct_nodes() {
        let cf_parsed = parse_single_uri(
            "vless://11111111-1111-1111-1111-111111111111@cf.workers.dev:443?security=tls&type=ws&host=cf.workers.dev&sni=cf.workers.dev&path=%2Fws#CF%20CDN"
        )
        .unwrap();
        let fastly_parsed = parse_single_uri(
            "vless://22222222-2222-2222-2222-222222222222@edge.fastly.net:443?security=tls&type=ws&host=edge.fastly.net&sni=edge.fastly.net&path=%2Fws#Fastly%20CDN"
        )
        .unwrap();
        let direct_parsed = parse_single_uri(
            "vless://33333333-3333-3333-3333-333333333333@direct-vps.example.com:443?security=tls&type=ws&host=direct-vps.example.com&sni=direct-vps.example.com&path=%2Fws#Unknown%20CDN"
        )
        .unwrap();

        let mut profiles = vec![
            into_server_profile(1, 1, cf_parsed, Some(80)),
            into_server_profile(2, 1, fastly_parsed, Some(90)),
            into_server_profile(3, 1, direct_parsed, Some(70)),
        ];
        assert_eq!(detect_profile_cdn_provider_static(&profiles[0]), CdnProvider::Cloudflare);
        assert_eq!(detect_profile_cdn_provider_static(&profiles[1]), CdnProvider::Fastly);
        assert_eq!(detect_profile_cdn_provider_static(&profiles[2]), CdnProvider::Unknown);

        let best = vec![
            CdnIpBenchmark {
                ip: "104.18.12.34".to_string(),
                provider: CdnProvider::Cloudflare,
                rtt_ms: 28,
                ttfb_ms: 28,
                mbps: 92.5,
            },
            CdnIpBenchmark {
                ip: "151.101.65.10".to_string(),
                provider: CdnProvider::Fastly,
                rtt_ms: 31,
                ttfb_ms: 31,
                mbps: 88.0,
            },
        ];
        let changed = apply_optimized_cdn_ips(&mut profiles, &best);
        assert_eq!(changed, 2);

        // Cloudflare profile only receives Cloudflare IP and preserves SNI/Host
        assert_eq!(profiles[0].original_address, "cf.workers.dev");
        assert_eq!(profiles[0].address, "104.18.12.34");
        assert_eq!(profiles[0].sni, "cf.workers.dev");
        assert_eq!(
            profiles[0].singbox_outbound["transport"]["headers"]["Host"],
            "cf.workers.dev"
        );

        // Fastly profile only receives Fastly IP
        assert_eq!(profiles[1].original_address, "edge.fastly.net");
        assert_eq!(profiles[1].address, "151.101.65.10");

        // Unknown / non-CDN profile is left completely untouched
        assert_eq!(profiles[2].address, "direct-vps.example.com");
        assert!(profiles[2].original_address.is_empty());

        let rolled_back = rollback_cdn_ips(&mut profiles);
        assert_eq!(rolled_back, 2);
        assert_eq!(profiles[0].address, "cf.workers.dev");
        assert_eq!(profiles[1].address, "edge.fastly.net");
        assert!(profiles[0].original_address.is_empty());
        assert!(profiles[1].original_address.is_empty());
    }

    #[test]
    fn classifies_cloudflare_and_fastly_cidrs_accurately() {
        assert_eq!(
            classify_ip_cdn_provider("104.18.22.44".parse().unwrap()),
            CdnProvider::Cloudflare
        );
        assert_eq!(
            classify_ip_cdn_provider("151.101.1.69".parse().unwrap()),
            CdnProvider::Fastly
        );
        assert_eq!(
            classify_ip_cdn_provider("192.0.2.10".parse().unwrap()),
            CdnProvider::Unknown
        );
    }

    #[test]
    fn enforces_cdn_port_compatibility_before_rewriting_address() {
        assert!(is_port_compatible_with_cdn(CdnProvider::Cloudflare, 443));
        assert!(is_port_compatible_with_cdn(CdnProvider::Cloudflare, 8443));
        assert!(is_port_compatible_with_cdn(CdnProvider::Cloudflare, 2083));
        assert!(is_port_compatible_with_cdn(CdnProvider::Cloudflare, 8080));
        assert!(!is_port_compatible_with_cdn(CdnProvider::Cloudflare, 9443));
        assert!(!is_port_compatible_with_cdn(CdnProvider::Cloudflare, 12345));

        assert!(is_port_compatible_with_cdn(CdnProvider::Fastly, 80));
        assert!(is_port_compatible_with_cdn(CdnProvider::Fastly, 443));
        assert!(!is_port_compatible_with_cdn(CdnProvider::Fastly, 8443));
        assert!(!is_port_compatible_with_cdn(CdnProvider::Fastly, 2053));
        assert!(!is_port_compatible_with_cdn(CdnProvider::Unknown, 443));
    }
}

