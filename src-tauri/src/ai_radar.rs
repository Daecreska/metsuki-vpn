use crate::country::is_service_blocked_country;
use crate::types::{AiCheckReport, AiServiceCheck, AiStatus, SpeedMeasureResult};
use chrono::Utc;
use reqwest::{Client, Proxy};
use serde_json::Value;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct ExitIpInfo {
    pub ip: String,
    pub country: String,
    pub country_name: String,
    pub asn: String,
    pub isp: String,
}

fn build_proxied_client(proxy_url: &str, timeout_secs: u64) -> Result<Client, String> {
    let proxy = Proxy::all(proxy_url).map_err(|e| format!("Invalid proxy URL {proxy_url}: {e}"))?;
    Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_secs(timeout_secs))
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
        .build()
        .map_err(|e| format!("Failed building proxied HTTP client: {e}"))
}

pub async fn fetch_exit_ip_info(proxy_url: &str) -> Option<ExitIpInfo> {
    let client = build_proxied_client(proxy_url, 8).ok()?;

    // Source 1: ipwho.is (returns IP, country_code, connection.asn, connection.isp)
    if let Ok(resp) = client.get("https://ipwho.is/").send().await {
        if resp.status().is_success() {
            if let Ok(v) = resp.json::<Value>().await {
                if v.get("success").and_then(|b| b.as_bool()).unwrap_or(false) {
                    let ip = v.get("ip").and_then(|s| s.as_str()).unwrap_or("").to_string();
                    let country = v
                        .get("country_code")
                        .and_then(|s| s.as_str())
                        .unwrap_or("WW")
                        .to_ascii_uppercase();
                    let country_name = v
                        .get("country")
                        .and_then(|s| s.as_str())
                        .unwrap_or("")
                        .to_string();
                    let asn_num = v
                        .get("connection")
                        .and_then(|c| c.get("asn"))
                        .and_then(|a| a.as_u64())
                        .map(|n| format!("AS{n}"))
                        .unwrap_or_default();
                    let isp = v
                        .get("connection")
                        .and_then(|c| c.get("isp"))
                        .or_else(|| v.get("connection").and_then(|c| c.get("org")))
                        .and_then(|s| s.as_str())
                        .unwrap_or("")
                        .to_string();
                    if !ip.is_empty() {
                        return Some(ExitIpInfo {
                            ip,
                            country,
                            country_name,
                            asn: asn_num,
                            isp,
                        });
                    }
                }
            }
        }
    }

    // Source 2: ipapi.co
    if let Ok(resp) = client.get("https://ipapi.co/json/").send().await {
        if resp.status().is_success() {
            if let Ok(v) = resp.json::<Value>().await {
                let ip = v.get("ip").and_then(|s| s.as_str()).unwrap_or("").to_string();
                let country = v
                    .get("country_code")
                    .and_then(|s| s.as_str())
                    .unwrap_or("WW")
                    .to_ascii_uppercase();
                let country_name = v
                    .get("country_name")
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .to_string();
                let asn = v
                    .get("asn")
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .to_string();
                let isp = v
                    .get("org")
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .to_string();
                if !ip.is_empty() {
                    return Some(ExitIpInfo {
                        ip,
                        country,
                        country_name,
                        asn,
                        isp,
                    });
                }
            }
        }
    }

    // Source 3: Cloudflare trace (rock-solid fallback)
    if let Ok(resp) = client
        .get("https://www.cloudflare.com/cdn-cgi/trace")
        .send()
        .await
    {
        if resp.status().is_success() {
            if let Ok(text) = resp.text().await {
                let mut ip = String::new();
                let mut loc = String::new();
                for line in text.lines() {
                    if let Some(v) = line.strip_prefix("ip=") {
                        ip = v.trim().to_string();
                    } else if let Some(v) = line.strip_prefix("loc=") {
                        loc = v.trim().to_ascii_uppercase();
                    }
                }
                if !ip.is_empty() {
                    return Some(ExitIpInfo {
                        ip,
                        country: if loc.is_empty() { "WW".into() } else { loc },
                        country_name: String::new(),
                        asn: String::new(),
                        isp: String::new(),
                    });
                }
            }
        }
    }

    None
}

async fn probe_ai_endpoint(
    client: &Client,
    id: &str,
    name: &str,
    url: &str,
    exit_country: &str,
) -> AiServiceCheck {
    if is_service_blocked_country(id, exit_country) {
        return AiServiceCheck {
            id: id.into(),
            name: name.into(),
            status: "bad".into(),
            http_code: None,
            latency_ms: None,
            detail: format!("Geo-blocked region ({exit_country})"),
        };
    }

    let started = Instant::now();
    let resp = match client.get(url).send().await {
        Ok(r) => r,
        Err(e) => {
            return AiServiceCheck {
                id: id.into(),
                name: name.into(),
                status: "bad".into(),
                http_code: None,
                latency_ms: None,
                detail: format!("Connection failed: {e}"),
            };
        }
    };

    let elapsed = started.elapsed().as_millis() as u64;
    let code = resp.status().as_u16();
    let final_url = resp.url().as_str().to_ascii_lowercase();
    let cf_mitigated = resp
        .headers()
        .get("cf-mitigated")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let body = resp.text().await.unwrap_or_default();
    let body_low = body.chars().take(6000).collect::<String>().to_ascii_lowercase();

    let google_geo_block = final_url.contains("sorry.google.com")
        || final_url.contains("available-regions")
        || body_low.contains("isn't currently supported in your country")
        || body_low.contains("not available in your country")
        || body_low.contains("region is not supported");

    let cf_challenge = cf_mitigated.contains("challenge")
        || body_low.contains("cf-turnstile")
        || body_low.contains("just a moment...")
        || body_low.contains("attention required! | cloudflare")
        || body_low.contains("access denied | claude.ai")
        || body_low.contains("unable to load site");

    let (status, detail) = if google_geo_block || code == 451 {
        ("bad", format!("Region restricted (HTTP {code})"))
    } else if cf_challenge || code == 403 || code == 429 {
        if code == 403 && (id == "chatgpt" || id == "claude") && !body_low.contains("not available")
        {
            ("warn", format!("Cloudflare/WAF challenge (HTTP {code})"))
        } else {
            ("bad", format!("Blocked / Challenge (HTTP {code})"))
        }
    } else if (200..400).contains(&code) {
        ("ok", format!("Clean access ({elapsed} ms)"))
    } else {
        ("warn", format!("Unexpected HTTP {code}"))
    };

    AiServiceCheck {
        id: id.into(),
        name: name.into(),
        status: status.into(),
        http_code: Some(code),
        latency_ms: Some(elapsed),
        detail,
    }
}

pub async fn measure_tunnel_speed(
    proxy_url: &str,
    sample_bytes: usize,
) -> Result<SpeedMeasureResult, String> {
    let client = build_proxied_client(proxy_url, 14)?;
    let endpoints = [
        (
            "Cloudflare",
            format!("https://speed.cloudflare.com/__down?bytes={sample_bytes}"),
        ),
        (
            "OVH",
            "https://proof.ovh.net/files/1Mb.dat".to_string(),
        ),
    ];

    for (label, url) in endpoints {
        let started = Instant::now();
        if let Ok(resp) = client.get(&url).send().await {
            if resp.status().is_success() {
                if let Ok(bytes) = resp.bytes().await {
                    let len = bytes.len() as u64;
                    let ms = started.elapsed().as_millis().max(1) as u64;
                    if len >= 64_000 {
                        let mbps = (len as f64 * 8.0) / (ms as f64 / 1000.0) / 1_000_000.0;
                        return Ok(SpeedMeasureResult {
                            download_mbps: (mbps * 10.0).round() / 10.0,
                            bytes: len,
                            elapsed_ms: ms,
                            source: label.into(),
                        });
                    }
                }
            }
        }
    }

    Err("Speed test endpoints unreachable through active tunnel".into())
}

pub async fn run_ai_trust_radar(
    proxy_url: &str,
    profile_id: Option<i64>,
    with_speed: bool,
) -> Result<AiCheckReport, String> {
    let client = build_proxied_client(proxy_url, 10)?;

    let ip_info = fetch_exit_ip_info(proxy_url).await.unwrap_or(ExitIpInfo {
        ip: String::new(),
        country: "WW".into(),
        country_name: String::new(),
        asn: String::new(),
        isp: String::new(),
    });

    let country = ip_info.country.clone();

    let (gemini, studio, gpt, claude) = tokio::join!(
        probe_ai_endpoint(&client, "gemini", "Gemini", "https://gemini.google.com/app", &country),
        probe_ai_endpoint(&client, "aistudio", "AI Studio", "https://aistudio.google.com/", &country),
        probe_ai_endpoint(&client, "chatgpt", "ChatGPT", "https://chatgpt.com/cdn-cgi/trace", &country),
        probe_ai_endpoint(&client, "claude", "Claude", "https://claude.ai/login", &country),
    );

    let services = vec![gemini, studio, gpt, claude];
    let ok_count = services.iter().filter(|s| s.status == "ok").count() as u8;
    let bad_count = services.iter().filter(|s| s.status == "bad").count() as u8;

    let (ai_status, quarantined) = if ok_count >= 3 {
        (AiStatus::Clean, false)
    } else if bad_count >= 3 || ok_count == 0 {
        (AiStatus::Blocked, true)
    } else {
        (AiStatus::Warn, false)
    };

    let download_mbps = if with_speed {
        measure_tunnel_speed(proxy_url, 4_000_000)
            .await
            .ok()
            .map(|r| r.download_mbps)
    } else {
        None
    };

    Ok(AiCheckReport {
        tested_profile_id: profile_id,
        exit_ip: ip_info.ip,
        country: ip_info.country,
        country_name: ip_info.country_name,
        asn: ip_info.asn,
        isp: ip_info.isp,
        trust_score: ok_count,
        max_score: 4,
        ai_status,
        quarantined,
        download_mbps,
        services,
        checked_at: Utc::now().timestamp_millis(),
    })
}
