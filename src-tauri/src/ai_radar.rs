use crate::country::is_service_blocked_country;
use crate::types::{AiCheckReport, AiServiceCheck, AiStatus, SpeedMeasureResult};
use chrono::Utc;
use reqwest::header::{
    HeaderMap, HeaderValue, ACCEPT, ACCEPT_LANGUAGE, CACHE_CONTROL, UPGRADE_INSECURE_REQUESTS,
};
use reqwest::{Client, Proxy};
use serde_json::Value;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone)]
pub struct ExitIpInfo {
    pub ip: String,
    pub country: String,
    pub country_name: String,
    pub asn: String,
    pub isp: String,
}

fn build_browser_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        ACCEPT,
        HeaderValue::from_static(
            "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        ),
    );
    headers.insert(ACCEPT_LANGUAGE, HeaderValue::from_static("en-US,en;q=0.9"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    headers.insert(UPGRADE_INSECURE_REQUESTS, HeaderValue::from_static("1"));
    headers.insert("Sec-Fetch-Dest", HeaderValue::from_static("document"));
    headers.insert("Sec-Fetch-Mode", HeaderValue::from_static("navigate"));
    headers.insert("Sec-Fetch-Site", HeaderValue::from_static("none"));
    headers
}

fn build_proxied_client(proxy_url: &str, timeout_secs: u64) -> Result<Client, String> {
    let proxy = Proxy::all(proxy_url).map_err(|e| format!("Invalid proxy URL {proxy_url}: {e}"))?;
    Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_secs(timeout_secs))
        .default_headers(build_browser_headers())
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36")
        .build()
        .map_err(|e| format!("Failed building proxied HTTP client: {e}"))
}

async fn fetch_cf_trace(client: &Client) -> Option<ExitIpInfo> {
    let resp = client
        .get("https://www.cloudflare.com/cdn-cgi/trace")
        .timeout(Duration::from_secs(4))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let text = resp.text().await.ok()?;
    let mut ip = String::new();
    let mut loc = String::new();
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("ip=") {
            ip = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("loc=") {
            loc = v.trim().to_ascii_uppercase();
        }
    }
    if ip.is_empty() {
        None
    } else {
        Some(ExitIpInfo {
            ip,
            country: if loc.is_empty() { "WW".into() } else { loc },
            country_name: String::new(),
            asn: String::new(),
            isp: String::new(),
        })
    }
}

async fn fetch_ipwho(client: &Client) -> Option<ExitIpInfo> {
    let resp = client
        .get("https://ipwho.is/")
        .timeout(Duration::from_secs(4))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let v = resp.json::<Value>().await.ok()?;
    if !v.get("success").and_then(|b| b.as_bool()).unwrap_or(false) {
        return None;
    }
    let ip = v.get("ip").and_then(|s| s.as_str()).unwrap_or("").to_string();
    if ip.is_empty() {
        return None;
    }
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
    let asn = v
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

    Some(ExitIpInfo {
        ip,
        country,
        country_name,
        asn,
        isp,
    })
}

async fn fetch_ipapi(client: &Client) -> Option<ExitIpInfo> {
    let resp = client
        .get("https://ipapi.co/json/")
        .timeout(Duration::from_secs(4))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let v = resp.json::<Value>().await.ok()?;
    let ip = v.get("ip").and_then(|s| s.as_str()).unwrap_or("").to_string();
    if ip.is_empty() {
        return None;
    }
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
    let asn = v.get("asn").and_then(|s| s.as_str()).unwrap_or("").to_string();
    let isp = v.get("org").and_then(|s| s.as_str()).unwrap_or("").to_string();

    Some(ExitIpInfo {
        ip,
        country,
        country_name,
        asn,
        isp,
    })
}

pub async fn fetch_exit_ip_info_with_client(client: &Client) -> Option<ExitIpInfo> {
    let (cf_res, who_res, api_res) = tokio::join!(
        fetch_cf_trace(client),
        fetch_ipwho(client),
        fetch_ipapi(client)
    );

    let rich = who_res.or(api_res);
    match (rich, cf_res) {
        (Some(mut geo), Some(cf)) => {
            if geo.ip.is_empty() {
                geo.ip = cf.ip;
            }
            if geo.country == "WW" && !cf.country.is_empty() && cf.country != "WW" {
                geo.country = cf.country;
            }
            Some(geo)
        }
        (Some(geo), None) => Some(geo),
        (None, Some(cf)) => Some(cf),
        (None, None) => None,
    }
}

pub async fn fetch_exit_ip_info(proxy_url: &str) -> Option<ExitIpInfo> {
    let client = build_proxied_client(proxy_url, 4).ok()?;
    fetch_exit_ip_info_with_client(&client).await
}

async fn read_text_capped(mut resp: reqwest::Response, max_bytes: usize) -> String {
    let mut buf = Vec::with_capacity(max_bytes.min(8192));
    while buf.len() < max_bytes {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let remaining = max_bytes - buf.len();
                let take = chunk.len().min(remaining);
                buf.extend_from_slice(&chunk[..take]);
            }
            _ => break,
        }
    }
    String::from_utf8_lossy(&buf).to_string()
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
            let detail = if e.is_timeout() {
                "Request timed out".to_string()
            } else {
                format!("Connection failed: {e}")
            };
            return AiServiceCheck {
                id: id.into(),
                name: name.into(),
                status: "error".into(),
                http_code: None,
                latency_ms: None,
                detail,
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
    let body = read_text_capped(resp, 65_536).await;
    let body_low = body.chars().take(6000).collect::<String>().to_ascii_lowercase();

    let geo_block = final_url.contains("sorry.google.com")
        || final_url.contains("available-regions")
        || body_low.contains("isn't currently supported in your country")
        || body_low.contains("not available in your country")
        || body_low.contains("region is not supported")
        || body_low.contains("unsupported_country")
        || code == 451;

    let google_consent_or_auth = (id == "gemini" || id == "aistudio")
        && (final_url.contains("consent.google.com") || final_url.contains("accounts.google.com"));

    let cf_challenge = cf_mitigated.contains("challenge")
        || body_low.contains("cf-turnstile")
        || body_low.contains("just a moment...")
        || body_low.contains("attention required! | cloudflare");

    let (status, detail) = if geo_block {
        ("bad", format!("Region restricted (HTTP {code})"))
    } else if google_consent_or_auth {
        ("warn", format!("Google consent/login redirect ({elapsed} ms)"))
    } else if code == 429 {
        ("warn", "Rate-limited by upstream (HTTP 429)".to_string())
    } else if cf_challenge || code == 403 {
        ("warn", format!("Cloudflare/WAF challenge (HTTP {code})"))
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

fn classify_chatgpt_probe(
    web_outcome: Result<(u16, String, String, u64), String>,
    api_reachable_ok: bool,
    api_code: Option<u16>,
    api_elapsed: u64,
) -> AiServiceCheck {
    match web_outcome {
        Ok((code, cf_mit, body_low, elapsed)) => {
            if body_low.contains("unsupported_country")
                || body_low.contains("not available in your country")
                || code == 451
            {
                return AiServiceCheck {
                    id: "chatgpt".into(),
                    name: "ChatGPT".into(),
                    status: "bad".into(),
                    http_code: Some(code),
                    latency_ms: Some(elapsed),
                    detail: format!("Region restricted (HTTP {code})"),
                };
            }

            let is_waf_challenge = cf_mit.contains("challenge")
                || body_low.contains("just a moment...")
                || code == 403
                || code == 429;

            if (200..400).contains(&code) && !is_waf_challenge {
                return AiServiceCheck {
                    id: "chatgpt".into(),
                    name: "ChatGPT".into(),
                    status: "ok".into(),
                    http_code: Some(code),
                    latency_ms: Some(elapsed),
                    detail: format!("Clean access ({elapsed} ms)"),
                };
            }

            if is_waf_challenge {
                let detail = if api_reachable_ok {
                    format!("Web WAF challenge (HTTP {code}), API open ({api_elapsed} ms)")
                } else {
                    format!("Cloudflare/WAF challenge (HTTP {code})")
                };
                return AiServiceCheck {
                    id: "chatgpt".into(),
                    name: "ChatGPT".into(),
                    status: "warn".into(),
                    http_code: Some(code),
                    latency_ms: Some(elapsed),
                    detail,
                };
            }

            let detail = if api_reachable_ok {
                format!("Web HTTP {code}, API open ({api_elapsed} ms)")
            } else {
                format!("Unexpected HTTP {code}")
            };
            AiServiceCheck {
                id: "chatgpt".into(),
                name: "ChatGPT".into(),
                status: "warn".into(),
                http_code: Some(code),
                latency_ms: Some(elapsed),
                detail,
            }
        }
        Err(err_detail) => {
            if api_reachable_ok {
                AiServiceCheck {
                    id: "chatgpt".into(),
                    name: "ChatGPT".into(),
                    status: "warn".into(),
                    http_code: api_code,
                    latency_ms: Some(api_elapsed),
                    detail: format!("Web unreachable, API open ({api_elapsed} ms)"),
                }
            } else {
                AiServiceCheck {
                    id: "chatgpt".into(),
                    name: "ChatGPT".into(),
                    status: "error".into(),
                    http_code: None,
                    latency_ms: None,
                    detail: err_detail,
                }
            }
        }
    }
}

/// Real ChatGPT & OpenAI availability check:
/// Probes both `https://chatgpt.com/` and `https://api.openai.com/v1/models` instead of Cloudflare `cdn-cgi/trace`.
async fn probe_chatgpt_openai(client: &Client, exit_country: &str) -> AiServiceCheck {
    if is_service_blocked_country("chatgpt", exit_country) {
        return AiServiceCheck {
            id: "chatgpt".into(),
            name: "ChatGPT".into(),
            status: "bad".into(),
            http_code: None,
            latency_ms: None,
            detail: format!("Geo-blocked region ({exit_country})"),
        };
    }

    let started = Instant::now();
    let (web_res, api_res) = tokio::join!(
        client.get("https://chatgpt.com/").send(),
        client
            .get("https://api.openai.com/v1/models")
            .header("Accept", "application/json")
            .send()
    );

    let api_elapsed = started.elapsed().as_millis() as u64;
    let mut api_reachable_ok = false;
    let mut api_geo_blocked = false;
    let mut api_code: Option<u16> = None;

    if let Ok(resp) = api_res {
        let code = resp.status().as_u16();
        api_code = Some(code);
        let body = read_text_capped(resp, 65_536).await.to_ascii_lowercase();
        if body.contains("unsupported_country")
            || body.contains("not available in your country")
            || code == 451
        {
            api_geo_blocked = true;
        } else if code == 401 || code == 200 {
            // OpenAI API returns 401 JSON when unauthenticated from an allowed exit IP.
            api_reachable_ok = true;
        }
    }

    if api_geo_blocked {
        return AiServiceCheck {
            id: "chatgpt".into(),
            name: "ChatGPT".into(),
            status: "bad".into(),
            http_code: api_code,
            latency_ms: Some(api_elapsed),
            detail: format!("OpenAI geo-blocked (HTTP {})", api_code.unwrap_or(403)),
        };
    }

    let web_outcome = match web_res {
        Ok(resp) => {
            let elapsed = started.elapsed().as_millis() as u64;
            let code = resp.status().as_u16();
            let cf_mit = resp
                .headers()
                .get("cf-mitigated")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_ascii_lowercase();
            let body = read_text_capped(resp, 65_536).await;
            let body_low = body.chars().take(4000).collect::<String>().to_ascii_lowercase();
            Ok((code, cf_mit, body_low, elapsed))
        }
        Err(e) => Err(if e.is_timeout() {
            "Request timed out".into()
        } else {
            format!("Connection failed: {e}")
        }),
    };

    classify_chatgpt_probe(web_outcome, api_reachable_ok, api_code, api_elapsed)
}

pub fn classify_ai_report_status(services: &[AiServiceCheck]) -> (u8, AiStatus, bool) {
    let ok_count = services.iter().filter(|s| s.status == "ok").count() as u8;
    let warn_count = services.iter().filter(|s| s.status == "warn").count() as u8;
    let bad_count = services.iter().filter(|s| s.status == "bad").count() as u8;
    let err_count = services.iter().filter(|s| s.status == "error").count() as u8;

    // Never quarantine nodes on transient network errors/timeouts or WAF challenges alone;
    // quarantine only on confirmed regional/service blocks (`status == "bad"`).
    let (ai_status, quarantined) = if ok_count >= 3 {
        (AiStatus::Clean, false)
    } else if bad_count >= 3
        || (bad_count >= 1 && ok_count == 0 && warn_count == 0 && err_count == 0)
        || (bad_count >= 2 && ok_count == 0)
    {
        (AiStatus::Blocked, true)
    } else if err_count as usize == services.len() && !services.is_empty() {
        (AiStatus::Unknown, false)
    } else {
        (AiStatus::Warn, false)
    };

    (ok_count, ai_status, quarantined)
}

pub async fn measure_tunnel_speed_with_client(
    client: &Client,
    sample_bytes: usize,
) -> Result<SpeedMeasureResult, String> {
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
        if let Ok(mut resp) = client.get(&url).timeout(Duration::from_secs(6)).send().await {
            if resp.status().is_success() {
                // Start throughput timer AFTER TLS/TTFB headers arrive
                let transfer_started = Instant::now();
                let deadline = transfer_started + Duration::from_millis(4500);
                let mut total_bytes: u64 = 0;
                while Instant::now() < deadline {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    match tokio::time::timeout(rem, resp.chunk()).await {
                        Ok(Ok(Some(chunk))) => total_bytes += chunk.len() as u64,
                        _ => break,
                    }
                }
                let ms = transfer_started.elapsed().as_millis().max(15) as u64;
                if total_bytes >= 64_000 {
                    let mbps = (total_bytes as f64 * 8.0) / (ms as f64 / 1000.0) / 1_000_000.0;
                    return Ok(SpeedMeasureResult {
                        download_mbps: (mbps * 10.0).round() / 10.0,
                        bytes: total_bytes,
                        elapsed_ms: ms,
                        source: label.into(),
                    });
                }
            }
        }
    }

    Err("Speed test endpoints unreachable through active tunnel".into())
}

pub async fn measure_tunnel_speed(
    proxy_url: &str,
    sample_bytes: usize,
) -> Result<SpeedMeasureResult, String> {
    let client = build_proxied_client(proxy_url, 12)?;
    measure_tunnel_speed_with_client(&client, sample_bytes).await
}

pub async fn measure_tunnel_upload_bps_with_client(
    client: &Client,
    sample_bytes: usize,
) -> u64 {
    let size = sample_bytes.clamp(65_536, 1_048_576);
    let payload = vec![0x53u8; size];
    let started = Instant::now();
    let Ok(resp) = client
        .post("https://speed.cloudflare.com/__up")
        .header("Content-Type", "application/octet-stream")
        .header("User-Agent", "Sutemi-Race/2.0")
        .body(payload)
        .timeout(Duration::from_millis(2200))
        .send()
        .await
    else {
        return 0;
    };
    if !resp.status().is_success() {
        return 0;
    }
    let secs = started.elapsed().as_secs_f64().max(0.02);
    ((size as f64 * 8.0) / secs) as u64
}

pub async fn measure_tunnel_upload_bps(proxy_url: &str, sample_bytes: usize) -> u64 {
    let Ok(proxy) = Proxy::all(proxy_url) else {
        return 0;
    };
    let Ok(client) = Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_millis(2400))
        .connect_timeout(Duration::from_millis(900))
        .build()
    else {
        return 0;
    };
    measure_tunnel_upload_bps_with_client(&client, sample_bytes).await
}

pub async fn run_ai_trust_radar(
    proxy_url: &str,
    profile_id: Option<i64>,
    with_speed: bool,
    cancel: &CancellationToken,
) -> Result<AiCheckReport, String> {
    if cancel.is_cancelled() {
        return Err("AI check cancelled".into());
    }

    let client = build_proxied_client(proxy_url, 12)?;

    let ip_info = tokio::select! {
        _ = cancel.cancelled() => return Err("AI check cancelled".into()),
        res = fetch_exit_ip_info_with_client(&client) => res,
    }
    .unwrap_or(ExitIpInfo {
        ip: String::new(),
        country: "WW".into(),
        country_name: String::new(),
        asn: String::new(),
        isp: String::new(),
    });

    let country = ip_info.country.clone();

    let (gemini, studio, gpt, claude) = tokio::select! {
        _ = cancel.cancelled() => return Err("AI check cancelled".into()),
        res = async {
            tokio::join!(
                probe_ai_endpoint(&client, "gemini", "Gemini", "https://gemini.google.com/app", &country),
                probe_ai_endpoint(&client, "aistudio", "AI Studio", "https://aistudio.google.com/", &country),
                probe_chatgpt_openai(&client, &country),
                probe_ai_endpoint(&client, "claude", "Claude", "https://claude.ai/login", &country),
            )
        } => res,
    };

    let services = vec![gemini, studio, gpt, claude];
    let (trust_score, ai_status, quarantined) = classify_ai_report_status(&services);

    let download_mbps = if with_speed {
        tokio::select! {
            _ = cancel.cancelled() => return Err("AI check cancelled".into()),
            spd = measure_tunnel_speed_with_client(&client, 4_000_000) => {
                spd.ok().map(|r| r.download_mbps)
            }
        }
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
        trust_score,
        max_score: 4,
        ai_status,
        quarantined,
        download_mbps,
        services,
        checked_at: Utc::now().timestamp_millis(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn svc(status: &str) -> AiServiceCheck {
        AiServiceCheck {
            id: "x".into(),
            name: "X".into(),
            status: status.into(),
            http_code: None,
            latency_ms: None,
            detail: String::new(),
        }
    }

    #[test]
    fn never_quarantines_on_network_errors_or_waf_warnings() {
        let (score, status, q) = classify_ai_report_status(&[
            svc("error"),
            svc("error"),
            svc("error"),
            svc("error"),
        ]);
        assert_eq!(score, 0);
        assert_eq!(status, AiStatus::Unknown);
        assert!(!q);

        let (score, status, q) = classify_ai_report_status(&[
            svc("warn"),
            svc("warn"),
            svc("warn"),
            svc("warn"),
        ]);
        assert_eq!(score, 0);
        assert_eq!(status, AiStatus::Warn);
        assert!(!q);
    }

    #[test]
    fn quarantines_only_on_confirmed_geo_blocks() {
        let (score, status, q) = classify_ai_report_status(&[
            svc("bad"),
            svc("bad"),
            svc("bad"),
            svc("ok"),
        ]);
        assert_eq!(score, 1);
        assert_eq!(status, AiStatus::Blocked);
        assert!(q);

        let (score, status, q) = classify_ai_report_status(&[
            svc("ok"),
            svc("ok"),
            svc("ok"),
            svc("warn"),
        ]);
        assert_eq!(score, 3);
        assert_eq!(status, AiStatus::Clean);
        assert!(!q);
    }

    #[test]
    fn chatgpt_403_waf_returns_warn_even_when_api_open() {
        let res = classify_chatgpt_probe(
            Ok((403, "challenge".into(), "just a moment...".into(), 120)),
            true,
            Some(401),
            85,
        );
        assert_eq!(res.status, "warn");
        assert_eq!(res.http_code, Some(403));
        assert!(res.detail.contains("Web WAF challenge"));
        assert!(res.detail.contains("API open"));

        let ok_res = classify_chatgpt_probe(
            Ok((200, String::new(), "<html>chatgpt</html>".into(), 95)),
            true,
            Some(401),
            85,
        );
        assert_eq!(ok_res.status, "ok");

        let err_api_open = classify_chatgpt_probe(
            Err("Request timed out".into()),
            true,
            Some(401),
            90,
        );
        assert_eq!(err_api_open.status, "warn");
    }
}
