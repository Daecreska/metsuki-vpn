use crate::country::is_service_blocked_country;
use crate::engine::AppEngineState;
use crate::storage::ProfileExitEntry;
use crate::types::{
    is_connected_state, now_millis, AiCheckResult, AiServicesMap, MeasureSpeedResult,
    ServiceCheckStatus,
};
use reqwest::cookie::Jar;
use reqwest::redirect::Policy;
use reqwest::{Client, Proxy};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use url::Url;

const CHROME_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

#[derive(Debug, Clone)]
struct TunnelGetResponse {
    status_code: u16,
    headers: HashMap<String, String>,
    final_url: String,
    redirect_chain: Vec<String>,
    body_bytes: usize,
    body_text: String,
    elapsed_ms: u64,
    transfer_ms: u64,
}

#[derive(Debug, Clone)]
struct TraceInfo {
    ok: bool,
    ip: String,
    country: String,
    colo: String,
}

#[derive(Debug, Clone)]
struct GoogleApiInfo {
    reachable: bool,
    geo_blocked: bool,
    ms: u64,
}

#[derive(Debug, Clone)]
struct ApiAuthInfo {
    reachable: bool,
    authorized: bool,
    auth_required: bool,
    geo_blocked: bool,
    ms: u64,
}

#[derive(Debug, Clone)]
struct WebProbeInfo {
    reachable: bool,
    online: bool,
    geo_blocked: bool,
    redirected_to_regions: bool,
    auth_required: bool,
    cf_challenge: bool,
    captcha: bool,
    is_timeout: bool,
    status: u16,
    ms: u64,
    error: String,
}

impl WebProbeInfo {
    fn from_error(err: &str) -> Self {
        let low = err.to_ascii_lowercase();
        let is_timeout = low.contains("timeout") || low.contains("timed out");
        Self {
            reachable: false,
            online: false,
            geo_blocked: false,
            redirected_to_regions: false,
            auth_required: false,
            cf_challenge: false,
            captcha: false,
            is_timeout,
            status: 0,
            ms: 0,
            error: err.to_string(),
        }
    }
}

fn build_tunnel_client(scheme: Option<&str>, proxy_endpoint: &str, use_tun: bool, jar: Arc<Jar>) -> Result<Client, String> {
    let mut builder = Client::builder()
        .redirect(Policy::none())
        .cookie_provider(jar)
        .user_agent(CHROME_UA)
        .timeout(Duration::from_secs(12))
        .connect_timeout(Duration::from_secs(6));

    if use_tun {
        builder = builder.no_proxy();
    } else if scheme == Some("socks5") {
        let proxy = Proxy::all(format!("socks5h://{proxy_endpoint}"))
            .map_err(|e| format!("Invalid SOCKS5 proxy: {e}"))?;
        builder = builder.proxy(proxy);
    } else {
        let proxy = Proxy::all(format!("http://{proxy_endpoint}"))
            .map_err(|e| format!("Invalid HTTP proxy: {e}"))?;
        builder = builder.proxy(proxy);
    }

    builder
        .build()
        .map_err(|e| format!("Failed to build probe HTTP client: {e}"))
}

async fn tunnel_get_once(
    client: &Client,
    target_url: &str,
    timeout_ms: u64,
    max_body_bytes: usize,
    max_duration_ms: u64,
    max_redirects: usize,
    skip_body_text: bool,
) -> Result<TunnelGetResponse, String> {
    let started = Instant::now();
    let mut current_url = target_url.to_string();
    let mut redirect_chain = Vec::new();
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);

    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| format!("Timeout ({timeout_ms}ms)"))?;

        let send_fut = client
            .get(&current_url)
            .header(
                "Accept",
                "text/html,application/xhtml+xml,application/json,*/*;q=0.8",
            )
            .header("Accept-Language", "en-US,en;q=0.9")
            .send();

        let mut resp = tokio::time::timeout(remaining, send_fut)
            .await
            .map_err(|_| format!("Timeout ({timeout_ms}ms)"))?
            .map_err(|e| format!("{e}"))?;

        let status = resp.status().as_u16();
        let mut headers = HashMap::new();
        for (k, v) in resp.headers().iter() {
            if let Ok(val_str) = v.to_str() {
                headers.insert(k.as_str().to_ascii_lowercase(), val_str.to_string());
            }
        }

        if (300..400).contains(&status) {
            if let Some(loc) = headers.get("location").cloned() {
                let next_url = Url::parse(&current_url)
                    .and_then(|u| u.join(&loc))
                    .map(|u| u.to_string())
                    .unwrap_or(loc);
                redirect_chain.push(next_url.clone());
                current_url = next_url.clone();
                if (!next_url.starts_with("http://") && !next_url.starts_with("https://"))
                    || redirect_chain.len() > max_redirects
                {
                    let elapsed_ms = started.elapsed().as_millis().max(1) as u64;
                    return Ok(TunnelGetResponse {
                        status_code: status,
                        headers,
                        final_url: current_url,
                        redirect_chain,
                        body_bytes: 0,
                        body_text: String::new(),
                        elapsed_ms,
                        transfer_ms: elapsed_ms,
                    });
                }
                continue;
            }
        }

        let mut kept: Vec<u8> = Vec::new();
        let mut total_bytes: usize = 0;
        let mut body_start: Option<Instant> = None;

        while let Some(rem_total) = deadline.checked_duration_since(Instant::now()) {
            let chunk_timeout = if let Some(bs) = body_start {
                if max_duration_ms > 0 {
                    let body_deadline = bs + Duration::from_millis(max_duration_ms);
                    match body_deadline.checked_duration_since(Instant::now()) {
                        Some(rem_dur) => rem_total.min(rem_dur),
                        None => break,
                    }
                } else {
                    rem_total
                }
            } else {
                rem_total
            };

            match tokio::time::timeout(chunk_timeout, resp.chunk()).await {
                Ok(Ok(Some(chunk))) => {
                    if body_start.is_none() {
                        body_start = Some(Instant::now());
                    }
                    total_bytes += chunk.len();
                    if !skip_body_text && kept.len() < 65_536 {
                        let room = 65_536 - kept.len();
                        let take = chunk.len().min(room);
                        kept.extend_from_slice(&chunk[..take]);
                    }
                    if total_bytes >= max_body_bytes {
                        break;
                    }
                }
                Ok(Ok(None)) => break,
                Ok(Err(e)) => {
                    if total_bytes > 0 && max_duration_ms > 0 {
                        break;
                    }
                    return Err(format!("{e}"));
                }
                Err(_) => {
                    // If max_duration_ms elapsed during body streaming (like speed test), return bytes so far!
                    if body_start.is_some()
                        && max_duration_ms > 0
                        && Instant::now() < deadline
                    {
                        break;
                    }
                    return Err(format!("Timeout ({timeout_ms}ms)"));
                }
            }
        }

        let elapsed_ms = started.elapsed().as_millis().max(1) as u64;
        let raw_transfer = body_start
            .map(|bs| bs.elapsed().as_millis() as u64)
            .unwrap_or(0);
        let transfer_ms = if raw_transfer > 40 {
            raw_transfer
        } else {
            elapsed_ms
        };

        let body_text = if skip_body_text {
            String::new()
        } else {
            let slice_len = kept.len().min(49_152);
            String::from_utf8_lossy(&kept[..slice_len]).to_string()
        };

        return Ok(TunnelGetResponse {
            status_code: status,
            headers,
            final_url: current_url,
            redirect_chain,
            body_bytes: total_bytes,
            body_text,
            elapsed_ms,
            transfer_ms,
        });
    }
}

fn new_probe_jar() -> Arc<Jar> {
    let jar = Arc::new(Jar::default());
    if let Ok(google_url) = Url::parse("https://www.google.com") {
        jar.add_cookie_str(
            "SOCS=CAESHAgBEhJnd3NfMjAyMzA4MTAtMF9SQzIaAmVuIAEaBgiA_LyaBg; Domain=.google.com; Path=/; Secure",
            &google_url,
        );
    }
    jar
}

async fn tunnel_get(
    proxy_endpoint: &str,
    use_tun: bool,
    jar: Arc<Jar>,
    target_url: &str,
    timeout_ms: u64,
    max_body_bytes: usize,
    max_duration_ms: u64,
    skip_body_text: bool,
) -> Result<TunnelGetResponse, String> {
    let http_client = build_tunnel_client(None, proxy_endpoint, use_tun, jar.clone())?;
    match tunnel_get_once(
        &http_client,
        target_url,
        timeout_ms,
        max_body_bytes,
        max_duration_ms,
        5,
        skip_body_text,
    )
    .await
    {
        Ok(res) => Ok(res),
        Err(err) => {
            let low = err.to_ascii_lowercase();
            if !use_tun
                && (low.contains("proxy")
                    || low.contains("connect")
                    || low.contains("hyper")
                    || low.contains("client error"))
            {
                let socks_client = build_tunnel_client(Some("socks5"), proxy_endpoint, false, jar)?;
                return tunnel_get_once(
                    &socks_client,
                    target_url,
                    timeout_ms,
                    max_body_bytes,
                    max_duration_ms,
                    5,
                    skip_body_text,
                )
                .await;
            }
            Err(err)
        }
    }
}

pub async fn measure_tunnel_speed_internal(
    state: &AppEngineState,
    use_tun_override: Option<bool>,
) -> Result<MeasureSpeedResult, String> {
    let (is_conn, target_profile_id, cached_tun, proxy_endpoint) = {
        let r = state.runtime.lock().unwrap();
        (
            is_connected_state(&r.cached_status.state),
            r.cached_status.running_id.unwrap_or(0),
            r.cached_status.tun,
            r.proxy_endpoint.clone(),
        )
    };
    if !is_conn {
        return Err("Connect to a server first".to_string());
    }

    let use_tun = use_tun_override.unwrap_or(cached_tun);
    let jar = new_probe_jar();
    let speed_mbps = match tunnel_get(
        &proxy_endpoint,
        use_tun,
        jar,
        "https://speed.cloudflare.com/__down?bytes=8000000",
        8500,
        8_000_000,
        3200,
        true,
    )
    .await
    {
        Ok(res) if (200..400).contains(&res.status_code) && res.body_bytes > 8192 => {
            let mbps = ((res.body_bytes as f64) * 8.0) / ((res.transfer_ms as f64) / 1000.0) / 1e6;
            (mbps * 10.0).round() / 10.0
        }
        _ => 0.0,
    };

    let still_same_server = {
        let r = state.runtime.lock().unwrap();
        is_connected_state(&r.cached_status.state)
            && target_profile_id > 0
            && r.cached_status.running_id.unwrap_or(0) == target_profile_id
    };
    if !still_same_server {
        return Err("Active server changed during speed test".to_string());
    }

    if speed_mbps > 0.0 {
        let updated = {
            let mut r = state.runtime.lock().unwrap();
            if let Some(p) = r
                .cached_profiles
                .iter_mut()
                .find(|x| x.id == target_profile_id)
            {
                p.download_bps = (speed_mbps * 1e6).round() as i64;
                true
            } else {
                false
            }
        };
        if updated {
            state.broadcast_state();
        }
    }

    Ok(MeasureSpeedResult {
        profile_id: target_profile_id,
        speed_mbps,
    })
}

fn analyze_web_flags(res: &TunnelGetResponse) -> (bool, bool, bool, bool, bool) {
    let mut chain_all = Vec::with_capacity(1 + res.redirect_chain.len());
    chain_all.push(res.final_url.as_str());
    for u in &res.redirect_chain {
        chain_all.push(u.as_str());
    }
    let chain_str = chain_all.join(" ").to_ascii_lowercase();
    let final_low = res.final_url.to_ascii_lowercase();
    let body_low = res.body_text.to_ascii_lowercase();

    let redirected_to_regions = chain_str.contains("available-regions")
        || chain_str.contains("available_regions")
        || chain_str.contains("/unavailable")
        || chain_str.contains("unsupported_country");

    let page_geo_blocked = res.status_code == 451
        || body_low.contains("isn't currently supported")
        || body_low.contains("not available in your country")
        || body_low.contains("location is not supported")
        || body_low.contains("unsupported_country")
        || body_low.contains("available-regions")
        || body_low.contains("available regions");

    let auth_required = final_low.contains("accounts.google.com")
        || final_low.contains("/servicelogin")
        || final_low.contains("/signin")
        || final_low.contains("consent.google.com")
        || res.status_code == 401;

    let cf_challenge = (res.status_code == 403 && res.headers.contains_key("cf-mitigated"))
        || body_low.contains("cf-chl-")
        || body_low.contains("just a moment...");

    let captcha = chain_str.contains("sorry/index") || res.status_code == 429 || cf_challenge;

    (
        redirected_to_regions,
        page_geo_blocked,
        auth_required,
        cf_challenge,
        captcha,
    )
}

pub async fn check_ai_and_ip_internal(
    state: &AppEngineState,
    with_speed: bool,
) -> Result<AiCheckResult, String> {
    let (is_conn, target_profile_id, use_tun_at_start, proxy_endpoint) = {
        let r = state.runtime.lock().unwrap();
        (
            is_connected_state(&r.cached_status.state),
            r.cached_status.running_id.unwrap_or(0),
            r.cached_status.tun,
            r.proxy_endpoint.clone(),
        )
    };
    if !is_conn {
        return Err("Connect to a server first".to_string());
    }

    let _ = state.ai_probe_generation.load(Ordering::SeqCst);
    let jar = new_probe_jar();

    let trace_fut = async {
        match tunnel_get(
            &proxy_endpoint,
            use_tun_at_start,
            jar.clone(),
            "https://www.cloudflare.com/cdn-cgi/trace",
            5500,
            196_608,
            0,
            false,
        )
        .await
        {
            Ok(res) => {
                let mut map = HashMap::new();
                for line in res.body_text.lines() {
                    if let Some((k, v)) = line.split_once('=') {
                        map.insert(k.trim(), v.trim());
                    }
                }
                if let Some(ip) = map.get("ip").filter(|s| !s.is_empty()) {
                    return TraceInfo {
                        ok: true,
                        ip: (*ip).to_string(),
                        country: map
                            .get("loc")
                            .map(|s| s.to_ascii_uppercase())
                            .unwrap_or_default(),
                        colo: map.get("colo").map(|s| (*s).to_string()).unwrap_or_default(),
                    };
                }
            }
            Err(_) => {}
        }

        match tunnel_get(
            &proxy_endpoint,
            use_tun_at_start,
            jar.clone(),
            "https://ipinfo.io/json",
            5500,
            196_608,
            0,
            false,
        )
        .await
        {
            Ok(res) => {
                if let Ok(data) = serde_json::from_str::<Value>(&res.body_text) {
                    let ip = data
                        .get("ip")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let country = data
                        .get("country")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_ascii_uppercase();
                    return TraceInfo {
                        ok: !ip.is_empty(),
                        ip,
                        country,
                        colo: String::new(),
                    };
                }
            }
            Err(_) => {}
        }

        TraceInfo {
            ok: false,
            ip: String::new(),
            country: String::new(),
            colo: String::new(),
        }
    };

    let google_api_fut = async {
        match tunnel_get(
            &proxy_endpoint,
            use_tun_at_start,
            jar.clone(),
            "https://generativelanguage.googleapis.com/v1beta/models",
            6500,
            196_608,
            0,
            false,
        )
        .await
        {
            Ok(res) => {
                let low = res.body_text.to_ascii_lowercase();
                let geo_blocked =
                    low.contains("location is not supported") || low.contains("user location");
                GoogleApiInfo {
                    reachable: res.status_code > 0,
                    geo_blocked,
                    ms: res.elapsed_ms,
                }
            }
            Err(_) => GoogleApiInfo {
                reachable: false,
                geo_blocked: false,
                ms: 0,
            },
        }
    };

    let gemini_web_fut = async {
        match tunnel_get(
            &proxy_endpoint,
            use_tun_at_start,
            jar.clone(),
            "https://gemini.google.com/app",
            6500,
            196_608,
            0,
            false,
        )
        .await
        {
            Ok(res) => {
                let (redir, page_geo, auth, cf_chal, captcha) = analyze_web_flags(&res);
                let geo_blocked = redir || page_geo;
                let final_host_ok = res.final_url.to_ascii_lowercase().starts_with("https://gemini.google.com");
                let online = (200..300).contains(&res.status_code)
                    && final_host_ok
                    && !geo_blocked
                    && !auth
                    && !captcha;
                WebProbeInfo {
                    reachable: res.status_code > 0,
                    online,
                    geo_blocked,
                    redirected_to_regions: redir,
                    auth_required: auth,
                    cf_challenge: cf_chal,
                    captcha,
                    is_timeout: false,
                    status: res.status_code,
                    ms: res.elapsed_ms,
                    error: String::new(),
                }
            }
            Err(e) => WebProbeInfo::from_error(&e),
        }
    };

    let studio_web_fut = async {
        match tunnel_get(
            &proxy_endpoint,
            use_tun_at_start,
            jar.clone(),
            "https://aistudio.google.com/u/0/prompts/new_chat",
            6500,
            196_608,
            0,
            false,
        )
        .await
        {
            Ok(res) => {
                let (redir, page_geo, auth, cf_chal, captcha) = analyze_web_flags(&res);
                let geo_blocked = redir || page_geo;
                let final_host_ok = res.final_url.to_ascii_lowercase().starts_with("https://aistudio.google.com");
                let body_low = res.body_text.to_ascii_lowercase();
                let has_app_shell = body_low.contains("aistudio")
                    || body_low.contains("makersuite")
                    || body_low.contains("ng-version")
                    || body_low.contains("wiz_global_data");
                let online = (200..300).contains(&res.status_code)
                    && final_host_ok
                    && has_app_shell
                    && !geo_blocked
                    && !auth
                    && !captcha;
                WebProbeInfo {
                    reachable: res.status_code > 0,
                    online,
                    geo_blocked,
                    redirected_to_regions: redir,
                    auth_required: auth,
                    cf_challenge: cf_chal,
                    captcha,
                    is_timeout: false,
                    status: res.status_code,
                    ms: res.elapsed_ms,
                    error: String::new(),
                }
            }
            Err(e) => WebProbeInfo::from_error(&e),
        }
    };

    let openai_api_fut = async {
        match tunnel_get(
            &proxy_endpoint,
            use_tun_at_start,
            jar.clone(),
            "https://api.openai.com/v1/models",
            6500,
            196_608,
            0,
            false,
        )
        .await
        {
            Ok(res) => {
                let low = res.body_text.to_ascii_lowercase();
                let geo_blocked = low.contains("unsupported_country")
                    || low.contains("country, region, or territory");
                let auth_required = !geo_blocked && res.status_code == 401;
                let authorized = !geo_blocked && res.status_code == 200;
                ApiAuthInfo {
                    reachable: res.status_code > 0,
                    authorized,
                    auth_required,
                    geo_blocked,
                    ms: res.elapsed_ms,
                }
            }
            Err(_) => ApiAuthInfo {
                reachable: false,
                authorized: false,
                auth_required: false,
                geo_blocked: false,
                ms: 0,
            },
        }
    };

    let chatgpt_web_fut = async {
        match tunnel_get(
            &proxy_endpoint,
            use_tun_at_start,
            jar.clone(),
            "https://chatgpt.com/",
            6500,
            196_608,
            0,
            false,
        )
        .await
        {
            Ok(res) => {
                let (redir, page_geo, auth, cf_chal, captcha) = analyze_web_flags(&res);
                let geo_blocked = redir || page_geo;
                let online = (200..300).contains(&res.status_code)
                    && !geo_blocked
                    && !cf_chal
                    && !captcha;
                WebProbeInfo {
                    reachable: res.status_code > 0,
                    online,
                    geo_blocked,
                    redirected_to_regions: redir,
                    auth_required: auth,
                    cf_challenge: cf_chal,
                    captcha,
                    is_timeout: false,
                    status: res.status_code,
                    ms: res.elapsed_ms,
                    error: String::new(),
                }
            }
            Err(e) => WebProbeInfo::from_error(&e),
        }
    };

    let anthropic_api_fut = async {
        match tunnel_get(
            &proxy_endpoint,
            use_tun_at_start,
            jar.clone(),
            "https://api.anthropic.com/v1/models",
            6500,
            196_608,
            0,
            false,
        )
        .await
        {
            Ok(res) => {
                let low = res.body_text.to_ascii_lowercase();
                let geo_blocked = res.status_code == 403
                    && (low.contains("not allowed") || low.contains("region") || low.contains("country"));
                let auth_required = !geo_blocked && res.status_code == 401;
                let authorized = !geo_blocked && res.status_code == 200;
                ApiAuthInfo {
                    reachable: res.status_code > 0,
                    authorized,
                    auth_required,
                    geo_blocked,
                    ms: res.elapsed_ms,
                }
            }
            Err(_) => ApiAuthInfo {
                reachable: false,
                authorized: false,
                auth_required: false,
                geo_blocked: false,
                ms: 0,
            },
        }
    };

    let claude_web_fut = async {
        match tunnel_get(
            &proxy_endpoint,
            use_tun_at_start,
            jar.clone(),
            "https://claude.ai/login",
            6500,
            196_608,
            0,
            false,
        )
        .await
        {
            Ok(res) => {
                let (redir, page_geo, auth, cf_chal, captcha) = analyze_web_flags(&res);
                let geo_blocked = redir || page_geo;
                let online = (200..300).contains(&res.status_code)
                    && !geo_blocked
                    && !cf_chal
                    && !captcha;
                WebProbeInfo {
                    reachable: res.status_code > 0,
                    online,
                    geo_blocked,
                    redirected_to_regions: redir,
                    auth_required: auth,
                    cf_challenge: cf_chal,
                    captcha,
                    is_timeout: false,
                    status: res.status_code,
                    ms: res.elapsed_ms,
                    error: String::new(),
                }
            }
            Err(e) => WebProbeInfo::from_error(&e),
        }
    };

    let (trace, g_api, g_web, s_web, o_api, c_web, a_api, cl_web) = tokio::join!(
        trace_fut,
        google_api_fut,
        gemini_web_fut,
        studio_web_fut,
        openai_api_fut,
        chatgpt_web_fut,
        anthropic_api_fut,
        claude_web_fut,
    );

    let any_reachable = trace.ok
        || g_api.reachable
        || g_web.reachable
        || s_web.reachable
        || o_api.reachable
        || c_web.reachable
        || a_api.reachable
        || cl_web.reachable;

    let speed_mbps: Option<f64> = if with_speed && any_reachable {
        let still_active = {
            let r = state.runtime.lock().unwrap();
            is_connected_state(&r.cached_status.state)
                && r.cached_status.running_id.unwrap_or(0) == target_profile_id
        };
        if still_active {
            match measure_tunnel_speed_internal(state, Some(use_tun_at_start)).await {
                Ok(spd) => Some(spd.speed_mbps),
                Err(_) => Some(0.0),
            }
        } else {
            None
        }
    } else if with_speed {
        Some(0.0)
    } else {
        None
    };

    let exit_country = trace.country.clone();

    let classify_google = |web: &WebProbeInfo,
                           api: &GoogleApiInfo,
                           country_blocked: bool,
                           require_auth_account: bool|
     -> ServiceCheckStatus {
        if country_blocked || api.geo_blocked || web.geo_blocked {
            let reason = if web.redirected_to_regions {
                "available_regions_redirect"
            } else if web.geo_blocked {
                "available_regions_page"
            } else {
                "region_blocked"
            };
            let suffix = if exit_country.is_empty() {
                String::new()
            } else {
                format!(": {exit_country}")
            };
            return ServiceCheckStatus {
                status: "bad".to_string(),
                ms: if web.ms > 0 { web.ms } else { api.ms },
                reason: reason.to_string(),
                note: format!("geo-blocked{suffix}"),
            };
        }
        if web.captcha {
            return ServiceCheckStatus {
                status: "warn".to_string(),
                ms: web.ms,
                reason: "challenge_or_rate_limit".to_string(),
                note: format!("CAPTCHA / rate limit ({} ms)", web.ms),
            };
        }
        if web.auth_required {
            return ServiceCheckStatus {
                status: "warn".to_string(),
                ms: web.ms,
                reason: "authentication_required".to_string(),
                note: format!("Google sign-in required ({} ms)", web.ms),
            };
        }
        if web.online {
            if require_auth_account {
                return ServiceCheckStatus {
                    status: "warn".to_string(),
                    ms: web.ms,
                    reason: "network_reachable_unverified".to_string(),
                    note: format!(
                        "App shell reachable ({} ms); Google account & prompt creation unverified in isolated probe",
                        web.ms
                    ),
                };
            }
            return ServiceCheckStatus {
                status: "ok".to_string(),
                ms: web.ms,
                reason: "ok".to_string(),
                note: format!("online ({} ms)", web.ms),
            };
        }
        if web.reachable && (200..400).contains(&web.status) {
            return ServiceCheckStatus {
                status: "warn".to_string(),
                ms: web.ms,
                reason: "network_reachable_unverified".to_string(),
                note: format!("HTTP {}, app unverified ({} ms)", web.status, web.ms),
            };
        }
        if web.is_timeout {
            return ServiceCheckStatus {
                status: "bad".to_string(),
                ms: 0,
                reason: "timeout".to_string(),
                note: if web.error.is_empty() {
                    "Timeout".to_string()
                } else {
                    web.error.clone()
                },
            };
        }
        if !any_reachable {
            return ServiceCheckStatus {
                status: "unknown".to_string(),
                ms: 0,
                reason: "network_unreachable".to_string(),
                note: if web.error.is_empty() {
                    "No tunnel response".to_string()
                } else {
                    web.error.clone()
                },
            };
        }
        ServiceCheckStatus {
            status: "bad".to_string(),
            ms: web.ms,
            reason: if web.status >= 400 {
                "http_error".to_string()
            } else {
                "offline".to_string()
            },
            note: if !web.error.is_empty() {
                format!("offline ({})", web.error)
            } else {
                format!("offline (HTTP {})", web.status)
            },
        }
    };

    let classify_cf_ai = |web: &WebProbeInfo,
                          api: &ApiAuthInfo,
                          country_blocked: bool|
     -> ServiceCheckStatus {
        if country_blocked || api.geo_blocked || web.geo_blocked {
            let reason = if web.redirected_to_regions {
                "available_regions_redirect"
            } else {
                "region_blocked"
            };
            let suffix = if exit_country.is_empty() {
                String::new()
            } else {
                format!(": {exit_country}")
            };
            return ServiceCheckStatus {
                status: "bad".to_string(),
                ms: if web.ms > 0 { web.ms } else { api.ms },
                reason: reason.to_string(),
                note: format!("geo-blocked{suffix}"),
            };
        }
        if web.online {
            return ServiceCheckStatus {
                status: "ok".to_string(),
                ms: web.ms,
                reason: "ok".to_string(),
                note: format!("online ({} ms)", web.ms),
            };
        }
        if web.cf_challenge || web.captcha {
            return ServiceCheckStatus {
                status: "warn".to_string(),
                ms: if web.ms > 0 { web.ms } else { api.ms },
                reason: "challenge_or_rate_limit".to_string(),
                note: format!("Cloudflare / rate limit check ({} ms)", web.ms),
            };
        }
        if api.authorized {
            return ServiceCheckStatus {
                status: "ok".to_string(),
                ms: api.ms,
                reason: "ok".to_string(),
                note: format!("API reachable ({} ms)", api.ms),
            };
        }
        if api.auth_required {
            return ServiceCheckStatus {
                status: "warn".to_string(),
                ms: api.ms,
                reason: "api_auth_required_web_failed".to_string(),
                note: format!("API requires auth; web HTTP {} ({} ms)", web.status, api.ms),
            };
        }
        if web.is_timeout {
            return ServiceCheckStatus {
                status: "bad".to_string(),
                ms: 0,
                reason: "timeout".to_string(),
                note: if web.error.is_empty() {
                    "Timeout".to_string()
                } else {
                    web.error.clone()
                },
            };
        }
        if !any_reachable {
            return ServiceCheckStatus {
                status: "unknown".to_string(),
                ms: 0,
                reason: "network_unreachable".to_string(),
                note: if web.error.is_empty() {
                    "No tunnel response".to_string()
                } else {
                    web.error.clone()
                },
            };
        }
        ServiceCheckStatus {
            status: "bad".to_string(),
            ms: web.ms,
            reason: if web.status >= 400 {
                "http_error".to_string()
            } else {
                "offline".to_string()
            },
            note: if !web.error.is_empty() {
                format!("offline ({})", web.error)
            } else {
                format!("offline (HTTP {})", web.status)
            },
        }
    };

    let services = AiServicesMap {
        gemini: classify_google(
            &g_web,
            &g_api,
            is_service_blocked_country("gemini", &exit_country),
            false,
        ),
        aistudio: classify_google(
            &s_web,
            &g_api,
            is_service_blocked_country("aistudio", &exit_country),
            true,
        ),
        chatgpt: classify_cf_ai(
            &c_web,
            &o_api,
            is_service_blocked_country("chatgpt", &exit_country),
        ),
        claude: classify_cf_ai(
            &cl_web,
            &a_api,
            is_service_blocked_country("claude", &exit_country),
        ),
    };

    let still_same_active = {
        let r = state.runtime.lock().unwrap();
        is_connected_state(&r.cached_status.state)
            && target_profile_id > 0
            && r.cached_status.running_id.unwrap_or(0) == target_profile_id
    };
    if !still_same_active {
        return Err("Active server changed during AI check".to_string());
    }

    if target_profile_id > 0 && !exit_country.is_empty() {
        state.ensure_geo_caches_loaded();
        let mut updated_addr: Option<String> = None;
        {
            let mut r = state.runtime.lock().unwrap();
            r.profile_exit_map.insert(
                target_profile_id.to_string(),
                ProfileExitEntry {
                    country: exit_country.clone(),
                    ip_out: trace.ip.clone(),
                },
            );
            if let Some(p) = r
                .cached_profiles
                .iter_mut()
                .find(|x| x.id == target_profile_id)
            {
                p.country = exit_country.clone();
                p.country_verified = true;
                if !trace.ip.is_empty() {
                    p.ip_out = trace.ip.clone();
                }
                if !p.address.is_empty() {
                    updated_addr = Some(p.address.to_ascii_lowercase());
                }
                if let Some(spd) = speed_mbps {
                    if spd > 0.0 && p.download_bps == 0 {
                        p.download_bps = (spd * 1e6).round() as i64;
                    }
                }
            }
            if let Some(ref addr) = updated_addr {
                r.geo_host_map.insert(addr.clone(), exit_country.clone());
            }
        }
        state.save_profile_exit_cache();
        if updated_addr.is_some() {
            state.save_geo_host_cache();
        }
        state.broadcast_state();
    }

    let list = [
        &services.gemini,
        &services.aistudio,
        &services.chatgpt,
        &services.claude,
    ];
    let accessible_services = list.iter().filter(|s| s.status == "ok").count();
    let warn_services = list.iter().filter(|s| s.status == "warn").count();
    let blocked_services = list.iter().filter(|s| s.status == "bad").count();
    let unknown_services = list.iter().filter(|s| s.status == "unknown").count();

    Ok(AiCheckResult {
        check_completed: true,
        ok: any_reachable,
        network_reachable: any_reachable,
        accessible_services,
        warn_services,
        blocked_services,
        unknown_services,
        profile_id: if target_profile_id > 0 {
            Some(target_profile_id)
        } else {
            None
        },
        exit_ip: trace.ip,
        country: exit_country,
        colo: trace.colo,
        speed_mbps,
        checked_at: now_millis(),
        services,
    })
}
