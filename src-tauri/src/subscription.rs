use crate::parser::{
    into_server_profile, is_blocked_host, is_blocked_ip, parse_subscription_payload,
    smart_filter_nodes, MAX_FAST_PING_MS,
};
use crate::types::{LatencyProgressEvent, ServerProfile};
use reqwest::redirect::Policy;
use reqwest::Client;
use std::collections::HashMap;
use std::time::Duration;
use url::Url;

const MAX_SUBSCRIPTION_BYTES: usize = 8 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;

async fn validate_public_url(raw: &str) -> Result<Url, String> {
    let url = Url::parse(raw).map_err(|e| format!("Invalid subscription URL: {e}"))?;
    match url.scheme() {
        "http" | "https" => {}
        s => return Err(format!("Unsupported URL scheme '{s}': only http/https allowed")),
    }
    let host = url
        .host_str()
        .ok_or_else(|| "Subscription URL has no host".to_string())?;
    if is_blocked_host(host) {
        return Err(format!("Blocked local/private subscription host: {host}"));
    }

    let port = url.port_or_known_default().unwrap_or(443);
    let addrs = tokio::time::timeout(
        Duration::from_secs(6),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| format!("DNS lookup timed out for {host}"))?
    .map_err(|e| format!("DNS resolution failed for {host}: {e}"))?;

    let mut any_addr = false;
    for sock in addrs {
        any_addr = true;
        if is_blocked_ip(sock.ip()) {
            return Err(format!(
                "Blocked SSRF target IP {} for subscription host {host}",
                sock.ip()
            ));
        }
    }
    if !any_addr {
        return Err(format!("Could not resolve IP address for {host}"));
    }

    Ok(url)
}

pub async fn fetch_subscription_text(raw_url: &str) -> Result<String, String> {
    let client = Client::builder()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(18))
        .user_agent("Sutemi/2.0 (sing-box; Tauri)")
        .build()
        .map_err(|e| format!("Failed to initialize HTTP client: {e}"))?;

    let mut current_url = raw_url.trim().to_string();
    for _ in 0..=MAX_REDIRECTS {
        let parsed = validate_public_url(&current_url).await?;
        let resp = client
            .get(parsed.clone())
            .send()
            .await
            .map_err(|e| format!("Failed to download subscription: {e}"))?;

        if resp.status().is_redirection() {
            let loc = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| "Redirect response missing Location header".to_string())?;
            let next = parsed
                .join(loc)
                .map_err(|e| format!("Invalid redirect URL: {e}"))?;
            current_url = next.to_string();
            continue;
        }

        if !resp.status().is_success() {
            return Err(format!(
                "Subscription server returned HTTP {}",
                resp.status()
            ));
        }

        if let Some(len) = resp.content_length() {
            if len as usize > MAX_SUBSCRIPTION_BYTES {
                return Err("Subscription payload exceeds 8 MiB safety limit".into());
            }
        }

        let bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("Failed reading subscription body: {e}"))?;
        if bytes.len() > MAX_SUBSCRIPTION_BYTES {
            return Err("Subscription payload exceeds 8 MiB safety limit".into());
        }

        return Ok(String::from_utf8_lossy(&bytes).to_string());
    }

    Err("Too many HTTP redirects while downloading subscription".into())
}

pub async fn fetch_subscription_with_fallbacks(urls: &[String]) -> Result<(String, String), String> {
    let mut last_err = "No pool URLs configured".to_string();
    for raw in urls {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        match fetch_subscription_text(trimmed).await {
            Ok(text) if !text.trim().is_empty() => {
                return Ok((text, trimmed.to_string()));
            }
            Ok(_) => {
                last_err = "Pool returned an empty response".to_string();
            }
            Err(e) => {
                last_err = e;
            }
        }
    }
    Err(last_err)
}

pub struct ImportOutput {
    pub profiles: Vec<ServerProfile>,
    pub raw_count: usize,
    pub source_url: Option<String>,
    pub summary: String,
}

fn emit_import_progress<F>(on_progress: &mut F, scanning: bool, done: usize, online: usize, label: String)
where
    F: FnMut(LatencyProgressEvent),
{
    on_progress(LatencyProgressEvent {
        kind: "importing".into(),
        scanning,
        single: false,
        cancelled: false,
        total: 100,
        done,
        online_count: online,
        label,
        active_ids: Vec::new(),
        target_ids: Vec::new(),
        delta_completed: HashMap::new(),
    });
}

async fn process_import_payload<F>(
    payload: &str,
    source_url: Option<String>,
    group_id: i64,
    start_id: i64,
    fast_filter: bool,
    strict_tls: bool,
    mut on_progress: F,
) -> Result<ImportOutput, String>
where
    F: FnMut(LatencyProgressEvent),
{
    emit_import_progress(
        &mut on_progress,
        true,
        45,
        0,
        "Parsing protocols & cleaning names...".into(),
    );

    let parsed = parse_subscription_payload(payload);
    if parsed.is_empty() {
        emit_import_progress(&mut on_progress, false, 100, 0, String::new());
        return Err(
            "No supported proxy nodes found (VLESS, VMess, Trojan, SS, Hysteria2, TUIC, Clash YAML, or sing-box JSON)"
                .into(),
        );
    }

    if fast_filter {
        emit_import_progress(
            &mut on_progress,
            true,
            70,
            0,
            format!(
                "Fast Filter (≤ {} ms): probing {} candidates...",
                MAX_FAST_PING_MS,
                parsed.len()
            ),
        );
    }

    let (filtered, raw_count) = smart_filter_nodes(parsed, fast_filter, strict_tls).await;

    if fast_filter && raw_count > 0 && filtered.is_empty() {
        emit_import_progress(&mut on_progress, false, 100, 0, String::new());
        return Err(format!(
            "No servers responded with ping ≤ {MAX_FAST_PING_MS} ms (checked {raw_count} nodes). Uncheck 'Fast Filter (Ping ≤ 150 ms)' in Server Pools to import without the 150 ms cap."
        ));
    }

    let mut profiles = Vec::with_capacity(filtered.len());
    let mut next_id = start_id;
    for (node, tcp_ms) in filtered {
        profiles.push(into_server_profile(next_id, group_id, node, tcp_ms));
        next_id += 1;
    }

    emit_import_progress(&mut on_progress, false, 100, profiles.len(), String::new());

    let summary = if fast_filter {
        format!(
            "Imported {} fast server(s) (≤ {} ms) from {} raw nodes",
            profiles.len(),
            MAX_FAST_PING_MS,
            raw_count
        )
    } else {
        format!("Imported {} server(s)", profiles.len())
    };

    Ok(ImportOutput {
        profiles,
        raw_count,
        source_url,
        summary,
    })
}

pub async fn import_text_or_url<F>(
    input: &str,
    group_id: i64,
    start_id: i64,
    fast_filter: bool,
    strict_tls: bool,
    mut on_progress: F,
) -> Result<ImportOutput, String>
where
    F: FnMut(LatencyProgressEvent),
{
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("Paste a server URI (vless://, hy2://, trojan://, ss://) or subscription URL".into());
    }

    let is_http_url = (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
        && !trimmed.contains('\n')
        && !trimmed.contains(' ');

    let (payload, source_url) = if is_http_url {
        emit_import_progress(
            &mut on_progress,
            true,
            15,
            0,
            "Downloading subscription securely...".into(),
        );
        let text = match fetch_subscription_text(trimmed).await {
            Ok(t) => t,
            Err(e) => {
                emit_import_progress(&mut on_progress, false, 100, 0, String::new());
                return Err(e);
            }
        };
        (text, Some(trimmed.to_string()))
    } else {
        (trimmed.to_string(), None)
    };

    process_import_payload(
        &payload,
        source_url,
        group_id,
        start_id,
        fast_filter,
        strict_tls,
        on_progress,
    )
    .await
}

pub async fn import_from_url_candidates<F>(
    urls: &[String],
    group_id: i64,
    start_id: i64,
    fast_filter: bool,
    strict_tls: bool,
    mut on_progress: F,
) -> Result<ImportOutput, String>
where
    F: FnMut(LatencyProgressEvent),
{
    emit_import_progress(
        &mut on_progress,
        true,
        15,
        0,
        "Downloading server pool...".into(),
    );
    let (payload, winning_url) = match fetch_subscription_with_fallbacks(urls).await {
        Ok(res) => res,
        Err(e) => {
            emit_import_progress(&mut on_progress, false, 100, 0, String::new());
            return Err(e);
        }
    };

    process_import_payload(
        &payload,
        Some(winning_url),
        group_id,
        start_id,
        fast_filter,
        strict_tls,
        on_progress,
    )
    .await
}
