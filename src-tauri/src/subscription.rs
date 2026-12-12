use crate::parser::{
    into_server_profile, is_blocked_host, is_blocked_ip, parse_subscription_payload,
    smart_filter_nodes,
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

pub struct ImportOutput {
    pub profiles: Vec<ServerProfile>,
    pub raw_count: usize,
    pub source_url: Option<String>,
    pub summary: String,
}

pub async fn import_text_or_url<F>(
    input: &str,
    group_id: i64,
    start_id: i64,
    smart_filter: bool,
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
        on_progress(LatencyProgressEvent {
            kind: "importing".into(),
            scanning: true,
            single: false,
            cancelled: false,
            total: 100,
            done: 15,
            online_count: 0,
            label: "Downloading subscription securely...".into(),
            active_ids: Vec::new(),
            target_ids: Vec::new(),
            delta_completed: HashMap::new(),
        });
        let text = fetch_subscription_text(trimmed).await?;
        (text, Some(trimmed.to_string()))
    } else {
        (trimmed.to_string(), None)
    };

    on_progress(LatencyProgressEvent {
        kind: "importing".into(),
        scanning: true,
        single: false,
        cancelled: false,
        total: 100,
        done: 45,
        online_count: 0,
        label: "Parsing protocols & deduplicating...".into(),
        active_ids: Vec::new(),
        target_ids: Vec::new(),
        delta_completed: HashMap::new(),
    });

    let parsed = parse_subscription_payload(&payload);
    if parsed.is_empty() {
        return Err("No supported proxy nodes found (VLESS, VMess, Trojan, SS, Hysteria2, TUIC, Clash YAML, or sing-box JSON)".into());
    }

    if smart_filter && parsed.len() > 24 {
        on_progress(LatencyProgressEvent {
            kind: "importing".into(),
            scanning: true,
            single: false,
            cancelled: false,
            total: 100,
            done: 70,
            online_count: 0,
            label: format!("Smart Filter: TCP-probing {} candidates...", parsed.len()),
            active_ids: Vec::new(),
            target_ids: Vec::new(),
            delta_completed: HashMap::new(),
        });
    }

    let (filtered, raw_count) = smart_filter_nodes(parsed, smart_filter, strict_tls).await;

    let mut profiles = Vec::with_capacity(filtered.len());
    let mut next_id = start_id;
    for (node, tcp_ms) in filtered {
        profiles.push(into_server_profile(next_id, group_id, node, tcp_ms));
        next_id += 1;
    }

    on_progress(LatencyProgressEvent {
        kind: "importing".into(),
        scanning: false,
        single: false,
        cancelled: false,
        total: 100,
        done: 100,
        online_count: profiles.len(),
        label: String::new(),
        active_ids: Vec::new(),
        target_ids: Vec::new(),
        delta_completed: HashMap::new(),
    });

    let summary = if smart_filter && raw_count > profiles.len() {
        format!(
            "Imported {} fast AI-ready servers (Smart Filter from {} raw nodes)",
            profiles.len(),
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
