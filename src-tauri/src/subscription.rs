use crate::core_manager::push_log;
use crate::network_probe::verify_candidates_via_singbox;
use crate::parser::{
    into_server_profile, is_blocked_host, is_blocked_ip, parse_subscription_payload,
    pre_filter_tcp_candidates, ADAPTIVE_FALLBACK_MAX_MS, ADAPTIVE_MIN_FAST_COUNT, FINAL_MAX_KEEP,
    MAX_FAST_PING_MS, STAGE2_VERIFY_CAP, TCP_PREFILTER_TIMEOUT_MS, UNFILTERED_MAX_MS,
};
use crate::state::SutemiPaths;
use crate::types::{LatencyProgressEvent, ServerProfile};
use reqwest::redirect::Policy;
use reqwest::Client;
use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use url::Url;

const MAX_SUBSCRIPTION_BYTES: usize = 8 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;
const FETCH_TIMEOUT_SECS: u64 = 12;

async fn validate_public_url(raw: &str) -> Result<(Url, Vec<std::net::SocketAddr>), String> {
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
        Duration::from_secs(3),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| format!("DNS lookup timed out for {host}"))?
    .map_err(|e| format!("DNS resolution failed for {host}: {e}"))?;

    let mut validated: Vec<std::net::SocketAddr> = Vec::new();
    for sock in addrs {
        if is_blocked_ip(sock.ip()) {
            return Err(format!(
                "Blocked private/local target IP {} for subscription host {host}",
                sock.ip()
            ));
        }
        validated.push(sock);
    }
    if validated.is_empty() {
        return Err(format!("Could not resolve IP address for {host}"));
    }

    Ok((url, validated))
}

pub async fn fetch_subscription_text(raw_url: &str) -> Result<String, String> {
    let mut current_url = raw_url.trim().to_string();
    for _ in 0..=MAX_REDIRECTS {
        let (parsed, resolved_addrs) = validate_public_url(&current_url).await?;
        let mut builder = Client::builder()
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(FETCH_TIMEOUT_SECS))
            .user_agent("Sutemi/2.0 (sing-box; Tauri)");
        if let Some(host) = parsed.host_str() {
            if host.parse::<std::net::IpAddr>().is_err() {
                builder = builder.resolve_to_addrs(host, &resolved_addrs);
            }
        }
        let client = builder
            .build()
            .map_err(|e| format!("Failed to initialize HTTP client: {e}"))?;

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

        let bytes = tokio::time::timeout(Duration::from_secs(FETCH_TIMEOUT_SECS), resp.bytes())
            .await
            .map_err(|_| "Timed out reading subscription body".to_string())?
            .map_err(|e| format!("Failed reading subscription body: {e}"))?;
        if bytes.len() > MAX_SUBSCRIPTION_BYTES {
            return Err("Subscription payload exceeds 8 MiB safety limit".into());
        }

        return Ok(String::from_utf8_lossy(&bytes).to_string());
    }

    Err("Too many HTTP redirects while downloading subscription".into())
}

pub async fn fetch_subscription_with_fallbacks(
    urls: &[String],
    cancel: &CancellationToken,
) -> Result<(String, String), String> {
    let mut last_err = "No pool URLs configured".to_string();
    for raw in urls {
        if cancel.is_cancelled() {
            return Err("Download cancelled by user".into());
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let res = tokio::select! {
            _ = cancel.cancelled() => return Err("Download cancelled by user".into()),
            r = fetch_subscription_text(trimmed) => r,
        };
        match res {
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

fn emit_import_progress<F>(
    on_progress: &mut F,
    scanning: bool,
    done: usize,
    online: usize,
    label: String,
) where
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

#[allow(clippy::too_many_arguments)]
async fn process_import_payload<F>(
    payload: &str,
    source_url: Option<String>,
    group_id: i64,
    start_id: i64,
    fast_filter: bool,
    strict_tls: bool,
    singbox_bin: Option<&Path>,
    paths: &SutemiPaths,
    cancel: &CancellationToken,
    logs: Arc<Mutex<VecDeque<String>>>,
    mut on_progress: F,
) -> Result<ImportOutput, String>
where
    F: FnMut(LatencyProgressEvent),
{
    let bin = singbox_bin.ok_or_else(|| {
        emit_import_progress(&mut on_progress, false, 100, 0, String::new());
        "sing-box.exe is required for Stage 2 proxy verification. Run setup.ps1.".to_string()
    })?;

    emit_import_progress(
        &mut on_progress,
        true,
        25,
        0,
        "Parsing protocols & removing decoys...".into(),
    );

    let parsed = parse_subscription_payload(payload);
    if parsed.is_empty() {
        emit_import_progress(&mut on_progress, false, 100, 0, String::new());
        return Err(
            "No supported proxy nodes found (VLESS, VMess, Trojan, SS, Hysteria2, TUIC, Clash YAML, or sing-box JSON)"
                .into(),
        );
    }

    emit_import_progress(
        &mut on_progress,
        true,
        38,
        0,
        format!(
            "Stage 1: TCP pre-filter ({TCP_PREFILTER_TIMEOUT_MS} ms) & /24 dedup on {} nodes...",
            parsed.len()
        ),
    );

    let (stage1, raw_count) =
        pre_filter_tcp_candidates(parsed, strict_tls, STAGE2_VERIFY_CAP, cancel).await;

    if cancel.is_cancelled() {
        emit_import_progress(&mut on_progress, false, 100, 0, String::new());
        return Err("Import cancelled by user".into());
    }

    if stage1.is_empty() {
        emit_import_progress(&mut on_progress, false, 100, 0, String::new());
        return Err(format!(
            "0 servers responded to Stage 1 TCP pre-filter ({TCP_PREFILTER_TIMEOUT_MS} ms) out of {raw_count} nodes."
        ));
    }

    let mut provisional = Vec::with_capacity(stage1.len());
    for (idx, (node, _tcp_ms)) in stage1.into_iter().enumerate() {
        provisional.push(into_server_profile(
            start_id + idx as i64,
            group_id,
            node,
            None,
        ));
    }

    emit_import_progress(
        &mut on_progress,
        true,
        50,
        0,
        format!(
            "Stage 2: sing-box warm verification ({} candidates)...",
            provisional.len()
        ),
    );

    let (verified_map, cancelled) = verify_candidates_via_singbox(
        bin,
        paths,
        &provisional,
        cancel,
        &logs,
        |done, total, online| {
            let pct = 50 + ((done * 46) / total.max(1));
            emit_import_progress(
                &mut on_progress,
                true,
                pct.min(96),
                online,
                format!("Stage 2 sing-box check: {done}/{total} ({online} live)"),
            );
        },
    )
    .await?;

    if cancelled || cancel.is_cancelled() {
        emit_import_progress(&mut on_progress, false, 100, 0, String::new());
        return Err("Import cancelled by user".into());
    }

    let mut live_verified: Vec<ServerProfile> = provisional
        .into_iter()
        .filter_map(|mut prof| {
            let warm_ms = verified_map.get(&prof.id).copied()?;
            if warm_ms > 0 {
                prof.latency = Some(warm_ms);
                Some(prof)
            } else {
                None
            }
        })
        .collect();

    live_verified.sort_by_key(|p| p.latency.unwrap_or(i64::MAX));
    let total_live = live_verified.len();

    let (profiles, summary) = if fast_filter {
        let mut fast: Vec<ServerProfile> = Vec::new();
        let mut mid: Vec<ServerProfile> = Vec::new();
        for p in live_verified {
            let ms = p.latency.unwrap_or(i64::MAX);
            if ms <= MAX_FAST_PING_MS {
                fast.push(p);
            } else if ms <= ADAPTIVE_FALLBACK_MAX_MS {
                mid.push(p);
            }
        }
        fast.truncate(FINAL_MAX_KEEP);
        let fast_count = fast.len();
        let mut mid_count = 0usize;
        if fast.len() < ADAPTIVE_MIN_FAST_COUNT {
            let need = ADAPTIVE_MIN_FAST_COUNT - fast.len();
            for p in mid.into_iter().take(need) {
                fast.push(p);
                mid_count += 1;
            }
        }

        if fast.is_empty() {
            emit_import_progress(&mut on_progress, false, 100, 0, String::new());
            return Err(if total_live > 0 {
                format!(
                    "0 verified servers ≤ {ADAPTIVE_FALLBACK_MAX_MS} ms ({total_live} live nodes were > {ADAPTIVE_FALLBACK_MAX_MS} ms). Uncheck 'Fast Filter (Smart ≤ {MAX_FAST_PING_MS}ms)' to allow up to {UNFILTERED_MAX_MS} ms."
                )
            } else {
                format!(
                    "0 servers passed Stage 2 sing-box HTTP-204 check out of {raw_count} raw nodes."
                )
            });
        }

        let mid_min = MAX_FAST_PING_MS + 1;
        let summary = if mid_count > 0 {
            format!(
                "Imported {} verified servers ({fast_count} ≤{MAX_FAST_PING_MS} ms + {mid_count} fallback {mid_min}–{ADAPTIVE_FALLBACK_MAX_MS} ms from {raw_count} raw)",
                fast.len()
            )
        } else {
            format!(
                "Imported {} verified fast servers (≤{MAX_FAST_PING_MS} ms from {raw_count} raw)",
                fast.len()
            )
        };
        (fast, summary)
    } else {
        let mut kept: Vec<ServerProfile> = live_verified
            .into_iter()
            .filter(|p| p.latency.map(|ms| ms <= UNFILTERED_MAX_MS).unwrap_or(false))
            .collect();
        kept.truncate(FINAL_MAX_KEEP);
        if kept.is_empty() {
            emit_import_progress(&mut on_progress, false, 100, 0, String::new());
            return Err(format!(
                "0 servers passed Stage 2 sing-box verification (≤ {UNFILTERED_MAX_MS} ms) from {raw_count} raw nodes."
            ));
        }
        let summary = format!(
            "Imported {} verified servers (≤{UNFILTERED_MAX_MS} ms from {raw_count} raw)",
            kept.len()
        );
        (kept, summary)
    };

    push_log(&logs, summary.as_str());
    emit_import_progress(&mut on_progress, false, 100, profiles.len(), String::new());

    Ok(ImportOutput {
        profiles,
        raw_count,
        source_url,
        summary,
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn import_text_or_url<F>(
    input: &str,
    group_id: i64,
    start_id: i64,
    fast_filter: bool,
    strict_tls: bool,
    singbox_bin: Option<&Path>,
    paths: &SutemiPaths,
    cancel: &CancellationToken,
    logs: Arc<Mutex<VecDeque<String>>>,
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
            12,
            0,
            "Downloading subscription (12s timeout)...".into(),
        );
        let text = match tokio::select! {
            _ = cancel.cancelled() => Err("Download cancelled by user".to_string()),
            r = fetch_subscription_text(trimmed) => r,
        } {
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
        singbox_bin,
        paths,
        cancel,
        logs,
        on_progress,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn import_from_url_candidates<F>(
    urls: &[String],
    group_id: i64,
    start_id: i64,
    fast_filter: bool,
    strict_tls: bool,
    singbox_bin: Option<&Path>,
    paths: &SutemiPaths,
    cancel: &CancellationToken,
    logs: Arc<Mutex<VecDeque<String>>>,
    mut on_progress: F,
) -> Result<ImportOutput, String>
where
    F: FnMut(LatencyProgressEvent),
{
    emit_import_progress(
        &mut on_progress,
        true,
        12,
        0,
        "Downloading server pool (12s mirror failover)...".into(),
    );
    let (payload, winning_url) = match fetch_subscription_with_fallbacks(urls, cancel).await {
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
        singbox_bin,
        paths,
        cancel,
        logs,
        on_progress,
    )
    .await
}
