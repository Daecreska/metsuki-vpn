use crate::ai_radar::{fetch_exit_ip_info, measure_tunnel_speed, measure_tunnel_upload_bps};
use crate::config_builder::{
    build_probe_dns_server, build_probe_singbox_config_with_opts, node_tag, prepare_outbound,
};
use crate::core_manager::{
    build_local_api_client, clash_switch_selector, clash_test_delay, detect_core_version,
    generate_session_secret, pick_free_port, push_log, spawn_core_process,
    validate_singbox_config, wait_for_core_ready,
};
use crate::state::{write_json_atomic, SutemiPaths};
use crate::types::{CoreKind, LatencyProgressEvent, ServerProfile};
use reqwest::{Client, Proxy};
use serde_json::json;
use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

pub const DELAY_TEST_URL: &str = "https://www.gstatic.com/generate_204";
pub const PROBE_DELAY_TIMEOUT_MS: u64 = 3500;
const PROBE_BATCH_SIZE: usize = 48;

pub struct LatencyScanResult {
    pub results: HashMap<i64, i64>,
    pub online_count: usize,
    pub cancelled: bool,
}

const FALLBACK_DELAY_TEST_URL: &str = "http://cp.cloudflare.com/generate_204";

/// Two-step real proxy latency measurement inside an isolated sing-box instance:
/// 1) Warm-up request validates TLS/Reality handshake, auth, and HTTP 204 proxy tunnel
///    (falling back to Cloudflare generate_204 on fast non-timeout rejection).
/// 2) 2nd warm ping measures steady-state RTT without cold handshake overhead.
pub async fn warm_clash_delay(
    client: &Client,
    clash_port: u16,
    secret: &str,
    tag: &str,
    timeout_ms: u64,
    cancel: &CancellationToken,
) -> Option<i64> {
    if cancel.is_cancelled() {
        return None;
    }
    let first = tokio::select! {
        _ = cancel.cancelled() => return None,
        r = clash_test_delay(client, clash_port, secret, tag, DELAY_TEST_URL, timeout_ms) => r,
    };
    let probe_url = match first {
        Ok(ms) if ms > 0 => DELAY_TEST_URL,
        Err(_) if !cancel.is_cancelled() => {
            let fb = tokio::select! {
                _ = cancel.cancelled() => return None,
                r = clash_test_delay(client, clash_port, secret, tag, FALLBACK_DELAY_TEST_URL, timeout_ms) => r,
            };
            if fb.is_err() {
                return None;
            }
            FALLBACK_DELAY_TEST_URL
        }
        _ => return None,
    };
    if cancel.is_cancelled() {
        return None;
    }
    let second = tokio::select! {
        _ = cancel.cancelled() => return None,
        r = clash_test_delay(client, clash_port, secret, tag, probe_url, timeout_ms) => r,
    };
    match second {
        Ok(warm_ms) if warm_ms > 0 => Some(warm_ms),
        _ => None,
    }
}

/// Recursively filters out any single malformed outbound from a probe chunk via `sing-box check`
/// so one bad node in a subscription never breaks verification for the remaining candidates.
#[allow(clippy::too_many_arguments)]
fn filter_valid_probe_chunk<'a>(
    singbox_bin: &'a Path,
    cfg_path: &'a Path,
    chunk: Vec<ServerProfile>,
    clash_port: u16,
    secret: &'a str,
    singbox_version: &'a str,
    cancel: &'a CancellationToken,
    logs: &'a Arc<Mutex<VecDeque<String>>>,
    first_err: &'a mut Option<String>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<ServerProfile>> + Send + 'a>> {
    Box::pin(async move {
        if chunk.is_empty() || cancel.is_cancelled() {
            return Vec::new();
        }
        let cfg =
            build_probe_singbox_config_with_opts(&chunk, None, clash_port, secret, singbox_version);
        if write_json_atomic(cfg_path, &cfg).is_err() {
            return Vec::new();
        }
        match validate_singbox_config(singbox_bin, cfg_path).await {
            Ok(()) => return chunk,
            Err(err) => {
                let is_global_schema_err = {
                    let low = err.to_ascii_lowercase();
                    !low.contains("outbounds")
                        && (low.contains("unknown field")
                            || low.contains("log.")
                            || low.contains("dns.")
                            || low.contains("inbounds.")
                            || low.contains("experimental."))
                };
                if first_err.is_none() {
                    push_log(logs, format!("Probe config check failed: {err}"));
                    *first_err = Some(err);
                }
                if is_global_schema_err {
                    return Vec::new();
                }
            }
        }
        if chunk.len() == 1 {
            push_log(
                logs,
                format!(
                    "Probe skipped incompatible outbound '{}' ({}:{})",
                    chunk[0].name, chunk[0].address, chunk[0].port
                ),
            );
            return Vec::new();
        }
        let mid = chunk.len() / 2;
        let (left, right) = chunk.split_at(mid);
        let mut valid = filter_valid_probe_chunk(
            singbox_bin,
            cfg_path,
            left.to_vec(),
            clash_port,
            secret,
            singbox_version,
            cancel,
            logs,
            first_err,
        )
        .await;
        let mut right_valid = filter_valid_probe_chunk(
            singbox_bin,
            cfg_path,
            right.to_vec(),
            clash_port,
            secret,
            singbox_version,
            cancel,
            logs,
            first_err,
        )
        .await;
        valid.append(&mut right_valid);
        valid
    })
}

/// Scans real HTTPS proxy latency via isolated ephemeral sing-box probe batches (up to 96 nodes
/// per headless process, Clash API only — no TUN, no system proxy) using warm-up + 2nd warm ping.
pub async fn run_latency_scan<F>(
    singbox_bin: &Path,
    paths: &SutemiPaths,
    targets: Vec<ServerProfile>,
    cancel: CancellationToken,
    logs: Arc<Mutex<VecDeque<String>>>,
    mut on_progress: F,
) -> Result<LatencyScanResult, String>
where
    F: FnMut(LatencyProgressEvent),
{
    let total = targets.len();
    if total == 0 {
        return Ok(LatencyScanResult {
            results: HashMap::new(),
            online_count: 0,
            cancelled: false,
        });
    }

    let single = total == 1;
    let target_ids: Vec<i64> = targets.iter().map(|p| p.id).collect();
    let client = build_local_api_client();

    let mut all_results: HashMap<i64, i64> = HashMap::with_capacity(total);
    let mut online_count = 0usize;
    let mut done = 0usize;
    let mut cancelled = false;

    on_progress(LatencyProgressEvent {
        kind: "latency".into(),
        scanning: true,
        single,
        cancelled: false,
        total,
        done: 0,
        online_count: 0,
        label: "Starting warm HTTPS proxy probe...".into(),
        active_ids: target_ids.iter().copied().take(8).collect(),
        target_ids: target_ids.clone(),
        delta_completed: HashMap::new(),
    });

    let singbox_ver = detect_core_version(singbox_bin, CoreKind::SingBox).await;
    let mut first_check_err: Option<String> = None;

    for (batch_idx, raw_chunk) in targets.chunks(PROBE_BATCH_SIZE).enumerate() {
        if cancel.is_cancelled() {
            cancelled = true;
            break;
        }

        let clash_port = pick_free_port()?;
        let secret = generate_session_secret()?;
        let probe_cfg_path = paths
            .data_dir
            .join(format!("probe-latency-{}-{batch_idx}.json", std::process::id()));

        let valid_chunk = filter_valid_probe_chunk(
            singbox_bin,
            &probe_cfg_path,
            raw_chunk.to_vec(),
            clash_port,
            &secret,
            &singbox_ver,
            &cancel,
            &logs,
            &mut first_check_err,
        )
        .await;

        if cancel.is_cancelled() {
            let _ = std::fs::remove_file(&probe_cfg_path);
            cancelled = true;
            break;
        }

        // Any node stripped by config validation is immediately marked dead (-1)
        let valid_ids: std::collections::HashSet<i64> = valid_chunk.iter().map(|p| p.id).collect();
        for p in raw_chunk {
            if !valid_ids.contains(&p.id) {
                all_results.insert(p.id, -1);
                done += 1;
            }
        }

        if valid_chunk.is_empty() {
            let _ = std::fs::remove_file(&probe_cfg_path);
            continue;
        }

        let probe_cfg = build_probe_singbox_config_with_opts(
            &valid_chunk,
            None,
            clash_port,
            &secret,
            &singbox_ver,
        );
        let mut probe_core = match spawn_core_process(
            CoreKind::SingBox,
            singbox_bin,
            &probe_cfg_path,
            &probe_cfg,
            0,
            clash_port,
            secret.clone(),
            Arc::clone(&logs),
        ) {
            Ok(c) => c,
            Err(e) => {
                let _ = std::fs::remove_file(&probe_cfg_path);
                return Err(e);
            }
        };

        if let Err(e) = wait_for_core_ready(&mut probe_core, &client, &logs, 5000).await {
            probe_core.stop().await;
            let _ = std::fs::remove_file(&probe_cfg_path);
            return Err(format!("Probe engine failed to start: {e}"));
        }

        let sem = Arc::new(Semaphore::new(24));
        let mut handles = Vec::with_capacity(valid_chunk.len());
        let active_batch: Vec<i64> = valid_chunk.iter().map(|p| p.id).collect();

        for p in &valid_chunk {
            let pid = p.id;
            let tag = node_tag(pid);
            let cli = client.clone();
            let sec = secret.clone();
            let permit_sem = Arc::clone(&sem);
            let tok = cancel.clone();

            handles.push(tokio::spawn(async move {
                if tok.is_cancelled() {
                    return (pid, None);
                }
                let _permit = match permit_sem.acquire_owned().await {
                    Ok(p) => p,
                    Err(_) => return (pid, None),
                };
                if tok.is_cancelled() {
                    return (pid, None);
                }
                let warm_ms = warm_clash_delay(
                    &cli,
                    clash_port,
                    &sec,
                    &tag,
                    PROBE_DELAY_TIMEOUT_MS,
                    &tok,
                )
                .await;
                if tok.is_cancelled() {
                    return (pid, None);
                }
                match warm_ms {
                    Some(ms) if ms > 0 => (pid, Some(ms)),
                    _ => (pid, Some(-1)),
                }
            }));
        }

        let mut batch_delta: HashMap<String, i64> = HashMap::new();
        for h in handles {
            if let Ok((pid, Some(ms))) = h.await {
                all_results.insert(pid, ms);
                batch_delta.insert(pid.to_string(), ms);
                done += 1;
                if ms > 0 {
                    online_count += 1;
                }
                if batch_delta.len() >= 4 || done == total {
                    on_progress(LatencyProgressEvent {
                        kind: "latency".into(),
                        scanning: true,
                        single,
                        cancelled: false,
                        total,
                        done,
                        online_count,
                        label: format!("Probed {done}/{total}"),
                        active_ids: active_batch
                            .iter()
                            .copied()
                            .filter(|id| !all_results.contains_key(id))
                            .take(16)
                            .collect(),
                        target_ids: target_ids.clone(),
                        delta_completed: std::mem::take(&mut batch_delta),
                    });
                }
            }
        }

        if !batch_delta.is_empty() {
            on_progress(LatencyProgressEvent {
                kind: "latency".into(),
                scanning: true,
                single,
                cancelled: cancel.is_cancelled(),
                total,
                done,
                online_count,
                label: format!("Probed {done}/{total}"),
                active_ids: Vec::new(),
                target_ids: target_ids.clone(),
                delta_completed: batch_delta,
            });
        }

        // Always terminate ephemeral probe core & delete temp config immediately
        probe_core.stop().await;
        let _ = std::fs::remove_file(&probe_cfg_path);

        if cancel.is_cancelled() {
            cancelled = true;
            break;
        }
    }

    on_progress(LatencyProgressEvent {
        kind: "latency".into(),
        scanning: false,
        single,
        cancelled,
        total,
        done,
        online_count,
        label: String::new(),
        active_ids: Vec::new(),
        target_ids,
        delta_completed: HashMap::new(),
    });

    Ok(LatencyScanResult {
        results: all_results,
        online_count,
        cancelled,
    })
}

/// Stage 2 batch headless `sing-box` verification used during subscription/pool import.
/// Spawns an isolated Clash-API-only `sing-box` probe per batch of up to 48 candidates,
/// performs warm-up + 2nd warm HTTP-204 ping (`www.gstatic.com/generate_204`),
/// and guarantees cleanup of process + temp config on completion, error, or cancellation.
pub async fn verify_candidates_via_singbox<F>(
    singbox_bin: &Path,
    paths: &SutemiPaths,
    candidates: &[ServerProfile],
    cancel: &CancellationToken,
    logs: &Arc<Mutex<VecDeque<String>>>,
    mut on_progress: F,
) -> Result<(HashMap<i64, i64>, bool), String>
where
    F: FnMut(usize, usize, usize),
{
    let total = candidates.len();
    if total == 0 {
        return Ok((HashMap::new(), false));
    }

    let singbox_ver = detect_core_version(singbox_bin, CoreKind::SingBox).await;
    let client = build_local_api_client();
    let mut verified: HashMap<i64, i64> = HashMap::with_capacity(total);
    let mut done = 0usize;
    let mut online_count = 0usize;
    let mut valid_total = 0usize;
    let mut first_check_err: Option<String> = None;
    let mut cancelled = false;

    for (batch_idx, raw_chunk) in candidates.chunks(PROBE_BATCH_SIZE).enumerate() {
        if cancel.is_cancelled() {
            cancelled = true;
            break;
        }

        let clash_port = pick_free_port()?;
        let secret = generate_session_secret()?;
        let probe_cfg_path = paths
            .data_dir
            .join(format!("probe-import-{}-{batch_idx}.json", std::process::id()));

        let valid_chunk = filter_valid_probe_chunk(
            singbox_bin,
            &probe_cfg_path,
            raw_chunk.to_vec(),
            clash_port,
            &secret,
            &singbox_ver,
            cancel,
            logs,
            &mut first_check_err,
        )
        .await;

        valid_total += valid_chunk.len();
        done += raw_chunk.len().saturating_sub(valid_chunk.len());

        if cancel.is_cancelled() {
            let _ = std::fs::remove_file(&probe_cfg_path);
            cancelled = true;
            break;
        }

        if valid_chunk.is_empty() {
            let _ = std::fs::remove_file(&probe_cfg_path);
            on_progress(done, total, online_count);
            continue;
        }

        let probe_cfg = build_probe_singbox_config_with_opts(
            &valid_chunk,
            None,
            clash_port,
            &secret,
            &singbox_ver,
        );
        let mut probe_core = match spawn_core_process(
            CoreKind::SingBox,
            singbox_bin,
            &probe_cfg_path,
            &probe_cfg,
            0,
            clash_port,
            secret.clone(),
            Arc::clone(logs),
        ) {
            Ok(c) => c,
            Err(e) => {
                let _ = std::fs::remove_file(&probe_cfg_path);
                return Err(e);
            }
        };

        if let Err(e) = wait_for_core_ready(&mut probe_core, &client, logs, 5000).await {
            probe_core.stop().await;
            let _ = std::fs::remove_file(&probe_cfg_path);
            return Err(format!("Import verification probe failed to start: {e}"));
        }

        let sem = Arc::new(Semaphore::new(24));
        let mut handles = Vec::with_capacity(valid_chunk.len());

        for p in &valid_chunk {
            let pid = p.id;
            let tag = node_tag(pid);
            let cli = client.clone();
            let sec = secret.clone();
            let permit_sem = Arc::clone(&sem);
            let tok = cancel.clone();

            handles.push(tokio::spawn(async move {
                if tok.is_cancelled() {
                    return (pid, None);
                }
                let _permit = match permit_sem.acquire_owned().await {
                    Ok(p) => p,
                    Err(_) => return (pid, None),
                };
                if tok.is_cancelled() {
                    return (pid, None);
                }
                let warm_ms = warm_clash_delay(
                    &cli,
                    clash_port,
                    &sec,
                    &tag,
                    PROBE_DELAY_TIMEOUT_MS,
                    &tok,
                )
                .await;
                (pid, warm_ms)
            }));
        }

        for h in handles {
            done += 1;
            if let Ok((pid, Some(ms))) = h.await {
                if ms > 0 {
                    verified.insert(pid, ms);
                    online_count += 1;
                }
            }
            if done % 6 == 0 || done == total {
                on_progress(done, total, online_count);
            }
        }

        probe_core.stop().await;
        let _ = std::fs::remove_file(&probe_cfg_path);

        if cancel.is_cancelled() {
            cancelled = true;
            break;
        }
    }

    if let Some(detail) = first_check_err.filter(|_| !cancelled && valid_total == 0) {
        return Err(format!("sing-box config check rejected all candidates: {detail}"));
    }

    Ok((verified, cancelled))
}

#[derive(Debug, Clone)]
pub struct RaceMetrics {
    pub rtt_median_ms: i64,
    pub jitter_ms: i64,
    pub download_bps: u64,
    pub upload_bps: u64,
    pub score: f64,
}

#[derive(Debug, Clone)]
pub struct RaceOutcome {
    pub winner_id: i64,
    pub winner_ms: i64,
    pub winner_bps: u64,
    pub winner_upload_bps: u64,
    pub winner_jitter_ms: i64,
    pub winner_score: f64,
    pub measured: HashMap<i64, RaceMetrics>,
}

pub fn compute_rtt_stats(samples: &[i64]) -> (i64, i64) {
    let mut valid: Vec<i64> = samples.iter().copied().filter(|&v| v > 0).collect();
    if valid.is_empty() {
        return (0, 0);
    }
    valid.sort_unstable();
    let mid = valid.len() / 2;
    let median = if valid.len() % 2 == 1 {
        valid[mid]
    } else {
        (valid[mid - 1] + valid[mid]) / 2
    };
    let dev_sum: i64 = valid.iter().map(|&v| (v - median).abs()).sum();
    let jitter = dev_sum / valid.len() as i64;
    (median, jitter)
}

pub fn compute_composite_score(
    down_bps: u64,
    up_bps: u64,
    rtt_median_ms: i64,
    jitter_ms: i64,
) -> f64 {
    let down_mbps = down_bps as f64 / 1_000_000.0;
    let up_mbps = up_bps as f64 / 1_000_000.0;
    let eff_mbps = if down_bps > 0 || up_bps > 0 {
        down_mbps + up_mbps * 0.35
    } else {
        0.05
    };
    let raw = (eff_mbps * 100.0) / (rtt_median_ms.max(1) as f64 + jitter_ms.max(0) as f64 * 0.5 + 30.0);
    (raw * 100.0).round() / 100.0
}

async fn quick_256k_throughput_bps(client: &Client) -> u64 {
    let Ok(mut resp) = client
        .get("https://speed.cloudflare.com/__down?bytes=262144")
        .header("User-Agent", "Sutemi-Race/2.0")
        .timeout(Duration::from_millis(4500))
        .send()
        .await
    else {
        return 0;
    };
    if !resp.status().is_success() {
        return 0;
    }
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
        return 0;
    }
    let secs = transfer_started.elapsed().as_secs_f64().max(0.015);
    ((total_bytes as f64 * 8.0) / secs) as u64
}

/// True parallel Connection Racing via `tokio::task::JoinSet`:
/// Stage 1: spawns probes across top-10 candidates; opens a 350 ms grace window after the first
/// healthy responder, collects up to 3 early responders (or until grace expires), and aborts stragglers.
/// Stage 2: collects 3 additional fast RTT pings (computing RTT median & jitter), plus 256 KB
/// download + upload burst benchmarks, picking the winner by composite speed/RTT/jitter score.
pub async fn race_top_candidates(
    singbox_bin: &Path,
    paths: &SutemiPaths,
    candidates: &[ServerProfile],
    logs: Arc<Mutex<VecDeque<String>>>,
) -> Result<RaceOutcome, String> {
    if candidates.is_empty() {
        return Err("No candidate servers available for Connection Racing".into());
    }
    let raw_top: Vec<ServerProfile> = candidates
        .iter()
        .filter(|p| !p.requires_xray)
        .take(10)
        .cloned()
        .collect();
    if raw_top.is_empty() {
        return Err("No compatible sing-box candidates available for Connection Racing".into());
    }

    let singbox_ver = detect_core_version(singbox_bin, CoreKind::SingBox).await;
    let clash_port = pick_free_port()?;
    let mixed_port = pick_free_port()?;
    let secret = generate_session_secret()?;
    let cfg_path = paths
        .data_dir
        .join(format!("probe-race-{}.json", std::process::id()));
    let cancel = CancellationToken::new();
    let mut first_check_err: Option<String> = None;

    let top = filter_valid_probe_chunk(
        singbox_bin,
        &cfg_path,
        raw_top,
        clash_port,
        &secret,
        &singbox_ver,
        &cancel,
        &logs,
        &mut first_check_err,
    )
    .await;

    if top.is_empty() {
        let _ = std::fs::remove_file(&cfg_path);
        return Err(match first_check_err {
            Some(detail) => format!("Candidate server config check failed: {detail}"),
            None => "None of the top candidate servers have a valid configuration".into(),
        });
    }

    let cfg = build_probe_singbox_config_with_opts(
        &top,
        Some(mixed_port),
        clash_port,
        &secret,
        &singbox_ver,
    );
    let client = build_local_api_client();

    let mut probe_core = match spawn_core_process(
        CoreKind::SingBox,
        singbox_bin,
        &cfg_path,
        &cfg,
        mixed_port,
        clash_port,
        secret.clone(),
        Arc::clone(&logs),
    ) {
        Ok(c) => c,
        Err(e) => {
            let _ = std::fs::remove_file(&cfg_path);
            return Err(e);
        }
    };

    if let Err(e) = wait_for_core_ready(&mut probe_core, &client, &logs, 4500).await {
        probe_core.stop().await;
        let _ = std::fs::remove_file(&cfg_path);
        return Err(format!("Connection Racing probe failed: {e}"));
    }

    let mut join_set: JoinSet<(i64, Option<i64>)> = JoinSet::new();
    for p in &top {
        let pid = p.id;
        let tag = node_tag(pid);
        let cli = client.clone();
        let sec = secret.clone();
        let tok = cancel.clone();
        join_set.spawn(async move {
            let ms = warm_clash_delay(&cli, clash_port, &sec, &tag, PROBE_DELAY_TIMEOUT_MS, &tok).await;
            (pid, ms)
        });
    }

    let mut stage1: Vec<(i64, i64)> = Vec::new();
    let mut grace_deadline: Option<tokio::time::Instant> = None;

    loop {
        if stage1.len() >= 3 {
            break;
        }
        let res = match grace_deadline {
            Some(deadline) => {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    break;
                }
                match tokio::time::timeout(remaining, join_set.join_next()).await {
                    Ok(Some(item)) => Some(item),
                    Ok(None) | Err(_) => break,
                }
            }
            None => join_set.join_next().await,
        };

        let Some(joined) = res else {
            break;
        };
        if let Ok((pid, Some(ms))) = joined {
            if ms > 0 {
                stage1.push((pid, ms));
                if grace_deadline.is_none() {
                    grace_deadline =
                        Some(tokio::time::Instant::now() + Duration::from_millis(350));
                }
            }
        }
    }

    cancel.cancel();
    join_set.abort_all();
    stage1.sort_by_key(|&(_, ms)| ms);

    let mut measured: HashMap<i64, RaceMetrics> = HashMap::new();
    for &(pid, ms) in &stage1 {
        measured.insert(
            pid,
            RaceMetrics {
                rtt_median_ms: ms,
                jitter_ms: 0,
                download_bps: 0,
                upload_bps: 0,
                score: compute_composite_score(0, 0, ms, 0),
            },
        );
    }

    let proxy_url = format!("http://127.0.0.1:{mixed_port}");
    let race_http_client = Proxy::all(&proxy_url).ok().and_then(|proxy| {
        Client::builder()
            .proxy(proxy)
            .timeout(Duration::from_millis(4500))
            .connect_timeout(Duration::from_millis(900))
            .build()
            .ok()
    });
    let mut best: Option<(i64, RaceMetrics)> = None;

    for &(pid, initial_ms) in stage1.iter().take(3) {
        let tag = node_tag(pid);
        let mut rtt_samples = vec![initial_ms];
        for _ in 0..3 {
            if let Ok(ms) = clash_test_delay(
                &client,
                clash_port,
                &secret,
                &tag,
                DELAY_TEST_URL,
                PROBE_DELAY_TIMEOUT_MS,
            )
            .await
            {
                if ms > 0 {
                    rtt_samples.push(ms);
                }
            }
        }
        let (rtt_median_ms, jitter_ms) = compute_rtt_stats(&rtt_samples);

        let (down_bps, up_bps) = if clash_switch_selector(&client, clash_port, &secret, "Probe-Select", &tag)
            .await
            .is_ok()
        {
            let d = match race_http_client.as_ref() {
                Some(c) => quick_256k_throughput_bps(c).await,
                None => 0,
            };
            let u = measure_tunnel_upload_bps(&proxy_url, 262_144).await;
            (d, u)
        } else {
            (0, 0)
        };

        let score = compute_composite_score(down_bps, up_bps, rtt_median_ms, jitter_ms);
        let metrics = RaceMetrics {
            rtt_median_ms,
            jitter_ms,
            download_bps: down_bps,
            upload_bps: up_bps,
            score,
        };
        measured.insert(pid, metrics.clone());

        match &best {
            Some((_, best_m)) if metrics.score > best_m.score => {
                best = Some((pid, metrics));
            }
            None => {
                best = Some((pid, metrics));
            }
            _ => {}
        }
    }

    probe_core.stop().await;
    let _ = std::fs::remove_file(&cfg_path);

    let (winner_id, winner_metrics) = best
        .ok_or_else(|| "None of the top 10 servers responded during Connection Racing".to_string())?;

    Ok(RaceOutcome {
        winner_id,
        winner_ms: winner_metrics.rtt_median_ms,
        winner_bps: winner_metrics.download_bps,
        winner_upload_bps: winner_metrics.upload_bps,
        winner_jitter_ms: winner_metrics.jitter_ms,
        winner_score: winner_metrics.score,
        measured,
    })
}

#[derive(Debug, Clone)]
pub struct SpeedIpOutcome {
    pub profile_id: i64,
    pub exit_ip: String,
    pub country: String,
    pub asn: String,
    pub download_bps: u64,
}

/// Tests real exit IP, verified country, ASN, and download throughput on a batch of profiles
/// using an isolated probe sing-box instance with a Clash API selector.
pub async fn run_speed_ip_scan<F>(
    singbox_bin: &Path,
    paths: &SutemiPaths,
    targets: Vec<ServerProfile>,
    cancel: CancellationToken,
    logs: Arc<Mutex<VecDeque<String>>>,
    mut on_progress: F,
) -> Result<(Vec<SpeedIpOutcome>, bool), String>
where
    F: FnMut(LatencyProgressEvent),
{
    let total_requested = targets.len();
    if total_requested == 0 {
        return Ok((Vec::new(), false));
    }

    let singbox_ver = detect_core_version(singbox_bin, CoreKind::SingBox).await;
    let mixed_port = pick_free_port()?;
    let clash_port = pick_free_port()?;
    let secret = generate_session_secret()?;
    let cfg_path = paths
        .data_dir
        .join(format!("probe-speed-ip-{}.json", std::process::id()));
    let mut first_check_err: Option<String> = None;

    let valid_targets = filter_valid_probe_chunk(
        singbox_bin,
        &cfg_path,
        targets,
        clash_port,
        &secret,
        &singbox_ver,
        &cancel,
        &logs,
        &mut first_check_err,
    )
    .await;

    if cancel.is_cancelled() {
        let _ = std::fs::remove_file(&cfg_path);
        on_progress(LatencyProgressEvent {
            kind: "speed_ip".into(),
            scanning: false,
            single: false,
            cancelled: true,
            total: total_requested,
            done: 0,
            online_count: 0,
            label: String::new(),
            active_ids: Vec::new(),
            target_ids: Vec::new(),
            delta_completed: HashMap::new(),
        });
        return Ok((Vec::new(), true));
    }

    if valid_targets.is_empty() {
        let _ = std::fs::remove_file(&cfg_path);
        return Err(match first_check_err {
            Some(detail) => format!("sing-box config check failed: {detail}"),
            None => "None of the selected servers have a valid sing-box configuration".into(),
        });
    }

    let total = valid_targets.len();
    let mut outbounds: Vec<serde_json::Value> = Vec::with_capacity(valid_targets.len() + 3);
    let node_tags: Vec<String> = valid_targets.iter().map(|p| node_tag(p.id)).collect();
    outbounds.push(json!({
        "type": "selector",
        "tag": "Probe-Select",
        "outbounds": node_tags,
        "default": node_tags[0]
    }));
    for p in &valid_targets {
        outbounds.push(prepare_outbound(p, false));
    }
    outbounds.push(json!({ "type": "direct", "tag": "direct" }));

    let cfg = json!({
        "log": { "level": "warn", "timestamp": false },
        "dns": {
            "servers": [build_probe_dns_server(&singbox_ver)],
            "strategy": "ipv4_only"
        },
        "inbounds": [{
            "type": "mixed",
            "tag": "mixed-in",
            "listen": "127.0.0.1",
            "listen_port": mixed_port
        }],
        "outbounds": outbounds,
        "route": {
            "auto_detect_interface": true,
            "final": "Probe-Select",
            "rules": [
                { "action": "sniff" },
                { "protocol": "dns", "action": "hijack-dns" }
            ]
        },
        "experimental": {
            "clash_api": {
                "external_controller": format!("127.0.0.1:{clash_port}"),
                "secret": secret
            }
        }
    });

    let client = build_local_api_client();
    let mut probe_core = match spawn_core_process(
        CoreKind::SingBox,
        singbox_bin,
        &cfg_path,
        &cfg,
        mixed_port,
        clash_port,
        secret.clone(),
        Arc::clone(&logs),
    ) {
        Ok(c) => c,
        Err(e) => {
            let _ = std::fs::remove_file(&cfg_path);
            return Err(e);
        }
    };

    if let Err(e) = wait_for_core_ready(&mut probe_core, &client, &logs, 5000).await {
        probe_core.stop().await;
        let _ = std::fs::remove_file(&cfg_path);
        return Err(format!("Speed & IP probe failed to start: {e}"));
    }

    let proxy_url = format!("http://127.0.0.1:{mixed_port}");
    let target_ids: Vec<i64> = valid_targets.iter().map(|p| p.id).collect();
    let mut outcomes = Vec::with_capacity(total);
    let mut cancelled = false;

    for (idx, p) in valid_targets.iter().enumerate() {
        if cancel.is_cancelled() {
            cancelled = true;
            break;
        }

        on_progress(LatencyProgressEvent {
            kind: "speed_ip".into(),
            scanning: true,
            single: false,
            cancelled: false,
            total,
            done: idx,
            online_count: outcomes.len(),
            label: format!("Speed & Exit IP: {}", p.name),
            active_ids: vec![p.id],
            target_ids: target_ids.clone(),
            delta_completed: HashMap::new(),
        });

        let tag = node_tag(p.id);
        if clash_switch_selector(&client, clash_port, &secret, "Probe-Select", &tag)
            .await
            .is_err()
        {
            continue;
        }

        let ip_info = tokio::select! {
            _ = cancel.cancelled() => {
                cancelled = true;
                break;
            }
            info = fetch_exit_ip_info(&proxy_url) => info
        };

        let speed_res = tokio::select! {
            _ = cancel.cancelled() => {
                cancelled = true;
                break;
            }
            spd = measure_tunnel_speed(&proxy_url, 2_000_000) => spd
        };

        if let Some(info) = ip_info {
            let bps = speed_res
                .ok()
                .map(|r| (r.download_mbps * 1_000_000.0) as u64)
                .unwrap_or(0);
            outcomes.push(SpeedIpOutcome {
                profile_id: p.id,
                exit_ip: info.ip,
                country: info.country,
                asn: info.asn,
                download_bps: bps,
            });
        }
    }

    probe_core.stop().await;
    let _ = std::fs::remove_file(&cfg_path);

    on_progress(LatencyProgressEvent {
        kind: "speed_ip".into(),
        scanning: false,
        single: false,
        cancelled,
        total,
        done: if cancelled { outcomes.len() } else { total },
        online_count: outcomes.len(),
        label: String::new(),
        active_ids: Vec::new(),
        target_ids,
        delta_completed: HashMap::new(),
    });

    Ok((outcomes, cancelled))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rtt_stats_and_composite_score_rank_low_jitter_fast_nodes_higher() {
        let (med, jit) = compute_rtt_stats(&[42, 48, 44, 120]);
        assert_eq!(med, 46);
        assert!(jit > 0);

        let stable_fast = compute_composite_score(80_000_000, 30_000_000, 35, 3);
        let jittery_slow = compute_composite_score(20_000_000, 5_000_000, 90, 45);
        assert!(stable_fast > jittery_slow);
    }
}
