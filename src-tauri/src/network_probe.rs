use crate::ai_radar::{fetch_exit_ip_info, measure_tunnel_speed};
use crate::config_builder::{build_probe_singbox_config, node_tag, prepare_outbound};
use crate::core_manager::{
    build_local_api_client, clash_switch_selector, clash_test_delay, generate_session_secret,
    pick_free_port, push_log, spawn_core_process, validate_singbox_config, wait_for_core_ready,
};
use crate::state::{write_json_atomic, SutemiPaths};
use crate::types::{CoreKind, LatencyProgressEvent, ServerProfile};
use reqwest::Client;
use serde_json::json;
use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::{Arc, Mutex};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

pub const DELAY_TEST_URL: &str = "http://www.gstatic.com/generate_204";
pub const PROBE_DELAY_TIMEOUT_MS: u64 = 3500;
const PROBE_BATCH_SIZE: usize = 48;

pub struct LatencyScanResult {
    pub results: HashMap<i64, i64>,
    pub online_count: usize,
    pub cancelled: bool,
}

/// Two-step real proxy latency measurement inside an isolated sing-box instance:
/// 1) Warm-up request validates TLS/Reality handshake, auth, and HTTP 204 proxy tunnel.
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
    if first.is_err() || cancel.is_cancelled() {
        return None;
    }
    let second = tokio::select! {
        _ = cancel.cancelled() => return None,
        r = clash_test_delay(client, clash_port, secret, tag, DELAY_TEST_URL, timeout_ms) => r,
    };
    match second {
        Ok(warm_ms) if warm_ms > 0 => Some(warm_ms),
        _ => None,
    }
}

/// Recursively filters out any single malformed outbound from a probe chunk via `sing-box check`
/// so one bad node in a subscription never breaks verification for the remaining candidates.
fn filter_valid_probe_chunk<'a>(
    singbox_bin: &'a Path,
    cfg_path: &'a Path,
    chunk: Vec<ServerProfile>,
    clash_port: u16,
    secret: &'a str,
    cancel: &'a CancellationToken,
    logs: &'a Arc<Mutex<VecDeque<String>>>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Vec<ServerProfile>> + Send + 'a>> {
    Box::pin(async move {
        if chunk.is_empty() || cancel.is_cancelled() {
            return Vec::new();
        }
        let cfg = build_probe_singbox_config(&chunk, clash_port, secret);
        if write_json_atomic(cfg_path, &cfg).is_err() {
            return Vec::new();
        }
        if validate_singbox_config(singbox_bin, cfg_path).await.is_ok() {
            return chunk;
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
            cancel,
            logs,
        )
        .await;
        let mut right_valid = filter_valid_probe_chunk(
            singbox_bin,
            cfg_path,
            right.to_vec(),
            clash_port,
            secret,
            cancel,
            logs,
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

    for (batch_idx, raw_chunk) in targets.chunks(PROBE_BATCH_SIZE).enumerate() {
        if cancel.is_cancelled() {
            cancelled = true;
            break;
        }

        let clash_port = pick_free_port()?;
        let secret = generate_session_secret();
        let probe_cfg_path = paths
            .data_dir
            .join(format!("probe-latency-{}-{batch_idx}.json", std::process::id()));

        let valid_chunk = filter_valid_probe_chunk(
            singbox_bin,
            &probe_cfg_path,
            raw_chunk.to_vec(),
            clash_port,
            &secret,
            &cancel,
            &logs,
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

        let probe_cfg = build_probe_singbox_config(&valid_chunk, clash_port, &secret);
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

        let sem = Arc::new(Semaphore::new(8));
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

    let client = build_local_api_client();
    let mut verified: HashMap<i64, i64> = HashMap::with_capacity(total);
    let mut done = 0usize;
    let mut online_count = 0usize;
    let mut cancelled = false;

    for (batch_idx, raw_chunk) in candidates.chunks(PROBE_BATCH_SIZE).enumerate() {
        if cancel.is_cancelled() {
            cancelled = true;
            break;
        }

        let clash_port = pick_free_port()?;
        let secret = generate_session_secret();
        let probe_cfg_path = paths
            .data_dir
            .join(format!("probe-import-{}-{batch_idx}.json", std::process::id()));

        let valid_chunk = filter_valid_probe_chunk(
            singbox_bin,
            &probe_cfg_path,
            raw_chunk.to_vec(),
            clash_port,
            &secret,
            cancel,
            logs,
        )
        .await;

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

        let probe_cfg = build_probe_singbox_config(&valid_chunk, clash_port, &secret);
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

        let sem = Arc::new(Semaphore::new(8));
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

    Ok((verified, cancelled))
}

/// Connection Racing: probes top-10 candidates in parallel via ephemeral sing-box Clash API
/// using warm-up + 2nd warm ping and returns the fastest genuinely responding server ID + RTT.
pub async fn race_top_candidates(
    singbox_bin: &Path,
    paths: &SutemiPaths,
    candidates: &[ServerProfile],
    logs: Arc<Mutex<VecDeque<String>>>,
) -> Result<(i64, i64), String> {
    if candidates.is_empty() {
        return Err("No candidate servers available for Connection Racing".into());
    }
    let raw_top: Vec<ServerProfile> = candidates.iter().take(10).cloned().collect();
    let clash_port = pick_free_port()?;
    let secret = generate_session_secret();
    let cfg_path = paths
        .data_dir
        .join(format!("probe-race-{}.json", std::process::id()));
    let cancel = CancellationToken::new();

    let top = filter_valid_probe_chunk(
        singbox_bin,
        &cfg_path,
        raw_top,
        clash_port,
        &secret,
        &cancel,
        &logs,
    )
    .await;

    if top.is_empty() {
        let _ = std::fs::remove_file(&cfg_path);
        return Err("None of the top candidate servers have a valid configuration".into());
    }

    let cfg = build_probe_singbox_config(&top, clash_port, &secret);
    let client = build_local_api_client();

    let mut probe_core = match spawn_core_process(
        CoreKind::SingBox,
        singbox_bin,
        &cfg_path,
        &cfg,
        0,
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

    let sem = Arc::new(Semaphore::new(10));
    let mut handles = Vec::with_capacity(top.len());
    for p in &top {
        let pid = p.id;
        let tag = node_tag(pid);
        let cli = client.clone();
        let sec = secret.clone();
        let permit_sem = Arc::clone(&sem);
        let tok = cancel.clone();
        handles.push(tokio::spawn(async move {
            let _permit = permit_sem.acquire_owned().await.ok()?;
            warm_clash_delay(&cli, clash_port, &sec, &tag, PROBE_DELAY_TIMEOUT_MS, &tok)
                .await
                .map(|ms| (pid, ms))
        }));
    }

    let mut best: Option<(i64, i64)> = None;
    for h in handles {
        if let Ok(Some((pid, ms))) = h.await {
            match best {
                Some((_, best_ms)) if ms < best_ms => best = Some((pid, ms)),
                None => best = Some((pid, ms)),
                _ => {}
            }
        }
    }

    probe_core.stop().await;
    let _ = std::fs::remove_file(&cfg_path);

    best.ok_or_else(|| "None of the top 10 servers responded during Connection Racing".into())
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
    let total = targets.len();
    if total == 0 {
        return Ok((Vec::new(), false));
    }

    let mixed_port = pick_free_port()?;
    let clash_port = pick_free_port()?;
    let secret = generate_session_secret();
    let cfg_path = paths
        .data_dir
        .join(format!("probe-speed-ip-{}.json", std::process::id()));

    let mut outbounds: Vec<serde_json::Value> = Vec::with_capacity(targets.len() + 3);
    let node_tags: Vec<String> = targets.iter().map(|p| node_tag(p.id)).collect();
    outbounds.push(json!({
        "type": "selector",
        "tag": "Probe-Select",
        "outbounds": node_tags,
        "default": node_tags[0]
    }));
    for p in &targets {
        outbounds.push(prepare_outbound(p, false));
    }
    outbounds.push(json!({ "type": "direct", "tag": "direct" }));

    let cfg = json!({
        "log": { "level": "warn", "timestamp": false },
        "dns": {
            "servers": [{ "tag": "dns-local", "address": "1.1.1.1", "strategy": "ipv4_only", "detour": "direct" }],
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
    let target_ids: Vec<i64> = targets.iter().map(|p| p.id).collect();
    let mut outcomes = Vec::with_capacity(total);
    let mut cancelled = false;

    for (idx, p) in targets.iter().enumerate() {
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
