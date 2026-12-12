use crate::ai_radar::{fetch_exit_ip_info, measure_tunnel_speed};
use crate::config_builder::{build_probe_singbox_config, node_tag};
use crate::core_manager::{
    build_local_api_client, clash_switch_selector, clash_test_delay, generate_session_secret,
    pick_free_port, spawn_core_process, wait_for_core_ready,
};
use crate::state::SutemiPaths;
use crate::types::{CoreKind, LatencyProgressEvent, ServerProfile};
use serde_json::json;
use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::{Arc, Mutex};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

const DELAY_TEST_URL: &str = "https://www.gstatic.com/generate_204";
const PROBE_BATCH_SIZE: usize = 48;

pub struct LatencyScanResult {
    pub results: HashMap<i64, i64>,
    pub online_count: usize,
    pub cancelled: bool,
}

/// Scans real HTTPS proxy latency via an isolated ephemeral sing-box probe instance so it works
/// both when disconnected and when connected without disrupting the user's active tunnel.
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
        label: "Starting real HTTPS proxy latency probe...".into(),
        active_ids: target_ids.iter().copied().take(8).collect(),
        target_ids: target_ids.clone(),
        delta_completed: HashMap::new(),
    });

    for (batch_idx, chunk) in targets.chunks(PROBE_BATCH_SIZE).enumerate() {
        if cancel.is_cancelled() {
            cancelled = true;
            break;
        }

        let clash_port = pick_free_port()?;
        let secret = generate_session_secret();
        let probe_cfg_path = paths
            .data_dir
            .join(format!("probe-latency-{batch_idx}.json"));
        let probe_cfg = build_probe_singbox_config(chunk, clash_port, &secret);

        let mut probe_core = spawn_core_process(
            CoreKind::SingBox,
            singbox_bin,
            &probe_cfg_path,
            &probe_cfg,
            0,
            clash_port,
            secret.clone(),
            Arc::clone(&logs),
        )?;

        if let Err(e) = wait_for_core_ready(&mut probe_core, &client, 5000).await {
            probe_core.stop().await;
            let _ = std::fs::remove_file(&probe_cfg_path);
            return Err(format!("Probe engine failed to start: {e}"));
        }

        let sem = Arc::new(Semaphore::new(12));
        let mut handles = Vec::with_capacity(chunk.len());
        let active_batch: Vec<i64> = chunk.iter().map(|p| p.id).collect();

        for p in chunk {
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
                let delay = tokio::select! {
                    _ = tok.cancelled() => return (pid, None),
                    res = clash_test_delay(&cli, clash_port, &sec, &tag, DELAY_TEST_URL, 3500) => res
                };
                match delay {
                    Ok(ms) if ms > 0 => (pid, Some(ms)),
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
                            .take(12)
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

/// Connection Racing: probes top-10 candidates in parallel via ephemeral sing-box Clash API
/// and returns the fastest genuinely responding server ID + measured real HTTPS latency.
pub async fn race_top_candidates(
    singbox_bin: &Path,
    paths: &SutemiPaths,
    candidates: &[ServerProfile],
    logs: Arc<Mutex<VecDeque<String>>>,
) -> Result<(i64, i64), String> {
    if candidates.is_empty() {
        return Err("No candidate servers available for Connection Racing".into());
    }
    let top: Vec<ServerProfile> = candidates.iter().take(10).cloned().collect();
    let clash_port = pick_free_port()?;
    let secret = generate_session_secret();
    let cfg_path = paths.data_dir.join("probe-race.json");
    let cfg = build_probe_singbox_config(&top, clash_port, &secret);
    let client = build_local_api_client();

    let mut probe_core = spawn_core_process(
        CoreKind::SingBox,
        singbox_bin,
        &cfg_path,
        &cfg,
        0,
        clash_port,
        secret.clone(),
        logs,
    )?;

    if let Err(e) = wait_for_core_ready(&mut probe_core, &client, 4500).await {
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
        handles.push(tokio::spawn(async move {
            let _permit = permit_sem.acquire_owned().await.ok()?;
            match clash_test_delay(&cli, clash_port, &sec, &tag, DELAY_TEST_URL, 2600).await {
                Ok(ms) if ms > 0 => Some((pid, ms)),
                _ => None,
            }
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
    let cfg_path = paths.data_dir.join("probe-speed-ip.json");

    let mut outbounds: Vec<serde_json::Value> = Vec::with_capacity(targets.len() + 3);
    let node_tags: Vec<String> = targets.iter().map(|p| node_tag(p.id)).collect();
    outbounds.push(json!({
        "type": "selector",
        "tag": "Probe-Select",
        "outbounds": node_tags,
        "default": node_tags[0]
    }));
    for p in &targets {
        let mut o = p.singbox_outbound.as_object().cloned().unwrap_or_default();
        o.insert("tag".into(), json!(node_tag(p.id)));
        outbounds.push(serde_json::Value::Object(o));
    }
    outbounds.push(json!({ "type": "direct", "tag": "direct" }));

    let cfg = json!({
        "log": { "level": "warn", "timestamp": false },
        "dns": {
            "servers": [{ "tag": "dns-direct", "address": "1.1.1.1", "detour": "direct" }],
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
            "final": "Probe-Select"
        },
        "experimental": {
            "clash_api": {
                "external_controller": format!("127.0.0.1:{clash_port}"),
                "secret": secret
            }
        }
    });

    let client = build_local_api_client();
    let mut probe_core = spawn_core_process(
        CoreKind::SingBox,
        singbox_bin,
        &cfg_path,
        &cfg,
        mixed_port,
        clash_port,
        secret.clone(),
        logs,
    )?;

    if let Err(e) = wait_for_core_ready(&mut probe_core, &client, 5000).await {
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
