use crate::config_builder::{node_tag, TAG_MAIN_TUNNEL};
use crate::core_manager::{
    build_local_api_client, build_local_stream_client, clash_close_all_connections,
    clash_open_traffic_stream, clash_switch_selector, clash_test_delay, parse_traffic_chunk_line,
    push_log,
};
use crate::proxy_guard::disable_system_proxy;
use crate::types::{
    normalize_failover_mode, CoreCapabilities, CoreKind, FailoverEvent, LiveStats, ServerProfile,
};
use crate::SharedEngine;
use chrono::Utc;
use reqwest::{Client, Proxy};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};

const HEALTH_PROBE_URLS: &[&str] = &[
    "https://www.gstatic.com/generate_204",
    "http://cp.cloudflare.com/generate_204",
    "https://detectportal.firefox.com/success.txt",
];
const HEALTH_INTERVAL_SECS: u64 = 12;
const LIVE_DELAY_INTERVAL_SECS: u64 = 14;
const FAILOVER_COOLDOWN_SECS: u64 = 60;
const IDLE_POLL_MS: u64 = 1500;

pub fn is_failover_cooldown_active(
    last_failover: Option<Instant>,
    cooldown_secs: u64,
    core_alive: bool,
) -> bool {
    if !core_alive {
        return false;
    }
    last_failover
        .map(|at| at.elapsed() < Duration::from_secs(cooldown_secs))
        .unwrap_or(false)
}

async fn probe_singbox_multi_endpoint(
    client: &Client,
    clash_port: u16,
    secret: &str,
    tag: &str,
    start_idx: usize,
    timeout_ms: u64,
) -> Result<i64, String> {
    let primary_url = HEALTH_PROBE_URLS[start_idx % HEALTH_PROBE_URLS.len()];
    match clash_test_delay(client, clash_port, secret, tag, primary_url, timeout_ms).await {
        Ok(ms) if ms > 0 => Ok(ms),
        first_res => {
            let backup_url = HEALTH_PROBE_URLS[(start_idx + 1) % HEALTH_PROBE_URLS.len()];
            match clash_test_delay(client, clash_port, secret, tag, backup_url, timeout_ms).await {
                Ok(ms) if ms > 0 => Ok(ms),
                second_res => {
                    let third_url = HEALTH_PROBE_URLS[(start_idx + 2) % HEALTH_PROBE_URLS.len()];
                    if let Ok(ms) =
                        clash_test_delay(client, clash_port, secret, tag, third_url, timeout_ms).await
                    {
                        if ms > 0 {
                            return Ok(ms);
                        }
                    }
                    let err1 = first_res
                        .err()
                        .unwrap_or_else(|| "invalid delay".to_string());
                    let err2 = second_res
                        .err()
                        .unwrap_or_else(|| "invalid delay".to_string());
                    Err(format!("multi-endpoint failure ({err1}; {err2})"))
                }
            }
        }
    }
}

fn build_xray_probe_client(mixed_port: u16, timeout_ms: u64) -> Result<Client, String> {
    let proxy = Proxy::all(format!("http://127.0.0.1:{mixed_port}"))
        .map_err(|e| format!("Invalid proxy endpoint: {e}"))?;
    Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_millis(timeout_ms))
        .connect_timeout(Duration::from_millis(timeout_ms.min(1800)))
        .build()
        .map_err(|e| format!("Probe client error: {e}"))
}

async fn probe_xray_single_endpoint(client: &Client, url: &str) -> Result<i64, String> {
    let started = Instant::now();
    let resp = client
        .get(url)
        .header("User-Agent", "Sutemi-Watchdog/2.0")
        .send()
        .await
        .map_err(|e| format!("Xray HTTP probe error: {e}"))?;
    if resp.status().is_success() {
        Ok((started.elapsed().as_millis() as i64).max(1))
    } else {
        Err(format!("HTTP {}", resp.status()))
    }
}

async fn probe_xray_multi_endpoint(
    mixed_port: u16,
    start_idx: usize,
    timeout_ms: u64,
) -> Result<i64, String> {
    let client = build_xray_probe_client(mixed_port, timeout_ms)?;
    let primary_url = HEALTH_PROBE_URLS[start_idx % HEALTH_PROBE_URLS.len()];
    match probe_xray_single_endpoint(&client, primary_url).await {
        Ok(ms) => Ok(ms),
        first_err => {
            let backup_url = HEALTH_PROBE_URLS[(start_idx + 1) % HEALTH_PROBE_URLS.len()];
            match probe_xray_single_endpoint(&client, backup_url).await {
                Ok(ms) => Ok(ms),
                second_err => {
                    let third_url = HEALTH_PROBE_URLS[(start_idx + 2) % HEALTH_PROBE_URLS.len()];
                    if let Ok(ms) = probe_xray_single_endpoint(&client, third_url).await {
                        return Ok(ms);
                    }
                    Err(format!(
                        "multi-endpoint failure ({}; {})",
                        first_err.err().unwrap_or_default(),
                        second_err.err().unwrap_or_default()
                    ))
                }
            }
        }
    }
}

fn select_compatible_xray_standby(
    running_id: i64,
    standby_ids: &[i64],
    profiles: &[ServerProfile],
    xray_caps: &CoreCapabilities,
    sb_caps: Option<&CoreCapabilities>,
) -> Option<i64> {
    let is_supported = |p: &ServerProfile| {
        xray_caps
            .supports_profile(&p.protocol, &p.singbox_outbound, p.requires_xray, false)
            .is_ok()
            || sb_caps
                .map(|sb| {
                    sb.supports_profile(&p.protocol, &p.singbox_outbound, p.requires_xray, false)
                        .is_ok()
                })
                .unwrap_or(false)
    };

    for sid in standby_ids {
        if *sid == running_id {
            continue;
        }
        if let Some(p) = profiles.iter().find(|n| n.id == *sid) {
            if is_supported(p) {
                return Some(*sid);
            }
        }
    }

    let mut fallback: Vec<&ServerProfile> = profiles
        .iter()
        .filter(|p| p.id != running_id && is_supported(p))
        .collect();
    fallback.sort_by_key(|p| match p.latency {
        Some(ms) if ms > 0 => ms,
        _ => 90_000,
    });
    fallback.first().map(|p| p.id)
}

pub fn select_recovery_candidates(
    failed_id: Option<i64>,
    standby_ids: &[i64],
    profiles: &[ServerProfile],
    limit: usize,
) -> Vec<i64> {
    let mut out = Vec::with_capacity(limit);
    for sid in standby_ids {
        if out.len() >= limit {
            break;
        }
        if Some(*sid) == failed_id {
            continue;
        }
        if profiles.iter().any(|p| p.id == *sid) && !out.contains(sid) {
            out.push(*sid);
        }
    }
    if out.len() < limit {
        let mut sorted: Vec<&ServerProfile> = profiles
            .iter()
            .filter(|p| Some(p.id) != failed_id && !out.contains(&p.id) && !p.quarantined)
            .collect();
        sorted.sort_by_key(|p| match p.latency {
            Some(ms) if ms > 0 => (0, ms, p.id),
            None => (1, 0, p.id),
            Some(_) => (2, 0, p.id),
        });
        for p in sorted {
            if out.len() >= limit {
                break;
            }
            out.push(p.id);
        }
    }
    out
}

async fn handle_unexpected_core_exit(app: &AppHandle, engine: &SharedEngine) {
    let dead_core = {
        let mut core_guard = engine.core.lock().await;
        let is_dead = core_guard.as_mut().map(|c| !c.is_alive()).unwrap_or(false);
        if is_dead {
            core_guard.take()
        } else {
            None
        }
    };

    let Some(mut dead) = dead_core else {
        return;
    };

    dead.flush_logs().await;
    let detail = dead.last_exit_detail();
    let kind_name = dead.kind.as_str().to_string();

    let (failed_id, standby_ids) = {
        let rt = engine.runtime.lock().await;
        (rt.status.running_id, rt.standby_ids.clone())
    };
    let (auto_failover, kill_switch_strict, profiles) = {
        let p = engine.persisted.lock().await;
        (
            p.preferences.auto_failover,
            p.preferences.leak_guard.kill_switch_strict,
            p.profiles.clone(),
        )
    };
    let wfp_was_locked = kill_switch_strict || engine.is_wfp_active_now().await;

    engine.cancel_active_ai_check().await;

    let crash_msg = format!("{kind_name} core exited unexpectedly: {detail}");
    push_log(&engine.logs, crash_msg.as_str());

    // Bounded crash recovery when auto_failover is enabled, keeping System Proxy & WFP locked during recovery
    if auto_failover {
        let recovery_token = engine.begin_recovery_token().await;
        let candidates = select_recovery_candidates(failed_id, &standby_ids, &profiles, 3);
        let backoffs_ms = [600u64, 1500, 3000];
        let _op = engine.connect_op_lock.lock().await;

        for (attempt_idx, cand_id) in candidates.into_iter().enumerate() {
            let wait_dur = Duration::from_millis(*backoffs_ms.get(attempt_idx).unwrap_or(&3000));
            tokio::select! {
                _ = recovery_token.cancelled() => {
                    push_log(&engine.logs, "Crash recovery cancelled by user");
                    break;
                }
                _ = tokio::time::sleep(wait_dur) => {}
            }
            if recovery_token.is_cancelled() {
                push_log(&engine.logs, "Crash recovery cancelled by user");
                break;
            }

            let cand_name = profiles
                .iter()
                .find(|p| p.id == cand_id)
                .map(|p| p.name.clone())
                .unwrap_or_else(|| format!("#{cand_id}"));
            push_log(
                &engine.logs,
                format!(
                    "Crash recovery attempt {}/3: switching to '{cand_name}'...",
                    attempt_idx + 1
                ),
            );

            let started = Instant::now();
            if let Err(e) = engine
                .connect_preserving_wfp_locked(cand_id, wfp_was_locked)
                .await
            {
                push_log(
                    &engine.logs,
                    format!("Crash recovery candidate '{cand_name}' failed: {e}"),
                );
                continue;
            }

            let (new_kind, new_mixed, new_clash, new_secret) = {
                let cg = engine.core.lock().await;
                match cg.as_ref() {
                    Some(c) => (c.kind, c.mixed_port, c.clash_port, c.clash_secret.clone()),
                    None => continue,
                }
            };
            let api_client = build_local_api_client();
            let probe_res = match new_kind {
                CoreKind::SingBox => {
                    let tag = node_tag(cand_id);
                    probe_singbox_multi_endpoint(&api_client, new_clash, &new_secret, &tag, 0, 2600)
                        .await
                }
                CoreKind::Xray => probe_xray_multi_endpoint(new_mixed, 0, 2600).await,
            };

            if probe_res.is_ok() {
                let switch_ms = started.elapsed().as_millis() as u64;
                let from_id = failed_id.unwrap_or(0);
                let from_name = profiles
                    .iter()
                    .find(|p| p.id == from_id)
                    .map(|p| p.name.clone())
                    .unwrap_or_else(|| format!("#{from_id}"));

                {
                    let mut rt = engine.runtime.lock().await;
                    rt.status.failover_count += 1;
                    rt.status.last_failover_reason = Some(crash_msg.clone());
                }
                push_log(
                    &engine.logs,
                    format!(
                        "Crash recovery succeeded in {switch_ms} ms: {from_name} -> {cand_name}"
                    ),
                );
                let evt = FailoverEvent {
                    from_id,
                    from_name,
                    to_id: cand_id,
                    to_name: cand_name,
                    reason: crash_msg,
                    switch_ms,
                    timestamp: Utc::now().timestamp_millis(),
                };
                let _ = app.emit("app:failover", &evt);
                let snap = engine.build_snapshot(None).await;
                let _ = app.emit("app:state-changed", &snap);
                return;
            }
        }
    }

    // Only restore System Proxy after recovery attempts failed, were cancelled, or auto_failover is disabled
    if let Err(e) = disable_system_proxy(&engine.paths.proxy_backup_file) {
        push_log(
            &engine.logs,
            format!("Proxy restore warning after core crash: {e}"),
        );
    }

    engine.is_connected.store(false, Ordering::SeqCst);
    let emergency_lock = engine.is_wfp_active_now().await;
    let final_degraded = if emergency_lock {
        format!(
            "{crash_msg}. WFP emergency lock remains active — click Reconnect or Disconnect to release."
        )
    } else {
        crash_msg
    };

    {
        let mut rt = engine.runtime.lock().await;
        rt.status.state = "stopped".into();
        rt.status.running_id = None;
        rt.status.tun_active = false;
        rt.status.tun_conflict = None;
        rt.status.degraded = Some(final_degraded);
        rt.status.connected_since = None;
        rt.standby_ids.clear();
        rt.system_proxy_active = false;
        rt.proxy_endpoint = "127.0.0.1:0".into();
        rt.clash_api_endpoint.clear();
        rt.engine.wfp_killswitch_active = emergency_lock;
        rt.engine.wfp_emergency_lock = emergency_lock;
    }

    {
        let mut live = engine.live_stats.lock().await;
        *live = LiveStats::default();
    }

    let snap = engine.build_snapshot(None).await;
    let _ = app.emit("app:state-changed", &snap);
}

pub fn spawn_background_monitors(app: AppHandle, engine: Arc<SharedEngine>) {
    // 1. Live Traffic B/s Stream (GET /traffic, 1s frames) + Core Liveness Monitor
    let app_traffic = app.clone();
    let engine_traffic = Arc::clone(&engine);
    tauri::async_runtime::spawn(async move {
        let api_client = build_local_api_client();
        let stream_client = build_local_stream_client();

        loop {
            let (clash_info, core_died) = {
                let mut core_guard = engine_traffic.core.lock().await;
                let Some(running) = core_guard.as_mut() else {
                    drop(core_guard);
                    let mut live = engine_traffic.live_stats.lock().await;
                    if live.connected {
                        *live = LiveStats::default();
                    }
                    drop(live);
                    tokio::time::sleep(Duration::from_millis(IDLE_POLL_MS)).await;
                    continue;
                };

                if !running.is_alive() {
                    (None, true)
                } else if running.kind != CoreKind::SingBox {
                    drop(core_guard);
                    let runtime = engine_traffic.runtime.lock().await;
                    let rid = runtime.status.running_id;
                    let fc = runtime.status.failover_count;
                    drop(runtime);
                    let mut live = engine_traffic.live_stats.lock().await;
                    live.connected = true;
                    live.running_id = rid;
                    live.failover_count = fc;
                    drop(live);
                    tokio::time::sleep(Duration::from_millis(IDLE_POLL_MS)).await;
                    continue;
                } else {
                    (
                        Some((running.clash_port, running.clash_secret.clone())),
                        false,
                    )
                }
            };

            if core_died {
                handle_unexpected_core_exit(&app_traffic, &engine_traffic).await;
                continue;
            }

            let Some((clash_port, clash_secret)) = clash_info else {
                tokio::time::sleep(Duration::from_millis(IDLE_POLL_MS)).await;
                continue;
            };

            let Ok(mut resp) =
                clash_open_traffic_stream(&stream_client, clash_port, &clash_secret).await
            else {
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            };

            let mut line_buf = String::with_capacity(256);
            let mut last_delay_probe = Instant::now()
                .checked_sub(Duration::from_secs(LIVE_DELAY_INTERVAL_SECS.saturating_sub(2)))
                .unwrap_or_else(Instant::now);

            loop {
                let next_chunk = tokio::time::timeout(Duration::from_secs(3), resp.chunk()).await;

                // Verify the core process is still alive and belongs to this clash port
                let (same_alive, core_died_inner) = {
                    let mut core_guard = engine_traffic.core.lock().await;
                    match core_guard.as_mut() {
                        Some(running) => {
                            if !running.is_alive() {
                                (false, true)
                            } else if running.kind == CoreKind::SingBox
                                && running.clash_port == clash_port
                            {
                                (true, false)
                            } else {
                                (false, false)
                            }
                        }
                        None => (false, false),
                    }
                };

                if core_died_inner {
                    handle_unexpected_core_exit(&app_traffic, &engine_traffic).await;
                    break;
                }
                if !same_alive {
                    break;
                }

                match next_chunk {
                    Ok(Ok(Some(bytes))) => {
                        line_buf.push_str(&String::from_utf8_lossy(&bytes));
                        let mut latest_rates: Option<(u64, u64)> = None;
                        let mut added_down: u64 = 0;
                        let mut added_up: u64 = 0;

                        while let Some(nl) = line_buf.find('\n') {
                            let line: String = line_buf.drain(..=nl).collect();
                            if let Some((up, down)) = parse_traffic_chunk_line(&line) {
                                added_up = added_up.saturating_add(up);
                                added_down = added_down.saturating_add(down);
                                latest_rates = Some((up, down));
                            }
                        }

                        if line_buf.len() > 8192 {
                            line_buf.clear();
                        }

                        if let Some((up_bps, down_bps)) = latest_rates {
                            let (total_down, total_up) = {
                                let mut core_guard = engine_traffic.core.lock().await;
                                if let Some(running) = core_guard.as_mut() {
                                    running.last_total_down =
                                        running.last_total_down.saturating_add(added_down);
                                    running.last_total_up =
                                        running.last_total_up.saturating_add(added_up);
                                    running.last_sample_at = Instant::now();
                                    (running.last_total_down, running.last_total_up)
                                } else {
                                    (0, 0)
                                }
                            };

                            let (running_id, failover_count) = {
                                let rt = engine_traffic.runtime.lock().await;
                                (rt.status.running_id, rt.status.failover_count)
                            };

                            let mut live = engine_traffic.live_stats.lock().await;
                            live.connected = true;
                            live.running_id = running_id;
                            live.down_bps = down_bps;
                            live.up_bps = up_bps;
                            live.total_down_bytes = total_down;
                            live.total_up_bytes = total_up;
                            live.failover_count = failover_count;
                        }
                    }
                    Ok(Ok(None)) | Ok(Err(_)) => {
                        tokio::time::sleep(Duration::from_millis(750)).await;
                        break;
                    }
                    Err(_) => {
                        // Frame timeout: loop around and verify liveness / keep waiting or refresh ping
                    }
                }

                if last_delay_probe.elapsed() >= Duration::from_secs(LIVE_DELAY_INTERVAL_SECS) {
                    last_delay_probe = Instant::now();
                    let running_id = {
                        let rt = engine_traffic.runtime.lock().await;
                        rt.status.running_id
                    };
                    if let Some(rid) = running_id {
                        let tag = node_tag(rid);
                        if let Ok(ms) = clash_test_delay(
                            &api_client,
                            clash_port,
                            &clash_secret,
                            &tag,
                            HEALTH_PROBE_URLS[0],
                            2800,
                        )
                        .await
                        {
                            let mut live = engine_traffic.live_stats.lock().await;
                            if live.connected && live.running_id == Some(rid) {
                                live.latency_ms = Some(ms);
                            }
                        }
                    }
                }
            }
        }
    });

    // 2. Fast Automatic Failover Self-Healing Watchdog (12s multi-endpoint probes + 60s anti-flapping + wake recovery)
    let app_wd = app.clone();
    tauri::async_runtime::spawn(async move {
        let client = build_local_api_client();
        let mut consecutive_failures: u32 = 0;
        let mut baseline_rtt_ms: Option<i64> = None;
        let mut tracked_profile: Option<i64> = None;
        let mut last_failover_at: Option<Instant> = None;
        let mut probe_idx: usize = 0;

        loop {
            let triggered_by_event = tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(HEALTH_INTERVAL_SECS)) => false,
                _ = engine.wake_notify.notified() => true,
            };

            if triggered_by_event {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }

            let context = {
                let persisted = engine.persisted.lock().await;
                let auto_failover = persisted.preferences.auto_failover;
                let failover_mode = normalize_failover_mode(&persisted.preferences.failover_mode);
                let profiles = persisted.profiles.clone();
                drop(persisted);

                let runtime = engine.runtime.lock().await;
                let running_id = match runtime.status.running_id {
                    Some(id) if runtime.status.state == "running" => id,
                    _ => {
                        consecutive_failures = 0;
                        baseline_rtt_ms = None;
                        tracked_profile = None;
                        continue;
                    }
                };
                let standby_ids = runtime.standby_ids.clone();
                let sb_ver = runtime.engine.core_version.clone();
                let xr_ver = runtime.engine.xray_version.clone();
                let sb_available = runtime.engine.singbox_available;
                drop(runtime);

                let mut core_guard = engine.core.lock().await;
                let Some(running) = core_guard.as_mut() else {
                    continue;
                };
                if !running.is_alive() {
                    drop(core_guard);
                    handle_unexpected_core_exit(&app_wd, &engine).await;
                    continue;
                }
                (
                    auto_failover,
                    failover_mode,
                    running.kind,
                    running.mixed_port,
                    running.clash_port,
                    running.clash_secret.clone(),
                    running_id,
                    standby_ids,
                    profiles,
                    sb_ver,
                    xr_ver,
                    sb_available,
                )
            };

            let (
                auto_failover,
                failover_mode,
                running_kind,
                mixed_port,
                clash_port,
                secret,
                running_id,
                standby_ids,
                profiles,
                sb_ver,
                xr_ver,
                sb_available,
            ) = context;

            if triggered_by_event && running_kind == CoreKind::SingBox && clash_port > 0 {
                push_log(
                    &engine.logs,
                    "Power/network change detected — closing stale sockets & verifying tunnel",
                );
                clash_close_all_connections(&client, clash_port, &secret).await;
            }

            if !auto_failover {
                continue;
            }

            if tracked_profile != Some(running_id) {
                tracked_profile = Some(running_id);
                consecutive_failures = 0;
                baseline_rtt_ms = None;
            }

            let active_tag = node_tag(running_id);
            let probe_timeout = if triggered_by_event { 2200 } else { 3200 };
            let probe = match running_kind {
                CoreKind::SingBox => {
                    probe_singbox_multi_endpoint(
                        &client,
                        clash_port,
                        &secret,
                        &active_tag,
                        probe_idx,
                        probe_timeout,
                    )
                    .await
                }
                CoreKind::Xray => {
                    probe_xray_multi_endpoint(mixed_port, probe_idx, probe_timeout).await
                }
            };
            probe_idx = probe_idx.wrapping_add(1);

            let mut need_failover: Option<String> = None;
            match probe {
                Ok(ms) => {
                    {
                        let mut live = engine.live_stats.lock().await;
                        live.latency_ms = Some(ms);
                    }
                    if let Some(base) = baseline_rtt_ms {
                        if ms > 1200 && ms > base * 4 {
                            consecutive_failures += 1;
                            if consecutive_failures >= 2 {
                                need_failover = Some(format!(
                                    "RTT spike ({ms} ms vs {base} ms baseline)"
                                ));
                            }
                        } else {
                            consecutive_failures = 0;
                            baseline_rtt_ms = Some((base * 3 + ms) / 4);
                        }
                    } else {
                        baseline_rtt_ms = Some(ms.max(40));
                        consecutive_failures = 0;
                    }
                }
                Err(err) => {
                    consecutive_failures += 1;
                    push_log(
                        &engine.logs,
                        format!(
                            "Self-Healing probe failed ({consecutive_failures}/2) on {active_tag} ({}): {err}",
                            running_kind.as_str()
                        ),
                    );
                    if consecutive_failures >= 2 {
                        need_failover = Some(if triggered_by_event {
                            format!("Post-wake/network switch failure ({err})")
                        } else {
                            format!("2 consecutive multi-endpoint failures ({err})")
                        });
                    }
                }
            }

            let Some(reason) = need_failover else {
                continue;
            };

            let core_still_alive = {
                let mut core_guard = engine.core.lock().await;
                core_guard.as_mut().map(|c| c.is_alive()).unwrap_or(false)
            };
            if is_failover_cooldown_active(
                last_failover_at,
                FAILOVER_COOLDOWN_SECS,
                core_still_alive,
            ) {
                push_log(
                    &engine.logs,
                    "Self-Healing anti-flapping cooldown active (60s); holding current tunnel",
                );
                consecutive_failures = 0;
                continue;
            }

            match running_kind {
                CoreKind::SingBox => {
                    if standby_ids.is_empty() {
                        continue;
                    }
                    let sb_caps = CoreCapabilities::for_core(CoreKind::SingBox, &sb_ver);
                    let mut chosen: Option<(i64, i64)> = None;
                    for sid in &standby_ids {
                        if *sid == running_id {
                            continue;
                        }
                        if let Some(p) = profiles.iter().find(|n| n.id == *sid) {
                            if sb_caps
                                .supports_profile(
                                    &p.protocol,
                                    &p.singbox_outbound,
                                    p.requires_xray,
                                    false,
                                )
                                .is_err()
                            {
                                continue;
                            }
                        }
                        let stag = node_tag(*sid);
                        if let Ok(ms) = probe_singbox_multi_endpoint(
                            &client,
                            clash_port,
                            &secret,
                            &stag,
                            probe_idx,
                            2600,
                        )
                        .await
                        {
                            if chosen.map(|(_, b)| ms < b).unwrap_or(true) {
                                chosen = Some((*sid, ms));
                            }
                        }
                    }

                    let Some((next_id, next_ms)) = chosen else {
                        push_log(
                            &engine.logs,
                            "Self-Healing: backup servers did not respond; keeping current tunnel",
                        );
                        consecutive_failures = 0;
                        continue;
                    };

                    let target_tag = node_tag(next_id);
                    match clash_switch_selector(
                        &client,
                        clash_port,
                        &secret,
                        TAG_MAIN_TUNNEL,
                        &target_tag,
                    )
                    .await
                    {
                        Ok(switch_ms) => {
                            if failover_mode == "aggressive" {
                                clash_close_all_connections(&client, clash_port, &secret).await;
                            }

                            let from_name = profiles
                                .iter()
                                .find(|p| p.id == running_id)
                                .map(|p| p.name.clone())
                                .unwrap_or_else(|| format!("#{running_id}"));
                            let to_name = profiles
                                .iter()
                                .find(|p| p.id == next_id)
                                .map(|p| p.name.clone())
                                .unwrap_or_else(|| format!("#{next_id}"));

                            engine.cancel_active_ai_check().await;

                            {
                                let mut runtime = engine.runtime.lock().await;
                                runtime.status.running_id = Some(next_id);
                                runtime.status.failover_count += 1;
                                runtime.status.last_failover_reason = Some(reason.clone());
                                if !runtime.standby_ids.contains(&running_id) {
                                    runtime.standby_ids.retain(|id| *id != next_id);
                                    runtime.standby_ids.push(running_id);
                                }
                            }

                            {
                                let mut live = engine.live_stats.lock().await;
                                live.running_id = Some(next_id);
                                live.latency_ms = Some(next_ms);
                            }

                            {
                                let mut persisted = engine.persisted.lock().await;
                                persisted.selected_profile_id = Some(next_id);
                                if let Some(p) =
                                    persisted.profiles.iter_mut().find(|p| p.id == next_id)
                                {
                                    p.latency = Some(next_ms);
                                }
                            }
                            engine.persist_now().await;

                            consecutive_failures = 0;
                            baseline_rtt_ms = Some(next_ms.max(40));
                            tracked_profile = Some(next_id);
                            last_failover_at = Some(Instant::now());

                            push_log(
                                &engine.logs,
                                format!(
                                    "Fast Automatic Failover in {switch_ms} ms ({failover_mode}): {from_name} -> {to_name} ({reason})"
                                ),
                            );

                            let event = FailoverEvent {
                                from_id: running_id,
                                from_name,
                                to_id: next_id,
                                to_name,
                                reason,
                                switch_ms,
                                timestamp: Utc::now().timestamp_millis(),
                            };
                            let _ = app.emit("app:failover", &event);

                            let snapshot = engine.build_snapshot(None).await;
                            let _ = app.emit("app:state-changed", &snapshot);
                        }
                        Err(e) => {
                            push_log(&engine.logs, format!("Self-Healing switch failed: {e}"));
                        }
                    }
                }
                CoreKind::Xray => {
                    let xr_caps = CoreCapabilities::for_core(CoreKind::Xray, &xr_ver);
                    let sb_caps = sb_available
                        .then(|| CoreCapabilities::for_core(CoreKind::SingBox, &sb_ver));
                    let Some(next_id) = select_compatible_xray_standby(
                        running_id,
                        &standby_ids,
                        &profiles,
                        &xr_caps,
                        sb_caps.as_ref(),
                    ) else {
                        push_log(
                            &engine.logs,
                            "Self-Healing (xray): no compatible backup servers available",
                        );
                        consecutive_failures = 0;
                        continue;
                    };

                    let started = Instant::now();
                    match engine.connect_inner(next_id).await {
                        Ok(()) => {
                            let switch_ms = started.elapsed().as_millis() as u64;
                            let from_name = profiles
                                .iter()
                                .find(|p| p.id == running_id)
                                .map(|p| p.name.clone())
                                .unwrap_or_else(|| format!("#{running_id}"));
                            let to_name = profiles
                                .iter()
                                .find(|p| p.id == next_id)
                                .map(|p| p.name.clone())
                                .unwrap_or_else(|| format!("#{next_id}"));

                            {
                                let mut runtime = engine.runtime.lock().await;
                                runtime.status.failover_count += 1;
                                runtime.status.last_failover_reason = Some(reason.clone());
                                if !runtime.standby_ids.contains(&running_id) {
                                    runtime.standby_ids.push(running_id);
                                }
                            }

                            consecutive_failures = 0;
                            baseline_rtt_ms = None;
                            tracked_profile = Some(next_id);
                            last_failover_at = Some(Instant::now());

                            push_log(
                                &engine.logs,
                                format!(
                                    "Fast Automatic Failover (xray) in {switch_ms} ms: {from_name} -> {to_name} ({reason})"
                                ),
                            );

                            let event = FailoverEvent {
                                from_id: running_id,
                                from_name,
                                to_id: next_id,
                                to_name,
                                reason,
                                switch_ms,
                                timestamp: Utc::now().timestamp_millis(),
                            };
                            let _ = app.emit("app:failover", &event);

                            let snapshot = engine.build_snapshot(None).await;
                            let _ = app.emit("app:state-changed", &snapshot);
                        }
                        Err(e) => {
                            push_log(
                                &engine.logs,
                                format!("Self-Healing (xray) failover failed: {e}"),
                            );
                            consecutive_failures = 0;
                        }
                    }
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cooldown_blocks_rapid_flapping_when_core_alive() {
        let now = Instant::now();
        assert!(is_failover_cooldown_active(Some(now), 60, true));
        assert!(!is_failover_cooldown_active(Some(now), 60, false));
        assert!(!is_failover_cooldown_active(None, 60, true));
    }

    #[test]
    fn recovery_candidate_selection_excludes_failed_node_and_prioritizes_standby() {
        use crate::parser::{into_server_profile, parse_single_uri};
        let p1 = into_server_profile(1, 1, parse_single_uri("hy2://a@1.1.1.2:443#Failed").unwrap(), Some(20));
        let p2 = into_server_profile(2, 1, parse_single_uri("hy2://a@1.1.1.3:443#StandbyA").unwrap(), Some(90));
        let p3 = into_server_profile(3, 1, parse_single_uri("hy2://a@1.1.1.4:443#FastPool").unwrap(), Some(45));
        let mut p4 = into_server_profile(4, 1, parse_single_uri("hy2://a@1.1.1.5:443#Quarantined").unwrap(), Some(10));
        p4.quarantined = true;

        let chosen = select_recovery_candidates(Some(1), &[2], &[p1, p2, p3, p4], 3);
        assert_eq!(chosen, vec![2, 3]);
    }
}

