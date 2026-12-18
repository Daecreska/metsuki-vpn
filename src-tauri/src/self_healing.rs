use crate::config_builder::{node_tag, TAG_MAIN_TUNNEL};
use crate::core_manager::{
    build_local_api_client, build_local_stream_client, clash_close_all_connections,
    clash_open_traffic_stream, clash_switch_selector, clash_test_delay, parse_traffic_chunk_line,
    push_log,
};
use crate::proxy_guard::disable_system_proxy;
use crate::types::{CoreKind, FailoverEvent, LiveStats};
use crate::SharedEngine;
use chrono::Utc;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};

const HEALTH_PROBE_URL: &str = "https://www.gstatic.com/generate_204";
const HEALTH_INTERVAL_SECS: u64 = 45;
const LIVE_DELAY_INTERVAL_SECS: u64 = 28;
const IDLE_POLL_MS: u64 = 1500;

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
    let kind_name = dead.kind.as_str();

    engine.cancel_active_ai_check().await;
    if let Err(e) = disable_system_proxy(&engine.paths.proxy_backup_file) {
        push_log(&engine.logs, format!("Proxy restore warning after core crash: {e}"));
    }

    let msg = format!("{kind_name} core exited unexpectedly: {detail}");
    push_log(&engine.logs, msg.as_str());

    engine.is_connected.store(false, Ordering::SeqCst);

    {
        let mut rt = engine.runtime.lock().await;
        rt.status.state = "stopped".into();
        rt.status.running_id = None;
        rt.status.tun_active = false;
        rt.status.tun_conflict = None;
        rt.status.degraded = Some(msg);
        rt.status.connected_since = None;
        rt.standby_ids.clear();
        rt.system_proxy_active = false;
        rt.proxy_endpoint = "127.0.0.1:0".into();
        rt.clash_api_endpoint.clear();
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

            let Ok(mut resp) = clash_open_traffic_stream(&stream_client, clash_port, &clash_secret).await else {
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            };

            let mut line_buf = String::with_capacity(256);
            let mut last_delay_probe = Instant::now() - Duration::from_secs(LIVE_DELAY_INTERVAL_SECS.saturating_sub(2));

            loop {
                let next_chunk = tokio::time::timeout(Duration::from_secs(3), resp.chunk()).await;

                // Verify the core process is still alive and belongs to this clash port
                let (same_alive, core_died_inner) = {
                    let mut core_guard = engine_traffic.core.lock().await;
                    match core_guard.as_mut() {
                        Some(running) if !running.is_alive() => (false, true),
                        Some(running)
                            if running.kind == CoreKind::SingBox && running.clash_port == clash_port =>
                        {
                            (true, false)
                        }
                        _ => (false, false),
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
                            HEALTH_PROBE_URL,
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

    // 2. Silent Zero-Drop Self-Healing Watchdog (45s + instant wake/network recovery)
    let app_wd = app.clone();
    tauri::async_runtime::spawn(async move {
        let client = build_local_api_client();
        let mut consecutive_failures: u32 = 0;
        let mut baseline_rtt_ms: Option<i64> = None;
        let mut tracked_profile: Option<i64> = None;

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
                if running.kind != CoreKind::SingBox {
                    continue;
                }
                (
                    auto_failover,
                    running.clash_port,
                    running.clash_secret.clone(),
                    running_id,
                    standby_ids,
                    profiles,
                )
            };

            let (auto_failover, clash_port, secret, running_id, standby_ids, profiles) = context;

            if triggered_by_event {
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
            let probe =
                clash_test_delay(&client, clash_port, &secret, &active_tag, HEALTH_PROBE_URL, probe_timeout)
                    .await;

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
                    consecutive_failures = if triggered_by_event {
                        2
                    } else {
                        consecutive_failures + 1
                    };
                    push_log(
                        &engine.logs,
                        format!(
                            "Self-Healing probe failed ({consecutive_failures}/2) on {active_tag}: {err}"
                        ),
                    );
                    if consecutive_failures >= 2 {
                        need_failover = Some(if triggered_by_event {
                            format!("Post-wake/network switch failure ({err})")
                        } else {
                            format!("2 consecutive probe failures ({err})")
                        });
                    }
                }
            }

            let Some(reason) = need_failover else {
                continue;
            };

            if standby_ids.is_empty() {
                continue;
            }

            // Pick the fastest responding standby backup server
            let mut chosen: Option<(i64, i64)> = None;
            for sid in &standby_ids {
                if *sid == running_id {
                    continue;
                }
                let stag = node_tag(*sid);
                if let Ok(ms) =
                    clash_test_delay(&client, clash_port, &secret, &stag, HEALTH_PROBE_URL, 2600)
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
            match clash_switch_selector(&client, clash_port, &secret, TAG_MAIN_TUNNEL, &target_tag)
                .await
            {
                Ok(switch_ms) => {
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
                        if let Some(p) = persisted.profiles.iter_mut().find(|p| p.id == next_id) {
                            p.latency = Some(next_ms);
                        }
                    }
                    engine.persist_now().await;

                    consecutive_failures = 0;
                    baseline_rtt_ms = Some(next_ms.max(40));
                    tracked_profile = Some(next_id);

                    push_log(
                        &engine.logs,
                        format!(
                            "Zero-Drop Failover in {switch_ms} ms: {from_name} -> {to_name} ({reason})"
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
    });
}
