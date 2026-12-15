use crate::config_builder::{node_tag, TAG_MAIN_TUNNEL};
use crate::core_manager::{
    build_local_api_client, clash_fetch_traffic, clash_switch_selector, clash_test_delay,
    push_log,
};
use crate::proxy_guard::disable_system_proxy;
use crate::types::{CoreKind, FailoverEvent, LiveStats};
use crate::SharedEngine;
use chrono::Utc;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};

const HEALTH_PROBE_URL: &str = "https://www.gstatic.com/generate_204";
const HEALTH_INTERVAL_SECS: u64 = 45;
const TRAFFIC_INTERVAL_SECS: u64 = 2;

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
    // 1. Live Traffic B/s + Core Liveness Monitor (every 2s via Clash API)
    let app_traffic = app.clone();
    let engine_traffic = Arc::clone(&engine);
    tauri::async_runtime::spawn(async move {
        let client = build_local_api_client();
        let mut tick: u32 = 0;
        loop {
            tokio::time::sleep(Duration::from_secs(TRAFFIC_INTERVAL_SECS)).await;
            tick = tick.wrapping_add(1);

            let (clash_info, failover_count, running_id, core_died) = {
                let mut core_guard = engine_traffic.core.lock().await;
                let Some(running) = core_guard.as_mut() else {
                    drop(core_guard);
                    let mut live = engine_traffic.live_stats.lock().await;
                    if live.connected {
                        *live = LiveStats::default();
                    }
                    continue;
                };
                if !running.is_alive() {
                    (None, 0, None, true)
                } else if running.kind != CoreKind::SingBox {
                    let runtime = engine_traffic.runtime.lock().await;
                    let rid = runtime.status.running_id;
                    let fc = runtime.status.failover_count;
                    drop(runtime);
                    let mut live = engine_traffic.live_stats.lock().await;
                    live.connected = true;
                    live.running_id = rid;
                    live.failover_count = fc;
                    continue;
                } else {
                    let clash = (running.clash_port, running.clash_secret.clone());
                    drop(core_guard);
                    let runtime = engine_traffic.runtime.lock().await;
                    (
                        Some(clash),
                        runtime.status.failover_count,
                        runtime.status.running_id,
                        false,
                    )
                }
            };

            if core_died {
                handle_unexpected_core_exit(&app_traffic, &engine_traffic).await;
                continue;
            }

            let Some((clash_port, clash_secret)) = clash_info else {
                continue;
            };

            if let Ok(snap) = clash_fetch_traffic(&client, clash_port, &clash_secret).await {
                let (down_bps, up_bps) = {
                    let mut core_guard = engine_traffic.core.lock().await;
                    if let Some(running) = core_guard.as_mut() {
                        let now = Instant::now();
                        let dt = now
                            .duration_since(running.last_sample_at)
                            .as_secs_f64()
                            .max(0.25);
                        let d_down = snap.download_total.saturating_sub(running.last_total_down);
                        let d_up = snap.upload_total.saturating_sub(running.last_total_up);
                        running.last_total_down = snap.download_total;
                        running.last_total_up = snap.upload_total;
                        running.last_sample_at = now;
                        ((d_down as f64 / dt) as u64, (d_up as f64 / dt) as u64)
                    } else {
                        (0, 0)
                    }
                };

                let mut live = engine_traffic.live_stats.lock().await;
                live.connected = true;
                live.running_id = running_id;
                live.down_bps = down_bps;
                live.up_bps = up_bps;
                live.total_down_bytes = snap.download_total;
                live.total_up_bytes = snap.upload_total;
                live.active_connections = snap.active_connections;
                live.failover_count = failover_count;
            }

            // Refresh live tunnel RTT every 10s so the main ping pill shows real active latency
            if tick % 5 == 0 {
                if let Some(rid) = running_id {
                    let tag = node_tag(rid);
                    if let Ok(ms) = clash_test_delay(
                        &client,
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
    });

    // 2. Silent Zero-Drop Self-Healing Watchdog (every 45s)
    let app_wd = app.clone();
    tauri::async_runtime::spawn(async move {
        let client = build_local_api_client();
        let mut consecutive_failures: u32 = 0;
        let mut baseline_rtt_ms: Option<i64> = None;
        let mut tracked_profile: Option<i64> = None;

        loop {
            tokio::time::sleep(Duration::from_secs(HEALTH_INTERVAL_SECS)).await;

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
                if !auto_failover || running.kind != CoreKind::SingBox {
                    continue;
                }
                (
                    running.clash_port,
                    running.clash_secret.clone(),
                    running_id,
                    standby_ids,
                    profiles,
                )
            };

            let (clash_port, secret, running_id, standby_ids, profiles) = context;

            if tracked_profile != Some(running_id) {
                tracked_profile = Some(running_id);
                consecutive_failures = 0;
                baseline_rtt_ms = None;
            }

            let active_tag = node_tag(running_id);
            let probe =
                clash_test_delay(&client, clash_port, &secret, &active_tag, HEALTH_PROBE_URL, 3200)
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
                    consecutive_failures += 1;
                    push_log(
                        &engine.logs,
                        format!(
                            "Self-Healing probe failed ({consecutive_failures}/2) on {active_tag}: {err}"
                        ),
                    );
                    if consecutive_failures >= 2 {
                        need_failover = Some(format!("2 consecutive probe failures ({err})"));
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
                        let mut persisted = engine.persisted.lock().await;
                        persisted.selected_profile_id = Some(next_id);
                        if let Some(p) = persisted.profiles.iter_mut().find(|p| p.id == next_id) {
                            p.latency = Some(next_ms);
                        }
                    }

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
