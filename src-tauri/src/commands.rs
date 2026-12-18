use crate::ai_radar::{measure_tunnel_speed, run_ai_trust_radar};
use crate::cdn_optimizer::{
    apply_optimized_cdn_ips_with_providers, benchmark_anycast_ips, resolve_profile_cdn_providers,
    rollback_cdn_ips, CdnOptimizeReport,
};
use crate::core_manager::{is_process_elevated, push_log, relaunch_as_admin};
use crate::country::country_tier_score;
use crate::helper_service::{
    ensure_helper_started_if_installed, helper_install_log_mtime, install_helper_service_with_uac,
    query_helper_status, read_last_helper_install_log_line,
};
use crate::network_doctor::run_network_doctor;
use crate::network_probe::{race_top_candidates, run_latency_scan, run_speed_ip_scan};
use crate::parser::{
    is_cdn_front_ip, profile_dedup_key, sync_country_prefix_in_name, MAX_FAST_PING_MS,
};
use crate::proxy_guard::disable_system_proxy;
use crate::state::builtin_sources;
use crate::subscription::{import_from_url_candidates, import_text_or_url};
use crate::types::{
    normalize_failover_mode, normalize_routing_mode, AiCheckReport, CoreKind, FullSnapshot,
    LiveStats, NetworkDoctorReport, ServerGroup, ServerProfile, SpeedMeasureResult,
};
use crate::SharedEngine;
use chrono::Utc;
use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tauri::{AppHandle, Emitter, State};
use tauri_plugin_clipboard_manager::ClipboardExt;
use tokio_util::sync::CancellationToken;

#[tauri::command]
pub async fn app_get_state(engine: State<'_, Arc<SharedEngine>>) -> Result<FullSnapshot, String> {
    Ok(engine.build_snapshot(None).await)
}

#[tauri::command]
pub async fn app_refresh(
    app: AppHandle,
    engine: State<'_, Arc<SharedEngine>>,
) -> Result<FullSnapshot, String> {
    engine.probe_core_environment().await;
    let snap = engine.build_snapshot(None).await;
    let _ = app.emit("app:state-changed", &snap);
    Ok(snap)
}

#[tauri::command]
pub async fn app_live(engine: State<'_, Arc<SharedEngine>>) -> Result<LiveStats, String> {
    Ok(engine.live_stats.lock().await.clone())
}

#[tauri::command]
pub async fn app_connect(
    app: AppHandle,
    engine: State<'_, Arc<SharedEngine>>,
    profile_id: Option<i64>,
) -> Result<FullSnapshot, String> {
    let chosen_id = if let Some(id) = profile_id {
        id
    } else {
        let p = engine.persisted.lock().await;
        p.selected_profile_id
            .or_else(|| p.profiles.first().map(|n| n.id))
            .ok_or_else(|| "No servers available. Import a subscription or URI first.".to_string())?
    };

    engine.connect_inner(chosen_id).await?;
    let snap = engine.build_snapshot(None).await;
    let _ = app.emit("app:state-changed", &snap);
    Ok(snap)
}

/// Connection Racing: probes top-10 candidate servers in parallel and immediately connects to the fastest live exit.
#[tauri::command]
pub async fn app_connect_fastest(
    app: AppHandle,
    engine: State<'_, Arc<SharedEngine>>,
    group_id: Option<i64>,
) -> Result<FullSnapshot, String> {
    let singbox_bin = engine
        .paths
        .resolve_core_binary(CoreKind::SingBox)
        .ok_or_else(|| "sing-box.exe not found in runtime/core/. Run setup.ps1.".to_string())?;

    let mut candidates: Vec<ServerProfile> = {
        let p = engine.persisted.lock().await;
        p.profiles
            .iter()
            .filter(|node| group_id.map(|g| node.group_id == g).unwrap_or(true))
            .cloned()
            .collect()
    };

    if candidates.is_empty() {
        return Err("No servers available for Connection Racing".into());
    }

    candidates.sort_by_key(|p| {
        let lat = match p.latency {
            Some(ms) if ms > 0 => ms,
            Some(ms) if ms < 0 => 50_000,
            _ => 5_000,
        };
        let quarantine_penalty = if p.quarantined { 10_000 } else { 0 };
        let cdn_penalty = if is_cdn_front_ip(&p.address) { 80 } else { 0 };
        let tier_bonus = country_tier_score(&p.country) as i64 * 2;
        lat + quarantine_penalty + cdn_penalty - tier_bonus
    });

    push_log(
        &engine.logs,
        format!(
            "Connection Racing: probing top {} candidate servers in parallel...",
            candidates.len().min(10)
        ),
    );

    let outcome =
        race_top_candidates(&singbox_bin, &engine.paths, &candidates, Arc::clone(&engine.logs))
            .await?;

    {
        let mut p = engine.persisted.lock().await;
        for (pid, metrics) in &outcome.measured {
            if let Some(node) = p.profiles.iter_mut().find(|n| n.id == *pid) {
                node.latency = Some(metrics.rtt_median_ms);
                node.rtt_median_ms = Some(metrics.rtt_median_ms);
                node.jitter_ms = Some(metrics.jitter_ms);
                if metrics.download_bps > 0 {
                    node.download_bps = metrics.download_bps;
                }
                if metrics.upload_bps > 0 {
                    node.upload_bps = metrics.upload_bps;
                }
                node.score = Some(metrics.score);
            }
        }
        if let Some(node) = p.profiles.iter_mut().find(|n| n.id == outcome.winner_id) {
            node.latency = Some(outcome.winner_ms);
            node.rtt_median_ms = Some(outcome.winner_ms);
            node.jitter_ms = Some(outcome.winner_jitter_ms);
            if outcome.winner_bps > 0 {
                node.download_bps = outcome.winner_bps;
            }
            if outcome.winner_upload_bps > 0 {
                node.upload_bps = outcome.winner_upload_bps;
            }
            node.score = Some(outcome.winner_score);
        }
    }

    let speed_note = if outcome.winner_bps > 0 || outcome.winner_upload_bps > 0 {
        format!(
            ", ↓{:.1}/↑{:.1} Mbps, jitter {} ms, score {:.1}",
            outcome.winner_bps as f64 / 1_000_000.0,
            outcome.winner_upload_bps as f64 / 1_000_000.0,
            outcome.winner_jitter_ms,
            outcome.winner_score
        )
    } else {
        String::new()
    };
    push_log(
        &engine.logs,
        format!(
            "Connection Racing winner: profile #{} ({} ms median{})",
            outcome.winner_id, outcome.winner_ms, speed_note
        ),
    );

    engine.connect_inner(outcome.winner_id).await?;
    let snap = engine.build_snapshot(None).await;
    let _ = app.emit("app:state-changed", &snap);
    Ok(snap)
}

#[tauri::command]
pub async fn app_disconnect(
    app: AppHandle,
    engine: State<'_, Arc<SharedEngine>>,
) -> Result<FullSnapshot, String> {
    engine.disconnect_inner().await?;
    let snap = engine.build_snapshot(None).await;
    let _ = app.emit("app:state-changed", &snap);
    Ok(snap)
}

#[tauri::command]
pub async fn app_set_mode(
    app: AppHandle,
    engine: State<'_, Arc<SharedEngine>>,
    mode: String,
) -> Result<FullSnapshot, String> {
    let normalized = if mode.eq_ignore_ascii_case("tun") {
        "tun".to_string()
    } else {
        "proxy".to_string()
    };

    if normalized == "tun" && !engine.paths.has_wintun() {
        return Err("TUN Mode requires wintun.dll in runtime/core/. Run setup.ps1.".into());
    }
    let (_, helper_running) = if normalized == "tun" {
        ensure_helper_started_if_installed()
    } else {
        query_helper_status()
    };
    if normalized == "tun" && !is_process_elevated() && !helper_running {
        return Err(
            "TUN_REQUIRES_ADMIN: Administrator privileges or SutemiHelper service are required for TUN Mode. Install Helper Service in Settings or click 'Restart as Administrator'."
                .into(),
        );
    }

    let _op = engine.connect_op_lock.lock().await;

    {
        let mut p = engine.persisted.lock().await;
        p.preferences.mode = normalized;
    }
    engine.persist_now().await;

    let running_id = {
        let rt = engine.runtime.lock().await;
        if rt.status.state == "running" {
            rt.status.running_id
        } else {
            None
        }
    };

    if let Some(id) = running_id {
        engine.connect_locked(id).await?;
    }

    let snap = engine.build_snapshot(None).await;
    let _ = app.emit("app:state-changed", &snap);
    Ok(snap)
}

#[tauri::command]
pub async fn app_relaunch_elevated(
    app: AppHandle,
    engine: State<'_, Arc<SharedEngine>>,
) -> Result<bool, String> {
    if !engine.paths.has_wintun() {
        return Err("TUN Mode requires wintun.dll in runtime/core/. Run setup.ps1.".into());
    }
    engine.disconnect_inner().await?;

    relaunch_as_admin()?;

    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        handle.exit(0);
    });
    Ok(true)
}

#[tauri::command]
pub async fn app_set_core(
    app: AppHandle,
    engine: State<'_, Arc<SharedEngine>>,
    core: String,
) -> Result<FullSnapshot, String> {
    let kind = CoreKind::from_str_loose(&core);
    if engine.paths.resolve_core_binary(kind).is_none() {
        return Err(format!(
            "{} binary not found in runtime/core/. Run setup.ps1 -WithXray to install optional Xray.",
            kind.as_str()
        ));
    }

    let _op = engine.connect_op_lock.lock().await;

    {
        let mut p = engine.persisted.lock().await;
        p.preferences.core_kind = kind;
    }
    engine.persist_now().await;
    engine.probe_core_environment().await;

    let running_id = {
        let rt = engine.runtime.lock().await;
        if rt.status.state == "running" {
            rt.status.running_id
        } else {
            None
        }
    };

    let mut summary: Option<String> = None;
    if let Some(id) = running_id {
        if kind == CoreKind::Xray {
            let active_proto = {
                let p = engine.persisted.lock().await;
                p.profiles
                    .iter()
                    .find(|n| n.id == id)
                    .map(|n| n.protocol.to_ascii_uppercase())
            };
            if let Some(proto) = active_proto {
                if matches!(proto.as_str(), "HY2" | "HYSTERIA2" | "TUIC" | "WIREGUARD" | "WG") {
                    summary = Some(format!(
                        "Default core set to Xray-core, but active {proto} node stays on sing-box (unsupported by Xray-core)"
                    ));
                }
            }
        }
        engine.connect_locked(id).await?;
    }

    let snap = engine.build_snapshot(summary).await;
    let _ = app.emit("app:state-changed", &snap);
    Ok(snap)
}

#[tauri::command]
pub async fn app_update_leak_guard(
    app: AppHandle,
    engine: State<'_, Arc<SharedEngine>>,
    block_ipv6: Option<bool>,
    block_ads: Option<bool>,
    strict_tls: Option<bool>,
    smart_filter: Option<bool>,
) -> Result<FullSnapshot, String> {
    let _op = engine.connect_op_lock.lock().await;

    {
        let mut p = engine.persisted.lock().await;
        if let Some(v6) = block_ipv6 {
            p.preferences.leak_guard.block_ipv6 = v6;
        }
        if let Some(ads) = block_ads {
            p.preferences.leak_guard.block_ads_trackers = ads;
        }
        if let Some(st) = strict_tls {
            p.preferences.strict_tls_default = st;
        }
        if let Some(sf) = smart_filter {
            p.preferences.smart_filter_default = sf;
        }
    }
    engine.persist_now().await;

    let running_id = {
        let rt = engine.runtime.lock().await;
        if rt.status.state == "running" {
            rt.status.running_id
        } else {
            None
        }
    };

    if let Some(id) = running_id {
        engine.connect_locked(id).await?;
    }

    let snap = engine.build_snapshot(None).await;
    let _ = app.emit("app:state-changed", &snap);
    Ok(snap)
}

#[tauri::command]
pub async fn app_import(
    app: AppHandle,
    engine: State<'_, Arc<SharedEngine>>,
    text: String,
    group_id: Option<i64>,
    smart_filter: Option<bool>,
    strict_tls: Option<bool>,
) -> Result<FullSnapshot, String> {
    let use_smart = smart_filter.unwrap_or(true);
    let use_strict = strict_tls.unwrap_or(false);

    let (target_group_id, start_id) = {
        let mut p = engine.persisted.lock().await;
        let gid = if let Some(g) = group_id.filter(|id| *id > 0) {
            if p.groups.iter().any(|grp| grp.id == g) {
                g
            } else {
                1
            }
        } else {
            let trimmed = text.trim();
            if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
                let new_gid = p.next_group_id;
                p.next_group_id += 1;
                let host_label = url::Url::parse(trimmed)
                    .ok()
                    .and_then(|u| u.host_str().map(|s| s.to_string()))
                    .unwrap_or_else(|| "Subscription".into());
                p.groups.push(ServerGroup {
                    id: new_gid,
                    name: host_label,
                    url: trimmed.to_string(),
                    updated_at: Utc::now().timestamp_millis(),
                    is_builtin: false,
                    source_id: None,
                    smart_filtered: use_smart,
                    strict_tls: use_strict,
                });
                new_gid
            } else {
                1
            }
        };
        (gid, p.next_profile_id)
    };

    let singbox_bin = engine.paths.resolve_core_binary(CoreKind::SingBox);
    let cancel = CancellationToken::new();
    {
        let mut slot = engine.scan_cancel.lock().await;
        if let Some(prev) = slot.take() {
            prev.cancel();
        }
        *slot = Some(cancel.clone());
    }

    let app_prog = app.clone();
    let res = import_text_or_url(
        &text,
        target_group_id,
        start_id,
        use_smart,
        use_strict,
        singbox_bin.as_deref(),
        &engine.paths,
        &cancel,
        Arc::clone(&engine.logs),
        move |evt| {
            let _ = app_prog.emit("app:latency-progress", &evt);
        },
    )
    .await;

    {
        let mut slot = engine.scan_cancel.lock().await;
        *slot = None;
    }

    let result = res?;

    {
        let mut p = engine.persisted.lock().await;
        let mut existing_keys: HashSet<String> =
            p.profiles.iter().map(profile_dedup_key).collect();

        let mut added = 0i64;
        for mut prof in result.profiles {
            let key = profile_dedup_key(&prof);
            if !existing_keys.insert(key) {
                continue;
            }
            prof.id = p.next_profile_id;
            p.next_profile_id += 1;
            p.profiles.push(prof);
            added += 1;
        }
        if let Some(grp) = p.groups.iter_mut().find(|g| g.id == target_group_id) {
            grp.updated_at = Utc::now().timestamp_millis();
            if let Some(u) = &result.source_url {
                grp.url = u.clone();
            }
        }
        if p.selected_profile_id.is_none() {
            p.selected_profile_id = p.profiles.first().map(|n| n.id);
        }
        push_log(
            &engine.logs,
            format!(
                "Import completed: {added} new profiles from {} raw ({})",
                result.raw_count, result.summary
            ),
        );
    }

    engine.persist_now().await;
    let snap = engine.build_snapshot(Some(result.summary)).await;
    let _ = app.emit("app:state-changed", &snap);
    Ok(snap)
}

#[tauri::command]
pub async fn app_read_clipboard(app: AppHandle) -> Result<String, String> {
    app.clipboard()
        .read_text()
        .map_err(|e| format!("Failed reading clipboard: {e}"))
}

#[tauri::command]
pub async fn app_add_builtin(
    app: AppHandle,
    engine: State<'_, Arc<SharedEngine>>,
    source_id: String,
    smart_filter: Option<bool>,
    strict_tls: Option<bool>,
) -> Result<FullSnapshot, String> {
    let sources = builtin_sources();
    let src = sources
        .into_iter()
        .find(|s| s.id == source_id)
        .ok_or_else(|| format!("Unknown server pool: {source_id}"))?;

    let use_smart = smart_filter.unwrap_or(true);
    let use_strict = strict_tls.unwrap_or(false);

    let (existing_gid, provisional_gid, start_id) = {
        let p = engine.persisted.lock().await;
        let existing = p
            .groups
            .iter()
            .find(|g| {
                g.source_id.as_deref() == Some(src.id.as_str())
                    || g.url == src.url
                    || src.fallback_urls.iter().any(|u| u == &g.url)
            })
            .map(|g| g.id);
        let provisional = existing.unwrap_or(p.next_group_id);
        (existing, provisional, p.next_profile_id)
    };

    let mut urls = Vec::with_capacity(1 + src.fallback_urls.len());
    urls.push(src.url.clone());
    urls.extend(src.fallback_urls.iter().cloned());

    let singbox_bin = engine.paths.resolve_core_binary(CoreKind::SingBox);
    let cancel = CancellationToken::new();
    {
        let mut slot = engine.scan_cancel.lock().await;
        if let Some(prev) = slot.take() {
            prev.cancel();
        }
        *slot = Some(cancel.clone());
    }

    let app_prog = app.clone();
    let res = import_from_url_candidates(
        &urls,
        provisional_gid,
        start_id,
        use_smart,
        use_strict,
        singbox_bin.as_deref(),
        &engine.paths,
        &cancel,
        Arc::clone(&engine.logs),
        move |evt| {
            let _ = app_prog.emit("app:latency-progress", &evt);
        },
    )
    .await;

    {
        let mut slot = engine.scan_cancel.lock().await;
        *slot = None;
    }

    let result = res?;

    {
        let mut p = engine.persisted.lock().await;
        let gid = if let Some(id) = existing_gid {
            id
        } else {
            let new_id = p.next_group_id;
            p.next_group_id += 1;
            p.groups.push(ServerGroup {
                id: new_id,
                name: src.name.clone(),
                url: result.source_url.clone().unwrap_or_else(|| src.url.clone()),
                updated_at: Utc::now().timestamp_millis(),
                is_builtin: true,
                source_id: Some(src.id.clone()),
                smart_filtered: use_smart,
                strict_tls: use_strict,
            });
            new_id
        };

        let running_id = {
            let rt = engine.runtime.lock().await;
            rt.status.running_id
        };
        let mut preserved_originals: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        for existing in p.profiles.iter().filter(|n| n.group_id == gid) {
            if !existing.original_address.is_empty() && existing.original_address != existing.address {
                preserved_originals
                    .insert(profile_dedup_key(existing), existing.original_address.clone());
                let mut as_orig = existing.clone();
                as_orig.address = existing.original_address.clone();
                preserved_originals
                    .insert(profile_dedup_key(&as_orig), existing.original_address.clone());
            }
        }
        p.profiles
            .retain(|n| n.group_id != gid || Some(n.id) == running_id);

        for mut prof in result.profiles {
            prof.id = p.next_profile_id;
            prof.group_id = gid;
            if prof.original_address.is_empty() {
                if let Some(orig) = preserved_originals.get(&profile_dedup_key(&prof)) {
                    prof.original_address = orig.clone();
                } else {
                    prof.original_address = prof.address.clone();
                }
            }
            p.next_profile_id += 1;
            p.profiles.push(prof);
        }
        p.profiles.sort_by_key(|node| match node.latency {
            Some(ms) if ms > 0 => (0, ms, node.id),
            None => (1, 0, node.id),
            Some(_) => (2, 0, node.id),
        });
        if let Some(grp) = p.groups.iter_mut().find(|g| g.id == gid) {
            grp.name = src.name.clone();
            grp.url = result.source_url.clone().unwrap_or_else(|| src.url.clone());
            grp.updated_at = Utc::now().timestamp_millis();
            grp.smart_filtered = use_smart;
            grp.strict_tls = use_strict;
        }
        if p.selected_profile_id.is_none() {
            p.selected_profile_id = p.profiles.first().map(|n| n.id);
        }
    }

    engine.persist_now().await;
    let summary = format!("{}: {}", src.name, result.summary);
    let snap = engine.build_snapshot(Some(summary)).await;
    let _ = app.emit("app:state-changed", &snap);
    Ok(snap)
}

#[tauri::command]
pub async fn app_test_latency(
    app: AppHandle,
    engine: State<'_, Arc<SharedEngine>>,
    group_id: Option<i64>,
    profile_ids: Option<Vec<i64>>,
    prune_dead: Option<bool>,
    prune_slow: Option<bool>,
) -> Result<FullSnapshot, String> {
    let singbox_bin = engine
        .paths
        .resolve_core_binary(CoreKind::SingBox)
        .ok_or_else(|| "sing-box.exe not found in runtime/core/. Run setup.ps1.".to_string())?;

    let (targets, fast_limit_on) = {
        let p = engine.persisted.lock().await;
        let list: Vec<ServerProfile> = if let Some(ids) = profile_ids.filter(|v| !v.is_empty()) {
            let id_set: HashSet<i64> = ids.into_iter().collect();
            p.profiles
                .iter()
                .filter(|n| id_set.contains(&n.id))
                .cloned()
                .collect()
        } else if let Some(gid) = group_id {
            p.profiles
                .iter()
                .filter(|n| n.group_id == gid)
                .cloned()
                .collect()
        } else {
            p.profiles.clone()
        };
        (list, p.preferences.smart_filter_default)
    };

    if targets.is_empty() {
        return Err("No servers selected for latency probe".into());
    }

    let should_prune_dead = prune_dead.unwrap_or(targets.len() > 1);
    let should_prune_slow = prune_slow == Some(true) && fast_limit_on;

    let cancel = CancellationToken::new();
    {
        let mut slot = engine.scan_cancel.lock().await;
        if let Some(prev) = slot.take() {
            prev.cancel();
        }
        *slot = Some(cancel.clone());
    }

    let app_prog = app.clone();
    let res = run_latency_scan(
        &singbox_bin,
        &engine.paths,
        targets,
        cancel,
        Arc::clone(&engine.logs),
        move |evt| {
            let _ = app_prog.emit("app:latency-progress", &evt);
        },
    )
    .await;

    {
        let mut slot = engine.scan_cancel.lock().await;
        *slot = None;
    }

    let scan = res?;

    let running_id = {
        let rt = engine.runtime.lock().await;
        if rt.status.state == "running" {
            rt.status.running_id
        } else {
            None
        }
    };

    let mut summary: Option<String> = None;
    {
        let mut p = engine.persisted.lock().await;
        for node in &mut p.profiles {
            if let Some(&ms) = scan.results.get(&node.id) {
                node.latency = Some(ms);
            }
        }

        let mut dead_removed = 0usize;
        let mut slow_removed = 0usize;

        if (should_prune_dead || should_prune_slow) && !scan.cancelled {
            let mut prune_ids: HashSet<i64> = HashSet::new();

            // 1. Delete only genuinely dead (Timeout / Error / Dead) nodes when requested, NEVER the active running_id
            if should_prune_dead {
                for (&id, &ms) in &scan.results {
                    if ms <= 0 && Some(id) != running_id {
                        prune_ids.insert(id);
                    }
                }
                dead_removed = prune_ids.len();
            }

            // 2. Only trim working >MAX_FAST_PING_MS nodes when caller explicitly asks to prune slow nodes
            if should_prune_slow {
                let fast_survivors = p
                    .profiles
                    .iter()
                    .filter(|n| !prune_ids.contains(&n.id))
                    .filter(|n| {
                        n.latency
                            .map(|ms| ms > 0 && ms <= MAX_FAST_PING_MS)
                            .unwrap_or(false)
                    })
                    .count();

                if fast_survivors >= 10 {
                    let total_after_dead = p.profiles.iter().filter(|n| !prune_ids.contains(&n.id)).count();
                    let mut remaining_budget = total_after_dead.saturating_sub(10);
                    for (&id, &ms) in &scan.results {
                        if remaining_budget == 0 {
                            break;
                        }
                        if ms > MAX_FAST_PING_MS && Some(id) != running_id && prune_ids.insert(id) {
                            slow_removed += 1;
                            remaining_budget -= 1;
                        }
                    }
                }
            }

            if !prune_ids.is_empty() {
                p.profiles.retain(|n| !prune_ids.contains(&n.id));
            }

            let working_tested = scan.results.values().filter(|&&ms| ms > 0).count();
            let total_removed = dead_removed + slow_removed;
            if total_removed > 0 {
                summary = Some(format!(
                    "Ping all: {working_tested} live, {dead_removed} dead removed{}",
                    if slow_removed > 0 {
                        format!(", {slow_removed} slow >{MAX_FAST_PING_MS} ms trimmed")
                    } else {
                        String::new()
                    }
                ));
                push_log(
                    &engine.logs,
                    format!(
                        "Ping all cleanup: {working_tested} live, {dead_removed} dead removed, {slow_removed} slow trimmed (active server protected)"
                    ),
                );
            } else {
                summary = Some(format!("Ping all: {working_tested} live server(s) verified"));
            }
        }

        p.profiles.sort_by_key(|node| match node.latency {
            Some(ms) if ms > 0 => (0, ms, node.id),
            None => (1, 0, node.id),
            Some(_) => (2, 0, node.id),
        });

        if let Some(sel) = p.selected_profile_id {
            if !p.profiles.iter().any(|n| n.id == sel) {
                p.selected_profile_id = p.profiles.first().map(|n| n.id);
            }
        } else {
            p.selected_profile_id = p.profiles.first().map(|n| n.id);
        }
    }
    engine.persist_now().await;

    let snap = engine.build_snapshot(summary).await;
    let _ = app.emit("app:state-changed", &snap);
    Ok(snap)
}

#[tauri::command]
pub async fn app_test_speed_ip(
    app: AppHandle,
    engine: State<'_, Arc<SharedEngine>>,
    group_id: Option<i64>,
    profile_ids: Option<Vec<i64>>,
) -> Result<FullSnapshot, String> {
    let singbox_bin = engine
        .paths
        .resolve_core_binary(CoreKind::SingBox)
        .ok_or_else(|| "sing-box.exe not found in runtime/core/. Run setup.ps1.".to_string())?;

    let targets: Vec<ServerProfile> = {
        let p = engine.persisted.lock().await;
        if let Some(ids) = profile_ids.filter(|v| !v.is_empty()) {
            let id_set: HashSet<i64> = ids.into_iter().take(24).collect();
            p.profiles
                .iter()
                .filter(|n| id_set.contains(&n.id))
                .cloned()
                .collect()
        } else {
            let mut pool: Vec<ServerProfile> = p
                .profiles
                .iter()
                .filter(|n| group_id.map(|g| n.group_id == g).unwrap_or(true))
                .cloned()
                .collect();
            pool.sort_by_key(|n| match n.latency {
                Some(ms) if ms > 0 => ms,
                _ => 90_000,
            });
            pool.truncate(12);
            pool
        }
    };

    if targets.is_empty() {
        return Err("No servers available for Speed & Exit IP scan".into());
    }

    let cancel = CancellationToken::new();
    {
        let mut slot = engine.scan_cancel.lock().await;
        if let Some(prev) = slot.take() {
            prev.cancel();
        }
        *slot = Some(cancel.clone());
    }

    let app_prog = app.clone();
    let res = run_speed_ip_scan(
        &singbox_bin,
        &engine.paths,
        targets,
        cancel,
        Arc::clone(&engine.logs),
        move |evt| {
            let _ = app_prog.emit("app:latency-progress", &evt);
        },
    )
    .await;

    {
        let mut slot = engine.scan_cancel.lock().await;
        *slot = None;
    }

    let (outcomes, _cancelled) = res?;

    {
        let mut p = engine.persisted.lock().await;
        for item in outcomes {
            if let Some(node) = p.profiles.iter_mut().find(|n| n.id == item.profile_id) {
                node.ip_out = item.exit_ip;
                if !item.country.is_empty() && item.country != "WW" {
                    node.country = item.country;
                    node.country_verified = true;
                    node.name = sync_country_prefix_in_name(&node.name, &node.country);
                }
                if !item.asn.is_empty() {
                    node.asn = item.asn;
                }
                if item.download_bps > 0 {
                    node.download_bps = item.download_bps;
                }
            }
        }
    }
    engine.persist_now().await;

    let snap = engine.build_snapshot(None).await;
    let _ = app.emit("app:state-changed", &snap);
    Ok(snap)
}

#[tauri::command]
pub async fn app_cancel_latency(engine: State<'_, Arc<SharedEngine>>) -> Result<bool, String> {
    let mut slot = engine.scan_cancel.lock().await;
    if let Some(tok) = slot.take() {
        tok.cancel();
        push_log(&engine.logs, "Active scan cancelled by user");
        return Ok(true);
    }
    Ok(false)
}

#[tauri::command]
pub async fn app_check_ai(
    app: AppHandle,
    engine: State<'_, Arc<SharedEngine>>,
    with_speed: Option<bool>,
) -> Result<AiCheckReport, String> {
    let core_alive = {
        let mut core_guard = engine.core.lock().await;
        core_guard
            .as_mut()
            .map(|c| c.is_alive() && c.mixed_port > 0)
            .unwrap_or(false)
    };
    if !core_alive {
        let _ = engine.disconnect_inner().await;
        let snap = engine.build_snapshot(None).await;
        let _ = app.emit("app:state-changed", &snap);
        return Err("Tunnel core is not running. Reconnect to check AI & speed.".into());
    }

    let (proxy_url, running_id) = {
        let rt = engine.runtime.lock().await;
        if rt.status.state != "running" {
            return Err("Connect to a server first to check AI & speed".into());
        }
        (format!("http://{}", rt.proxy_endpoint), rt.status.running_id)
    };

    engine.cancel_active_ai_check().await;
    let my_gen = engine.ai_check_generation.load(Ordering::SeqCst);
    let cancel = CancellationToken::new();
    {
        let mut slot = engine.ai_check_cancel.lock().await;
        *slot = Some(cancel.clone());
    }

    let res = run_ai_trust_radar(&proxy_url, running_id, with_speed.unwrap_or(false), &cancel).await;

    {
        if engine.ai_check_generation.load(Ordering::SeqCst) == my_gen {
            let mut slot = engine.ai_check_cancel.lock().await;
            *slot = None;
        }
    }

    let report = res?;

    if engine.ai_check_generation.load(Ordering::SeqCst) != my_gen || cancel.is_cancelled() {
        return Err("AI check cancelled due to connection change".into());
    }

    let still_active = {
        let rt = engine.runtime.lock().await;
        rt.status.state == "running" && rt.status.running_id == running_id
    };
    if !still_active {
        return Err("Connection changed during AI check".into());
    }

    if let Some(rid) = running_id {
        let mut p = engine.persisted.lock().await;
        if let Some(node) = p.profiles.iter_mut().find(|n| n.id == rid) {
            if !report.exit_ip.is_empty() {
                node.ip_out = report.exit_ip.clone();
            }
            if !report.country.is_empty() && report.country != "WW" {
                node.country = report.country.clone();
                node.country_verified = true;
                node.name = sync_country_prefix_in_name(&node.name, &report.country);
            }
            if !report.asn.is_empty() {
                node.asn = report.asn.clone();
            }
            if report.ai_status != crate::types::AiStatus::Unknown {
                node.ai_status = report.ai_status;
                node.ai_trust_score = Some(report.trust_score);
                node.ai_checked_at = Some(report.checked_at);
                node.quarantined = report.quarantined;
            }
            if let Some(mbps) = report.download_mbps {
                node.download_bps = (mbps * 1_000_000.0) as u64;
            }
        }
    }

    engine.persist_now().await;
    let snap = engine.build_snapshot(None).await;
    let _ = app.emit("app:state-changed", &snap);

    Ok(report)
}

#[tauri::command]
pub async fn app_measure_speed(
    engine: State<'_, Arc<SharedEngine>>,
) -> Result<SpeedMeasureResult, String> {
    let core_alive = {
        let mut core_guard = engine.core.lock().await;
        core_guard
            .as_mut()
            .map(|c| c.is_alive() && c.mixed_port > 0)
            .unwrap_or(false)
    };
    if !core_alive {
        return Err("Tunnel core is not running. Reconnect to measure tunnel speed.".into());
    }
    let ep = {
        let rt = engine.runtime.lock().await;
        if rt.status.state != "running" {
            return Err("Connect to a server first to measure tunnel speed".into());
        }
        rt.proxy_endpoint.clone()
    };
    measure_tunnel_speed(&format!("http://{ep}"), 4_000_000).await
}

#[tauri::command]
pub async fn app_delete_profiles(
    app: AppHandle,
    engine: State<'_, Arc<SharedEngine>>,
    ids: Vec<i64>,
) -> Result<FullSnapshot, String> {
    let del_set: HashSet<i64> = ids.into_iter().collect();
    if del_set.is_empty() {
        return Ok(engine.build_snapshot(None).await);
    }

    let _op = engine.connect_op_lock.lock().await;

    let need_disconnect = {
        let rt = engine.runtime.lock().await;
        rt.status
            .running_id
            .map(|id| del_set.contains(&id))
            .unwrap_or(false)
    };
    if need_disconnect {
        engine.disconnect_locked().await?;
    }

    {
        let mut p = engine.persisted.lock().await;
        p.profiles.retain(|n| !del_set.contains(&n.id));
        if let Some(sel) = p.selected_profile_id {
            if del_set.contains(&sel) {
                p.selected_profile_id = p.profiles.first().map(|n| n.id);
            }
        }
    }
    engine.persist_now().await;

    let snap = engine.build_snapshot(None).await;
    let _ = app.emit("app:state-changed", &snap);
    Ok(snap)
}

#[tauri::command]
pub async fn app_delete_group(
    app: AppHandle,
    engine: State<'_, Arc<SharedEngine>>,
    group_id: Option<i64>,
) -> Result<FullSnapshot, String> {
    let gid = group_id.ok_or_else(|| "Missing groupId".to_string())?;
    if gid == 1 {
        return Err("Cannot delete the default Personal group".into());
    }

    let _op = engine.connect_op_lock.lock().await;

    let need_disconnect = {
        let p = engine.persisted.lock().await;
        let rt = engine.runtime.lock().await;
        rt.status
            .running_id
            .and_then(|rid| p.profiles.iter().find(|n| n.id == rid))
            .map(|n| n.group_id == gid)
            .unwrap_or(false)
    };
    if need_disconnect {
        engine.disconnect_locked().await?;
    }

    {
        let mut p = engine.persisted.lock().await;
        p.profiles.retain(|n| n.group_id != gid);
        p.groups.retain(|g| g.id != gid);
        if let Some(sel) = p.selected_profile_id {
            if !p.profiles.iter().any(|n| n.id == sel) {
                p.selected_profile_id = p.profiles.first().map(|n| n.id);
            }
        }
    }
    engine.persist_now().await;

    let snap = engine.build_snapshot(None).await;
    let _ = app.emit("app:state-changed", &snap);
    Ok(snap)
}

#[tauri::command]
pub async fn app_get_logs(engine: State<'_, Arc<SharedEngine>>) -> Result<String, String> {
    let guard = engine
        .logs
        .lock()
        .map_err(|_| "Log buffer lock error".to_string())?;
    let lines: Vec<String> = guard.iter().cloned().collect();
    Ok(lines.join("\n"))
}

#[tauri::command]
pub async fn app_restart_engine(
    app: AppHandle,
    engine: State<'_, Arc<SharedEngine>>,
) -> Result<FullSnapshot, String> {
    let _op = engine.connect_op_lock.lock().await;

    let prev_running = {
        let rt = engine.runtime.lock().await;
        if rt.status.state == "running" {
            rt.status.running_id
        } else {
            None
        }
    };

    engine.disconnect_locked().await?;
    engine.probe_core_environment().await;

    if let Some(id) = prev_running {
        engine.connect_locked(id).await?;
    }

    let snap = engine.build_snapshot(None).await;
    let _ = app.emit("app:state-changed", &snap);
    Ok(snap)
}

#[tauri::command]
pub async fn app_run_network_doctor(
    engine: State<'_, Arc<SharedEngine>>,
) -> Result<NetworkDoctorReport, String> {
    let connected = {
        let rt = engine.runtime.lock().await;
        rt.status.state == "running"
    };
    push_log(&engine.logs, "Running Network Doctor diagnostics...");
    let report = run_network_doctor(&engine.paths, connected).await;
    push_log(
        &engine.logs,
        format!("Network Doctor complete: {}", report.isp_fingerprint),
    );
    Ok(report)
}

#[tauri::command]
pub async fn app_apply_doctor_profile(
    app: AppHandle,
    engine: State<'_, Arc<SharedEngine>>,
    strict_tls: Option<bool>,
    fix_proxy: Option<bool>,
    dpi_fragment: Option<bool>,
    tun_mtu: Option<u16>,
) -> Result<FullSnapshot, String> {
    let _op = engine.connect_op_lock.lock().await;

    let connected = {
        let rt = engine.runtime.lock().await;
        rt.status.state == "running"
    };

    if fix_proxy.unwrap_or(true) && !connected {
        let _ = disable_system_proxy(&engine.paths.proxy_backup_file);
        push_log(
            &engine.logs,
            "Network Doctor cleared stuck Windows loopback System Proxy",
        );
    }

    {
        let mut p = engine.persisted.lock().await;
        p.preferences.leak_guard.force_doh = true;
        p.preferences.leak_guard.block_ipv6 = true;
        p.preferences.leak_guard.block_ads_trackers = true;
        if let Some(st) = strict_tls {
            p.preferences.strict_tls_default = st;
        }
        if let Some(frag) = dpi_fragment {
            p.preferences.leak_guard.dpi_bypass_fragment = frag;
        }
        if let Some(mtu) = tun_mtu {
            p.preferences.tun_mtu = Some(mtu.clamp(1280, 1500));
        }
    }
    engine.persist_now().await;

    let running_id = {
        let rt = engine.runtime.lock().await;
        if rt.status.state == "running" {
            rt.status.running_id
        } else {
            None
        }
    };
    if let Some(id) = running_id {
        engine.connect_locked(id).await?;
    }

    let snap = engine.build_snapshot(None).await;
    let _ = app.emit("app:state-changed", &snap);
    Ok(snap)
}

#[tauri::command]
pub async fn app_optimize_cdn_ips(
    app: AppHandle,
    engine: State<'_, Arc<SharedEngine>>,
) -> Result<CdnOptimizeReport, String> {
    push_log(
        &engine.logs,
        "Accelerate CDN: benchmarking Cloudflare & Fastly Anycast IPv4 ranges...",
    );

    let benchmarks = benchmark_anycast_ips(56).await;
    let tested_ips = 56usize;
    let healthy_ips = benchmarks.len();
    if benchmarks.is_empty() {
        return Err("No healthy CDN Anycast IPs responded during probe".into());
    }

    let profiles_for_dns = {
        let p = engine.persisted.lock().await;
        p.profiles.clone()
    };
    let detected_providers = resolve_profile_cdn_providers(&profiles_for_dns).await;

    let mut best_slice: Vec<_> = benchmarks
        .iter()
        .filter(|b| b.provider == crate::cdn_optimizer::CdnProvider::Cloudflare)
        .take(4)
        .cloned()
        .collect();
    best_slice.extend(
        benchmarks
            .iter()
            .filter(|b| b.provider == crate::cdn_optimizer::CdnProvider::Fastly)
            .take(3)
            .cloned(),
    );
    if best_slice.is_empty() {
        best_slice = benchmarks.iter().take(5).cloned().collect();
    }

    let (updated_profiles, prev_snapshots) = {
        let mut p = engine.persisted.lock().await;
        let snaps: Vec<(i64, String, String, serde_json::Value)> = p
            .profiles
            .iter()
            .map(|n| {
                (
                    n.id,
                    n.address.clone(),
                    n.original_address.clone(),
                    n.singbox_outbound.clone(),
                )
            })
            .collect();
        let count = apply_optimized_cdn_ips_with_providers(
            &mut p.profiles,
            &best_slice,
            &detected_providers,
        );
        (count, snaps)
    };

    engine.persist_now().await;

    push_log(
        &engine.logs,
        format!(
            "Accelerate CDN complete: {healthy_ips}/{tested_ips} clean IPs, best {} ({:?}, {} ms, {:.1} Mbps), updated {updated_profiles} matched CDN profiles",
            best_slice[0].ip, best_slice[0].provider, best_slice[0].rtt_ms, best_slice[0].mbps
        ),
    );

    let running_id = {
        let rt = engine.runtime.lock().await;
        if rt.status.state == "running" {
            rt.status.running_id
        } else {
            None
        }
    };
    if updated_profiles > 0 {
        if let Some(id) = running_id {
            let _op = engine.connect_op_lock.lock().await;
            if let Err(err) = engine.connect_locked(id).await {
                {
                    let mut p = engine.persisted.lock().await;
                    for (pid, addr, orig, ob) in &prev_snapshots {
                        if let Some(node) = p.profiles.iter_mut().find(|n| n.id == *pid) {
                            node.address = addr.clone();
                            node.original_address = orig.clone();
                            node.singbox_outbound = ob.clone();
                        }
                    }
                }
                engine.persist_now().await;
                push_log(
                    &engine.logs,
                    format!("CDN IP reconnect failed ({err}); rolled back to previous addresses"),
                );
                let restore_note = match engine.connect_locked(id).await {
                    Ok(()) => "previous tunnel restored".to_string(),
                    Err(restore_err) => {
                        push_log(
                            &engine.logs,
                            format!("Rollback reconnect also failed: {restore_err}"),
                        );
                        format!("rollback reconnect also failed: {restore_err}")
                    }
                };
                let snap = engine.build_snapshot(None).await;
                let _ = app.emit("app:state-changed", &snap);
                return Err(format!(
                    "Optimized CDN IP failed connection verification ({err}); rolled back ({restore_note})"
                ));
            }
        }
    }

    let summary = format!(
        "CDN accelerated: {} ({} ms) applied to {} node(s)",
        best_slice[0].ip, best_slice[0].rtt_ms, updated_profiles
    );
    let snap = engine.build_snapshot(Some(summary)).await;
    let _ = app.emit("app:state-changed", &snap);

    Ok(CdnOptimizeReport {
        tested_ips,
        healthy_ips,
        updated_profiles,
        best_ips: best_slice,
    })
}

#[tauri::command]
pub async fn app_rollback_cdn(
    app: AppHandle,
    engine: State<'_, Arc<SharedEngine>>,
) -> Result<FullSnapshot, String> {
    let restored = {
        let mut p = engine.persisted.lock().await;
        rollback_cdn_ips(&mut p.profiles)
    };
    engine.persist_now().await;

    push_log(
        &engine.logs,
        format!("CDN IP rollback restored original addresses on {restored} profile(s)"),
    );

    let running_id = {
        let rt = engine.runtime.lock().await;
        if rt.status.state == "running" {
            rt.status.running_id
        } else {
            None
        }
    };
    if restored > 0 {
        if let Some(id) = running_id {
            let _op = engine.connect_op_lock.lock().await;
            engine.connect_locked(id).await?;
        }
    }

    let summary = format!("Restored original server addresses on {restored} CDN node(s)");
    let snap = engine.build_snapshot(Some(summary)).await;
    let _ = app.emit("app:state-changed", &snap);
    Ok(snap)
}

#[tauri::command]
pub async fn app_set_routing_mode(
    app: AppHandle,
    engine: State<'_, Arc<SharedEngine>>,
    routing_mode: String,
) -> Result<FullSnapshot, String> {
    let normalized = normalize_routing_mode(&routing_mode);
    let _op = engine.connect_op_lock.lock().await;

    {
        let mut p = engine.persisted.lock().await;
        p.preferences.routing_mode = normalized.clone();
    }
    engine.persist_now().await;
    push_log(&engine.logs, format!("Routing mode set to {normalized}"));

    let running_id = {
        let rt = engine.runtime.lock().await;
        if rt.status.state == "running" {
            rt.status.running_id
        } else {
            None
        }
    };
    if let Some(id) = running_id {
        engine.connect_locked(id).await?;
    }

    let snap = engine.build_snapshot(None).await;
    let _ = app.emit("app:state-changed", &snap);
    Ok(snap)
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub async fn app_update_preferences(
    app: AppHandle,
    engine: State<'_, Arc<SharedEngine>>,
    routing_mode: Option<String>,
    multiplex_enabled: Option<bool>,
    relay_bridge_profile_id: Option<i64>,
    clear_relay_bridge: Option<bool>,
    dpi_bypass_fragment: Option<bool>,
    kill_switch_strict: Option<bool>,
    tun_mtu: Option<u16>,
    failover_mode: Option<String>,
) -> Result<FullSnapshot, String> {
    let _op = engine.connect_op_lock.lock().await;

    let ks_enabled = {
        let mut p = engine.persisted.lock().await;
        if let Some(rm) = routing_mode {
            p.preferences.routing_mode = normalize_routing_mode(&rm);
        }
        if let Some(mux) = multiplex_enabled {
            p.preferences.multiplex_enabled = mux;
        }
        if clear_relay_bridge == Some(true) {
            p.preferences.relay_bridge_profile_id = None;
        } else if let Some(bid) = relay_bridge_profile_id {
            if bid <= 0 {
                p.preferences.relay_bridge_profile_id = None;
            } else if p.profiles.iter().any(|n| n.id == bid) {
                p.preferences.relay_bridge_profile_id = Some(bid);
            }
        }
        if let Some(frag) = dpi_bypass_fragment {
            p.preferences.leak_guard.dpi_bypass_fragment = frag;
        }
        if let Some(ks) = kill_switch_strict {
            p.preferences.leak_guard.kill_switch_strict = ks;
        }
        if let Some(mtu) = tun_mtu {
            p.preferences.tun_mtu = Some(mtu.clamp(1280, 1500));
        }
        if let Some(fm) = failover_mode {
            p.preferences.failover_mode = normalize_failover_mode(&fm);
        }
        p.preferences.leak_guard.kill_switch_strict
    };
    engine.persist_now().await;

    let running_id = {
        let rt = engine.runtime.lock().await;
        if rt.status.state == "running" {
            rt.status.running_id
        } else {
            None
        }
    };

    if let Some(id) = running_id {
        engine.connect_locked(id).await?;
    } else if !ks_enabled {
        let _ = engine.apply_wfp_killswitch(false).await;
    }

    let snap = engine.build_snapshot(None).await;
    let _ = app.emit("app:state-changed", &snap);
    Ok(snap)
}

#[tauri::command]
pub async fn app_toggle_kill_switch(
    app: AppHandle,
    engine: State<'_, Arc<SharedEngine>>,
    enabled: bool,
) -> Result<FullSnapshot, String> {
    let (_, helper_running) = if enabled {
        ensure_helper_started_if_installed()
    } else {
        query_helper_status()
    };
    if enabled && !is_process_elevated() && !helper_running {
        return Err(
            "WFP Kill Switch requires SutemiHelper service or Administrator privileges.".into(),
        );
    }

    let connected = {
        let rt = engine.runtime.lock().await;
        rt.status.state == "running"
    };

    if enabled && connected {
        engine.apply_wfp_killswitch(true).await?;
    } else if !enabled {
        let _ = engine.apply_wfp_killswitch(false).await;
    }

    {
        let mut p = engine.persisted.lock().await;
        p.preferences.leak_guard.kill_switch_strict = enabled;
    }
    engine.persist_now().await;

    push_log(
        &engine.logs,
        format!(
            "WFP Kill Switch {}",
            if enabled { "enabled" } else { "disabled" }
        ),
    );

    let snap = engine.build_snapshot(None).await;
    let _ = app.emit("app:state-changed", &snap);
    Ok(snap)
}

#[tauri::command]
pub async fn app_install_helper_service(
    app: AppHandle,
    engine: State<'_, Arc<SharedEngine>>,
) -> Result<FullSnapshot, String> {
    let pre_log_mtime = helper_install_log_mtime();
    install_helper_service_with_uac()?;

    let mut fresh_error_line: Option<String> = None;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(300)).await;
        if query_helper_status().1 {
            break;
        }
        if let Some(line) = read_last_helper_install_log_line(pre_log_mtime) {
            if line.contains("ERROR:") || line.contains("FAILED:") {
                fresh_error_line = Some(line);
                break;
            }
        }
    }

    engine.probe_core_environment().await;
    let (installed, running) = query_helper_status();
    let log_detail = fresh_error_line
        .or_else(|| read_last_helper_install_log_line(pre_log_mtime))
        .or_else(|| read_last_helper_install_log_line(None));

    if running {
        push_log(
            &engine.logs,
            format!(
                "SutemiHelper service status after install: installed={installed}, running={running}"
            ),
        );
        let snap = engine
            .build_snapshot(Some(
                "SutemiHelper Windows Service installed and running — TUN & WFP ready without UAC"
                    .into(),
            ))
            .await;
        let _ = app.emit("app:state-changed", &snap);
        return Ok(snap);
    }

    let detail = log_detail.unwrap_or_else(|| {
        "no installer log written (UAC prompt may have been cancelled or blocked before launch)"
            .to_string()
    });
    let err_msg = format!(
        "SutemiHelper service failed to start (installed={installed}, running={running}): {detail}"
    );
    push_log(&engine.logs, &err_msg);
    let snap = engine.build_snapshot(Some(err_msg.clone())).await;
    let _ = app.emit("app:state-changed", &snap);
    Err(err_msg)
}
