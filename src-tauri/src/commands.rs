use crate::checker::{check_ai_and_ip_internal, measure_tunnel_speed_internal};
use crate::engine::{
    cancel_active_latency_scan, delete_profiles_chunked, get_live_stats_inner, get_logs_inner,
    handle_connect_inner, handle_disconnect_inner, handle_set_mode_inner, refresh_snapshot_inner,
    run_ctl, start_engine, stop_engine_gracefully, AppEngineState,
};
use crate::scanner::{
    handle_add_builtin_inner, handle_import_inner, run_latency_test_inner,
    run_speed_and_ip_test_inner,
};
use crate::storage::update_ui_state;
use crate::types::{
    is_connected_state, parse_group_id, parse_positive_id, parse_scan_payload, AiCheckResult,
    FullSnapshot, ImportResponse, LiveStats, MeasureSpeedResult,
};
use serde_json::Value;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tauri::{AppHandle, State};
use tauri_plugin_clipboard_manager::ClipboardExt;

#[tauri::command]
pub async fn app_get_state(state: State<'_, Arc<AppEngineState>>) -> Result<FullSnapshot, String> {
    Ok(state.get_full_snapshot())
}

#[tauri::command]
pub async fn app_refresh(state: State<'_, Arc<AppEngineState>>) -> Result<FullSnapshot, String> {
    let _lock = state.mutation_lock.lock().await;
    Ok(refresh_snapshot_inner(&state, None).await)
}

#[tauri::command]
pub async fn app_live(state: State<'_, Arc<AppEngineState>>) -> Result<LiveStats, String> {
    Ok(get_live_stats_inner(&state).await)
}

#[tauri::command]
pub async fn app_connect(
    state: State<'_, Arc<AppEngineState>>,
    profile_id: Option<Value>,
) -> Result<FullSnapshot, String> {
    if let Some(ref val) = profile_id {
        if !val.is_null() && val.as_str() != Some("last") {
            parse_positive_id(val, "profile ID")?;
        }
    }
    let _lock = state.mutation_lock.lock().await;
    handle_connect_inner(&state, profile_id.as_ref()).await
}

#[tauri::command]
pub async fn app_disconnect(state: State<'_, Arc<AppEngineState>>) -> Result<FullSnapshot, String> {
    let _lock = state.mutation_lock.lock().await;
    handle_disconnect_inner(&state).await
}

#[tauri::command]
pub async fn app_set_mode(
    state: State<'_, Arc<AppEngineState>>,
    mode: String,
) -> Result<FullSnapshot, String> {
    if mode != "proxy" && mode != "tun" {
        return Err("Invalid connection mode".to_string());
    }
    let _lock = state.mutation_lock.lock().await;
    handle_set_mode_inner(&state, &mode).await
}

#[tauri::command]
pub async fn app_import(
    state: State<'_, Arc<AppEngineState>>,
    text: Value,
    group_id: Option<Value>,
    smart_filter: Option<bool>,
    strict_tls: Option<bool>,
) -> Result<ImportResponse, String> {
    let text_str = text
        .as_str()
        .ok_or_else(|| "Import payload must be text".to_string())?;
    let _lock = state.mutation_lock.lock().await;
    handle_import_inner(
        &state,
        text_str,
        group_id.as_ref(),
        smart_filter.unwrap_or(true),
        strict_tls.unwrap_or(false),
    )
    .await
}

#[tauri::command]
pub async fn app_read_clipboard(app: AppHandle) -> Result<String, String> {
    app.clipboard()
        .read_text()
        .map_err(|e| format!("Failed to read clipboard: {e}"))
}

#[tauri::command]
pub async fn app_add_builtin(
    state: State<'_, Arc<AppEngineState>>,
    source_id: String,
    smart_filter: Option<bool>,
    strict_tls: Option<bool>,
) -> Result<ImportResponse, String> {
    if source_id.is_empty() || source_id.len() > 64 {
        return Err("Invalid built-in source ID".to_string());
    }
    let _lock = state.mutation_lock.lock().await;
    handle_add_builtin_inner(
        &state,
        &source_id,
        smart_filter.unwrap_or(true),
        strict_tls.unwrap_or(false),
    )
    .await
}

#[tauri::command]
pub async fn app_test_latency(
    state: State<'_, Arc<AppEngineState>>,
    group_id: Option<Value>,
    profile_ids: Option<Value>,
) -> Result<FullSnapshot, String> {
    let payload = if group_id.is_none() && profile_ids.is_none() {
        None
    } else {
        Some(serde_json::json!({
            "groupId": group_id,
            "profileIds": profile_ids
        }))
    };
    let (gid, pids) = parse_scan_payload(payload)?;
    run_latency_test_inner(&state, gid, pids).await
}

#[tauri::command]
pub async fn app_test_speed_ip(
    state: State<'_, Arc<AppEngineState>>,
    group_id: Option<Value>,
    profile_ids: Option<Value>,
) -> Result<FullSnapshot, String> {
    let payload = if group_id.is_none() && profile_ids.is_none() {
        None
    } else {
        Some(serde_json::json!({
            "groupId": group_id,
            "profileIds": profile_ids
        }))
    };
    let (gid, pids) = parse_scan_payload(payload)?;
    run_speed_and_ip_test_inner(&state, gid, pids).await
}

#[tauri::command]
pub async fn app_cancel_latency(state: State<'_, Arc<AppEngineState>>) -> Result<bool, String> {
    cancel_active_latency_scan(&state, false).await;
    Ok(true)
}

#[tauri::command]
pub async fn app_check_ai(
    state: State<'_, Arc<AppEngineState>>,
    with_speed: Option<bool>,
) -> Result<AiCheckResult, String> {
    check_ai_and_ip_internal(&state, with_speed.unwrap_or(false)).await
}

#[tauri::command]
pub async fn app_measure_speed(
    state: State<'_, Arc<AppEngineState>>,
) -> Result<MeasureSpeedResult, String> {
    measure_tunnel_speed_internal(&state, None).await
}

#[tauri::command]
pub async fn app_delete_profiles(
    state: State<'_, Arc<AppEngineState>>,
    ids: Value,
) -> Result<FullSnapshot, String> {
    let arr = ids
        .as_array()
        .ok_or_else(|| "Invalid profiles list".to_string())?;
    if arr.is_empty() {
        return Ok(state.get_full_snapshot());
    }
    let mut valid_ids = Vec::with_capacity(arr.len());
    for item in arr {
        valid_ids.push(parse_positive_id(item, "profile ID")?);
    }
    let _lock = state.mutation_lock.lock().await;
    cancel_active_latency_scan(&state, true).await;
    delete_profiles_chunked(&state, &valid_ids).await?;
    Ok(refresh_snapshot_inner(&state, None).await)
}

#[tauri::command]
pub async fn app_delete_group(
    state: State<'_, Arc<AppEngineState>>,
    group_id: Option<Value>,
) -> Result<FullSnapshot, String> {
    let gid = parse_group_id(group_id.as_ref(), false)?
        .ok_or_else(|| "Invalid group ID".to_string())?;
    let _lock = state.mutation_lock.lock().await;
    cancel_active_latency_scan(&state, true).await;

    let need_disc = {
        let r = state.runtime.lock().unwrap();
        let run_id = r.cached_status.running_id.unwrap_or(0);
        is_connected_state(&r.cached_status.state)
            && r.cached_profiles
                .iter()
                .any(|p| p.id == run_id && p.group_id == gid)
    };
    if need_disc {
        handle_disconnect_inner(&state).await?;
    }

    if gid > 0 {
        let paths = state.get_paths();
        let _ = update_ui_state(&paths, Some(&state.logs), |st| {
            st.smart_subs.remove(&gid.to_string());
        });
        let gid_s = gid.to_string();
        if run_ctl(&state, &["group", "rm", &gid_s], "60s", 65_000, None)
            .await
            .is_ok()
        {
            return Ok(refresh_snapshot_inner(&state, None).await);
        }
    }

    let ids: Vec<i64> = {
        state
            .runtime
            .lock()
            .unwrap()
            .cached_profiles
            .iter()
            .filter(|p| p.group_id == gid)
            .map(|p| p.id)
            .collect()
    };
    if !ids.is_empty() {
        delete_profiles_chunked(&state, &ids).await?;
    }
    Ok(refresh_snapshot_inner(&state, None).await)
}

#[tauri::command]
pub async fn app_get_logs(state: State<'_, Arc<AppEngineState>>) -> Result<String, String> {
    Ok(get_logs_inner(&state).await)
}

#[tauri::command]
pub async fn app_restart_engine(
    state: State<'_, Arc<AppEngineState>>,
) -> Result<FullSnapshot, String> {
    let _lock = state.mutation_lock.lock().await;
    if state
        .engine_restarting
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Ok(state.get_full_snapshot());
    }
    stop_engine_gracefully(&state).await;
    let arc_state = state.inner().clone();
    start_engine(&arc_state).await;
    state.engine_restarting.store(false, Ordering::SeqCst);
    Ok(state.get_full_snapshot())
}
