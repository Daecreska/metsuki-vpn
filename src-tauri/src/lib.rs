pub mod ai_radar;
pub mod commands;
pub mod config_builder;
pub mod core_manager;
pub mod country;
pub mod network_doctor;
pub mod network_probe;
pub mod parser;
pub mod proxy_guard;
pub mod self_healing;
pub mod state;
pub mod subscription;
pub mod types;

use crate::config_builder::{build_singbox_config, build_xray_config, compute_standby_pool};
use crate::core_manager::{
    build_local_api_client, detect_core_version, generate_session_secret, is_port_bind_error,
    is_process_elevated, pick_free_port, push_log, spawn_core_process, validate_singbox_config,
    wait_for_core_ready, RunningCore,
};
use crate::proxy_guard::{
    disable_system_proxy, enable_system_proxy, install_console_ctrl_handler,
    recover_stale_proxy_on_startup, restore_proxy_emergency_sync,
};
use crate::state::{
    builtin_sources, load_persisted_state, save_persisted_state, write_json_atomic, SutemiPaths,
};
use crate::types::{
    CoreKind, EngineMeta, FullSnapshot, LiveStats, PersistedState, SmartSubMeta, TunnelStatus,
};
use chrono::Utc;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, RunEvent, WindowEvent};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

pub struct RuntimeState {
    pub engine: EngineMeta,
    pub status: TunnelStatus,
    pub standby_ids: Vec<i64>,
    pub system_proxy_active: bool,
    pub proxy_endpoint: String,
    pub clash_api_endpoint: String,
}

impl Default for RuntimeState {
    fn default() -> Self {
        Self {
            engine: EngineMeta {
                phase: "starting".into(),
                message: "Initializing Sutemi standalone core...".into(),
                core_kind: CoreKind::SingBox,
                core_version: String::new(),
                singbox_available: false,
                xray_available: false,
                wintun_available: false,
                core_path: String::new(),
                is_preview: false,
                is_admin: is_process_elevated(),
            },
            status: TunnelStatus {
                state: "stopped".into(),
                running_id: None,
                version: "Sutemi 2.0".into(),
                tun_active: false,
                tun_conflict: None,
                degraded: None,
                failover_count: 0,
                last_failover_reason: None,
                connected_since: None,
            },
            standby_ids: Vec::new(),
            system_proxy_active: false,
            proxy_endpoint: "127.0.0.1:0".into(),
            clash_api_endpoint: String::new(),
        }
    }
}

pub struct SharedEngine {
    pub paths: SutemiPaths,
    pub persisted: Mutex<PersistedState>,
    pub runtime: Mutex<RuntimeState>,
    pub core: Mutex<Option<RunningCore>>,
    pub live_stats: Mutex<LiveStats>,
    pub scan_cancel: Mutex<Option<CancellationToken>>,
    pub ai_check_cancel: Mutex<Option<CancellationToken>>,
    pub ai_check_generation: AtomicU64,
    pub logs: Arc<StdMutex<VecDeque<String>>>,
}

impl SharedEngine {
    pub fn new(paths: SutemiPaths) -> Self {
        let persisted = load_persisted_state(&paths);
        let logs = Arc::new(StdMutex::new(VecDeque::with_capacity(400)));
        push_log(&logs, "Sutemi 2.0 standalone engine initialized");
        Self {
            paths,
            persisted: Mutex::new(persisted),
            runtime: Mutex::new(RuntimeState::default()),
            core: Mutex::new(None),
            live_stats: Mutex::new(LiveStats::default()),
            scan_cancel: Mutex::new(None),
            ai_check_cancel: Mutex::new(None),
            ai_check_generation: AtomicU64::new(0),
            logs,
        }
    }

    pub async fn cancel_active_ai_check(&self) {
        self.ai_check_generation.fetch_add(1, Ordering::SeqCst);
        let mut slot = self.ai_check_cancel.lock().await;
        if let Some(tok) = slot.take() {
            tok.cancel();
        }
    }

    pub async fn probe_core_environment(&self) {
        let preferred_kind = {
            let p = self.persisted.lock().await;
            p.preferences.core_kind
        };

        let singbox_bin = self.paths.resolve_core_binary(CoreKind::SingBox);
        let xray_bin = self.paths.resolve_core_binary(CoreKind::Xray);
        let wintun_ok = self.paths.has_wintun();

        let (active_kind, active_bin) = match preferred_kind {
            CoreKind::Xray if xray_bin.is_some() => (CoreKind::Xray, xray_bin.clone()),
            _ if singbox_bin.is_some() => (CoreKind::SingBox, singbox_bin.clone()),
            _ if xray_bin.is_some() => (CoreKind::Xray, xray_bin.clone()),
            _ => (preferred_kind, None),
        };

        let (phase, message, core_version, core_path) = if let Some(bin) = active_bin {
            let ver = detect_core_version(&bin, active_kind).await;
            push_log(
                &self.logs,
                format!("Core ready: {} ({}) at {}", active_kind.as_str(), ver, bin.display()),
            );
            (
                "ready".to_string(),
                String::new(),
                ver,
                bin.display().to_string(),
            )
        } else {
            let msg = "sing-box.exe not found in runtime/core/. Run setup.ps1 to install the official core.".to_string();
            push_log(&self.logs, msg.as_str());
            ("error".to_string(), msg, String::new(), String::new())
        };

        let mut rt = self.runtime.lock().await;
        rt.engine = EngineMeta {
            phase,
            message,
            core_kind: active_kind,
            core_version: core_version.clone(),
            singbox_available: singbox_bin.is_some(),
            xray_available: xray_bin.is_some(),
            wintun_available: wintun_ok,
            core_path,
            is_preview: false,
            is_admin: is_process_elevated(),
        };
        if !core_version.is_empty() {
            rt.status.version = core_version;
        }
    }

    pub async fn persist_now(&self) {
        let snapshot = {
            let guard = self.persisted.lock().await;
            guard.clone()
        };
        if let Err(e) = save_persisted_state(&self.paths, &snapshot) {
            push_log(&self.logs, format!("Failed to persist state.json: {e}"));
        }
    }

    pub async fn build_snapshot(&self, import_summary: Option<String>) -> FullSnapshot {
        let persisted = self.persisted.lock().await.clone();
        let rt = self.runtime.lock().await;

        let mut smart_subs: HashMap<String, SmartSubMeta> = HashMap::new();
        for g in &persisted.groups {
            if !g.url.is_empty() {
                let count = persisted
                    .profiles
                    .iter()
                    .filter(|p| p.group_id == g.id)
                    .count();
                smart_subs.insert(
                    g.id.to_string(),
                    SmartSubMeta {
                        url: g.url.clone(),
                        updated_at: g.updated_at,
                        count,
                    },
                );
            }
        }

        FullSnapshot {
            engine: rt.engine.clone(),
            status: rt.status.clone(),
            mode: persisted.preferences.mode.clone(),
            system_proxy_active: rt.system_proxy_active,
            proxy_endpoint: rt.proxy_endpoint.clone(),
            clash_api_endpoint: rt.clash_api_endpoint.clone(),
            preferences: persisted.preferences.clone(),
            groups: persisted.groups,
            profiles: persisted.profiles,
            builtin_sources: builtin_sources(),
            smart_subs,
            selected_profile_id: persisted.selected_profile_id,
            import_summary,
        }
    }

    pub async fn disconnect_inner(&self) -> Result<(), String> {
        self.cancel_active_ai_check().await;
        {
            let mut core_guard = self.core.lock().await;
            if let Some(mut running) = core_guard.take() {
                let up = running.uptime_secs();
                running.stop().await;
                push_log(
                    &self.logs,
                    format!("Stopped {} core (uptime {}s)", running.kind.as_str(), up),
                );
            }
        }

        if let Err(e) = disable_system_proxy(&self.paths.proxy_backup_file) {
            push_log(&self.logs, format!("System proxy restore warning: {e}"));
        }

        {
            let mut rt = self.runtime.lock().await;
            rt.status.state = "stopped".into();
            rt.status.running_id = None;
            rt.status.tun_active = false;
            rt.status.tun_conflict = None;
            rt.status.degraded = None;
            rt.status.connected_since = None;
            rt.standby_ids.clear();
            rt.system_proxy_active = false;
            rt.proxy_endpoint = "127.0.0.1:0".into();
            rt.clash_api_endpoint.clear();
        }

        {
            let mut live = self.live_stats.lock().await;
            *live = LiveStats::default();
        }

        Ok(())
    }

    pub async fn connect_inner(&self, profile_id: i64) -> Result<(), String> {
        let (profiles, prefs) = {
            let p = self.persisted.lock().await;
            (p.profiles.clone(), p.preferences.clone())
        };

        let target = profiles
            .iter()
            .find(|p| p.id == profile_id)
            .cloned()
            .ok_or_else(|| format!("Server profile #{profile_id} not found"))?;

        let want_tun = prefs.mode.eq_ignore_ascii_case("tun");
        if want_tun && !is_process_elevated() {
            return Err(
                "TUN_REQUIRES_ADMIN: Administrator privileges are required for TUN Mode. Elevate Sutemi or switch to System Proxy."
                    .into(),
            );
        }
        if want_tun && !self.paths.has_wintun() {
            return Err(
                "TUN Mode requires wintun.dll in runtime/core/. Run setup.ps1."
                    .into(),
            );
        }

        let core_kind = if want_tun {
            CoreKind::SingBox
        } else {
            prefs.core_kind
        };

        let bin_path = self
            .paths
            .resolve_core_binary(core_kind)
            .or_else(|| self.paths.resolve_core_binary(CoreKind::SingBox))
            .ok_or_else(|| {
                "Core binary (sing-box.exe) not found in runtime/core/. Run setup.ps1.".to_string()
            })?;

        let actual_kind = if bin_path
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.to_ascii_lowercase().contains("xray"))
            .unwrap_or(false)
        {
            CoreKind::Xray
        } else {
            CoreKind::SingBox
        };

        // Stop any existing tunnel cleanly before starting the new one
        self.disconnect_inner().await?;

        let mut mixed_port = pick_free_port()?;
        let mut clash_port = pick_free_port()?;
        let clash_secret = generate_session_secret();

        let mut active_pool: Vec<crate::types::ServerProfile> = profiles.clone();
        let (mut config_json, mut standby_ids) = match actual_kind {
            CoreKind::SingBox => build_singbox_config(
                &active_pool,
                profile_id,
                &prefs,
                mixed_port,
                clash_port,
                &clash_secret,
                want_tun,
            )?,
            CoreKind::Xray => {
                let cfg = build_xray_config(&target, &prefs, mixed_port)?;
                let (standby, _) = compute_standby_pool(&active_pool, profile_id);
                (cfg, standby)
            }
        };

        if actual_kind == CoreKind::SingBox {
            write_json_atomic(&self.paths.runtime_config_file, &config_json)?;
            if let Err(first_err) =
                validate_singbox_config(&bin_path, &self.paths.runtime_config_file).await
            {
                if !standby_ids.is_empty() {
                    push_log(
                        &self.logs,
                        format!(
                            "Standby pool config check failed ({first_err}); filtering invalid standby nodes..."
                        ),
                    );
                    let mut valid_pool: Vec<crate::types::ServerProfile> =
                        vec![target.clone()];
                    for sid in &standby_ids {
                        if let Some(cand) = profiles.iter().find(|p| p.id == *sid) {
                            let test_slice = [target.clone(), cand.clone()];
                            if let Ok((test_cfg, _)) = build_singbox_config(
                                &test_slice,
                                profile_id,
                                &prefs,
                                mixed_port,
                                clash_port,
                                &clash_secret,
                                want_tun,
                            ) {
                                if write_json_atomic(&self.paths.runtime_config_file, &test_cfg)
                                    .is_ok()
                                    && validate_singbox_config(
                                        &bin_path,
                                        &self.paths.runtime_config_file,
                                    )
                                    .await
                                    .is_ok()
                                {
                                    valid_pool.push(cand.clone());
                                }
                            }
                        }
                    }

                    // Keep only validated pool nodes (and exclude unvalidated others from pool)
                    let valid_ids: HashSet<i64> = valid_pool.iter().map(|p| p.id).collect();
                    active_pool.retain(|p| valid_ids.contains(&p.id));
                    let (rebuilt_cfg, rebuilt_standby) = build_singbox_config(
                        &active_pool,
                        profile_id,
                        &prefs,
                        mixed_port,
                        clash_port,
                        &clash_secret,
                        want_tun,
                    )?;
                    write_json_atomic(&self.paths.runtime_config_file, &rebuilt_cfg)?;
                    if let Err(single_err) =
                        validate_singbox_config(&bin_path, &self.paths.runtime_config_file).await
                    {
                        return Err(format!(
                            "Selected server '{}' has an invalid sing-box config: {single_err}",
                            target.name
                        ));
                    }
                    config_json = rebuilt_cfg;
                    standby_ids = rebuilt_standby;
                } else {
                    return Err(format!(
                        "Selected server '{}' has an invalid sing-box config: {first_err}",
                        target.name
                    ));
                }
            }
        }

        let client = build_local_api_client();
        let mut running = {
            let mut attempt = 0u8;
            loop {
                attempt += 1;
                push_log(
                    &self.logs,
                    format!(
                        "Starting {} for '{}' ({}:{}) mode={} mixed=127.0.0.1:{} clash=127.0.0.1:{}",
                        actual_kind.as_str(),
                        target.name,
                        target.address,
                        target.port,
                        if want_tun { "tun" } else { "proxy" },
                        mixed_port,
                        clash_port
                    ),
                );

                let start_res = spawn_core_process(
                    actual_kind,
                    &bin_path,
                    &self.paths.runtime_config_file,
                    &config_json,
                    mixed_port,
                    clash_port,
                    clash_secret.clone(),
                    Arc::clone(&self.logs),
                );

                let mut proc = match start_res {
                    Ok(c) => c,
                    Err(e) => return Err(e),
                };

                match wait_for_core_ready(&mut proc, &client, &self.logs, 7000).await {
                    Ok(()) => break proc,
                    Err(e) => {
                        proc.stop().await;
                        if attempt == 1 && is_port_bind_error(&e) {
                            mixed_port = pick_free_port()?;
                            clash_port = pick_free_port()?;
                            config_json = match actual_kind {
                                CoreKind::SingBox => {
                                    build_singbox_config(
                                        &active_pool,
                                        profile_id,
                                        &prefs,
                                        mixed_port,
                                        clash_port,
                                        &clash_secret,
                                        want_tun,
                                    )?
                                    .0
                                }
                                CoreKind::Xray => build_xray_config(&target, &prefs, mixed_port)?,
                            };
                            push_log(
                                &self.logs,
                                format!("Port bind conflict detected; retrying on {mixed_port}/{clash_port}"),
                            );
                            continue;
                        }
                        if want_tun {
                            return Err(format!(
                                "TUN mode failed to start (Administrator privileges and wintun.dll required): {e}"
                            ));
                        }
                        return Err(e);
                    }
                }
            }
        };

        let endpoint = running.proxy_endpoint();
        let clash_ep = if actual_kind == CoreKind::SingBox {
            format!("127.0.0.1:{clash_port}")
        } else {
            String::new()
        };

        let mut sys_proxy_active = false;
        if !want_tun {
            if let Err(e) = enable_system_proxy(&self.paths.proxy_backup_file, &endpoint) {
                running.stop().await;
                return Err(format!("Failed to enable Windows System Proxy: {e}"));
            }
            sys_proxy_active = true;
        }

        {
            let mut core_guard = self.core.lock().await;
            *core_guard = Some(running);
        }

        {
            let mut p = self.persisted.lock().await;
            p.selected_profile_id = Some(profile_id);
        }
        self.persist_now().await;

        {
            let mut rt = self.runtime.lock().await;
            rt.status.state = "running".into();
            rt.status.running_id = Some(profile_id);
            rt.status.tun_active = want_tun;
            rt.status.tun_conflict = None;
            rt.status.degraded = None;
            rt.status.connected_since = Some(Utc::now().timestamp_millis());
            rt.standby_ids = standby_ids;
            rt.system_proxy_active = sys_proxy_active;
            rt.proxy_endpoint = endpoint;
            rt.clash_api_endpoint = clash_ep;
        }

        Ok(())
    }
}

fn setup_tray(app: &AppHandle, engine: Arc<SharedEngine>) -> tauri::Result<()> {
    let show_item = MenuItem::with_id(app, "tray-show", "Open Sutemi", true, None::<&str>)?;
    let disc_item = MenuItem::with_id(app, "tray-disconnect", "Disconnect", true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, "tray-quit", "Exit Sutemi", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show_item, &disc_item, &quit_item])?;

    let mut builder = TrayIconBuilder::with_id("sutemi-tray")
        .tooltip("Sutemi — Private Network")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(move |app_handle, event| match event.id.as_ref() {
            "tray-show" => {
                if let Some(win) = app_handle.get_webview_window("main") {
                    let _ = win.show();
                    let _ = win.unminimize();
                    let _ = win.set_focus();
                }
            }
            "tray-disconnect" => {
                let eng = Arc::clone(&engine);
                let handle = app_handle.clone();
                tauri::async_runtime::spawn(async move {
                    let _ = eng.disconnect_inner().await;
                    let snap = eng.build_snapshot(None).await;
                    let _ = handle.emit("app:state-changed", &snap);
                });
            }
            "tray-quit" => {
                restore_proxy_emergency_sync();
                app_handle.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                let app_handle = tray.app_handle();
                if let Some(win) = app_handle.get_webview_window("main") {
                    let _ = win.show();
                    let _ = win.unminimize();
                    let _ = win.set_focus();
                }
            }
        });

    if let Some(icon) = app.default_window_icon().cloned() {
        builder = builder.icon(icon);
    }

    let _ = builder.build(app)?;
    Ok(())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // Deadman Switch CLI recovery path (invoked by Windows RunOnce after crash/power-loss)
    if std::env::args().any(|a| a == "--recover-proxy") {
        let paths = SutemiPaths::resolve(None);
        let _ = recover_stale_proxy_on_startup(&paths.proxy_backup_file);
        return;
    }

    let enable_tun_arg = std::env::args().any(|a| a == "--enable-tun");
    if enable_tun_arg {
        // Give unelevated parent process a brief window to exit cleanly and release single-instance lock
        std::thread::sleep(std::time::Duration::from_millis(700));
    }

    // Install panic hook & Windows console control handler for Proxy Deadman Switch
    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        restore_proxy_emergency_sync();
        let crash_dir = crate::state::resolve_local_data_dir().join("Sutemi");
        let _ = std::fs::create_dir_all(&crash_dir);
        let crash_file = crash_dir.join("crash.log");
        let ts = Utc::now().to_rfc3339();
        let _ = std::fs::write(&crash_file, format!("[{ts}] Sutemi panic: {info}\n"));
        prev_hook(info);
    }));
    install_console_ctrl_handler();

    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.show();
                let _ = win.unminimize();
                let _ = win.set_focus();
            }
        }))
        .setup(move |app| {
            let resource_dir = app.path().resource_dir().ok();
            let paths = SutemiPaths::resolve(resource_dir);

            // Heal any stale system proxy left behind by an unclean crash
            let recovered = recover_stale_proxy_on_startup(&paths.proxy_backup_file);
            let engine = Arc::new(SharedEngine::new(paths));
            if recovered {
                push_log(
                    &engine.logs,
                    "Proxy Deadman Switch recovered stale Windows proxy settings from previous session",
                );
            }

            app.manage(Arc::clone(&engine));

            let _ = setup_tray(app.handle(), Arc::clone(&engine));

            let handle_init = app.handle().clone();
            let eng_init = Arc::clone(&engine);
            tauri::async_runtime::spawn(async move {
                if enable_tun_arg && is_process_elevated() && eng_init.paths.has_wintun() {
                    {
                        let mut p = eng_init.persisted.lock().await;
                        p.preferences.mode = "tun".into();
                    }
                    eng_init.persist_now().await;
                }
                eng_init.probe_core_environment().await;
                let snap = eng_init.build_snapshot(None).await;
                let _ = handle_init.emit("app:state-changed", &snap);
            });

            self_healing::spawn_background_monitors(app.handle().clone(), Arc::clone(&engine));
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                // Keep Sutemi lightweight in system tray when user closes the main window while connected
                if let Some(engine) = window.try_state::<Arc<SharedEngine>>() {
                    let is_running = engine
                        .runtime
                        .try_lock()
                        .map(|rt| rt.status.state == "running")
                        .unwrap_or(false);
                    if is_running {
                        api.prevent_close();
                        let _ = window.hide();
                    }
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::app_get_state,
            commands::app_refresh,
            commands::app_live,
            commands::app_connect,
            commands::app_connect_fastest,
            commands::app_disconnect,
            commands::app_set_mode,
            commands::app_set_core,
            commands::app_update_leak_guard,
            commands::app_import,
            commands::app_read_clipboard,
            commands::app_add_builtin,
            commands::app_test_latency,
            commands::app_test_speed_ip,
            commands::app_cancel_latency,
            commands::app_check_ai,
            commands::app_measure_speed,
            commands::app_delete_profiles,
            commands::app_delete_group,
            commands::app_get_logs,
            commands::app_restart_engine,
            commands::app_relaunch_elevated,
            commands::app_run_network_doctor,
            commands::app_apply_doctor_profile,
        ]);

    let app = builder
        .build(tauri::generate_context!())
        .expect("error while building Sutemi Tauri application");

    app.run(|app_handle, event| match event {
        RunEvent::ExitRequested { .. } | RunEvent::Exit => {
            if let Some(engine) = app_handle.try_state::<Arc<SharedEngine>>() {
                let eng = Arc::clone(engine.inner());
                tauri::async_runtime::block_on(async move {
                    let _ = eng.disconnect_inner().await;
                });
            }
            restore_proxy_emergency_sync();
        }
        _ => {}
    });
}
