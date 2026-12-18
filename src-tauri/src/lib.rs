pub mod ai_radar;
pub mod cdn_optimizer;
pub mod commands;
pub mod config_builder;
pub mod core_manager;
pub mod country;
pub mod helper_service;
pub mod network_doctor;
pub mod network_monitor;
pub mod network_probe;
pub mod parser;
pub mod proxy_guard;
pub mod self_healing;
pub mod state;
pub mod subscription;
pub mod types;
pub mod wfp_killswitch;

use crate::config_builder::{
    build_singbox_config_with_opts, build_xray_config_with_opts,
    build_xray_tun_bridge_singbox_config, compute_standby_pool,
};
use crate::core_manager::{
    build_local_api_client, detect_core_version, generate_session_secret, is_port_bind_error,
    is_process_elevated, pick_free_port, push_log, spawn_core_process,
    spawn_helper_managed_core, spawn_xray_tun_bridge_processes, validate_singbox_config,
    wait_for_core_ready, RunningCore,
};
use crate::helper_service::{
    ensure_helper_started_if_installed, ensure_windows_firewall_rules_sync, query_helper_status,
    resolve_protected_core_paths, run_install_helper_elevated, send_helper_command, HelperRequest,
};
use crate::network_monitor::NetworkChangeGuard;
use crate::proxy_guard::{
    disable_system_proxy, enable_system_proxy, install_console_ctrl_handler,
    recover_stale_proxy_on_startup, restore_proxy_emergency_sync, set_wake_notifier,
};
use crate::state::{
    builtin_sources, load_persisted_state, save_persisted_state, write_json_atomic, SutemiPaths,
};
use crate::types::{
    CoreCapabilities, CoreKind, EngineMeta, FullSnapshot, LiveStats, PersistedState, SmartSubMeta,
    TunnelStatus,
};
use crate::wfp_killswitch::{KillSwitchConfig, WfpKillSwitch};
use chrono::Utc;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, RunEvent, WindowEvent};
use tokio::sync::{Mutex, Notify};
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
                helper_service_installed: false,
                helper_service_running: false,
                wfp_killswitch_active: false,
                wfp_emergency_lock: false,
                xray_version: String::new(),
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
    pub recovery_cancel: Mutex<Option<CancellationToken>>,
    pub ai_check_generation: AtomicU64,
    pub is_connected: AtomicBool,
    pub connect_op_lock: Mutex<()>,
    pub logs: Arc<StdMutex<VecDeque<String>>>,
    pub wake_notify: Arc<Notify>,
    pub wfp_guard: Mutex<Option<WfpKillSwitch>>,
    pub _net_monitor: StdMutex<Option<NetworkChangeGuard>>,
}

impl SharedEngine {
    pub fn new(paths: SutemiPaths) -> Self {
        let persisted = load_persisted_state(&paths);
        let logs = Arc::new(StdMutex::new(VecDeque::with_capacity(400)));
        push_log(&logs, "Sutemi 2.0 standalone engine initialized");
        let wake_notify = Arc::new(Notify::new());
        set_wake_notifier(Arc::clone(&wake_notify));
        let net_guard = network_monitor::start_monitor(Arc::clone(&wake_notify));
        Self {
            paths,
            persisted: Mutex::new(persisted),
            runtime: Mutex::new(RuntimeState::default()),
            core: Mutex::new(None),
            live_stats: Mutex::new(LiveStats::default()),
            scan_cancel: Mutex::new(None),
            ai_check_cancel: Mutex::new(None),
            recovery_cancel: Mutex::new(None),
            ai_check_generation: AtomicU64::new(0),
            is_connected: AtomicBool::new(false),
            connect_op_lock: Mutex::new(()),
            logs,
            wake_notify,
            wfp_guard: Mutex::new(None),
            _net_monitor: StdMutex::new(net_guard),
        }
    }

    pub async fn cancel_active_ai_check(&self) {
        self.ai_check_generation.fetch_add(1, Ordering::SeqCst);
        let mut slot = self.ai_check_cancel.lock().await;
        if let Some(tok) = slot.take() {
            tok.cancel();
        }
    }

    pub async fn cancel_active_recovery(&self) {
        let mut slot = self.recovery_cancel.lock().await;
        if let Some(tok) = slot.take() {
            tok.cancel();
        }
    }

    pub async fn begin_recovery_token(&self) -> CancellationToken {
        let tok = CancellationToken::new();
        let mut slot = self.recovery_cancel.lock().await;
        if let Some(prev) = slot.replace(tok.clone()) {
            prev.cancel();
        }
        tok
    }

    pub async fn probe_core_environment(&self) {
        let preferred_kind = {
            let p = self.persisted.lock().await;
            p.preferences.core_kind
        };

        let singbox_bin = self.paths.resolve_core_binary(CoreKind::SingBox);
        let xray_bin = self.paths.resolve_core_binary(CoreKind::Xray);
        let wintun_ok = self.paths.has_wintun();

        let singbox_ver = match &singbox_bin {
            Some(bin) => detect_core_version(bin, CoreKind::SingBox).await,
            None => String::new(),
        };
        let xray_ver = match &xray_bin {
            Some(bin) => detect_core_version(bin, CoreKind::Xray).await,
            None => String::new(),
        };

        let (active_kind, active_bin, core_version) = match preferred_kind {
            CoreKind::Xray if xray_bin.is_some() => (CoreKind::Xray, xray_bin.clone(), xray_ver.clone()),
            _ if singbox_bin.is_some() => (CoreKind::SingBox, singbox_bin.clone(), singbox_ver.clone()),
            _ if xray_bin.is_some() => (CoreKind::Xray, xray_bin.clone(), xray_ver.clone()),
            _ => (preferred_kind, None, String::new()),
        };

        let (helper_installed, helper_running) = query_helper_status();
        let wfp_active = if let Some(ref guard) = *self.wfp_guard.lock().await {
            guard.verify_active()
        } else if helper_running {
            tokio::task::spawn_blocking(|| send_helper_command(HelperRequest::QueryStatus))
                .await
                .ok()
                .and_then(Result::ok)
                .map(|r| r.ok && r.wfp_active)
                .unwrap_or(false)
        } else {
            false
        };

        let (phase, message, core_path) = if let Some(bin) = active_bin {
            push_log(
                &self.logs,
                format!(
                    "Core ready: {} ({}) at {}",
                    active_kind.as_str(),
                    core_version,
                    bin.display()
                ),
            );
            ("ready".to_string(), String::new(), bin.display().to_string())
        } else {
            let msg = "sing-box.exe not found in runtime/core/. Run setup.ps1 to install the official core.".to_string();
            push_log(&self.logs, msg.as_str());
            ("error".to_string(), msg, String::new())
        };

        let is_running = {
            let rt_existing = self.runtime.lock().await;
            rt_existing.status.state == "running"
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
            helper_service_installed: helper_installed,
            helper_service_running: helper_running,
            wfp_killswitch_active: wfp_active,
            wfp_emergency_lock: wfp_active && !is_running,
            xray_version: xray_ver,
        };
        if !core_version.is_empty() {
            rt.status.version = core_version;
        }
    }

    pub async fn is_wfp_active_now(&self) -> bool {
        if let Some(ref g) = *self.wfp_guard.lock().await {
            if g.verify_active() {
                return true;
            }
        }
        let (_, helper_running) = query_helper_status();
        if helper_running {
            return tokio::task::spawn_blocking(|| send_helper_command(HelperRequest::QueryStatus))
                .await
                .ok()
                .and_then(Result::ok)
                .map(|r| r.ok && r.wfp_active)
                .unwrap_or(false);
        }
        false
    }

    pub async fn resolve_killswitch_rules(
        &self,
        prefs: &crate::types::AppPreferences,
        profiles: &[crate::types::ServerProfile],
        candidate_ids: &[i64],
    ) -> (Vec<String>, Vec<String>, Vec<String>) {
        let mut hosts_to_resolve: Vec<(String, u16, Vec<String>)> = Vec::new();
        for id in candidate_ids.iter().take(10) {
            if let Some(p) = profiles.iter().find(|n| n.id == *id) {
                let h = p.address.trim().to_string();
                let port_specs: Vec<String> = p
                    .singbox_outbound
                    .get("server_ports")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                if !h.is_empty() && (p.port > 0 || !port_specs.is_empty()) {
                    hosts_to_resolve.push((h, p.port, port_specs));
                }
            }
        }
        let mut dns_servers: Vec<String> = Vec::new();
        if prefs.leak_guard.force_doh {
            if let Ok(parsed) = url::Url::parse(&prefs.leak_guard.doh_url) {
                if let Some(host) = parsed.host_str() {
                    let clean_host = host.trim_matches(|c| c == '[' || c == ']');
                    if let Ok(ip) = clean_host.parse::<std::net::IpAddr>() {
                        dns_servers.push(ip.to_string());
                    }
                    hosts_to_resolve.push((
                        host.to_string(),
                        parsed.port_or_known_default().unwrap_or(443),
                        Vec::new(),
                    ));
                }
            }
        }

        let mut endpoints: Vec<String> = Vec::new();
        let mut port_ranges: Vec<String> = Vec::new();
        for (host, port, range_specs) in hosts_to_resolve {
            if endpoints.len() >= 24 {
                break;
            }
            let resolved_ips: Vec<std::net::IpAddr> = if let Ok(ip) = host.parse::<std::net::IpAddr>() {
                vec![ip]
            } else if let Ok(Ok(addrs)) = tokio::time::timeout(
                std::time::Duration::from_millis(600),
                tokio::net::lookup_host((host.as_str(), port.max(443))),
            )
            .await
            {
                addrs.take(3).map(|a| a.ip()).collect()
            } else {
                Vec::new()
            };
            for ip in resolved_ips {
                if port > 0 && endpoints.len() < 24 {
                    let s = std::net::SocketAddr::new(ip, port).to_string();
                    if !endpoints.contains(&s) {
                        endpoints.push(s);
                    }
                }
                for spec in &range_specs {
                    if crate::wfp_killswitch::parse_port_range_spec(spec).is_some()
                        && port_ranges.len() < 16
                    {
                        let encoded = format!("{ip}|{spec}");
                        if !port_ranges.contains(&encoded) {
                            port_ranges.push(encoded);
                        }
                    }
                }
            }
        }
        (endpoints, port_ranges, dns_servers)
    }

    pub async fn apply_wfp_killswitch_with_endpoints(
        &self,
        enabled: bool,
        expect_tun: bool,
        server_endpoints: Vec<String>,
        port_ranges: Vec<String>,
        dns_servers: Vec<String>,
    ) -> Result<bool, String> {
        let include_xray = self.paths.resolve_core_binary(CoreKind::Xray).is_some();
        let (_, helper_running) = tokio::task::spawn_blocking(ensure_helper_started_if_installed)
            .await
            .unwrap_or((false, false));

        if !enabled {
            {
                let mut g = self.wfp_guard.lock().await;
                *g = None;
            }
            if helper_running {
                let _ = tokio::task::spawn_blocking(|| {
                    send_helper_command(HelperRequest::SetKillSwitch {
                        enabled: false,
                        allow_lan: true,
                        server_endpoints: Vec::new(),
                        port_ranges: Vec::new(),
                        dns_servers: Vec::new(),
                        include_xray: false,
                    })
                })
                .await;
            }
            let mut rt = self.runtime.lock().await;
            rt.engine.wfp_killswitch_active = false;
            rt.engine.wfp_emergency_lock = false;
            return Ok(false);
        }

        if helper_running {
            let resp = tokio::task::spawn_blocking(move || {
                send_helper_command(HelperRequest::SetKillSwitch {
                    enabled: true,
                    allow_lan: true,
                    server_endpoints,
                    port_ranges,
                    dns_servers,
                    include_xray,
                })
            })
            .await
            .map_err(|e| format!("Helper IPC task failed: {e}"))??;
            if !resp.ok {
                return Err(resp
                    .error
                    .unwrap_or_else(|| "Helper failed to enable WFP Kill Switch".into()));
            }
            let mut rt = self.runtime.lock().await;
            rt.engine.wfp_killswitch_active = resp.wfp_active;
            rt.engine.wfp_emergency_lock = resp.wfp_active && rt.status.state != "running";
            return Ok(resp.wfp_active);
        }

        if !is_process_elevated() {
            return Err(
                "WFP Kill Switch requires Administrator privileges or SutemiHelper service."
                    .into(),
            );
        }

        // In System Proxy mode without helper, match the exact binary spawned from runtime/core/
        // so WFP ALE_APP_ID does not mismatch the helper copy under Program Files.
        let singbox_path = self
            .paths
            .resolve_core_binary(CoreKind::SingBox)
            .map(|p| p.display().to_string());
        let xray_path = self
            .paths
            .resolve_core_binary(CoreKind::Xray)
            .map(|p| p.display().to_string());

        let parsed_eps = crate::wfp_killswitch::parse_socket_addrs(&server_endpoints)?;
        let parsed_ranges: Vec<crate::wfp_killswitch::EndpointPortRange> = port_ranges
            .iter()
            .filter_map(|raw| {
                let (ip_part, range_part) = raw.rsplit_once('|')?;
                let ip: std::net::IpAddr = ip_part.trim().parse().ok()?;
                let (port_start, port_end) =
                    crate::wfp_killswitch::parse_port_range_spec(range_part)?;
                Some(crate::wfp_killswitch::EndpointPortRange {
                    ip,
                    port_start,
                    port_end,
                })
            })
            .collect();
        let parsed_dns: Vec<std::net::IpAddr> = dns_servers
            .iter()
            .filter_map(|s| s.trim().parse::<std::net::IpAddr>().ok())
            .collect();
        let cfg = KillSwitchConfig {
            allow_lan: true,
            singbox_path,
            xray_path,
            server_endpoints: parsed_eps,
            port_ranges: parsed_ranges,
            dns_servers: parsed_dns,
            expect_tun_interface: expect_tun,
        };
        // Activate new WFP guard BEFORE dropping previous guard -> atomic transition without fail-open gap
        let new_guard = wfp_killswitch::activate(&cfg)?;
        let verified = new_guard.verify_active();
        {
            let mut g = self.wfp_guard.lock().await;
            *g = Some(new_guard);
        }
        let mut rt = self.runtime.lock().await;
        rt.engine.wfp_killswitch_active = verified;
        rt.engine.wfp_emergency_lock = verified && rt.status.state != "running";
        Ok(verified)
    }

    pub async fn apply_wfp_killswitch(&self, enabled: bool) -> Result<bool, String> {
        if !enabled {
            return self
                .apply_wfp_killswitch_with_endpoints(
                    false,
                    false,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                )
                .await;
        }
        let (profiles, prefs) = {
            let p = self.persisted.lock().await;
            (p.profiles.clone(), p.preferences.clone())
        };
        let (running_id, standby_ids, expect_tun) = {
            let rt = self.runtime.lock().await;
            (
                rt.status.running_id,
                rt.standby_ids.clone(),
                rt.status.tun_active || prefs.mode.eq_ignore_ascii_case("tun"),
            )
        };
        let mut ids = Vec::new();
        if let Some(rid) = running_id {
            ids.push(rid);
        }
        if let Some(bid) = prefs.relay_bridge_profile_id {
            ids.push(bid);
        }
        ids.extend(standby_ids);
        let (endpoints, port_ranges, dns_servers) = self
            .resolve_killswitch_rules(&prefs, &profiles, &ids)
            .await;
        self.apply_wfp_killswitch_with_endpoints(
            true,
            expect_tun,
            endpoints,
            port_ranges,
            dns_servers,
        )
        .await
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

    async fn stop_core_internal(&self, disable_wfp: bool) -> Result<(), String> {
        self.cancel_active_ai_check().await;
        self.cancel_active_recovery().await;
        if disable_wfp {
            let _ = self.apply_wfp_killswitch(false).await;
        }
        let running_opt = {
            let mut core_guard = self.core.lock().await;
            core_guard.take()
        };
        if let Some(mut running) = running_opt {
            let up = running.uptime_secs();
            running.stop().await;
            push_log(
                &self.logs,
                format!("Stopped {} core (uptime {}s)", running.kind.as_str(), up),
            );
        }

        if let Err(e) = disable_system_proxy(&self.paths.proxy_backup_file) {
            push_log(&self.logs, format!("System proxy restore warning: {e}"));
        }

        self.is_connected.store(false, Ordering::SeqCst);
        let wfp_still_locked = if disable_wfp {
            false
        } else {
            self.is_wfp_active_now().await
        };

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
            rt.engine.wfp_killswitch_active = wfp_still_locked;
            rt.engine.wfp_emergency_lock = wfp_still_locked;
        }

        {
            let mut live = self.live_stats.lock().await;
            *live = LiveStats::default();
        }

        Ok(())
    }

    pub async fn disconnect_locked(&self) -> Result<(), String> {
        self.stop_core_internal(true).await
    }

    pub async fn disconnect_inner(&self) -> Result<(), String> {
        let _op = self.connect_op_lock.lock().await;
        self.disconnect_locked().await
    }

    pub async fn connect_locked(&self, profile_id: i64) -> Result<(), String> {
        let preserve_wfp = self.is_wfp_active_now().await;
        self.connect_preserving_wfp_locked(profile_id, preserve_wfp)
            .await
    }

    pub async fn connect_preserving_wfp_locked(
        &self,
        profile_id: i64,
        preserve_wfp: bool,
    ) -> Result<(), String> {
        let (profiles, prefs) = {
            let p = self.persisted.lock().await;
            (p.profiles.clone(), p.preferences.clone())
        };

        let target = profiles
            .iter()
            .find(|p| p.id == profile_id)
            .cloned()
            .ok_or_else(|| format!("Server profile #{profile_id} not found"))?;

        let bridge_profile = prefs
            .relay_bridge_profile_id
            .and_then(|bid| {
                if bid == profile_id {
                    None
                } else {
                    profiles.iter().find(|p| p.id == bid).cloned()
                }
            });

        let (singbox_ver, xray_ver) = {
            let rt = self.runtime.lock().await;
            (
                rt.engine.core_version.clone(),
                rt.engine.xray_version.clone(),
            )
        };
        let singbox_bin = self.paths.resolve_core_binary(CoreKind::SingBox);
        let xray_bin = self.paths.resolve_core_binary(CoreKind::Xray);

        let want_tun = prefs.mode.eq_ignore_ascii_case("tun");
        let (_, helper_running) = if want_tun || prefs.leak_guard.kill_switch_strict {
            tokio::task::spawn_blocking(ensure_helper_started_if_installed)
                .await
                .unwrap_or((false, false))
        } else {
            query_helper_status()
        };

        // When running System Proxy mode alongside SutemiHelper WFP Kill Switch,
        // spawn the core binaries directly from the protected helper directory so
        // their ALE_APP_ID matches the Helper Service's WFP allow rules.
        let (singbox_bin, xray_bin) = if !want_tun
            && helper_running
            && (preserve_wfp || prefs.leak_guard.kill_switch_strict)
        {
            let (psb, pxr) = resolve_protected_core_paths();
            (
                psb.map(std::path::PathBuf::from).or(singbox_bin),
                pxr.map(std::path::PathBuf::from).or(xray_bin),
            )
        } else {
            (singbox_bin, xray_bin)
        };

        if want_tun && !is_process_elevated() && !helper_running {
            return Err(
                "TUN_REQUIRES_ADMIN: Administrator privileges or SutemiHelper service are required for TUN Mode. Install Helper or restart as Administrator."
                    .into(),
            );
        }
        if want_tun && !self.paths.has_wintun() {
            return Err(
                "TUN Mode requires wintun.dll in runtime/core/. Run setup.ps1."
                    .into(),
            );
        }

        let sb_caps = CoreCapabilities::for_core(CoreKind::SingBox, &singbox_ver);
        let xr_caps = CoreCapabilities::for_core(CoreKind::Xray, &xray_ver);

        let target_sb_res = sb_caps.supports_profile(
            &target.protocol,
            &target.singbox_outbound,
            target.requires_xray,
            false,
        );
        let bridge_sb_res = bridge_profile
            .as_ref()
            .map(|b| {
                sb_caps.supports_profile(&b.protocol, &b.singbox_outbound, b.requires_xray, false)
            })
            .unwrap_or(Ok(()));
        let target_xr_res = xr_caps.supports_profile(
            &target.protocol,
            &target.singbox_outbound,
            target.requires_xray,
            false,
        );
        let bridge_xr_res = bridge_profile
            .as_ref()
            .map(|b| {
                xr_caps.supports_profile(&b.protocol, &b.singbox_outbound, b.requires_xray, false)
            })
            .unwrap_or(Ok(()));

        let needs_xray_for_transport =
            (target_sb_res.is_err() && target_xr_res.is_ok())
                || (bridge_sb_res.is_err() && bridge_xr_res.is_ok());
        let needs_singbox_for_protocol =
            (target_xr_res.is_err() && target_sb_res.is_ok())
                || (bridge_xr_res.is_err() && bridge_sb_res.is_ok());

        if let Err(err) = target_sb_res.as_ref().and(target_xr_res.as_ref()) {
            if target_sb_res.is_err() && target_xr_res.is_err() {
                return Err(format!(
                    "Profile '{}' is unsupported by installed cores: {err}",
                    target.name
                ));
            }
        }
        if needs_xray_for_transport && needs_singbox_for_protocol {
            return Err(
                "Relay bridge mixes protocols requiring sing-box (Hysteria2/TUIC/WireGuard) and xray (XHTTP)."
                    .into(),
            );
        }

        if needs_xray_for_transport && xray_bin.is_none() {
            return Err(
                "Selected XHTTP/SplitHTTP profile requires xray.exe in runtime/core/. Run setup.ps1 -WithXray."
                    .into(),
            );
        }

        if needs_singbox_for_protocol && singbox_bin.is_none() {
            return Err(format!(
                "Profile '{}' ({}) requires sing-box.exe in runtime/core/.",
                target.name, target.protocol
            ));
        }

        let needs_xray_for_fragment = prefs.leak_guard.dpi_bypass_fragment
            && !sb_caps.tls_fragment
            && !needs_singbox_for_protocol;

        let use_xray_engine = match (prefs.core_kind, xray_bin.is_some()) {
            (_, true) if needs_xray_for_transport => true,
            (CoreKind::Xray, _) if needs_singbox_for_protocol => {
                push_log(
                    &self.logs,
                    format!(
                        "Auto-selected sing-box core for {} profile '{}' (unsupported by Xray)",
                        target.protocol, target.name
                    ),
                );
                false
            }
            (CoreKind::Xray, true) => true,
            (_, true) if needs_xray_for_fragment => {
                push_log(
                    &self.logs,
                    "Routing through Xray core for TLS Fragmentation (sing-box < 1.12 detected)",
                );
                true
            }
            (CoreKind::Xray, false) => {
                return Err(
                    "xray.exe not found in runtime/core/. Run setup.ps1 -WithXray or switch Core to sing-box."
                        .into(),
                );
            }
            _ => {
                if needs_xray_for_fragment {
                    push_log(
                        &self.logs,
                        "xray.exe not installed; DPI TLS Fragmentation requires xray.exe on sing-box 1.11.x",
                    );
                }
                false
            }
        };

        let mut mixed_port = pick_free_port()?;
        let mut clash_port = pick_free_port()?;
        let clash_secret = generate_session_secret()?;
        let xray_bridge_cfg_path = self.paths.data_dir.join("runtime-xray-bridge.json");

        // Ensure Windows Firewall allows outbound core packets cleanly without popup prompts
        let sb_str = singbox_bin.as_ref().map(|p| p.display().to_string());
        let xr_str = xray_bin.as_ref().map(|p| p.display().to_string());
        if is_process_elevated() {
            if let Err(e) = ensure_windows_firewall_rules_sync(sb_str.as_deref(), xr_str.as_deref()) {
                push_log(&self.logs, format!("Windows Firewall warning: {e}"));
            }
        } else if helper_running {
            let include_xray = xray_bin.is_some();
            let _ = tokio::task::spawn_blocking(move || {
                send_helper_command(HelperRequest::EnsureFirewall { include_xray })
            })
            .await;
        }

        let mut active_pool: Vec<crate::types::ServerProfile> = profiles.clone();

        enum LaunchPlan {
            SingBoxOnly {
                bin: std::path::PathBuf,
                cfg: serde_json::Value,
                standby_ids: Vec<i64>,
            },
            XrayProxyOnly {
                bin: std::path::PathBuf,
                cfg: serde_json::Value,
                standby_ids: Vec<i64>,
            },
            XrayTunBridge {
                singbox_bin: std::path::PathBuf,
                singbox_cfg: serde_json::Value,
                xray_bin: std::path::PathBuf,
                xray_cfg: serde_json::Value,
                xray_socks_port: u16,
                standby_ids: Vec<i64>,
            },
        }

        let mut plan = if use_xray_engine && want_tun {
            let sb_bin = singbox_bin.clone().ok_or_else(|| {
                "TUN Bridge Mode requires sing-box.exe alongside xray.exe in runtime/core/.".to_string()
            })?;
            let xr_bin = xray_bin
                .clone()
                .ok_or_else(|| "xray.exe not found in runtime/core/.".to_string())?;
            let xray_socks_port = pick_free_port()?;
            let xray_cfg = build_xray_config_with_opts(
                &target,
                &prefs,
                mixed_port,
                Some(xray_socks_port),
                bridge_profile.as_ref(),
                &xray_ver,
            )?;
            let singbox_cfg = build_xray_tun_bridge_singbox_config(
                &target,
                bridge_profile.as_ref(),
                &prefs,
                xray_socks_port,
                mixed_port,
                clash_port,
                &clash_secret,
                &singbox_ver,
            );
            LaunchPlan::XrayTunBridge {
                singbox_bin: sb_bin,
                singbox_cfg,
                xray_bin: xr_bin,
                xray_cfg,
                xray_socks_port,
                standby_ids: Vec::new(),
            }
        } else if use_xray_engine {
            let xr_bin = xray_bin
                .clone()
                .ok_or_else(|| "xray.exe not found in runtime/core/.".to_string())?;
            let cfg = build_xray_config_with_opts(
                &target,
                &prefs,
                mixed_port,
                None,
                bridge_profile.as_ref(),
                &xray_ver,
            )?;
            let (standby, _) = compute_standby_pool(&active_pool, profile_id);
            LaunchPlan::XrayProxyOnly {
                bin: xr_bin,
                cfg,
                standby_ids: standby,
            }
        } else {
            let sb_bin = singbox_bin.clone().ok_or_else(|| {
                "Core binary (sing-box.exe) not found in runtime/core/. Run setup.ps1.".to_string()
            })?;
            let (mut config_json, mut standby_ids) = build_singbox_config_with_opts(
                &active_pool,
                profile_id,
                &prefs,
                mixed_port,
                clash_port,
                &clash_secret,
                want_tun,
                &singbox_ver,
            )?;

            // Pre-validate sing-box configuration on a temporary file BEFORE tearing down active tunnel
            let check_path = self
                .paths
                .data_dir
                .join(format!("runtime-config.check-{}.json", std::process::id()));
            write_json_atomic(&check_path, &config_json)?;
            let first_check = validate_singbox_config(&sb_bin, &check_path).await;
            if let Err(first_err) = first_check {
                if !standby_ids.is_empty() {
                    push_log(
                        &self.logs,
                        format!(
                            "Standby pool config check failed ({first_err}); filtering invalid standby nodes..."
                        ),
                    );
                    let mut valid_pool: Vec<crate::types::ServerProfile> = vec![target.clone()];
                    if let Some(ref b) = bridge_profile {
                        if b.id != target.id {
                            valid_pool.push(b.clone());
                        }
                    }
                    for sid in &standby_ids {
                        if let Some(cand) = profiles.iter().find(|p| p.id == *sid) {
                            let mut test_slice = vec![target.clone(), cand.clone()];
                            if let Some(ref b) = bridge_profile {
                                if b.id != target.id && b.id != cand.id {
                                    test_slice.push(b.clone());
                                }
                            }
                            if let Ok((test_cfg, _)) = build_singbox_config_with_opts(
                                &test_slice,
                                profile_id,
                                &prefs,
                                mixed_port,
                                clash_port,
                                &clash_secret,
                                want_tun,
                                &singbox_ver,
                            ) {
                                if write_json_atomic(&check_path, &test_cfg).is_ok()
                                    && validate_singbox_config(&sb_bin, &check_path)
                                        .await
                                        .is_ok()
                                {
                                    valid_pool.push(cand.clone());
                                }
                            }
                        }
                    }

                    let valid_ids: HashSet<i64> = valid_pool.iter().map(|p| p.id).collect();
                    active_pool.retain(|p| valid_ids.contains(&p.id));
                    let (rebuilt_cfg, rebuilt_standby) = match build_singbox_config_with_opts(
                        &active_pool,
                        profile_id,
                        &prefs,
                        mixed_port,
                        clash_port,
                        &clash_secret,
                        want_tun,
                        &singbox_ver,
                    ) {
                        Ok(res) => res,
                        Err(e) => {
                            let _ = std::fs::remove_file(&check_path);
                            return Err(e);
                        }
                    };
                    if let Err(e) = write_json_atomic(&check_path, &rebuilt_cfg) {
                        let _ = std::fs::remove_file(&check_path);
                        return Err(e);
                    }
                    if let Err(single_err) = validate_singbox_config(&sb_bin, &check_path).await {
                        let _ = std::fs::remove_file(&check_path);
                        return Err(format!(
                            "Selected server '{}' has an invalid sing-box config: {single_err}",
                            target.name
                        ));
                    }
                    config_json = rebuilt_cfg;
                    standby_ids = rebuilt_standby;
                } else {
                    let _ = std::fs::remove_file(&check_path);
                    return Err(format!(
                        "Selected server '{}' has an invalid sing-box config: {first_err}",
                        target.name
                    ));
                }
            }
            let _ = std::fs::remove_file(&check_path);

            LaunchPlan::SingBoxOnly {
                bin: sb_bin,
                cfg: config_json,
                standby_ids,
            }
        };

        // Pre-validate TUN bridge sing-box config before stopping current tunnel
        if let LaunchPlan::XrayTunBridge {
            ref singbox_bin,
            ref singbox_cfg,
            ..
        } = plan
        {
            let check_path = self
                .paths
                .data_dir
                .join(format!("runtime-bridge.check-{}.json", std::process::id()));
            write_json_atomic(&check_path, singbox_cfg)?;
            let check_res = validate_singbox_config(singbox_bin, &check_path).await;
            let _ = std::fs::remove_file(&check_path);
            if let Err(e) = check_res {
                return Err(format!("Xray-TUN bridge config error: {e}"));
            }
        }

        // Resolve VPN endpoints BEFORE swapping tunnel if Kill Switch is active/enabled
        let mut ks_candidate_ids = vec![profile_id];
        if let Some(ref b) = bridge_profile {
            ks_candidate_ids.push(b.id);
        }
        match &plan {
            LaunchPlan::SingBoxOnly { standby_ids, .. }
            | LaunchPlan::XrayProxyOnly { standby_ids, .. }
            | LaunchPlan::XrayTunBridge { standby_ids, .. } => {
                ks_candidate_ids.extend(standby_ids.iter().copied());
            }
        }
        let (ks_endpoints, ks_port_ranges, ks_dns_servers) =
            if preserve_wfp || prefs.leak_guard.kill_switch_strict {
                self.resolve_killswitch_rules(&prefs, &profiles, &ks_candidate_ids)
                    .await
            } else {
                (Vec::new(), Vec::new(), Vec::new())
            };

        // Pre-authorize new endpoints in WFP BEFORE stopping previous core when preserve_wfp is true
        if preserve_wfp {
            let _ = self
                .apply_wfp_killswitch_with_endpoints(
                    true,
                    want_tun,
                    ks_endpoints.clone(),
                    ks_port_ranges.clone(),
                    ks_dns_servers.clone(),
                )
                .await;
        }

        // Stop any existing tunnel cleanly now that the new config is verified (keeping WFP locked if preserve_wfp)
        self.stop_core_internal(!preserve_wfp).await?;

        let client = build_local_api_client();
        let use_helper_for_tun = want_tun && helper_running && !is_process_elevated();

        let (mut running, final_standby_ids, report_kind) = {
            let mut attempt = 0u8;
            loop {
                attempt += 1;
                let res = match &plan {
                    LaunchPlan::SingBoxOnly { bin, cfg, standby_ids } => {
                        push_log(
                            &self.logs,
                            format!(
                                "Starting sing-box{} for '{}' ({}:{}) mode={} mixed=127.0.0.1:{} clash=127.0.0.1:{}",
                                if use_helper_for_tun { " [Helper]" } else { "" },
                                target.name,
                                target.address,
                                target.port,
                                if want_tun { "tun" } else { "proxy" },
                                mixed_port,
                                clash_port
                            ),
                        );
                        let proc_res = if use_helper_for_tun {
                            spawn_helper_managed_core(
                                CoreKind::SingBox,
                                &self.paths.runtime_config_file,
                                cfg,
                                false,
                                None,
                                None,
                                mixed_port,
                                clash_port,
                                clash_secret.clone(),
                            )
                        } else {
                            spawn_core_process(
                                CoreKind::SingBox,
                                bin,
                                &self.paths.runtime_config_file,
                                cfg,
                                mixed_port,
                                clash_port,
                                clash_secret.clone(),
                                Arc::clone(&self.logs),
                            )
                        };
                        (proc_res, standby_ids.clone(), CoreKind::SingBox)
                    }
                    LaunchPlan::XrayProxyOnly { bin, cfg, standby_ids } => {
                        push_log(
                            &self.logs,
                            format!(
                                "Starting xray for '{}' ({}:{}) mode=proxy mixed=127.0.0.1:{}",
                                target.name, target.address, target.port, mixed_port
                            ),
                        );
                        let proc_res = spawn_core_process(
                            CoreKind::Xray,
                            bin,
                            &self.paths.runtime_config_file,
                            cfg,
                            mixed_port,
                            0,
                            String::new(),
                            Arc::clone(&self.logs),
                        );
                        (proc_res, standby_ids.clone(), CoreKind::Xray)
                    }
                    LaunchPlan::XrayTunBridge {
                        singbox_bin,
                        singbox_cfg,
                        xray_bin,
                        xray_cfg,
                        xray_socks_port,
                        standby_ids,
                    } => {
                        push_log(
                            &self.logs,
                            format!(
                                "Starting Xray+TUN bridge{} for '{}' ({}:{}) socks=127.0.0.1:{} mixed=127.0.0.1:{} clash=127.0.0.1:{}",
                                if use_helper_for_tun { " [Helper]" } else { "" },
                                target.name,
                                target.address,
                                target.port,
                                xray_socks_port,
                                mixed_port,
                                clash_port
                            ),
                        );
                        let proc_res = if use_helper_for_tun {
                            spawn_helper_managed_core(
                                CoreKind::SingBox,
                                &self.paths.runtime_config_file,
                                singbox_cfg,
                                true,
                                Some(&xray_bridge_cfg_path),
                                Some(xray_cfg),
                                mixed_port,
                                clash_port,
                                clash_secret.clone(),
                            )
                        } else {
                            spawn_xray_tun_bridge_processes(
                                singbox_bin,
                                &self.paths.runtime_config_file,
                                singbox_cfg,
                                xray_bin,
                                &xray_bridge_cfg_path,
                                xray_cfg,
                                mixed_port,
                                clash_port,
                                clash_secret.clone(),
                                Arc::clone(&self.logs),
                            )
                        };
                        (proc_res, standby_ids.clone(), CoreKind::SingBox)
                    }
                };

                let mut proc = match res.0 {
                    Ok(p) => p,
                    Err(e) => {
                        if preserve_wfp && self.is_wfp_active_now().await {
                            let mut rt = self.runtime.lock().await;
                            rt.engine.wfp_killswitch_active = true;
                            rt.engine.wfp_emergency_lock = true;
                            rt.status.degraded = Some(
                                "WFP emergency lock active after core start error — non-tunnel traffic stays blocked until reconnect or Disconnect"
                                    .to_string(),
                            );
                        }
                        return Err(e);
                    }
                };
                match wait_for_core_ready(&mut proc, &client, &self.logs, 7000).await {
                    Ok(()) => break (proc, res.1, res.2),
                    Err(e) => {
                        proc.stop().await;
                        if attempt == 1 && is_port_bind_error(&e) {
                            mixed_port = pick_free_port()?;
                            clash_port = pick_free_port()?;
                            match &mut plan {
                                LaunchPlan::SingBoxOnly { cfg, .. } => {
                                    *cfg = build_singbox_config_with_opts(
                                        &active_pool,
                                        profile_id,
                                        &prefs,
                                        mixed_port,
                                        clash_port,
                                        &clash_secret,
                                        want_tun,
                                        &singbox_ver,
                                    )?
                                    .0;
                                }
                                LaunchPlan::XrayProxyOnly { cfg, .. } => {
                                    *cfg = build_xray_config_with_opts(
                                        &target,
                                        &prefs,
                                        mixed_port,
                                        None,
                                        bridge_profile.as_ref(),
                                        &xray_ver,
                                    )?;
                                }
                                LaunchPlan::XrayTunBridge {
                                    singbox_cfg,
                                    xray_cfg,
                                    xray_socks_port,
                                    ..
                                } => {
                                    *xray_socks_port = pick_free_port()?;
                                    *xray_cfg = build_xray_config_with_opts(
                                        &target,
                                        &prefs,
                                        mixed_port,
                                        Some(*xray_socks_port),
                                        bridge_profile.as_ref(),
                                        &xray_ver,
                                    )?;
                                    *singbox_cfg = build_xray_tun_bridge_singbox_config(
                                        &target,
                                        bridge_profile.as_ref(),
                                        &prefs,
                                        *xray_socks_port,
                                        mixed_port,
                                        clash_port,
                                        &clash_secret,
                                        &singbox_ver,
                                    );
                                }
                            }
                            push_log(
                                &self.logs,
                                format!("Port bind conflict detected; retrying on {mixed_port}/{clash_port}"),
                            );
                            continue;
                        }
                        if preserve_wfp && self.is_wfp_active_now().await {
                            let mut rt = self.runtime.lock().await;
                            rt.engine.wfp_killswitch_active = true;
                            rt.engine.wfp_emergency_lock = true;
                            rt.status.degraded = Some(
                                "WFP emergency lock active after connection error — non-tunnel traffic stays blocked until reconnect or Disconnect"
                                    .to_string(),
                            );
                        }
                        if want_tun {
                            return Err(format!(
                                "TUN mode failed to start (Administrator privileges or SutemiHelper + wintun.dll required): {e}"
                            ));
                        }
                        return Err(e);
                    }
                }
            }
        };

        let endpoint = running.proxy_endpoint();
        let clash_ep = if report_kind == CoreKind::SingBox {
            format!("127.0.0.1:{clash_port}")
        } else {
            String::new()
        };

        let mut sys_proxy_active = false;
        if !want_tun {
            let sys_proxy_target = if report_kind == CoreKind::Xray {
                format!("http={endpoint};https={endpoint}")
            } else {
                endpoint.clone()
            };
            if let Err(e) = enable_system_proxy(&self.paths.proxy_backup_file, &sys_proxy_target) {
                running.stop().await;
                restore_proxy_emergency_sync();
                self.is_connected.store(false, Ordering::SeqCst);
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
            rt.standby_ids = final_standby_ids;
            rt.system_proxy_active = sys_proxy_active;
            rt.proxy_endpoint = endpoint;
            rt.clash_api_endpoint = clash_ep;
            rt.engine.wfp_emergency_lock = false;
        }

        self.is_connected.store(true, Ordering::SeqCst);

        if prefs.leak_guard.kill_switch_strict {
            match self
                .apply_wfp_killswitch_with_endpoints(
                    true,
                    want_tun,
                    ks_endpoints,
                    ks_port_ranges,
                    ks_dns_servers,
                )
                .await
            {
                Ok(active) if active => {
                    push_log(
                        &self.logs,
                        "WFP Kill Switch engaged (sutemi-tun0 & scoped server endpoints locked)",
                    );
                }
                Ok(_) | Err(_) => {
                    let msg = "Strict WFP Kill Switch could not verify active rules; check Helper Service status".to_string();
                    push_log(&self.logs, &msg);
                    let mut rt = self.runtime.lock().await;
                    rt.status.degraded = Some(msg);
                }
            }
        }

        Ok(())
    }

    pub async fn connect_inner(&self, profile_id: i64) -> Result<(), String> {
        let _op = self.connect_op_lock.lock().await;
        self.connect_locked(profile_id).await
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

    let tray_icon = tauri::image::Image::from_bytes(include_bytes!("../icons/tray-icon.png"))
        .ok()
        .or_else(|| app.default_window_icon().cloned());
    if let Some(icon) = tray_icon {
        builder = builder.icon(icon);
    }

    let _ = builder.build(app)?;
    Ok(())
}

static STARTUP_FINISHED: AtomicBool = AtomicBool::new(false);

fn append_crash_log(line: &str) {
    let crash_dir = crate::state::resolve_local_data_dir().join("Sutemi");
    let _ = std::fs::create_dir_all(&crash_dir);
    let crash_file = crash_dir.join("crash.log");
    let ts = Utc::now().to_rfc3339();
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&crash_file)
    {
        use std::io::Write as _;
        let _ = writeln!(f, "[{ts}] {line}");
    }
}

#[cfg(all(windows, not(test)))]
fn show_startup_error_dialog(message: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};
    let title: Vec<u16> = "Sutemi — Startup Error\0".encode_utf16().collect();
    let text: Vec<u16> = format!("{message}\n\nLog: %LOCALAPPDATA%\\Sutemi\\crash.log\0")
        .encode_utf16()
        .collect();
    unsafe {
        let _ = MessageBoxW(
            std::ptr::null_mut(),
            text.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONERROR,
        );
    }
}

#[cfg(not(all(windows, not(test))))]
fn show_startup_error_dialog(_message: &str) {}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // 1. Sutemi GUI binary must never act as a Windows Service host (dedicated SutemiHelperService.exe owns SCM role)
    if std::env::args().any(|a| a == "--helper-service") {
        eprintln!("Refusing --helper-service on sutemi.exe; use SutemiHelperService.exe.");
        std::process::exit(1);
    }

    // 2. Elevated one-time Helper Service installer (`--install-helper`) installs SutemiHelperService.exe in Program Files
    if std::env::args().any(|a| a == "--install-helper") {
        std::process::exit(run_install_helper_elevated());
    }

    // 3. Deadman Switch CLI recovery path (invoked by Windows RunOnce after crash/power-loss)
    if std::env::args().any(|a| a == "--recover-proxy") {
        let paths = SutemiPaths::resolve(None);
        let _ = recover_stale_proxy_on_startup(&paths.proxy_backup_file);
        return;
    }

    let enable_tun_arg = std::env::args().any(|a| a == "--enable-tun");
    if enable_tun_arg {
        std::thread::sleep(std::time::Duration::from_millis(700));
    }

    STARTUP_FINISHED.store(false, Ordering::SeqCst);

    // Install panic hook & Windows console control handler for Proxy Deadman Switch
    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        restore_proxy_emergency_sync();
        let msg = format!("Sutemi panic: {info}");
        append_crash_log(&msg);
        if !STARTUP_FINISHED.load(Ordering::SeqCst) {
            show_startup_error_dialog(&msg);
        }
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

            let recovered = recover_stale_proxy_on_startup(&paths.proxy_backup_file);
            let engine = Arc::new(SharedEngine::new(paths));
            if recovered {
                push_log(
                    &engine.logs,
                    "Proxy Deadman Switch recovered stale Windows proxy settings from previous session",
                );
            }

            app.manage(Arc::clone(&engine));

            if let Err(e) = setup_tray(app.handle(), Arc::clone(&engine)) {
                push_log(&engine.logs, format!("Tray init warning: {e}"));
                eprintln!("[Sutemi] Tray init warning: {e}");
            }

            let handle_init = app.handle().clone();
            let eng_init = Arc::clone(&engine);
            tauri::async_runtime::spawn(async move {
                if enable_tun_arg && (is_process_elevated() || ensure_helper_started_if_installed().1) && eng_init.paths.has_wintun() {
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
                if let Some(engine) = window.try_state::<Arc<SharedEngine>>() {
                    if engine.is_connected.load(Ordering::Relaxed) {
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
            commands::app_optimize_cdn_ips,
            commands::app_rollback_cdn,
            commands::app_set_routing_mode,
            commands::app_update_preferences,
            commands::app_toggle_kill_switch,
            commands::app_install_helper_service,
        ]);

    let app = match builder.build(tauri::generate_context!()) {
        Ok(app) => app,
        Err(e) => {
            let msg = format!("Failed to initialize Sutemi application: {e}");
            append_crash_log(&msg);
            eprintln!("[Sutemi] {msg}");
            show_startup_error_dialog(&msg);
            std::process::exit(1);
        }
    };
    STARTUP_FINISHED.store(true, Ordering::SeqCst);

    app.run(|app_handle, event| match event {
        RunEvent::ExitRequested { .. } | RunEvent::Exit => {
            if let Some(engine) = app_handle.try_state::<Arc<SharedEngine>>() {
                engine.is_connected.store(false, Ordering::SeqCst);
                if let Ok(mut wfp) = engine.wfp_guard.try_lock() {
                    *wfp = None;
                }
                if let Ok(mut guard) = engine.core.try_lock() {
                    if let Some(mut c) = guard.take() {
                        if c.managed_via_helper {
                            let _ = send_helper_command(HelperRequest::StopTun);
                        }
                        if let Some(mut bridge) = c.bridge_child.take() {
                            let _ = bridge.start_kill();
                        }
                        if let Some(mut child) = c.child.take() {
                            let _ = child.start_kill();
                        }
                    }
                }
            }
            if query_helper_status().1 {
                let _ = send_helper_command(HelperRequest::SetKillSwitch {
                    enabled: false,
                    allow_lan: true,
                    server_endpoints: Vec::new(),
                    port_ranges: Vec::new(),
                    dns_servers: Vec::new(),
                    include_xray: false,
                });
            }
            restore_proxy_emergency_sync();
        }
        _ => {}
    });
}
