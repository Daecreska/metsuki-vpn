use crate::country::detect_country_from_label;
use crate::storage::{
    push_log, read_ui_state, resolve_paths, update_ui_state, AppPaths, ProfileExitEntry,
};
use crate::types::{
    builtin_sources, default_proxy_endpoint, is_connected_state, parse_positive_id, to_finite_int,
    EngineState, FullSnapshot, LatencyProgressPayload, LiveStats, NormalizedGroup,
    NormalizedProfile, NormalizedStatus, API_ADDR, MAX_PING_MS, REAL_TEST_URL, SCAN_CONCURRENCY,
    SCAN_TIMEOUT_MS,
};
use crate::win_proxy::{enable_system_proxy, restore_system_proxy_checked, restore_system_proxy_sync};
use serde_json::Value;
use std::collections::{HashMap, HashSet, VecDeque};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, Command};
use tokio::sync::{Mutex, Notify};
use tokio_util::sync::CancellationToken;

#[cfg(windows)]
mod win_job {
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use std::path::Path;
    use std::ptr::null;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, TerminateProcess, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
    };

    pub struct JobHandle(HANDLE);
    unsafe impl Send for JobHandle {}
    unsafe impl Sync for JobHandle {}

    impl Drop for JobHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    pub fn attach_kill_on_close_job(process_raw_handle: *mut c_void) -> Option<JobHandle> {
        unsafe {
            let job = CreateJobObjectW(null(), null());
            if job.is_null() || job == INVALID_HANDLE_VALUE {
                return None;
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok_set = SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const c_void,
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if ok_set == 0 {
                CloseHandle(job);
                return None;
            }
            let ok_assign = AssignProcessToJobObject(job, process_raw_handle as HANDLE);
            if ok_assign == 0 {
                CloseHandle(job);
                return None;
            }
            Some(JobHandle(job))
        }
    }

    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *const u16,
    }

    type NtQueryInfoFn = unsafe extern "system" fn(
        HANDLE,
        u32,
        *mut c_void,
        u32,
        *mut u32,
    ) -> i32;

    fn read_process_command_line(proc_handle: HANDLE) -> Option<String> {
        unsafe {
            let ntdll_name: Vec<u16> = "ntdll.dll\0".encode_utf16().collect();
            let h_ntdll = GetModuleHandleW(ntdll_name.as_ptr());
            if h_ntdll.is_null() {
                return None;
            }
            let func_ptr = GetProcAddress(h_ntdll, b"NtQueryInformationProcess\0".as_ptr());
            let nt_query: NtQueryInfoFn = match func_ptr {
                Some(p) => std::mem::transmute(p),
                None => return None,
            };
            let mut buf = vec![0u8; 8192];
            let mut ret_len: u32 = 0;
            // ProcessCommandLineInformation = 60
            let status = nt_query(
                proc_handle,
                60,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut ret_len,
            );
            if status != 0 || (ret_len as usize) < size_of::<UnicodeString>() {
                return None;
            }
            let us = &*(buf.as_ptr() as *const UnicodeString);
            if us.buffer.is_null() || us.length == 0 {
                return None;
            }
            let len_u16 = (us.length as usize) / 2;
            let slice = std::slice::from_raw_parts(us.buffer, len_u16);
            Some(String::from_utf16_lossy(slice))
        }
    }

    pub fn find_owned_orphan_pids(expected_exe: &Path, expected_data_dir: &Path) -> Vec<u32> {
        let exp_exe = expected_exe
            .canonicalize()
            .unwrap_or_else(|_| expected_exe.to_path_buf())
            .to_string_lossy()
            .trim_start_matches(r"\\?\")
            .to_ascii_lowercase();
        let exp_data = expected_data_dir
            .canonicalize()
            .unwrap_or_else(|_| expected_data_dir.to_path_buf())
            .to_string_lossy()
            .trim_start_matches(r"\\?\")
            .replace('/', "\\")
            .to_ascii_lowercase();

        let mut pids = Vec::new();
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap.is_null() || snap == INVALID_HANDLE_VALUE {
                return pids;
            }
            let mut entry: PROCESSENTRY32W = zeroed();
            entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    let end = entry
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExeFile.len());
                    let exe_name = String::from_utf16_lossy(&entry.szExeFile[..end]);
                    if exe_name.eq_ignore_ascii_case("Throne.exe") {
                        let pid = entry.th32ProcessID;
                        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                        if !h.is_null() {
                            let mut path_buf = vec![0u16; 1024];
                            let mut size = path_buf.len() as u32;
                            if QueryFullProcessImageNameW(
                                h,
                                PROCESS_NAME_WIN32,
                                path_buf.as_mut_ptr(),
                                &mut size,
                            ) != 0
                            {
                                let actual_exe = String::from_utf16_lossy(&path_buf[..size as usize])
                                    .to_ascii_lowercase();
                                if actual_exe == exp_exe {
                                    let matches_cmd = match read_process_command_line(h) {
                                        Some(cmd) => {
                                            let cmd_low = cmd.replace('/', "\\").to_ascii_lowercase();
                                            cmd_low.contains("--headless") && cmd_low.contains(&exp_data)
                                        }
                                        None => true,
                                    };
                                    if matches_cmd && pid > 0 {
                                        pids.push(pid);
                                    }
                                }
                            }
                            CloseHandle(h);
                        }
                    }
                    if Process32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
        }
        pids
    }

    pub fn terminate_pid_hard(pid: u32) {
        unsafe {
            let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if !h.is_null() {
                TerminateProcess(h, 1);
                CloseHandle(h);
            }
        }
    }

    pub fn attach_child_job(child: &super::Child) -> Option<JobHandle> {
        child.raw_handle().and_then(attach_kill_on_close_job)
    }
}

#[cfg(not(windows))]
mod win_job {
    use std::path::Path;

    pub struct JobHandle;
    pub fn attach_child_job(_child: &super::Child) -> Option<JobHandle> {
        None
    }
    pub fn find_owned_orphan_pids(_expected_exe: &Path, _expected_data_dir: &Path) -> Vec<u32> {
        Vec::new()
    }
    pub fn terminate_pid_hard(_pid: u32) {}
}

pub struct ThroneChildHandle {
    pub child: Child,
    pub pid: Option<u32>,
    #[allow(dead_code)]
    job: Option<win_job::JobHandle>,
}

pub struct RuntimeData {
    pub engine_state: EngineState,
    pub current_mode: String,
    pub proxy_endpoint: String,
    pub cached_status: NormalizedStatus,
    pub cached_groups: Vec<NormalizedGroup>,
    pub cached_profiles: Vec<NormalizedProfile>,
    pub geo_host_map: HashMap<String, String>,
    pub profile_exit_map: HashMap<String, ProfileExitEntry>,
    pub geo_loaded: bool,
}

impl Default for RuntimeData {
    fn default() -> Self {
        Self {
            engine_state: EngineState::default(),
            current_mode: "proxy".to_string(),
            proxy_endpoint: default_proxy_endpoint(),
            cached_status: NormalizedStatus::default(),
            cached_groups: Vec::new(),
            cached_profiles: Vec::new(),
            geo_host_map: HashMap::new(),
            profile_exit_map: HashMap::new(),
            geo_loaded: false,
        }
    }
}

pub struct AppEngineState {
    pub app: StdMutex<Option<AppHandle>>,
    pub paths: StdMutex<AppPaths>,
    pub runtime: StdMutex<RuntimeData>,
    pub logs: StdMutex<VecDeque<String>>,
    pub system_proxy_active: AtomicBool,
    pub is_quitting: AtomicBool,
    pub engine_restarting: AtomicBool,
    pub throne_child: StdMutex<Option<ThroneChildHandle>>,
    pub throne_generation: AtomicU64,
    pub mutation_lock: Mutex<()>,
    pub live_lock: Mutex<()>,
    pub last_live_status_check: AtomicU64,
    pub latency_scan_running: AtomicBool,
    pub latency_scan_cancel: AtomicBool,
    pub active_latency_job_id: StdMutex<Option<String>>,
    pub active_scan_token: StdMutex<Option<CancellationToken>>,
    pub scan_waiters: AtomicUsize,
    pub scan_finished_notify: Arc<Notify>,
    pub tray_sync_cb: StdMutex<Option<Arc<dyn Fn(&AppHandle, &NormalizedStatus, &str) + Send + Sync>>>,
    pub last_tray_key: StdMutex<Option<(bool, String)>>,
    pub ai_probe_generation: AtomicU64,
}

impl AppEngineState {
    pub fn new(initial_paths: AppPaths) -> Arc<Self> {
        Arc::new(Self {
            app: StdMutex::new(None),
            paths: StdMutex::new(initial_paths),
            runtime: StdMutex::new(RuntimeData::default()),
            logs: StdMutex::new(VecDeque::with_capacity(220)),
            system_proxy_active: AtomicBool::new(false),
            is_quitting: AtomicBool::new(false),
            engine_restarting: AtomicBool::new(false),
            throne_child: StdMutex::new(None),
            throne_generation: AtomicU64::new(0),
            mutation_lock: Mutex::new(()),
            live_lock: Mutex::new(()),
            last_live_status_check: AtomicU64::new(0),
            latency_scan_running: AtomicBool::new(false),
            latency_scan_cancel: AtomicBool::new(false),
            active_latency_job_id: StdMutex::new(None),
            active_scan_token: StdMutex::new(None),
            scan_waiters: AtomicUsize::new(0),
            scan_finished_notify: Arc::new(Notify::new()),
            tray_sync_cb: StdMutex::new(None),
            last_tray_key: StdMutex::new(None),
            ai_probe_generation: AtomicU64::new(1),
        })
    }

    pub fn set_app_handle(&self, handle: AppHandle) {
        let p = resolve_paths(Some(&handle));
        if let Ok(mut guard) = self.paths.lock() {
            *guard = p;
        }
        if let Ok(mut guard) = self.app.lock() {
            *guard = Some(handle);
        }
    }

    pub fn get_app_handle(&self) -> Option<AppHandle> {
        self.app.lock().ok().and_then(|g| g.clone())
    }

    pub fn get_paths(&self) -> AppPaths {
        self.paths.lock().map(|g| g.clone()).unwrap_or_else(|_| resolve_paths(None))
    }

    pub fn add_log(&self, line: &str) {
        push_log(&self.logs, line);
    }

    pub fn reset_ai_probe_connections(&self) {
        self.ai_probe_generation.fetch_add(1, Ordering::SeqCst);
    }

    pub fn ensure_geo_caches_loaded(&self) {
        let paths = self.get_paths();
        let needs_load = self
            .runtime
            .lock()
            .map(|r| !r.geo_loaded)
            .unwrap_or(false);
        if !needs_load {
            return;
        }
        let saved = read_ui_state(&paths);
        if let Ok(mut r) = self.runtime.lock() {
            if !r.geo_loaded {
                r.geo_host_map = saved.geo_host_cache;
                r.profile_exit_map = saved.profile_exit_cache;
                r.geo_loaded = true;
            }
        }
    }

    pub fn save_geo_host_cache(&self) {
        let entries: HashMap<String, String> = {
            let Ok(mut r) = self.runtime.lock() else { return };
            if !r.geo_loaded {
                return;
            }
            if r.geo_host_map.len() > 2000 {
                let keep: HashMap<String, String> = r
                    .geo_host_map
                    .iter()
                    .take(2000)
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                r.geo_host_map = keep;
            }
            r.geo_host_map.clone()
        };
        let paths = self.get_paths();
        let _ = update_ui_state(&paths, Some(&self.logs), |st| {
            st.geo_host_cache = entries;
        });
    }

    pub fn save_profile_exit_cache(&self) {
        let entries: HashMap<String, ProfileExitEntry> = {
            let Ok(r) = self.runtime.lock() else { return };
            if !r.geo_loaded {
                return;
            }
            r.profile_exit_map.clone()
        };
        let paths = self.get_paths();
        let _ = update_ui_state(&paths, Some(&self.logs), |st| {
            st.profile_exit_cache = entries;
        });
    }

    pub fn get_full_snapshot(&self) -> FullSnapshot {
        let paths = self.get_paths();
        let saved = read_ui_state(&paths);
        let (engine, status, groups, profiles, mode, proxy_endpoint) = {
            let r = self.runtime.lock().unwrap();
            (
                r.engine_state.clone(),
                r.cached_status.clone(),
                r.cached_groups.clone(),
                r.cached_profiles.clone(),
                r.current_mode.clone(),
                r.proxy_endpoint.clone(),
            )
        };
        let logs = self
            .logs
            .lock()
            .map(|g| {
                let len = g.len();
                let skip = len.saturating_sub(80);
                g.iter().skip(skip).cloned().collect::<Vec<_>>()
            })
            .unwrap_or_default();

        FullSnapshot {
            engine,
            status,
            groups,
            profiles,
            mode,
            system_proxy_active: self.system_proxy_active.load(Ordering::SeqCst),
            proxy_endpoint,
            builtin_sources: builtin_sources(),
            smart_subs: saved.smart_subs,
            logs,
        }
    }

    pub fn broadcast_state(&self) {
        if let Some(app) = self.get_app_handle() {
            let snap = self.get_full_snapshot();
            let _ = app.emit("app:state-changed", snap);
        }
    }

    pub fn emit_latency_progress(&self, payload: LatencyProgressPayload) {
        if let Some(app) = self.get_app_handle() {
            let _ = app.emit("app:latency-progress", payload);
        }
    }

    pub fn sync_tray_ui(&self) {
        let (status, mode) = {
            let r = self.runtime.lock().unwrap();
            (r.cached_status.clone(), r.current_mode.clone())
        };
        let connected = is_connected_state(&status.state);
        if let Ok(mut last) = self.last_tray_key.lock() {
            let next_key = (connected, mode.clone());
            if last.as_ref() == Some(&next_key) {
                // Also update if profile name changed while connected
                if !connected {
                    return;
                }
            }
            *last = Some(next_key);
        }
        if let Some(app) = self.get_app_handle() {
            let cb = self.tray_sync_cb.lock().ok().and_then(|g| g.clone());
            if let Some(func) = cb {
                func(&app, &status, &mode);
            }
        }
    }

    /// Synchronous shutdown safety hook for OS shutdown, Ctrl+C, tray quit, and exit handlers.
    pub fn emergency_cleanup_sync(&self) {
        self.is_quitting.store(true, Ordering::SeqCst);
        let paths = self.get_paths();
        restore_system_proxy_sync(&paths, &self.system_proxy_active, Some(&self.logs));
        if let Ok(mut guard) = self.throne_child.lock() {
            if let Some(mut handle) = guard.take() {
                let _ = handle.child.start_kill();
                if let Some(pid) = handle.pid {
                    win_job::terminate_pid_hard(pid);
                }
                drop(handle);
            }
        }
    }
}

pub fn translate_ctl_error(raw_msg: &str) -> String {
    let msg = if raw_msg.trim().is_empty() {
        "Unknown error".to_string()
    } else {
        raw_msg.trim().to_string()
    };
    let lower = msg.to_ascii_lowercase();
    if lower.contains("tun_conflict") {
        return "TUN is held by another engine process. Close conflicting VPN client and try again."
            .to_string();
    }
    if lower.contains("needs_privileges")
        || lower.contains("privilege")
        || lower.contains("administrator")
        || lower.contains("access is denied")
        || lower.contains("elevat")
    {
        return "TUN mode requires Administrator privileges (or switch to System Proxy)."
            .to_string();
    }
    if lower.contains("last_group") {
        return "Cannot delete the only remaining group.".to_string();
    }
    if lower.contains("core_unavailable") {
        return "VPN core binary is missing or failed to start. Check runtime files.".to_string();
    }
    if lower.contains("mixed_inbound_disabled") {
        return "Local proxy inbound is disabled in engine settings.".to_string();
    }
    if lower.contains("forbidden") {
        return "API access denied. Restart the engine.".to_string();
    }
    if lower.contains("address already in use") {
        return "Port is in use. Close another running VPN client and try again.".to_string();
    }
    if lower.contains("busy") {
        return "Engine is busy with another task. Please wait a second and try again."
            .to_string();
    }
    msg
}

fn parse_ctl_output(stdout: &str) -> Option<Value> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        return Some(v);
    }
    let mut parsed = Vec::new();
    for line in trimmed.lines() {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<Value>(l) {
            parsed.push(v);
        }
    }
    if parsed.len() == 1 {
        return parsed.into_iter().next();
    }
    if parsed.len() > 1 {
        return Some(Value::Array(parsed));
    }
    Some(Value::String(trimmed.to_string()))
}

pub async fn run_ctl(
    state: &AppEngineState,
    args: &[&str],
    cli_timeout: &str,
    node_timeout_ms: u64,
    stdin_text: Option<&str>,
) -> Result<Option<Value>, String> {
    let paths = state.get_paths();
    if !paths.thronectl_exe.exists() {
        return Err("thronectl.exe not found in runtime\\bin".to_string());
    }
    if !paths.key_file.exists() {
        return Err("api.key not created by engine yet".to_string());
    }

    let mut full_args: Vec<String> = vec![
        "--addr".to_string(),
        API_ADDR.to_string(),
        "--key-file".to_string(),
        paths.key_file.to_string_lossy().to_string(),
        "--json".to_string(),
        "--timeout".to_string(),
        cli_timeout.to_string(),
    ];
    for a in args {
        full_args.push((*a).to_string());
    }

    let mut cmd = Command::new(&paths.thronectl_exe);
    cmd.args(&full_args);
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.stdin(if stdin_text.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| format!("Failed to run thronectl: {e}"))?;

    if let Some(txt) = stdin_text {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(txt.as_bytes()).await;
            let _ = stdin.shutdown().await;
        }
    }

    let mut stdout_pipe = child.stdout.take().ok_or("Missing stdout pipe")?;
    let mut stderr_pipe = child.stderr.take().ok_or("Missing stderr pipe")?;

    const MAX_CTL_STDOUT_BYTES: usize = 16 * 1024 * 1024;
    const MAX_CTL_STDERR_BYTES: usize = 512 * 1024;

    let stdout_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match stdout_pipe.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => {
                    if buf.len() + n > MAX_CTL_STDOUT_BYTES {
                        return Err("Engine response exceeded buffer limit".to_string());
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                Err(e) => return Err(format!("Failed reading thronectl stdout: {e}")),
            }
        }
        Ok(buf)
    });

    let stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match stderr_pipe.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => {
                    let room = MAX_CTL_STDERR_BYTES.saturating_sub(buf.len());
                    if room > 0 {
                        let take = n.min(room);
                        buf.extend_from_slice(&chunk[..take]);
                    }
                }
                Err(_) => break,
            }
        }
        buf
    });

    let wait_res = tokio::time::timeout(Duration::from_millis(node_timeout_ms), child.wait()).await;
    let status = match wait_res {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(format!("Engine command error: {e}")),
        Err(_) => {
            let _ = child.kill().await;
            return Err("Engine command timed out".to_string());
        }
    };

    let stdout_bytes = stdout_task
        .await
        .map_err(|_| "Stdout read task failed".to_string())??;
    let stderr_bytes = stderr_task.await.unwrap_or_default();

    let stdout_str = String::from_utf8_lossy(&stdout_bytes).to_string();
    let stderr_str = String::from_utf8_lossy(&stderr_bytes).to_string();
    let data = parse_ctl_output(&stdout_str);

    if status.success() {
        return Ok(data);
    }

    let detail = data
        .as_ref()
        .and_then(|v| {
            v.get("message")
                .or_else(|| v.get("error"))
                .and_then(|s| s.as_str())
                .map(|s| s.to_string())
        })
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            if !stderr_str.trim().is_empty() {
                Some(stderr_str)
            } else if !stdout_str.trim().is_empty() {
                Some(stdout_str)
            } else {
                None
            }
        })
        .unwrap_or_else(|| {
            format!(
                "thronectl exited with code {}",
                status.code().unwrap_or(-1)
            )
        });

    Err(translate_ctl_error(&detail))
}

pub fn normalize_status(raw: Option<&Value>) -> NormalizedStatus {
    let Some(obj) = raw.and_then(|v| v.as_object()) else {
        return NormalizedStatus::default();
    };
    let state = obj
        .get("state")
        .or_else(|| obj.get("status"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| {
            if obj.get("running").and_then(|v| v.as_bool()).unwrap_or(false) {
                "running".to_string()
            } else {
                "stopped".to_string()
            }
        });

    let raw_running_id = obj
        .get("profile_id")
        .or_else(|| obj.get("running_id"))
        .or_else(|| obj.get("active_profile_id"))
        .or_else(|| obj.get("profile").and_then(|p| p.get("id")));
    let running_id = to_finite_int(raw_running_id).filter(|&id| id > 0);

    let running_name = obj
        .get("profile_name")
        .and_then(|v| v.as_str())
        .or_else(|| {
            obj.get("profile")
                .and_then(|p| p.get("name"))
                .and_then(|v| v.as_str())
        })
        .unwrap_or("")
        .to_string();

    let tun = obj
        .get("tun")
        .or_else(|| obj.get("tun_mode"))
        .or_else(|| obj.get("modes").and_then(|m| m.get("tun")))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let version = obj
        .get("version")
        .or_else(|| obj.get("throne_version"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let tun_conflict = obj
        .get("tun_conflict")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let degraded = obj
        .get("degraded")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let capabilities = obj
        .get("capabilities")
        .filter(|v| v.is_object())
        .cloned();
    let inbound = obj.get("inbound").filter(|v| v.is_object()).cloned();

    NormalizedStatus {
        state,
        running_id,
        running_name,
        tun,
        version,
        tun_conflict,
        degraded,
        capabilities,
        inbound,
    }
}

pub fn normalize_groups(raw: Option<&Value>) -> Vec<NormalizedGroup> {
    let Some(val) = raw else {
        return Vec::new();
    };
    let list = if let Some(arr) = val.as_array() {
        arr.as_slice()
    } else if let Some(arr) = val
        .get("groups")
        .or_else(|| val.get("items"))
        .and_then(|v| v.as_array())
    {
        arr.as_slice()
    } else {
        &[]
    };

    list.iter()
        .filter_map(|g| {
            let obj = g.as_object()?;
            let archive = obj.get("archive").and_then(|v| v.as_bool()).unwrap_or(false);
            if archive {
                return None;
            }
            let id = to_finite_int(obj.get("id").or_else(|| obj.get("ID"))).unwrap_or(0);
            let name = obj
                .get("name")
                .or_else(|| obj.get("Name"))
                .and_then(|v| v.as_str())
                .unwrap_or("Default")
                .to_string();
            let url = obj
                .get("url")
                .or_else(|| obj.get("subscription_url"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            Some(NormalizedGroup {
                id,
                name,
                url,
                archive: false,
            })
        })
        .collect()
}

pub fn normalize_profiles(state: &AppEngineState, raw: Option<&Value>) -> Vec<NormalizedProfile> {
    state.ensure_geo_caches_loaded();
    let Some(val) = raw else {
        return Vec::new();
    };
    let list = if let Some(arr) = val.as_array() {
        arr.as_slice()
    } else if let Some(arr) = val
        .get("profiles")
        .or_else(|| val.get("items"))
        .or_else(|| val.get("results"))
        .and_then(|v| v.as_array())
    {
        arr.as_slice()
    } else {
        &[]
    };

    let (geo_host_map, profile_exit_map) = {
        let r = state.runtime.lock().unwrap();
        (r.geo_host_map.clone(), r.profile_exit_map.clone())
    };

    let mut normalized = Vec::new();
    for p in list {
        let Some(obj) = p.as_object() else { continue };
        let id = to_finite_int(obj.get("id").or_else(|| obj.get("ID"))).unwrap_or(0);
        if id <= 0 {
            continue;
        }

        let group_id = to_finite_int(
            obj.get("group_id")
                .or_else(|| obj.get("group"))
                .or_else(|| obj.get("groupId"))
                .or_else(|| obj.get("gid")),
        )
        .unwrap_or(0)
        .max(0);

        let profile_type = obj
            .get("type")
            .or_else(|| obj.get("protocol"))
            .or_else(|| obj.get("outbound_type"))
            .and_then(|v| v.as_str())
            .unwrap_or("PROXY")
            .to_ascii_uppercase();

        let address = obj
            .get("address")
            .or_else(|| obj.get("server"))
            .or_else(|| obj.get("addr"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();

        let raw_port = to_finite_int(obj.get("port"));
        let port = raw_port
            .filter(|&pt| (1..=65535).contains(&pt))
            .map(|pt| pt as u16);

        let raw_name = obj
            .get("name")
            .or_else(|| obj.get("Name"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let name = if !raw_name.is_empty() {
            raw_name
        } else if !address.is_empty() {
            match port {
                Some(pt) => format!("{address}:{pt}"),
                None => address.clone(),
            }
        } else {
            format!("Profile #{id}")
        };

        let latency = to_finite_int(
            obj.get("latency")
                .or_else(|| obj.get("latency_ms"))
                .or_else(|| obj.get("ping"))
                .or_else(|| obj.get("delay")),
        );
        let latency_at = to_finite_int(obj.get("latency_at").or_else(|| obj.get("latencyAt")))
            .unwrap_or(0)
            .max(0);
        let download_bps =
            to_finite_int(obj.get("download_bps").or_else(|| obj.get("downloadBps")))
                .unwrap_or(0)
                .max(0);
        let upload_bps = to_finite_int(obj.get("upload_bps").or_else(|| obj.get("uploadBps")))
            .unwrap_or(0)
            .max(0);

        let id_key = id.to_string();
        let cached_exit = profile_exit_map.get(&id_key);

        let raw_country = obj
            .get("country")
            .or_else(|| obj.get("country_code"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_uppercase();

        let valid_raw_country = raw_country.len() == 2
            && raw_country.chars().all(|c| c.is_ascii_uppercase())
            && raw_country != "WW"
            && raw_country != "XX";

        let mut country = if valid_raw_country {
            raw_country
        } else {
            String::new()
        };
        let mut ip_out = obj
            .get("ip_out")
            .or_else(|| obj.get("ipOut"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let mut country_verified = !country.is_empty();

        if country.is_empty() {
            if let Some(ce) = cached_exit {
                if !ce.country.is_empty() {
                    country = ce.country.clone();
                    country_verified = true;
                }
            }
        }
        if ip_out.is_empty() {
            if let Some(ce) = cached_exit {
                if !ce.ip_out.is_empty() {
                    ip_out = ce.ip_out.clone();
                }
            }
        }
        if country.is_empty() && !address.is_empty() {
            if let Some(c) = geo_host_map.get(&address.to_ascii_lowercase()) {
                country = c.clone();
            }
        }
        if country.is_empty() {
            let from_label = detect_country_from_label(&name, &address);
            if from_label != "WW" {
                country = from_label;
            }
        }

        normalized.push(NormalizedProfile {
            id,
            group_id,
            name,
            profile_type,
            address,
            port,
            latency,
            latency_at,
            download_bps,
            upload_bps,
            country,
            country_verified,
            ip_out,
        });
    }

    normalized
}

fn format_endpoint_host(raw: &str) -> String {
    let clean = raw.trim();
    if clean.is_empty() || clean == "0.0.0.0" || clean == "::" || clean == "*" {
        "127.0.0.1".to_string()
    } else if clean.contains(':') && !clean.starts_with('[') {
        format!("[{clean}]")
    } else {
        clean.to_string()
    }
}

pub async fn detect_proxy_endpoint(state: &AppEngineState) {
    let inbound_opt = {
        state.runtime.lock().unwrap().cached_status.inbound.clone()
    };

    if let Ok(Some(raw)) = run_ctl(state, &["settings", "get"], "8s", 10_000, None).await {
        let s = raw
            .get("settings")
            .filter(|v| v.is_object())
            .unwrap_or(&raw);
        if let Some(obj) = s.as_object() {
            let addr = obj
                .get("inbound_address")
                .or_else(|| obj.get("listen"))
                .and_then(|v| v.as_str())
                .or_else(|| {
                    inbound_opt
                        .as_ref()
                        .and_then(|i| i.get("address"))
                        .and_then(|v| v.as_str())
                })
                .unwrap_or("127.0.0.1");

            let port = to_finite_int(
                obj.get("mixed_port")
                    .or_else(|| obj.get("inbound_http_port"))
                    .or_else(|| obj.get("http_port"))
                    .or_else(|| obj.get("inbound_socks_port"))
                    .or_else(|| obj.get("inbound_port"))
                    .or_else(|| obj.get("port"))
                    .or_else(|| inbound_opt.as_ref().and_then(|i| i.get("port"))),
            )
            .unwrap_or(0);

            if (1..=65535).contains(&port) {
                let endpoint = format!("{}:{}", format_endpoint_host(addr), port);
                state.runtime.lock().unwrap().proxy_endpoint = endpoint;
                return;
            }
        }
    }

    if let Some(inb) = inbound_opt {
        if let Some(port) = to_finite_int(inb.get("port")).filter(|&p| (1..=65535).contains(&p)) {
            let addr = inb
                .get("address")
                .and_then(|v| v.as_str())
                .unwrap_or("127.0.0.1");
            let endpoint = format!("{}:{}", format_endpoint_host(addr), port);
            state.runtime.lock().unwrap().proxy_endpoint = endpoint;
            return;
        }
    }

    state.runtime.lock().unwrap().proxy_endpoint = default_proxy_endpoint();
}

pub async fn apply_optimal_scan_settings(state: &AppEngineState) {
    let raw_current = run_ctl(state, &["settings", "get"], "5s", 6000, None)
        .await
        .ok()
        .flatten();
    let arg_url = format!("test_url={REAL_TEST_URL}");
    let arg_conc = format!("test_concurrency={SCAN_CONCURRENCY}");
    let arg_timeout = format!("test_timeout_ms={SCAN_TIMEOUT_MS}");
    match run_ctl(
        state,
        &["settings", "set", &arg_url, &arg_conc, &arg_timeout],
        "5s",
        6000,
        None,
    )
    .await
    {
        Ok(_) => {
            if let Some(ref raw) = raw_current {
                let cur = raw
                    .get("settings")
                    .filter(|v| v.is_object())
                    .unwrap_or(raw);
                if let Some(st_val) = cur.get("speed_test_timeout_ms") {
                    let st_ms = to_finite_int(Some(st_val)).unwrap_or(0);
                    if st_ms > 0 && st_ms < 15_000 {
                        let _ = run_ctl(
                            state,
                            &["settings", "set", "speed_test_timeout_ms=15000"],
                            "4s",
                            5000,
                            None,
                        )
                        .await;
                    }
                }
            }
            state.add_log(&format!(
                "Real HTTPS scan tuning active: url={REAL_TEST_URL}, concurrency={SCAN_CONCURRENCY}, timeout={SCAN_TIMEOUT_MS}ms"
            ));
        }
        Err(err) => {
            state.add_log(&format!("Scan tuning skipped: {err}"));
        }
    }
}

pub async fn delete_profiles_chunked(state: &AppEngineState, raw_ids: &[i64]) -> Result<(), String> {
    let mut seen = HashSet::new();
    let mut clean_ids = Vec::new();
    for &id in raw_ids {
        if id > 0 && seen.insert(id) {
            clean_ids.push(id);
        }
    }
    if clean_ids.is_empty() {
        return Ok(());
    }

    let (is_conn, run_id) = {
        let r = state.runtime.lock().unwrap();
        (
            is_connected_state(&r.cached_status.state),
            r.cached_status.running_id.unwrap_or(0),
        )
    };
    if is_conn && run_id > 0 && seen.contains(&run_id) {
        Box::pin(handle_disconnect_inner(state)).await?;
    }

    for chunk in clean_ids.chunks(500) {
        let str_ids: Vec<String> = chunk.iter().map(|i| i.to_string()).collect();
        let mut args: Vec<&str> = Vec::with_capacity(2 + str_ids.len());
        args.push("profile");
        args.push("rm");
        for s in &str_ids {
            args.push(s.as_str());
        }
        run_ctl(state, &args, "60s", 65_000, None).await?;
    }
    Ok(())
}

pub async fn refresh_snapshot_inner(
    state: &AppEngineState,
    tested_ids: Option<&[i64]>,
) -> FullSnapshot {
    let phase = state
        .runtime
        .lock()
        .unwrap()
        .engine_state
        .phase
        .clone();
    if phase != "ready" {
        return state.get_full_snapshot();
    }
    state.ensure_geo_caches_loaded();

    let (res_status, res_groups, res_profiles) = tokio::join!(
        run_ctl(state, &["status"], "30s", 35_000, None),
        run_ctl(state, &["groups"], "30s", 35_000, None),
        run_ctl(state, &["profiles"], "20s", 25_000, None),
    );

    if let Ok(raw_status) = res_status {
        let norm_status = normalize_status(raw_status.as_ref());
        let is_connected = is_connected_state(&norm_status.state);
        let run_id = norm_status.running_id.unwrap_or(0);

        let mut parsed_groups: Option<Vec<NormalizedGroup>> = None;
        if let Ok(raw_groups) = res_groups {
            parsed_groups = Some(normalize_groups(raw_groups.as_ref()));
        }

        let paths = state.get_paths();
        let saved_before = read_ui_state(&paths);
        let mut strikes = saved_before.fail_strikes.clone();
        let mut strikes_dirty = false;
        let tested_set: Option<HashSet<i64>> = tested_ids.map(|ids| ids.iter().copied().collect());
        let scan_running = state.latency_scan_running.load(Ordering::SeqCst);

        let mut final_profiles: Option<Vec<NormalizedProfile>> = None;
        if let Ok(raw_profiles) = res_profiles {
            let loaded = normalize_profiles(state, raw_profiles.as_ref());
            let valid_keys: HashSet<String> = loaded.iter().map(|p| p.id.to_string()).collect();

            let stale_keys: Vec<String> = strikes
                .keys()
                .filter(|k| !valid_keys.contains(*k))
                .cloned()
                .collect();
            for k in stale_keys {
                strikes.remove(&k);
                strikes_dirty = true;
            }

            let mut bad_ids = Vec::new();
            let mut fast_profiles = Vec::new();
            for p in &loaded {
                let key = p.id.to_string();
                let lat = p.latency.unwrap_or(0);
                let has_latency = p.latency.is_some() && lat != 0;
                let is_bad = has_latency && (lat < 0 || lat > MAX_PING_MS);

                if let Some(ref tset) = tested_set {
                    if tset.contains(&p.id) {
                        if is_bad {
                            let cur = strikes.get(&key).copied().unwrap_or(0);
                            strikes.insert(key.clone(), cur + 1);
                            strikes_dirty = true;
                        } else if lat > 0 && strikes.contains_key(&key) {
                            strikes.remove(&key);
                            strikes_dirty = true;
                        }
                    } else if has_latency && !is_bad && strikes.contains_key(&key) {
                        strikes.remove(&key);
                        strikes_dirty = true;
                    }
                } else if has_latency && !is_bad && strikes.contains_key(&key) {
                    strikes.remove(&key);
                    strikes_dirty = true;
                }

                let should_prune = !scan_running
                    && is_bad
                    && !(is_connected && p.id == run_id)
                    && strikes.get(&key).copied().unwrap_or(0) >= 2;
                if should_prune {
                    bad_ids.push(p.id);
                } else {
                    fast_profiles.push(p.clone());
                }
            }

            if !bad_ids.is_empty() && !scan_running {
                {
                    let mut r = state.runtime.lock().unwrap();
                    r.cached_status = norm_status.clone();
                    if let Some(ref g) = parsed_groups {
                        r.cached_groups = g.clone();
                    }
                }
                match delete_profiles_chunked(state, &bad_ids).await {
                    Ok(_) => {
                        state.add_log(&format!(
                            "Auto-removed {} servers after >=2 consecutive dead or >{}ms checks",
                            bad_ids.len(),
                            MAX_PING_MS
                        ));
                        for bid in &bad_ids {
                            if strikes.remove(&bid.to_string()).is_some() {
                                strikes_dirty = true;
                            }
                        }
                        final_profiles = Some(fast_profiles);
                    }
                    Err(err) => {
                        state.add_log(&format!("Auto-prune error: {err}"));
                        final_profiles = Some(loaded);
                    }
                }
            } else {
                final_profiles = Some(loaded);
            }
        }

        {
            let mut r = state.runtime.lock().unwrap();
            r.cached_status = norm_status.clone();
            if let Some(g) = parsed_groups {
                r.cached_groups = g;
            }
            if let Some(p) = final_profiles {
                r.cached_profiles = p;
            }
        }

        if strikes_dirty {
            let strikes_save = strikes.clone();
            let _ = update_ui_state(&paths, Some(&self_logs_ref(state)), |st| {
                st.fail_strikes = strikes_save;
            });
        }

        let (groups_snapshot, profiles_snapshot, proxy_endpoint, current_mode) = {
            let r = state.runtime.lock().unwrap();
            (
                r.cached_groups.clone(),
                r.cached_profiles.clone(),
                r.proxy_endpoint.clone(),
                r.current_mode.clone(),
            )
        };

        // Prune orphan smartSubs entries
        let saved_now = read_ui_state(&paths);
        if !saved_now.smart_subs.is_empty() && !groups_snapshot.is_empty() {
            let gid_set: HashSet<String> = groups_snapshot.iter().map(|g| g.id.to_string()).collect();
            let has_stale = saved_now.smart_subs.keys().any(|k| !gid_set.contains(k));
            if has_stale {
                let _ = update_ui_state(&paths, Some(&state.logs), |st| {
                    st.smart_subs.retain(|k, _| gid_set.contains(k));
                });
            }
        }

        // Prune orphan profileExitCache entries
        if !profiles_snapshot.is_empty() {
            let pid_set: HashSet<String> = profiles_snapshot.iter().map(|p| p.id.to_string()).collect();
            let exit_dirty = {
                let mut r = state.runtime.lock().unwrap();
                let before = r.profile_exit_map.len();
                r.profile_exit_map.retain(|k, _| pid_set.contains(k));
                r.profile_exit_map.len() != before
            };
            if exit_dirty {
                state.save_profile_exit_cache();
            }
        }

        if norm_status.tun {
            state.runtime.lock().unwrap().current_mode = "tun".to_string();
        } else if is_connected && current_mode == "tun" {
            state.runtime.lock().unwrap().current_mode = "proxy".to_string();
            match enable_system_proxy(
                &paths,
                &proxy_endpoint,
                &state.system_proxy_active,
                &state.logs,
            ) {
                Ok(_) => {
                    state.add_log("TUN stopped unexpectedly; fell back to Windows System Proxy");
                }
                Err(_) => {
                    let _ = run_ctl(state, &["disconnect"], "5s", 6000, None).await;
                    let mut r = state.runtime.lock().unwrap();
                    r.cached_status.state = "stopped".to_string();
                    r.cached_status.running_id = None;
                    r.cached_status.running_name.clear();
                    r.cached_status.tun = false;
                    state.add_log(
                        "TUN stopped and proxy fallback failed; disconnected to prevent leak",
                    );
                }
            }
        }

        let still_connected = {
            let r = state.runtime.lock().unwrap();
            is_connected_state(&r.cached_status.state) || r.cached_status.state == "connecting"
        };
        if !still_connected
            && (state.system_proxy_active.load(Ordering::SeqCst)
                || read_ui_state(&paths).proxy_active_by_us)
        {
            let proxy_res =
                restore_system_proxy_checked(&paths, &state.system_proxy_active, &state.logs, false);
            if let Ok(outcome) = proxy_res {
                if !outcome.ok {
                    state.add_log(&format!(
                        "Warning: Windows System Proxy restore unconfirmed: {}",
                        outcome.error.unwrap_or_else(|| "unknown error".to_string())
                    ));
                }
            }
        }
    } else if let Err(err) = res_status {
        state.add_log(&format!("Refresh error: {err}"));
    }

    state.sync_tray_ui();
    state.get_full_snapshot()
}

fn self_logs_ref(state: &AppEngineState) -> &StdMutex<VecDeque<String>> {
    &state.logs
}

pub async fn cancel_active_latency_scan(state: &AppEngineState, wait_for_finish: bool) {
    if !state.latency_scan_running.load(Ordering::SeqCst) {
        return;
    }
    state.latency_scan_cancel.store(true, Ordering::SeqCst);
    if let Ok(guard) = state.active_scan_token.lock() {
        if let Some(ref tok) = *guard {
            tok.cancel();
        }
    }
    let job_id = state.active_latency_job_id.lock().ok().and_then(|g| g.clone());
    if let Some(jid) = job_id {
        let _ = run_ctl(state, &["cancel", &jid], "5s", 6000, None).await;
    }
    if wait_for_finish && state.latency_scan_running.load(Ordering::SeqCst) {
        state.scan_waiters.fetch_add(1, Ordering::SeqCst);
        let _ = tokio::time::timeout(Duration::from_millis(8000), async {
            while state.latency_scan_running.load(Ordering::SeqCst) {
                state.scan_finished_notify.notified().await;
            }
        })
        .await;
        state.scan_waiters.fetch_sub(1, Ordering::SeqCst);
    }
}

fn reset_runtime_on_engine_drop(state: &Arc<AppEngineState>, error_message: &str) {
    {
        let mut r = state.runtime.lock().unwrap();
        let prev_ver = r.cached_status.version.clone();
        r.cached_status = NormalizedStatus {
            version: prev_ver,
            ..NormalizedStatus::default()
        };
        r.engine_state = EngineState {
            phase: "error".to_string(),
            message: error_message.to_string(),
        };
    }
    state.latency_scan_running.store(false, Ordering::SeqCst);
    state.latency_scan_cancel.store(false, Ordering::SeqCst);
    if let Ok(mut g) = state.active_latency_job_id.lock() {
        *g = None;
    }
    state.reset_ai_probe_connections();

    let paths = state.get_paths();
    let outcome = restore_system_proxy_sync(&paths, &state.system_proxy_active, Some(&state.logs));
    if !outcome.ok {
        let mut r = state.runtime.lock().unwrap();
        r.engine_state = EngineState {
            phase: "error".to_string(),
            message: format!(
                "{error_message} (System Proxy restore failed: {})",
                outcome
                    .error
                    .unwrap_or_else(|| "check Windows proxy settings".to_string())
            ),
        };
    }
    state.sync_tray_ui();
    state.broadcast_state();
}

async fn cleanup_owned_orphan_engine(state: &AppEngineState) {
    let paths = state.get_paths();
    let owned_pids = win_job::find_owned_orphan_pids(&paths.throne_exe, &paths.data_dir);
    if owned_pids.is_empty() {
        return;
    }

    let pids_str = owned_pids
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    state.add_log(&format!(
        "Found {} owned orphaned Throne.exe process(es): {}",
        owned_pids.len(),
        pids_str
    ));

    if paths.key_file.exists() {
        let _ = run_ctl(state, &["disconnect"], "3s", 4000, None).await;
        let _ = run_ctl(state, &["shutdown", "--yes"], "3s", 4000, None).await;
        tokio::time::sleep(Duration::from_millis(700)).await;
    }

    let remaining = win_job::find_owned_orphan_pids(&paths.throne_exe, &paths.data_dir);
    for pid in remaining {
        win_job::terminate_pid_hard(pid);
        state.add_log(&format!("Terminated owned orphaned Throne.exe (PID={pid})"));
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
}

pub async fn start_engine(state: &Arc<AppEngineState>) {
    let paths = state.get_paths();
    let _ = std::fs::create_dir_all(&paths.data_dir);

    let startup_proxy_res =
        restore_system_proxy_sync(&paths, &state.system_proxy_active, Some(&state.logs));
    if !startup_proxy_res.ok {
        state.add_log(&format!(
            "Startup Windows System Proxy restore warning: {}",
            startup_proxy_res
                .error
                .unwrap_or_else(|| "unknown error".to_string())
        ));
    }

    cleanup_owned_orphan_engine(state).await;

    if !paths.throne_exe.exists() || !paths.thronectl_exe.exists() {
        state.add_log(&format!(
            "Runtime binaries missing: Throne.exe={} (exists={}), thronectl.exe={} (exists={})",
            paths.throne_exe.display(),
            paths.throne_exe.exists(),
            paths.thronectl_exe.display(),
            paths.thronectl_exe.exists()
        ));
        {
            let mut r = state.runtime.lock().unwrap();
            r.engine_state = EngineState {
                phase: "error".to_string(),
                message: "Throne.exe or thronectl.exe not found in runtime. Run setup.ps1."
                    .to_string(),
            };
        }
        state.broadcast_state();
        return;
    }

    {
        let mut r = state.runtime.lock().unwrap();
        r.engine_state = EngineState {
            phase: "starting".to_string(),
            message: "Starting Sutemi engine...".to_string(),
        };
    }
    state.broadcast_state();
    state.add_log(&format!(
        "Launching {} --headless --data-dir {}",
        paths.throne_exe.display(),
        paths.data_dir.display()
    ));

    let mut cmd = Command::new(&paths.throne_exe);
    cmd.args([
        "--headless",
        "--data-dir",
        &paths.data_dir.to_string_lossy(),
        "--no-resume",
        "--no-kill-switch",
    ]);
    if let Some(dir) = paths.throne_exe.parent() {
        cmd.current_dir(dir);
    }
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            state.add_log(&format!("Failed to launch engine: {err}"));
            if !state.is_quitting.load(Ordering::SeqCst)
                && !state.engine_restarting.load(Ordering::SeqCst)
            {
                reset_runtime_on_engine_drop(state, &format!("Failed to start Throne.exe: {err}"));
            }
            return;
        }
    };

    let pid = child.id();
    let job = win_job::attach_child_job(&child);

    if let Some(mut stdout) = child.stdout.take() {
        let st = Arc::clone(state);
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok(n) = stdout.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                let text = String::from_utf8_lossy(&buf[..n]);
                st.add_log(&format!("[Engine] {text}"));
            }
        });
    }

    if let Some(mut stderr) = child.stderr.take() {
        let st = Arc::clone(state);
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok(n) = stderr.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                let text = String::from_utf8_lossy(&buf[..n]);
                st.add_log(&format!("[Engine ERR] {text}"));
            }
        });
    }

    let gen = state.throne_generation.fetch_add(1, Ordering::SeqCst) + 1;
    {
        let mut guard = state.throne_child.lock().unwrap();
        *guard = Some(ThroneChildHandle { child, pid, job });
    }

    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        // Poll child exit without holding lock across await
        let exited = {
            let mut guard = state.throne_child.lock().unwrap();
            if state.throne_generation.load(Ordering::SeqCst) != gen {
                return;
            }
            match guard.as_mut() {
                None => true,
                Some(h) => match h.child.try_wait() {
                    Ok(Some(status)) => {
                        state.add_log(&format!(
                            "Engine exited (code={:?})",
                            status.code()
                        ));
                        *guard = None;
                        true
                    }
                    Ok(None) => false,
                    Err(_) => false,
                },
            }
        };

        if exited {
            if !state.is_quitting.load(Ordering::SeqCst)
                && !state.engine_restarting.load(Ordering::SeqCst)
            {
                reset_runtime_on_engine_drop(
                    state,
                    "Engine stopped. Make sure no conflicting VPN client is running.",
                );
            }
            return;
        }

        if paths.key_file.exists() {
            if let Ok(raw_st) = run_ctl(state, &["status"], "3s", 4000, None).await {
                let st = normalize_status(raw_st.as_ref());
                if st.state != "starting" {
                    {
                        let mut r = state.runtime.lock().unwrap();
                        r.cached_status = st;
                        r.engine_state = EngineState {
                            phase: "ready".to_string(),
                            message: "Engine ready".to_string(),
                        };
                    }
                    detect_proxy_endpoint(state).await;
                    apply_optimal_scan_settings(state).await;
                    refresh_snapshot_inner(state, None).await;
                    state.broadcast_state();

                    // Spawn lightweight exit monitor for unexpected drops
                    let st_mon = Arc::clone(state);
                    tokio::spawn(async move {
                        monitor_throne_exit(st_mon, gen).await;
                    });
                    return;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(350)).await;
    }

    stop_engine_gracefully(state).await;
    {
        let mut r = state.runtime.lock().unwrap();
        r.engine_state = EngineState {
            phase: "error".to_string(),
            message: "Engine did not respond in 20s. Restart Sutemi engine.".to_string(),
        };
    }
    state.broadcast_state();
}

async fn monitor_throne_exit(state: Arc<AppEngineState>, expected_gen: u64) {
    loop {
        tokio::time::sleep(Duration::from_millis(1200)).await;
        if state.throne_generation.load(Ordering::SeqCst) != expected_gen {
            return;
        }
        if state.is_quitting.load(Ordering::SeqCst) || state.engine_restarting.load(Ordering::SeqCst) {
            return;
        }
        let exited_code = {
            let mut guard = state.throne_child.lock().unwrap();
            match guard.as_mut() {
                None => return,
                Some(h) => match h.child.try_wait() {
                    Ok(Some(status)) => {
                        let code = status.code();
                        *guard = None;
                        Some(code)
                    }
                    _ => None,
                },
            }
        };
        if let Some(code) = exited_code {
            state.add_log(&format!("Engine exited (code={code:?})"));
            if !state.is_quitting.load(Ordering::SeqCst)
                && !state.engine_restarting.load(Ordering::SeqCst)
            {
                reset_runtime_on_engine_drop(
                    &state,
                    "Engine stopped. Make sure no conflicting VPN client is running.",
                );
            }
            return;
        }
    }
}

pub async fn stop_engine_gracefully(state: &AppEngineState) {
    let paths = state.get_paths();
    restore_system_proxy_sync(&paths, &state.system_proxy_active, Some(&state.logs));
    cancel_active_latency_scan(state, true).await;
    let outcome = restore_system_proxy_sync(&paths, &state.system_proxy_active, Some(&state.logs));
    if !outcome.ok {
        restore_system_proxy_sync(&paths, &state.system_proxy_active, None);
    }

    let has_child = state
        .throne_child
        .lock()
        .map(|g| g.is_some())
        .unwrap_or(false);
    if has_child {
        let _ = run_ctl(state, &["disconnect"], "5s", 5500, None).await;
        let _ = run_ctl(state, &["shutdown", "--yes"], "4s", 4500, None).await;
        tokio::time::sleep(Duration::from_millis(500)).await;

        let mut taken = {
            state.throne_generation.fetch_add(1, Ordering::SeqCst);
            state.throne_child.lock().unwrap().take()
        };
        if let Some(ref mut handle) = taken {
            match tokio::time::timeout(Duration::from_millis(1800), handle.child.wait()).await {
                Ok(_) => {}
                Err(_) => {
                    let _ = handle.child.start_kill();
                    if let Some(pid) = handle.pid {
                        win_job::terminate_pid_hard(pid);
                    }
                    let _ = tokio::time::timeout(Duration::from_millis(500), handle.child.wait()).await;
                }
            }
        }
    }
}

pub async fn handle_connect_inner(
    state: &AppEngineState,
    profile_id: Option<&Value>,
) -> Result<FullSnapshot, String> {
    {
        let r = state.runtime.lock().unwrap();
        if r.engine_state.phase != "ready" {
            return Err(r.engine_state.message.clone());
        }
    }

    if state.latency_scan_running.load(Ordering::SeqCst) {
        cancel_active_latency_scan(state, true).await;
    }
    state.reset_ai_probe_connections();

    let target: String = match profile_id {
        None | Some(Value::Null) => {
            let r = state.runtime.lock().unwrap();
            if r.cached_profiles.is_empty() {
                return Err("No servers added. Add a server first.".to_string());
            }
            let mut alive: Vec<&NormalizedProfile> = r
                .cached_profiles
                .iter()
                .filter(|p| p.latency.unwrap_or(0) > 0)
                .collect();
            alive.sort_by_key(|p| p.latency.unwrap_or(i64::MAX));
            let chosen = alive.first().copied().unwrap_or(&r.cached_profiles[0]);
            chosen.id.to_string()
        }
        Some(Value::String(s)) if s == "last" => "last".to_string(),
        Some(val) => parse_positive_id(val, "profile ID")?.to_string(),
    };

    let (current_mode, cached_tun, proxy_endpoint) = {
        let r = state.runtime.lock().unwrap();
        (
            r.current_mode.clone(),
            r.cached_status.tun,
            r.proxy_endpoint.clone(),
        )
    };
    let paths = state.get_paths();
    let mut enabled_tun_here = false;

    let res: Result<FullSnapshot, String> = async {
        if current_mode == "tun" {
            if !cached_tun {
                run_ctl(state, &["tun", "on"], "15s", 18_000, None).await?;
                enabled_tun_here = true;
            }
            restore_system_proxy_checked(&paths, &state.system_proxy_active, &state.logs, true)?;
        } else if cached_tun {
            run_ctl(state, &["tun", "off"], "10s", 12_000, None).await?;
        }

        let connect_raw =
            run_ctl(state, &["connect", &target], "35s", 40_000, None).await?;
        let mut st = normalize_status(connect_raw.as_ref());
        if st.state == "connecting" {
            let deadline = Instant::now() + Duration::from_secs(15);
            while Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(400)).await;
                if let Ok(poll_raw) = run_ctl(state, &["status"], "4s", 5000, None).await {
                    st = normalize_status(poll_raw.as_ref());
                    if st.state != "connecting" {
                        break;
                    }
                }
            }
        }
        if !is_connected_state(&st.state) {
            let reason = if !st.tun_conflict.is_empty() {
                st.tun_conflict
            } else if !st.degraded.is_empty() {
                st.degraded
            } else {
                "Connection failed or timed out".to_string()
            };
            return Err(reason);
        }

        if current_mode == "proxy" {
            if let Err(err) = enable_system_proxy(
                &paths,
                &proxy_endpoint,
                &state.system_proxy_active,
                &state.logs,
            ) {
                let _ = run_ctl(state, &["disconnect"], "5s", 6000, None).await;
                return Err(err);
            }
        }

        state.reset_ai_probe_connections();
        let snap = refresh_snapshot_inner(state, None).await;
        if !is_connected_state(&snap.status.state) {
            let reason = if !snap.status.tun_conflict.is_empty() {
                snap.status.tun_conflict
            } else if !snap.status.degraded.is_empty() {
                snap.status.degraded
            } else {
                "Connection did not stay active".to_string()
            };
            return Err(reason);
        }
        Ok(snap)
    }
    .await;

    if res.is_err() {
        if enabled_tun_here {
            let _ = run_ctl(state, &["tun", "off"], "10s", 12_000, None).await;
        }
        let _ = refresh_snapshot_inner(state, None).await;
        state.broadcast_state();
    }
    res
}

pub async fn handle_disconnect_inner(state: &AppEngineState) -> Result<FullSnapshot, String> {
    state.reset_ai_probe_connections();
    cancel_active_latency_scan(state, true).await;

    let paths = state.get_paths();
    let res: Result<FullSnapshot, String> = async {
        restore_system_proxy_checked(&paths, &state.system_proxy_active, &state.logs, true)?;
        let (phase_ready, tun_on) = {
            let r = state.runtime.lock().unwrap();
            (r.engine_state.phase == "ready", r.cached_status.tun)
        };
        if phase_ready {
            run_ctl(state, &["disconnect"], "12s", 15_000, None).await?;
            if tun_on {
                let _ = run_ctl(state, &["tun", "off"], "10s", 12_000, None).await;
            }
        }
        Ok(refresh_snapshot_inner(state, None).await)
    }
    .await;

    if res.is_err() {
        let _ = refresh_snapshot_inner(state, None).await;
        state.broadcast_state();
    }
    res
}

pub async fn handle_set_mode_inner(state: &AppEngineState, mode: &str) -> Result<FullSnapshot, String> {
    state.reset_ai_probe_connections();
    cancel_active_latency_scan(state, true).await;

    let next = if mode == "tun" { "tun" } else { "proxy" };
    let (is_connected, cached_tun, proxy_endpoint) = {
        let r = state.runtime.lock().unwrap();
        (
            is_connected_state(&r.cached_status.state),
            r.cached_status.tun,
            r.proxy_endpoint.clone(),
        )
    };
    let paths = state.get_paths();

    let res: Result<FullSnapshot, String> = async {
        if next == "tun" {
            if is_connected {
                run_ctl(state, &["tun", "on"], "15s", 18_000, None).await?;
                if let Err(err) = restore_system_proxy_checked(
                    &paths,
                    &state.system_proxy_active,
                    &state.logs,
                    true,
                ) {
                    let _ = run_ctl(state, &["tun", "off"], "10s", 12_000, None).await;
                    return Err(err);
                }
            } else {
                restore_system_proxy_checked(
                    &paths,
                    &state.system_proxy_active,
                    &state.logs,
                    true,
                )?;
            }
            state.runtime.lock().unwrap().current_mode = "tun".to_string();
        } else {
            if is_connected {
                enable_system_proxy(
                    &paths,
                    &proxy_endpoint,
                    &state.system_proxy_active,
                    &state.logs,
                )?;
            }
            if cached_tun {
                if let Err(err) = run_ctl(state, &["tun", "off"], "10s", 12_000, None).await {
                    if is_connected {
                        let _ = restore_system_proxy_checked(
                            &paths,
                            &state.system_proxy_active,
                            &state.logs,
                            false,
                        );
                    }
                    return Err(err);
                }
            }
            state.runtime.lock().unwrap().current_mode = "proxy".to_string();
        }
        Ok(refresh_snapshot_inner(state, None).await)
    }
    .await;

    if res.is_err() {
        let _ = refresh_snapshot_inner(state, None).await;
        state.broadcast_state();
    }
    res
}

pub async fn get_live_stats_inner(state: &AppEngineState) -> LiveStats {
    let (ready, connected, prev_tun) = {
        let r = state.runtime.lock().unwrap();
        (
            r.engine_state.phase == "ready",
            is_connected_state(&r.cached_status.state),
            r.cached_status.tun,
        )
    };
    if !ready || !connected {
        return LiveStats::default();
    }

    let _guard = state.live_lock.lock().await;
    match run_ctl(state, &["live"], "3s", 4000, None).await {
        Ok(res_opt) => {
            let now = crate::types::now_millis();
            let last = state.last_live_status_check.load(Ordering::SeqCst);
            if now.saturating_sub(last) >= 5000 {
                state.last_live_status_check.store(now, Ordering::SeqCst);
                if let Ok(raw_st) = run_ctl(state, &["status"], "3s", 4000, None).await {
                    let st = normalize_status(raw_st.as_ref());
                    if !is_connected_state(&st.state) || st.tun != prev_tun {
                        let _ = state.mutation_lock.lock().await;
                        refresh_snapshot_inner(state, None).await;
                        state.broadcast_state();
                    }
                }
            }

            let raw = match res_opt.as_ref() {
                Some(Value::Array(arr)) => arr.last(),
                other => other,
            };
            let Some(obj) = raw.and_then(|v| v.as_object()) else {
                return LiveStats::default();
            };
            let src = obj
                .get("proxy")
                .or_else(|| obj.get("stats").and_then(|s| s.get("proxy")))
                .or_else(|| obj.get("traffic"))
                .or_else(|| obj.get("speed"))
                .and_then(|v| v.as_object())
                .unwrap_or(obj);

            let down = to_finite_int(
                src.get("down")
                    .or_else(|| src.get("download_bps"))
                    .or_else(|| src.get("rx_bps"))
                    .or_else(|| src.get("download"))
                    .or_else(|| src.get("rx")),
            )
            .unwrap_or(0);
            let up = to_finite_int(
                src.get("up")
                    .or_else(|| src.get("upload_bps"))
                    .or_else(|| src.get("tx_bps"))
                    .or_else(|| src.get("upload"))
                    .or_else(|| src.get("tx")),
            )
            .unwrap_or(0);

            LiveStats {
                download_bps: down,
                upload_bps: up,
            }
        }
        Err(_) => {
            if let Ok(raw_st) = run_ctl(state, &["status"], "3s", 4000, None).await {
                let st = normalize_status(raw_st.as_ref());
                if !is_connected_state(&st.state) || st.tun != prev_tun {
                    let _ = state.mutation_lock.lock().await;
                    refresh_snapshot_inner(state, None).await;
                    state.broadcast_state();
                }
            }
            LiveStats::default()
        }
    }
}

pub async fn get_logs_inner(state: &AppEngineState) -> String {
    let mut engine_tail: Vec<String> = Vec::new();
    let ready = state.runtime.lock().unwrap().engine_state.phase == "ready";

    let format_entry = |x: &Value| -> String {
        if let Some(s) = x.as_str() {
            return s.to_string();
        }
        let Some(obj) = x.as_object() else {
            return x.to_string();
        };
        if let Some(line) = obj.get("line").and_then(|v| v.as_str()) {
            return line.to_string();
        }
        let time = obj
            .get("time")
            .or_else(|| obj.get("ts"))
            .or_else(|| obj.get("timestamp"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let lvl = obj
            .get("level")
            .or_else(|| obj.get("lvl"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let msg = obj
            .get("message")
            .or_else(|| obj.get("msg"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if !msg.is_empty() {
            return [time, lvl, msg]
                .iter()
                .filter(|s| !s.is_empty())
                .copied()
                .collect::<Vec<_>>()
                .join(" ");
        }
        x.to_string()
    };

    if ready {
        if let Ok(Some(res)) = run_ctl(state, &["logs", "-n", "40"], "5s", 6000, None).await {
            if let Some(arr) = res.as_array() {
                engine_tail = arr.iter().map(format_entry).collect();
            } else if let Some(obj) = res.as_object() {
                if let Some(arr) = obj
                    .get("lines")
                    .or_else(|| obj.get("logs"))
                    .or_else(|| obj.get("entries"))
                    .and_then(|v| v.as_array())
                {
                    engine_tail = arr.iter().map(format_entry).collect();
                }
            } else if let Some(s) = res.as_str() {
                engine_tail = s.lines().map(|l| l.to_string()).collect();
            }
        }
    }

    let local_logs: Vec<String> = state
        .logs
        .lock()
        .map(|g| {
            let skip = g.len().saturating_sub(40);
            g.iter().skip(skip).cloned().collect()
        })
        .unwrap_or_default();

    let tail_skip = engine_tail.len().saturating_sub(40);
    let mut combined = local_logs;
    combined.extend(engine_tail.into_iter().skip(tail_skip));
    combined.join("\n")
}
