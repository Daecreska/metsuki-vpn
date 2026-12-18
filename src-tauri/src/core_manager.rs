use crate::helper_service::{send_helper_command, HelperRequest};
use crate::state::write_json_atomic;
use crate::types::CoreKind;
use chrono::Utc;
use reqwest::Client;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::net::{TcpListener, UdpSocket};
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

const MAX_LOG_LINES: usize = 400;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[cfg(windows)]
pub struct JobGuard {
    handle: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
unsafe impl Send for JobGuard {}
#[cfg(windows)]
unsafe impl Sync for JobGuard {}

#[cfg(windows)]
impl JobGuard {
    pub fn create_and_assign(pid: u32) -> Result<Self, String> {
        use std::mem::{size_of, zeroed};
        use std::ptr::null;
        use windows_sys::Win32::Foundation::{CloseHandle, GetLastError};
        use windows_sys::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
            SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        };
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
        };

        if pid == 0 {
            return Err("Invalid zero PID for Job Object assignment".into());
        }

        unsafe {
            let job = CreateJobObjectW(null(), null());
            if job.is_null() {
                return Err(format!("CreateJobObjectW failed: {}", GetLastError()));
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const _,
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if ok == 0 {
                let err = GetLastError();
                CloseHandle(job);
                return Err(format!("SetInformationJobObject failed: {err}"));
            }

            let proc_handle = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid);
            if proc_handle.is_null() {
                let err = GetLastError();
                CloseHandle(job);
                return Err(format!("OpenProcess({pid}) failed: {err}"));
            }
            let assigned = AssignProcessToJobObject(job, proc_handle);
            let assign_err = GetLastError();
            CloseHandle(proc_handle);
            if assigned == 0 {
                CloseHandle(job);
                return Err(format!("AssignProcessToJobObject({pid}) failed: {assign_err}"));
            }
            Ok(Self { handle: job })
        }
    }
}

#[cfg(windows)]
impl Drop for JobGuard {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.handle);
            }
        }
    }
}

#[cfg(not(windows))]
pub struct JobGuard;

#[cfg(not(windows))]
impl JobGuard {
    pub fn create_and_assign(pid: u32) -> Result<Self, String> {
        if pid == 0 {
            return Err("Invalid zero PID".into());
        }
        Ok(Self)
    }
}

pub fn pick_free_port() -> Result<u16, String> {
    let mut last_err = String::new();
    for _ in 0..24 {
        match TcpListener::bind("127.0.0.1:0") {
            Ok(listener) => match listener.local_addr() {
                Ok(addr) => {
                    let port = addr.port();
                    if UdpSocket::bind(("127.0.0.1", port)).is_ok() {
                        return Ok(port);
                    }
                    last_err = format!("UDP port {port} already bound");
                }
                Err(e) => last_err = format!("Failed to inspect loopback port: {e}"),
            },
            Err(e) => last_err = format!("Failed to allocate free loopback port: {e}"),
        }
    }
    Err(if last_err.is_empty() {
        "Failed to allocate free TCP+UDP loopback port".into()
    } else {
        last_err
    })
}

pub fn generate_session_secret() -> Result<String, String> {
    let mut buf = [0u8; 24];
    getrandom::getrandom(&mut buf)
        .map_err(|e| format!("CSPRNG unavailable for Clash API secret: {e}"))?;
    let mut hex = String::with_capacity(buf.len() * 2);
    for b in buf {
        hex.push_str(&format!("{b:02x}"));
    }
    Ok(hex)
}

pub fn build_local_api_client() -> Client {
    Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(6))
        .build()
        .unwrap_or_else(|_| Client::new())
}

pub fn build_local_stream_client() -> Client {
    Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(3))
        .build()
        .unwrap_or_else(|_| Client::new())
}

pub async fn detect_core_version(bin_path: &Path, kind: CoreKind) -> String {
    let mut cmd = Command::new(bin_path);
    cmd.arg("version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    match tokio::time::timeout(Duration::from_secs(3), cmd.output()).await {
        Ok(Ok(out)) => {
            let text = String::from_utf8_lossy(&out.stdout);
            let first = text.lines().next().unwrap_or("").trim();
            if first.is_empty() {
                format!("{} (installed)", kind.as_str())
            } else {
                first.chars().take(64).collect()
            }
        }
        _ => format!("{} (ready)", kind.as_str()),
    }
}

pub fn is_process_elevated() -> bool {
    #[cfg(windows)]
    unsafe {
        windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(windows)]
fn to_wide_null(s: &std::ffi::OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    s.encode_wide().chain(std::iter::once(0)).collect()
}

pub fn relaunch_as_admin() -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let exe = std::env::current_exe()
            .map_err(|e| format!("Cannot locate Sutemi executable: {e}"))?;
        let verb = to_wide_null(OsStr::new("runas"));
        let file = to_wide_null(exe.as_os_str());
        let params = to_wide_null(OsStr::new("--enable-tun"));
        let dir = exe.parent().map(|p| to_wide_null(p.as_os_str()));

        let res = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                file.as_ptr(),
                params.as_ptr(),
                dir.as_ref().map_or(std::ptr::null(), |d| d.as_ptr()),
                SW_SHOWNORMAL,
            )
        };
        if (res as isize) <= 32 {
            return Err("UAC elevation was cancelled or denied by Windows".into());
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        Err("UAC elevation is only supported on Windows".into())
    }
}

pub fn is_port_bind_error(msg: &str) -> bool {
    let low = msg.to_ascii_lowercase();
    low.contains("address already in use")
        || low.contains("only one usage of each socket address")
        || low.contains("os error 10048")
        || low.contains("os error 10013")
        || low.contains("listen tcp")
        || low.contains("bind:")
}

pub struct RunningCore {
    pub kind: CoreKind,
    pub child: Option<Child>,
    pub _job: Option<JobGuard>,
    pub bridge_child: Option<Child>,
    pub _bridge_job: Option<JobGuard>,
    pub expect_bridge: bool,
    pub managed_via_helper: bool,
    pub mixed_port: u16,
    pub clash_port: u16,
    pub clash_secret: String,
    pub started_at: Instant,
    pub last_total_down: u64,
    pub last_total_up: u64,
    pub last_sample_at: Instant,
    pub stdout_task: Option<tauri::async_runtime::JoinHandle<()>>,
    pub stderr_task: Option<tauri::async_runtime::JoinHandle<()>>,
    pub bridge_stdout_task: Option<tauri::async_runtime::JoinHandle<()>>,
    pub bridge_stderr_task: Option<tauri::async_runtime::JoinHandle<()>>,
    pub process_lines: Arc<Mutex<Vec<String>>>,
}

impl RunningCore {
    pub fn clash_base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.clash_port)
    }

    pub fn proxy_endpoint(&self) -> String {
        format!("127.0.0.1:{}", self.mixed_port)
    }

    pub fn is_alive(&mut self) -> bool {
        if self.managed_via_helper {
            return send_helper_command(HelperRequest::QueryStatus)
                .map(|r| {
                    r.ok
                        && r.core_running
                        && (!self.expect_bridge || (r.bridge_running && r.bridge_ready))
                })
                .unwrap_or(false);
        }
        let main_alive = self
            .child
            .as_mut()
            .map(|c| matches!(c.try_wait(), Ok(None)))
            .unwrap_or(false);
        let bridge_alive = if self.expect_bridge {
            self.bridge_child
                .as_mut()
                .map(|b| matches!(b.try_wait(), Ok(None)))
                .unwrap_or(false)
        } else {
            self.bridge_child
                .as_mut()
                .map(|b| matches!(b.try_wait(), Ok(None)))
                .unwrap_or(true)
        };
        main_alive && bridge_alive
    }

    pub fn last_exit_detail(&mut self) -> String {
        if self.managed_via_helper {
            return match send_helper_command(HelperRequest::QueryStatus) {
                Ok(r) if self.expect_bridge && !r.bridge_running => {
                    "helper-managed Xray bridge exited".to_string()
                }
                Ok(r) if !r.core_running => "helper-managed TUN core exited".to_string(),
                Ok(_) => "helper-managed TUN stopped unexpectedly".to_string(),
                Err(e) => format!("helper connection lost: {e}"),
            };
        }
        let code_info = match self.child.as_mut().map(|c| c.try_wait()) {
            Some(Ok(Some(status))) => format!("exit {status}"),
            Some(Ok(None)) => "unexpected exit".to_string(),
            Some(Err(e)) => format!("wait error: {e}"),
            None => "no child handle".to_string(),
        };
        if let Ok(lines) = self.process_lines.lock() {
            if let Some(detail) = lines
                .iter()
                .rev()
                .find(|l| {
                    let low = l.to_ascii_lowercase();
                    low.contains("fatal") || low.contains("error") || low.contains("panic")
                })
                .or_else(|| lines.last())
            {
                return format!("{detail} ({code_info})");
            }
        }
        code_info
    }

    pub async fn flush_logs(&mut self) {
        for mut h in [
            self.stderr_task.take(),
            self.stdout_task.take(),
            self.bridge_stderr_task.take(),
            self.bridge_stdout_task.take(),
        ]
        .into_iter()
        .flatten()
        {
            if tokio::time::timeout(Duration::from_millis(300), &mut h)
                .await
                .is_err()
            {
                h.abort();
            }
        }
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    pub async fn stop(&mut self) {
        if self.managed_via_helper {
            let _ = tokio::task::spawn_blocking(|| send_helper_command(HelperRequest::StopTun)).await;
        }
        if let Some(mut bridge) = self.bridge_child.take() {
            let _ = bridge.start_kill();
            let _ = tokio::time::timeout(Duration::from_secs(2), bridge.wait()).await;
        }
        self._bridge_job = None;
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
        }
        self._job = None;
        self.flush_logs().await;
    }
}

pub fn push_log(logs: &Arc<Mutex<VecDeque<String>>>, line: impl Into<String>) {
    let ts = Utc::now().format("%H:%M:%S");
    let entry = format!("[{ts}] {}", line.into());
    if let Ok(mut guard) = logs.lock() {
        if guard.len() >= MAX_LOG_LINES {
            guard.pop_front();
        }
        guard.push_back(entry);
    }
}

pub fn strip_ansi_codes(input: &str) -> String {
    if !input.contains('\x1b') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for next in chars.by_ref() {
                if next.is_ascii_alphabetic() {
                    break;
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

fn push_proc_line(buf: &Arc<Mutex<Vec<String>>>, line: &str) {
    let clean = strip_ansi_codes(line);
    if let Ok(mut guard) = buf.lock() {
        if guard.len() >= 60 {
            guard.remove(0);
        }
        guard.push(clean);
    }
}

type SpawnRawChildResult = Result<
    (
        Child,
        Option<JobGuard>,
        Option<tauri::async_runtime::JoinHandle<()>>,
        Option<tauri::async_runtime::JoinHandle<()>>,
    ),
    String,
>;

fn spawn_raw_child(
    kind: CoreKind,
    bin_path: &Path,
    config_path: &Path,
    config_json: &Value,
    logs: &Arc<Mutex<VecDeque<String>>>,
    process_lines: &Arc<Mutex<Vec<String>>>,
) -> SpawnRawChildResult {
    write_json_atomic(config_path, config_json)?;

    let mut cmd = Command::new(bin_path);
    match kind {
        CoreKind::SingBox => {
            cmd.arg("run").arg("-c").arg(config_path);
        }
        CoreKind::Xray => {
            cmd.arg("run").arg("-config").arg(config_path);
        }
    }

    if let Some(parent) = bin_path.parent() {
        cmd.current_dir(parent);
    }

    cmd.env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to start {} at {}: {e}", kind.as_str(), bin_path.display()))?;

    let pid = match child.id() {
        Some(id) => id,
        None => {
            let _ = child.start_kill();
            return Err(format!("{} exited immediately after spawn", kind.as_str()));
        }
    };
    let job = match JobGuard::create_and_assign(pid) {
        Ok(j) => Some(j),
        Err(e) => {
            let _ = child.start_kill();
            return Err(format!("Job Object assignment failed for {}: {e}", kind.as_str()));
        }
    };

    let stdout_task = child.stdout.take().map(|stdout| {
        let log_sink = Arc::clone(logs);
        let proc_sink = Arc::clone(process_lines);
        let prefix = kind.as_str().to_string();
        tauri::async_runtime::spawn(async move {
            let mut reader = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                let clean = strip_ansi_codes(&line);
                let trimmed = clean.trim();
                if !trimmed.is_empty() {
                    let formatted = format!("[{prefix}] {trimmed}");
                    push_proc_line(&proc_sink, &formatted);
                    push_log(&log_sink, formatted);
                }
            }
        })
    });

    let stderr_task = child.stderr.take().map(|stderr| {
        let log_sink = Arc::clone(logs);
        let proc_sink = Arc::clone(process_lines);
        let prefix = kind.as_str().to_string();
        tauri::async_runtime::spawn(async move {
            let mut reader = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                let clean = strip_ansi_codes(&line);
                let trimmed = clean.trim();
                if !trimmed.is_empty() {
                    let formatted = format!("[{prefix}] {trimmed}");
                    push_proc_line(&proc_sink, &formatted);
                    push_log(&log_sink, formatted);
                }
            }
        })
    });

    Ok((child, job, stdout_task, stderr_task))
}

#[allow(clippy::too_many_arguments)]
pub fn spawn_core_process(
    kind: CoreKind,
    bin_path: &Path,
    config_path: &Path,
    config_json: &Value,
    mixed_port: u16,
    clash_port: u16,
    clash_secret: String,
    logs: Arc<Mutex<VecDeque<String>>>,
) -> Result<RunningCore, String> {
    let process_lines = Arc::new(Mutex::new(Vec::with_capacity(32)));
    let (child, job, stdout_task, stderr_task) =
        spawn_raw_child(kind, bin_path, config_path, config_json, &logs, &process_lines)?;

    Ok(RunningCore {
        kind,
        child: Some(child),
        _job: job,
        bridge_child: None,
        _bridge_job: None,
        expect_bridge: false,
        managed_via_helper: false,
        mixed_port,
        clash_port,
        clash_secret,
        started_at: Instant::now(),
        last_total_down: 0,
        last_total_up: 0,
        last_sample_at: Instant::now(),
        stdout_task,
        stderr_task,
        bridge_stdout_task: None,
        bridge_stderr_task: None,
        process_lines,
    })
}

/// Spawns Xray upstream bridge first (`socks-in`) followed by sing-box (`tun-in` -> `xray-bridge`)
/// so XHTTP / TLS-fragment Xray profiles operate natively across full Windows TUN mode.
#[allow(clippy::too_many_arguments)]
pub fn spawn_xray_tun_bridge_processes(
    singbox_bin: &Path,
    singbox_cfg_path: &Path,
    singbox_cfg: &Value,
    xray_bin: &Path,
    xray_cfg_path: &Path,
    xray_cfg: &Value,
    mixed_port: u16,
    clash_port: u16,
    clash_secret: String,
    logs: Arc<Mutex<VecDeque<String>>>,
) -> Result<RunningCore, String> {
    let process_lines = Arc::new(Mutex::new(Vec::with_capacity(48)));
    let (bridge_child, bridge_job, b_out, b_err) = spawn_raw_child(
        CoreKind::Xray,
        xray_bin,
        xray_cfg_path,
        xray_cfg,
        &logs,
        &process_lines,
    )?;

    let (child, job, s_out, s_err) = match spawn_raw_child(
        CoreKind::SingBox,
        singbox_bin,
        singbox_cfg_path,
        singbox_cfg,
        &logs,
        &process_lines,
    ) {
        Ok(res) => res,
        Err(e) => {
            let mut b = bridge_child;
            let _ = b.start_kill();
            return Err(e);
        }
    };

    Ok(RunningCore {
        kind: CoreKind::SingBox,
        child: Some(child),
        _job: job,
        bridge_child: Some(bridge_child),
        _bridge_job: bridge_job,
        expect_bridge: true,
        managed_via_helper: false,
        mixed_port,
        clash_port,
        clash_secret,
        started_at: Instant::now(),
        last_total_down: 0,
        last_total_up: 0,
        last_sample_at: Instant::now(),
        stdout_task: s_out,
        stderr_task: s_err,
        bridge_stdout_task: b_out,
        bridge_stderr_task: b_err,
        process_lines,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn spawn_helper_managed_core(
    kind: CoreKind,
    config_path: &Path,
    config_json: &Value,
    use_bridge: bool,
    bridge_config_path: Option<&Path>,
    bridge_config_json: Option<&Value>,
    mixed_port: u16,
    clash_port: u16,
    clash_secret: String,
) -> Result<RunningCore, String> {
    write_json_atomic(config_path, config_json)?;
    if let (Some(bp), Some(bj)) = (bridge_config_path, bridge_config_json) {
        write_json_atomic(bp, bj)?;
    }

    let resp = send_helper_command(HelperRequest::StartTun {
        core_kind: kind,
        use_bridge,
        config_path: config_path.display().to_string(),
        bridge_config_path: bridge_config_path.map(|p| p.display().to_string()),
    })?;
    if !resp.ok {
        return Err(resp
            .error
            .unwrap_or_else(|| "SutemiHelper failed to start TUN core".into()));
    }

    Ok(RunningCore {
        kind,
        child: None,
        _job: None,
        bridge_child: None,
        _bridge_job: None,
        expect_bridge: use_bridge,
        managed_via_helper: true,
        mixed_port,
        clash_port,
        clash_secret,
        started_at: Instant::now(),
        last_total_down: 0,
        last_total_up: 0,
        last_sample_at: Instant::now(),
        stdout_task: None,
        stderr_task: None,
        bridge_stdout_task: None,
        bridge_stderr_task: None,
        process_lines: Arc::new(Mutex::new(Vec::new())),
    })
}

pub async fn validate_singbox_config(bin_path: &Path, config_path: &Path) -> Result<(), String> {
    let mut cmd = Command::new(bin_path);
    cmd.arg("check")
        .arg("-c")
        .arg(config_path)
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    match tokio::time::timeout(Duration::from_secs(4), cmd.output()).await {
        Ok(Ok(out)) => {
            if out.status.success() {
                Ok(())
            } else {
                let stderr = String::from_utf8_lossy(&out.stderr);
                let stdout = String::from_utf8_lossy(&out.stdout);
                let detail = strip_ansi_codes(
                    stderr
                        .lines()
                        .chain(stdout.lines())
                        .rev()
                        .find(|l| !l.trim().is_empty())
                        .unwrap_or("configuration check failed")
                        .trim(),
                );
                Err(detail)
            }
        }
        Ok(Err(e)) => Err(format!("Failed to execute sing-box check: {e}")),
        Err(_) => Err("sing-box config check timed out".into()),
    }
}

pub async fn wait_for_core_ready(
    core: &mut RunningCore,
    client: &Client,
    _logs: &Arc<Mutex<VecDeque<String>>>,
    timeout_ms: u64,
) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let url = format!("{}/version", core.clash_base_url());
    let auth = format!("Bearer {}", core.clash_secret);

    while Instant::now() < deadline {
        if !core.is_alive() {
            core.flush_logs().await;
            let detail = core.last_exit_detail();
            return Err(format!("{} failed to start: {detail}", core.kind.as_str()));
        }

        match core.kind {
            CoreKind::SingBox => {
                if let Ok(resp) = client
                    .get(&url)
                    .header("Authorization", &auth)
                    .timeout(Duration::from_millis(600))
                    .send()
                    .await
                {
                    if resp.status().is_success() {
                        return Ok(());
                    }
                }
            }
            CoreKind::Xray => {
                let addr = core.proxy_endpoint();
                if tokio::time::timeout(
                    Duration::from_millis(400),
                    tokio::net::TcpStream::connect(&addr),
                )
                .await
                .map(|r| r.is_ok())
                .unwrap_or(false)
                {
                    return Ok(());
                }
            }
        }

        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    Err(format!(
        "{} did not become ready within {} ms",
        core.kind.as_str(),
        timeout_ms
    ))
}

pub async fn clash_switch_selector(
    client: &Client,
    clash_port: u16,
    secret: &str,
    selector_tag: &str,
    target_tag: &str,
) -> Result<u64, String> {
    let started = Instant::now();
    let url = format!(
        "http://127.0.0.1:{clash_port}/proxies/{}",
        url_encode_segment(selector_tag)
    );
    let resp = client
        .put(&url)
        .header("Authorization", format!("Bearer {secret}"))
        .json(&json!({ "name": target_tag }))
        .timeout(Duration::from_secs(2))
        .send()
        .await
        .map_err(|e| format!("Clash API selector switch failed: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!(
            "Clash API rejected switch {selector_tag} -> {target_tag} (HTTP {})",
            resp.status()
        ));
    }
    Ok(started.elapsed().as_millis() as u64)
}

pub async fn clash_test_delay(
    client: &Client,
    clash_port: u16,
    secret: &str,
    tag: &str,
    test_url: &str,
    timeout_ms: u64,
) -> Result<i64, String> {
    let url = format!(
        "http://127.0.0.1:{clash_port}/proxies/{}/delay?url={}&timeout={timeout_ms}",
        url_encode_segment(tag),
        url_encode_segment(test_url)
    );
    let resp = client
        .get(&url)
        .header("Authorization", format!("Bearer {secret}"))
        .timeout(Duration::from_millis(timeout_ms + 1200))
        .send()
        .await
        .map_err(|e| format!("Delay probe failed: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    let body: Value = resp
        .json()
        .await
        .map_err(|e| format!("Invalid delay response: {e}"))?;
    let delay = body
        .get("delay")
        .and_then(|d| d.as_i64())
        .ok_or_else(|| "Missing delay field".to_string())?;
    if delay <= 0 {
        return Err("Timeout".into());
    }
    Ok(delay)
}

pub async fn clash_close_all_connections(client: &Client, clash_port: u16, secret: &str) {
    let url = format!("http://127.0.0.1:{clash_port}/connections");
    let _ = client
        .delete(&url)
        .header("Authorization", format!("Bearer {secret}"))
        .timeout(Duration::from_millis(1500))
        .send()
        .await;
}

pub async fn clash_open_traffic_stream(
    client: &Client,
    clash_port: u16,
    secret: &str,
) -> Result<reqwest::Response, String> {
    let url = format!("http://127.0.0.1:{clash_port}/traffic");
    let resp = client
        .get(&url)
        .header("Authorization", format!("Bearer {secret}"))
        .send()
        .await
        .map_err(|e| format!("Clash API /traffic stream error: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("Clash API /traffic HTTP {}", resp.status()));
    }
    Ok(resp)
}

pub fn parse_traffic_chunk_line(line: &str) -> Option<(u64, u64)> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let body: Value = serde_json::from_str(trimmed).ok()?;
    let up = body.get("up").and_then(|v| v.as_u64()).unwrap_or(0);
    let down = body.get("down").and_then(|v| v.as_u64()).unwrap_or(0);
    Some((up, down))
}

fn url_encode_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_session_secret_returns_csprng_hex() {
        let s1 = generate_session_secret().expect("CSPRNG must succeed");
        let s2 = generate_session_secret().expect("CSPRNG must succeed");
        assert_eq!(s1.len(), 48);
        assert!(s1.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(s1, s2);
    }

    #[test]
    fn job_guard_rejects_zero_pid() {
        assert!(JobGuard::create_and_assign(0).is_err());
    }

    #[test]
    fn strip_ansi_codes_removes_sgr_sequences() {
        let raw = "\x1b[36mINFO\x1b[0m[0001] started \x1b[1;32mOK\x1b[0m";
        assert_eq!(strip_ansi_codes(raw), "INFO[0001] started OK");
        assert_eq!(strip_ansi_codes("plain log line"), "plain log line");
    }
}
