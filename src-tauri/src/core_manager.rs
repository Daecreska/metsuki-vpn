use crate::state::write_json_atomic;
use crate::types::CoreKind;
use chrono::Utc;
use reqwest::Client;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::net::TcpListener;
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
    pub fn create_and_assign(pid: u32) -> Option<Self> {
        use std::mem::{size_of, zeroed};
        use std::ptr::null;
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
            SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        };
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
        };

        unsafe {
            let job = CreateJobObjectW(null(), null());
            if job.is_null() {
                return None;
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
                CloseHandle(job);
                return None;
            }

            let proc_handle = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid);
            if proc_handle.is_null() {
                CloseHandle(job);
                return None;
            }
            let assigned = AssignProcessToJobObject(job, proc_handle);
            CloseHandle(proc_handle);
            if assigned == 0 {
                CloseHandle(job);
                return None;
            }
            Some(Self { handle: job })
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
    pub fn create_and_assign(_pid: u32) -> Option<Self> {
        Some(Self)
    }
}

pub fn pick_free_port() -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("Failed to allocate free loopback port: {e}"))?;
    listener
        .local_addr()
        .map(|a| a.port())
        .map_err(|e| format!("Failed to inspect loopback port: {e}"))
}

pub fn generate_session_secret() -> String {
    let mut buf = [0u8; 24];
    if getrandom::getrandom(&mut buf).is_err() {
        let now = Utc::now().timestamp_nanos_opt().unwrap_or(0) as u64;
        for (i, b) in buf.iter_mut().enumerate() {
            *b = ((now.wrapping_mul(6364136223846793005).wrapping_add(i as u64)) >> 24) as u8;
        }
    }
    let mut hex = String::with_capacity(buf.len() * 2);
    for b in buf {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

pub fn build_local_api_client() -> Client {
    Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(6))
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
    pub child: Child,
    pub _job: Option<JobGuard>,
    pub mixed_port: u16,
    pub clash_port: u16,
    pub clash_secret: String,
    pub started_at: Instant,
    pub last_total_down: u64,
    pub last_total_up: u64,
    pub last_sample_at: Instant,
    pub stdout_task: Option<tauri::async_runtime::JoinHandle<()>>,
    pub stderr_task: Option<tauri::async_runtime::JoinHandle<()>>,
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
        matches!(self.child.try_wait(), Ok(None))
    }

    pub fn last_exit_detail(&mut self) -> String {
        let code_info = match self.child.try_wait() {
            Ok(Some(status)) => format!("exit {status}"),
            Ok(None) => "unexpected exit".to_string(),
            Err(e) => format!("wait error: {e}"),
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
        if let Some(h) = self.stderr_task.take() {
            let _ = tokio::time::timeout(Duration::from_millis(400), h).await;
        }
        if let Some(h) = self.stdout_task.take() {
            let _ = tokio::time::timeout(Duration::from_millis(250), h).await;
        }
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    pub async fn stop(&mut self) {
        let _ = self.child.start_kill();
        let _ = tokio::time::timeout(Duration::from_secs(2), self.child.wait()).await;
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

fn push_proc_line(buf: &Arc<Mutex<Vec<String>>>, line: &str) {
    if let Ok(mut guard) = buf.lock() {
        if guard.len() >= 60 {
            guard.remove(0);
        }
        guard.push(line.to_string());
    }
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
    write_json_atomic(config_path, config_json)?;

    let mut cmd = Command::new(bin_path);
    cmd.arg("run").arg("-c").arg(config_path);

    if let Some(parent) = bin_path.parent() {
        cmd.current_dir(parent);
    }

    cmd.stdin(Stdio::null())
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

    let job = child.id().and_then(JobGuard::create_and_assign);
    let process_lines = Arc::new(Mutex::new(Vec::with_capacity(32)));

    let stdout_task = child.stdout.take().map(|stdout| {
        let log_sink = Arc::clone(&logs);
        let proc_sink = Arc::clone(&process_lines);
        let prefix = kind.as_str().to_string();
        tauri::async_runtime::spawn(async move {
            let mut reader = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    let formatted = format!("[{prefix}] {trimmed}");
                    push_proc_line(&proc_sink, &formatted);
                    push_log(&log_sink, formatted);
                }
            }
        })
    });

    let stderr_task = child.stderr.take().map(|stderr| {
        let log_sink = Arc::clone(&logs);
        let proc_sink = Arc::clone(&process_lines);
        let prefix = kind.as_str().to_string();
        tauri::async_runtime::spawn(async move {
            let mut reader = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    let formatted = format!("[{prefix}] {trimmed}");
                    push_proc_line(&proc_sink, &formatted);
                    push_log(&log_sink, formatted);
                }
            }
        })
    });

    Ok(RunningCore {
        kind,
        child,
        _job: job,
        mixed_port,
        clash_port,
        clash_secret,
        started_at: Instant::now(),
        last_total_down: 0,
        last_total_up: 0,
        last_sample_at: Instant::now(),
        stdout_task,
        stderr_task,
        process_lines,
    })
}

pub async fn validate_singbox_config(bin_path: &Path, config_path: &Path) -> Result<(), String> {
    let mut cmd = Command::new(bin_path);
    cmd.arg("check")
        .arg("-c")
        .arg(config_path)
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
                let detail = stderr
                    .lines()
                    .chain(stdout.lines())
                    .rev()
                    .find(|l| !l.trim().is_empty())
                    .unwrap_or("configuration check failed")
                    .trim()
                    .to_string();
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

pub struct TrafficSnapshot {
    pub download_total: u64,
    pub upload_total: u64,
    pub active_connections: usize,
}

pub async fn clash_fetch_traffic(
    client: &Client,
    clash_port: u16,
    secret: &str,
) -> Result<TrafficSnapshot, String> {
    let url = format!("http://127.0.0.1:{clash_port}/connections");
    let resp = client
        .get(&url)
        .header("Authorization", format!("Bearer {secret}"))
        .timeout(Duration::from_secs(2))
        .send()
        .await
        .map_err(|e| format!("Clash API /connections error: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }

    let body: Value = resp
        .json()
        .await
        .map_err(|e| format!("Invalid /connections JSON: {e}"))?;

    let download_total = body
        .get("downloadTotal")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let upload_total = body
        .get("uploadTotal")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let active_connections = body
        .get("connections")
        .and_then(|c| c.as_array())
        .map(|a| a.len())
        .unwrap_or(0);

    Ok(TrafficSnapshot {
        download_total,
        upload_total,
        active_connections,
    })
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
