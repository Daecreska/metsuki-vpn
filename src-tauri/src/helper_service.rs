use crate::types::CoreKind;
use serde::{Deserialize, Serialize};

pub const HELPER_PIPE_NAME: &str = r"\\.\pipe\SutemiHelper";
pub const HELPER_SERVICE_NAME: &str = "SutemiHelper";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum HelperRequest {
    Ping,
    QueryStatus,
    StartTun {
        core_kind: CoreKind,
        bin_path: String,
        config_path: String,
        bridge_bin_path: Option<String>,
        bridge_config_path: Option<String>,
    },
    StopTun,
    SetKillSwitch {
        enabled: bool,
        allow_lan: bool,
        singbox_path: Option<String>,
        xray_path: Option<String>,
        app_path: Option<String>,
    },
    EnsureFirewall {
        singbox_path: Option<String>,
        xray_path: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct HelperResponse {
    pub ok: bool,
    pub error: Option<String>,
    pub tun_running: bool,
    pub tun_pid: Option<u32>,
    pub wfp_active: bool,
}

#[cfg(windows)]
pub fn ensure_windows_firewall_rules_sync(singbox_path: Option<&str>, xray_path: Option<&str>) {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let add_rule = |name: &str, program: &str| {
        if !std::path::Path::new(program).exists() {
            return;
        }
        let check = Command::new("netsh")
            .args(["advfirewall", "firewall", "show", "rule", &format!("name={name}")])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status();
        if check.map(|s| s.success()).unwrap_or(false) {
            return;
        }
        let _ = Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={name}"),
                "dir=in",
                "action=allow",
                &format!("program={program}"),
                "enable=yes",
                "profile=any",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status();
    };

    if let Some(sb) = singbox_path {
        add_rule("Sutemi sing-box Core", sb);
    }
    if let Some(xr) = xray_path {
        add_rule("Sutemi Xray Core", xr);
    }
}

#[cfg(not(windows))]
pub fn ensure_windows_firewall_rules_sync(_singbox_path: Option<&str>, _xray_path: Option<&str>) {}

#[cfg(windows)]
mod win_helper {
    use super::*;
    use crate::core_manager::JobGuard;
    use crate::wfp_killswitch::{self, KillSwitchConfig, WfpKillSwitch};
    use std::ffi::OsStr;
    use std::fs::OpenOptions;
    use std::io::{BufRead, BufReader, Write};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::os::windows::process::CommandExt;
    use std::process::{Child, Command, Stdio};
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Mutex, OnceLock};
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::{FlushFileBuffers, PIPE_ACCESS_DUPLEX};
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE,
        PIPE_WAIT,
    };
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, RegisterServiceCtrlHandlerW,
        SetServiceStatus, StartServiceCtrlDispatcherW, SC_MANAGER_CONNECT, SERVICE_ACCEPT_SHUTDOWN,
        SERVICE_ACCEPT_STOP, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_QUERY_STATUS,
        SERVICE_RUNNING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED,
        SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    };
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    struct ServiceRuntimeState {
        child: Option<Child>,
        _job: Option<JobGuard>,
        bridge_child: Option<Child>,
        _bridge_job: Option<JobGuard>,
        wfp: Option<WfpKillSwitch>,
    }

    impl ServiceRuntimeState {
        fn stop_tun(&mut self) {
            if let Some(mut c) = self.bridge_child.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
            self._bridge_job = None;
            if let Some(mut c) = self.child.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
            self._job = None;
        }

        fn is_tun_alive(&mut self) -> Option<u32> {
            let Some(ref mut c) = self.child else {
                return None;
            };
            match c.try_wait() {
                Ok(None) => Some(c.id()),
                _ => {
                    self.stop_tun();
                    None
                }
            }
        }
    }

    static STOP_FLAG: AtomicBool = AtomicBool::new(false);
    static SERVICE_STATE: OnceLock<Mutex<ServiceRuntimeState>> = OnceLock::new();
    static STATUS_HANDLE: OnceLock<isize> = OnceLock::new();

    fn get_state() -> &'static Mutex<ServiceRuntimeState> {
        SERVICE_STATE.get_or_init(|| {
            Mutex::new(ServiceRuntimeState {
                child: None,
                _job: None,
                bridge_child: None,
                _bridge_job: None,
                wfp: None,
            })
        })
    }

    pub fn send_helper_command(req: HelperRequest) -> Result<HelperResponse, String> {
        let mut pipe = OpenOptions::new()
            .read(true)
            .write(true)
            .open(HELPER_PIPE_NAME)
            .map_err(|e| format!("SutemiHelper service unreachable: {e}"))?;
        let payload =
            serde_json::to_string(&req).map_err(|e| format!("Failed encoding helper cmd: {e}"))?;
        writeln!(pipe, "{payload}")
            .and_then(|_| pipe.flush())
            .map_err(|e| format!("Failed writing to SutemiHelper pipe: {e}"))?;

        let mut reader = BufReader::new(pipe);
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .map_err(|e| format!("Failed reading SutemiHelper reply: {e}"))?;
        serde_json::from_str::<HelperResponse>(line.trim())
            .map_err(|e| format!("Invalid SutemiHelper JSON reply: {e}"))
    }

    pub fn query_helper_status() -> (bool, bool) {
        if send_helper_command(HelperRequest::QueryStatus)
            .map(|r| r.ok)
            .unwrap_or(false)
        {
            return (true, true);
        }

        unsafe {
            let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
            if scm.is_null() {
                return (false, false);
            }
            let svc_name = to_wide_null(HELPER_SERVICE_NAME);
            let svc = OpenServiceW(scm, svc_name.as_ptr(), SERVICE_QUERY_STATUS);
            let installed = !svc.is_null();
            if installed {
                CloseServiceHandle(svc);
            }
            CloseServiceHandle(scm);
            (installed, false)
        }
    }

    pub fn install_helper_service_with_uac() -> Result<(), String> {
        let exe = std::env::current_exe()
            .map_err(|e| format!("Cannot locate Sutemi executable: {e}"))?;
        let verb = to_wide_null("runas");
        let file_w = to_wide_null(&exe.to_string_lossy());
        let params = to_wide_null("--install-helper");
        let dir = exe.parent().map(|p| to_wide_null(&p.to_string_lossy()));

        let res = unsafe {
            ShellExecuteW(
                null_mut(),
                verb.as_ptr(),
                file_w.as_ptr(),
                params.as_ptr(),
                dir.as_ref().map_or(null(), |d| d.as_ptr()),
                SW_HIDE,
            )
        };
        if (res as isize) <= 32 {
            return Err("UAC prompt cancelled or denied while installing SutemiHelper".into());
        }
        Ok(())
    }

    pub fn run_install_helper_elevated() -> i32 {
        let Ok(exe) = std::env::current_exe() else {
            return 1;
        };
        let bin_arg = format!("\"{}\" --helper-service", exe.display());

        let _ = Command::new("sc.exe")
            .args(["stop", HELPER_SERVICE_NAME])
            .creation_flags(CREATE_NO_WINDOW)
            .status();
        let _ = Command::new("sc.exe")
            .args(["delete", HELPER_SERVICE_NAME])
            .creation_flags(CREATE_NO_WINDOW)
            .status();

        std::thread::sleep(std::time::Duration::from_millis(350));

        let create_res = Command::new("sc.exe")
            .args([
                "create",
                HELPER_SERVICE_NAME,
                &format!("binPath= {bin_arg}"),
                "start= auto",
                "DisplayName= Sutemi VPN Helper",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status();

        let Ok(st) = create_res else {
            return 1;
        };
        if !st.success() {
            return 1;
        }

        let _ = Command::new("sc.exe")
            .args([
                "description",
                HELPER_SERVICE_NAME,
                "Allows Sutemi VPN to run TUN & WFP Kill Switch without UAC prompts",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status();

        let start_res = Command::new("sc.exe")
            .args(["start", HELPER_SERVICE_NAME])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status();

        if start_res.map(|s| s.success()).unwrap_or(false) {
            0
        } else {
            1
        }
    }

    fn spawn_service_process(bin_path: &str, args: &[&str]) -> Result<(Child, Option<JobGuard>), String> {
        let mut cmd = Command::new(bin_path);
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW);
        let child = cmd
            .spawn()
            .map_err(|e| format!("Failed spawning {bin_path}: {e}"))?;
        let job = JobGuard::create_and_assign(child.id());
        Ok((child, job))
    }

    fn handle_request(req: HelperRequest) -> HelperResponse {
        let mut st = get_state().lock().unwrap_or_else(|e| e.into_inner());
        match req {
            HelperRequest::Ping | HelperRequest::QueryStatus => {
                let pid = st.is_tun_alive();
                HelperResponse {
                    ok: true,
                    error: None,
                    tun_running: pid.is_some(),
                    tun_pid: pid,
                    wfp_active: st.wfp.is_some(),
                }
            }
            HelperRequest::EnsureFirewall {
                singbox_path,
                xray_path,
            } => {
                ensure_windows_firewall_rules_sync(singbox_path.as_deref(), xray_path.as_deref());
                let pid = st.is_tun_alive();
                HelperResponse {
                    ok: true,
                    error: None,
                    tun_running: pid.is_some(),
                    tun_pid: pid,
                    wfp_active: st.wfp.is_some(),
                }
            }
            HelperRequest::StopTun => {
                st.stop_tun();
                HelperResponse {
                    ok: true,
                    error: None,
                    tun_running: false,
                    tun_pid: None,
                    wfp_active: st.wfp.is_some(),
                }
            }
            HelperRequest::SetKillSwitch {
                enabled,
                allow_lan,
                singbox_path,
                xray_path,
                app_path,
            } => {
                st.wfp = None;
                let mut err = None;
                if enabled {
                    let cfg = KillSwitchConfig {
                        allow_lan,
                        singbox_path,
                        xray_path,
                        app_path,
                    };
                    match wfp_killswitch::activate(&cfg) {
                        Ok(guard) => st.wfp = Some(guard),
                        Err(e) => err = Some(e),
                    }
                }
                let pid = st.is_tun_alive();
                HelperResponse {
                    ok: err.is_none(),
                    error: err,
                    tun_running: pid.is_some(),
                    tun_pid: pid,
                    wfp_active: st.wfp.is_some(),
                }
            }
            HelperRequest::StartTun {
                core_kind,
                bin_path,
                config_path,
                bridge_bin_path,
                bridge_config_path,
            } => {
                st.stop_tun();
                ensure_windows_firewall_rules_sync(
                    (core_kind == CoreKind::SingBox)
                        .then_some(bin_path.as_str())
                        .or(bridge_bin_path.as_deref()),
                    (core_kind == CoreKind::Xray)
                        .then_some(bin_path.as_str())
                        .or(bridge_bin_path.as_deref()),
                );

                // If bridge_bin_path is present, start Xray first so SOCKS inbound is listening before sing-box TUN attaches
                if let (Some(bb), Some(bc)) = (bridge_bin_path.as_deref(), bridge_config_path.as_deref()) {
                    match spawn_service_process(bb, &["run", "-config", bc]) {
                        Ok((bchild, bjob)) => {
                            st.bridge_child = Some(bchild);
                            st._bridge_job = bjob;
                            std::thread::sleep(std::time::Duration::from_millis(250));
                        }
                        Err(e) => {
                            return HelperResponse {
                                ok: false,
                                error: Some(e),
                                tun_running: false,
                                tun_pid: None,
                                wfp_active: st.wfp.is_some(),
                            };
                        }
                    }
                }

                let args = match core_kind {
                    CoreKind::SingBox => vec!["run", "-c", config_path.as_str()],
                    CoreKind::Xray => vec!["run", "-config", config_path.as_str()],
                };
                match spawn_service_process(&bin_path, &args) {
                    Ok((child, job)) => {
                        let pid = child.id();
                        st.child = Some(child);
                        st._job = job;
                        HelperResponse {
                            ok: true,
                            error: None,
                            tun_running: true,
                            tun_pid: Some(pid),
                            wfp_active: st.wfp.is_some(),
                        }
                    }
                    Err(e) => {
                        st.stop_tun();
                        HelperResponse {
                            ok: false,
                            error: Some(e),
                            tun_running: false,
                            tun_pid: None,
                            wfp_active: st.wfp.is_some(),
                        }
                    }
                }
            }
        }
    }

    unsafe fn set_service_state(state: u32) {
        let Some(&raw_h) = STATUS_HANDLE.get() else {
            return;
        };
        let handle = raw_h as SERVICE_STATUS_HANDLE;
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: if state == SERVICE_RUNNING {
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
            } else {
                0
            },
            dwWin32ExitCode: 0,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: 0,
        };
        let _ = SetServiceStatus(handle, &status);
    }

    unsafe extern "system" fn service_ctrl_handler(control: u32) {
        if control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN {
            STOP_FLAG.store(true, Ordering::SeqCst);
            set_service_state(SERVICE_STOP_PENDING);
            // Wake any blocked ConnectNamedPipe
            let _ = OpenOptions::new().read(true).write(true).open(HELPER_PIPE_NAME);
        }
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
        let svc_w = to_wide_null(HELPER_SERVICE_NAME);
        let handle = RegisterServiceCtrlHandlerW(svc_w.as_ptr(), Some(service_ctrl_handler));
        if handle.is_null() {
            return;
        }
        let _ = STATUS_HANDLE.set(handle as isize);
        set_service_state(SERVICE_RUNNING);

        // Allow SYSTEM, Builtin Administrators, and Authenticated Users (desktop session) RW access
        let sddl_w = to_wide_null("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)");
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        let sd_ok =
            ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl_w.as_ptr(), 1, &mut sd, null_mut());
        let pipe_w = to_wide_null(HELPER_PIPE_NAME);

        while !STOP_FLAG.load(Ordering::SeqCst) {
            let mut sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: if sd_ok != 0 { sd } else { null_mut() },
                bInheritHandle: 0,
            };
            let pipe = CreateNamedPipeW(
                pipe_w.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                8,
                16384,
                16384,
                0,
                &mut sa,
            );
            if pipe == INVALID_HANDLE_VALUE || pipe.is_null() {
                std::thread::sleep(std::time::Duration::from_millis(250));
                continue;
            }

            let connected = ConnectNamedPipe(pipe, null_mut()) != 0
                || GetLastError() == ERROR_PIPE_CONNECTED;
            if !connected || STOP_FLAG.load(Ordering::SeqCst) {
                let _ = CloseHandle(pipe);
                continue;
            }

            let mut file = std::fs::File::from_raw_handle(pipe as _);
            let mut line = String::new();
            let mut reader = BufReader::new(&file);
            if reader.read_line(&mut line).is_ok() && !line.trim().is_empty() {
                let reply = match serde_json::from_str::<HelperRequest>(line.trim()) {
                    Ok(req) => handle_request(req),
                    Err(e) => HelperResponse {
                        ok: false,
                        error: Some(format!("Malformed helper request: {e}")),
                        ..Default::default()
                    },
                };
                if let Ok(json_line) = serde_json::to_string(&reply) {
                    let _ = writeln!(file, "{json_line}");
                    let _ = file.flush();
                }
            }
            let raw_h = file.as_raw_handle() as HANDLE;
            let _ = FlushFileBuffers(raw_h);
            let _ = DisconnectNamedPipe(raw_h);
            drop(file);
        }

        if !sd.is_null() {
            let _ = LocalFree(sd as _);
        }

        {
            let mut st = get_state().lock().unwrap_or_else(|e| e.into_inner());
            st.stop_tun();
            st.wfp = None;
        }
        set_service_state(SERVICE_STOPPED);
    }

    pub fn run_helper_service_dispatcher() -> i32 {
        unsafe {
            let mut svc_w = to_wide_null(HELPER_SERVICE_NAME);
            let table = [
                SERVICE_TABLE_ENTRYW {
                    lpServiceName: svc_w.as_mut_ptr(),
                    lpServiceProc: Some(service_main),
                },
                SERVICE_TABLE_ENTRYW {
                    lpServiceName: null_mut(),
                    lpServiceProc: None,
                },
            ];
            if StartServiceCtrlDispatcherW(table.as_ptr()) == 0 {
                1
            } else {
                0
            }
        }
    }
}

#[cfg(not(windows))]
mod unix_helper {
    use super::*;

    pub fn send_helper_command(_req: HelperRequest) -> Result<HelperResponse, String> {
        Err("SutemiHelper Windows service is only available on Windows".into())
    }

    pub fn query_helper_status() -> (bool, bool) {
        (false, false)
    }

    pub fn install_helper_service_with_uac() -> Result<(), String> {
        Err("SutemiHelper service installation is only available on Windows".into())
    }

    pub fn run_install_helper_elevated() -> i32 {
        1
    }

    pub fn run_helper_service_dispatcher() -> i32 {
        1
    }
}

#[cfg(windows)]
pub use win_helper::{
    install_helper_service_with_uac, query_helper_status, run_helper_service_dispatcher,
    run_install_helper_elevated, send_helper_command,
};
#[cfg(not(windows))]
pub use unix_helper::{
    install_helper_service_with_uac, query_helper_status, run_helper_service_dispatcher,
    run_install_helper_elevated, send_helper_command,
};
