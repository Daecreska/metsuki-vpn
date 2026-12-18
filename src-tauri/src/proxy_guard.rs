use crate::state::{read_json_file, resolve_local_data_dir, write_json_atomic};
use crate::types::{ProxyBackup, WindowsProxyInspection};
use chrono::Utc;
use std::fs;
use std::path::{Path, PathBuf};

const DEFAULT_BYPASS: &str = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;*.local;<local>";

pub fn is_loopback_proxy(server: &str) -> bool {
    let raw = server.trim();
    if raw.is_empty() {
        return false;
    }
    raw.split(';').any(|part| {
        let mut s = part.trim();
        if let Some((_, rhs)) = s.split_once('=') {
            s = rhs.trim();
        }
        if let Some((_, rhs)) = s.split_once("://") {
            s = rhs.trim();
        }
        let low = s.to_ascii_lowercase();
        low == "localhost"
            || low.starts_with("localhost:")
            || low.starts_with("localhost/")
            || low == "127.0.0.1"
            || low.starts_with("127.0.0.1:")
            || low.starts_with("127.0.0.1/")
            || low.starts_with("127.")
            || low == "[::1]"
            || low.starts_with("[::1]:")
            || low == "::1"
            || low.starts_with("::1:")
    })
}

pub fn extract_loopback_targets(server: &str) -> Vec<String> {
    let mut targets = Vec::new();
    for part in server.trim().split(';') {
        let mut s = part.trim();
        if s.is_empty() {
            continue;
        }
        if let Some((_, rhs)) = s.split_once('=') {
            s = rhs.trim();
        }
        if let Some((_, rhs)) = s.split_once("://") {
            s = rhs.trim();
        }
        if let Some((before_slash, _)) = s.split_once('/') {
            s = before_slash.trim();
        }
        let low = s.to_ascii_lowercase();
        let is_lb = low == "localhost"
            || low.starts_with("localhost:")
            || low == "127.0.0.1"
            || low.starts_with("127.0.0.1:")
            || low.starts_with("127.")
            || low == "[::1]"
            || low.starts_with("[::1]:")
            || low == "::1"
            || low.starts_with("::1:");
        if !is_lb {
            continue;
        }
        let addr = if s.starts_with('[') {
            if s.contains("]:") {
                s.to_string()
            } else {
                continue;
            }
        } else if low == "::1" {
            continue;
        } else if low.starts_with("::1:") {
            let port = &s[4..];
            if port.is_empty() {
                continue;
            }
            format!("[::1]:{port}")
        } else if s.contains(':') {
            s.to_string()
        } else {
            continue;
        };
        if !targets.contains(&addr) {
            targets.push(addr);
        }
    }
    targets
}

pub fn is_loopback_proxy_alive(server: &str, timeout_ms: u64) -> bool {
    use std::net::{TcpStream, ToSocketAddrs};
    use std::time::Duration;

    let timeout = Duration::from_millis(timeout_ms.max(20));
    for target in extract_loopback_targets(server) {
        if let Ok(addrs) = target.to_socket_addrs() {
            for addr in addrs {
                if TcpStream::connect_timeout(&addr, timeout).is_ok() {
                    return true;
                }
            }
        }
    }
    false
}

pub fn decide_loopback_restore(backup: &ProxyBackup, loopback_alive: bool) -> (u32, String) {
    let loopback = is_loopback_proxy(&backup.proxy_server);
    if loopback && !loopback_alive {
        (0u32, String::new())
    } else {
        (backup.proxy_enable, backup.proxy_server.clone())
    }
}

pub fn backup_file_path() -> PathBuf {
    resolve_local_data_dir()
        .join("Sutemi")
        .join("proxy-backup.json")
}

#[cfg(windows)]
mod win_impl {
    use super::*;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Networking::WinInet::{
        InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
    };
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
    use winreg::RegKey;

    const INTERNET_SETTINGS_PATH: &str =
        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    const RUN_ONCE_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\RunOnce";
    const RUN_ONCE_VALUE: &str = "SutemiProxyRecovery";

    fn notify_wininet() {
        unsafe {
            let _ = InternetSetOptionW(null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, null(), 0);
            let _ = InternetSetOptionW(null_mut(), INTERNET_OPTION_REFRESH, null(), 0);
        }
    }

    fn read_current_registry() -> Result<(u32, String, String, String), String> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let key = hkcu
            .open_subkey_with_flags(INTERNET_SETTINGS_PATH, KEY_READ)
            .map_err(|e| format!("Cannot read Internet Settings registry: {e}"))?;

        let enable: u32 = key.get_value("ProxyEnable").unwrap_or(0);
        let server: String = key.get_value("ProxyServer").unwrap_or_default();
        let override_list: String = key.get_value("ProxyOverride").unwrap_or_default();
        let auto_url: String = key.get_value("AutoConfigURL").unwrap_or_default();
        Ok((enable, server, override_list, auto_url))
    }

    fn register_run_once_recovery() {
        let exe = match std::env::current_exe() {
            Ok(p) => p,
            Err(_) => return,
        };
        let cmd = format!("\"{}\" --recover-proxy", exe.display());
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if let Ok((key, _)) = hkcu.create_subkey(RUN_ONCE_PATH) {
            let _ = key.set_value(RUN_ONCE_VALUE, &cmd);
        }
    }

    fn clear_run_once_recovery() {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if let Ok(key) = hkcu.open_subkey_with_flags(RUN_ONCE_PATH, KEY_WRITE) {
            let _ = key.delete_value(RUN_ONCE_VALUE);
        }
    }

    pub fn enable_system_proxy(backup_path: &Path, endpoint: &str) -> Result<(), String> {
        let (enable, server, override_list, auto_url) = read_current_registry()?;

        // Only snapshot original user settings if we do not already own an active backup.
        let existing: Option<ProxyBackup> = read_json_file(backup_path);
        if existing.is_none() {
            let backup = ProxyBackup {
                active_by_sutemi: true,
                proxy_enable: enable,
                proxy_server: server,
                proxy_override: override_list,
                auto_config_url: auto_url,
                saved_at: Utc::now().timestamp_millis(),
                pid: std::process::id(),
            };
            write_json_atomic(backup_path, &backup)?;
        }

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let key = hkcu
            .open_subkey_with_flags(INTERNET_SETTINGS_PATH, KEY_WRITE)
            .map_err(|e| format!("Cannot write Internet Settings registry: {e}"))?;

        let one: u32 = 1;
        key.set_value("ProxyEnable", &one)
            .map_err(|e| format!("Failed to set ProxyEnable: {e}"))?;
        key.set_value("ProxyServer", &endpoint)
            .map_err(|e| format!("Failed to set ProxyServer: {e}"))?;
        key.set_value("ProxyOverride", &DEFAULT_BYPASS)
            .map_err(|e| format!("Failed to set ProxyOverride: {e}"))?;
        let _ = key.delete_value("AutoConfigURL");

        register_run_once_recovery();
        notify_wininet();
        Ok(())
    }

    pub fn disable_and_restore_proxy(backup_path: &Path) -> Result<bool, String> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let key = hkcu
            .open_subkey_with_flags(INTERNET_SETTINGS_PATH, KEY_WRITE)
            .map_err(|e| format!("Cannot open Internet Settings registry: {e}"))?;

        let restored = if let Some(backup) = read_json_file::<ProxyBackup>(backup_path) {
            let loopback_alive = if is_loopback_proxy(&backup.proxy_server) {
                is_loopback_proxy_alive(&backup.proxy_server, 150)
            } else {
                false
            };
            let (orig_enable, orig_server) = decide_loopback_restore(&backup, loopback_alive);
            let _ = key.set_value("ProxyEnable", &orig_enable);
            let _ = key.set_value("ProxyServer", &orig_server);
            if backup.proxy_override.is_empty() {
                let _ = key.delete_value("ProxyOverride");
            } else {
                let _ = key.set_value("ProxyOverride", &backup.proxy_override);
            }
            if backup.auto_config_url.is_empty() {
                let _ = key.delete_value("AutoConfigURL");
            } else {
                let _ = key.set_value("AutoConfigURL", &backup.auto_config_url);
            }
            let _ = fs::remove_file(backup_path);
            true
        } else {
            let zero: u32 = 0;
            let _ = key.set_value("ProxyEnable", &zero);
            false
        };

        clear_run_once_recovery();
        notify_wininet();
        Ok(restored)
    }

    pub fn inspect_proxy(backup_path: &Path) -> WindowsProxyInspection {
        let (enable, server, override_list, auto_url) =
            read_current_registry().unwrap_or((0, String::new(), String::new(), String::new()));
        let enabled = enable != 0;
        let stuck_loopback = enabled && is_loopback_proxy(&server);
        WindowsProxyInspection {
            enabled,
            server,
            override_list,
            auto_config_url: auto_url,
            stuck_loopback,
            stale_backup_present: backup_path.exists(),
        }
    }
}

#[cfg(not(windows))]
mod unix_impl {
    use super::*;

    pub fn enable_system_proxy(backup_path: &Path, endpoint: &str) -> Result<(), String> {
        let backup = ProxyBackup {
            active_by_sutemi: true,
            proxy_enable: 0,
            proxy_server: endpoint.to_string(),
            proxy_override: DEFAULT_BYPASS.to_string(),
            auto_config_url: String::new(),
            saved_at: Utc::now().timestamp_millis(),
            pid: std::process::id(),
        };
        write_json_atomic(backup_path, &backup)
    }

    pub fn disable_and_restore_proxy(backup_path: &Path) -> Result<bool, String> {
        let existed = backup_path.exists();
        if existed {
            let _ = fs::remove_file(backup_path);
        }
        Ok(existed)
    }

    pub fn inspect_proxy(backup_path: &Path) -> WindowsProxyInspection {
        WindowsProxyInspection {
            enabled: false,
            server: String::new(),
            override_list: String::new(),
            auto_config_url: String::new(),
            stuck_loopback: false,
            stale_backup_present: backup_path.exists(),
        }
    }
}

pub fn enable_system_proxy(backup_path: &Path, endpoint: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        win_impl::enable_system_proxy(backup_path, endpoint)
    }
    #[cfg(not(windows))]
    {
        unix_impl::enable_system_proxy(backup_path, endpoint)
    }
}

pub fn disable_system_proxy(backup_path: &Path) -> Result<bool, String> {
    #[cfg(windows)]
    {
        win_impl::disable_and_restore_proxy(backup_path)
    }
    #[cfg(not(windows))]
    {
        unix_impl::disable_and_restore_proxy(backup_path)
    }
}

/// Called on startup (and via `--recover-proxy` RunOnce) to heal any proxy left behind by a crash/power-loss.
pub fn recover_stale_proxy_on_startup(backup_path: &Path) -> bool {
    if !backup_path.exists() {
        return false;
    }
    disable_system_proxy(backup_path).unwrap_or(false)
}

/// Panic-safe, signal-safe synchronous Deadman Switch restoration.
pub fn restore_proxy_emergency_sync() {
    let path = backup_file_path();
    if path.exists() {
        let _ = disable_system_proxy(&path);
    }
}

pub fn inspect_windows_proxy_state(backup_path: &Path) -> WindowsProxyInspection {
    #[cfg(windows)]
    {
        win_impl::inspect_proxy(backup_path)
    }
    #[cfg(not(windows))]
    {
        unix_impl::inspect_proxy(backup_path)
    }
}

#[cfg(windows)]
static SHUTDOWN_GUARD_STARTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

static WAKE_NOTIFIER: std::sync::OnceLock<std::sync::Arc<tokio::sync::Notify>> =
    std::sync::OnceLock::new();

pub fn set_wake_notifier(notify: std::sync::Arc<tokio::sync::Notify>) {
    let _ = WAKE_NOTIFIER.set(notify);
}

#[cfg(windows)]
pub fn install_console_ctrl_handler() {
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, RegisterClassW,
        TranslateMessage, MSG, WM_ENDSESSION, WM_QUERYENDSESSION, WNDCLASSW, WS_OVERLAPPED,
    };

    unsafe extern "system" fn handler(_ctrl_type: u32) -> i32 {
        restore_proxy_emergency_sync();
        0
    }

    unsafe {
        let _ = SetConsoleCtrlHandler(Some(handler), 1);
    }

    if SHUTDOWN_GUARD_STARTED
        .compare_exchange(
            false,
            true,
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
        )
        .is_ok()
    {
        let _ = std::thread::Builder::new()
            .name("sutemi-shutdown-guard".into())
            .spawn(|| unsafe {
                const WM_POWERBROADCAST: u32 = 0x0218;
                const PBT_APMRESUMESUSPEND: usize = 0x0007;
                const PBT_APMRESUMEAUTOMATIC: usize = 0x0012;

                unsafe extern "system" fn wnd_proc(
                    hwnd: HWND,
                    msg: u32,
                    wparam: WPARAM,
                    lparam: LPARAM,
                ) -> LRESULT {
                    match msg {
                        WM_QUERYENDSESSION => {
                            restore_proxy_emergency_sync();
                            1
                        }
                        WM_ENDSESSION => {
                            if wparam != 0 {
                                restore_proxy_emergency_sync();
                            }
                            0
                        }
                        WM_POWERBROADCAST => {
                            if wparam == PBT_APMRESUMESUSPEND || wparam == PBT_APMRESUMEAUTOMATIC {
                                if let Some(n) = WAKE_NOTIFIER.get() {
                                    n.notify_one();
                                }
                            }
                            1
                        }
                        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
                    }
                }

                let class_name: Vec<u16> = "SutemiShutdownGuardClass\0".encode_utf16().collect();
                let hinstance = GetModuleHandleW(std::ptr::null());
                let wc = WNDCLASSW {
                    style: 0,
                    lpfnWndProc: Some(wnd_proc),
                    cbClsExtra: 0,
                    cbWndExtra: 0,
                    hInstance: hinstance,
                    hIcon: std::ptr::null_mut(),
                    hCursor: std::ptr::null_mut(),
                    hbrBackground: std::ptr::null_mut(),
                    lpszMenuName: std::ptr::null(),
                    lpszClassName: class_name.as_ptr(),
                };
                if RegisterClassW(&wc) == 0 {
                    return;
                }
                let hwnd = CreateWindowExW(
                    0,
                    class_name.as_ptr(),
                    class_name.as_ptr(),
                    WS_OVERLAPPED,
                    0,
                    0,
                    0,
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    hinstance,
                    std::ptr::null(),
                );
                if hwnd.is_null() {
                    return;
                }
                let mut msg: MSG = std::mem::zeroed();
                while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            });
    }
}

#[cfg(not(windows))]
pub fn install_console_ctrl_handler() {}

#[cfg(test)]
mod tests {
    use super::{decide_loopback_restore, is_loopback_proxy, is_loopback_proxy_alive};
    use crate::types::ProxyBackup;
    use std::net::TcpListener;

    #[test]
    fn detects_loopback_proxy_variants() {
        assert!(is_loopback_proxy("127.0.0.1:10808"));
        assert!(is_loopback_proxy("localhost:7890"));
        assert!(is_loopback_proxy("[::1]:1080"));
        assert!(is_loopback_proxy("http=127.0.0.1:8080;https=127.0.0.1:8080"));
        assert!(is_loopback_proxy("socks=localhost:1080"));
        assert!(!is_loopback_proxy(""));
        assert!(!is_loopback_proxy("proxy.corp.local:8080"));
        assert!(!is_loopback_proxy("10.0.0.2:3128"));
    }

    #[test]
    fn loopback_restore_preserves_live_proxy_and_clears_dead_proxy() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback port");
        let port = listener.local_addr().expect("local addr").port();
        let endpoint = format!("http=127.0.0.1:{port};https=127.0.0.1:{port}");

        let backup = ProxyBackup {
            active_by_sutemi: true,
            proxy_enable: 1,
            proxy_server: endpoint.clone(),
            proxy_override: "<local>".into(),
            auto_config_url: String::new(),
            saved_at: 0,
            pid: 1,
        };

        assert!(is_loopback_proxy_alive(&endpoint, 150));
        let (en_alive, srv_alive) = decide_loopback_restore(&backup, true);
        assert_eq!(en_alive, 1);
        assert_eq!(srv_alive, endpoint);

        drop(listener);
        assert!(!is_loopback_proxy_alive(&endpoint, 150));
        let (en_dead, srv_dead) = decide_loopback_restore(&backup, false);
        assert_eq!(en_dead, 0);
        assert!(srv_dead.is_empty());

        let corp_backup = ProxyBackup {
            proxy_server: "proxy.corp.local:8080".into(),
            ..backup
        };
        let (en_corp, srv_corp) = decide_loopback_restore(&corp_backup, false);
        assert_eq!(en_corp, 1);
        assert_eq!(srv_corp, "proxy.corp.local:8080");
    }
}
