use crate::storage::{push_log, read_ui_state, update_ui_state, AppPaths, ProxyBackup};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

#[derive(Debug, Clone)]
pub struct RestoreOutcome {
    pub ok: bool,
    pub restored: bool,
    pub error: Option<String>,
}

pub fn assert_valid_endpoint(endpoint: &str) -> Result<(), String> {
    let s = endpoint.trim();
    if s.is_empty() {
        return Err(format!("Invalid proxy endpoint: {endpoint}"));
    }
    let (host, port_str) = if let Some(rest) = s.strip_prefix('[') {
        let close = rest.find("]:").ok_or_else(|| format!("Invalid proxy endpoint: {endpoint}"))?;
        let h = &rest[..close];
        if h.is_empty() || !h.chars().all(|c| c.is_ascii_hexdigit() || c == ':') {
            return Err(format!("Invalid proxy endpoint: {endpoint}"));
        }
        (h, &rest[close + 2..])
    } else {
        let colon = s.rfind(':').ok_or_else(|| format!("Invalid proxy endpoint: {endpoint}"))?;
        let h = &s[..colon];
        if h.is_empty() || !h.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') {
            return Err(format!("Invalid proxy endpoint: {endpoint}"));
        }
        (h, &s[colon + 1..])
    };
    let _ = host;
    let port: u32 = port_str.parse().map_err(|_| format!("Invalid proxy endpoint: {endpoint}"))?;
    if port < 1 || port > 65535 {
        return Err(format!("Invalid proxy endpoint: {endpoint}"));
    }
    Ok(())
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

    const REG_INET_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    const REG_RUNONCE_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\RunOnce";
    const RUNONCE_VALUE_NAME: &str = "SutemiProxyCleanup";
    const PROXY_OVERRIDE_VALUE: &str = "localhost;127.*;10.*;172.16.*;192.168.*;<local>";

    fn wininet_refresh() {
        unsafe {
            InternetSetOptionW(null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, null(), 0);
            InternetSetOptionW(null_mut(), INTERNET_OPTION_REFRESH, null(), 0);
        }
    }

    fn set_runonce_proxy_cleanup_sync(backup: Option<&ProxyBackup>) {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let enable_val = backup.map(|b| b.proxy_enable).unwrap_or(0);
        if enable_val != 0 {
            if let Ok(key) = hkcu.open_subkey_with_flags(REG_RUNONCE_SUBKEY, KEY_WRITE) {
                let _ = key.delete_value(RUNONCE_VALUE_NAME);
            }
            return;
        }
        let cmd = concat!(
            r#"cmd.exe /c reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyEnable /t REG_DWORD /d 0 /f >nul 2>&1 & "#,
            r#"reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyServer /f >nul 2>&1 & "#,
            r#"reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyOverride /f >nul 2>&1"#
        );
        if let Ok((key, _)) = hkcu.create_subkey_with_flags(REG_RUNONCE_SUBKEY, KEY_WRITE) {
            let _ = key.set_value(RUNONCE_VALUE_NAME, &cmd);
        }
    }

    pub fn clear_runonce_proxy_cleanup_sync() {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if let Ok(key) = hkcu.open_subkey_with_flags(REG_RUNONCE_SUBKEY, KEY_WRITE) {
            let _ = key.delete_value(RUNONCE_VALUE_NAME);
        }
    }

    fn read_current_proxy_backup() -> Result<ProxyBackup, String> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let key = match hkcu.open_subkey_with_flags(REG_INET_SUBKEY, KEY_READ) {
            Ok(k) => k,
            Err(_) => {
                return Ok(ProxyBackup {
                    proxy_enable: 0,
                    proxy_server: None,
                    proxy_override: None,
                });
            }
        };
        let proxy_enable: u32 = key.get_value("ProxyEnable").unwrap_or(0);
        let proxy_server: Option<String> = key
            .get_value::<String, _>("ProxyServer")
            .ok()
            .filter(|s| !s.is_empty());
        let proxy_override: Option<String> = key
            .get_value::<String, _>("ProxyOverride")
            .ok()
            .filter(|s| !s.is_empty());
        Ok(ProxyBackup {
            proxy_enable,
            proxy_server,
            proxy_override,
        })
    }

    fn write_restore_registry(backup: Option<&ProxyBackup>) -> Result<(), String> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let (key, _) = hkcu
            .create_subkey_with_flags(REG_INET_SUBKEY, KEY_READ | KEY_WRITE)
            .map_err(|e| format!("Registry open failed: {e}"))?;

        let enable_val = backup.map(|b| b.proxy_enable).unwrap_or(0);
        key.set_value("ProxyEnable", &enable_val)
            .map_err(|e| format!("ProxyEnable restore failed: {e}"))?;

        if let Some(server) = backup.and_then(|b| b.proxy_server.as_deref()).filter(|s| !s.is_empty()) {
            key.set_value("ProxyServer", &server)
                .map_err(|e| format!("ProxyServer restore failed: {e}"))?;
        } else {
            let _ = key.delete_value("ProxyServer");
        }

        if let Some(ov) = backup.and_then(|b| b.proxy_override.as_deref()).filter(|s| !s.is_empty()) {
            key.set_value("ProxyOverride", &ov)
                .map_err(|e| format!("ProxyOverride restore failed: {e}"))?;
        } else {
            let _ = key.delete_value("ProxyOverride");
        }

        let verify_enable: u32 = key.get_value("ProxyEnable").unwrap_or(u32::MAX);
        if verify_enable != enable_val {
            return Err("ProxyEnable verification failed".to_string());
        }
        if let Some(expected_server) = backup.and_then(|b| b.proxy_server.as_deref()).filter(|s| !s.is_empty()) {
            let actual: String = key.get_value("ProxyServer").unwrap_or_default();
            if actual != expected_server {
                return Err("ProxyServer verification failed".to_string());
            }
        } else if key.get_value::<String, _>("ProxyServer").is_ok() {
            return Err("ProxyServer removal verification failed".to_string());
        }

        clear_runonce_proxy_cleanup_sync();
        Ok(())
    }

    pub fn enable_system_proxy(
        paths: &AppPaths,
        endpoint: &str,
        system_proxy_active: &AtomicBool,
        logs: &Mutex<VecDeque<String>>,
    ) -> Result<(), String> {
        assert_valid_endpoint(endpoint)?;
        let saved = read_ui_state(paths);
        let backup = if let Some(existing) = saved.backup_proxy {
            update_ui_state(paths, Some(logs), |st| {
                st.proxy_active_by_us = true;
            })?;
            existing
        } else {
            let current = read_current_proxy_backup().map_err(|e| {
                format!("Cannot enable System Proxy: failed to back up Windows proxy settings ({e})")
            })?;
            let is_self_proxy = current.proxy_enable == 1
                && current.proxy_server.as_deref().map(str::trim) == Some(endpoint.trim());
            let clean_backup = if is_self_proxy {
                ProxyBackup {
                    proxy_enable: 0,
                    proxy_server: None,
                    proxy_override: None,
                }
            } else {
                current
            };
            let b_clone = clean_backup.clone();
            update_ui_state(paths, Some(logs), |st| {
                st.backup_proxy = Some(b_clone);
                st.proxy_active_by_us = true;
            })?;
            clean_backup
        };

        set_runonce_proxy_cleanup_sync(Some(&backup));

        let write_result: Result<(), String> = (|| {
            let hkcu = RegKey::predef(HKEY_CURRENT_USER);
            let (key, _) = hkcu
                .create_subkey_with_flags(REG_INET_SUBKEY, KEY_READ | KEY_WRITE)
                .map_err(|e| format!("Failed to open Internet Settings registry key: {e}"))?;
            key.set_value("ProxyEnable", &1u32)
                .map_err(|e| format!("Failed to set ProxyEnable: {e}"))?;
            key.set_value("ProxyServer", &endpoint)
                .map_err(|e| format!("Failed to set ProxyServer: {e}"))?;
            key.set_value("ProxyOverride", &PROXY_OVERRIDE_VALUE)
                .map_err(|e| format!("Failed to set ProxyOverride: {e}"))?;

            let verify_enable: u32 = key.get_value("ProxyEnable").unwrap_or(0);
            let verify_server: String = key.get_value("ProxyServer").unwrap_or_default();
            if verify_enable != 1 || verify_server != endpoint {
                return Err("Failed to verify Windows System Proxy registry values".to_string());
            }
            wininet_refresh();
            Ok(())
        })();

        match write_result {
            Ok(()) => {
                system_proxy_active.store(true, Ordering::SeqCst);
                push_log(logs, &format!("Windows System Proxy enabled -> {endpoint}"));
                Ok(())
            }
            Err(err) => {
                let _ = restore_system_proxy_sync(paths, system_proxy_active, Some(logs));
                Err(err)
            }
        }
    }

    pub fn restore_system_proxy_sync(
        paths: &AppPaths,
        system_proxy_active: &AtomicBool,
        logs: Option<&Mutex<VecDeque<String>>>,
    ) -> RestoreOutcome {
        let saved = read_ui_state(paths);
        if !saved.proxy_active_by_us && !system_proxy_active.load(Ordering::SeqCst) {
            clear_runonce_proxy_cleanup_sync();
            return RestoreOutcome {
                ok: true,
                restored: false,
                error: None,
            };
        }

        let mut last_err = None;
        for attempt in 1..=2 {
            match write_restore_registry(saved.backup_proxy.as_ref()) {
                Ok(()) => {
                    wininet_refresh();
                    system_proxy_active.store(false, Ordering::SeqCst);
                    let _ = update_ui_state(paths, logs, |st| {
                        st.proxy_active_by_us = false;
                        st.backup_proxy = None;
                    });
                    if let Some(l) = logs {
                        push_log(l, "Windows System Proxy restored");
                    }
                    return RestoreOutcome {
                        ok: true,
                        restored: true,
                        error: None,
                    };
                }
                Err(err) => {
                    if let Some(l) = logs {
                        push_log(
                            l,
                            &format!("Windows System Proxy restore attempt {attempt} failed: {err}"),
                        );
                    }
                    last_err = Some(err);
                }
            }
        }

        system_proxy_active.store(true, Ordering::SeqCst);
        RestoreOutcome {
            ok: false,
            restored: false,
            error: last_err.or_else(|| Some("Unknown registry error".to_string())),
        }
    }
}

#[cfg(not(windows))]
mod win_impl {
    use super::*;

    pub fn enable_system_proxy(
        _paths: &AppPaths,
        endpoint: &str,
        _system_proxy_active: &AtomicBool,
        _logs: &Mutex<VecDeque<String>>,
    ) -> Result<(), String> {
        assert_valid_endpoint(endpoint)
    }

    pub fn restore_system_proxy_sync(
        _paths: &AppPaths,
        _system_proxy_active: &AtomicBool,
        _logs: Option<&Mutex<VecDeque<String>>>,
    ) -> RestoreOutcome {
        RestoreOutcome {
            ok: true,
            restored: false,
            error: None,
        }
    }
}

pub fn enable_system_proxy(
    paths: &AppPaths,
    endpoint: &str,
    system_proxy_active: &AtomicBool,
    logs: &Mutex<VecDeque<String>>,
) -> Result<(), String> {
    win_impl::enable_system_proxy(paths, endpoint, system_proxy_active, logs)
}

pub fn restore_system_proxy_sync(
    paths: &AppPaths,
    system_proxy_active: &AtomicBool,
    logs: Option<&Mutex<VecDeque<String>>>,
) -> RestoreOutcome {
    win_impl::restore_system_proxy_sync(paths, system_proxy_active, logs)
}

pub fn restore_system_proxy_checked(
    paths: &AppPaths,
    system_proxy_active: &AtomicBool,
    logs: &Mutex<VecDeque<String>>,
    throw_on_error: bool,
) -> Result<RestoreOutcome, String> {
    let outcome = win_impl::restore_system_proxy_sync(paths, system_proxy_active, Some(logs));
    if !outcome.ok && throw_on_error {
        return Err(format!(
            "Failed to restore Windows System Proxy: {}",
            outcome.error.unwrap_or_else(|| "Unknown registry error".to_string())
        ));
    }
    Ok(outcome)
}
