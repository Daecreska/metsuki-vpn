use std::sync::Arc;
use tokio::sync::Notify;

#[cfg(windows)]
mod win_net {
    use super::*;
    use std::ffi::c_void;
    use std::sync::OnceLock;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        CancelMibChangeNotify2, NotifyIpInterfaceChange, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
    };
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

    static DEBOUNCE_TX: OnceLock<Arc<Notify>> = OnceLock::new();

    unsafe extern "system" fn ip_interface_change_cb(
        _caller_context: *const c_void,
        _row: *const MIB_IPINTERFACE_ROW,
        _notification_type: MIB_NOTIFICATION_TYPE,
    ) {
        if let Some(n) = DEBOUNCE_TX.get() {
            n.notify_one();
        }
    }

    pub struct NetworkChangeGuard {
        handle: HANDLE,
    }

    unsafe impl Send for NetworkChangeGuard {}
    unsafe impl Sync for NetworkChangeGuard {}

    impl Drop for NetworkChangeGuard {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                unsafe {
                    let _ = CancelMibChangeNotify2(self.handle);
                }
            }
        }
    }

    pub fn start_monitor(wake_notify: Arc<Notify>) -> Option<NetworkChangeGuard> {
        let debounce_in = Arc::new(Notify::new());
        let _ = DEBOUNCE_TX.set(Arc::clone(&debounce_in));

        let out = Arc::clone(&wake_notify);
        tauri::async_runtime::spawn(async move {
            loop {
                debounce_in.notified().await;
                // Coalesce bursts of DHCP/adapter events within 600ms
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep(std::time::Duration::from_millis(600)) => break,
                        _ = debounce_in.notified() => {}
                    }
                }
                out.notify_one();
            }
        });

        let mut handle: HANDLE = std::ptr::null_mut();
        let status = unsafe {
            NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(ip_interface_change_cb),
                std::ptr::null(),
                0,
                &mut handle,
            )
        };
        if status == 0 && !handle.is_null() {
            Some(NetworkChangeGuard { handle })
        } else {
            None
        }
    }
}

#[cfg(not(windows))]
mod unix_net {
    use super::*;
    pub struct NetworkChangeGuard;

    pub fn start_monitor(_wake_notify: Arc<Notify>) -> Option<NetworkChangeGuard> {
        None
    }
}

#[cfg(windows)]
pub use win_net::{start_monitor, NetworkChangeGuard};
#[cfg(not(windows))]
pub use unix_net::{start_monitor, NetworkChangeGuard};
