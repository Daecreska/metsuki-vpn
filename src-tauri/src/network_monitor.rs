use std::sync::Arc;
use tokio::sync::Notify;

#[cfg(windows)]
mod win_net {
    use super::*;
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::OnceLock;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        CancelMibChangeNotify2, GetBestInterface, NotifyIpInterfaceChange, NotifyRouteChange2,
        MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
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

    unsafe extern "system" fn route_change_cb(
        _caller_context: *const c_void,
        _row: *const MIB_IPFORWARD_ROW2,
        _notification_type: MIB_NOTIFICATION_TYPE,
    ) {
        if let Some(n) = DEBOUNCE_TX.get() {
            n.notify_one();
        }
    }

    fn query_best_if_pair() -> (Option<u32>, Option<u32>) {
        let mut idx1: u32 = 0;
        let mut idx2: u32 = 0;
        let ok1 = unsafe { GetBestInterface(u32::from_ne_bytes([1, 1, 1, 1]), &mut idx1) == 0 };
        let ok2 = unsafe { GetBestInterface(u32::from_ne_bytes([8, 8, 8, 8]), &mut idx2) == 0 };
        (
            if ok1 && idx1 != 0 { Some(idx1) } else { None },
            if ok2 && idx2 != 0 { Some(idx2) } else { None },
        )
    }

    pub struct NetworkChangeGuard {
        interface_handle: HANDLE,
        route_handle: HANDLE,
        stop_flag: Arc<AtomicBool>,
    }

    unsafe impl Send for NetworkChangeGuard {}
    unsafe impl Sync for NetworkChangeGuard {}

    impl Drop for NetworkChangeGuard {
        fn drop(&mut self) {
            self.stop_flag.store(true, Ordering::Release);
            if !self.interface_handle.is_null() {
                unsafe {
                    let status = CancelMibChangeNotify2(self.interface_handle);
                    if status != 0 {
                        eprintln!(
                            "[Sutemi][net-monitor] CancelMibChangeNotify2(interface) error {status}"
                        );
                    }
                }
            }
            if !self.route_handle.is_null() {
                unsafe {
                    let status = CancelMibChangeNotify2(self.route_handle);
                    if status != 0 {
                        eprintln!(
                            "[Sutemi][net-monitor] CancelMibChangeNotify2(route) error {status}"
                        );
                    }
                }
            }
        }
    }

    pub fn start_monitor(wake_notify: Arc<Notify>) -> Option<NetworkChangeGuard> {
        let debounce_in = DEBOUNCE_TX
            .get_or_init(|| Arc::new(Notify::new()))
            .clone();
        let stop_flag = Arc::new(AtomicBool::new(false));

        let out = Arc::clone(&wake_notify);
        let debounce_worker = Arc::clone(&debounce_in);
        let worker_stop = Arc::clone(&stop_flag);
        tauri::async_runtime::spawn(async move {
            loop {
                tokio::select! {
                    _ = debounce_worker.notified() => {}
                    _ = tokio::time::sleep(std::time::Duration::from_secs(30)) => {
                        if worker_stop.load(Ordering::Acquire) {
                            break;
                        }
                        continue;
                    }
                }
                if worker_stop.load(Ordering::Acquire) {
                    break;
                }
                // Coalesce bursts of DHCP/adapter/route events within 600ms
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep(std::time::Duration::from_millis(600)) => break,
                        _ = debounce_worker.notified() => {}
                    }
                }
                if !worker_stop.load(Ordering::Acquire) {
                    out.notify_one();
                }
            }
        });

        let mut interface_handle: HANDLE = std::ptr::null_mut();
        let if_status = unsafe {
            NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(ip_interface_change_cb),
                std::ptr::null(),
                0,
                &mut interface_handle,
            )
        };
        if if_status != 0 {
            eprintln!("[Sutemi][net-monitor] NotifyIpInterfaceChange failed: {if_status}");
            interface_handle = std::ptr::null_mut();
        }

        let mut route_handle: HANDLE = std::ptr::null_mut();
        let route_status = unsafe {
            NotifyRouteChange2(
                AF_UNSPEC,
                Some(route_change_cb),
                std::ptr::null(),
                0,
                &mut route_handle,
            )
        };
        if route_status != 0 {
            eprintln!("[Sutemi][net-monitor] NotifyRouteChange2 failed: {route_status}");
            route_handle = std::ptr::null_mut();
        }

        // Lightweight fallback poll detects default-route/gateway switches even if callbacks fail
        let poll_stop = Arc::clone(&stop_flag);
        let poll_tx = Arc::clone(&debounce_in);
        tauri::async_runtime::spawn(async move {
            let mut last_pair = tauri::async_runtime::spawn_blocking(query_best_if_pair)
                .await
                .unwrap_or((None, None));
            while !poll_stop.load(Ordering::Acquire) {
                tokio::time::sleep(std::time::Duration::from_secs(25)).await;
                if poll_stop.load(Ordering::Acquire) {
                    break;
                }
                let next_pair = tauri::async_runtime::spawn_blocking(query_best_if_pair)
                    .await
                    .unwrap_or(last_pair);
                if next_pair != last_pair {
                    last_pair = next_pair;
                    poll_tx.notify_one();
                }
            }
        });

        if interface_handle.is_null() && route_handle.is_null() {
            eprintln!(
                "[Sutemi][net-monitor] Both Win32 MIB callbacks unavailable; relying on fallback route poll"
            );
        }

        Some(NetworkChangeGuard {
            interface_handle,
            route_handle,
            stop_flag,
        })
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
