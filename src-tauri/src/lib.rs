mod checker;
mod commands;
mod country;
mod engine;
mod parser;
mod scanner;
mod storage;
mod types;
mod win_proxy;

use crate::engine::{
    handle_connect_inner, handle_disconnect_inner, handle_set_mode_inner, start_engine,
    stop_engine_gracefully, AppEngineState,
};
use crate::storage::resolve_paths;
use crate::types::{is_connected_state, NormalizedStatus};
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, RunEvent, WebviewWindowBuilder, WindowEvent};

const TRAY_ID: &str = "sutemi-tray";
const MENU_OPEN: &str = "tray_open";
const MENU_TOGGLE_CONN: &str = "tray_toggle_conn";
const MENU_MODE_PROXY: &str = "tray_mode_proxy";
const MENU_MODE_TUN: &str = "tray_mode_tun";
const MENU_QUIT: &str = "tray_quit";

static GLOBAL_ENGINE_STATE: OnceLock<Arc<AppEngineState>> = OnceLock::new();

#[cfg(windows)]
mod win_shutdown {
    use super::GLOBAL_ENGINE_STATE;
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::Console::{
        SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_CLOSE_EVENT, CTRL_C_EVENT, CTRL_LOGOFF_EVENT,
        CTRL_SHUTDOWN_EVENT,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, RegisterClassExW,
        TranslateMessage, MSG, WM_ENDSESSION, WM_QUERYENDSESSION, WNDCLASSEXW, WS_OVERLAPPED,
    };

    unsafe extern "system" fn console_ctrl_handler(ctrl_type: u32) -> i32 {
        match ctrl_type {
            CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT
            | CTRL_SHUTDOWN_EVENT => {
                if let Some(st) = GLOBAL_ENGINE_STATE.get() {
                    st.emergency_cleanup_sync();
                }
                1
            }
            _ => 0,
        }
    }

    unsafe extern "system" fn guard_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_QUERYENDSESSION => {
                if let Some(st) = GLOBAL_ENGINE_STATE.get() {
                    let paths = st.get_paths();
                    crate::win_proxy::restore_system_proxy_sync(
                        &paths,
                        &st.system_proxy_active,
                        Some(&st.logs),
                    );
                }
                1
            }
            WM_ENDSESSION => {
                if wparam != 0 {
                    if let Some(st) = GLOBAL_ENGINE_STATE.get() {
                        st.emergency_cleanup_sync();
                    }
                }
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    pub fn install_windows_shutdown_guards() {
        unsafe {
            let _ = SetConsoleCtrlHandler(Some(console_ctrl_handler), 1);
        }

        // Hidden top-level (non-HWND_MESSAGE) window receives OS WM_QUERYENDSESSION / WM_ENDSESSION
        // broadcasts even after the main WebView2 window has been destroyed to tray.
        std::thread::Builder::new()
            .name("sutemi-shutdown-guard".to_string())
            .spawn(|| unsafe {
                let class_name: Vec<u16> = "SutemiShutdownGuardWnd\0".encode_utf16().collect();
                let h_instance = GetModuleHandleW(null_mut());
                let wc = WNDCLASSEXW {
                    cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
                    style: 0,
                    lpfnWndProc: Some(guard_wnd_proc),
                    cbClsExtra: 0,
                    cbWndExtra: 0,
                    hInstance: h_instance,
                    hIcon: null_mut(),
                    hCursor: null_mut(),
                    hbrBackground: null_mut(),
                    lpszMenuName: null_mut(),
                    lpszClassName: class_name.as_ptr(),
                    hIconSm: null_mut(),
                };
                if RegisterClassExW(&wc) == 0 {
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
                    null_mut(),
                    null_mut(),
                    h_instance,
                    null_mut(),
                );
                if hwnd.is_null() {
                    return;
                }
                let mut msg: MSG = std::mem::zeroed();
                while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            })
            .ok();
    }
}

#[cfg(not(windows))]
mod win_shutdown {
    pub fn install_windows_shutdown_guards() {}
}

fn build_tray_menu(
    app: &AppHandle,
    status: &NormalizedStatus,
    mode: &str,
) -> tauri::Result<Menu<tauri::Wry>> {
    let is_connected = is_connected_state(&status.state);
    let conn_label = if is_connected {
        "Disconnect VPN"
    } else {
        "Connect fastest server"
    };
    let proxy_label = if mode == "proxy" {
        "✓ Mode: System Proxy"
    } else {
        "  Mode: System Proxy"
    };
    let tun_label = if mode == "tun" {
        "✓ Mode: TUN (entire PC)"
    } else {
        "  Mode: TUN (entire PC)"
    };

    let open_item = MenuItem::with_id(app, MENU_OPEN, "Open Sutemi", true, None::<&str>)?;
    let sep1 = PredefinedMenuItem::separator(app)?;
    let conn_item = MenuItem::with_id(app, MENU_TOGGLE_CONN, conn_label, true, None::<&str>)?;
    let mode_proxy = MenuItem::with_id(app, MENU_MODE_PROXY, proxy_label, true, None::<&str>)?;
    let mode_tun = MenuItem::with_id(app, MENU_MODE_TUN, tun_label, true, None::<&str>)?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, MENU_QUIT, "Quit completely", true, None::<&str>)?;

    Menu::with_items(
        app,
        &[
            &open_item,
            &sep1,
            &conn_item,
            &mode_proxy,
            &mode_tun,
            &sep2,
            &quit_item,
        ],
    )
}

fn sync_tray(app: &AppHandle, status: &NormalizedStatus, mode: &str) {
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        if let Ok(menu) = build_tray_menu(app, status, mode) {
            let _ = tray.set_menu(Some(menu));
        }
        let is_connected = is_connected_state(&status.state);
        let tip = if is_connected {
            let name = if status.running_name.is_empty() {
                "VPN"
            } else {
                status.running_name.as_str()
            };
            format!("Sutemi - Connected ({name})")
        } else {
            "Sutemi - Disconnected".to_string()
        };
        let _ = tray.set_tooltip(Some(&tip));
    }
}

pub fn show_or_recreate_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
        return;
    }

    let win_cfg = app.config().app.windows.first().cloned();
    let res = if let Some(cfg) = win_cfg {
        WebviewWindowBuilder::from_config(app, &cfg).and_then(|b| b.build())
    } else {
        WebviewWindowBuilder::new(app, "main", tauri::WebviewUrl::App("index.html".into()))
            .title("Sutemi")
            .inner_size(1060.0, 760.0)
            .min_inner_size(820.0, 620.0)
            .center()
            .build()
    };

    if let Ok(win) = res {
        let _ = win.show();
        let _ = win.set_focus();
    }
}

fn setup_tray(app: &AppHandle, state: Arc<AppEngineState>) -> tauri::Result<()> {
    let icon_bytes = include_bytes!("../icons/32x32.png");
    let tray_icon_img = Image::from_bytes(icon_bytes)?;
    let (status, mode) = {
        let r = state.runtime.lock().unwrap();
        (r.cached_status.clone(), r.current_mode.clone())
    };
    let menu = build_tray_menu(app, &status, &mode)?;

    let st_menu = Arc::clone(&state);
    let st_icon = Arc::clone(&state);

    let _tray = TrayIconBuilder::with_id(TRAY_ID)
        .icon(tray_icon_img)
        .tooltip("Sutemi - Disconnected")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(move |app_handle, event| {
            let id = event.id().as_ref();
            match id {
                MENU_OPEN => {
                    show_or_recreate_main_window(app_handle);
                }
                MENU_TOGGLE_CONN => {
                    let st = Arc::clone(&st_menu);
                    tauri::async_runtime::spawn(async move {
                        let _lock = st.mutation_lock.lock().await;
                        let is_conn = {
                            let r = st.runtime.lock().unwrap();
                            is_connected_state(&r.cached_status.state)
                        };
                        let _ = if is_conn {
                            handle_disconnect_inner(&st).await
                        } else {
                            handle_connect_inner(&st, None).await
                        };
                        st.broadcast_state();
                    });
                }
                MENU_MODE_PROXY => {
                    let st = Arc::clone(&st_menu);
                    tauri::async_runtime::spawn(async move {
                        let _lock = st.mutation_lock.lock().await;
                        let _ = handle_set_mode_inner(&st, "proxy").await;
                        st.broadcast_state();
                    });
                }
                MENU_MODE_TUN => {
                    let st = Arc::clone(&st_menu);
                    tauri::async_runtime::spawn(async move {
                        let _lock = st.mutation_lock.lock().await;
                        let _ = handle_set_mode_inner(&st, "tun").await;
                        st.broadcast_state();
                    });
                }
                MENU_QUIT => {
                    st_menu.is_quitting.store(true, Ordering::SeqCst);
                    st_menu.emergency_cleanup_sync();
                    app_handle.exit(0);
                }
                _ => {}
            }
        })
        .on_tray_icon_event(move |tray_icon, event| {
            let _ = &st_icon;
            match event {
                TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                }
                | TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } => {
                    show_or_recreate_main_window(tray_icon.app_handle());
                }
                _ => {}
            }
        })
        .build(app)?;

    Ok(())
}

pub fn run() {
    let initial_paths = resolve_paths(None);
    let engine_state = AppEngineState::new(initial_paths);
    let _ = GLOBAL_ENGINE_STATE.set(Arc::clone(&engine_state));
    win_shutdown::install_windows_shutdown_guards();

    let st_setup = Arc::clone(&engine_state);
    let st_run = Arc::clone(&engine_state);

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_or_recreate_main_window(app);
        }))
        .plugin(tauri_plugin_clipboard_manager::init())
        .manage(Arc::clone(&engine_state))
        .invoke_handler(tauri::generate_handler![
            commands::app_get_state,
            commands::app_refresh,
            commands::app_live,
            commands::app_connect,
            commands::app_disconnect,
            commands::app_set_mode,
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
        ])
        .setup(move |app| {
            let handle = app.handle().clone();
            st_setup.set_app_handle(handle.clone());
            {
                let mut cb_guard = st_setup.tray_sync_cb.lock().unwrap();
                *cb_guard = Some(Arc::new(|app_h, st, mode| {
                    sync_tray(app_h, st, mode);
                }));
            }

            if let Err(err) = setup_tray(&handle, Arc::clone(&st_setup)) {
                st_setup.add_log(&format!("Tray setup warning: {err}"));
            }

            let st_boot = Arc::clone(&st_setup);
            tauri::async_runtime::spawn(async move {
                let _lock = st_boot.mutation_lock.lock().await;
                start_engine(&st_boot).await;
            });

            Ok(())
        })
        .on_window_event(|window, event| {
            if window.label() == "main" {
                if let WindowEvent::CloseRequested { .. } = event {
                    // Do not call prevent_close(): destroying the WebView2 window reduces
                    // resident RAM near zero while RunEvent::ExitRequested keeps tray alive.
                }
            }
        })
        .build(tauri::generate_context!())
        .expect("error while building Sutemi Tauri application");

    app.run(move |_app_handle, event| match event {
        RunEvent::ExitRequested { api, .. } => {
            if !st_run.is_quitting.load(Ordering::SeqCst) {
                api.prevent_exit();
            } else {
                st_run.emergency_cleanup_sync();
            }
        }
        RunEvent::Exit => {
            st_run.is_quitting.store(true, Ordering::SeqCst);
            let st_shutdown = Arc::clone(&st_run);
            tauri::async_runtime::block_on(async move {
                let _ = tokio::time::timeout(
                    std::time::Duration::from_millis(2500),
                    stop_engine_gracefully(&st_shutdown),
                )
                .await;
            });
            st_run.emergency_cleanup_sync();
        }
        _ => {}
    });
}
