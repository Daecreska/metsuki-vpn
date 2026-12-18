use std::path::Path;

#[derive(Debug, Clone)]
pub struct KillSwitchConfig {
    pub allow_lan: bool,
    pub singbox_path: Option<String>,
    pub xray_path: Option<String>,
    pub app_path: Option<String>,
}

#[cfg(windows)]
mod win_wfp {
    use super::*;
    use std::ffi::{c_void, OsStr};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceNameToLuidW;
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFreeMemory0,
        FwpmGetAppIdFromFileName0, FwpmSubLayerAdd0, FwpmTransactionAbort0,
        FwpmTransactionBegin0, FwpmTransactionCommit0, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT,
        FWP_BYTE_BLOB, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL,
        FWP_UINT16, FWP_UINT64, FWP_UINT8, FWP_V4_ADDR_AND_MASK, FWP_V6_ADDR_AND_MASK,
        FWP_VALUE0, FWP_VALUE0_0, FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID,
        FWPM_CONDITION_IP_LOCAL_INTERFACE, FWPM_CONDITION_IP_PROTOCOL,
        FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT,
        FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_CONDITION0,
        FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_SESSION0,
        FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0, FWP_BYTE_BLOB_TYPE,
    };

    // Sutemi WFP Sublayer UUID: {8C7A2B11-94F2-4E63-A821-7D5F0B91E401}
    const SUTEMI_SUBLAYER_GUID: GUID = GUID {
        data1: 0x8C7A_2B11,
        data2: 0x94F2,
        data3: 0x4E63,
        data4: [0xA8, 0x21, 0x7D, 0x5F, 0x0B, 0x91, 0xE4, 0x01],
    };

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    pub struct WfpKillSwitch {
        engine: HANDLE,
    }

    unsafe impl Send for WfpKillSwitch {}
    unsafe impl Sync for WfpKillSwitch {}

    impl Drop for WfpKillSwitch {
        fn drop(&mut self) {
            if !self.engine.is_null() {
                unsafe {
                    let _ = FwpmEngineClose0(self.engine);
                }
                self.engine = null_mut();
            }
        }
    }

    unsafe fn add_filter_v4_or_v6(
        engine: HANDLE,
        layer: GUID,
        name: &str,
        permit: bool,
        weight_val: u64,
        conditions: &mut [FWPM_FILTER_CONDITION0],
    ) -> Result<(), String> {
        let mut w = weight_val;
        let mut name_w = to_wide_null(name);
        let mut filter: FWPM_FILTER0 = std::mem::zeroed();
        filter.displayData = FWPM_DISPLAY_DATA0 {
            name: name_w.as_mut_ptr(),
            description: null_mut(),
        };
        filter.layerKey = layer;
        filter.subLayerKey = SUTEMI_SUBLAYER_GUID;
        filter.weight = FWP_VALUE0 {
            r#type: FWP_UINT64,
            Anonymous: FWP_VALUE0_0 { uint64: &mut w },
        };
        filter.action = FWPM_ACTION0 {
            r#type: if permit { FWP_ACTION_PERMIT } else { FWP_ACTION_BLOCK },
            Anonymous: std::mem::zeroed(),
        };
        filter.numFilterConditions = conditions.len() as u32;
        filter.filterCondition = if conditions.is_empty() {
            null_mut()
        } else {
            conditions.as_mut_ptr()
        };

        let mut filter_id: u64 = 0;
        let rc = FwpmFilterAdd0(engine, &filter, null_mut(), &mut filter_id);
        if rc != 0 {
            return Err(format!("FwpmFilterAdd0('{name}') failed with 0x{rc:08X}"));
        }
        Ok(())
    }

    unsafe fn permit_v4_cidr(
        engine: HANDLE,
        name: &str,
        addr_host: u32,
        mask_host: u32,
        weight: u64,
    ) -> Result<(), String> {
        let mut mask = FWP_V4_ADDR_AND_MASK {
            addr: addr_host,
            mask: mask_host,
        };
        let mut cond = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_V4_ADDR_MASK,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    v4AddrMask: &mut mask,
                },
            },
        };
        add_filter_v4_or_v6(
            engine,
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            name,
            true,
            weight,
            std::slice::from_mut(&mut cond),
        )
    }

    unsafe fn permit_app(engine: HANDLE, name: &str, exe_path: &str) -> Result<(), String> {
        if !Path::new(exe_path).exists() {
            return Ok(());
        }
        let path_w = to_wide_null(exe_path);
        let mut app_id: *mut FWP_BYTE_BLOB = null_mut();
        let rc = FwpmGetAppIdFromFileName0(path_w.as_ptr(), &mut app_id);
        if rc != 0 || app_id.is_null() {
            return Err(format!(
                "FwpmGetAppIdFromFileName0('{exe_path}') failed with 0x{rc:08X}"
            ));
        }

        let mut cond_v4 = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_APP_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_BYTE_BLOB_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_id },
            },
        };
        let r4 = add_filter_v4_or_v6(
            engine,
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            &format!("{name} v4"),
            true,
            100,
            std::slice::from_mut(&mut cond_v4),
        );

        let mut cond_v6 = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_APP_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_BYTE_BLOB_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_id },
            },
        };
        let r6 = add_filter_v4_or_v6(
            engine,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            &format!("{name} v6"),
            true,
            100,
            std::slice::from_mut(&mut cond_v6),
        );

        let mut app_id_ptr = app_id as *mut c_void;
        FwpmFreeMemory0(&mut app_id_ptr);
        r4?;
        r6
    }

    pub fn activate(cfg: &KillSwitchConfig) -> Result<WfpKillSwitch, String> {
        unsafe {
            let mut sub_name = to_wide_null("Sutemi WFP Kill Switch");
            let mut session: FWPM_SESSION0 = std::mem::zeroed();
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;
            session.displayData = FWPM_DISPLAY_DATA0 {
                name: sub_name.as_mut_ptr(),
                description: null_mut(),
            };

            let mut engine: HANDLE = null_mut();
            // RPC_C_AUTHN_WINNT = 10
            let rc = FwpmEngineOpen0(null(), 10, null(), &session, &mut engine);
            if rc != 0 || engine.is_null() {
                return Err(format!(
                    "WFP engine open requires Administrator privileges (0x{rc:08X})"
                ));
            }

            let guard = WfpKillSwitch { engine };

            let tx_rc = FwpmTransactionBegin0(engine, 0);
            if tx_rc != 0 {
                return Err(format!("FwpmTransactionBegin0 failed: 0x{tx_rc:08X}"));
            }

            let mut sublayer: FWPM_SUBLAYER0 = std::mem::zeroed();
            sublayer.subLayerKey = SUTEMI_SUBLAYER_GUID;
            sublayer.displayData = FWPM_DISPLAY_DATA0 {
                name: sub_name.as_mut_ptr(),
                description: null_mut(),
            };
            sublayer.weight = 0xFFFF;

            let sub_rc = FwpmSubLayerAdd0(engine, &sublayer, null_mut());
            if sub_rc != 0 {
                let _ = FwpmTransactionAbort0(engine);
                return Err(format!("FwpmSubLayerAdd0 failed: 0x{sub_rc:08X}"));
            }

            // 1. Permit loopback IPv4 (127.0.0.0/8) & IPv6 (::1/128)
            if let Err(e) = permit_v4_cidr(engine, "Sutemi Allow Loopback v4", 0x7F00_0000, 0xFF00_0000, 120) {
                let _ = FwpmTransactionAbort0(engine);
                return Err(e);
            }
            let mut v6_loopback = FWP_V6_ADDR_AND_MASK {
                addr: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                prefixLength: 128,
            };
            let mut cond_v6_loop = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_V6_ADDR_MASK,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        v6AddrMask: &mut v6_loopback,
                    },
                },
            };
            if let Err(e) = add_filter_v4_or_v6(
                engine,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                "Sutemi Allow Loopback v6",
                true,
                120,
                std::slice::from_mut(&mut cond_v6_loop),
            ) {
                let _ = FwpmTransactionAbort0(engine);
                return Err(e);
            }

            // 2. Permit DHCP (UDP port 67)
            let mut dhcp_conds = [
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT8,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint8: 17 },
                    },
                },
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint16: 67 },
                    },
                },
            ];
            let _ = add_filter_v4_or_v6(
                engine,
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                "Sutemi Allow DHCP",
                true,
                110,
                &mut dhcp_conds,
            );

            // 3. Permit RFC1918 LAN if allowed
            if cfg.allow_lan {
                let _ = permit_v4_cidr(engine, "Sutemi LAN 10/8", 0x0A00_0000, 0xFF00_0000, 90);
                let _ = permit_v4_cidr(engine, "Sutemi LAN 172.16/12", 0xAC10_0000, 0xFFF0_0000, 90);
                let _ = permit_v4_cidr(engine, "Sutemi LAN 192.168/16", 0xC0A8_0000, 0xFFFF_0000, 90);
            }

            // 4. Permit tunnel binaries + Sutemi executable
            if let Some(ref sb) = cfg.singbox_path {
                permit_app(engine, "Sutemi Allow sing-box", sb)?;
            }
            if let Some(ref xr) = cfg.xray_path {
                permit_app(engine, "Sutemi Allow xray", xr)?;
            }
            if let Some(ref app) = cfg.app_path {
                let _ = permit_app(engine, "Sutemi Allow app", app);
            }

            // 5. Permit traffic routed over sutemi-tun0 interface if adapter exists
            let tun_w = to_wide_null("sutemi-tun0");
            let mut luid: NET_LUID_LH = std::mem::zeroed();
            if ConvertInterfaceNameToLuidW(tun_w.as_ptr(), &mut luid) == 0 {
                let mut luid_u64 = luid.Value;
                let mut c4 = FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT64,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint64: &mut luid_u64 },
                    },
                };
                let _ = add_filter_v4_or_v6(
                    engine,
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    "Sutemi Allow TUN v4",
                    true,
                    95,
                    std::slice::from_mut(&mut c4),
                );
                let mut c6 = FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT64,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint64: &mut luid_u64 },
                    },
                };
                let _ = add_filter_v4_or_v6(
                    engine,
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    "Sutemi Allow TUN v6",
                    true,
                    95,
                    std::slice::from_mut(&mut c6),
                );
            }

            // 6. Catch-all outbound block outside tunnel
            if let Err(e) = add_filter_v4_or_v6(
                engine,
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                "Sutemi KillSwitch Block All v4",
                false,
                1,
                &mut [],
            ) {
                let _ = FwpmTransactionAbort0(engine);
                return Err(e);
            }
            if let Err(e) = add_filter_v4_or_v6(
                engine,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                "Sutemi KillSwitch Block All v6",
                false,
                1,
                &mut [],
            ) {
                let _ = FwpmTransactionAbort0(engine);
                return Err(e);
            }

            let commit_rc = FwpmTransactionCommit0(engine);
            if commit_rc != 0 {
                let _ = FwpmTransactionAbort0(engine);
                return Err(format!("FwpmTransactionCommit0 failed: 0x{commit_rc:08X}"));
            }

            Ok(guard)
        }
    }
}

#[cfg(not(windows))]
mod unix_wfp {
    use super::*;
    pub struct WfpKillSwitch;

    pub fn activate(_cfg: &KillSwitchConfig) -> Result<WfpKillSwitch, String> {
        Err("Windows Filtering Platform (WFP) Kill Switch is only available on Windows".into())
    }
}

#[cfg(windows)]
pub use win_wfp::{activate, WfpKillSwitch};
#[cfg(not(windows))]
pub use unix_wfp::{activate, WfpKillSwitch};
