use std::net::{IpAddr, SocketAddr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointPortRange {
    pub ip: IpAddr,
    pub port_start: u16,
    pub port_end: u16,
}

#[derive(Debug, Clone, Default)]
pub struct KillSwitchConfig {
    pub allow_lan: bool,
    pub singbox_path: Option<String>,
    pub xray_path: Option<String>,
    pub server_endpoints: Vec<SocketAddr>,
    pub port_ranges: Vec<EndpointPortRange>,
    pub dns_servers: Vec<IpAddr>,
    pub expect_tun_interface: bool,
}

pub fn parse_port_range_spec(spec: &str) -> Option<(u16, u16)> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return None;
    }
    let sep = if trimmed.contains('-') {
        '-'
    } else if trimmed.contains(':') {
        ':'
    } else {
        return trimmed.parse::<u16>().ok().filter(|&p| p > 0).map(|p| (p, p));
    };
    let (a, b) = trimmed.split_once(sep)?;
    let start = a.trim().parse::<u16>().ok()?;
    let end = b.trim().parse::<u16>().ok()?;
    if start == 0 || end == 0 || start > end {
        return None;
    }
    Some((start, end))
}

pub fn parse_socket_addrs(raw: &[String]) -> Result<Vec<SocketAddr>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for item in raw {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let addr: SocketAddr = trimmed
            .parse()
            .map_err(|_| format!("Invalid endpoint SocketAddr '{trimmed}' for WFP rule"))?;
        if !out.contains(&addr) {
            out.push(addr);
        }
    }
    Ok(out)
}

pub fn ipv4_to_u32_host(ip: std::net::Ipv4Addr) -> u32 {
    u32::from_be_bytes(ip.octets())
}

#[cfg(windows)]
mod win_wfp {
    use super::*;
    use std::ffi::{c_void, OsStr};
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr::{null, null_mut};
    use std::time::{Duration, Instant};
    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceNameToLuidW;
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterGetById0, FwpmFreeMemory0,
        FwpmGetAppIdFromFileName0, FwpmSubLayerAdd0, FwpmTransactionAbort0,
        FwpmTransactionBegin0, FwpmTransactionCommit0, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT,
        FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0,
        FWP_MATCH_EQUAL, FWP_MATCH_RANGE, FWP_RANGE0, FWP_RANGE_TYPE, FWP_UINT16, FWP_UINT64,
        FWP_UINT8, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK,
        FWP_VALUE0, FWP_VALUE0_0, FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID,
        FWPM_CONDITION_IP_LOCAL_INTERFACE, FWPM_CONDITION_IP_PROTOCOL,
        FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0,
        FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0,
    };

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    fn random_sublayer_guid() -> Result<GUID, String> {
        let mut raw = [0u8; 16];
        getrandom::getrandom(&mut raw)
            .map_err(|e| format!("CSPRNG unavailable for WFP sublayer GUID: {e}"))?;
        let data1 = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let data2 = u16::from_le_bytes([raw[4], raw[5]]);
        let data3 = (u16::from_le_bytes([raw[6], raw[7]]) & 0x0FFF) | 0x4000;
        let mut data4 = [
            raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
        ];
        data4[0] = (data4[0] & 0x3F) | 0x80;
        Ok(GUID {
            data1,
            data2,
            data3,
            data4,
        })
    }

    pub struct WfpKillSwitch {
        engine: HANDLE,
        block_v4_filter_id: u64,
        block_v6_filter_id: u64,
    }

    unsafe impl Send for WfpKillSwitch {}
    unsafe impl Sync for WfpKillSwitch {}

    impl WfpKillSwitch {
        pub fn verify_active(&self) -> bool {
            if self.engine.is_null() || self.block_v4_filter_id == 0 || self.block_v6_filter_id == 0
            {
                return false;
            }
            unsafe {
                let mut f4: *mut FWPM_FILTER0 = null_mut();
                let rc4 = FwpmFilterGetById0(self.engine, self.block_v4_filter_id, &mut f4);
                if !f4.is_null() {
                    let mut p = f4 as *mut c_void;
                    FwpmFreeMemory0(&mut p);
                }
                if rc4 != 0 {
                    return false;
                }

                let mut f6: *mut FWPM_FILTER0 = null_mut();
                let rc6 = FwpmFilterGetById0(self.engine, self.block_v6_filter_id, &mut f6);
                if !f6.is_null() {
                    let mut p = f6 as *mut c_void;
                    FwpmFreeMemory0(&mut p);
                }
                rc6 == 0
            }
        }
    }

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

    unsafe fn add_filter(
        engine: HANDLE,
        sublayer_key: GUID,
        layer: GUID,
        name: &str,
        permit: bool,
        weight_val: u64,
        conditions: &mut [FWPM_FILTER_CONDITION0],
    ) -> Result<u64, String> {
        let mut w = weight_val;
        let mut name_w = to_wide_null(name);
        let mut filter: FWPM_FILTER0 = std::mem::zeroed();
        filter.displayData = FWPM_DISPLAY_DATA0 {
            name: name_w.as_mut_ptr(),
            description: null_mut(),
        };
        filter.layerKey = layer;
        filter.subLayerKey = sublayer_key;
        filter.weight = FWP_VALUE0 {
            r#type: FWP_UINT64,
            Anonymous: FWP_VALUE0_0 { uint64: &mut w },
        };
        filter.action = FWPM_ACTION0 {
            r#type: if permit {
                FWP_ACTION_PERMIT
            } else {
                FWP_ACTION_BLOCK
            },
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
        Ok(filter_id)
    }

    unsafe fn permit_v4_cidr(
        engine: HANDLE,
        sublayer_key: GUID,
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
                r#type: FWP_V4_ADDR_MASK,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    v4AddrMask: &mut mask,
                },
            },
        };
        add_filter(
            engine,
            sublayer_key,
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            name,
            true,
            weight,
            std::slice::from_mut(&mut cond),
        )
        .map(|_| ())
    }

    unsafe fn permit_v6_cidr(
        engine: HANDLE,
        sublayer_key: GUID,
        name: &str,
        addr: [u8; 16],
        prefix_len: u8,
        weight: u64,
    ) -> Result<(), String> {
        let mut mask = FWP_V6_ADDR_AND_MASK {
            addr,
            prefixLength: prefix_len,
        };
        let mut cond = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_V6_ADDR_MASK,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    v6AddrMask: &mut mask,
                },
            },
        };
        add_filter(
            engine,
            sublayer_key,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            name,
            true,
            weight,
            std::slice::from_mut(&mut cond),
        )
        .map(|_| ())
    }

    unsafe fn permit_app_endpoints(
        engine: HANDLE,
        sublayer_key: GUID,
        label: &str,
        exe_path: &str,
        endpoints: &[SocketAddr],
    ) -> Result<(), String> {
        if endpoints.is_empty() || !Path::new(exe_path).is_file() {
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

        let res = (|| -> Result<(), String> {
            for (idx, ep) in endpoints.iter().enumerate() {
                let port = ep.port();
                match ep.ip() {
                    IpAddr::V4(v4) => {
                        let mut addr_mask = FWP_V4_ADDR_AND_MASK {
                            addr: ipv4_to_u32_host(v4),
                            mask: 0xFFFF_FFFF,
                        };
                        let mut conds = [
                            FWPM_FILTER_CONDITION0 {
                                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                                matchType: FWP_MATCH_EQUAL,
                                conditionValue: FWP_CONDITION_VALUE0 {
                                    r#type: FWP_BYTE_BLOB_TYPE,
                                    Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_id },
                                },
                            },
                            FWPM_FILTER_CONDITION0 {
                                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                                matchType: FWP_MATCH_EQUAL,
                                conditionValue: FWP_CONDITION_VALUE0 {
                                    r#type: FWP_V4_ADDR_MASK,
                                    Anonymous: FWP_CONDITION_VALUE0_0 {
                                        v4AddrMask: &mut addr_mask,
                                    },
                                },
                            },
                            FWPM_FILTER_CONDITION0 {
                                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                                matchType: FWP_MATCH_EQUAL,
                                conditionValue: FWP_CONDITION_VALUE0 {
                                    r#type: FWP_UINT16,
                                    Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
                                },
                            },
                        ];
                        add_filter(
                            engine,
                            sublayer_key,
                            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                            &format!("{label} v4 #{idx}"),
                            true,
                            105,
                            &mut conds,
                        )?;
                    }
                    IpAddr::V6(v6) => {
                        let mut addr_mask = FWP_V6_ADDR_AND_MASK {
                            addr: v6.octets(),
                            prefixLength: 128,
                        };
                        let mut conds = [
                            FWPM_FILTER_CONDITION0 {
                                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                                matchType: FWP_MATCH_EQUAL,
                                conditionValue: FWP_CONDITION_VALUE0 {
                                    r#type: FWP_BYTE_BLOB_TYPE,
                                    Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_id },
                                },
                            },
                            FWPM_FILTER_CONDITION0 {
                                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                                matchType: FWP_MATCH_EQUAL,
                                conditionValue: FWP_CONDITION_VALUE0 {
                                    r#type: FWP_V6_ADDR_MASK,
                                    Anonymous: FWP_CONDITION_VALUE0_0 {
                                        v6AddrMask: &mut addr_mask,
                                    },
                                },
                            },
                            FWPM_FILTER_CONDITION0 {
                                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                                matchType: FWP_MATCH_EQUAL,
                                conditionValue: FWP_CONDITION_VALUE0 {
                                    r#type: FWP_UINT16,
                                    Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
                                },
                            },
                        ];
                        add_filter(
                            engine,
                            sublayer_key,
                            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                            &format!("{label} v6 #{idx}"),
                            true,
                            105,
                            &mut conds,
                        )?;
                    }
                }
            }
            Ok(())
        })();

        let mut app_id_ptr = app_id as *mut c_void;
        FwpmFreeMemory0(&mut app_id_ptr);
        res
    }

    unsafe fn permit_app_port_ranges(
        engine: HANDLE,
        sublayer_key: GUID,
        label: &str,
        exe_path: &str,
        ranges: &[EndpointPortRange],
    ) -> Result<(), String> {
        if ranges.is_empty() || !Path::new(exe_path).is_file() {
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

        let res = (|| -> Result<(), String> {
            for (idx, r) in ranges.iter().enumerate() {
                if r.port_start == 0 || r.port_end < r.port_start {
                    continue;
                }
                let mut port_range = FWP_RANGE0 {
                    valueLow: FWP_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_VALUE0_0 {
                            uint16: r.port_start,
                        },
                    },
                    valueHigh: FWP_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_VALUE0_0 { uint16: r.port_end },
                    },
                };
                match r.ip {
                    IpAddr::V4(v4) => {
                        let mut addr_mask = FWP_V4_ADDR_AND_MASK {
                            addr: ipv4_to_u32_host(v4),
                            mask: 0xFFFF_FFFF,
                        };
                        let mut conds = [
                            FWPM_FILTER_CONDITION0 {
                                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                                matchType: FWP_MATCH_EQUAL,
                                conditionValue: FWP_CONDITION_VALUE0 {
                                    r#type: FWP_BYTE_BLOB_TYPE,
                                    Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_id },
                                },
                            },
                            FWPM_FILTER_CONDITION0 {
                                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                                matchType: FWP_MATCH_EQUAL,
                                conditionValue: FWP_CONDITION_VALUE0 {
                                    r#type: FWP_V4_ADDR_MASK,
                                    Anonymous: FWP_CONDITION_VALUE0_0 {
                                        v4AddrMask: &mut addr_mask,
                                    },
                                },
                            },
                            FWPM_FILTER_CONDITION0 {
                                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                                matchType: FWP_MATCH_RANGE,
                                conditionValue: FWP_CONDITION_VALUE0 {
                                    r#type: FWP_RANGE_TYPE,
                                    Anonymous: FWP_CONDITION_VALUE0_0 {
                                        rangeValue: &mut port_range,
                                    },
                                },
                            },
                        ];
                        add_filter(
                            engine,
                            sublayer_key,
                            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                            &format!("{label} range v4 #{idx}"),
                            true,
                            104,
                            &mut conds,
                        )?;
                    }
                    IpAddr::V6(v6) => {
                        let mut addr_mask = FWP_V6_ADDR_AND_MASK {
                            addr: v6.octets(),
                            prefixLength: 128,
                        };
                        let mut conds = [
                            FWPM_FILTER_CONDITION0 {
                                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                                matchType: FWP_MATCH_EQUAL,
                                conditionValue: FWP_CONDITION_VALUE0 {
                                    r#type: FWP_BYTE_BLOB_TYPE,
                                    Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_id },
                                },
                            },
                            FWPM_FILTER_CONDITION0 {
                                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                                matchType: FWP_MATCH_EQUAL,
                                conditionValue: FWP_CONDITION_VALUE0 {
                                    r#type: FWP_V6_ADDR_MASK,
                                    Anonymous: FWP_CONDITION_VALUE0_0 {
                                        v6AddrMask: &mut addr_mask,
                                    },
                                },
                            },
                            FWPM_FILTER_CONDITION0 {
                                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                                matchType: FWP_MATCH_RANGE,
                                conditionValue: FWP_CONDITION_VALUE0 {
                                    r#type: FWP_RANGE_TYPE,
                                    Anonymous: FWP_CONDITION_VALUE0_0 {
                                        rangeValue: &mut port_range,
                                    },
                                },
                            },
                        ];
                        add_filter(
                            engine,
                            sublayer_key,
                            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                            &format!("{label} range v6 #{idx}"),
                            true,
                            104,
                            &mut conds,
                        )?;
                    }
                }
            }
            Ok(())
        })();

        let mut app_id_ptr = app_id as *mut c_void;
        FwpmFreeMemory0(&mut app_id_ptr);
        res
    }

    unsafe fn permit_bootstrap_dns_servers(
        engine: HANDLE,
        sublayer_key: GUID,
        dns_servers: &[IpAddr],
    ) -> Result<(), String> {
        for (idx, ip) in dns_servers.iter().take(8).enumerate() {
            for proto in [17u8, 6u8] {
                match *ip {
                    IpAddr::V4(v4) => {
                        let mut addr_mask = FWP_V4_ADDR_AND_MASK {
                            addr: ipv4_to_u32_host(v4),
                            mask: 0xFFFF_FFFF,
                        };
                        let mut conds = [
                            FWPM_FILTER_CONDITION0 {
                                fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                                matchType: FWP_MATCH_EQUAL,
                                conditionValue: FWP_CONDITION_VALUE0 {
                                    r#type: FWP_UINT8,
                                    Anonymous: FWP_CONDITION_VALUE0_0 { uint8: proto },
                                },
                            },
                            FWPM_FILTER_CONDITION0 {
                                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                                matchType: FWP_MATCH_EQUAL,
                                conditionValue: FWP_CONDITION_VALUE0 {
                                    r#type: FWP_UINT16,
                                    Anonymous: FWP_CONDITION_VALUE0_0 { uint16: 53 },
                                },
                            },
                            FWPM_FILTER_CONDITION0 {
                                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                                matchType: FWP_MATCH_EQUAL,
                                conditionValue: FWP_CONDITION_VALUE0 {
                                    r#type: FWP_V4_ADDR_MASK,
                                    Anonymous: FWP_CONDITION_VALUE0_0 {
                                        v4AddrMask: &mut addr_mask,
                                    },
                                },
                            },
                        ];
                        add_filter(
                            engine,
                            sublayer_key,
                            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                            &format!("Sutemi Bootstrap DNS v4 #{idx} p{proto}"),
                            true,
                            100,
                            &mut conds,
                        )?;
                    }
                    IpAddr::V6(v6) => {
                        let mut addr_mask = FWP_V6_ADDR_AND_MASK {
                            addr: v6.octets(),
                            prefixLength: 128,
                        };
                        let mut conds = [
                            FWPM_FILTER_CONDITION0 {
                                fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                                matchType: FWP_MATCH_EQUAL,
                                conditionValue: FWP_CONDITION_VALUE0 {
                                    r#type: FWP_UINT8,
                                    Anonymous: FWP_CONDITION_VALUE0_0 { uint8: proto },
                                },
                            },
                            FWPM_FILTER_CONDITION0 {
                                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                                matchType: FWP_MATCH_EQUAL,
                                conditionValue: FWP_CONDITION_VALUE0 {
                                    r#type: FWP_UINT16,
                                    Anonymous: FWP_CONDITION_VALUE0_0 { uint16: 53 },
                                },
                            },
                            FWPM_FILTER_CONDITION0 {
                                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                                matchType: FWP_MATCH_EQUAL,
                                conditionValue: FWP_CONDITION_VALUE0 {
                                    r#type: FWP_V6_ADDR_MASK,
                                    Anonymous: FWP_CONDITION_VALUE0_0 {
                                        v6AddrMask: &mut addr_mask,
                                    },
                                },
                            },
                        ];
                        add_filter(
                            engine,
                            sublayer_key,
                            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                            &format!("Sutemi Bootstrap DNS v6 #{idx} p{proto}"),
                            true,
                            100,
                            &mut conds,
                        )?;
                    }
                }
            }
        }
        Ok(())
    }

    fn resolve_tun_luid(expect_tun: bool) -> Result<Option<u64>, String> {
        let tun_w = to_wide_null("sutemi-tun0");
        let attempts = if expect_tun { 20 } else { 1 };
        let deadline = Instant::now() + Duration::from_millis(2000);
        for i in 0..attempts {
            unsafe {
                let mut luid: NET_LUID_LH = std::mem::zeroed();
                if ConvertInterfaceNameToLuidW(tun_w.as_ptr(), &mut luid) == 0 && luid.Value != 0 {
                    return Ok(Some(luid.Value));
                }
            }
            if !expect_tun || Instant::now() >= deadline || i + 1 >= attempts {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if expect_tun {
            Err("WFP Kill Switch failed: TUN interface 'sutemi-tun0' LUID unavailable".into())
        } else {
            Ok(None)
        }
    }

    pub fn activate(cfg: &KillSwitchConfig) -> Result<WfpKillSwitch, String> {
        let sublayer_key = random_sublayer_guid()?;
        let tun_luid_opt = resolve_tun_luid(cfg.expect_tun_interface)?;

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

            let mut guard = WfpKillSwitch {
                engine,
                block_v4_filter_id: 0,
                block_v6_filter_id: 0,
            };

            let tx_rc = FwpmTransactionBegin0(engine, 0);
            if tx_rc != 0 {
                return Err(format!("FwpmTransactionBegin0 failed: 0x{tx_rc:08X}"));
            }

            let apply_res = (|| -> Result<(u64, u64), String> {
                let mut sublayer: FWPM_SUBLAYER0 = std::mem::zeroed();
                sublayer.subLayerKey = sublayer_key;
                sublayer.displayData = FWPM_DISPLAY_DATA0 {
                    name: sub_name.as_mut_ptr(),
                    description: null_mut(),
                };
                sublayer.weight = 0xFFFF;

                let sub_rc = FwpmSubLayerAdd0(engine, &sublayer, null_mut());
                if sub_rc != 0 {
                    return Err(format!("FwpmSubLayerAdd0 failed: 0x{sub_rc:08X}"));
                }

                // 1. Loopback IPv4 (127.0.0.0/8) & IPv6 (::1/128)
                permit_v4_cidr(
                    engine,
                    sublayer_key,
                    "Sutemi Allow Loopback v4",
                    0x7F00_0000,
                    0xFF00_0000,
                    120,
                )?;
                permit_v6_cidr(
                    engine,
                    sublayer_key,
                    "Sutemi Allow Loopback v6",
                    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                    128,
                    120,
                )?;

                // 2. DHCPv4 (UDP remote port 67) & DHCPv6 (UDP remote port 547 -> ff02::1:2/128)
                let mut dhcp4_conds = [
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
                add_filter(
                    engine,
                    sublayer_key,
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    "Sutemi Allow DHCPv4",
                    true,
                    110,
                    &mut dhcp4_conds,
                )?;

                let mut dhcp6_mcast = FWP_V6_ADDR_AND_MASK {
                    addr: [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2],
                    prefixLength: 128,
                };
                let mut dhcp6_conds = [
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
                            Anonymous: FWP_CONDITION_VALUE0_0 { uint16: 547 },
                        },
                    },
                    FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_V6_ADDR_MASK,
                            Anonymous: FWP_CONDITION_VALUE0_0 {
                                v6AddrMask: &mut dhcp6_mcast,
                            },
                        },
                    },
                ];
                add_filter(
                    engine,
                    sublayer_key,
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    "Sutemi Allow DHCPv6",
                    true,
                    110,
                    &mut dhcp6_conds,
                )?;

                // 3. LAN IPv4 + IPv6 ranges (only if allow_lan is enabled)
                if cfg.allow_lan {
                    permit_v4_cidr(
                        engine,
                        sublayer_key,
                        "Sutemi LAN 10/8",
                        0x0A00_0000,
                        0xFF00_0000,
                        90,
                    )?;
                    permit_v4_cidr(
                        engine,
                        sublayer_key,
                        "Sutemi LAN 172.16/12",
                        0xAC10_0000,
                        0xFFF0_0000,
                        90,
                    )?;
                    permit_v4_cidr(
                        engine,
                        sublayer_key,
                        "Sutemi LAN 192.168/16",
                        0xC0A8_0000,
                        0xFFFF_0000,
                        90,
                    )?;
                    permit_v4_cidr(
                        engine,
                        sublayer_key,
                        "Sutemi LAN LinkLocal 169.254/16",
                        0xA9FE_0000,
                        0xFFFF_0000,
                        90,
                    )?;
                    permit_v6_cidr(
                        engine,
                        sublayer_key,
                        "Sutemi LAN v6 LinkLocal fe80::/10",
                        [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                        10,
                        90,
                    )?;
                    permit_v6_cidr(
                        engine,
                        sublayer_key,
                        "Sutemi LAN v6 ULA fc00::/7",
                        [0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                        7,
                        90,
                    )?;
                }

                // 4. Scoped endpoint + port-range allowlist for VPN core binaries (never unconstrained arbitrary Internet)
                if let Some(ref sb) = cfg.singbox_path {
                    permit_app_endpoints(
                        engine,
                        sublayer_key,
                        "Sutemi sing-box endpoint",
                        sb,
                        &cfg.server_endpoints,
                    )?;
                    permit_app_port_ranges(
                        engine,
                        sublayer_key,
                        "Sutemi sing-box",
                        sb,
                        &cfg.port_ranges,
                    )?;
                }
                if let Some(ref xr) = cfg.xray_path {
                    permit_app_endpoints(
                        engine,
                        sublayer_key,
                        "Sutemi xray endpoint",
                        xr,
                        &cfg.server_endpoints,
                    )?;
                    permit_app_port_ranges(
                        engine,
                        sublayer_key,
                        "Sutemi xray",
                        xr,
                        &cfg.port_ranges,
                    )?;
                }

                // 4b. Optional bootstrap DNS server allowlist (port 53 UDP/TCP to configured resolvers only)
                if !cfg.dns_servers.is_empty() {
                    permit_bootstrap_dns_servers(engine, sublayer_key, &cfg.dns_servers)?;
                }

                // 5. Permit traffic routed exclusively over sutemi-tun0 interface
                if let Some(mut luid_u64) = tun_luid_opt {
                    let mut c4 = FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_UINT64,
                            Anonymous: FWP_CONDITION_VALUE0_0 {
                                uint64: &mut luid_u64,
                            },
                        },
                    };
                    add_filter(
                        engine,
                        sublayer_key,
                        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                        "Sutemi Allow TUN v4",
                        true,
                        95,
                        std::slice::from_mut(&mut c4),
                    )?;
                    let mut c6 = FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_UINT64,
                            Anonymous: FWP_CONDITION_VALUE0_0 {
                                uint64: &mut luid_u64,
                            },
                        },
                    };
                    add_filter(
                        engine,
                        sublayer_key,
                        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                        "Sutemi Allow TUN v6",
                        true,
                        95,
                        std::slice::from_mut(&mut c6),
                    )?;
                }

                // 6. Catch-all outbound block outside sutemi-tun0 / permitted endpoints
                let b4 = add_filter(
                    engine,
                    sublayer_key,
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    "Sutemi KillSwitch Block All v4",
                    false,
                    1,
                    &mut [],
                )?;
                let b6 = add_filter(
                    engine,
                    sublayer_key,
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    "Sutemi KillSwitch Block All v6",
                    false,
                    1,
                    &mut [],
                )?;

                Ok((b4, b6))
            })();

            let (b4, b6) = match apply_res {
                Ok(ids) => ids,
                Err(e) => {
                    let _ = FwpmTransactionAbort0(engine);
                    return Err(e);
                }
            };

            let commit_rc = FwpmTransactionCommit0(engine);
            if commit_rc != 0 {
                let _ = FwpmTransactionAbort0(engine);
                return Err(format!("FwpmTransactionCommit0 failed: 0x{commit_rc:08X}"));
            }

            guard.block_v4_filter_id = b4;
            guard.block_v6_filter_id = b6;
            Ok(guard)
        }
    }
}

#[cfg(not(windows))]
mod unix_wfp {
    use super::*;
    pub struct WfpKillSwitch;

    impl WfpKillSwitch {
        pub fn verify_active(&self) -> bool {
            false
        }
    }

    pub fn activate(_cfg: &KillSwitchConfig) -> Result<WfpKillSwitch, String> {
        Err("Windows Filtering Platform (WFP) Kill Switch is only available on Windows".into())
    }
}

#[cfg(windows)]
pub use win_wfp::{activate, WfpKillSwitch};
#[cfg(not(windows))]
pub use unix_wfp::{activate, WfpKillSwitch};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_ipv4_and_ipv6_endpoints_and_rejects_hostnames() {
        let eps = parse_socket_addrs(&[
            "104.16.1.1:443".into(),
            "104.16.1.1:443".into(),
            "[2606:4700::1]:8443".into(),
        ])
        .expect("valid socket addrs");
        assert_eq!(eps.len(), 2);
        assert!(parse_socket_addrs(&["example.com:443".into()]).is_err());
    }

    #[test]
    fn converts_ipv4_host_order_correctly() {
        let v4: std::net::Ipv4Addr = "192.168.1.10".parse().unwrap();
        assert_eq!(ipv4_to_u32_host(v4), 0xC0A8_010A);
    }

    #[test]
    fn parses_hysteria_port_range_specs() {
        assert_eq!(parse_port_range_spec("20000-40000"), Some((20000, 40000)));
        assert_eq!(parse_port_range_spec("20000:40000"), Some((20000, 40000)));
        assert_eq!(parse_port_range_spec("443"), Some((443, 443)));
        assert_eq!(parse_port_range_spec("40000-20000"), None);
        assert_eq!(parse_port_range_spec("0-443"), None);
        assert_eq!(parse_port_range_spec(""), None);
    }
}
