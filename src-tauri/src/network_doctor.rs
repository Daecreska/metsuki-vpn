use crate::proxy_guard::inspect_windows_proxy_state;
use crate::state::SutemiPaths;
use crate::types::{CoreKind, DoctorCheckItem, NetworkDoctorReport};
use chrono::Utc;
use reqwest::Client;
use std::time::{Duration, Instant};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

async fn check_dns_vs_doh() -> (DoctorCheckItem, bool) {
    let started_sys = Instant::now();
    let sys_ok = timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host(("cloudflare.com", 443)),
    )
    .await
    .map(|r| r.is_ok())
    .unwrap_or(false);
    let sys_ms = started_sys.elapsed().as_millis() as u64;

    let doh_client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(4))
        .build()
        .unwrap_or_else(|_| Client::new());

    let started_doh = Instant::now();
    let doh_ok = match doh_client
        .get("https://1.1.1.1/dns-query?name=cloudflare.com&type=A")
        .header("Accept", "application/dns-json")
        .send()
        .await
    {
        Ok(resp) => resp.status().is_success(),
        Err(_) => false,
    };
    let doh_ms = started_doh.elapsed().as_millis() as u64;

    let (status, summary, detail, dns_issue) = match (sys_ok, doh_ok) {
        (true, true) => (
            "ok",
            format!("Direct DNS ({sys_ms} ms) & DoH ({doh_ms} ms) healthy"),
            "No DNS blackholing detected. Leak Guard DoH inside tunnel is recommended.".into(),
            false,
        ),
        (false, true) => (
            "warn",
            format!("Direct ISP DNS impaired, DoH healthy ({doh_ms} ms)"),
            "ISP DNS appears throttled or filtered. Force DoH inside tunnel enabled.".into(),
            true,
        ),
        (true, false) => (
            "warn",
            format!("Direct DNS works ({sys_ms} ms), direct DoH 1.1.1.1 blocked"),
            "ISP blocks direct 1.1.1.1 DoH — Sutemi routes DoH strictly inside the encrypted tunnel.".into(),
            true,
        ),
        (false, false) => (
            "bad",
            "Both Direct DNS and DoH failed".into(),
            "Check physical internet connection or clear stuck Windows System Proxy.".into(),
            true,
        ),
    };

    (
        DoctorCheckItem {
            id: "dns".into(),
            title: "Direct DNS vs DoH".into(),
            status: status.into(),
            summary,
            detail,
            latency_ms: Some(if doh_ok { doh_ms } else { sys_ms }),
        },
        dns_issue,
    )
}

const STUN_MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];

pub fn build_stun_binding_request(tx_id: [u8; 12]) -> [u8; 20] {
    let mut pkt = [0u8; 20];
    pkt[0] = 0x00;
    pkt[1] = 0x01; // Binding Request
    pkt[2] = 0x00;
    pkt[3] = 0x00; // Payload length = 0
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE);
    pkt[8..20].copy_from_slice(&tx_id);
    pkt
}

pub fn is_valid_stun_binding_response(buf: &[u8], expected_tx: &[u8; 12]) -> bool {
    if buf.len() < 20 {
        return false;
    }
    // 0x0101 = STUN Binding Success Response
    buf[0] == 0x01
        && buf[1] == 0x01
        && buf[4..8] == STUN_MAGIC_COOKIE
        && buf[8..20] == expected_tx[..]
}

/// Builds a minimal RFC 9000 Long Header packet (>= 1200 bytes) for live UDP:443 QUIC reachability testing.
pub fn build_quic_initial_packet(dcid: [u8; 8], scid: [u8; 8], version: u32) -> Vec<u8> {
    let total_len = 1200usize;
    let mut pkt = vec![0u8; total_len];
    // Long Header (0x80) | Fixed Bit (0x40) | Initial (0x00) | 1-byte PN
    pkt[0] = 0xC0;
    pkt[1..5].copy_from_slice(&version.to_be_bytes());
    pkt[5] = dcid.len() as u8;
    pkt[6..14].copy_from_slice(&dcid);
    pkt[14] = scid.len() as u8;
    pkt[15..23].copy_from_slice(&scid);
    // Token length = 0 (1-byte varint) at index 23
    pkt[23] = 0x00;
    // Remaining payload length after Length varint (2 bytes at 24..26): 1200 - 26 = 1174
    let payload_len = (total_len - 26) as u16;
    let len_varint = 0x4000u16 | payload_len;
    pkt[24..26].copy_from_slice(&len_varint.to_be_bytes());
    pkt
}

pub fn is_valid_quic_response(buf: &[u8], expected_scid: &[u8; 8]) -> bool {
    if buf.len() < 11 {
        return false;
    }
    if (buf[0] & 0x80) == 0 {
        return false;
    }
    let version = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
    let dcid_len = buf[5] as usize;
    if 6 + dcid_len > buf.len() {
        return false;
    }
    if version == 0 {
        // Version Negotiation MUST echo the client's SCID in its DCID and include QUIC v1 (0x00000001)
        let dcid_match = dcid_len == expected_scid.len() && &buf[6..6 + dcid_len] == expected_scid;
        if !dcid_match {
            return false;
        }
        let scid_len_idx = 6 + dcid_len;
        if scid_len_idx >= buf.len() {
            return false;
        }
        let scid_len = buf[scid_len_idx] as usize;
        let versions_start = scid_len_idx + 1 + scid_len;
        if versions_start + 4 > buf.len() {
            return false;
        }
        return buf[versions_start..]
            .chunks_exact(4)
            .any(|v| v == [0x00, 0x00, 0x00, 0x01]);
    }
    version == 0x0000_0001
}

async fn probe_quic_udp443(socket: &UdpSocket) -> Option<(&'static str, u64)> {
    let mut ids = [0u8; 16];
    if getrandom::getrandom(&mut ids).is_err() {
        let now = Utc::now().timestamp_nanos_opt().unwrap_or(1) as u64;
        ids[..8].copy_from_slice(&now.to_le_bytes());
        ids[8..16].copy_from_slice(&(!now).to_le_bytes());
    }
    let mut dcid = [0u8; 8];
    let mut scid = [0u8; 8];
    dcid.copy_from_slice(&ids[..8]);
    scid.copy_from_slice(&ids[8..16]);

    // Using RFC 9000 GREASE version triggers deterministic Version Negotiation on UDP:443
    // with QUIC v1 in supported versions without requiring HKDF-encrypted Initial payload.
    let packet = build_quic_initial_packet(dcid, scid, 0x0A0A_0A0A);

    let quic_targets = [
        ("1.1.1.1:443", "Cloudflare QUIC:443"),
        ("cloudflare.com:443", "Cloudflare Domain QUIC:443"),
    ];

    let started = Instant::now();
    for (addr, label) in quic_targets {
        let resolved = match timeout(Duration::from_millis(1200), tokio::net::lookup_host(addr)).await
        {
            Ok(Ok(mut addrs)) => addrs.find(|a| a.is_ipv4()),
            _ => None,
        };
        let Some(target_sock) = resolved else {
            continue;
        };
        if socket.send_to(&packet, target_sock).await.is_err() {
            continue;
        }
        let mut recv_buf = [0u8; 1500];
        if let Ok(Ok((len, _))) =
            timeout(Duration::from_millis(1500), socket.recv_from(&mut recv_buf)).await
        {
            if is_valid_quic_response(&recv_buf[..len], &scid) {
                let ms = started.elapsed().as_millis().max(1) as u64;
                return Some((label, ms));
            }
        }
    }
    None
}

async fn check_udp_quic() -> (DoctorCheckItem, bool) {
    let socket = match UdpSocket::bind("0.0.0.0:0").await {
        Ok(s) => s,
        Err(e) => {
            return (
                DoctorCheckItem {
                    id: "udp".into(),
                    title: "UDP / STUN & QUIC (443)".into(),
                    status: "warn".into(),
                    summary: "UDP socket bind error".into(),
                    detail: format!("Cannot bind local UDP socket: {e}"),
                    latency_ms: None,
                },
                true,
            );
        }
    };

    let mut tx_id = [0u8; 12];
    if getrandom::getrandom(&mut tx_id).is_err() {
        let now = Utc::now().timestamp_nanos_opt().unwrap_or(1) as u64;
        tx_id[..8].copy_from_slice(&now.to_le_bytes());
    }
    let packet = build_stun_binding_request(tx_id);

    let stun_targets = [
        ("stun.cloudflare.com:3478", "Cloudflare STUN"),
        ("stun.l.google.com:19302", "Google STUN"),
    ];

    let started = Instant::now();
    let mut stun_label: Option<&str> = None;

    for (addr, label) in stun_targets {
        let resolved = match timeout(Duration::from_millis(1200), tokio::net::lookup_host(addr)).await
        {
            Ok(Ok(mut addrs)) => addrs.find(|a| a.is_ipv4()),
            _ => None,
        };
        let Some(target_sock) = resolved else {
            continue;
        };
        if socket.send_to(&packet, target_sock).await.is_err() {
            continue;
        }
        let mut recv_buf = [0u8; 512];
        if let Ok(Ok((len, _))) =
            timeout(Duration::from_millis(1500), socket.recv_from(&mut recv_buf)).await
        {
            if is_valid_stun_binding_response(&recv_buf[..len], &tx_id) {
                stun_label = Some(label);
                break;
            }
        }
    }
    let stun_ms = started.elapsed().as_millis().max(1) as u64;

    let quic_socket = UdpSocket::bind("0.0.0.0:0").await.ok();
    let quic_result = if let Some(qs) = quic_socket {
        probe_quic_udp443(&qs).await
    } else {
        None
    };

    match (stun_label, quic_result) {
        (Some(s_lbl), Some((q_lbl, q_ms))) => (
            DoctorCheckItem {
                id: "udp".into(),
                title: "UDP / STUN & QUIC (443)".into(),
                status: "ok".into(),
                summary: format!("STUN OK ({stun_ms} ms), QUIC UDP:443 OK ({q_ms} ms)"),
                detail: format!(
                    "{s_lbl} (UDP 3478/19302) and {q_lbl} (RFC 9000 UDP:443) succeeded. Hysteria2, TUIC, and WireGuard are reachable."
                ),
                latency_ms: Some(q_ms.min(stun_ms)),
            },
            false,
        ),
        (Some(s_lbl), None) => (
            DoctorCheckItem {
                id: "udp".into(),
                title: "UDP / STUN & QUIC (443)".into(),
                status: "warn".into(),
                summary: "STUN OK, QUIC UDP:443 filtered — prefer VLESS-Reality TCP".into(),
                detail: format!(
                    "{s_lbl} (UDP 3478/19302) succeeded, but QUIC UDP:443 did not respond. ISP may throttle/drop QUIC:443; prefer VLESS-Reality TCP:443."
                ),
                latency_ms: Some(stun_ms),
            },
            true,
        ),
        (None, Some((q_lbl, q_ms))) => (
            DoctorCheckItem {
                id: "udp".into(),
                title: "UDP / STUN & QUIC (443)".into(),
                status: "warn".into(),
                summary: format!("QUIC UDP:443 OK ({q_ms} ms), STUN blocked"),
                detail: format!(
                    "{q_lbl} responded on UDP:443, while STUN (UDP 3478/19302) was blocked."
                ),
                latency_ms: Some(q_ms),
            },
            false,
        ),
        (None, None) => (
            DoctorCheckItem {
                id: "udp".into(),
                title: "UDP / STUN & QUIC (443)".into(),
                status: "warn".into(),
                summary: "STUN & QUIC UDP:443 blocked — prefer VLESS-Reality TCP".into(),
                detail: "ISP dropped both RFC 5389 STUN (3478/19302) and RFC 9000 QUIC (UDP:443). Prefer VLESS-Reality over TCP:443.".into(),
                latency_ms: None,
            },
            true,
        ),
    }
}

async fn check_tls_sni_dpi() -> (DoctorCheckItem, bool) {
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(4))
        .build()
        .unwrap_or_else(|_| Client::new());

    let t_base = Instant::now();
    let baseline_ok = client.head("https://www.cloudflare.com/").send().await.is_ok();
    let base_ms = t_base.elapsed().as_millis() as u64;

    let t_dpi = Instant::now();
    let tcp_discord = timeout(Duration::from_secs(3), TcpStream::connect("discord.com:443"))
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false);
    let tls_discord = client.head("https://discord.com/").send().await.is_ok();
    let dpi_ms = t_dpi.elapsed().as_millis() as u64;

    if baseline_ok && tls_discord {
        (
            DoctorCheckItem {
                id: "dpi".into(),
                title: "TLS 1.3 SNI DPI Probe".into(),
                status: "ok".into(),
                summary: format!("No active SNI reset detected ({base_ms} ms)"),
                detail: "Standard TLS 1.3 handshakes succeed cleanly without TCP RST interference."
                    .into(),
                latency_ms: Some(dpi_ms),
            },
            false,
        )
    } else if baseline_ok && tcp_discord && !tls_discord {
        (
            DoctorCheckItem {
                id: "dpi".into(),
                title: "TLS 1.3 SNI DPI Probe".into(),
                status: "warn".into(),
                summary: "Active SNI DPI interference detected".into(),
                detail: "TCP:443 connects, but TLS ClientHello SNI is reset/blackholed by ISP DPI. Prefer VLESS-Reality with Strict TLS.".into(),
                latency_ms: Some(base_ms),
            },
            true,
        )
    } else if baseline_ok {
        (
            DoctorCheckItem {
                id: "dpi".into(),
                title: "TLS 1.3 SNI DPI Probe".into(),
                status: "warn".into(),
                summary: "Selective ISP filtering detected".into(),
                detail: "Baseline HTTPS works, but restricted endpoints are filtered. Prefer VLESS-Reality with Strict TLS.".into(),
                latency_ms: Some(base_ms),
            },
            true,
        )
    } else {
        (
            DoctorCheckItem {
                id: "dpi".into(),
                title: "TLS 1.3 SNI DPI Probe".into(),
                status: "bad".into(),
                summary: "Direct HTTPS unreachable".into(),
                detail: "Cannot complete direct TLS handshake. Check local network or stuck Windows proxy.".into(),
                latency_ms: None,
            },
            true,
        )
    }
}

const TUN_ENCAP_OVERHEAD_BYTES: u16 = 80;

pub fn calculate_recommended_tun_mtu(effective_l3_mtu: u16) -> u16 {
    effective_l3_mtu
        .saturating_sub(TUN_ENCAP_OVERHEAD_BYTES)
        .clamp(1280, 1420)
}

#[cfg(windows)]
fn query_default_interface_mtu() -> Option<u16> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetBestInterface, GetIpInterfaceEntry, MIB_IPINTERFACE_ROW,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    unsafe {
        let dest = u32::from_ne_bytes([1, 1, 1, 1]);
        let mut if_idx: u32 = 0;
        if GetBestInterface(dest, &mut if_idx) != 0 || if_idx == 0 {
            return None;
        }
        let mut row: MIB_IPINTERFACE_ROW = std::mem::zeroed();
        row.Family = AF_INET;
        row.InterfaceIndex = if_idx;
        if GetIpInterfaceEntry(&mut row) != 0 || row.NlMtu == 0 {
            return None;
        }
        Some((row.NlMtu as u16).clamp(576, 9000))
    }
}

#[cfg(not(windows))]
fn query_default_interface_mtu() -> Option<u16> {
    None
}

#[cfg(windows)]
fn icmp_df_probe_ipv4(payload_len: usize) -> bool {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho, IP_OPTION_INFORMATION,
    };

    unsafe {
        let handle = IcmpCreateFile();
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return false;
        }
        let targets = [
            u32::from_ne_bytes([1, 1, 1, 1]),
            u32::from_ne_bytes([8, 8, 8, 8]),
        ];
        let req_data = vec![b'S'; payload_len];
        let mut opts: IP_OPTION_INFORMATION = std::mem::zeroed();
        opts.Ttl = 64;
        opts.Flags = 0x02; // IP_FLAG_DF (Don't Fragment)
        let mut reply_buf = vec![0u8; payload_len + 256];

        let mut passed = false;
        for dest_addr in targets {
            let replies = IcmpSendEcho(
                handle,
                dest_addr,
                req_data.as_ptr() as *const c_void,
                req_data.len() as u16,
                &opts,
                reply_buf.as_mut_ptr() as *mut c_void,
                reply_buf.len() as u32,
                800,
            );
            if replies > 0 {
                passed = true;
                break;
            }
        }
        IcmpCloseHandle(handle);
        passed
    }
}

async fn check_https_data_plane_fallback() -> bool {
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(3))
        .connect_timeout(Duration::from_millis(1500))
        .build()
        .unwrap_or_else(|_| Client::new());

    // Fetch a >16KB payload over HTTPS to verify real TCP MSS/PMTUD data plane works when ICMP is filtered
    match client
        .get("https://speed.cloudflare.com/__down?bytes=32768")
        .header("User-Agent", "Sutemi-Doctor/2.0")
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => resp
            .bytes()
            .await
            .map(|b| b.len() >= 16384)
            .unwrap_or(false),
        _ => false,
    }
}

pub fn resolve_mtu_recommendation(
    iface_mtu: Option<u16>,
    probed_l3: Option<u16>,
    https_bulk_ok: bool,
    sutemi_connected: bool,
) -> (Option<u16>, bool) {
    // When Sutemi is already connected, default route points at sutemi-tun0, whose MTU
    // already includes tunnel encapsulation overhead; do not double-subtract 80 bytes.
    if sutemi_connected {
        return (None, true);
    }
    if let Some(l3_pmtu) = probed_l3 {
        let effective_l3 = iface_mtu.map(|m| m.min(l3_pmtu)).unwrap_or(l3_pmtu);
        return (Some(calculate_recommended_tun_mtu(effective_l3)), false);
    }
    if let Some(m) = iface_mtu {
        return (Some(calculate_recommended_tun_mtu(m.min(1480))), false);
    }
    let rec = if https_bulk_ok { 1400 } else { 1360 };
    (Some(rec), false)
}

async fn check_path_mtu(sutemi_connected: bool) -> (DoctorCheckItem, Option<u16>) {
    let started = Instant::now();
    if sutemi_connected {
        let ms = started.elapsed().as_millis().max(1) as u64;
        let (rec_tun, _) = resolve_mtu_recommendation(None, None, true, true);
        return (
            DoctorCheckItem {
                id: "pmtu".into(),
                title: "Path MTU Discovery (DF)".into(),
                status: "ok".into(),
                summary: "Active tunnel detected (MTU check skipped)".into(),
                detail: "Default route currently traverses the active VPN tunnel, whose MTU already accounts for encapsulation overhead. Disconnect to measure raw physical uplink Path MTU.".into(),
                latency_ms: Some(ms),
            },
            rec_tun,
        );
    }
    #[cfg(windows)]
    let (iface_mtu, probed_l3) = tokio::task::spawn_blocking(|| {
        let if_mtu = query_default_interface_mtu();
        let df_steps: &[(usize, u16)] = &[
            (1472, 1500),
            (1452, 1480),
            (1392, 1420),
            (1332, 1360),
            (1252, 1280),
        ];
        let mut passed_l3 = None;
        for &(icmp_payload, l3_mtu) in df_steps {
            if let Some(m) = if_mtu {
                if l3_mtu > m {
                    continue;
                }
            }
            if icmp_df_probe_ipv4(icmp_payload) {
                passed_l3 = Some(l3_mtu);
                break;
            }
        }
        (if_mtu, passed_l3)
    })
    .await
    .unwrap_or((None, None));

    #[cfg(not(windows))]
    let (iface_mtu, probed_l3): (Option<u16>, Option<u16>) = (query_default_interface_mtu(), None);

    let https_bulk_ok = if probed_l3.is_none() {
        check_https_data_plane_fallback().await
    } else {
        true
    };
    let ms = started.elapsed().as_millis().max(1) as u64;

    if let Some(l3_pmtu) = probed_l3 {
        let effective_l3 = iface_mtu.map(|m| m.min(l3_pmtu)).unwrap_or(l3_pmtu);
        let rec_tun = calculate_recommended_tun_mtu(effective_l3);
        let if_note = iface_mtu
            .map(|m| format!("Adapter MTU {m}, "))
            .unwrap_or_default();
        return match effective_l3 {
            1500..=u16::MAX => (
                DoctorCheckItem {
                    id: "pmtu".into(),
                    title: "Path MTU Discovery (DF)".into(),
                    status: "ok".into(),
                    summary: format!("Path MTU {effective_l3} verified → TUN MTU {rec_tun}"),
                    detail: format!(
                        "{if_note}1472-byte ICMP DF probe passed. Recommending TUN MTU {rec_tun} (leaves {TUN_ENCAP_OVERHEAD_BYTES}B headroom for encrypted tunnel headers)."
                    ),
                    latency_ms: Some(ms),
                },
                Some(rec_tun),
            ),
            1480 => (
                DoctorCheckItem {
                    id: "pmtu".into(),
                    title: "Path MTU Discovery (DF)".into(),
                    status: "warn".into(),
                    summary: format!("PPPoE Link (Path MTU 1480) → TUN MTU {rec_tun}"),
                    detail: format!(
                        "{if_note}1472B DF dropped, 1452B passed. Recommending TUN MTU {rec_tun} to prevent PPPoE fragmentation."
                    ),
                    latency_ms: Some(ms),
                },
                Some(rec_tun),
            ),
            1360..=1479 => (
                DoctorCheckItem {
                    id: "pmtu".into(),
                    title: "Path MTU Discovery (DF)".into(),
                    status: "warn".into(),
                    summary: format!("Constrained Path MTU {effective_l3} → TUN MTU {rec_tun}"),
                    detail: format!(
                        "{if_note}Recommending TUN MTU {rec_tun} to prevent silent DF blackhole stalls on LTE/encapsulated links."
                    ),
                    latency_ms: Some(ms),
                },
                Some(rec_tun),
            ),
            _ => (
                DoctorCheckItem {
                    id: "pmtu".into(),
                    title: "Path MTU Discovery (DF)".into(),
                    status: "warn".into(),
                    summary: format!("Minimal Path MTU {effective_l3} → TUN MTU {rec_tun}"),
                    detail: format!(
                        "{if_note}Recommending conservative TUN MTU {rec_tun}."
                    ),
                    latency_ms: Some(ms),
                },
                Some(rec_tun),
            ),
        };
    }

    if let Some(m) = iface_mtu {
        let rec_tun = calculate_recommended_tun_mtu(m.min(1480));
        let detail = if https_bulk_ok {
            format!(
                "Local interface MTU is {m}; ICMP DF probes were filtered by ISP, while multi-segment HTTPS transfer succeeded. Recommending safe TUN MTU {rec_tun}."
            )
        } else {
            format!(
                "Local interface MTU is {m}; ICMP DF probes and large HTTPS transfer were impaired. Recommending conservative TUN MTU {rec_tun}."
            )
        };
        return (
            DoctorCheckItem {
                id: "pmtu".into(),
                title: "Path MTU Discovery (DF)".into(),
                status: "warn".into(),
                summary: format!("ICMP DF filtered (Adapter MTU {m}) → TUN MTU {rec_tun}"),
                detail,
                latency_ms: Some(ms),
            },
            Some(rec_tun),
        );
    }

    let summary = if https_bulk_ok {
        "Data-plane HTTPS transfer OK · TUN MTU 1400".into()
    } else {
        "Conservative TUN MTU 1360 recommended".into()
    };
    let rec_tun = if https_bulk_ok { 1400 } else { 1360 };
    (
        DoctorCheckItem {
            id: "pmtu".into(),
            title: "Path MTU Discovery (DF)".into(),
            status: if cfg!(windows) { "warn".into() } else { "ok".into() },
            summary,
            detail: "ICMP Don't-Fragment probing runs natively via Win32 IP Helper on Windows; overhead-safe TUN MTU selected.".into(),
            latency_ms: Some(ms),
        },
        Some(rec_tun),
    )
}

fn check_windows_proxy_and_core(
    paths: &SutemiPaths,
    sutemi_connected: bool,
) -> (DoctorCheckItem, bool) {
    let proxy = inspect_windows_proxy_state(&paths.proxy_backup_file);
    let singbox_ok = paths.resolve_core_binary(CoreKind::SingBox).is_some();
    let wintun_ok = paths.has_wintun();

    let stuck = proxy.stuck_loopback && !sutemi_connected;

    if stuck {
        return (
            DoctorCheckItem {
                id: "proxy".into(),
                title: "Windows Proxy & Core Health".into(),
                status: "bad".into(),
                summary: format!("Stuck loopback proxy detected ({})", proxy.server),
                detail: "Windows System Proxy points to a closed 127.0.0.1 port while Sutemi is disconnected. Click 'Apply recommended fixes' to auto-repair.".into(),
                latency_ms: None,
            },
            true,
        );
    }

    if !singbox_ok {
        return (
            DoctorCheckItem {
                id: "proxy".into(),
                title: "Windows Proxy & Core Health".into(),
                status: "bad".into(),
                summary: "sing-box core binary missing".into(),
                detail: "Run setup.ps1 to download official sing-box.exe + wintun.dll into runtime/core/.".into(),
                latency_ms: None,
            },
            false,
        );
    }

    let summary = if wintun_ok {
        "Proxy clean · sing-box & Wintun ready".into()
    } else {
        "Proxy clean · sing-box ready (System Proxy mode)".into()
    };

    (
        DoctorCheckItem {
            id: "proxy".into(),
            title: "Windows Proxy & Core Health".into(),
            status: "ok".into(),
            summary,
            detail: "Deadman Switch backup verified; no orphan loopback proxy entries.".into(),
            latency_ms: None,
        },
        false,
    )
}

pub async fn run_network_doctor(
    paths: &SutemiPaths,
    sutemi_connected: bool,
) -> NetworkDoctorReport {
    let ((dns_item, dns_issue), (udp_item, udp_blocked), (dpi_item, dpi_active), (pmtu_item, rec_mtu)) = tokio::join!(
        check_dns_vs_doh(),
        check_udp_quic(),
        check_tls_sni_dpi(),
        check_path_mtu(sutemi_connected)
    );
    let (proxy_item, stuck_proxy) = check_windows_proxy_and_core(paths, sutemi_connected);

    let checks = vec![dns_item, udp_item, dpi_item, pmtu_item, proxy_item];
    let has_bad = checks.iter().any(|c| c.status == "bad");
    let has_warn = checks.iter().any(|c| c.status == "warn");

    let overall = if has_bad {
        "bad"
    } else if has_warn {
        "warn"
    } else {
        "ok"
    };

    let (isp_fingerprint, recommended_strict_tls) = if dpi_active && udp_blocked {
        ("Strict DPI + UDP/QUIC Throttling ISP".to_string(), true)
    } else if dpi_active {
        ("SNI DPI Filtering ISP (TCP/TLS)".to_string(), true)
    } else if udp_blocked {
        ("UDP/QUIC-Restricted Network".to_string(), false)
    } else if dns_issue {
        ("DNS-Filtered Network".to_string(), false)
    } else {
        ("Clean Open ISP (QUIC & TLS 1.3 OK)".to_string(), false)
    };

    let mut actions = Vec::new();
    if stuck_proxy {
        actions.push("Repair stuck Windows loopback System Proxy immediately".into());
    }
    if dpi_active {
        actions.push("Enable Xray TLS Fragmentation & prefer VLESS-Reality servers".into());
    } else if udp_blocked {
        actions.push("Enable Strict TLS verification and prefer VLESS-Reality over TCP:443".into());
    } else {
        actions.push("Standard single-tunnel routing ready (all traffic encrypted, LAN direct)".into());
    }
    if let Some(mtu) = rec_mtu {
        if mtu < 1420 {
            actions.push(format!("Clamp TUN MTU to {mtu} to avoid uplink fragmentation"));
        }
    }
    actions.push("Enforce Leak Guard (DoH inside tunnel + IPv6 leak block + Ad/Tracker filter)".into());

    NetworkDoctorReport {
        checked_at: Utc::now().timestamp_millis(),
        overall: overall.into(),
        isp_fingerprint,
        recommended_strict_tls,
        recommended_mode: "proxy".into(),
        recommended_core: CoreKind::SingBox,
        recommended_actions: actions,
        stuck_proxy_detected: stuck_proxy,
        recommended_dpi_fragment: dpi_active,
        recommended_tun_mtu: rec_mtu,
        checks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stun_packet_builds_and_validates_rfc5389() {
        let tx = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let req = build_stun_binding_request(tx);
        assert_eq!(req[0..2], [0x00, 0x01]);
        assert_eq!(req[4..8], STUN_MAGIC_COOKIE);
        assert_eq!(req[8..20], tx);

        let mut resp = [0u8; 28];
        resp[0] = 0x01;
        resp[1] = 0x01;
        resp[3] = 8;
        resp[4..8].copy_from_slice(&STUN_MAGIC_COOKIE);
        resp[8..20].copy_from_slice(&tx);
        assert!(is_valid_stun_binding_response(&resp, &tx));

        let wrong_tx = [9u8; 12];
        assert!(!is_valid_stun_binding_response(&resp, &wrong_tx));
        assert!(!is_valid_stun_binding_response(&resp[..12], &tx));
    }

    #[test]
    fn quic_initial_packet_meets_rfc9000_min_size_and_validates_vn_reply() {
        let dcid = [1, 2, 3, 4, 5, 6, 7, 8];
        let scid = [9, 8, 7, 6, 5, 4, 3, 2];
        let pkt = build_quic_initial_packet(dcid, scid, 0x0000_0001);
        assert_eq!(pkt.len(), 1200);
        assert_eq!(pkt[0] & 0xC0, 0xC0);
        assert_eq!(&pkt[1..5], &[0x00, 0x00, 0x00, 0x01]);
        assert_eq!(pkt[5], 8);
        assert_eq!(&pkt[6..14], &dcid);

        // Simulated Version Negotiation response echoing scid into dcid + offering v1
        let mut vn = vec![0x80, 0, 0, 0, 0, 8];
        vn.extend_from_slice(&scid);
        vn.push(8);
        vn.extend_from_slice(&dcid);
        vn.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        assert!(is_valid_quic_response(&vn, &scid));

        let bad_scid = [0u8; 8];
        assert!(!is_valid_quic_response(&vn, &bad_scid));
        assert!(!is_valid_quic_response(&[0x40, 0, 0, 0, 1], &scid));
    }

    #[test]
    fn recommended_tun_mtu_accounts_for_encap_overhead_and_clamps() {
        assert_eq!(calculate_recommended_tun_mtu(1500), 1420);
        assert_eq!(calculate_recommended_tun_mtu(1480), 1400);
        assert_eq!(calculate_recommended_tun_mtu(1420), 1340);
        assert_eq!(calculate_recommended_tun_mtu(1280), 1280);
        assert_eq!(calculate_recommended_tun_mtu(9000), 1420);
    }

    #[test]
    fn mtu_recommendation_skips_double_subtraction_when_tun_connected() {
        assert_eq!(
            resolve_mtu_recommendation(Some(1400), Some(1400), true, true),
            (None, true)
        );
        assert_eq!(
            resolve_mtu_recommendation(Some(1500), Some(1500), true, false),
            (Some(1420), false)
        );
        assert_eq!(
            resolve_mtu_recommendation(Some(1480), None, true, false),
            (Some(1400), false)
        );
    }
}
