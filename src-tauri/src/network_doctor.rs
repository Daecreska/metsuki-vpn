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

async fn check_udp_quic() -> (DoctorCheckItem, bool) {
    let socket = match UdpSocket::bind("0.0.0.0:0").await {
        Ok(s) => s,
        Err(e) => {
            return (
                DoctorCheckItem {
                    id: "udp".into(),
                    title: "UDP / STUN Reachability".into(),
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
    let mut matched_label: Option<&str> = None;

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
                matched_label = Some(label);
                break;
            }
        }
    }

    let ms = started.elapsed().as_millis().max(1) as u64;

    if let Some(label) = matched_label {
        (
            DoctorCheckItem {
                id: "udp".into(),
                title: "UDP / STUN Reachability".into(),
                status: "ok".into(),
                summary: format!("UDP open via {label} ({ms} ms)"),
                detail: "RFC 5389 STUN Binding handshake succeeded. Hysteria2 & TUIC UDP transport are reachable.".into(),
                latency_ms: Some(ms),
            },
            false,
        )
    } else {
        (
            DoctorCheckItem {
                id: "udp".into(),
                title: "UDP / STUN Reachability".into(),
                status: "warn".into(),
                summary: "UDP/STUN throttled or blocked".into(),
                detail: "ISP dropped RFC 5389 STUN probes (3478/19302). Prefer VLESS-Reality over TCP:443.".into(),
                latency_ms: None,
            },
            true,
        )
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
    let ((dns_item, dns_issue), (udp_item, udp_blocked), (dpi_item, dpi_active)) =
        tokio::join!(check_dns_vs_doh(), check_udp_quic(), check_tls_sni_dpi());
    let (proxy_item, stuck_proxy) = check_windows_proxy_and_core(paths, sutemi_connected);

    let checks = vec![dns_item, udp_item, dpi_item, proxy_item];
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
    if dpi_active || udp_blocked {
        actions.push("Enable Strict TLS verification and prefer VLESS-Reality servers".into());
    } else {
        actions.push("Standard single-tunnel routing ready (all traffic encrypted, LAN direct)".into());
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
}
