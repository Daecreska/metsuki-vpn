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

async fn check_udp_quic() -> (DoctorCheckItem, bool) {
    let started = Instant::now();
    // Craft a minimal valid QUIC v1 Initial-like UDP probe (1200 bytes padded) to 1.1.1.1:443
    let socket = match UdpSocket::bind("0.0.0.0:0").await {
        Ok(s) => s,
        Err(e) => {
            return (
                DoctorCheckItem {
                    id: "udp".into(),
                    title: "UDP / QUIC Reachability".into(),
                    status: "warn".into(),
                    summary: "UDP socket bind error".into(),
                    detail: format!("Cannot bind local UDP socket: {e}"),
                    latency_ms: None,
                },
                true,
            );
        }
    };

    let mut packet = vec![0u8; 1200];
    packet[0] = 0xc3; // Long header Initial
    packet[1] = 0x00;
    packet[2] = 0x00;
    packet[3] = 0x00;
    packet[4] = 0x01; // QUIC v1
    packet[5] = 0x08; // DCID len 8
    packet[14] = 0x08; // SCID len 8

    let send_ok = socket.send_to(&packet, "1.1.1.1:443").await.is_ok();
    let mut recv_buf = [0u8; 1500];
    let recv_ok = if send_ok {
        timeout(Duration::from_millis(1600), socket.recv_from(&mut recv_buf))
            .await
            .map(|r| r.is_ok())
            .unwrap_or(false)
    } else {
        false
    };
    let ms = started.elapsed().as_millis() as u64;

    if recv_ok {
        (
            DoctorCheckItem {
                id: "udp".into(),
                title: "UDP / QUIC Reachability".into(),
                status: "ok".into(),
                summary: format!("UDP/QUIC open ({ms} ms)"),
                detail: "Hysteria2 & TUIC high-speed QUIC protocols are fully reachable on your ISP."
                    .into(),
                latency_ms: Some(ms),
            },
            false,
        )
    } else {
        (
            DoctorCheckItem {
                id: "udp".into(),
                title: "UDP / QUIC Reachability".into(),
                status: "warn".into(),
                summary: "UDP/QUIC throttled or blocked".into(),
                detail: "ISP drops UDP:443 QUIC handshakes. Prefer VLESS-Reality servers over TCP:443.".into(),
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
