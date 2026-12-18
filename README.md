# Sutemi

A standalone, high-performance Windows VPN client built with **Tauri v2 + Rust** and a clean headless networking core (**sing-box** by default, with optional **xray-core** support). Zero Electron, zero Qt6 bloat, and zero legacy wrapper layers.

## Key Capabilities

- **Single-Tunnel High-Speed Architecture**: Clean `sing-box` 1.11+ (with optional `xray-core` fallback) configuration routing internet traffic through the verified tunnel while bypassing local/LAN private ranges.
- **Fast Automatic Failover Engine**: Hot-standby node pool with 12s multi-endpoint HTTPS probing across 3 independent endpoints, 60s anti-flapping cooldown, Graceful & Aggressive failover modes (`sing-box` Clash API + `xray-core`), parallel Connection Racing (`JoinSet`), and automatic dead-core detection & recovery.
- **AI-Trust Radar & Leak Guard**: Parallel exit IP verification with realistic browser headers for Gemini, AI Studio, ChatGPT/OpenAI, and Claude (distinguishing geo-blocks from WAF/timeouts), quarantined AI-blocked nodes, forced DoH inside tunnel, IPv6 leak blocking, DNS tracker filtering, and full WireGuard (`wg://` / `.conf`) + Hysteria2/TUIC support.
- **Network Doctor Diagnostics**: One-click diagnostics checking Direct DNS vs DoH, real RFC 5389 STUN + RFC 9000 QUIC UDP:443 reachability, TLS 1.3 SNI interference, and smart Windows proxy/TUN health — with one-click optimal profile remediation.
- **Native Windows Proxy Deadman Switch & UAC TUN Mode**: Atomic `%LOCALAPPDATA%\Sutemi\proxy-backup.json` backup, `InternetSetOptionW` instant refresh, `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, `WM_QUERYENDSESSION`/`WM_ENDSESSION` hidden shutdown guard, `RunOnce` safety net, and one-click UAC elevation for TUN mode.

## Local Setup (Windows)

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\setup.ps1
```

This downloads the official `sing-box` Windows x64 binary and `wintun.dll` into `runtime/core/`, installs `@tauri-apps/cli`, and starts `npm run tauri:dev`. Pass `-WithXray` to also install `xray.exe`.

## Build Windows Installer (`.exe`)

Run the GitHub Actions workflow **Build Windows Installer** (`.github/workflows/build-windows.yml`) or build locally on Windows:

```powershell
npm install
npm run tauri:build
```

The NSIS installer is created in `src-tauri/target/release/bundle/nsis/`.