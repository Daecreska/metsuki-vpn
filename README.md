# Sutemi

A standalone, high-performance Windows VPN client built with **Tauri v2 + Rust** and a clean headless networking core (**sing-box** by default, with optional **xray-core** support). Zero Electron, zero Qt6 bloat, and zero legacy wrapper layers.

## Key Capabilities

- **Multi-Exit Matrix**: Parallel task-based routing in a single core configuration — dedicated `AI-Clean` channel for ChatGPT/Claude/Gemini/AI Studio, `Stream-Turbo` for video/streaming, `Direct-Bypass` for local LAN, banks, and games, and `Main-Tunnel` for everything else.
- **Zero-Drop Self-Healing Engine**: Hot-standby node pool with background real HTTPS probing, sub-300ms Clash API auto-failover without dropping active sessions, and parallel Connection Racing.
- **AI-Trust Radar & Leak Guard**: Deep verification for Gemini, AI Studio, ChatGPT, and Claude (detecting geo-blocks, Cloudflare challenges, and CAPTCHAs), automatic quarantine of AI-blocked nodes, forced DoH inside tunnel, IPv6 leak blocking, and DNS tracker filtering.
- **ISP-Fingerprint Network Doctor**: One-click diagnostics checking Direct DNS vs DoH, UDP/QUIC reachability, TLS 1.3 SNI interference, and Windows proxy/TUN health — with one-click optimal profile remediation.
- **Native Windows Proxy Deadman Switch**: Atomic `%LOCALAPPDATA%\Sutemi\proxy-backup.json` backup, `InternetSetOptionW` instant refresh, `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, `WM_ENDSESSION` + `RunOnce` safety net so Windows never gets stuck with a dead proxy.
- **Live Network X-Ray & Smart Presets**: Real-time route inspector (`process/domain → exit channel`) and 1-click presets (`Work & AI`, `Stealth Anti-DPI`, `Gaming + Stream`, `Total Lockdown`).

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