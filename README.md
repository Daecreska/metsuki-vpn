# Sutemi

A standalone, high-performance Windows VPN client built with **Tauri v2 + Rust** and headless networking cores (**sing-box** by default, with optional **xray-core** support and Xray-over-sing-box TUN bridging). Zero Electron, zero Qt6 bloat, and zero legacy wrapper layers.

## Key Capabilities

- **Single-Tunnel Architecture & Safe MTU Defaults**: Clean `sing-box` 1.11+ (or `xray-core`) configuration routing internet traffic through the encrypted tunnel (`sutemi-tun0`, safe default **TUN MTU 1400**, clamped `1280..1500`) while bypassing RFC1918/LAN ranges.
- **Hardened Privileged Helper Service (`SutemiHelperService.exe`)**:
  - Dedicated service binary installed per-machine into `%ProgramFiles%\Sutemi\Helper` under `LocalSystem` with `start= demand`.
  - Strict DACLs (`SYSTEM` + `Administrators` write-only on binaries; protected `runtime\` & `manifest.json` unreadable/unwritable by unprivileged users).
  - SHA-256 manifest verification (`manifest.json`), lexical & reparse-point path validation, JSON config sanitization (strips SIP003 plugins, validates listeners & TUN settings), and named-pipe ACLs restricted to `SYSTEM`, `Administrators`, and the installing user SID (`PIPE_REJECT_REMOTE_CLIENTS`, PID + token impersonation verification).
  - Outbound-only Windows Firewall rules (`dir=out`).
- **Endpoint-Scoped WFP Kill Switch & Atomic Fail-Closed Protection**:
  - Blocks non-tunnel IPv4/IPv6 traffic using Windows Filtering Platform while permitting loopback, DHCPv4/v6, optional LAN bypass, the `sutemi-tun0` LUID interface, and resolved VPN/bridge server endpoints (`IP + Port + AppId`).
  - Uses unique sublayer GUIDs for zero-gap atomic policy swaps during server switching/failover, kernel filter verification (`FwpmFilterGetById0`), and `wfpEmergencyLock` fail-closed state on fatal reconnect exhaustion.
- **Automatic Failover, Crash Recovery & Network Monitor**:
  - Hot-standby node pool, multi-endpoint HTTPS verification, anti-flapping cooldown, Graceful & Aggressive modes, parallel Connection Racing, bounded crash recovery across standby nodes, and dual Win32 MIB callbacks (`NotifyIpInterfaceChange` + `NotifyRouteChange2` + route-index fallback poll).
- **Network Doctor & Provider-Scoped CDN Optimizer**:
  - Real `GetBestInterface` / `GetIpInterfaceEntry` interface MTU + stepped DF Path MTU discovery (`1472..1252` + HTTPS bulk fallback), DNS/DoH, STUN/QUIC UDP:443, and TLS 1.3 SNI checks.
  - Anycast optimizer separates **Cloudflare** (`speed.cloudflare.com`) and **Fastly** (`fastly.jsdelivr.net`) CIDR pools and only rewrites profiles matching the detected CDN provider, with full SNI/Host preservation and automatic rollback if verification fails.
- **Browser Preview Mode**:
  - `scripts/dev-server.js` binds strictly to `127.0.0.1:3000` by default. External LAN binding requires explicit `SUTEMI_ALLOW_LAN=1` and Bearer token authentication (`SUTEMI_PREVIEW_TOKEN` or startup-generated token).

## Local Setup (Windows)

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\setup.ps1
```

Downloads official `sing-box` Windows x64 and `wintun.dll` into `runtime/core/`, installs `@tauri-apps/cli`, and prepares local development. Pass `-WithXray` to also install `xray.exe`.

## Build Windows Binaries & Installer (`.exe`)

Run the GitHub Actions workflow **Build Windows Installer** (`.github/workflows/build-windows.yml`) or build locally on Windows:

```powershell
npm install
cargo build --manifest-path src-tauri/Cargo.toml --release --bin SutemiHelperService
Copy-Item src-tauri/target/release/SutemiHelperService.exe runtime/core/SutemiHelperService.exe -Force
npm run tauri:build
```

The NSIS installer is generated in `src-tauri/target/release/bundle/nsis/`.