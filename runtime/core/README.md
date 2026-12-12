# Sutemi Core Runtime Directory

This directory holds the clean headless networking core binaries bundled with Sutemi on Windows:

- `sing-box.exe` — Official [SagerNet/sing-box](https://github.com/SagerNet/sing-box) Windows x64 core (GPL-3.0-or-later)
- `wintun.dll` — Official [WireGuard Wintun](https://www.wintun.net/) TUN driver DLL (Windows amd64)
- `xray.exe` *(optional)* — Official [XTLS/Xray-core](https://github.com/XTLS/Xray-core) Windows x64 core (MPL-2.0)

Run `.\setup.ps1` locally on Windows or trigger `.github/workflows/build-windows.yml` in GitHub Actions to fetch official signed releases and generate `NOTICE.txt` automatically.
