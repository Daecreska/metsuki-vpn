use crate::types::CoreKind;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Read;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

pub const HELPER_PIPE_NAME: &str = r"\\.\pipe\SutemiHelper";
pub const HELPER_SERVICE_NAME: &str = "SutemiHelper";
pub const HELPER_PROGRAMFILES_SUBDIR: &str = r"Sutemi\Helper";
pub const MAX_PIPE_REQUEST_BYTES: usize = 1024 * 1024;
pub const MAX_CONFIG_FILE_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum HelperRequest {
    Ping,
    QueryStatus,
    StartTun {
        core_kind: CoreKind,
        #[serde(default)]
        use_bridge: bool,
        config_path: String,
        #[serde(default)]
        bridge_config_path: Option<String>,
    },
    StopTun,
    SetKillSwitch {
        enabled: bool,
        allow_lan: bool,
        #[serde(default)]
        server_endpoints: Vec<String>,
        #[serde(default)]
        include_xray: bool,
    },
    EnsureFirewall {
        #[serde(default)]
        include_xray: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct HelperResponse {
    pub ok: bool,
    pub error: Option<String>,
    pub tun_running: bool,
    pub tun_pid: Option<u32>,
    pub wfp_active: bool,
    #[serde(default)]
    pub core_running: bool,
    #[serde(default)]
    pub bridge_running: bool,
    #[serde(default)]
    pub bridge_ready: bool,
    #[serde(default)]
    pub core_pid: Option<u32>,
    #[serde(default)]
    pub bridge_pid: Option<u32>,
    #[serde(default)]
    pub firewall_ok: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HelperManifest {
    pub version: u32,
    pub authorized_user_sid: String,
    pub helper_exe_sha256: String,
    pub singbox_sha256: String,
    pub xray_sha256: Option<String>,
    pub wintun_sha256: Option<String>,
}

// ============================================================================
// Pure-Rust FIPS 180-4 SHA-256 (for binary integrity manifest checks)
// ============================================================================

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

struct Sha256 {
    state: [u32; 8],
    bit_len: u64,
    buf: [u8; 64],
    buf_len: usize,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            bit_len: 0,
            buf: [0u8; 64],
            buf_len: 0,
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, chunk) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.bit_len = self.bit_len.wrapping_add((data.len() as u64) * 8);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                Self::compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let block: &[u8; 64] = data[..64].try_into().expect("slice len 64");
            Self::compress(&mut self.state, block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize_hex(mut self) -> String {
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            Self::compress(&mut self.state, &block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&self.bit_len.to_be_bytes());
        let block = self.buf;
        Self::compress(&mut self.state, &block);

        let mut hex = String::with_capacity(64);
        for word in self.state {
            hex.push_str(&format!("{word:08x}"));
        }
        hex
    }
}

pub fn sha256_bytes(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize_hex()
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file =
        File::open(path).map_err(|e| format!("Cannot open '{}' for hashing: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("Read error hashing '{}': {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize_hex())
}

// ============================================================================
// Security Validators (SID, Config Path, Core JSON Sanitization)
// ============================================================================

pub fn is_valid_windows_sid(sid: &str) -> bool {
    let trimmed = sid.trim();
    if trimmed.len() < 7 || trimmed.len() > 128 {
        return false;
    }
    if !trimmed.starts_with("S-1-") {
        return false;
    }
    let parts: Vec<&str> = trimmed.split('-').collect();
    if parts.len() < 4 {
        return false;
    }
    // Validate revision "1" and numeric sub-authorities without SDDL injection chars
    parts[1] == "1"
        && parts[2..]
            .iter()
            .all(|seg| !seg.is_empty() && seg.len() <= 16 && seg.bytes().all(|b| b.is_ascii_digit()))
}

pub fn validate_client_config_path_lexical(
    raw: &str,
    expected_filename: &str,
) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err("Invalid config path length".into());
    }
    if trimmed.starts_with(r"\\") {
        return Err("UNC and device paths are rejected by SutemiHelper".into());
    }
    let p = Path::new(trimmed);
    for comp in p.components() {
        if matches!(comp, Component::ParentDir) {
            return Err("Path traversal ('..') rejected by SutemiHelper".into());
        }
    }
    let fname = p
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "Config path missing filename".to_string())?;
    if fname != expected_filename {
        return Err(format!(
            "Unexpected config filename '{fname}' (expected '{expected_filename}')"
        ));
    }
    if !p.is_absolute() {
        return Err("Config path must be absolute".into());
    }
    let low = trimmed.replace('/', "\\").to_ascii_lowercase();
    let expected_suffix = format!(r"\sutemi\{}", expected_filename.to_ascii_lowercase());
    if !low.ends_with(&expected_suffix) {
        return Err("Config path must reside inside Sutemi data directory".into());
    }
    Ok(p.to_path_buf())
}

fn is_loopback_listen(val: &Value) -> bool {
    match val.as_str() {
        None => true,
        Some(s) => {
            let t = s.trim();
            t.eq_ignore_ascii_case("127.0.0.1")
                || t.eq_ignore_ascii_case("::1")
                || t.eq_ignore_ascii_case("localhost")
        }
    }
}

pub fn validate_and_sanitize_core_config(
    kind: CoreKind,
    is_bridge: bool,
    raw_json: &str,
) -> Result<String, String> {
    let mut doc: Value =
        serde_json::from_str(raw_json).map_err(|e| format!("Invalid core config JSON: {e}"))?;
    let root = doc
        .as_object_mut()
        .ok_or_else(|| "Core config root must be a JSON object".to_string())?;

    match kind {
        CoreKind::SingBox => {
            let allowed_outbounds: HashSet<&str> = [
                "direct",
                "block",
                "dns",
                "selector",
                "urltest",
                "vless",
                "vmess",
                "trojan",
                "shadowsocks",
                "hysteria",
                "hysteria2",
                "tuic",
                "wireguard",
                "socks",
                "http",
            ]
            .into_iter()
            .collect();

            if let Some(exp) = root.get_mut("experimental").and_then(|v| v.as_object_mut()) {
                if let Some(clash) = exp.get_mut("clash_api").and_then(|v| v.as_object_mut()) {
                    if let Some(ctrl) = clash.get("external_controller").and_then(|v| v.as_str()) {
                        let parsed: SocketAddr = ctrl.parse().map_err(|_| {
                            "Invalid clash_api.external_controller socket address".to_string()
                        })?;
                        if !parsed.ip().is_loopback() {
                            return Err("clash_api.external_controller must bind loopback".into());
                        }
                    }
                }
            }

            let inbounds = root
                .get_mut("inbounds")
                .and_then(|v| v.as_array_mut())
                .ok_or_else(|| "sing-box config missing inbounds array".to_string())?;

            let mut saw_tun = false;
            for ib in inbounds.iter_mut() {
                let obj = ib
                    .as_object_mut()
                    .ok_or_else(|| "Inbound entry must be object".to_string())?;
                let itype = obj.get("type").and_then(|v| v.as_str()).unwrap_or("");
                if itype == "tun" {
                    saw_tun = true;
                    obj.insert("interface_name".into(), Value::String("sutemi-tun0".into()));
                    if let Some(mtu_val) = obj.get("mtu").and_then(|v| v.as_u64()) {
                        let clamped = mtu_val.clamp(1280, 1500);
                        obj.insert("mtu".into(), Value::from(clamped));
                    }
                } else if let Some(listen) = obj.get("listen") {
                    if !is_loopback_listen(listen) {
                        return Err(format!(
                            "Non-loopback inbound listen '{}' rejected in sing-box config",
                            listen
                        ));
                    }
                }
            }
            if !saw_tun && !is_bridge {
                return Err("Helper StartTun requires a 'tun' inbound on sutemi-tun0".into());
            }

            let outbounds = root
                .get_mut("outbounds")
                .and_then(|v| v.as_array_mut())
                .ok_or_else(|| "sing-box config missing outbounds array".to_string())?;
            for ob in outbounds.iter_mut() {
                let obj = ob
                    .as_object_mut()
                    .ok_or_else(|| "Outbound entry must be object".to_string())?;
                let otype = obj
                    .get("type")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "Outbound missing type".to_string())?;
                if !allowed_outbounds.contains(otype) {
                    return Err(format!("Disallowed sing-box outbound type '{otype}'"));
                }
                // Strip external SIP003 plugin binaries from shadowsocks outbounds (arbitrary exec vector under SYSTEM)
                if otype == "shadowsocks" {
                    obj.remove("plugin");
                    obj.remove("plugin_opts");
                }
            }
        }
        CoreKind::Xray => {
            let allowed_outbounds: HashSet<&str> = [
                "freedom",
                "blackhole",
                "dns",
                "vless",
                "vmess",
                "trojan",
                "shadowsocks",
                "socks",
                "http",
                "wireguard",
            ]
            .into_iter()
            .collect();

            root.remove("api");

            let inbounds = root
                .get("inbounds")
                .and_then(|v| v.as_array())
                .ok_or_else(|| "xray config missing inbounds array".to_string())?;
            for ib in inbounds {
                if let Some(listen) = ib.get("listen") {
                    if !is_loopback_listen(listen) {
                        return Err(format!(
                            "Non-loopback inbound listen '{}' rejected in xray config",
                            listen
                        ));
                    }
                }
            }

            let outbounds = root
                .get_mut("outbounds")
                .and_then(|v| v.as_array_mut())
                .ok_or_else(|| "xray config missing outbounds array".to_string())?;
            for ob in outbounds.iter_mut() {
                let obj = ob
                    .as_object_mut()
                    .ok_or_else(|| "Xray outbound must be object".to_string())?;
                let proto = obj
                    .get("protocol")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "Xray outbound missing protocol".to_string())?;
                if !allowed_outbounds.contains(proto) {
                    return Err(format!("Disallowed xray outbound protocol '{proto}'"));
                }
            }
        }
    }

    serde_json::to_string_pretty(&doc).map_err(|e| format!("Failed re-encoding sanitized config: {e}"))
}

pub fn extract_xray_socks_port(bridge_cfg_json: &str) -> Result<u16, String> {
    let v: Value = serde_json::from_str(bridge_cfg_json)
        .map_err(|e| format!("Invalid bridge config JSON: {e}"))?;
    let inbounds = v
        .get("inbounds")
        .and_then(|x| x.as_array())
        .ok_or_else(|| "Bridge config missing inbounds".to_string())?;
    for ib in inbounds {
        let proto = ib.get("protocol").and_then(|x| x.as_str()).unwrap_or("");
        if proto.eq_ignore_ascii_case("socks") {
            if let Some(port) = ib.get("port").and_then(|x| x.as_u64()) {
                if (1..=65535).contains(&port) {
                    return Ok(port as u16);
                }
            }
        }
    }
    Err("Bridge config missing valid SOCKS5 inbound port".into())
}

pub fn probe_socks5_handshake(addr: SocketAddr, timeout: Duration) -> Result<(), String> {
    use std::io::Write;
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("SOCKS5 bridge connect failed: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .map_err(|e| format!("SOCKS5 greeting write failed: {e}"))?;
    let mut resp = [0u8; 2];
    stream
        .read_exact(&mut resp)
        .map_err(|e| format!("SOCKS5 greeting read failed: {e}"))?;
    if resp != [0x05, 0x00] {
        return Err(format!("Unexpected SOCKS5 greeting reply: {:02X?}", resp));
    }
    Ok(())
}

pub fn wait_socks5_bridge_port_ready(port: u16, timeout: Duration) -> Result<(), String> {
    let addr = SocketAddr::new(IpAddr::from([127, 0, 0, 1]), port);
    let deadline = Instant::now() + timeout;
    let mut last_err = "bridge not listening".to_string();
    while Instant::now() < deadline {
        match probe_socks5_handshake(addr, Duration::from_millis(250)) {
            Ok(()) => return Ok(()),
            Err(e) => last_err = e,
        }
        std::thread::sleep(Duration::from_millis(75));
    }
    Err(last_err)
}

pub fn resolve_protected_helper_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(pf) = std::env::var("ProgramW6432") {
            if !pf.trim().is_empty() {
                return PathBuf::from(pf).join(HELPER_PROGRAMFILES_SUBDIR);
            }
        }
        if let Ok(pf) = std::env::var("ProgramFiles") {
            if !pf.trim().is_empty() {
                return PathBuf::from(pf).join(HELPER_PROGRAMFILES_SUBDIR);
            }
        }
        PathBuf::from(r"C:\Program Files").join(HELPER_PROGRAMFILES_SUBDIR)
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/opt/sutemi/helper")
    }
}

pub fn resolve_protected_core_paths() -> (Option<String>, Option<String>) {
    let dir = resolve_protected_helper_dir();
    let sb = dir.join("sing-box.exe");
    let xr = dir.join("xray.exe");
    (
        sb.is_file().then(|| sb.display().to_string()),
        xr.is_file().then(|| xr.display().to_string()),
    )
}

// ============================================================================
// Windows Firewall (Outbound-Only + Legacy Inbound Cleanup + Exit-Code Checks)
// ============================================================================

#[cfg(windows)]
pub fn ensure_windows_firewall_rules_sync(
    singbox_path: Option<&str>,
    xray_path: Option<&str>,
) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    // Remove legacy overly broad inbound allow rules from older builds if present
    for legacy_name in ["Sutemi sing-box Core", "Sutemi Xray Core"] {
        let _ = Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                &format!("name={legacy_name}"),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status();
    }

    let ensure_outbound_rule = |name: &str, program: &str| -> Result<(), String> {
        if !Path::new(program).is_file() {
            return Ok(());
        }
        let check = Command::new("netsh")
            .args(["advfirewall", "firewall", "show", "rule", &format!("name={name}")])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        if let Ok(out) = check {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
                if text.contains(&program.to_ascii_lowercase()) && !text.contains("in") {
                    return Ok(());
                }
                let _ = Command::new("netsh")
                    .args(["advfirewall", "firewall", "delete", "rule", &format!("name={name}")])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .creation_flags(CREATE_NO_WINDOW)
                    .status();
            }
        }

        let st = Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={name}"),
                "dir=out",
                "action=allow",
                &format!("program={program}"),
                "enable=yes",
                "profile=any",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .map_err(|e| format!("Failed executing netsh for {name}: {e}"))?;

        if !st.success() {
            return Err(format!("netsh exited with status {st} adding rule '{name}'"));
        }
        Ok(())
    };

    if let Some(sb) = singbox_path {
        ensure_outbound_rule("Sutemi sing-box Outbound", sb)?;
    }
    if let Some(xr) = xray_path {
        ensure_outbound_rule("Sutemi Xray Outbound", xr)?;
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn ensure_windows_firewall_rules_sync(
    _singbox_path: Option<&str>,
    _xray_path: Option<&str>,
) -> Result<(), String> {
    Ok(())
}

// ============================================================================
// Windows Privileged Service + Hardened Client/Server Implementation
// ============================================================================

#[cfg(windows)]
mod win_helper {
    use super::*;
    use crate::core_manager::JobGuard;
    use crate::wfp_killswitch::{self, KillSwitchConfig, WfpKillSwitch};
    use std::ffi::{c_void, OsStr};
    use std::fs::OpenOptions;
    use std::io::{BufRead, BufReader, Write};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::os::windows::process::CommandExt;
    use std::process::{Child, Command, Stdio};
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Mutex, OnceLock};
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_IO_PENDING, ERROR_PIPE_BUSY,
        ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    };
    use windows_sys::Win32::Security::{
        EqualSid, GetAce, GetAclInformation, GetFileSecurityW, GetSecurityDescriptorDacl,
        GetTokenInformation, RevertToSelf, SetFileSecurityW, TokenUser, AclSizeInformation,
        ACCESS_ALLOWED_ACE, ACL, ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
        TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FlushFileBuffers, GetFileAttributesW, ReadFile, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_OVERLAPPED, INVALID_FILE_ATTRIBUTES, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
        ImpersonateNamedPipeClient, WaitNamedPipeW, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus,
        RegisterServiceCtrlHandlerW, SetServiceStatus, StartServiceCtrlDispatcherW, StartServiceW,
        SC_MANAGER_CONNECT, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_SHUTDOWN,
        SERVICE_CONTROL_STOP, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START,
        SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED,
        SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, GetCurrentProcess, GetCurrentThread, OpenProcess, OpenProcessToken,
        OpenThreadToken, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const FILE_WRITE_DATA_BIT: u32 = 0x0002;
    const FILE_APPEND_DATA_BIT: u32 = 0x0004;
    const FILE_WRITE_EA_BIT: u32 = 0x0010;
    const FILE_WRITE_ATTRIBUTES_BIT: u32 = 0x0100;
    const WRITE_DAC_BIT: u32 = 0x0004_0000;
    const WRITE_OWNER_BIT: u32 = 0x0008_0000;
    const GENERIC_WRITE_BIT: u32 = 0x4000_0000;
    const GENERIC_ALL_BIT: u32 = 0x1000_0000;
    const MAX_CONCURRENT_PIPE_WORKERS: usize = 8;

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    fn token_user_sid_string(token: HANDLE) -> Result<String, String> {
        unsafe {
            let mut needed: u32 = 0;
            GetTokenInformation(token, TokenUser, null_mut(), 0, &mut needed);
            if needed == 0 {
                return Err(format!("GetTokenInformation size failed: {}", GetLastError()));
            }
            let mut buf = vec![0u8; needed as usize];
            if GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr() as *mut c_void,
                needed,
                &mut needed,
            ) == 0
            {
                return Err(format!("GetTokenInformation failed: {}", GetLastError()));
            }
            let tu = &*(buf.as_ptr() as *const TOKEN_USER);
            let mut wide_sid: *mut u16 = null_mut();
            if ConvertSidToStringSidW(tu.User.Sid, &mut wide_sid) == 0 || wide_sid.is_null() {
                return Err(format!("ConvertSidToStringSidW failed: {}", GetLastError()));
            }
            let mut len = 0usize;
            while *wide_sid.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(wide_sid, len);
            let sid_str = String::from_utf16_lossy(slice);
            LocalFree(wide_sid as _);
            if !is_valid_windows_sid(&sid_str) {
                return Err(format!("Invalid SID returned by Windows: '{sid_str}'"));
            }
            Ok(sid_str)
        }
    }

    fn get_current_process_user_sid() -> Result<String, String> {
        unsafe {
            let mut tok: HANDLE = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 || tok.is_null() {
                return Err(format!("OpenProcessToken failed: {}", GetLastError()));
            }
            let res = token_user_sid_string(tok);
            CloseHandle(tok);
            res
        }
    }

    fn apply_protected_sddl(path: &Path, sddl: &str) -> Result<(), String> {
        unsafe {
            let sddl_w = to_wide_null(sddl);
            let path_w = to_wide_null(&path.to_string_lossy());
            let mut sd: PSECURITY_DESCRIPTOR = null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                1,
                &mut sd,
                null_mut(),
            ) == 0
                || sd.is_null()
            {
                return Err(format!(
                    "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
                    GetLastError()
                ));
            }
            let ok = SetFileSecurityW(
                path_w.as_ptr(),
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                sd,
            );
            let err = GetLastError();
            LocalFree(sd as _);
            if ok == 0 {
                return Err(format!(
                    "SetFileSecurityW('{}') failed: {err}",
                    path.display()
                ));
            }
            Ok(())
        }
    }

    fn is_reparse_point(path: &Path) -> bool {
        let wide = to_wide_null(&path.to_string_lossy());
        let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
        attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }

    fn verify_path_no_user_write_dacl(path: &Path) -> Result<(), String> {
        unsafe {
            if is_reparse_point(path) {
                return Err(format!(
                    "Refusing '{}' because path is missing or is a symlink/reparse point",
                    path.display()
                ));
            }

            let path_w = to_wide_null(&path.to_string_lossy());
            let mut needed: u32 = 0;
            GetFileSecurityW(
                path_w.as_ptr(),
                DACL_SECURITY_INFORMATION,
                null_mut(),
                0,
                &mut needed,
            );
            if needed == 0 {
                return Err(format!(
                    "GetFileSecurityW('{}') returned empty size: {}",
                    path.display(),
                    GetLastError()
                ));
            }
            let mut buf = vec![0u8; needed as usize];
            if GetFileSecurityW(
                path_w.as_ptr(),
                DACL_SECURITY_INFORMATION,
                buf.as_mut_ptr() as *mut c_void,
                needed,
                &mut needed,
            ) == 0
            {
                return Err(format!(
                    "GetFileSecurityW('{}') failed: {}",
                    path.display(),
                    GetLastError()
                ));
            }

            let mut present: i32 = 0;
            let mut defaulted: i32 = 0;
            let mut dacl: *mut ACL = null_mut();
            if GetSecurityDescriptorDacl(
                buf.as_mut_ptr() as PSECURITY_DESCRIPTOR,
                &mut present,
                &mut dacl,
                &mut defaulted,
            ) == 0
                || present == 0
                || dacl.is_null()
            {
                return Err(format!(
                    "Refusing '{}' without explicit protected DACL",
                    path.display()
                ));
            }

            let mut acl_info: ACL_SIZE_INFORMATION = std::mem::zeroed();
            if GetAclInformation(
                dacl,
                &mut acl_info as *mut _ as *mut c_void,
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            ) == 0
            {
                return Err(format!(
                    "GetAclInformation('{}') failed: {}",
                    path.display(),
                    GetLastError()
                ));
            }

            let write_mask = FILE_WRITE_DATA_BIT
                | FILE_APPEND_DATA_BIT
                | FILE_WRITE_EA_BIT
                | FILE_WRITE_ATTRIBUTES_BIT
                | WRITE_DAC_BIT
                | WRITE_OWNER_BIT
                | GENERIC_WRITE_BIT
                | GENERIC_ALL_BIT;

            for idx in 0..acl_info.AceCount {
                let mut ace_ptr: *mut c_void = null_mut();
                if GetAce(dacl, idx, &mut ace_ptr) == 0 || ace_ptr.is_null() {
                    continue;
                }
                let ace = &*(ace_ptr as *const ACCESS_ALLOWED_ACE);
                // ACCESS_ALLOWED_ACE_TYPE == 0
                if ace.Header.AceType != 0 {
                    continue;
                }
                if (ace.Mask & write_mask) == 0 {
                    continue;
                }
                let sid_ptr = (&ace.SidStart as *const u32) as *mut c_void;
                let mut wide_sid: *mut u16 = null_mut();
                if ConvertSidToStringSidW(sid_ptr, &mut wide_sid) != 0 && !wide_sid.is_null() {
                    let mut len = 0usize;
                    while *wide_sid.add(len) != 0 {
                        len += 1;
                    }
                    let sid_str = String::from_utf16_lossy(std::slice::from_raw_parts(wide_sid, len));
                    LocalFree(wide_sid as _);
                    // Only SYSTEM (S-1-5-18), Builtin Administrators (S-1-5-32-544), or TrustedInstaller may hold write access
                    let privileged = sid_str == "S-1-5-18"
                        || sid_str == "S-1-5-32-544"
                        || sid_str.starts_with("S-1-5-80-956008885-");
                    if !privileged {
                        return Err(format!(
                            "Unsafe write ACE for SID '{}' on '{}'",
                            sid_str,
                            path.display()
                        ));
                    }
                } else {
                    return Err(format!("Unresolvable write ACE on '{}'", path.display()));
                }
            }
            Ok(())
        }
    }

    fn verify_protected_file_integrity(path: &Path, expected_sha256: &str) -> Result<(), String> {
        let helper_dir = resolve_protected_helper_dir();
        let canon_dir = helper_dir
            .canonicalize()
            .map_err(|e| format!("Protected helper dir unavailable: {e}"))?;
        let canon_file = path
            .canonicalize()
            .map_err(|e| format!("Protected file '{}' unavailable: {e}", path.display()))?;
        if !canon_file.starts_with(&canon_dir) {
            return Err(format!(
                "Binary '{}' is outside protected helper directory",
                canon_file.display()
            ));
        }
        verify_path_no_user_write_dacl(&canon_dir)?;
        verify_path_no_user_write_dacl(&canon_file)?;
        let actual = sha256_file(&canon_file)?;
        if !actual.eq_ignore_ascii_case(expected_sha256) {
            return Err(format!(
                "SHA-256 mismatch on '{}' (tampering detected)",
                canon_file.display()
            ));
        }
        Ok(())
    }

    fn load_verified_manifest() -> Result<HelperManifest, String> {
        let helper_dir = resolve_protected_helper_dir();
        verify_path_no_user_write_dacl(&helper_dir)?;
        let manifest_path = helper_dir.join("manifest.json");
        verify_path_no_user_write_dacl(&manifest_path)?;
        let raw = fs::read_to_string(&manifest_path)
            .map_err(|e| format!("Failed reading helper manifest: {e}"))?;
        let manifest: HelperManifest = serde_json::from_str(&raw)
            .map_err(|e| format!("Corrupted helper manifest: {e}"))?;
        if !is_valid_windows_sid(&manifest.authorized_user_sid) {
            return Err("Invalid authorized_user_sid in helper manifest".into());
        }
        Ok(manifest)
    }

    fn verify_pipe_client_authorization(pipe: HANDLE, manifest: &HelperManifest) -> Result<(), String> {
        unsafe {
            let mut client_pid: u32 = 0;
            if GetNamedPipeClientProcessId(pipe, &mut client_pid) == 0 || client_pid == 0 {
                return Err(format!(
                    "GetNamedPipeClientProcessId failed: {}",
                    GetLastError()
                ));
            }
            let proc_h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, client_pid);
            if proc_h.is_null() {
                return Err(format!("OpenProcess({client_pid}) denied: {}", GetLastError()));
            }
            let mut proc_tok: HANDLE = null_mut();
            let open_ok = OpenProcessToken(proc_h, TOKEN_QUERY, &mut proc_tok);
            CloseHandle(proc_h);
            if open_ok == 0 || proc_tok.is_null() {
                return Err(format!(
                    "OpenProcessToken({client_pid}) failed: {}",
                    GetLastError()
                ));
            }
            let proc_sid = token_user_sid_string(proc_tok);
            CloseHandle(proc_tok);
            let proc_sid = proc_sid?;

            let mut allowed_sid_ptr: *mut c_void = null_mut();
            let auth_w = to_wide_null(&manifest.authorized_user_sid);
            if windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW(
                auth_w.as_ptr(),
                &mut allowed_sid_ptr,
            ) == 0
                || allowed_sid_ptr.is_null()
            {
                return Err("Failed converting authorized_user_sid".into());
            }

            if ImpersonateNamedPipeClient(pipe) == 0 {
                LocalFree(allowed_sid_ptr as _);
                return Err(format!(
                    "ImpersonateNamedPipeClient failed: {}",
                    GetLastError()
                ));
            }

            let mut imp_tok: HANDLE = null_mut();
            let imp_res = if OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut imp_tok) != 0
                && !imp_tok.is_null()
            {
                let mut needed = 0u32;
                GetTokenInformation(imp_tok, TokenUser, null_mut(), 0, &mut needed);
                let res = if needed > 0 {
                    let mut buf = vec![0u8; needed as usize];
                    if GetTokenInformation(
                        imp_tok,
                        TokenUser,
                        buf.as_mut_ptr() as *mut c_void,
                        needed,
                        &mut needed,
                    ) != 0
                    {
                        let tu = &*(buf.as_ptr() as *const TOKEN_USER);
                        let is_auth_user = EqualSid(tu.User.Sid, allowed_sid_ptr) != 0;
                        let is_system_or_admin = proc_sid == "S-1-5-18"
                            || proc_sid == manifest.authorized_user_sid;
                        if is_auth_user && is_system_or_admin {
                            Ok(())
                        } else {
                            Err(format!(
                                "Unauthorized named pipe client SID '{proc_sid}' (expected '{}')",
                                manifest.authorized_user_sid
                            ))
                        }
                    } else {
                        Err("GetTokenInformation(impersonated) failed".into())
                    }
                } else {
                    Err("GetTokenInformation size zero".into())
                };
                CloseHandle(imp_tok);
                res
            } else {
                Err(format!("OpenThreadToken failed: {}", GetLastError()))
            };

            let _ = RevertToSelf();
            LocalFree(allowed_sid_ptr as _);
            imp_res
        }
    }

    struct ServiceRuntimeState {
        child: Option<Child>,
        _job: Option<JobGuard>,
        bridge_child: Option<Child>,
        _bridge_job: Option<JobGuard>,
        bridge_expected: bool,
        bridge_port: Option<u16>,
        wfp: Option<WfpKillSwitch>,
    }

    impl ServiceRuntimeState {
        fn stop_tun(&mut self) {
            if let Some(mut c) = self.child.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
            self._job = None;
            if let Some(mut c) = self.bridge_child.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
            self._bridge_job = None;
            self.bridge_expected = false;
            self.bridge_port = None;
        }

        fn inspect_tun(&mut self) -> (bool, bool, bool, Option<u32>, Option<u32>) {
            let core_pid = match self.child.as_mut() {
                Some(c) => match c.try_wait() {
                    Ok(None) => Some(c.id()),
                    _ => None,
                },
                None => None,
            };

            let bridge_pid = match self.bridge_child.as_mut() {
                Some(b) => match b.try_wait() {
                    Ok(None) => Some(b.id()),
                    _ => None,
                },
                None => None,
            };

            let core_running = core_pid.is_some();
            let bridge_running = if self.bridge_expected {
                bridge_pid.is_some()
            } else {
                true
            };

            if self.child.is_some() && (!core_running || (self.bridge_expected && !bridge_running)) {
                self.stop_tun();
                return (false, false, false, None, None);
            }

            let bridge_ready = if self.bridge_expected {
                bridge_running
                    && self
                        .bridge_port
                        .map(|p| {
                            probe_socks5_handshake(
                                SocketAddr::new(IpAddr::from([127, 0, 0, 1]), p),
                                Duration::from_millis(120),
                            )
                            .is_ok()
                        })
                        .unwrap_or(false)
            } else {
                true
            };

            (core_running, self.bridge_expected && bridge_running, bridge_ready, core_pid, bridge_pid)
        }
    }

    static STOP_FLAG: AtomicBool = AtomicBool::new(false);
    static ACTIVE_WORKERS: AtomicUsize = AtomicUsize::new(0);
    static SERVICE_STATE: OnceLock<Mutex<ServiceRuntimeState>> = OnceLock::new();
    static STATUS_HANDLE: OnceLock<isize> = OnceLock::new();

    fn get_state() -> &'static Mutex<ServiceRuntimeState> {
        SERVICE_STATE.get_or_init(|| {
            Mutex::new(ServiceRuntimeState {
                child: None,
                _job: None,
                bridge_child: None,
                _bridge_job: None,
                bridge_expected: false,
                bridge_port: None,
                wfp: None,
            })
        })
    }

    pub fn send_helper_command(req: HelperRequest) -> Result<HelperResponse, String> {
        for attempt in 0..3 {
            match OpenOptions::new().read(true).write(true).open(HELPER_PIPE_NAME) {
                Ok(mut pipe) => {
                    let payload = serde_json::to_string(&req)
                        .map_err(|e| format!("Failed encoding helper cmd: {e}"))?;
                    if payload.len() + 1 > MAX_PIPE_REQUEST_BYTES {
                        return Err("Helper request exceeds 1 MiB limit".into());
                    }
                    writeln!(pipe, "{payload}")
                        .and_then(|_| pipe.flush())
                        .map_err(|e| format!("Failed writing to SutemiHelper pipe: {e}"))?;

                    let mut reader = BufReader::new(pipe);
                    let mut line = String::new();
                    reader
                        .read_line(&mut line)
                        .map_err(|e| format!("Failed reading SutemiHelper reply: {e}"))?;
                    return serde_json::from_str::<HelperResponse>(line.trim())
                        .map_err(|e| format!("Invalid SutemiHelper JSON reply: {e}"));
                }
                Err(e) => {
                    let busy = unsafe { GetLastError() } == ERROR_PIPE_BUSY;
                    if (busy || e.kind() != std::io::ErrorKind::NotFound) && attempt < 2 {
                        unsafe {
                            let pipe_w = to_wide_null(HELPER_PIPE_NAME);
                            let _ = WaitNamedPipeW(pipe_w.as_ptr(), 450);
                        }
                        continue;
                    }
                    return Err(format!("SutemiHelper service unreachable: {e}"));
                }
            }
        }
        Err("SutemiHelper service unreachable".into())
    }

    pub fn query_helper_status() -> (bool, bool) {
        if send_helper_command(HelperRequest::QueryStatus)
            .map(|r| r.ok)
            .unwrap_or(false)
        {
            return (true, true);
        }

        unsafe {
            let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
            if scm.is_null() {
                return (false, false);
            }
            let svc_name = to_wide_null(HELPER_SERVICE_NAME);
            let svc = OpenServiceW(scm, svc_name.as_ptr(), SERVICE_QUERY_STATUS);
            if svc.is_null() {
                CloseServiceHandle(scm);
                return (false, false);
            }
            let mut st: SERVICE_STATUS = std::mem::zeroed();
            let q_ok = QueryServiceStatus(svc, &mut st) != 0;
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            if q_ok && st.dwCurrentState == SERVICE_RUNNING {
                let pipe_ok = send_helper_command(HelperRequest::Ping)
                    .map(|r| r.ok)
                    .unwrap_or(false);
                (true, pipe_ok)
            } else {
                (true, false)
            }
        }
    }

    pub fn ensure_helper_started_if_installed() -> (bool, bool) {
        let (installed, running) = query_helper_status();
        if !installed || running {
            return (installed, running);
        }

        unsafe {
            let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
            if scm.is_null() {
                return (installed, false);
            }
            let svc_name = to_wide_null(HELPER_SERVICE_NAME);
            let svc = OpenServiceW(
                scm,
                svc_name.as_ptr(),
                SERVICE_START | SERVICE_QUERY_STATUS,
            );
            if svc.is_null() {
                CloseServiceHandle(scm);
                return (installed, false);
            }
            let mut st: SERVICE_STATUS = std::mem::zeroed();
            if QueryServiceStatus(svc, &mut st) != 0 && st.dwCurrentState != SERVICE_RUNNING {
                if st.dwCurrentState == SERVICE_STOPPED {
                    let _ = StartServiceW(svc, 0, null());
                }
                for _ in 0..25 {
                    std::thread::sleep(Duration::from_millis(200));
                    if QueryServiceStatus(svc, &mut st) != 0 && st.dwCurrentState == SERVICE_RUNNING
                    {
                        break;
                    }
                }
            }
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
        }

        for _ in 0..10 {
            if send_helper_command(HelperRequest::Ping)
                .map(|r| r.ok)
                .unwrap_or(false)
            {
                return (true, true);
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        (true, false)
    }

    fn resolve_bundled_helper_source_dir() -> Result<PathBuf, String> {
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            if let Some(p) = exe.parent() {
                candidates.push(p.join("runtime").join("core"));
                candidates.push(p.join("resources").join("runtime").join("core"));
                candidates.push(p.to_path_buf());
                if let Some(g) = p.parent() {
                    candidates.push(g.join("runtime").join("core"));
                    if let Some(gg) = g.parent() {
                        candidates.push(gg.join("runtime").join("core"));
                    }
                }
            }
        }
        if let Ok(cwd) = std::env::current_dir() {
            candidates.push(cwd.join("runtime").join("core"));
        }
        for dir in candidates {
            if dir.join("SutemiHelperService.exe").is_file() {
                return Ok(dir);
            }
        }
        Err("SutemiHelperService.exe not found in runtime/core/. Rebuild or run setup.".into())
    }

    pub fn install_helper_service_with_uac() -> Result<(), String> {
        let src_dir = resolve_bundled_helper_source_dir()?;
        let service_exe = src_dir.join("SutemiHelperService.exe");
        let caller_sid = get_current_process_user_sid()?;
        let args = format!(
            "--install-helper --caller-sid {caller_sid} --source-dir \"{}\"",
            src_dir.display()
        );

        let verb = to_wide_null("runas");
        let file_w = to_wide_null(&service_exe.to_string_lossy());
        let params = to_wide_null(&args);
        let dir_w = to_wide_null(&src_dir.to_string_lossy());

        let res = unsafe {
            ShellExecuteW(
                null_mut(),
                verb.as_ptr(),
                file_w.as_ptr(),
                params.as_ptr(),
                dir_w.as_ptr(),
                SW_HIDE,
            )
        };
        if (res as isize) <= 32 {
            return Err("UAC prompt cancelled or denied while installing SutemiHelper".into());
        }
        Ok(())
    }

    fn parse_arg_value(flag: &str) -> Option<String> {
        let mut args = std::env::args().skip(1);
        while let Some(a) = args.next() {
            if a == flag {
                return args.next();
            }
            if let Some(rest) = a.strip_prefix(&format!("{flag}=")) {
                return Some(rest.to_string());
            }
        }
        None
    }

    pub fn run_install_helper_elevated() -> i32 {
        let caller_sid = match parse_arg_value("--caller-sid") {
            Some(s) if is_valid_windows_sid(&s) => s,
            Some(_) => return 1,
            None => match get_current_process_user_sid() {
                Ok(s) => s,
                Err(_) => return 1,
            },
        };

        let src_dir = if let Some(raw_dir) = parse_arg_value("--source-dir") {
            let p = PathBuf::from(raw_dir);
            if p.join("SutemiHelperService.exe").is_file() {
                p
            } else {
                match resolve_bundled_helper_source_dir() {
                    Ok(d) => d,
                    Err(_) => return 1,
                }
            }
        } else {
            match resolve_bundled_helper_source_dir() {
                Ok(d) => d,
                Err(_) => return 1,
            }
        };

        let helper_dir = resolve_protected_helper_dir();
        let runtime_dir = helper_dir.join("runtime");

        let _ = Command::new("sc.exe")
            .args(["stop", HELPER_SERVICE_NAME])
            .creation_flags(CREATE_NO_WINDOW)
            .status();
        std::thread::sleep(Duration::from_millis(350));
        let _ = Command::new("sc.exe")
            .args(["delete", HELPER_SERVICE_NAME])
            .creation_flags(CREATE_NO_WINDOW)
            .status();
        std::thread::sleep(Duration::from_millis(350));

        if fs::create_dir_all(&helper_dir).is_err() || fs::create_dir_all(&runtime_dir).is_err() {
            return 1;
        }

        // Protected ACL: SYSTEM & Builtin Admins have Full Control; Authenticated Users Read+Execute only; inheritance blocked
        const DIR_BIN_SDDL: &str = "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GXGR;;;AU)";
        // Protected runtime/manifest ACL: SYSTEM & Builtin Admins ONLY
        const RUNTIME_SDDL: &str = "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)";

        if apply_protected_sddl(&helper_dir, DIR_BIN_SDDL).is_err()
            || apply_protected_sddl(&runtime_dir, RUNTIME_SDDL).is_err()
        {
            return 1;
        }

        let install_file = |name: &str, required: bool| -> Result<Option<String>, ()> {
            let src = src_dir.join(name);
            if !src.is_file() {
                return if required { Err(()) } else { Ok(None) };
            }
            let dst = helper_dir.join(name);
            if fs::copy(&src, &dst).is_err() {
                return Err(());
            }
            if apply_protected_sddl(&dst, DIR_BIN_SDDL).is_err() {
                return Err(());
            }
            sha256_file(&dst).map(Some).map_err(|_| ())
        };

        let Ok(Some(helper_sha)) = install_file("SutemiHelperService.exe", true) else {
            return 1;
        };
        let Ok(Some(singbox_sha)) = install_file("sing-box.exe", true) else {
            return 1;
        };
        let Ok(xray_sha) = install_file("xray.exe", false) else {
            return 1;
        };
        let Ok(wintun_sha) = install_file("wintun.dll", false) else {
            return 1;
        };

        let manifest = HelperManifest {
            version: 1,
            authorized_user_sid: caller_sid.clone(),
            helper_exe_sha256: helper_sha,
            singbox_sha256: singbox_sha,
            xray_sha256: xray_sha,
            wintun_sha256: wintun_sha,
        };
        let manifest_path = helper_dir.join("manifest.json");
        let Ok(manifest_bytes) = serde_json::to_vec_pretty(&manifest) else {
            return 1;
        };
        if fs::write(&manifest_path, manifest_bytes).is_err()
            || apply_protected_sddl(&manifest_path, RUNTIME_SDDL).is_err()
        {
            return 1;
        }

        let installed_exe = helper_dir.join("SutemiHelperService.exe");
        let bin_arg = format!("\"{}\" --service", installed_exe.display());

        let create_res = Command::new("sc.exe")
            .args([
                "create",
                HELPER_SERVICE_NAME,
                &format!("binPath= {bin_arg}"),
                "start= demand",
                "obj= LocalSystem",
                "DisplayName= Sutemi VPN Helper",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status();

        if !create_res.map(|s| s.success()).unwrap_or(false) {
            return 1;
        }

        let _ = Command::new("sc.exe")
            .args([
                "description",
                HELPER_SERVICE_NAME,
                "Privileged service managing Sutemi TUN adapter and WFP Kill Switch",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status();

        // Restrict service SCM permissions: SYSTEM/Admins full control; authorized user SID allowed ONLY query+start
        let svc_sddl = format!("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;CCLCRP;;;{caller_sid})");
        let _ = Command::new("sc.exe")
            .args(["sdset", HELPER_SERVICE_NAME, &svc_sddl])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status();

        let start_res = Command::new("sc.exe")
            .args(["start", HELPER_SERVICE_NAME])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status();

        if !start_res.map(|s| s.success()).unwrap_or(false) {
            return 1;
        }

        // Wait until SCM reports SERVICE_RUNNING AND Named Pipe answers Ping
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if query_helper_status().1 {
                return 0;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        1
    }

    fn spawn_service_process(
        bin_path: &Path,
        expected_sha256: &str,
        args: &[&str],
    ) -> Result<(Child, JobGuard), String> {
        verify_protected_file_integrity(bin_path, expected_sha256)?;
        let helper_dir = resolve_protected_helper_dir();

        let mut cmd = Command::new(bin_path);
        cmd.args(args)
            .current_dir(&helper_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW);
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed spawning {}: {e}", bin_path.display()))?;
        let job = match JobGuard::create_and_assign(child.id()) {
            Ok(j) => j,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("Job object assignment failed: {e}"));
            }
        };
        Ok((child, job))
    }

    fn stage_verified_config(
        client_config_path: &str,
        expected_client_name: &str,
        kind: CoreKind,
        is_bridge: bool,
        staged_name: &str,
    ) -> Result<(PathBuf, String), String> {
        let valid_path = validate_client_config_path_lexical(client_config_path, expected_client_name)?;
        if is_reparse_point(&valid_path) {
            return Err("Refusing symlink/reparse point config file".into());
        }
        let meta = fs::metadata(&valid_path)
            .map_err(|e| format!("Cannot stat config '{}': {e}", valid_path.display()))?;
        if !meta.is_file() || meta.len() > MAX_CONFIG_FILE_BYTES {
            return Err("Config file missing, not regular file, or exceeds 2 MiB limit".into());
        }
        let raw = fs::read_to_string(&valid_path)
            .map_err(|e| format!("Failed reading config '{}': {e}", valid_path.display()))?;
        let sanitized = validate_and_sanitize_core_config(kind, is_bridge, &raw)?;

        let runtime_dir = resolve_protected_helper_dir().join("runtime");
        fs::create_dir_all(&runtime_dir)
            .map_err(|e| format!("Failed creating protected runtime dir: {e}"))?;
        let _ = apply_protected_sddl(&runtime_dir, "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)");
        let dest = runtime_dir.join(staged_name);
        let tmp = runtime_dir.join(format!("{staged_name}.tmp"));
        fs::write(&tmp, sanitized.as_bytes())
            .map_err(|e| format!("Failed staging config: {e}"))?;
        if fs::rename(&tmp, &dest).is_err() {
            let _ = fs::remove_file(&dest);
            fs::rename(&tmp, &dest).map_err(|e| {
                let _ = fs::remove_file(&tmp);
                format!("Failed committing staged config: {e}")
            })?;
        }
        let _ = apply_protected_sddl(&dest, "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)");
        Ok((dest, sanitized))
    }

    fn resolve_verified_wfp_app_paths(
        manifest: &HelperManifest,
        include_xray: bool,
    ) -> Result<(Option<String>, Option<String>), String> {
        let dir = resolve_protected_helper_dir();
        let sb_path = dir.join("sing-box.exe");
        verify_protected_file_integrity(&sb_path, &manifest.singbox_sha256)?;
        let xr_opt = if include_xray {
            if let Some(ref xr_sha) = manifest.xray_sha256 {
                let xr_path = dir.join("xray.exe");
                if xr_path.is_file() {
                    verify_protected_file_integrity(&xr_path, xr_sha)?;
                    Some(xr_path.display().to_string())
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };
        Ok((Some(sb_path.display().to_string()), xr_opt))
    }

    fn build_status_response(
        st: &mut ServiceRuntimeState,
        ok: bool,
        error: Option<String>,
        firewall_ok: bool,
    ) -> HelperResponse {
        let (core_running, bridge_running, bridge_ready, core_pid, bridge_pid) = st.inspect_tun();
        let wfp_active = st
            .wfp
            .as_ref()
            .map(|w| w.verify_active())
            .unwrap_or(false);
        if !wfp_active {
            st.wfp = None;
        }
        HelperResponse {
            ok,
            error,
            tun_running: core_running,
            tun_pid: core_pid,
            wfp_active,
            core_running,
            bridge_running,
            bridge_ready,
            core_pid,
            bridge_pid,
            firewall_ok,
        }
    }

    fn handle_request(req: HelperRequest, manifest: &HelperManifest) -> HelperResponse {
        let mut st = get_state().lock().unwrap_or_else(|e| e.into_inner());
        match req {
            HelperRequest::Ping | HelperRequest::QueryStatus => {
                build_status_response(&mut st, true, None, true)
            }
            HelperRequest::EnsureFirewall { include_xray } => {
                let res = match resolve_verified_wfp_app_paths(manifest, include_xray) {
                    Ok((sb, xr)) => {
                        ensure_windows_firewall_rules_sync(sb.as_deref(), xr.as_deref())
                    }
                    Err(e) => Err(e),
                };
                match res {
                    Ok(()) => build_status_response(&mut st, true, None, true),
                    Err(e) => build_status_response(&mut st, false, Some(e), false),
                }
            }
            HelperRequest::StopTun => {
                st.stop_tun();
                build_status_response(&mut st, true, None, true)
            }
            HelperRequest::SetKillSwitch {
                enabled,
                allow_lan,
                server_endpoints,
                include_xray,
            } => {
                if !enabled {
                    st.wfp = None;
                    return build_status_response(&mut st, true, None, true);
                }
                let (sb_app, xr_app) = match resolve_verified_wfp_app_paths(manifest, include_xray) {
                    Ok(pair) => pair,
                    Err(e) => return build_status_response(&mut st, false, Some(e), true),
                };
                let parsed_eps = match wfp_killswitch::parse_socket_addrs(&server_endpoints) {
                    Ok(eps) => eps,
                    Err(e) => return build_status_response(&mut st, false, Some(e), true),
                };
                let (tun_alive, _, _, _, _) = st.inspect_tun();
                let cfg = KillSwitchConfig {
                    allow_lan,
                    singbox_path: sb_app,
                    xray_path: xr_app,
                    server_endpoints: parsed_eps,
                    expect_tun_interface: tun_alive,
                };
                // Atomic update: activate & commit new WFP session/sublayer BEFORE dropping previous one (zero fail-open window)
                match wfp_killswitch::activate(&cfg) {
                    Ok(new_guard) => {
                        st.wfp = Some(new_guard);
                        build_status_response(&mut st, true, None, true)
                    }
                    Err(e) => build_status_response(&mut st, false, Some(e), true),
                }
            }
            HelperRequest::StartTun {
                core_kind,
                use_bridge,
                config_path,
                bridge_config_path,
            } => {
                st.stop_tun();
                let helper_dir = resolve_protected_helper_dir();

                if core_kind != CoreKind::SingBox && !use_bridge {
                    return build_status_response(
                        &mut st,
                        false,
                        Some("TUN mode must run via sing-box or sing-box+xray bridge".into()),
                        false,
                    );
                }

                let fw_ok = match resolve_verified_wfp_app_paths(manifest, use_bridge) {
                    Ok((sb, xr)) => {
                        ensure_windows_firewall_rules_sync(sb.as_deref(), xr.as_deref()).is_ok()
                    }
                    Err(e) => {
                        return build_status_response(&mut st, false, Some(e), false);
                    }
                };

                // Stage & validate main sing-box TUN config inside protected runtime dir
                let (staged_main, _) = match stage_verified_config(
                    &config_path,
                    "runtime-config.json",
                    CoreKind::SingBox,
                    false,
                    "active-config.json",
                ) {
                    Ok(v) => v,
                    Err(e) => return build_status_response(&mut st, false, Some(e), fw_ok),
                };

                if use_bridge {
                    let Some(bc_raw) = bridge_config_path.as_deref() else {
                        return build_status_response(
                            &mut st,
                            false,
                            Some("Bridge mode requires bridge_config_path".into()),
                            fw_ok,
                        );
                    };
                    let Some(ref xr_sha) = manifest.xray_sha256 else {
                        return build_status_response(
                            &mut st,
                            false,
                            Some("xray.exe is not recorded in helper manifest".into()),
                            fw_ok,
                        );
                    };
                    let (staged_bridge, bridge_sanitized) = match stage_verified_config(
                        bc_raw,
                        "runtime-xray-bridge.json",
                        CoreKind::Xray,
                        true,
                        "active-bridge.json",
                    ) {
                        Ok(v) => v,
                        Err(e) => return build_status_response(&mut st, false, Some(e), fw_ok),
                    };
                    let socks_port = match extract_xray_socks_port(&bridge_sanitized) {
                        Ok(p) => p,
                        Err(e) => return build_status_response(&mut st, false, Some(e), fw_ok),
                    };

                    let xr_bin = helper_dir.join("xray.exe");
                    let staged_bridge_str = staged_bridge.display().to_string();
                    match spawn_service_process(&xr_bin, xr_sha, &["run", "-config", &staged_bridge_str]) {
                        Ok((bchild, bjob)) => {
                            st.bridge_child = Some(bchild);
                            st._bridge_job = Some(bjob);
                            st.bridge_expected = true;
                            st.bridge_port = Some(socks_port);
                        }
                        Err(e) => return build_status_response(&mut st, false, Some(e), fw_ok),
                    }

                    // Active protocol readiness verification: confirm Xray exited? Or responds to SOCKS5 handshake!
                    let deadline = Instant::now() + Duration::from_millis(3500);
                    let mut ready = false;
                    let mut early_err = None;
                    while Instant::now() < deadline {
                        if let Some(ref mut b) = st.bridge_child {
                            match b.try_wait() {
                                Ok(Some(code)) => {
                                    early_err = Some(format!("Xray bridge exited prematurely ({code})"));
                                    break;
                                }
                                Ok(None) => {}
                                Err(e) => {
                                    early_err = Some(format!("Xray bridge check error: {e}"));
                                    break;
                                }
                            }
                        }
                        if wait_socks5_bridge_port_ready(socks_port, Duration::from_millis(180)).is_ok() {
                            ready = true;
                            break;
                        }
                    }
                    if !ready {
                        st.stop_tun();
                        return build_status_response(
                            &mut st,
                            false,
                            Some(early_err.unwrap_or_else(|| {
                                "Xray SOCKS5 bridge did not pass handshake readiness check".into()
                            })),
                            fw_ok,
                        );
                    }
                }

                let sb_bin = helper_dir.join("sing-box.exe");
                if let Some(ref wintun_sha) = manifest.wintun_sha256 {
                    let wintun_path = helper_dir.join("wintun.dll");
                    if let Err(e) = verify_protected_file_integrity(&wintun_path, wintun_sha) {
                        st.stop_tun();
                        return build_status_response(&mut st, false, Some(e), fw_ok);
                    }
                }
                let staged_main_str = staged_main.display().to_string();
                match spawn_service_process(
                    &sb_bin,
                    &manifest.singbox_sha256,
                    &["run", "-c", &staged_main_str],
                ) {
                    Ok((child, job)) => {
                        st.child = Some(child);
                        st._job = Some(job);
                        build_status_response(&mut st, true, None, fw_ok)
                    }
                    Err(e) => {
                        st.stop_tun();
                        build_status_response(&mut st, false, Some(e), fw_ok)
                    }
                }
            }
        }
    }

    unsafe fn set_service_state(state: u32) {
        let Some(&raw_h) = STATUS_HANDLE.get() else {
            return;
        };
        let handle = raw_h as SERVICE_STATUS_HANDLE;
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: if state == SERVICE_RUNNING {
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
            } else {
                0
            },
            dwWin32ExitCode: 0,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: 0,
        };
        let _ = SetServiceStatus(handle, &status);
    }

    unsafe extern "system" fn service_ctrl_handler(control: u32) {
        if control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN {
            STOP_FLAG.store(true, Ordering::SeqCst);
            set_service_state(SERVICE_STOP_PENDING);
            let _ = OpenOptions::new().read(true).write(true).open(HELPER_PIPE_NAME);
        }
    }

    fn read_overlapped_line(pipe: HANDLE, max_bytes: usize, timeout_ms: u32) -> Result<String, String> {
        unsafe {
            let ev = CreateEventW(null(), 1, 0, null());
            if ev.is_null() {
                return Err("CreateEventW failed".into());
            }
            let mut out = Vec::with_capacity(1024);
            let mut chunk = [0u8; 4096];
            let deadline = Instant::now() + Duration::from_millis(timeout_ms as u64);

            loop {
                if out.len() >= max_bytes {
                    CloseHandle(ev);
                    return Err("Pipe request exceeded maximum allowed size".into());
                }
                let mut ov: OVERLAPPED = std::mem::zeroed();
                ov.hEvent = ev;
                let mut read_len: u32 = 0;
                let ok = ReadFile(
                    pipe,
                    chunk.as_mut_ptr(),
                    chunk.len() as u32,
                    &mut read_len,
                    &mut ov,
                );
                if ok == 0 {
                    let err = GetLastError();
                    if err == ERROR_IO_PENDING {
                        let rem = deadline
                            .saturating_duration_since(Instant::now())
                            .as_millis()
                            .min(u32::MAX as u128) as u32;
                        if rem == 0 || WaitForSingleObject(ev, rem) != WAIT_OBJECT_0 {
                            let _ = CancelIoEx(pipe, &ov);
                            CloseHandle(ev);
                            return Err("Timed out reading request from pipe client".into());
                        }
                        if GetOverlappedResult(pipe, &ov, &mut read_len, 0) == 0 {
                            break;
                        }
                    } else {
                        break;
                    }
                }
                if read_len == 0 {
                    break;
                }
                let slice = &chunk[..read_len as usize];
                if let Some(pos) = slice.iter().position(|&b| b == b'\n') {
                    out.extend_from_slice(&slice[..pos]);
                    break;
                }
                out.extend_from_slice(slice);
            }

            CloseHandle(ev);
            String::from_utf8(out).map_err(|_| "Pipe request was not valid UTF-8".into())
        }
    }

    fn handle_pipe_connection(pipe: HANDLE, manifest: &HelperManifest) {
        let auth_res = verify_pipe_client_authorization(pipe, manifest);
        let reply = match auth_res {
            Err(e) => HelperResponse {
                ok: false,
                error: Some(e),
                ..Default::default()
            },
            Ok(()) => match read_overlapped_line(pipe, MAX_PIPE_REQUEST_BYTES, 3000) {
                Ok(line) if !line.trim().is_empty() => {
                    match serde_json::from_str::<HelperRequest>(line.trim()) {
                        Ok(req) => handle_request(req, manifest),
                        Err(e) => HelperResponse {
                            ok: false,
                            error: Some(format!("Malformed helper request: {e}")),
                            ..Default::default()
                        },
                    }
                }
                Ok(_) => HelperResponse {
                    ok: false,
                    error: Some("Empty helper request".into()),
                    ..Default::default()
                },
                Err(e) => HelperResponse {
                    ok: false,
                    error: Some(e),
                    ..Default::default()
                },
            },
        };

        unsafe {
            let mut file = File::from_raw_handle(pipe as _);
            if let Ok(json_line) = serde_json::to_string(&reply) {
                let _ = writeln!(file, "{json_line}");
                let _ = file.flush();
            }
            let raw_h = file.as_raw_handle() as HANDLE;
            let _ = FlushFileBuffers(raw_h);
            let _ = DisconnectNamedPipe(raw_h);
            drop(file);
        }
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
        let svc_w = to_wide_null(HELPER_SERVICE_NAME);
        let handle = RegisterServiceCtrlHandlerW(svc_w.as_ptr(), Some(service_ctrl_handler));
        if handle.is_null() {
            return;
        }
        let _ = STATUS_HANDLE.set(handle as isize);
        set_service_state(SERVICE_START_PENDING);

        let manifest = match load_verified_manifest() {
            Ok(m) => m,
            Err(_) => {
                set_service_state(SERVICE_STOPPED);
                return;
            }
        };

        let cur_exe = match std::env::current_exe() {
            Ok(e) => e,
            Err(_) => {
                set_service_state(SERVICE_STOPPED);
                return;
            }
        };
        if verify_protected_file_integrity(&cur_exe, &manifest.helper_exe_sha256).is_err() {
            set_service_state(SERVICE_STOPPED);
            return;
        }

        // Strict pipe ACL: SYSTEM, Builtin Administrators, and ONLY the exact authorized installer user SID
        let sddl = format!(
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{})",
            manifest.authorized_user_sid
        );
        let sddl_w = to_wide_null(&sddl);
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        let sd_ok = ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            1,
            &mut sd,
            null_mut(),
        );
        if sd_ok == 0 || sd.is_null() {
            set_service_state(SERVICE_STOPPED);
            return;
        }

        set_service_state(SERVICE_RUNNING);

        let pipe_w = to_wide_null(HELPER_PIPE_NAME);

        while !STOP_FLAG.load(Ordering::SeqCst) {
            let sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            };
            let pipe = CreateNamedPipeW(
                pipe_w.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                MAX_CONCURRENT_PIPE_WORKERS as u32,
                65536,
                65536,
                0,
                &sa,
            );
            if pipe == INVALID_HANDLE_VALUE || pipe.is_null() {
                std::thread::sleep(Duration::from_millis(200));
                continue;
            }

            let ev = CreateEventW(null(), 1, 0, null());
            if ev.is_null() {
                CloseHandle(pipe);
                std::thread::sleep(Duration::from_millis(200));
                continue;
            }
            let mut ov: OVERLAPPED = std::mem::zeroed();
            ov.hEvent = ev;
            let mut connected = ConnectNamedPipe(pipe, &mut ov) != 0;
            if !connected {
                let err = GetLastError();
                if err == ERROR_PIPE_CONNECTED {
                    connected = true;
                } else if err == ERROR_IO_PENDING {
                    loop {
                        if STOP_FLAG.load(Ordering::SeqCst) {
                            let _ = CancelIoEx(pipe, &ov);
                            break;
                        }
                        if WaitForSingleObject(ev, 250) == WAIT_OBJECT_0 {
                            let mut transferred = 0u32;
                            connected = GetOverlappedResult(pipe, &ov, &mut transferred, 0) != 0;
                            break;
                        }
                    }
                }
            }
            CloseHandle(ev);

            if !connected || STOP_FLAG.load(Ordering::SeqCst) {
                CloseHandle(pipe);
                continue;
            }

            if ACTIVE_WORKERS.load(Ordering::SeqCst) >= MAX_CONCURRENT_PIPE_WORKERS {
                CloseHandle(pipe);
                continue;
            }

            ACTIVE_WORKERS.fetch_add(1, Ordering::SeqCst);
            let manifest_clone = manifest.clone();
            let raw_pipe = pipe as isize;
            std::thread::spawn(move || {
                handle_pipe_connection(raw_pipe as HANDLE, &manifest_clone);
                ACTIVE_WORKERS.fetch_sub(1, Ordering::SeqCst);
            });
        }

        LocalFree(sd as _);

        {
            let mut st = get_state().lock().unwrap_or_else(|e| e.into_inner());
            st.stop_tun();
            st.wfp = None;
        }
        set_service_state(SERVICE_STOPPED);
    }

    pub fn run_helper_service_entry() -> i32 {
        if std::env::args().any(|a| a == "--install-helper") {
            return run_install_helper_elevated();
        }
        unsafe {
            let mut svc_w = to_wide_null(HELPER_SERVICE_NAME);
            let table = [
                SERVICE_TABLE_ENTRYW {
                    lpServiceName: svc_w.as_mut_ptr(),
                    lpServiceProc: Some(service_main),
                },
                SERVICE_TABLE_ENTRYW {
                    lpServiceName: null_mut(),
                    lpServiceProc: None,
                },
            ];
            if StartServiceCtrlDispatcherW(table.as_ptr()) == 0 {
                1
            } else {
                0
            }
        }
    }
}

#[cfg(not(windows))]
mod unix_helper {
    use super::*;

    pub fn send_helper_command(_req: HelperRequest) -> Result<HelperResponse, String> {
        Err("SutemiHelper Windows service is only available on Windows".into())
    }

    pub fn query_helper_status() -> (bool, bool) {
        (false, false)
    }

    pub fn ensure_helper_started_if_installed() -> (bool, bool) {
        (false, false)
    }

    pub fn install_helper_service_with_uac() -> Result<(), String> {
        Err("SutemiHelper service installation is only available on Windows".into())
    }

    pub fn run_install_helper_elevated() -> i32 {
        1
    }

    pub fn run_helper_service_entry() -> i32 {
        1
    }
}

#[cfg(windows)]
pub use win_helper::{
    ensure_helper_started_if_installed, install_helper_service_with_uac, query_helper_status,
    run_helper_service_entry, run_install_helper_elevated, send_helper_command,
};
#[cfg(not(windows))]
pub use unix_helper::{
    ensure_helper_started_if_installed, install_helper_service_with_uac, query_helper_status,
    run_helper_service_entry, run_install_helper_elevated, send_helper_command,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_bytes(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn helper_request_disallows_arbitrary_bin_paths_in_serialization() {
        let req = HelperRequest::StartTun {
            core_kind: CoreKind::SingBox,
            use_bridge: false,
            config_path: r"C:\Users\Alice\AppData\Local\Sutemi\runtime-config.json".into(),
            bridge_config_path: None,
        };
        let encoded = serde_json::to_string(&req).expect("serialize");
        assert!(!encoded.contains("bin_path"));
        assert!(!encoded.contains("singbox_path"));
    }

    #[test]
    fn windows_sid_validator_rejects_sddl_injection() {
        assert!(is_valid_windows_sid("S-1-5-21-3623811015-3361044348-30300820-1013"));
        assert!(!is_valid_windows_sid("S-1-5-18)(A;;GA;;;WD"));
        assert!(!is_valid_windows_sid("AU"));
    }

    #[test]
    fn config_path_validator_rejects_traversal_and_unc() {
        assert!(validate_client_config_path_lexical(
            r"\\attacker\share\runtime-config.json",
            "runtime-config.json"
        )
        .is_err());
        assert!(validate_client_config_path_lexical(
            r"C:\Users\Bob\AppData\Local\Sutemi\..\Evil\runtime-config.json",
            "runtime-config.json"
        )
        .is_err());
        assert!(validate_client_config_path_lexical(
            r"C:\Users\Bob\AppData\Local\Sutemi\evil.exe",
            "runtime-config.json"
        )
        .is_err());
    }

    #[test]
    fn sanitize_core_config_strips_plugins_and_non_loopback_controllers() {
        let bad = r#"{
          "experimental": { "clash_api": { "external_controller": "0.0.0.0:9090" } },
          "inbounds": [{ "type": "tun", "interface_name": "evil0" }],
          "outbounds": [{ "type": "shadowsocks", "plugin": "cmd.exe" }]
        }"#;
        assert!(validate_and_sanitize_core_config(CoreKind::SingBox, false, bad).is_err());

        let with_plugin = r#"{
          "experimental": { "clash_api": { "external_controller": "127.0.0.1:9090" } },
          "inbounds": [{ "type": "tun", "interface_name": "other0", "mtu": 9000 }],
          "outbounds": [{ "type": "shadowsocks", "server": "1.2.3.4", "server_port": 443, "method": "aes-128-gcm", "password": "pw", "plugin": "calc.exe" }]
        }"#;
        let sanitized =
            validate_and_sanitize_core_config(CoreKind::SingBox, false, with_plugin).expect("sanitized");
        assert!(!sanitized.contains("calc.exe"));
        assert!(sanitized.contains("sutemi-tun0"));
        assert!(sanitized.contains("1500"));
    }
}
