use crate::types::{BuiltinSource, CoreKind, PersistedState};
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone)]
pub struct SutemiPaths {
    pub data_dir: PathBuf,
    pub state_file: PathBuf,
    pub proxy_backup_file: PathBuf,
    pub runtime_config_file: PathBuf,
    pub log_file: PathBuf,
    pub resource_dir: Option<PathBuf>,
}

impl SutemiPaths {
    pub fn resolve(resource_dir: Option<PathBuf>) -> Self {
        let base = resolve_local_data_dir();
        let data_dir = base.join("Sutemi");
        let _ = fs::create_dir_all(&data_dir);
        Self {
            state_file: data_dir.join("state.json"),
            proxy_backup_file: data_dir.join("proxy-backup.json"),
            runtime_config_file: data_dir.join("runtime-config.json"),
            log_file: data_dir.join("sutemi.log"),
            data_dir,
            resource_dir,
        }
    }

    pub fn resolve_core_binary(&self, kind: CoreKind) -> Option<PathBuf> {
        let bin_name = match (kind, cfg!(windows)) {
            (CoreKind::SingBox, true) => "sing-box.exe",
            (CoreKind::SingBox, false) => "sing-box",
            (CoreKind::Xray, true) => "xray.exe",
            (CoreKind::Xray, false) => "xray",
        };

        for dir in self.core_search_dirs() {
            let candidate = dir.join(bin_name);
            if candidate.is_file() {
                return Some(normalize_path(&candidate));
            }
        }
        None
    }

    pub fn has_wintun(&self) -> bool {
        if !cfg!(windows) {
            return true;
        }
        for dir in self.core_search_dirs() {
            if dir.join("wintun.dll").is_file() {
                return true;
            }
        }
        false
    }

    pub fn core_search_dirs(&self) -> Vec<PathBuf> {
        let mut dirs = Vec::new();

        if let Some(res) = &self.resource_dir {
            dirs.push(res.join("runtime").join("core"));
            dirs.push(res.join("core"));
            dirs.push(res.clone());
        }

        if let Ok(exe) = std::env::current_exe() {
            if let Some(parent) = exe.parent() {
                dirs.push(parent.join("runtime").join("core"));
                dirs.push(parent.join("resources").join("runtime").join("core"));
                dirs.push(parent.join("core"));
                dirs.push(parent.to_path_buf());
                if let Some(grand) = parent.parent() {
                    dirs.push(grand.join("runtime").join("core"));
                    if let Some(great) = grand.parent() {
                        dirs.push(great.join("runtime").join("core"));
                    }
                }
            }
        }

        if let Ok(cwd) = std::env::current_dir() {
            dirs.push(cwd.join("runtime").join("core"));
            if let Some(parent) = cwd.parent() {
                dirs.push(parent.join("runtime").join("core"));
            }
        }

        dirs.push(self.data_dir.join("core"));

        let mut deduped = Vec::new();
        for d in dirs {
            let norm = normalize_path(&d);
            if !deduped.contains(&norm) {
                deduped.push(norm);
            }
        }
        deduped
    }
}

pub fn resolve_local_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(val) = std::env::var("LOCALAPPDATA") {
            if !val.trim().is_empty() {
                return PathBuf::from(val);
            }
        }
        if let Ok(val) = std::env::var("APPDATA") {
            if !val.trim().is_empty() {
                return PathBuf::from(val);
            }
        }
    }

    #[cfg(not(windows))]
    {
        if let Ok(val) = std::env::var("XDG_DATA_HOME") {
            if !val.trim().is_empty() {
                return PathBuf::from(val);
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            if !home.trim().is_empty() {
                return PathBuf::from(home).join(".local").join("share");
            }
        }
    }

    std::env::temp_dir()
}

pub fn normalize_path(path: &Path) -> PathBuf {
    let resolved = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    strip_windows_verbatim_prefix(&resolved)
}

pub fn strip_windows_verbatim_prefix(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}

pub fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create directory {}: {e}", parent.display()))?;
    }

    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|e| format!("Failed to serialize JSON for {}: {e}", path.display()))?;

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        "{}.tmp.{}.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("sutemi"),
        std::process::id(),
        seq
    );
    let tmp_path = path.with_file_name(tmp_name);

    {
        let mut f = fs::File::create(&tmp_path)
            .map_err(|e| format!("Failed to create temp file {}: {e}", tmp_path.display()))?;
        f.write_all(&bytes)
            .map_err(|e| format!("Failed to write temp file {}: {e}", tmp_path.display()))?;
        let _ = f.sync_all();
    }

    if let Err(rename_err) = fs::rename(&tmp_path, path) {
        if path.exists() {
            let _ = fs::remove_file(path);
            fs::rename(&tmp_path, path).map_err(|e| {
                let _ = fs::remove_file(&tmp_path);
                format!(
                    "Failed to commit atomic file {} (initial: {rename_err}): {e}",
                    path.display()
                )
            })?;
        } else {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "Failed to commit atomic file {}: {rename_err}",
                path.display()
            ));
        }
    }

    Ok(())
}

pub fn read_json_file<T: DeserializeOwned>(path: &Path) -> Option<T> {
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn load_persisted_state(paths: &SutemiPaths) -> PersistedState {
    let mut state: PersistedState = read_json_file(&paths.state_file).unwrap_or_default();
    if !state.groups.iter().any(|g| g.id == 1) {
        state.groups.insert(
            0,
            crate::types::ServerGroup {
                id: 1,
                name: "Personal".to_string(),
                url: String::new(),
                updated_at: 0,
                is_builtin: false,
                source_id: None,
                smart_filtered: false,
                strict_tls: false,
            },
        );
    }
    state.profiles.retain_mut(crate::parser::sanitize_profile_legacy);
    if !state.preferences.mode.eq_ignore_ascii_case("tun") {
        state.preferences.mode = "proxy".to_string();
    } else {
        state.preferences.mode = "tun".to_string();
    }
    state.preferences.routing_mode =
        crate::types::normalize_routing_mode(&state.preferences.routing_mode);
    state.preferences.failover_mode =
        crate::types::normalize_failover_mode(&state.preferences.failover_mode);
    if state.preferences.leak_guard.fragment_length.trim().is_empty() {
        state.preferences.leak_guard.fragment_length = "100-200".to_string();
    }
    if state.preferences.leak_guard.fragment_interval.trim().is_empty() {
        state.preferences.leak_guard.fragment_interval = "10-20".to_string();
    }
    if let Some(sel) = state.selected_profile_id {
        if !state.profiles.iter().any(|p| p.id == sel) {
            state.selected_profile_id = state.profiles.first().map(|p| p.id);
        }
    }
    if let Some(bridge_id) = state.preferences.relay_bridge_profile_id {
        if !state.profiles.iter().any(|p| p.id == bridge_id) {
            state.preferences.relay_bridge_profile_id = None;
        }
    }
    let max_profile_id = state.profiles.iter().map(|p| p.id).max().unwrap_or(0);
    if state.next_profile_id <= max_profile_id {
        state.next_profile_id = max_profile_id + 1;
    }
    let max_group_id = state.groups.iter().map(|g| g.id).max().unwrap_or(1);
    if state.next_group_id <= max_group_id {
        state.next_group_id = max_group_id + 1;
    }
    state
}

pub fn save_persisted_state(paths: &SutemiPaths, state: &PersistedState) -> Result<(), String> {
    write_json_atomic(&paths.state_file, state)
}

pub fn builtin_sources() -> Vec<BuiltinSource> {
    vec![
        BuiltinSource {
            id: "fast-top100".to_string(),
            name: "Fast Top 100 (15m)".to_string(),
            desc: "100 fastest 3x HTTP-verified relays (15m refresh)".to_string(),
            url: "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/top100.txt".to_string(),
            fallback_urls: vec![
                "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/top100.txt".to_string(),
            ],
            tier: "public".to_string(),
        },
        BuiltinSource {
            id: "low-latency".to_string(),
            name: "Low-Latency <800ms (15m)".to_string(),
            desc: "Fast verified multi-protocol relays (15m refresh)".to_string(),
            url: "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/fast/configs.txt".to_string(),
            fallback_urls: vec![
                "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/fast/configs.txt".to_string(),
            ],
            tier: "public".to_string(),
        },
        BuiltinSource {
            id: "secure-tls".to_string(),
            name: "Secure TLS (15m)".to_string(),
            desc: "Verified Reality & TLS encrypted nodes (15m refresh)".to_string(),
            url: "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/secure/configs.txt".to_string(),
            fallback_urls: vec![
                "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/secure/configs.txt".to_string(),
            ],
            tier: "public".to_string(),
        },
        BuiltinSource {
            id: "verified-top100".to_string(),
            name: "Verified Top 100 (1h)".to_string(),
            desc: "Top 100 core-checked global relays (hourly)".to_string(),
            url: "https://raw.githubusercontent.com/sakha1370/OpenRay/refs/heads/main/output/main_top100_checked.txt".to_string(),
            fallback_urls: vec![
                "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/main_top100_checked.txt".to_string(),
            ],
            tier: "public".to_string(),
        },
        BuiltinSource {
            id: "global-valid".to_string(),
            name: "Global Valid (1h)".to_string(),
            desc: "Full validated multi-region global pool (hourly)".to_string(),
            url: "https://raw.githubusercontent.com/sakha1370/OpenRay/refs/heads/main/output/all_valid_proxies.txt".to_string(),
            fallback_urls: vec![
                "https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/all_valid_proxies.txt".to_string(),
            ],
            tier: "public".to_string(),
        },
        BuiltinSource {
            id: "vless-reality".to_string(),
            name: "VLESS & Reality Pool".to_string(),
            desc: "Core-validated VLESS & Reality nodes".to_string(),
            url: "https://raw.githubusercontent.com/Delta-Kronecker/V2ray-Config/refs/heads/main/config/protocols/vless.txt".to_string(),
            fallback_urls: vec![
                "https://raw.githubusercontent.com/Delta-Kronecker/V2ray-Config/refs/heads/main/config/all_configs.txt".to_string(),
                "https://cdn.jsdelivr.net/gh/Delta-Kronecker/V2ray-Config@main/config/protocols/vless.txt".to_string(),
                "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/protocols/vless.txt".to_string(),
                "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/protocols/vless.txt".to_string(),
                "https://raw.githubusercontent.com/sakha1370/OpenRay/refs/heads/main/output/kind/vless.txt".to_string(),
            ],
            tier: "public".to_string(),
        },
        BuiltinSource {
            id: "ru-mix".to_string(),
            name: "RU Resilient Mix (SS+All)".to_string(),
            desc: "Resilient multi-protocol mix for strict networks".to_string(),
            url: "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_SS%2BAll_RUS.txt".to_string(),
            fallback_urls: vec![
                "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_SS%2BAll_RUS.txt".to_string(),
                "https://cdn.jsdelivr.net/gh/igareck/vpn-configs-for-russia@main/BLACK_SS%2BAll_RUS.txt".to_string(),
            ],
            tier: "public".to_string(),
        },
        BuiltinSource {
            id: "ru-vless".to_string(),
            name: "RU Blacklist VLESS".to_string(),
            desc: "Full VLESS list optimized for strict networks".to_string(),
            url: "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS.txt".to_string(),
            fallback_urls: vec![
                "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_VLESS_RUS.txt".to_string(),
                "https://cdn.jsdelivr.net/gh/igareck/vpn-configs-for-russia@main/BLACK_VLESS_RUS.txt".to_string(),
            ],
            tier: "public".to_string(),
        },
    ]
}
