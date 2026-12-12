use crate::types::SmartSubMeta;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use tauri::{AppHandle, Manager};

#[derive(Debug, Clone)]
pub struct AppPaths {
    pub throne_exe: PathBuf,
    pub thronectl_exe: PathBuf,
    pub data_dir: PathBuf,
    pub key_file: PathBuf,
    pub state_file: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyBackup {
    #[serde(rename = "ProxyEnable")]
    pub proxy_enable: u32,
    #[serde(rename = "ProxyServer", default)]
    pub proxy_server: Option<String>,
    #[serde(rename = "ProxyOverride", default)]
    pub proxy_override: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ProfileExitEntry {
    pub country: String,
    #[serde(default)]
    pub ip_out: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct UiState {
    #[serde(default)]
    pub backup_proxy: Option<ProxyBackup>,
    #[serde(default)]
    pub proxy_active_by_us: bool,
    #[serde(default)]
    pub geo_host_cache: HashMap<String, String>,
    #[serde(default)]
    pub profile_exit_cache: HashMap<String, ProfileExitEntry>,
    #[serde(default)]
    pub smart_subs: HashMap<String, SmartSubMeta>,
    #[serde(default)]
    pub fail_strikes: HashMap<String, u32>,
    #[serde(flatten)]
    pub extra: HashMap<String, Value>,
}

static STATE_IO_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn state_io_lock() -> &'static Mutex<()> {
    STATE_IO_LOCK.get_or_init(|| Mutex::new(()))
}

fn find_dev_project_root() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.clone());
        if let Some(p) = cwd.parent() {
            candidates.push(p.to_path_buf());
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        let mut cur = exe.parent().map(Path::to_path_buf);
        for _ in 0..5 {
            if let Some(dir) = cur {
                candidates.push(dir.clone());
                cur = dir.parent().map(Path::to_path_buf);
            } else {
                break;
            }
        }
    }
    for dir in candidates {
        if dir.join("runtime").join("throne").exists() || dir.join("src").join("index.html").exists() {
            return Some(dir);
        }
    }
    None
}

fn strip_unc_prefix(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(s) = path.to_str() {
            if let Some(rest) = s.strip_prefix(r#"\\?\UNC\"#) {
                return PathBuf::from(format!(r#"\\{rest}"#));
            }
            if let Some(rest) = s.strip_prefix(r#"\\?\"#) {
                return PathBuf::from(rest);
            }
        }
    }
    path
}

fn find_file_recursive(dir: &Path, target_name: &str, max_depth: usize) -> Option<PathBuf> {
    let entries = fs::read_dir(dir).ok()?;
    let mut subdirs = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if let Ok(ft) = entry.file_type() {
            if ft.is_file() {
                if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    if name.eq_ignore_ascii_case(target_name) {
                        return Some(strip_unc_prefix(path));
                    }
                }
            } else if ft.is_dir() && max_depth > 0 {
                if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    let skip = name.eq_ignore_ascii_case("node_modules")
                        || name.eq_ignore_ascii_case(".git")
                        || name.eq_ignore_ascii_case("target")
                        || name.eq_ignore_ascii_case("EBWebView");
                    if !skip {
                        subdirs.push(path);
                    }
                }
            }
        }
    }
    if max_depth > 0 {
        for sub in subdirs {
            if let Some(found) = find_file_recursive(&sub, target_name, max_depth - 1) {
                return Some(found);
            }
        }
    }
    None
}

fn push_runtime_candidates(
    base: &Path,
    throne_candidates: &mut Vec<PathBuf>,
    ctl_candidates: &mut Vec<PathBuf>,
) {
    throne_candidates.push(base.join("runtime").join("throne").join("Throne.exe"));
    throne_candidates.push(base.join("_up_").join("runtime").join("throne").join("Throne.exe"));
    throne_candidates.push(base.join("resources").join("runtime").join("throne").join("Throne.exe"));
    throne_candidates.push(
        base.join("resources")
            .join("_up_")
            .join("runtime")
            .join("throne")
            .join("Throne.exe"),
    );
    throne_candidates.push(base.join("throne").join("Throne.exe"));
    throne_candidates.push(base.join("Throne.exe"));

    ctl_candidates.push(base.join("runtime").join("bin").join("thronectl.exe"));
    ctl_candidates.push(base.join("_up_").join("runtime").join("bin").join("thronectl.exe"));
    ctl_candidates.push(base.join("resources").join("runtime").join("bin").join("thronectl.exe"));
    ctl_candidates.push(
        base.join("resources")
            .join("_up_")
            .join("runtime")
            .join("bin")
            .join("thronectl.exe"),
    );
    ctl_candidates.push(base.join("bin").join("thronectl.exe"));
    ctl_candidates.push(base.join("thronectl.exe"));
}

fn resolve_binary(candidates: &[PathBuf], search_roots: &[PathBuf], target_name: &str) -> PathBuf {
    for p in candidates {
        if p.exists() {
            return strip_unc_prefix(p.clone());
        }
    }
    for root in search_roots {
        if let Some(found) = find_file_recursive(root, target_name, 5) {
            return found;
        }
    }
    strip_unc_prefix(candidates[0].clone())
}

pub fn resolve_paths(app: Option<&AppHandle>) -> AppPaths {
    if cfg!(debug_assertions) {
        if let Some(root) = find_dev_project_root() {
            let root = strip_unc_prefix(root);
            let data_dir = root.join("data").join("throne");
            return AppPaths {
                throne_exe: root.join("runtime").join("throne").join("Throne.exe"),
                thronectl_exe: root.join("runtime").join("bin").join("thronectl.exe"),
                key_file: data_dir.join("config").join("api.key"),
                data_dir,
                state_file: root.join("data").join("ui-state.json"),
            };
        }
    }

    let mut throne_candidates = Vec::new();
    let mut ctl_candidates = Vec::new();
    let mut search_roots = Vec::new();

    if let Some(handle) = app {
        if let Ok(res_dir_raw) = handle.path().resource_dir() {
            let res_dir = strip_unc_prefix(res_dir_raw);
            push_runtime_candidates(&res_dir, &mut throne_candidates, &mut ctl_candidates);
            search_roots.push(res_dir);
        }
    }

    if let Ok(exe_raw) = std::env::current_exe() {
        let exe = strip_unc_prefix(exe_raw);
        if let Some(exe_dir) = exe.parent() {
            let exe_dir_buf = exe_dir.to_path_buf();
            push_runtime_candidates(&exe_dir_buf, &mut throne_candidates, &mut ctl_candidates);
            if !search_roots.iter().any(|r| r == &exe_dir_buf) {
                search_roots.push(exe_dir_buf);
            }
        }
    }

    if let Some(root_raw) = find_dev_project_root() {
        let root = strip_unc_prefix(root_raw);
        throne_candidates.push(root.join("runtime").join("throne").join("Throne.exe"));
        ctl_candidates.push(root.join("runtime").join("bin").join("thronectl.exe"));
    }

    if throne_candidates.is_empty() {
        throne_candidates.push(PathBuf::from("runtime/throne/Throne.exe"));
    }
    if ctl_candidates.is_empty() {
        ctl_candidates.push(PathBuf::from("runtime/bin/thronectl.exe"));
    }

    let data_root = strip_unc_prefix(
        app.and_then(|h| h.path().app_data_dir().ok())
            .or_else(|| find_dev_project_root().map(|r| r.join("data")))
            .unwrap_or_else(|| PathBuf::from("data")),
    );

    let data_dir = data_root.join("throne");
    AppPaths {
        throne_exe: resolve_binary(&throne_candidates, &search_roots, "Throne.exe"),
        thronectl_exe: resolve_binary(&ctl_candidates, &search_roots, "thronectl.exe"),
        key_file: data_dir.join("config").join("api.key"),
        data_dir,
        state_file: data_root.join("ui-state.json"),
    }
}

pub fn read_ui_state(paths: &AppPaths) -> UiState {
    let _guard = state_io_lock().lock().ok();
    read_ui_state_unlocked(paths)
}

fn read_ui_state_unlocked(paths: &AppPaths) -> UiState {
    match fs::read_to_string(&paths.state_file) {
        Ok(raw) => {
            if raw.trim().is_empty() {
                return UiState::default();
            }
            serde_json::from_str::<UiState>(&raw).unwrap_or_default()
        }
        Err(_) => UiState::default(),
    }
}

pub fn update_ui_state<F>(paths: &AppPaths, logs: Option<&Mutex<VecDeque<String>>>, mutator: F) -> Result<UiState, String>
where
    F: FnOnce(&mut UiState),
{
    let _guard = state_io_lock().lock().map_err(|_| "State lock poisoned".to_string())?;
    let mut state = read_ui_state_unlocked(paths);
    mutator(&mut state);

    if let Some(parent) = paths.state_file.parent() {
        if let Err(err) = fs::create_dir_all(parent) {
            let msg = format!("Failed to save ui-state.json: {err}");
            if let Some(l) = logs {
                push_log(l, &msg);
            }
            return Err(msg);
        }
    }

    let pid = std::process::id();
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_name = format!(
        "{}.{}.{}.tmp",
        paths.state_file.file_name().and_then(|n| n.to_str()).unwrap_or("ui-state.json"),
        pid,
        ts
    );
    let tmp_path = paths.state_file.with_file_name(tmp_name);

    let json = serde_json::to_string_pretty(&state)
        .map_err(|err| format!("Failed to serialize ui-state.json: {err}"))?;

    if let Err(err) = fs::write(&tmp_path, json.as_bytes()) {
        let _ = fs::remove_file(&tmp_path);
        let msg = format!("Failed to save ui-state.json: {err}");
        if let Some(l) = logs {
            push_log(l, &msg);
        }
        return Err(msg);
    }

    // On Windows fs::rename overwrites an existing file in modern std (MoveFileExW MOVEFILE_REPLACE_EXISTING),
    // but remove+rename fallback ensures robustness across filesystems.
    if let Err(err) = fs::rename(&tmp_path, &paths.state_file) {
        let _ = fs::remove_file(&paths.state_file);
        if let Err(err2) = fs::rename(&tmp_path, &paths.state_file) {
            let _ = fs::remove_file(&tmp_path);
            let msg = format!("Failed to save ui-state.json: {err} / {err2}");
            if let Some(l) = logs {
                push_log(l, &msg);
            }
            return Err(msg);
        }
    }

    Ok(state)
}

pub fn push_log(logs: &Mutex<VecDeque<String>>, line: &str) {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return;
    }
    let stamp = chrono::Utc::now().format("%H:%M:%S").to_string();
    if let Ok(mut guard) = logs.lock() {
        for part in trimmed.lines() {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            guard.push_back(format!("[{stamp}] {p}"));
            while guard.len() > 220 {
                guard.pop_front();
            }
        }
    }
}
