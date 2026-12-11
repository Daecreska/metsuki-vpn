use crate::country::BLOCKED_AI_COUNTRIES;
use crate::engine::{
    cancel_active_latency_scan, delete_profiles_chunked, handle_disconnect_inner, normalize_groups,
    normalize_profiles, refresh_snapshot_inner, run_ctl, AppEngineState,
};
use crate::parser::{
    curate_links_list, extract_share_link_lines_from_body, resolve_safe_external_url,
};
use crate::storage::{read_ui_state, update_ui_state, ProfileExitEntry};
use crate::types::{
    builtin_sources, is_connected_state, is_finished_job_state, now_millis, parse_group_id,
    to_finite_int, ImportResponse, LatencyProgressPayload, NormalizedProfile, PruneStats,
    SmartImportResult, SmartSubMeta, AUTO_PRUNE_TEST_LIMIT, MAX_PING_MS, SMART_IMPORT_LIMIT,
};
use reqwest::redirect::Policy;
use reqwest::Client;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;
use url::Url;

pub async fn fetch_url_text(
    target_url: &str,
    max_bytes: usize,
    timeout_ms: u64,
    max_redirects: usize,
) -> Result<String, String> {
    let mut current_url = target_url.to_string();
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);

    for hop in 0..=max_redirects {
        let (parsed_url, safe_addrs) = resolve_safe_external_url(&current_url).await?;
        let host = parsed_url
            .host_str()
            .unwrap_or("")
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();

        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| "Subscription request timed out".to_string())?;

        let mut builder = Client::builder()
            .redirect(Policy::none())
            .user_agent("v2rayNG/1.9.0")
            .timeout(remaining)
            .connect_timeout(Duration::from_secs(10));

        if host.parse::<IpAddr>().is_err() {
            builder = builder.resolve_to_addrs(&host, &safe_addrs);
        }

        let client = builder
            .build()
            .map_err(|e| format!("Failed to create HTTP client: {e}"))?;

        let mut resp = tokio::time::timeout(
            remaining,
            client.get(current_url.as_str()).header("Accept", "*/*").send(),
        )
        .await
        .map_err(|_| "Subscription request timed out".to_string())?
        .map_err(|e| format!("Subscription request failed: {e}"))?;

        let status = resp.status().as_u16();
        if (300..400).contains(&status) {
            if let Some(loc_hdr) = resp.headers().get(reqwest::header::LOCATION) {
                if hop >= max_redirects {
                    return Err("Too many redirects".to_string());
                }
                let loc_str = loc_hdr
                    .to_str()
                    .map_err(|_| "Invalid redirect URL".to_string())?;
                let next_url = parsed_url
                    .join(loc_str)
                    .map_err(|_| "Invalid redirect URL".to_string())?;
                current_url = next_url.to_string();
                continue;
            }
        }

        if !(200..300).contains(&status) {
            return Err(format!("Subscription download failed (HTTP {status})"));
        }

        let mut buf = Vec::new();
        while let Some(rem) = deadline.checked_duration_since(Instant::now()) {
            match tokio::time::timeout(rem, resp.chunk()).await {
                Ok(Ok(Some(chunk))) => {
                    if buf.len() + chunk.len() > max_bytes {
                        return Err("Subscription file too large".to_string());
                    }
                    buf.extend_from_slice(&chunk);
                }
                Ok(Ok(None)) => {
                    return Ok(String::from_utf8_lossy(&buf).to_string());
                }
                Ok(Err(e)) => return Err(format!("Subscription stream error: {e}")),
                Err(_) => return Err("Subscription request timed out".to_string()),
            }
        }
        return Err("Subscription request timed out".to_string());
    }

    Err("Too many redirects".to_string())
}

async fn create_fresh_smart_group(state: &AppEngineState, group_name: &str) -> Result<i64, String> {
    let created = run_ctl(state, &["group", "add", group_name], "10s", 12_000, None).await?;
    if let Some(ref val) = created {
        if let Some(id) = to_finite_int(
            val.get("id")
                .or_else(|| val.get("ID"))
                .or_else(|| val.get("group").and_then(|g| g.get("id"))),
        ) {
            if id > 0 {
                return Ok(id);
            }
        }
    }

    let raw_groups = run_ctl(state, &["groups"], "8s", 10_000, None).await?;
    let groups = normalize_groups(raw_groups.as_ref());
    let matched = groups
        .into_iter()
        .filter(|g| g.name == group_name && g.url.is_empty())
        .max_by_key(|g| g.id);
    matched
        .map(|g| g.id)
        .ok_or_else(|| format!("Failed to create group: {group_name}"))
}

async fn import_text_chunked(
    state: &AppEngineState,
    text: &str,
    group_id: Option<i64>,
) -> Result<(), String> {
    const MAX_CHUNK_BYTES: usize = 750 * 1024;
    if text.len() <= MAX_CHUNK_BYTES {
        let gid_str = group_id.map(|g| g.to_string());
        let mut args = vec!["import"];
        if let Some(ref g) = gid_str {
            args.push("--group");
            args.push(g.as_str());
        }
        args.push("-");
        run_ctl(state, &args, "60s", 65_000, Some(text)).await?;
        return Ok(());
    }

    let mut batch: Vec<&str> = Vec::new();
    let mut batch_bytes: usize = 0;

    let flush = |batch_ref: &mut Vec<&str>, bytes_ref: &mut usize| -> String {
        let payload = batch_ref.join("\n");
        batch_ref.clear();
        *bytes_ref = 0;
        payload
    };

    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let lb = line.len() + 1;
        if !batch.is_empty() && batch_bytes + lb > MAX_CHUNK_BYTES {
            let chunk_text = flush(&mut batch, &mut batch_bytes);
            let gid_str = group_id.map(|g| g.to_string());
            let mut args = vec!["import"];
            if let Some(ref g) = gid_str {
                args.push("--group");
                args.push(g.as_str());
            }
            args.push("-");
            run_ctl(state, &args, "60s", 65_000, Some(&chunk_text)).await?;
        }
        batch.push(line);
        batch_bytes += lb;
    }

    if !batch.is_empty() {
        let chunk_text = batch.join("\n");
        let gid_str = group_id.map(|g| g.to_string());
        let mut args = vec!["import"];
        if let Some(ref g) = gid_str {
            args.push("--group");
            args.push(g.as_str());
        }
        args.push("-");
        run_ctl(state, &args, "60s", 65_000, Some(&chunk_text)).await?;
    }

    Ok(())
}

async fn clear_profiles_results_chunked(
    state: &AppEngineState,
    ids: &[i64],
    gid: Option<i64>,
) {
    if let Some(g) = gid.filter(|&g| g >= 0) {
        let g_str = g.to_string();
        let _ = run_ctl(state, &["clear", "--group", &g_str], "12s", 14_000, None).await;
        return;
    }
    for chunk in ids.chunks(400) {
        let str_ids: Vec<String> = chunk.iter().map(|i| i.to_string()).collect();
        let mut args = Vec::with_capacity(1 + str_ids.len());
        args.push("clear");
        for s in &str_ids {
            args.push(s.as_str());
        }
        let _ = run_ctl(state, &args, "12s", 14_000, None).await;
    }
}

pub async fn test_and_prune_profiles(
    state: &AppEngineState,
    target_ids: &[i64],
    max_auto_test: Option<usize>,
) -> Result<PruneStats, String> {
    let mut seen = HashSet::new();
    let mut clean_ids = Vec::new();
    for &id in target_ids {
        if id > 0 && seen.insert(id) {
            clean_ids.push(id);
        }
    }

    if clean_ids.is_empty() {
        return Ok(PruneStats {
            total_tested: 0,
            passed_ids: Vec::new(),
            failed_ids: Vec::new(),
            unknown_ids: Vec::new(),
            kept_count: 0,
            removed_count: 0,
            unknown_count: 0,
            skipped_too_many: false,
        });
    }

    let limit = max_auto_test.unwrap_or(AUTO_PRUNE_TEST_LIMIT);
    if clean_ids.len() > limit {
        state.add_log(&format!(
            "Skipped auto latency prune for {} servers (limit={limit}); use Ping all manually",
            clean_ids.len()
        ));
        return Ok(PruneStats {
            total_tested: 0,
            passed_ids: Vec::new(),
            failed_ids: Vec::new(),
            unknown_ids: clean_ids.clone(),
            kept_count: 0,
            removed_count: 0,
            unknown_count: clean_ids.len(),
            skipped_too_many: true,
        });
    }

    state.emit_latency_progress(LatencyProgressPayload {
        kind: "importing".to_string(),
        scanning: true,
        total: clean_ids.len(),
        done: 0,
        label: Some(format!("Verifying new servers (0 / {})...", clean_ids.len())),
        ..Default::default()
    });

    let clean_set: HashSet<i64> = clean_ids.iter().copied().collect();
    let mut measured_map: HashMap<i64, i64> = HashMap::new();

    async fn run_latency_pass(
        state: &AppEngineState,
        clean_set: &HashSet<i64>,
        ids_to_probe: &[i64],
        chunk_size: usize,
        label_prefix: &str,
        measured: &mut HashMap<i64, i64>,
    ) {
        clear_profiles_results_chunked(state, ids_to_probe, None).await;
        for (idx, chunk) in ids_to_probe.chunks(chunk_size).enumerate() {
            if state.is_quitting.load(Ordering::SeqCst)
                || state.engine_restarting.load(Ordering::SeqCst)
            {
                break;
            }
            let done_i = idx * chunk_size;
            state.emit_latency_progress(LatencyProgressPayload {
                kind: "importing".to_string(),
                scanning: true,
                total: ids_to_probe.len(),
                done: done_i,
                label: Some(format!("{label_prefix} ({done_i} / {})...", ids_to_probe.len())),
                ..Default::default()
            });
            let str_ids: Vec<String> = chunk.iter().map(|i| i.to_string()).collect();
            let mut args = vec!["test", "latency"];
            for s in &str_ids {
                args.push(s.as_str());
            }
            if let Ok(Some(res)) = run_ctl(state, &args, "75s", 80_000, None).await {
                if let Some(arr) = res.get("results").and_then(|v| v.as_array()) {
                    for r in arr {
                        let rid = to_finite_int(
                            r.get("id")
                                .or_else(|| r.get("profile_id"))
                                .or_else(|| r.get("ID")),
                        )
                        .unwrap_or(0);
                        let mut rlat = to_finite_int(
                            r.get("latency_ms")
                                .or_else(|| r.get("latency"))
                                .or_else(|| r.get("ping"))
                                .or_else(|| r.get("delay")),
                        );
                        let has_err = is_result_failed(r);
                        if rlat.unwrap_or(0) == 0 && has_err {
                            rlat = Some(-1);
                        }
                        if rid > 0 {
                            if let Some(val) = rlat.filter(|&v| v != 0) {
                                measured.insert(rid, val);
                            }
                        }
                    }
                }
            }
        }

        if let Ok(raw_profiles) = run_ctl(state, &["profiles"], "20s", 25_000, None).await {
            for p in normalize_profiles(state, raw_profiles.as_ref()) {
                if clean_set.contains(&p.id) && measured.get(&p.id).copied().unwrap_or(0) == 0 {
                    if let Some(lat) = p.latency.filter(|&v| v != 0) {
                        measured.insert(p.id, lat);
                    }
                }
            }
        }
    }

    run_latency_pass(
        state,
        &clean_set,
        &clean_ids,
        40,
        "Testing & pruning dead servers",
        &mut measured_map,
    )
    .await;

    let missing_ids: Vec<i64> = clean_ids
        .iter()
        .copied()
        .filter(|id| measured_map.get(id).copied().unwrap_or(0) == 0)
        .collect();
    if !missing_ids.is_empty()
        && !state.is_quitting.load(Ordering::SeqCst)
        && !state.engine_restarting.load(Ordering::SeqCst)
    {
        run_latency_pass(
            state,
            &clean_set,
            &missing_ids,
            20,
            "Retrying unverified servers",
            &mut measured_map,
        )
        .await;
    }

    let mut passed_ids = Vec::new();
    let mut failed_ids = Vec::new();
    let mut unknown_ids = Vec::new();

    for &id in &clean_ids {
        match measured_map.get(&id).copied() {
            None | Some(0) => unknown_ids.push(id),
            Some(lat) if lat < 0 || lat > MAX_PING_MS => failed_ids.push(id),
            Some(_) => passed_ids.push(id),
        }
    }

    if !failed_ids.is_empty() {
        if let Err(err) = delete_profiles_chunked(state, &failed_ids).await {
            state.add_log(&format!("Import prune error: {err}"));
        }
    }

    state.add_log(&format!(
        "Auto-filter on load: tested {}, verified={} (<={MAX_PING_MS}ms), removed={}, unknown={}",
        clean_ids.len(),
        passed_ids.len(),
        failed_ids.len(),
        unknown_ids.len()
    ));

    Ok(PruneStats {
        total_tested: clean_ids.len(),
        kept_count: passed_ids.len(),
        removed_count: failed_ids.len(),
        unknown_count: unknown_ids.len(),
        passed_ids,
        failed_ids,
        unknown_ids,
        skipped_too_many: false,
    })
}

async fn smart_import_subscription(
    state: &AppEngineState,
    url: &str,
    group_name: &str,
    existing_group: Option<(i64, String, String)>,
    strict_tls: bool,
) -> Result<SmartImportResult, String> {
    state.add_log(&format!("Smart import fetching: {url}"));
    state.emit_latency_progress(LatencyProgressPayload {
        kind: "importing".to_string(),
        scanning: true,
        total: 100,
        done: 15,
        label: Some(format!("Downloading \"{group_name}\"...")),
        ..Default::default()
    });

    let body = fetch_url_text(url, 12 * 1024 * 1024, 20_000, 5).await?;
    let Some(raw_lines) = extract_share_link_lines_from_body(&body) else {
        return Ok(SmartImportResult {
            fallback_to_raw: true,
            group_id: 0,
            raw_count: 0,
            alive_tcp_count: 0,
            kept_count: 0,
            removed_count: 0,
            unknown_count: 0,
        });
    };
    if raw_lines.is_empty() {
        return Ok(SmartImportResult {
            fallback_to_raw: true,
            group_id: 0,
            raw_count: 0,
            alive_tcp_count: 0,
            kept_count: 0,
            removed_count: 0,
            unknown_count: 0,
        });
    }

    state.emit_latency_progress(LatencyProgressPayload {
        kind: "importing".to_string(),
        scanning: true,
        total: 100,
        done: 40,
        label: Some(format!("TCP pre-filtering {} nodes...", raw_lines.len())),
        ..Default::default()
    });

    let tun_active = {
        let r = state.runtime.lock().unwrap();
        r.cached_status.tun && is_connected_state(&r.cached_status.state)
    };
    let curated = curate_links_list(&raw_lines, SMART_IMPORT_LIMIT, strict_tls, tun_active).await;
    if curated.lines.is_empty() {
        return Err(
            "No reachable servers found in this subscription (previous servers kept)".to_string(),
        );
    }

    let replace_raw_group = existing_group
        .as_ref()
        .map(|(id, _, u)| *id > 0 && !u.is_empty())
        .unwrap_or(false);

    let mut target_group_id: Option<i64> = None;
    let mut created_temp_group = false;
    if let Some((eid, _, eurl)) = &existing_group {
        if eurl.is_empty() {
            target_group_id = Some(*eid);
        }
    } else {
        let r = state.runtime.lock().unwrap();
        if let Some(by_name) = r
            .cached_groups
            .iter()
            .find(|g| g.name == group_name && g.url.is_empty())
        {
            target_group_id = Some(by_name.id);
        }
    }

    let mut old_local_ids: Vec<i64> = Vec::new();
    let gid = if let Some(tid) = target_group_id {
        if let Ok(raw_before) = run_ctl(state, &["profiles"], "20s", 25_000, None).await {
            old_local_ids = normalize_profiles(state, raw_before.as_ref())
                .into_iter()
                .filter(|p| p.group_id == tid)
                .map(|p| p.id)
                .collect();
        }
        tid
    } else {
        created_temp_group = true;
        create_fresh_smart_group(state, group_name).await?
    };

    let old_set: HashSet<i64> = old_local_ids.iter().copied().collect();
    let mut imported_new_ids: Vec<i64> = Vec::new();

    let import_res: Result<SmartImportResult, String> = async {
        let joined = curated.lines.join("\n");
        import_text_chunked(state, &joined, Some(gid)).await?;

        if let Ok(raw_after) = run_ctl(state, &["profiles"], "20s", 25_000, None).await {
            imported_new_ids = normalize_profiles(state, raw_after.as_ref())
                .into_iter()
                .filter(|p| p.group_id == gid && !old_set.contains(&p.id))
                .map(|p| p.id)
                .collect();
        }

        let prune_stats = test_and_prune_profiles(state, &imported_new_ids, None).await?;
        let has_previous_servers = !old_local_ids.is_empty() || replace_raw_group;
        let previous_working_count = if replace_raw_group {
            let ex_id = existing_group.as_ref().map(|x| x.0).unwrap_or(0);
            let r = state.runtime.lock().unwrap();
            r.cached_profiles
                .iter()
                .filter(|p| {
                    p.group_id == ex_id
                        && match p.latency {
                            None | Some(0) => true,
                            Some(l) => l > 0 && l <= MAX_PING_MS,
                        }
                })
                .count()
        } else {
            old_local_ids.len()
        };

        let measured_count = prune_stats.kept_count + prune_stats.removed_count;
        let coverage_ratio = if prune_stats.total_tested > 0 {
            (measured_count as f64) / (prune_stats.total_tested as f64)
        } else {
            0.0
        };

        let insufficient_confidence = has_previous_servers
            && prune_stats.unknown_count > 0
            && ((coverage_ratio < 0.6
                && prune_stats.kept_count < (previous_working_count / 2).max(5))
                || (previous_working_count >= 4
                    && prune_stats.unknown_count > prune_stats.kept_count
                    && prune_stats.kept_count < ((previous_working_count * 4) + 9) / 10));

        if prune_stats.kept_count == 0 || insufficient_confidence {
            imported_new_ids = prune_stats
                .passed_ids
                .iter()
                .copied()
                .chain(prune_stats.unknown_ids.iter().copied())
                .collect();
            if prune_stats.kept_count == 0 {
                return Err(if has_previous_servers {
                    "Update returned 0 verified working servers; previous servers kept".to_string()
                } else {
                    "No verified working servers found in this subscription".to_string()
                });
            }
            return Err(format!(
                "Update inconclusive ({} verified, {} unverified); previous servers kept",
                prune_stats.kept_count, prune_stats.unknown_count
            ));
        }

        imported_new_ids.clear();

        if !old_local_ids.is_empty() {
            delete_profiles_chunked(state, &old_local_ids).await?;
        }
        if replace_raw_group {
            if let Some((ex_id, _, _)) = existing_group {
                let need_disc = {
                    let r = state.runtime.lock().unwrap();
                    let run_id = r.cached_status.running_id.unwrap_or(0);
                    is_connected_state(&r.cached_status.state)
                        && r.cached_profiles
                            .iter()
                            .any(|p| p.id == run_id && p.group_id == ex_id)
                };
                if need_disc {
                    let _ = handle_disconnect_inner(state).await;
                }
                let ex_str = ex_id.to_string();
                let _ = run_ctl(state, &["group", "rm", &ex_str], "60s", 65_000, None).await;
            }
        }

        let paths = state.get_paths();
        let _ = update_ui_state(&paths, Some(&state.logs), |st| {
            st.smart_subs.insert(
                gid.to_string(),
                SmartSubMeta {
                    url: url.to_string(),
                    name: group_name.to_string(),
                    updated_at: now_millis(),
                    raw_count: curated.total_raw,
                    kept_count: prune_stats.kept_count,
                },
            );
        });

        state.add_log(&format!(
            "Smart import \"{group_name}\": {} raw -> {} non-blocked -> {} TCP-alive -> kept {} working",
            curated.total_raw, curated.parsed_count, curated.alive_tcp_count, prune_stats.kept_count
        ));

        Ok(SmartImportResult {
            fallback_to_raw: false,
            group_id: gid,
            raw_count: curated.total_raw,
            alive_tcp_count: curated.alive_tcp_count,
            kept_count: prune_stats.kept_count,
            removed_count: prune_stats.removed_count,
            unknown_count: prune_stats.unknown_count,
        })
    }
    .await;

    if import_res.is_err() {
        if created_temp_group && gid > 0 {
            let g_str = gid.to_string();
            let _ = run_ctl(state, &["group", "rm", &g_str], "30s", 35_000, None).await;
        } else if !imported_new_ids.is_empty() {
            let _ = delete_profiles_chunked(state, &imported_new_ids).await;
        }
    }

    import_res
}

pub async fn handle_import_inner(
    state: &AppEngineState,
    text: &str,
    group_id: Option<&Value>,
    smart_filter: bool,
    strict_tls: bool,
) -> Result<ImportResponse, String> {
    if text.len() > 12 * 1024 * 1024 {
        return Err("Import payload too large".to_string());
    }
    let valid_group_id = parse_group_id(group_id, true)?;
    cancel_active_latency_scan(state, true).await;

    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("Paste a link or subscription URL".to_string());
    }

    let is_single_url = (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
        && !trimmed.chars().any(|c| c.is_whitespace());

    let res: Result<ImportResponse, String> = async {
        let mut import_summary: Option<String> = None;

        if is_single_url {
            let paths = state.get_paths();
            let saved = read_ui_state(&paths);
            let existing = {
                let r = state.runtime.lock().unwrap();
                r.cached_groups
                    .iter()
                    .find(|g| g.url == trimmed)
                    .or_else(|| {
                        saved.smart_subs.iter().find_map(|(gid_s, meta)| {
                            if meta.url == trimmed {
                                let gid_num = gid_s.parse::<i64>().ok()?;
                                r.cached_groups.iter().find(|g| g.id == gid_num)
                            } else {
                                None
                            }
                        })
                    })
                    .map(|g| (g.id, g.name.clone(), g.url.clone()))
            };

            if smart_filter {
                let mut host_label = "Custom Sub".to_string();
                if let Ok(u) = Url::parse(trimmed) {
                    let seg = u
                        .path_segments()
                        .and_then(|s| s.filter(|p| !p.is_empty()).last())
                        .unwrap_or("");
                    let h = u.host_str().unwrap_or("Custom Sub");
                    host_label = if !seg.is_empty() {
                        format!("{h}/{seg}").chars().take(34).collect()
                    } else {
                        h.to_string()
                    };
                }
                let group_name = existing
                    .as_ref()
                    .map(|x| x.1.clone())
                    .unwrap_or(host_label);

                let res = smart_import_subscription(
                    state,
                    trimmed,
                    &group_name,
                    existing.clone(),
                    strict_tls,
                )
                .await?;
                if !res.fallback_to_raw {
                    let unknown_sfx = if res.unknown_count > 0 {
                        format!(", {} unknown", res.unknown_count)
                    } else {
                        String::new()
                    };
                    let summary = format!(
                        "Loaded {} fast servers (<={MAX_PING_MS}ms), removed {} slow/dead{unknown_sfx}",
                        res.kept_count, res.removed_count
                    );
                    let snap = refresh_snapshot_inner(state, None).await;
                    return Ok(ImportResponse {
                        snapshot: snap,
                        import_summary: Some(summary),
                    });
                }
            }

            let before_ids: HashSet<i64> = {
                state
                    .runtime
                    .lock()
                    .unwrap()
                    .cached_profiles
                    .iter()
                    .map(|p| p.id)
                    .collect()
            };

            if let Some((ex_id, _, ref ex_url)) = existing {
                if !ex_url.is_empty() {
                    let id_s = ex_id.to_string();
                    run_ctl(state, &["sub", "update", &id_s], "120s", 125_000, None).await?;
                } else {
                    let need_disc = {
                        let r = state.runtime.lock().unwrap();
                        let run_id = r.cached_status.running_id.unwrap_or(0);
                        is_connected_state(&r.cached_status.state)
                            && r.cached_profiles
                                .iter()
                                .any(|p| p.id == run_id && p.group_id == ex_id)
                    };
                    if need_disc {
                        handle_disconnect_inner(state).await?;
                    }
                    let _ = update_ui_state(&paths, Some(&state.logs), |st| {
                        st.smart_subs.remove(&ex_id.to_string());
                    });
                    let id_s = ex_id.to_string();
                    let _ = run_ctl(state, &["group", "rm", &id_s], "60s", 65_000, None).await;
                    if run_ctl(state, &["sub", "add", trimmed], "120s", 125_000, None)
                        .await
                        .is_err()
                    {
                        run_ctl(
                            state,
                            &["import", "--url", trimmed],
                            "120s",
                            125_000,
                            None,
                        )
                        .await?;
                    }
                }
            } else if run_ctl(state, &["sub", "add", trimmed], "120s", 125_000, None)
                .await
                .is_err()
            {
                run_ctl(
                    state,
                    &["import", "--url", trimmed],
                    "120s",
                    125_000,
                    None,
                )
                .await?;
            }

            if let Ok(raw_after) = run_ctl(state, &["profiles"], "20s", 25_000, None).await {
                let ex_id_opt = existing.as_ref().map(|x| x.0);
                let candidates: Vec<i64> = normalize_profiles(state, raw_after.as_ref())
                    .into_iter()
                    .filter(|p| {
                        !before_ids.contains(&p.id)
                            || (ex_id_opt == Some(p.group_id)
                                && match p.latency {
                                    None => true,
                                    Some(l) => l <= 0 || l > MAX_PING_MS,
                                })
                    })
                    .map(|p| p.id)
                    .collect();

                if candidates.len() > AUTO_PRUNE_TEST_LIMIT {
                    import_summary = Some(format!(
                        "Loaded {} servers (use Ping all to scan)",
                        candidates.len()
                    ));
                } else if !candidates.is_empty() && smart_filter {
                    let stats = test_and_prune_profiles(state, &candidates, None).await?;
                    let unknown_sfx = if stats.unknown_count > 0 {
                        format!(", {} unknown", stats.unknown_count)
                    } else {
                        String::new()
                    };
                    import_summary = Some(format!(
                        "Loaded {} fast servers (<={MAX_PING_MS}ms), removed {} slow/dead{unknown_sfx}",
                        stats.kept_count, stats.removed_count
                    ));
                } else if !candidates.is_empty() {
                    import_summary = Some(format!("Loaded {} server(s)", candidates.len()));
                }
            }
        } else {
            let before_ids: HashSet<i64> = {
                state
                    .runtime
                    .lock()
                    .unwrap()
                    .cached_profiles
                    .iter()
                    .map(|p| p.id)
                    .collect()
            };

            let decoded_lines = extract_share_link_lines_from_body(trimmed);
            let mut import_payload = trimmed.to_string();

            if let Some(lines) = decoded_lines {
                if !lines.is_empty() {
                    if smart_filter && lines.len() > 150 {
                        let tun_active = {
                            let r = state.runtime.lock().unwrap();
                            r.cached_status.tun && is_connected_state(&r.cached_status.state)
                        };
                        let curated =
                            curate_links_list(&lines, SMART_IMPORT_LIMIT, strict_tls, tun_active)
                                .await;
                        if curated.lines.is_empty() {
                            return Err(format!(
                                "No fast servers (<={MAX_PING_MS}ms) found in pasted list"
                            ));
                        }
                        import_payload = curated.lines.join("\n");
                    } else {
                        import_payload = lines.join("\n");
                    }
                }
            }

            import_text_chunked(state, &import_payload, valid_group_id).await?;

            if let Ok(raw_after) = run_ctl(state, &["profiles"], "20s", 25_000, None).await {
                let new_ids: Vec<i64> = normalize_profiles(state, raw_after.as_ref())
                    .into_iter()
                    .filter(|p| !before_ids.contains(&p.id))
                    .map(|p| p.id)
                    .collect();

                if new_ids.len() > AUTO_PRUNE_TEST_LIMIT {
                    import_summary = Some(format!(
                        "Imported {} server(s) (use Ping all to scan)",
                        new_ids.len()
                    ));
                } else if new_ids.len() > 5 && smart_filter {
                    let stats = test_and_prune_profiles(state, &new_ids, None).await?;
                    let unknown_sfx = if stats.unknown_count > 0 {
                        format!(", {} unknown", stats.unknown_count)
                    } else {
                        String::new()
                    };
                    if stats.kept_count > 0 {
                        let tail = if stats.removed_count > 0 {
                            format!(", removed {} dead/slow{unknown_sfx}", stats.removed_count)
                        } else {
                            unknown_sfx
                        };
                        import_summary = Some(format!("Loaded {} server(s){tail}", stats.kept_count));
                    } else {
                        import_summary = Some(format!(
                            "No working servers added (removed {} dead/slow{unknown_sfx})",
                            stats.removed_count
                        ));
                    }
                } else if !new_ids.is_empty() {
                    import_summary = Some(format!("Imported {} server(s)", new_ids.len()));
                }
            }
        }

        let snap = refresh_snapshot_inner(state, None).await;
        Ok(ImportResponse {
            snapshot: snap,
            import_summary,
        })
    }
    .await;

    state.emit_latency_progress(LatencyProgressPayload {
        kind: "importing".to_string(),
        scanning: false,
        total: 100,
        done: 100,
        label: Some(String::new()),
        ..Default::default()
    });

    res
}

pub async fn handle_add_builtin_inner(
    state: &AppEngineState,
    source_id: &str,
    smart_filter: bool,
    strict_tls: bool,
) -> Result<ImportResponse, String> {
    cancel_active_latency_scan(state, true).await;
    let sources = builtin_sources();
    let src = sources
        .into_iter()
        .find(|s| s.id == source_id)
        .ok_or_else(|| "Source not found".to_string())?;

    let paths = state.get_paths();
    let saved = read_ui_state(&paths);
    let existing = {
        let r = state.runtime.lock().unwrap();
        r.cached_groups
            .iter()
            .find(|g| g.url == src.url || g.name == src.name)
            .or_else(|| {
                saved.smart_subs.iter().find_map(|(gid_s, meta)| {
                    if meta.url == src.url {
                        let gid_num = gid_s.parse::<i64>().ok()?;
                        r.cached_groups.iter().find(|g| g.id == gid_num)
                    } else {
                        None
                    }
                })
            })
            .map(|g| (g.id, g.name.clone(), g.url.clone()))
    };

    let res: Result<ImportResponse, String> = async {
        if smart_filter {
            let smart_res = smart_import_subscription(
                state,
                &src.url,
                &src.name,
                existing.clone(),
                strict_tls,
            )
            .await?;
            if !smart_res.fallback_to_raw {
                let unknown_sfx = if smart_res.unknown_count > 0 {
                    format!(", {} unknown", smart_res.unknown_count)
                } else {
                    String::new()
                };
                let summary = format!(
                    "{}: {} fast servers (<={MAX_PING_MS}ms) kept, {} dead/slow removed{unknown_sfx}",
                    src.name, smart_res.kept_count, smart_res.removed_count
                );
                let snap = refresh_snapshot_inner(state, None).await;
                return Ok(ImportResponse {
                    snapshot: snap,
                    import_summary: Some(summary),
                });
            }
        }

        if let Some((ex_id, _, ref ex_url)) = existing {
            if ex_url.is_empty() {
                let need_disc = {
                    let r = state.runtime.lock().unwrap();
                    let run_id = r.cached_status.running_id.unwrap_or(0);
                    is_connected_state(&r.cached_status.state)
                        && r.cached_profiles
                            .iter()
                            .any(|p| p.id == run_id && p.group_id == ex_id)
                };
                if need_disc {
                    handle_disconnect_inner(state).await?;
                }
                let _ = update_ui_state(&paths, Some(&state.logs), |st| {
                    st.smart_subs.remove(&ex_id.to_string());
                });
                let id_s = ex_id.to_string();
                let _ = run_ctl(state, &["group", "rm", &id_s], "30s", 35_000, None).await;
            }
        }

        let before_ids: HashSet<i64> = {
            state
                .runtime
                .lock()
                .unwrap()
                .cached_profiles
                .iter()
                .map(|p| p.id)
                .collect()
        };

        if let Some((ex_id, _, ref ex_url)) = existing {
            if !ex_url.is_empty() {
                let id_s = ex_id.to_string();
                run_ctl(state, &["sub", "update", &id_s], "120s", 125_000, None).await?;
            } else {
                run_ctl(
                    state,
                    &["sub", "add", &src.url, "--name", &src.name],
                    "120s",
                    125_000,
                    None,
                )
                .await?;
            }
        } else {
            run_ctl(
                state,
                &["sub", "add", &src.url, "--name", &src.name],
                "120s",
                125_000,
                None,
            )
            .await?;
        }

        let mut import_summary: Option<String> = None;
        if let Ok(raw_after) = run_ctl(state, &["profiles"], "20s", 25_000, None).await {
            let ex_id_opt = existing.as_ref().map(|x| x.0);
            let candidates: Vec<i64> = normalize_profiles(state, raw_after.as_ref())
                .into_iter()
                .filter(|p| {
                    !before_ids.contains(&p.id)
                        || (ex_id_opt == Some(p.group_id)
                            && match p.latency {
                                None => true,
                                Some(l) => l <= 0 || l > MAX_PING_MS,
                            })
                })
                .map(|p| p.id)
                .collect();

            if candidates.len() > AUTO_PRUNE_TEST_LIMIT {
                import_summary = Some(format!(
                    "{}: loaded {} servers (use Ping all to scan)",
                    src.name,
                    candidates.len()
                ));
            } else if !candidates.is_empty() && smart_filter {
                let stats = test_and_prune_profiles(state, &candidates, None).await?;
                let unknown_sfx = if stats.unknown_count > 0 {
                    format!(", {} unknown", stats.unknown_count)
                } else {
                    String::new()
                };
                import_summary = Some(format!(
                    "{}: {} fast servers (<={MAX_PING_MS}ms) kept, {} dead/slow removed{unknown_sfx}",
                    src.name, stats.kept_count, stats.removed_count
                ));
            } else if !candidates.is_empty() {
                import_summary = Some(format!(
                    "{}: loaded {} server(s)",
                    src.name,
                    candidates.len()
                ));
            }
        }

        let snap = refresh_snapshot_inner(state, None).await;
        Ok(ImportResponse {
            snapshot: snap,
            import_summary,
        })
    }
    .await;

    state.emit_latency_progress(LatencyProgressPayload {
        kind: "importing".to_string(),
        scanning: false,
        total: 100,
        done: 100,
        label: Some(String::new()),
        ..Default::default()
    });

    res
}

fn is_result_failed(r: &Value) -> bool {
    let has_truthy = |k: &str| -> bool {
        match r.get(k) {
            Some(Value::Bool(b)) => *b,
            Some(Value::String(s)) => !s.is_empty(),
            Some(Value::Null) | None => false,
            Some(Value::Number(n)) => n.as_i64().unwrap_or(0) != 0,
            _ => true,
        }
    };
    has_truthy("error")
        || has_truthy("timed_out")
        || has_truthy("timeout")
        || r.get("ok") == Some(&Value::Bool(false))
        || r.get("success") == Some(&Value::Bool(false))
}

fn is_no_wait_unsupported(err_msg: &str) -> bool {
    let low = err_msg.to_ascii_lowercase();
    low.contains("unknown flag")
        || low.contains("flag provided but not defined")
        || low.contains("no-wait")
}

fn extract_job_id(job: Option<&Value>) -> Option<String> {
    let obj = job?.as_object()?;
    let id_val = obj
        .get("id")
        .or_else(|| obj.get("job_id"))
        .or_else(|| obj.get("ID"))?;
    match id_val {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn build_priority_batches(target_ids: &[i64], profiles: &[NormalizedProfile]) -> Vec<Vec<i64>> {
    if target_ids.len() <= 1 {
        return vec![target_ids.to_vec()];
    }
    let by_id: HashMap<i64, &NormalizedProfile> = profiles.iter().map(|p| (p.id, p)).collect();
    let mut alive: Vec<(i64, i64)> = Vec::new();
    let mut untested: Vec<i64> = Vec::new();
    let mut dead: Vec<i64> = Vec::new();

    for &id in target_ids {
        match by_id.get(&id).and_then(|p| p.latency) {
            Some(l) if l > 0 => alive.push((id, l)),
            Some(l) if l < 0 => dead.push(id),
            _ => untested.push(id),
        }
    }
    alive.sort_by_key(|x| x.1);

    let mut batches = Vec::new();
    for ch in alive.chunks(180) {
        batches.push(ch.iter().map(|x| x.0).collect());
    }
    for ch in untested.chunks(400) {
        batches.push(ch.to_vec());
    }
    for ch in dead.chunks(400) {
        batches.push(ch.to_vec());
    }
    batches
}

pub async fn run_latency_test_inner(
    state: &AppEngineState,
    group_id: Option<i64>,
    profile_ids: Option<Vec<i64>>,
) -> Result<crate::types::FullSnapshot, String> {
    {
        let r = state.runtime.lock().unwrap();
        if r.engine_state.phase != "ready" {
            return Err(r.engine_state.message.clone());
        }
    }
    if state
        .latency_scan_running
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("Another test is already running".to_string());
    }

    let token = CancellationToken::new();
    state.latency_scan_cancel.store(false, Ordering::SeqCst);
    if let Ok(mut g) = state.active_latency_job_id.lock() {
        *g = None;
    }
    if let Ok(mut g) = state.active_scan_token.lock() {
        *g = Some(token.clone());
    }

    let result = run_latency_test_body(state, group_id, profile_ids, token).await;

    let was_cancelled = state.latency_scan_cancel.load(Ordering::SeqCst);
    state.latency_scan_running.store(false, Ordering::SeqCst);
    state.latency_scan_cancel.store(false, Ordering::SeqCst);
    if let Ok(mut g) = state.active_latency_job_id.lock() {
        *g = None;
    }
    if let Ok(mut g) = state.active_scan_token.lock() {
        *g = None;
    }
    state.scan_finished_notify.notify_waiters();

    if let Ok((total, done, online_count, is_single, tested_ids)) = result {
        if state.scan_waiters.load(Ordering::SeqCst) == 0 {
            let _lock = state.mutation_lock.lock().await;
            refresh_snapshot_inner(state, Some(&tested_ids)).await;
        }
        state.emit_latency_progress(LatencyProgressPayload {
            kind: "latency".to_string(),
            scanning: false,
            cancelled: Some(was_cancelled),
            single: Some(is_single),
            total,
            done,
            online_count: Some(online_count),
            active_ids: Some(Vec::new()),
            delta_completed: Some(HashMap::new()),
            ..Default::default()
        });
        return Ok(state.get_full_snapshot());
    }

    // Even on empty or error return snapshot or propagate error cleanly
    match result {
        Ok(_) => Ok(state.get_full_snapshot()),
        Err(e) => Err(e),
    }
}

async fn run_latency_test_body(
    state: &AppEngineState,
    group_id: Option<i64>,
    profile_ids: Option<Vec<i64>>,
    token: CancellationToken,
) -> Result<(usize, usize, usize, bool, Vec<i64>), String> {
    let (profiles_snap, groups_snap) = {
        let r = state.runtime.lock().unwrap();
        (r.cached_profiles.clone(), r.cached_groups.clone())
    };

    let target_ids: Vec<i64> = if let Some(pids) = profile_ids.filter(|v| !v.is_empty()) {
        let existing: HashSet<i64> = profiles_snap.iter().map(|p| p.id).collect();
        let mut seen = HashSet::new();
        pids.into_iter()
            .filter(|id| *id > 0 && existing.contains(id) && seen.insert(*id))
            .collect()
    } else if let Some(gid) = group_id.filter(|&g| g >= 0) {
        profiles_snap
            .iter()
            .filter(|p| p.group_id == gid)
            .map(|p| p.id)
            .collect()
    } else {
        profiles_snap.iter().map(|p| p.id).collect()
    };

    if target_ids.is_empty() {
        let _lock = state.mutation_lock.lock().await;
        refresh_snapshot_inner(state, None).await;
        return Ok((0, 0, 0, false, Vec::new()));
    }

    let valid_gid = group_id.filter(|&gid| gid >= 0 && groups_snap.iter().any(|g| g.id == gid));
    let group_total_count = valid_gid
        .map(|gid| profiles_snap.iter().filter(|p| p.group_id == gid).count())
        .unwrap_or(0);
    let use_whole_group_cmd = valid_gid.is_some()
        && target_ids.len() > 1
        && target_ids.len() == group_total_count
        && target_ids.len() <= 400;

    let batches = if use_whole_group_cmd {
        vec![target_ids.clone()]
    } else {
        build_priority_batches(&target_ids, &profiles_snap)
    };

    let ordered_target_ids: Vec<i64> = batches.iter().flatten().copied().collect();
    let total_targets = ordered_target_ids.len();
    let is_single = total_targets == 1;
    let fallback_poll_interval_ms = if total_targets > 600 { 3000u64 } else { 1400u64 };

    let mut completed_map: HashMap<i64, i64> = HashMap::new();
    let mut online_count: usize = 0;

    let record_completion = |id: i64,
                             lat: i64,
                             tick_delta: &mut HashMap<String, i64>,
                             completed: &mut HashMap<i64, i64>,
                             online: &mut usize| {
        if !completed.contains_key(&id) {
            completed.insert(id, lat);
            if lat > 0 {
                *online += 1;
            }
            tick_delta.insert(id.to_string(), lat);
            let mut r = state.runtime.lock().unwrap();
            if let Some(p) = r.cached_profiles.iter_mut().find(|x| x.id == id) {
                p.latency = Some(lat);
            }
        }
    };

    let publish = |active_ids: Vec<i64>,
                   tick_delta: HashMap<String, i64>,
                   include_targets: bool,
                   done_cnt: usize,
                   online_cnt: usize| {
        state.emit_latency_progress(LatencyProgressPayload {
            kind: "latency".to_string(),
            scanning: true,
            single: Some(is_single),
            total: total_targets,
            done: done_cnt,
            online_count: Some(online_cnt),
            target_ids: if include_targets {
                Some(ordered_target_ids.clone())
            } else {
                None
            },
            active_ids: Some(active_ids),
            delta_completed: Some(tick_delta),
            ..Default::default()
        });
    };

    publish(
        ordered_target_ids.iter().take(6).copied().collect(),
        HashMap::new(),
        true,
        0,
        0,
    );

    for batch_ids in batches {
        if state.latency_scan_cancel.load(Ordering::SeqCst) || token.is_cancelled() {
            break;
        }
        clear_profiles_results_chunked(
            state,
            &batch_ids,
            if use_whole_group_cmd { valid_gid } else { None },
        )
        .await;
        if state.latency_scan_cancel.load(Ordering::SeqCst) || token.is_cancelled() {
            break;
        }

        let batch_set: HashSet<i64> = batch_ids.iter().copied().collect();
        {
            let mut r = state.runtime.lock().unwrap();
            for p in &mut r.cached_profiles {
                if batch_set.contains(&p.id) {
                    p.latency = Some(0);
                    p.latency_at = 0;
                }
            }
        }

        let gid_str = valid_gid.map(|g| g.to_string());
        let id_strs: Vec<String> = batch_ids.iter().map(|i| i.to_string()).collect();
        let mut ctl_args: Vec<&str> = vec!["test", "latency"];
        if use_whole_group_cmd {
            if let Some(ref gs) = gid_str {
                ctl_args.push("--group");
                ctl_args.push(gs.as_str());
            }
        } else {
            for s in &id_strs {
                ctl_args.push(s.as_str());
            }
        }
        ctl_args.push("--no-wait");

        let mut async_supported = true;
        let job_opt = match run_ctl(state, &ctl_args, "12s", 15_000, None).await {
            Ok(j) => j,
            Err(err) => {
                if is_no_wait_unsupported(&err) {
                    async_supported = false;
                    None
                } else {
                    return Err(err);
                }
            }
        };

        let job_id_opt = extract_job_id(job_opt.as_ref());
        if async_supported && job_id_opt.is_some() {
            let job_id = job_id_opt.unwrap();
            if let Ok(mut g) = state.active_latency_job_id.lock() {
                *g = Some(job_id.clone());
            }

            let mut init_delta = HashMap::new();
            if let Some(arr) = job_opt
                .as_ref()
                .and_then(|j| j.get("results"))
                .and_then(|v| v.as_array())
            {
                for r in arr {
                    let rid = to_finite_int(
                        r.get("id")
                            .or_else(|| r.get("profile_id"))
                            .or_else(|| r.get("ID")),
                    )
                    .unwrap_or(0);
                    if rid <= 0 {
                        continue;
                    }
                    let mut rlat = to_finite_int(
                        r.get("latency_ms")
                            .or_else(|| r.get("latency"))
                            .or_else(|| r.get("ping"))
                            .or_else(|| r.get("delay")),
                    );
                    if rlat.unwrap_or(0) == 0 && is_result_failed(r) {
                        rlat = Some(-1);
                    }
                    if let Some(lat) = rlat.filter(|&v| v != 0) {
                        record_completion(
                            rid,
                            lat,
                            &mut init_delta,
                            &mut completed_map,
                            &mut online_count,
                        );
                    }
                }
            }

            let mut job_state = job_opt
                .as_ref()
                .and_then(|j| j.get("state").or_else(|| j.get("status")))
                .and_then(|v| v.as_str())
                .unwrap_or("running")
                .to_ascii_lowercase();
            let mut job_streams_results = !init_delta.is_empty();

            let pending_in_batch = |done_map: &HashMap<i64, i64>| -> Vec<i64> {
                batch_ids
                    .iter()
                    .copied()
                    .filter(|id| !done_map.contains_key(id))
                    .take(6)
                    .collect()
            };

            publish(
                pending_in_batch(&completed_map),
                init_delta,
                false,
                completed_map.len(),
                online_count,
            );

            let mut last_profiles_poll = Instant::now();
            let batch_timeout_ms = (batch_ids.len() as u64 * 180).max(180_000);
            let batch_deadline = Instant::now() + Duration::from_millis(batch_timeout_ms);

            while !is_finished_job_state(&job_state) && Instant::now() < batch_deadline {
                tokio::select! {
                    _ = token.cancelled() => {},
                    _ = tokio::time::sleep(Duration::from_millis(550)) => {}
                }

                if state.latency_scan_cancel.load(Ordering::SeqCst) || token.is_cancelled() {
                    let _ = run_ctl(state, &["cancel", &job_id], "5s", 6000, None).await;
                    break;
                }

                let mut tick_delta = HashMap::new();
                if let Ok(Some(job_info)) =
                    run_ctl(state, &["job", &job_id], "6s", 7000, None).await
                {
                    if let Some(arr) = job_info.get("results").and_then(|v| v.as_array()) {
                        for r in arr {
                            let rid = to_finite_int(
                                r.get("id")
                                    .or_else(|| r.get("profile_id"))
                                    .or_else(|| r.get("ID")),
                            )
                            .unwrap_or(0);
                            if rid <= 0 {
                                continue;
                            }
                            let mut rlat = to_finite_int(
                                r.get("latency_ms")
                                    .or_else(|| r.get("latency"))
                                    .or_else(|| r.get("ping"))
                                    .or_else(|| r.get("delay")),
                            );
                            if rlat.unwrap_or(0) == 0 && is_result_failed(r) {
                                rlat = Some(-1);
                            }
                            if let Some(lat) = rlat.filter(|&v| v != 0) {
                                record_completion(
                                    rid,
                                    lat,
                                    &mut tick_delta,
                                    &mut completed_map,
                                    &mut online_count,
                                );
                            }
                        }
                    }
                    if !tick_delta.is_empty() {
                        job_streams_results = true;
                    }
                    if let Some(st) = job_info
                        .get("state")
                        .or_else(|| job_info.get("status"))
                        .and_then(|v| v.as_str())
                    {
                        job_state = st.to_ascii_lowercase();
                    }
                }

                if !job_streams_results
                    && last_profiles_poll.elapsed()
                        >= Duration::from_millis(fallback_poll_interval_ms)
                {
                    last_profiles_poll = Instant::now();
                    let pq_args: Vec<&str> = if use_whole_group_cmd {
                        vec!["profiles", "--group", gid_str.as_deref().unwrap_or("0")]
                    } else {
                        vec!["profiles"]
                    };
                    if let Ok(raw_profiles) =
                        run_ctl(state, &pq_args, "12s", 15_000, None).await
                    {
                        let parsed = normalize_profiles(state, raw_profiles.as_ref());
                        {
                            let mut r = state.runtime.lock().unwrap();
                            for np in &parsed {
                                if let Some(ex) =
                                    r.cached_profiles.iter_mut().find(|x| x.id == np.id)
                                {
                                    ex.latency = np.latency;
                                    ex.latency_at = np.latency_at;
                                }
                            }
                        }
                        for np in parsed {
                            if !batch_set.contains(&np.id) || completed_map.contains_key(&np.id) {
                                continue;
                            }
                            if np.latency_at > 0 || np.latency.unwrap_or(0) != 0 {
                                let lat = match np.latency {
                                    Some(l) if l > 0 => l,
                                    _ => -1,
                                };
                                record_completion(
                                    np.id,
                                    lat,
                                    &mut tick_delta,
                                    &mut completed_map,
                                    &mut online_count,
                                );
                            }
                        }
                    }
                }

                publish(
                    pending_in_batch(&completed_map),
                    tick_delta,
                    false,
                    completed_map.len(),
                    online_count,
                );
            }

            if !is_finished_job_state(&job_state)
                && !state.latency_scan_cancel.load(Ordering::SeqCst)
            {
                let _ = run_ctl(state, &["cancel", &job_id], "5s", 6000, None).await;
            }

            if !state.latency_scan_cancel.load(Ordering::SeqCst) {
                let mut end_delta = HashMap::new();
                let pq_args: Vec<&str> = if use_whole_group_cmd {
                    vec!["profiles", "--group", gid_str.as_deref().unwrap_or("0")]
                } else {
                    vec!["profiles"]
                };
                if let Ok(raw_profiles) = run_ctl(state, &pq_args, "12s", 15_000, None).await {
                    let parsed = normalize_profiles(state, raw_profiles.as_ref());
                    let mut r = state.runtime.lock().unwrap();
                    for np in parsed {
                        if let Some(ex) = r.cached_profiles.iter_mut().find(|x| x.id == np.id) {
                            ex.latency = np.latency;
                            ex.latency_at = np.latency_at;
                        }
                    }
                }
                let lat_snapshot: HashMap<i64, Option<i64>> = {
                    let r = state.runtime.lock().unwrap();
                    r.cached_profiles
                        .iter()
                        .map(|p| (p.id, p.latency))
                        .collect()
                };
                for &id in &batch_ids {
                    if !completed_map.contains_key(&id) {
                        let val = lat_snapshot
                            .get(&id)
                            .copied()
                            .flatten()
                            .filter(|&l| l != 0)
                            .unwrap_or(-1);
                        record_completion(
                            id,
                            val,
                            &mut end_delta,
                            &mut completed_map,
                            &mut online_count,
                        );
                    }
                }
                publish(
                    Vec::new(),
                    end_delta,
                    false,
                    completed_map.len(),
                    online_count,
                );
            }

            if let Ok(mut g) = state.active_latency_job_id.lock() {
                *g = None;
            }
        } else {
            let sync_chunk_size = if is_single { 1 } else { 20 };
            for sub_ids in batch_ids.chunks(sync_chunk_size) {
                if state.latency_scan_cancel.load(Ordering::SeqCst) || token.is_cancelled() {
                    break;
                }
                publish(
                    sub_ids.to_vec(),
                    HashMap::new(),
                    false,
                    completed_map.len(),
                    online_count,
                );

                let sub_strs: Vec<String> = sub_ids.iter().map(|i| i.to_string()).collect();
                let mut sync_args = vec!["test", "latency"];
                for s in &sub_strs {
                    sync_args.push(s.as_str());
                }
                let mut tick_delta = HashMap::new();
                if let Ok(Some(res)) =
                    run_ctl(state, &sync_args, "45s", 50_000, None).await
                {
                    if let Some(arr) = res.get("results").and_then(|v| v.as_array()) {
                        for r in arr {
                            let rid = to_finite_int(
                                r.get("id")
                                    .or_else(|| r.get("profile_id"))
                                    .or_else(|| r.get("ID")),
                            )
                            .unwrap_or(0);
                            if rid <= 0 {
                                continue;
                            }
                            let mut rlat = to_finite_int(
                                r.get("latency_ms")
                                    .or_else(|| r.get("latency"))
                                    .or_else(|| r.get("ping"))
                                    .or_else(|| r.get("delay")),
                            );
                            if rlat.unwrap_or(0) == 0 && is_result_failed(r) {
                                rlat = Some(-1);
                            }
                            if let Some(lat) = rlat.filter(|&v| v != 0) {
                                record_completion(
                                    rid,
                                    lat,
                                    &mut tick_delta,
                                    &mut completed_map,
                                    &mut online_count,
                                );
                            }
                        }
                    }
                }

                let missing_any = sub_ids.iter().any(|id| !completed_map.contains_key(id));
                if missing_any {
                    if let Ok(raw_profiles) =
                        run_ctl(state, &["profiles"], "12s", 15_000, None).await
                    {
                        let parsed = normalize_profiles(state, raw_profiles.as_ref());
                        let mut r = state.runtime.lock().unwrap();
                        for np in parsed {
                            if let Some(ex) = r.cached_profiles.iter_mut().find(|x| x.id == np.id)
                            {
                                ex.latency = np.latency;
                                ex.latency_at = np.latency_at;
                            }
                        }
                    }
                    let lat_snapshot: HashMap<i64, Option<i64>> = {
                        let r = state.runtime.lock().unwrap();
                        r.cached_profiles
                            .iter()
                            .map(|p| (p.id, p.latency))
                            .collect()
                    };
                    for &id in sub_ids {
                        if !completed_map.contains_key(&id) {
                            let val = lat_snapshot
                                .get(&id)
                                .copied()
                                .flatten()
                                .filter(|&l| l != 0)
                                .unwrap_or(-1);
                            record_completion(
                                id,
                                val,
                                &mut tick_delta,
                                &mut completed_map,
                                &mut online_count,
                            );
                        }
                    }
                }

                publish(
                    Vec::new(),
                    tick_delta,
                    false,
                    completed_map.len(),
                    online_count,
                );
            }
        }
    }

    let tested_ids: Vec<i64> = completed_map.keys().copied().collect();
    Ok((
        total_targets,
        completed_map.len(),
        online_count,
        is_single,
        tested_ids,
    ))
}

pub async fn run_speed_and_ip_test_inner(
    state: &AppEngineState,
    group_id: Option<i64>,
    profile_ids: Option<Vec<i64>>,
) -> Result<crate::types::FullSnapshot, String> {
    let profiles_snap = {
        let r = state.runtime.lock().unwrap();
        if r.engine_state.phase != "ready" {
            return Err(r.engine_state.message.clone());
        }
        r.cached_profiles.clone()
    };

    let target_ids: Vec<i64> = if let Some(pids) = profile_ids.filter(|v| !v.is_empty()) {
        let existing: HashSet<i64> = profiles_snap.iter().map(|p| p.id).collect();
        let mut out = Vec::new();
        for id in pids {
            if id > 0 && existing.contains(&id) && !out.contains(&id) {
                out.push(id);
                if out.len() >= 24 {
                    break;
                }
            }
        }
        out
    } else {
        let gid = group_id.filter(|&g| g >= 0);
        let pool: Vec<&NormalizedProfile> = profiles_snap
            .iter()
            .filter(|p| gid.map(|g| p.group_id == g).unwrap_or(true))
            .collect();
        let mut alive: Vec<&NormalizedProfile> = pool
            .iter()
            .copied()
            .filter(|p| p.latency.unwrap_or(0) > 0)
            .collect();
        alive.sort_by_key(|p| p.latency.unwrap_or(i64::MAX));
        let source: Vec<&NormalizedProfile> = if !alive.is_empty() {
            alive
        } else {
            let non_dead: Vec<&NormalizedProfile> = pool
                .iter()
                .copied()
                .filter(|p| !matches!(p.latency, Some(l) if l < 0))
                .collect();
            if !non_dead.is_empty() {
                non_dead
            } else {
                pool
            }
        };
        source.into_iter().take(12).map(|p| p.id).collect()
    };

    if target_ids.is_empty() {
        return Err("No servers available to test".to_string());
    }

    if state
        .latency_scan_running
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("Another test is already running".to_string());
    }

    let token = CancellationToken::new();
    state.latency_scan_cancel.store(false, Ordering::SeqCst);
    if let Ok(mut g) = state.active_latency_job_id.lock() {
        *g = None;
    }
    if let Ok(mut g) = state.active_scan_token.lock() {
        *g = Some(token.clone());
    }

    let (total_steps, done_steps, ok_speed_count) =
        run_speed_and_ip_body(state, &target_ids, token).await;

    state.save_profile_exit_cache();
    let was_cancelled = state.latency_scan_cancel.load(Ordering::SeqCst);
    state.latency_scan_running.store(false, Ordering::SeqCst);
    state.latency_scan_cancel.store(false, Ordering::SeqCst);
    if let Ok(mut g) = state.active_latency_job_id.lock() {
        *g = None;
    }
    if let Ok(mut g) = state.active_scan_token.lock() {
        *g = None;
    }
    state.scan_finished_notify.notify_waiters();

    if state.scan_waiters.load(Ordering::SeqCst) == 0 {
        let _lock = state.mutation_lock.lock().await;
        refresh_snapshot_inner(state, None).await;
    }

    state.emit_latency_progress(LatencyProgressPayload {
        kind: "speed_ip".to_string(),
        scanning: false,
        cancelled: Some(was_cancelled),
        single: Some(target_ids.len() == 1),
        total: total_steps,
        done: done_steps,
        online_count: Some(ok_speed_count),
        active_ids: Some(Vec::new()),
        delta_profiles: Some(HashMap::new()),
        delta_completed: Some(HashMap::new()),
        ..Default::default()
    });

    Ok(state.get_full_snapshot())
}

async fn run_speed_and_ip_body(
    state: &AppEngineState,
    target_ids: &[i64],
    token: CancellationToken,
) -> (usize, usize, usize) {
    let mut total_steps = target_ids.len() * 2;
    let mut done_steps: usize = 0;
    let mut ok_speed_count: usize = 0;
    let mut ip_failed_set: HashSet<i64> = HashSet::new();

    let publish_speed = |phase_label: &str,
                         active_ids: Vec<i64>,
                         delta_profiles: HashMap<String, Value>,
                         include_targets: bool,
                         tot: usize,
                         dn: usize,
                         ok_cnt: usize| {
        state.emit_latency_progress(LatencyProgressPayload {
            kind: "speed_ip".to_string(),
            phase_label: Some(phase_label.to_string()),
            scanning: true,
            single: Some(target_ids.len() == 1),
            total: tot,
            done: dn,
            online_count: Some(ok_cnt),
            target_ids: if include_targets {
                Some(target_ids.to_vec())
            } else {
                None
            },
            active_ids: Some(active_ids),
            delta_profiles: Some(delta_profiles),
            ..Default::default()
        });
    };

    publish_speed(
        "Checking real exit IP & country...",
        target_ids.iter().take(6).copied().collect(),
        HashMap::new(),
        true,
        total_steps,
        done_steps,
        ok_speed_count,
    );

    async fn run_sub_batch(
        state: &AppEngineState,
        kind: &str,
        batch_ids: &[i64],
        deadline_per_item_ms: u64,
        token: &CancellationToken,
        total_steps: usize,
        done_steps: &mut usize,
        ok_speed_count: &mut usize,
        ip_failed_set: &mut HashSet<i64>,
        target_ids: &[i64],
    ) -> Result<(), String> {
        let mut chunk_completed = HashSet::new();
        let phase_label = if kind == "ip" {
            "Checking real exit IP & country..."
        } else {
            "Measuring real download & upload speed..."
        };

        let id_strs: Vec<String> = batch_ids.iter().map(|i| i.to_string()).collect();
        let mut args = vec!["test", kind];
        for s in &id_strs {
            args.push(s.as_str());
        }
        args.push("--no-wait");

        let mut async_supported = true;
        let job_opt = match run_ctl(state, &args, "12s", 15_000, None).await {
            Ok(j) => j,
            Err(err) => {
                if is_no_wait_unsupported(&err) {
                    async_supported = false;
                    None
                } else {
                    return Err(err);
                }
            }
        };

        let record_ip_or_speed = |rid: i64,
                                  r: &Value,
                                  delta: &mut HashMap<String, Value>,
                                  completed: &mut HashSet<i64>,
                                  done_ref: &mut usize,
                                  ok_ref: &mut usize,
                                  ip_fail_ref: &mut HashSet<i64>| {
            if completed.contains(&rid) {
                return;
            }
            if kind == "ip" {
                let country = r
                    .get("country")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_ascii_uppercase();
                let ip_out = r
                    .get("ip_out")
                    .or_else(|| r.get("ipOut"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let failed = is_result_failed(r);
                if country.is_empty() && ip_out.is_empty() && !failed {
                    return;
                }
                completed.insert(rid);
                *done_ref += 1;

                let is_dead = failed || (country.is_empty() && ip_out.is_empty());
                if is_dead {
                    ip_fail_ref.insert(rid);
                }
                if !failed && !country.is_empty() {
                    state.ensure_geo_caches_loaded();
                    let mut rt = state.runtime.lock().unwrap();
                    rt.profile_exit_map.insert(
                        rid.to_string(),
                        ProfileExitEntry {
                            country: country.clone(),
                            ip_out: ip_out.clone(),
                        },
                    );
                }
                {
                    let mut rt = state.runtime.lock().unwrap();
                    if let Some(p) = rt.cached_profiles.iter_mut().find(|x| x.id == rid) {
                        if !failed && !country.is_empty() {
                            p.country = country.clone();
                            p.country_verified = true;
                        }
                        if !failed && !ip_out.is_empty() {
                            p.ip_out = ip_out.clone();
                        }
                    }
                }
                delta.insert(
                    rid.to_string(),
                    json!({
                        "country": if !failed && !country.is_empty() { country.as_str() } else { "" },
                        "ipOut": if !failed && !ip_out.is_empty() { ip_out.as_str() } else { "" },
                        "countryVerified": !failed && !country.is_empty()
                    }),
                );
            } else {
                let mut down = to_finite_int(r.get("download_bps").or_else(|| r.get("downloadBps")));
                let mut up = to_finite_int(r.get("upload_bps").or_else(|| r.get("uploadBps")));
                if down.unwrap_or(0) == 0 && is_result_failed(r) {
                    down = Some(-1);
                    up = Some(-1);
                }
                let down_val = down.unwrap_or(0);
                let up_val = up.unwrap_or(0);
                if down_val == 0 && up_val == 0 {
                    return;
                }
                completed.insert(rid);
                *done_ref += 1;
                if down_val > 0 {
                    *ok_ref += 1;
                }
                {
                    let mut rt = state.runtime.lock().unwrap();
                    if let Some(p) = rt.cached_profiles.iter_mut().find(|x| x.id == rid) {
                        p.download_bps = down_val;
                        p.upload_bps = up_val;
                    }
                }
                delta.insert(
                    rid.to_string(),
                    json!({
                        "downloadBps": down_val,
                        "uploadBps": up_val
                    }),
                );
            }
        };

        let emit_progress = |active_ids: Vec<i64>, delta: HashMap<String, Value>, done_cnt: usize, ok_cnt: usize| {
            state.emit_latency_progress(LatencyProgressPayload {
                kind: "speed_ip".to_string(),
                phase_label: Some(phase_label.to_string()),
                scanning: true,
                single: Some(target_ids.len() == 1),
                total: total_steps,
                done: done_cnt,
                online_count: Some(ok_cnt),
                active_ids: Some(active_ids),
                delta_profiles: Some(delta),
                ..Default::default()
            });
        };

        let job_id_opt = extract_job_id(job_opt.as_ref());
        if async_supported && job_id_opt.is_some() {
            let job_id = job_id_opt.unwrap();
            if let Ok(mut g) = state.active_latency_job_id.lock() {
                *g = Some(job_id.clone());
            }

            let mut init_delta = HashMap::new();
            if let Some(arr) = job_opt
                .as_ref()
                .and_then(|j| j.get("results"))
                .and_then(|v| v.as_array())
            {
                for r in arr {
                    let rid = to_finite_int(
                        r.get("id")
                            .or_else(|| r.get("profile_id"))
                            .or_else(|| r.get("ID")),
                    )
                    .unwrap_or(0);
                    if rid > 0 {
                        record_ip_or_speed(
                            rid,
                            r,
                            &mut init_delta,
                            &mut chunk_completed,
                            done_steps,
                            ok_speed_count,
                            ip_failed_set,
                        );
                    }
                }
            }

            let mut job_state = job_opt
                .as_ref()
                .and_then(|j| j.get("state").or_else(|| j.get("status")))
                .and_then(|v| v.as_str())
                .unwrap_or("running")
                .to_ascii_lowercase();

            emit_progress(
                batch_ids
                    .iter()
                    .copied()
                    .filter(|id| !chunk_completed.contains(id))
                    .collect(),
                init_delta,
                *done_steps,
                *ok_speed_count,
            );

            let deadline = Instant::now()
                + Duration::from_millis((batch_ids.len() as u64 * deadline_per_item_ms).max(90_000));
            while !is_finished_job_state(&job_state) && Instant::now() < deadline {
                tokio::select! {
                    _ = token.cancelled() => {},
                    _ = tokio::time::sleep(Duration::from_millis(750)) => {}
                }
                if state.latency_scan_cancel.load(Ordering::SeqCst) || token.is_cancelled() {
                    let _ = run_ctl(state, &["cancel", &job_id], "5s", 6000, None).await;
                    break;
                }

                let mut tick_delta = HashMap::new();
                if let Ok(Some(job_info)) =
                    run_ctl(state, &["job", &job_id], "6s", 7000, None).await
                {
                    if let Some(arr) = job_info.get("results").and_then(|v| v.as_array()) {
                        for r in arr {
                            let rid = to_finite_int(
                                r.get("id")
                                    .or_else(|| r.get("profile_id"))
                                    .or_else(|| r.get("ID")),
                            )
                            .unwrap_or(0);
                            if rid > 0 {
                                record_ip_or_speed(
                                    rid,
                                    r,
                                    &mut tick_delta,
                                    &mut chunk_completed,
                                    done_steps,
                                    ok_speed_count,
                                    ip_failed_set,
                                );
                            }
                        }
                    }
                    if let Some(st) = job_info
                        .get("state")
                        .or_else(|| job_info.get("status"))
                        .and_then(|v| v.as_str())
                    {
                        job_state = st.to_ascii_lowercase();
                    }
                }

                emit_progress(
                    batch_ids
                        .iter()
                        .copied()
                        .filter(|id| !chunk_completed.contains(id))
                        .collect(),
                    tick_delta,
                    *done_steps,
                    *ok_speed_count,
                );
            }

            if !is_finished_job_state(&job_state)
                && !state.latency_scan_cancel.load(Ordering::SeqCst)
            {
                let _ = run_ctl(state, &["cancel", &job_id], "5s", 6000, None).await;
            }
            if let Ok(mut g) = state.active_latency_job_id.lock() {
                *g = None;
            }
        } else {
            let mut sync_args = vec!["test", kind];
            for s in &id_strs {
                sync_args.push(s.as_str());
            }
            let mut delta = HashMap::new();
            if let Ok(Some(res)) =
                run_ctl(state, &sync_args, "120s", 125_000, None).await
            {
                if let Some(arr) = res.get("results").and_then(|v| v.as_array()) {
                    for r in arr {
                        let rid = to_finite_int(
                            r.get("id")
                                .or_else(|| r.get("profile_id"))
                                .or_else(|| r.get("ID")),
                        )
                        .unwrap_or(0);
                        if rid > 0 {
                            record_ip_or_speed(
                                rid,
                                r,
                                &mut delta,
                                &mut chunk_completed,
                                done_steps,
                                ok_speed_count,
                                ip_failed_set,
                            );
                        }
                    }
                }
            }
            emit_progress(Vec::new(), delta, *done_steps, *ok_speed_count);
        }

        if !state.latency_scan_cancel.load(Ordering::SeqCst) {
            let mut fresh_map: HashMap<i64, NormalizedProfile> = HashMap::new();
            if let Ok(raw_profiles) = run_ctl(state, &["profiles"], "12s", 15_000, None).await {
                let parsed = normalize_profiles(state, raw_profiles.as_ref());
                let mut rt = state.runtime.lock().unwrap();
                for np in parsed {
                    if let Some(ex) = rt.cached_profiles.iter_mut().find(|x| x.id == np.id) {
                        if np.country_verified {
                            ex.country = np.country.clone();
                            ex.country_verified = true;
                        }
                        if !np.ip_out.is_empty() {
                            ex.ip_out = np.ip_out.clone();
                        }
                        if np.download_bps != 0 {
                            ex.download_bps = np.download_bps;
                        }
                        if np.upload_bps != 0 {
                            ex.upload_bps = np.upload_bps;
                        }
                    }
                    fresh_map.insert(np.id, np);
                }
            }

            let mut end_delta = HashMap::new();
            for &id in batch_ids {
                if !chunk_completed.contains(&id) {
                    let fresh = fresh_map.get(&id);
                    if kind == "ip" {
                        let has_verified = fresh
                            .map(|f| f.country_verified && !f.country.is_empty())
                            .unwrap_or(false);
                        let has_ip = fresh.map(|f| !f.ip_out.is_empty()).unwrap_or(false);
                        let synth = json!({
                            "country": if has_verified { fresh.unwrap().country.as_str() } else { "" },
                            "ip_out": if let Some(f) = fresh { f.ip_out.as_str() } else { "" },
                            "ok": has_verified || has_ip
                        });
                        record_ip_or_speed(
                            id,
                            &synth,
                            &mut end_delta,
                            &mut chunk_completed,
                            done_steps,
                            ok_speed_count,
                            ip_failed_set,
                        );
                    } else {
                        let dbps = fresh
                            .map(|f| if f.download_bps != 0 { f.download_bps } else { -1 })
                            .unwrap_or(-1);
                        let ubps = fresh
                            .map(|f| if f.upload_bps != 0 { f.upload_bps } else { -1 })
                            .unwrap_or(-1);
                        let synth = json!({
                            "download_bps": dbps,
                            "upload_bps": ubps
                        });
                        record_ip_or_speed(
                            id,
                            &synth,
                            &mut end_delta,
                            &mut chunk_completed,
                            done_steps,
                            ok_speed_count,
                            ip_failed_set,
                        );
                    }
                }
            }
            emit_progress(Vec::new(), end_delta, *done_steps, *ok_speed_count);
        }

        Ok(())
    }

    for chunk in target_ids.chunks(10) {
        if state.latency_scan_cancel.load(Ordering::SeqCst) || token.is_cancelled() {
            break;
        }
        if let Err(err) = run_sub_batch(
            state,
            "ip",
            chunk,
            8000,
            &token,
            total_steps,
            &mut done_steps,
            &mut ok_speed_count,
            &mut ip_failed_set,
            target_ids,
        )
        .await
        {
            state.add_log(&format!("IP check batch skipped: {err}"));
        }
    }

    let speed_targets: Vec<i64> = if target_ids.len() <= 3 {
        target_ids.to_vec()
    } else {
        let rt = state.runtime.lock().unwrap();
        target_ids
            .iter()
            .copied()
            .filter(|id| {
                if ip_failed_set.contains(id) {
                    return false;
                }
                match rt.cached_profiles.iter().find(|p| p.id == *id) {
                    None => false,
                    Some(p) => {
                        if !p.country.is_empty() && BLOCKED_AI_COUNTRIES.contains(p.country.as_str()) {
                            return false;
                        }
                        true
                    }
                }
            })
            .collect()
    };

    done_steps = target_ids.len();
    total_steps = target_ids.len() + speed_targets.len();

    for chunk in speed_targets.chunks(4) {
        if state.latency_scan_cancel.load(Ordering::SeqCst) || token.is_cancelled() {
            break;
        }
        if let Err(err) = run_sub_batch(
            state,
            "speed",
            chunk,
            25_000,
            &token,
            total_steps,
            &mut done_steps,
            &mut ok_speed_count,
            &mut ip_failed_set,
            target_ids,
        )
        .await
        {
            state.add_log(&format!("Speed batch skipped: {err}"));
        }
    }

    (total_steps, done_steps, ok_speed_count)
}
