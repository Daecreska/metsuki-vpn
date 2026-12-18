const {
  MAX_PING_MS,
  detectCountry,
  buildProfileSearchText,
  syncNameCountryPrefix,
  computeSortRank,
  formatTrafficParts,
  formatPingDisplay,
  classifyErrorNotice,
  isConnectedState,
  resolveAiBarAction,
  upsertCachedAiReport,
  getCachedAiReport,
  pruneCachedAiReports,
  resolveKillSwitchDisplay,
} = window.SutemiLogic;

const ROW_HEIGHT = 58;
const BUFFER_ROWS = 8;
const AI_REPORT_CACHE_KEY = 'sutemi_ai_reports_v1';

const el = id => document.getElementById(id);

function loadAiReportCache() {
  try {
    const raw = localStorage.getItem(AI_REPORT_CACHE_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    return (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) ? parsed : {};
  } catch (_) {
    return {};
  }
}

function saveAiReportCache(cacheObj) {
  try {
    localStorage.setItem(AI_REPORT_CACHE_KEY, JSON.stringify(cacheObj || {}));
  } catch (_) {}
}

let appState = null;
let profileById = new Map();
let groupById = new Map();
let groupCounts = new Map();
let selectedIds = new Set();
let lastCheckedId = null;
let lastActionNotice = '';
let selectedProfileId = Number(localStorage.getItem('sutemi_selected_id') || 0) || null;
let lastPersistedSelectedId = selectedProfileId ? String(selectedProfileId) : '';
let serverModalDirty = false;
let lastBuiltinKey = '';
let aiReportCache = loadAiReportCache();
let busy = false;
let connectingAction = false;
let toastTimer = null;
let justDoneTimer = null;
let searchDebounceTimer = null;
let livePolling = false;
let resizeRaf = 0;
let lastAiCheckedProfileId = null;
let aiCheckSeq = 0;
let checkingAi = false;
let lastDoctorReport = null;
let runningDoctor = false;
let lastBridgeKey = '';

const scanState = {
  active: false,
  single: false,
  total: 0,
  done: 0,
  onlineCount: 0,
  targetName: '',
  kind: 'latency',
  label: '',
  targetSet: new Set(),
  activeSet: new Set(),
  completedMap: new Map(),
  justDoneSet: new Set(),
  orderMap: new Map(),
};

const virtualState = {
  items: [],
  startIdx: -1,
  endIdx: -1,
  topSpacer: null,
  rowsContainer: null,
  bottomSpacer: null,
  scrollRaf: 0,
};

function clearChildren(node) {
  if (!node) return;
  while (node.firstChild) node.removeChild(node.firstChild);
}

function setMetricValue(node, valueText, unitText) {
  if (!node) return;
  clearChildren(node);
  node.appendChild(document.createTextNode(`${valueText} `));
  const small = document.createElement('small');
  small.textContent = unitText;
  node.appendChild(small);
}

function createRefreshSvg() {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2.1');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  const p = document.createElementNS(ns, 'path');
  p.setAttribute('d', 'M21 12a9 9 0 1 1-3.2-6.9');
  const poly = document.createElementNS(ns, 'polyline');
  poly.setAttribute('points', '21 3 21 8 16 8');
  svg.appendChild(p);
  svg.appendChild(poly);
  return svg;
}

function createCloseSvg() {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2.2');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  const l1 = document.createElementNS(ns, 'line');
  l1.setAttribute('x1', '18');
  l1.setAttribute('y1', '6');
  l1.setAttribute('x2', '6');
  l1.setAttribute('y2', '18');
  const l2 = document.createElementNS(ns, 'line');
  l2.setAttribute('x1', '6');
  l2.setAttribute('y1', '6');
  l2.setAttribute('x2', '18');
  l2.setAttribute('y2', '18');
  svg.appendChild(l1);
  svg.appendChild(l2);
  return svg;
}

function persistSelectedId(id) {
  const nextVal = id ? String(id) : '';
  if (nextVal === lastPersistedSelectedId) return;
  lastPersistedSelectedId = nextVal;
  try {
    if (nextVal) localStorage.setItem('sutemi_selected_id', nextVal);
    else localStorage.removeItem('sutemi_selected_id');
  } catch (_) {}
}

function isServerModalOpen() {
  const modal = el('serverModal');
  return Boolean(modal && modal.classList.contains('open'));
}

function flushServerModalIfDirty() {
  if (!serverModalDirty || !appState) return;
  serverModalDirty = false;
  renderBuiltinPanel();
  renderServerList(false);
}

function isValidStateSnapshot(snap) {
  return Boolean(snap && typeof snap === 'object' && snap.engine && typeof snap.engine === 'object');
}

function applyStateSnapshot(next) {
  if (!isValidStateSnapshot(next)) {
    throw new Error('Received incomplete state snapshot from Sutemi core');
  }
  appState = next;
  return appState;
}

function getSafeEngine() {
  return (appState && appState.engine && typeof appState.engine === 'object')
    ? appState.engine
    : { phase: 'starting', message: '', coreKind: 'sing-box', singboxAvailable: false, xrayAvailable: false };
}

function rebuildStateIndexes() {
  profileById = new Map();
  groupById = new Map();
  groupCounts = new Map();

  if (appState && Array.isArray(appState.groups)) {
    for (const g of appState.groups) {
      groupById.set(Number(g.id), g);
    }
  }

  if (!appState || !Array.isArray(appState.profiles)) {
    selectedIds.clear();
    return;
  }

  for (const p of appState.profiles) {
    const guessed = detectCountry(p.name, p.address);
    p._country = (p.country && p.country !== 'WW') ? p.country : guessed;
    p._countryVerified = Boolean(p.countryVerified);
    const grp = groupById.get(Number(p.groupId));
    p._search = buildProfileSearchText(p, grp ? grp.name : '');
    profileById.set(p.id, p);
    groupCounts.set(p.groupId, (groupCounts.get(p.groupId) || 0) + 1);
  }

  for (const id of selectedIds) {
    if (!profileById.has(id)) selectedIds.delete(id);
  }

  const prunedCache = pruneCachedAiReports(aiReportCache, profileById);
  if (prunedCache.changed) {
    aiReportCache = prunedCache.next;
    saveAiReportCache(aiReportCache);
  }
}

function smartFilterOn() {
  const toggle = el('smartFilterToggle');
  return toggle ? toggle.checked : true;
}

function strictTlsOn() {
  const toggle = el('strictTlsToggle');
  return toggle ? toggle.checked : false;
}

function showToast(message) {
  const toast = el('toast');
  if (!toast) return;
  toast.textContent = String(message || '');
  toast.classList.add('show');
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.remove('show'), 3600);
}

function applyCountryBadge(node, code, verified = false) {
  if (!node) return;
  const safeCode = code || 'WW';
  node.textContent = safeCode;
  node.className = node.classList.contains('small') ? 'country-badge small' : 'country-badge';
  if (safeCode !== 'WW') node.classList.add('c-' + safeCode.toLowerCase());
  if (verified && safeCode !== 'WW') {
    node.classList.add('verified');
    node.title = `Verified exit country: ${safeCode}`;
  } else if (safeCode === 'WW') {
    node.title = 'Country: Unknown (not verified)';
  } else {
    node.title = `Estimated country: ${safeCode}`;
  }
}

function renderRateTo(node, bps) {
  if (!node) return;
  const { value, unit } = formatTrafficParts(bps);
  const key = `${value} ${unit}`;
  if (node.dataset.lastRate === key) return;
  node.dataset.lastRate = key;
  setMetricValue(node, value, unit);
}

function formatUpdatedAt(ts) {
  const n = Number(ts || 0);
  if (!Number.isFinite(n) || n <= 0) return '';
  try {
    const d = new Date(n);
    const now = new Date();
    const hhmm = d.toTimeString().slice(0, 5);
    if (d.toDateString() === now.toDateString()) return `updated ${hhmm}`;
    return `updated ${d.toISOString().slice(5, 10)} ${hhmm}`;
  } catch (_) {
    return '';
  }
}

function getActiveProfile() {
  if (!appState || !Array.isArray(appState.profiles) || appState.profiles.length === 0) return null;
  const isConnected = isConnectedState(appState.status && appState.status.state);
  const runId = appState.status && appState.status.runningId;
  if (isConnected && runId !== null && runId !== undefined) {
    const running = profileById.get(Number(runId));
    if (running) return running;
  }
  if (selectedProfileId !== null) {
    const chosen = profileById.get(selectedProfileId);
    if (chosen) return chosen;
  }
  if (appState.selectedProfileId) {
    const persistedSel = profileById.get(Number(appState.selectedProfileId));
    if (persistedSel) return persistedSel;
  }
  return appState.profiles[0];
}

function getFilteredProfiles() {
  if (!appState || !Array.isArray(appState.profiles)) return [];
  const searchInput = el('searchInput');
  const query = (searchInput ? searchInput.value : '').normalize('NFKC').trim().toLowerCase();
  const queryTerms = query ? query.split(/\s+/).filter(Boolean) : [];

  const filtered = [];
  for (const p of appState.profiles) {
    if (queryTerms.length > 0) {
      let allMatch = true;
      for (const term of queryTerms) {
        if (!p._search.includes(term)) {
          allMatch = false;
          break;
        }
      }
      if (!allMatch) continue;
    }
    p._sortRank = computeSortRank(p);
    filtered.push(p);
  }

  if (scanState.active && !scanState.single && scanState.orderMap.size > 0) {
    filtered.sort((a, b) => {
      const oa = scanState.orderMap.has(a.id) ? scanState.orderMap.get(a.id) : (1000000 + a._sortRank);
      const ob = scanState.orderMap.has(b.id) ? scanState.orderMap.get(b.id) : (1000000 + b._sortRank);
      return (oa - ob) || (a.id - b.id);
    });
  } else {
    filtered.sort((a, b) => (a._sortRank - b._sortRank) || (a.id - b.id));
  }

  return filtered;
}

function resetAiBar() {
  const exitEl = el('aiExitBadge');
  const speedEl = el('aiSpeedBadge');
  if (exitEl) {
    exitEl.textContent = 'EXIT: —';
    exitEl.title = '';
  }
  if (speedEl) speedEl.hidden = true;

  for (const id of ['aiChipGemini', 'aiChipStudio', 'aiChipGpt', 'aiChipClaude']) {
    const chip = el(id);
    if (!chip) continue;
    chip.className = 'ai-chip';
    chip.title = '';
  }
}

function renderAiReport(report) {
  if (!report) return;
  const exitEl = el('aiExitBadge');
  const speedEl = el('aiSpeedBadge');

  if (exitEl) {
    const parts = [];
    if (report.country && report.country !== 'WW') parts.push(report.country);
    if (report.asn) parts.push(report.asn);
    else if (report.exitIp) parts.push(report.exitIp);
    exitEl.textContent = parts.length ? `EXIT: ${parts.join(' · ')}` : 'EXIT: Unknown';
    exitEl.title = [report.exitIp, report.countryName, report.asn, report.isp].filter(Boolean).join(' · ');
  }

  if (speedEl) {
    if (report.downloadMbps && report.downloadMbps > 0) {
      speedEl.hidden = false;
      speedEl.textContent = `${report.downloadMbps.toFixed(1)} Mbps`;
    } else {
      speedEl.hidden = true;
    }
  }

  const chipMap = {
    gemini: el('aiChipGemini'),
    aistudio: el('aiChipStudio'),
    chatgpt: el('aiChipGpt'),
    claude: el('aiChipClaude'),
  };
  for (const svc of (report.services || [])) {
    const chip = chipMap[svc.id];
    if (!chip) continue;
    chip.className = 'ai-chip ' + (svc.status || 'unknown');
    chip.title = `${svc.name}: ${svc.detail || svc.status}`;
  }
}

function renderCachedAiSummary(profile) {
  if (!profile || !profile.aiCheckedAt) {
    resetAiBar();
    return;
  }
  const cached = getCachedAiReport(aiReportCache, profile);
  if (cached) {
    renderAiReport({
      ...cached,
      country: (profile.country && profile.country !== 'WW') ? profile.country : cached.country,
      asn: profile.asn || cached.asn,
      exitIp: profile.ipOut || cached.exitIp,
      downloadMbps: profile.downloadBps > 0 ? (profile.downloadBps / 1e6) : cached.downloadMbps,
    });
    return;
  }
  resetAiBar();
  const exitEl = el('aiExitBadge');
  const speedEl = el('aiSpeedBadge');
  if (exitEl) {
    const parts = [];
    if (profile.country && profile.country !== 'WW') parts.push(profile.country);
    if (profile.asn) parts.push(profile.asn);
    else if (profile.ipOut) parts.push(profile.ipOut);
    exitEl.textContent = parts.length ? `EXIT: ${parts.join(' · ')}` : 'EXIT: —';
  }
  if (speedEl && profile.downloadBps > 0) {
    speedEl.hidden = false;
    speedEl.textContent = `${(profile.downloadBps / 1e6).toFixed(1)} Mbps`;
  }
}

function renderCardPing(profile) {
  const pingEl = el('pingValue');
  const cardBtn = el('cardPingBtn');
  if (!pingEl) return;

  delete pingEl.dataset.lastPingMs;

  const isTestingThis = Boolean(
    profile &&
    scanState.active &&
    scanState.kind === 'latency' &&
    scanState.targetSet.has(profile.id) &&
    !scanState.completedMap.has(profile.id)
  );

  if (cardBtn) {
    cardBtn.classList.toggle('spinning', isTestingThis);
    const eng = getSafeEngine();
    cardBtn.disabled = !profile || scanState.active || busy || (Boolean(appState) && eng.phase !== 'ready');
  }

  if (!profile) {
    setMetricValue(pingEl, '—', 'ms');
    return;
  }

  if (isTestingThis) {
    clearChildren(pingEl);
    const sp = document.createElement('span');
    sp.className = 'mini-spinner';
    const sm = document.createElement('small');
    sm.textContent = 'Testing';
    pingEl.appendChild(sp);
    pingEl.appendChild(sm);
    return;
  }

  const lat = scanState.completedMap.has(profile.id)
    ? scanState.completedMap.get(profile.id)
    : profile.latency;

  const fmt = formatPingDisplay(lat);
  if (fmt.isError) {
    pingEl.textContent = fmt.text;
  } else {
    if (lat && lat > 0) pingEl.dataset.lastPingMs = String(lat);
    setMetricValue(pingEl, fmt.text, fmt.unit);
  }
}

function renderMain() {
  if (!appState) return;
  const { status, mode, systemProxyActive, proxyEndpoint, preferences } = appState;
  const engine = getSafeEngine();

  const pill = el('enginePill');
  pill.className = 'engine-pill';
  const coreLabel = engine.coreKind || 'sing-box';
  const isPreview = !window.sutemiUI.isDesktop || Boolean(engine.isPreview);
  if (engine.phase === 'ready') {
    pill.classList.add('ready');
    el('engineText').textContent = isPreview ? 'Preview Mode (Demo)' : `${coreLabel} ready`;
  } else if (engine.phase === 'error') {
    pill.classList.add('error');
    el('engineText').textContent = 'Core missing';
  } else {
    el('engineText').textContent = 'Starting core...';
  }

  const stateStr = String((status && status.state) || 'stopped').toLowerCase();
  const isConnected = ['running', 'connected', 'started'].includes(stateStr);
  const isConnecting = stateStr === 'connecting' || connectingAction;

  const area = el('connectArea');
  const btn = el('connectBtn');
  area.classList.toggle('connected', isConnected);
  area.classList.toggle('connecting', isConnecting && !isConnected);
  btn.classList.toggle('connected', isConnected);
  btn.setAttribute('aria-label', isConnected ? 'Disconnect' : (isConnecting ? 'Connecting' : 'Connect'));
  btn.disabled = busy || scanState.active || engine.phase !== 'ready';

  const ksDisplay = resolveKillSwitchDisplay(engine, isConnected);

  if (isConnected) {
    el('headline').textContent = 'You are protected';
    const failInfo = status.failoverCount > 0 ? ` · ${status.failoverCount} auto-healed` : '';
    el('subheadline').textContent = `Encrypted tunnel active · Leak Guard DoH${failInfo}`;
    el('connectCaption').textContent = 'DISCONNECT';
  } else if (isConnecting) {
    el('headline').textContent = 'Connecting...';
    el('subheadline').textContent = 'Starting encrypted tunnel & arming Proxy Guard';
    el('connectCaption').textContent = 'CONNECTING';
  } else if (ksDisplay.emergencyLock) {
    el('headline').textContent = ksDisplay.headline;
    el('subheadline').textContent = ksDisplay.subheadline;
    el('connectCaption').textContent = 'CONNECT';
  } else {
    el('headline').textContent = 'Not connected';
    el('subheadline').textContent = 'Select a server and start a secure connection';
    el('connectCaption').textContent = 'CONNECT';
  }

  const profile = getActiveProfile();
  if (profile) {
    selectedProfileId = profile.id;
    persistSelectedId(profile.id);
    applyCountryBadge(el('serverFlag'), profile._country || detectCountry(profile.name, profile.address), profile._countryVerified);
    el('serverTitle').textContent = profile.name;
    const parts = [profile.type];
    if (profile.address) parts.push(profile.address);
    if (profile.asn) parts.push(profile.asn);
    if (profile.aiStatus === 'clean') parts.push('AI-Clean');
    else if (profile.quarantined) parts.push('AI-Blocked');
    el('serverMeta').textContent = parts.join(' · ');
  } else {
    selectedProfileId = null;
    persistSelectedId(null);
    applyCountryBadge(el('serverFlag'), 'WW');
    el('serverTitle').textContent = 'No servers added';
    el('serverMeta').textContent = 'Click to add your subscription or URI';
  }
  renderCardPing(profile);

  const activeRunId = status && status.runningId ? Number(status.runningId) : (profile ? profile.id : null);
  const aiAction = resolveAiBarAction({
    isConnected,
    activeRunId,
    lastCheckedId: lastAiCheckedProfileId,
    checkingAi,
  });
  if (aiAction === 'reset') {
    lastAiCheckedProfileId = null;
    aiCheckSeq++;
    if (isConnected && profile && profile.aiCheckedAt) {
      renderCachedAiSummary(profile);
    } else {
      resetAiBar();
    }
  } else if (aiAction === 'sync_cached') {
    renderCachedAiSummary(profile);
  }

  const aiBtn = el('checkAiBtn');
  if (aiBtn && !checkingAi) {
    aiBtn.disabled = !isConnected || busy || scanState.active || engine.phase !== 'ready';
  }

  if (!isConnected) {
    renderRateTo(el('downValue'), 0);
    renderRateTo(el('upValue'), 0);
  }

  document.querySelectorAll('.mode').forEach(m => {
    m.classList.toggle('active', m.dataset.mode === mode);
    m.disabled = busy || scanState.active;
  });

  const rawNotice = engine.phase === 'error'
    ? (engine.message || 'Core binary missing')
    : (status && status.tunConflict)
      ? status.tunConflict
      : (status && status.degraded)
        ? `Core warning: ${status.degraded}`
        : (lastActionNotice || '');
  const { cleanMessage: noticeText, needsElevation } = classifyErrorNotice(rawNotice);
  const showQuickFix = Boolean(noticeText) && !needsElevation;

  el('notice').textContent = noticeText;
  const inlineElevate = el('inlineElevateBtn');
  const inlineRestart = el('inlineRestartBtn');
  const inlineDoctor = el('inlineDoctorBtn');
  if (inlineElevate) {
    inlineElevate.hidden = !needsElevation;
    inlineElevate.disabled = busy || scanState.active;
  }
  if (inlineRestart) inlineRestart.hidden = !showQuickFix;
  if (inlineDoctor) inlineDoctor.hidden = !showQuickFix;

  // Settings modal sync
  el('proxyEndpointText').textContent = systemProxyActive ? proxyEndpoint : `${proxyEndpoint || '127.0.0.1:0'} (idle)`;
  el('winProxyStateText').textContent = (status && status.tunActive)
    ? 'TUN ACTIVE'
    : (systemProxyActive ? 'ON · GUARDED' : 'OFF · CLEAN');
  el('engineVersionText').textContent = (engine && engine.coreVersion) || (status && status.version) || coreLabel;

  const sbBtn = el('coreSingboxBtn');
  const xrBtn = el('coreXrayBtn');
  if (sbBtn) {
    sbBtn.classList.toggle('active', coreLabel === 'sing-box');
    sbBtn.disabled = busy || scanState.active || !(engine && engine.singboxAvailable);
  }
  if (xrBtn) {
    const xrAvailable = Boolean(engine && engine.xrayAvailable);
    xrBtn.classList.toggle('active', coreLabel === 'xray');
    xrBtn.disabled = busy || scanState.active || !xrAvailable;
    xrBtn.title = !xrAvailable
      ? 'xray.exe not found in runtime/core/. Run setup.ps1 -WithXray or install the latest Sutemi release.'
      : (busy || scanState.active)
        ? 'Wait for the current operation to finish before switching cores'
        : 'Switch default core to Xray-core (Hysteria2/TUIC/WireGuard stay on sing-box)';
  }

  const leak = (preferences && preferences.leakGuard) || {};
  const ipv6Toggle = el('leakIpv6Toggle');
  const adsToggle = el('leakAdsToggle');
  const lockControls = scanState.active || busy;
  if (ipv6Toggle) {
    ipv6Toggle.checked = Boolean(leak.blockIpv6);
    ipv6Toggle.disabled = lockControls;
  }
  if (adsToggle) {
    adsToggle.checked = Boolean(leak.blockAdsTrackers);
    adsToggle.disabled = lockControls;
  }

  const strictToggle = el('strictTlsToggle');
  if (strictToggle) {
    if (preferences && typeof preferences.strictTlsDefault === 'boolean') {
      strictToggle.checked = preferences.strictTlsDefault;
    }
    strictToggle.disabled = lockControls;
  }
  const fastToggle = el('smartFilterToggle');
  if (fastToggle) {
    if (preferences && typeof preferences.smartFilterDefault === 'boolean') {
      fastToggle.checked = preferences.smartFilterDefault;
    }
    fastToggle.disabled = lockControls;
  }

  // Routing Mode, DPI Fragment, Mux, WFP Kill Switch, Relay Bridge & TUN Helper Service sync
  const routingMode = (preferences && preferences.routingMode) || 'global';
  const routingSeg = el('routingModeSeg');
  if (routingSeg) {
    routingSeg.querySelectorAll('button[data-routing]').forEach(btn => {
      btn.classList.toggle('active', btn.dataset.routing === routingMode);
      btn.disabled = lockControls;
    });
  }

  const failoverMode = (preferences && preferences.failoverMode) || 'graceful';
  const failoverSeg = el('failoverModeSeg');
  if (failoverSeg) {
    failoverSeg.querySelectorAll('button[data-failover]').forEach(btn => {
      btn.classList.toggle('active', btn.dataset.failover === failoverMode);
      btn.disabled = lockControls;
    });
  }

  const dpiToggle = el('dpiFragmentToggle');
  if (dpiToggle) {
    dpiToggle.checked = Boolean(leak.dpiBypassFragment);
    dpiToggle.disabled = lockControls;
  }
  const muxToggle = el('multiplexToggle');
  if (muxToggle) {
    muxToggle.checked = Boolean(preferences && preferences.multiplexEnabled);
    muxToggle.disabled = lockControls;
  }
  const ksToggle = el('killSwitchToggle');
  if (ksToggle) {
    ksToggle.checked = Boolean(leak.killSwitchStrict);
    ksToggle.disabled = lockControls;
  }

  const bridgeSelect = el('relayBridgeSelect');
  if (bridgeSelect) {
    const selectedBridge = preferences && preferences.relayBridgeProfileId
      ? String(preferences.relayBridgeProfileId)
      : '';
    const activeId = activeRunId ? Number(activeRunId) : (profile ? Number(profile.id) : 0);
    const profilesList = Array.isArray(appState.profiles) ? appState.profiles : [];
    const bridgeKey = [
      activeId,
      selectedBridge,
      profilesList.slice(0, 80).map(p => `${p.id}:${p.name}`).join(','),
    ].join('|');
    if (bridgeKey !== lastBridgeKey) {
      lastBridgeKey = bridgeKey;
      clearChildren(bridgeSelect);
      const noneOpt = document.createElement('option');
      noneOpt.value = '';
      noneOpt.textContent = 'None (Direct)';
      bridgeSelect.appendChild(noneOpt);
      for (const node of profilesList.slice(0, 80)) {
        const opt = document.createElement('option');
        opt.value = String(node.id);
        opt.textContent = node.name.length > 34 ? `${node.name.slice(0, 33)}…` : node.name;
        if (Number(node.id) === activeId) {
          opt.disabled = true;
          opt.textContent += ' (exit)';
        }
        bridgeSelect.appendChild(opt);
      }
    }
    bridgeSelect.value = selectedBridge;
    bridgeSelect.disabled = lockControls;
  }

  const helperDesc = el('helperServiceDesc');
  const helperBadge = el('helperServiceBadge');
  const installHelperBtn = el('installHelperBtn');
  if (helperBadge && helperDesc && installHelperBtn) {
    const helperRunning = Boolean(engine && engine.helperServiceRunning);
    const helperInstalled = Boolean(engine && engine.helperServiceInstalled);
    if (helperRunning) {
      helperBadge.textContent = 'RUNNING';
      helperDesc.textContent = 'Active · TUN Mode & WFP run without UAC prompts';
      installHelperBtn.textContent = 'Reinstall';
      installHelperBtn.disabled = lockControls;
    } else if (helperInstalled) {
      helperBadge.textContent = 'INSTALLED';
      helperDesc.textContent = 'Service registered (stopped or starting)';
      installHelperBtn.textContent = 'Repair Helper';
      installHelperBtn.disabled = lockControls;
    } else {
      helperBadge.textContent = 'OFF';
      helperDesc.textContent = 'Install once to run TUN Mode & WFP without UAC prompts';
      installHelperBtn.textContent = 'Install Helper';
      installHelperBtn.disabled = lockControls;
    }
  }

  const footerInfo = el('footerInfo');
  if (footerInfo) {
    const coreUpper = String(coreLabel).toUpperCase();
    footerInfo.textContent = `${coreUpper} CORE · PROXY GUARD${ksDisplay.footerTag}`;
  }
}

function renderBulkBar() {
  const selectAllBtn = el('selectAllBtn');
  const clearSelectBtn = el('clearSelectBtn');
  const deleteSelectedBtn = el('deleteSelectedBtn');
  const bulkInfo = el('bulkInfo');
  if (!selectAllBtn || !clearSelectBtn || !deleteSelectedBtn || !bulkInfo) return;

  const totalFiltered = virtualState.items.length;
  const selCount = selectedIds.size;
  const lockMutations = scanState.active || busy;

  let allFilteredSelected = totalFiltered > 0;
  if (allFilteredSelected) {
    for (const p of virtualState.items) {
      if (!selectedIds.has(p.id)) {
        allFilteredSelected = false;
        break;
      }
    }
  }

  selectAllBtn.disabled = totalFiltered === 0 || busy;
  selectAllBtn.textContent = allFilteredSelected && totalFiltered > 0
    ? `Deselect all (${totalFiltered})`
    : `Select all (${totalFiltered})`;

  clearSelectBtn.hidden = selCount === 0;
  clearSelectBtn.disabled = busy;

  deleteSelectedBtn.hidden = selCount === 0;
  deleteSelectedBtn.disabled = lockMutations;
  if (selCount > 0) {
    deleteSelectedBtn.textContent = `Delete selected (${selCount})`;
    bulkInfo.textContent = `${selCount} selected · Shift+Click for range`;
  } else {
    bulkInfo.textContent = 'Shift+Click for range select';
  }
}

function renderScanControls() {
  const pingBtn = el('pingBtn');
  const pingBtnLabel = el('pingBtnLabel');
  const speedTestBtn = el('speedTestBtn');
  const connectFastestBtn = el('connectFastestBtn');
  const restartEngineBtn = el('restartEngineBtn');
  const importSubmitBtn = el('importSubmitBtn');
  const pasteBtn = el('pasteBtn');
  const refreshBtn = el('refreshBtn');
  const cancelPingBtn = el('cancelPingBtn');
  const banner = el('scanBanner');
  const scanText = el('scanText');
  const scanStats = el('scanStats');
  const progressEl = el('scanProgress');

  const engineReady = !appState || getSafeEngine().phase === 'ready';
  const lockMutations = scanState.active || busy || !engineReady;

  if (pingBtn && pingBtnLabel) {
    pingBtn.classList.toggle('scanning', scanState.active);
    pingBtn.disabled = lockMutations;
    pingBtnLabel.textContent = scanState.active ? 'Scanning...' : 'Ping all';
  }
  if (speedTestBtn) speedTestBtn.disabled = lockMutations;
  if (connectFastestBtn) connectFastestBtn.disabled = lockMutations || !appState || !(appState.profiles || []).length;
  const accelBtn = el('accelerateCdnBtn');
  if (accelBtn) accelBtn.disabled = scanState.active || busy;
  const rollbackBtn = el('rollbackCdnBtn');
  if (rollbackBtn) {
    const hasOptimizedCdn = Boolean(appState && Array.isArray(appState.profiles) && appState.profiles.some(p => Boolean(p.originalAddress)));
    rollbackBtn.hidden = !hasOptimizedCdn;
    rollbackBtn.disabled = scanState.active || busy;
  }
  if (restartEngineBtn) restartEngineBtn.disabled = scanState.active || busy;
  if (importSubmitBtn) importSubmitBtn.disabled = scanState.active || busy;
  if (pasteBtn) pasteBtn.disabled = scanState.active || busy;
  if (refreshBtn) refreshBtn.disabled = scanState.active || busy;
  if (cancelPingBtn && !scanState.active) cancelPingBtn.disabled = false;

  renderBulkBar();
  if (!banner) return;

  if (scanState.active) {
    banner.classList.add('open');
    const total = Math.max(1, scanState.total);
    const done = Math.min(scanState.done, total);
    const pct = Math.round((done / total) * 100);

    if (scanState.kind === 'importing') {
      scanText.textContent = scanState.label || 'Filtering & verifying servers...';
      scanStats.textContent = done > 0 ? `${pct}%` : 'Working...';
      progressEl.value = Math.max(pct, 12);
    } else if (scanState.single && scanState.kind !== 'speed_ip') {
      scanText.textContent = scanState.targetName ? `Testing: ${scanState.targetName}` : 'Testing server...';
      scanStats.textContent = 'Probing...';
      progressEl.value = 25;
    } else if (scanState.kind === 'speed_ip') {
      scanText.textContent = `${scanState.label || 'Speed & Exit IP'} (${pct}%)`;
      scanStats.textContent = `${done} / ${total}`;
      progressEl.value = Math.max(pct, 4);
    } else {
      scanText.textContent = `Real HTTPS Proxy Probe (${pct}%)`;
      scanStats.textContent = `${done} / ${total} · ${scanState.onlineCount} online`;
      progressEl.value = Math.max(pct, 4);
    }
  } else {
    banner.classList.remove('open');
    progressEl.value = 0;
  }
}

function applyPingToElement(pingEl, latencyValue) {
  pingEl.className = 'profile-ping';
  clearChildren(pingEl);
  if (latencyValue && latencyValue > 0) {
    pingEl.textContent = `${latencyValue} ms`;
    if (latencyValue <= 200) pingEl.classList.add('good');
    else if (latencyValue <= 320) pingEl.classList.add('mid');
    else pingEl.classList.add('bad');
  } else if (latencyValue !== null && latencyValue !== undefined && latencyValue < 0) {
    pingEl.textContent = 'Timeout';
    pingEl.classList.add('bad');
  } else {
    pingEl.textContent = '—';
  }
}

function applyRowScanVisuals(row, profile) {
  const pingEl = row.querySelector('.profile-ping');
  const pingOneBtn = row.querySelector('.ping-one-btn');
  const delBtn = row.querySelector('.delete-btn');
  const checkEl = row.querySelector('.row-check');
  const selectBtn = row.querySelector('.profile-select');
  const id = profile.id;
  const isChecked = selectedIds.has(id);

  row.classList.remove('scan-active', 'scan-queued', 'scan-done');
  row.classList.toggle('selected-row', selectedProfileId === id);
  row.classList.toggle('checked-row', isChecked);

  if (checkEl) checkEl.checked = isChecked;
  if (pingOneBtn) {
    pingOneBtn.classList.remove('spinning');
    pingOneBtn.disabled = scanState.active || busy;
  }
  if (delBtn) delBtn.disabled = scanState.active || busy;
  if (selectBtn) selectBtn.disabled = scanState.active || busy;

  if (scanState.active && scanState.targetSet.has(id)) {
    if (scanState.kind === 'speed_ip') {
      applyPingToElement(pingEl, profile.latency);
      if (scanState.activeSet.has(id)) {
        row.classList.add('scan-active');
        if (pingOneBtn) pingOneBtn.classList.add('spinning');
      } else {
        row.classList.add('scan-queued');
      }
      return;
    }
    if (scanState.completedMap.has(id)) {
      applyPingToElement(pingEl, scanState.completedMap.get(id));
      if (scanState.justDoneSet.has(id)) row.classList.add('scan-done');
      return;
    }
    if (scanState.activeSet.has(id)) {
      row.classList.add('scan-active');
      pingEl.className = 'profile-ping testing';
      clearChildren(pingEl);
      const sp = document.createElement('span');
      sp.className = 'mini-spinner';
      const lbl = document.createElement('span');
      lbl.textContent = 'Testing';
      pingEl.appendChild(sp);
      pingEl.appendChild(lbl);
      if (pingOneBtn) pingOneBtn.classList.add('spinning');
      return;
    }
    row.classList.add('scan-queued');
    pingEl.className = 'profile-ping queued';
    pingEl.textContent = 'Queued';
    return;
  }

  applyPingToElement(pingEl, profile.latency);
  if (scanState.justDoneSet.has(id)) row.classList.add('scan-done');
}

function toggleRowSelection(p, shouldCheck, useRange) {
  const idx = virtualState.items.findIndex(item => item.id === p.id);
  const anchorIdx = lastCheckedId !== null
    ? virtualState.items.findIndex(item => item.id === lastCheckedId)
    : -1;

  if (useRange && anchorIdx >= 0 && idx >= 0) {
    const start = Math.min(anchorIdx, idx);
    const end = Math.max(anchorIdx, idx);
    for (let i = start; i <= end; i++) {
      const item = virtualState.items[i];
      if (!item) continue;
      if (shouldCheck) selectedIds.add(item.id);
      else selectedIds.delete(item.id);
    }
  } else {
    if (shouldCheck) selectedIds.add(p.id);
    else selectedIds.delete(p.id);
  }
  if (idx >= 0) lastCheckedId = p.id;
  renderBulkBar();
  renderVirtualWindow(true);
}

function rowSubText(p) {
  const parts = [];
  parts.push(p.address ? `${p.type} · ${p.address}${p.port ? ':' + p.port : ''}` : p.type);
  if (p.downloadBps > 0) parts.push(`${(p.downloadBps / 1e6).toFixed(1)} Mbps`);
  if (p.asn) parts.push(p.asn);
  else if (p.ipOut) parts.push(p.ipOut);
  return parts.join(' · ');
}

function populateTitleBadges(titleWrap, p) {
  clearChildren(titleWrap);
  const strong = document.createElement('strong');
  strong.textContent = p.name;
  titleWrap.appendChild(strong);

  if (p.quarantined || p.aiStatus === 'blocked') {
    const tag = document.createElement('span');
    tag.className = 'node-tag ai-blocked';
    tag.textContent = 'AI-BLOCKED';
    titleWrap.appendChild(tag);
  } else if (p.aiStatus === 'clean') {
    const tag = document.createElement('span');
    tag.className = 'node-tag ai-clean';
    tag.textContent = p.aiTrustScore ? `AI ${p.aiTrustScore}/4` : 'AI-CLEAN';
    titleWrap.appendChild(tag);
  } else if (p.aiStatus === 'warn') {
    const tag = document.createElement('span');
    tag.className = 'node-tag ai-warn';
    tag.textContent = p.aiTrustScore ? `AI ${p.aiTrustScore}/4` : 'AI-WARN';
    titleWrap.appendChild(tag);
  }
  if (p.insecure) {
    const tag = document.createElement('span');
    tag.className = 'node-tag insecure';
    tag.textContent = 'INSECURE';
    titleWrap.appendChild(tag);
  }
}

function formatProfileTooltip(p) {
  const parts = [p.name];
  if (p.rttMedianMs && p.rttMedianMs > 0) parts.push(`Median RTT: ${p.rttMedianMs} ms`);
  if (typeof p.jitterMs === 'number' && p.jitterMs > 0) parts.push(`Jitter: ${p.jitterMs} ms`);
  if (p.downloadBps > 0) parts.push(`Down: ${(p.downloadBps / 1e6).toFixed(1)} Mbps`);
  if (p.uploadBps > 0) parts.push(`Up: ${(p.uploadBps / 1e6).toFixed(1)} Mbps`);
  if (typeof p.score === 'number' && p.score > 0) parts.push(`Score: ${p.score.toFixed(1)}`);
  return parts.join(' · ');
}

function buildRowElement(p, runId, isConnected) {
  const row = document.createElement('div');
  const isActive = isConnected && Number(runId) === p.id;
  row.className = 'profile-row' + (isActive ? ' active-row' : '');
  row.dataset.profileId = String(p.id);
  row.title = formatProfileTooltip(p);

  row.addEventListener('click', e => {
    if (e.shiftKey) {
      const current = profileById.get(Number(row.dataset.profileId));
      if (current) toggleRowSelection(current, !selectedIds.has(current.id), true);
      return;
    }
    const currentId = Number(row.dataset.profileId);
    selectedProfileId = currentId;
    persistSelectedId(currentId);
    renderMain();
    renderVirtualWindow(true);
  });

  const check = document.createElement('input');
  check.type = 'checkbox';
  check.className = 'row-check';
  check.checked = selectedIds.has(p.id);
  check.setAttribute('aria-label', `Select ${p.name}`);
  check.addEventListener('click', e => {
    e.stopPropagation();
    const current = profileById.get(Number(row.dataset.profileId));
    if (current) toggleRowSelection(current, check.checked, e.shiftKey);
  });

  const flag = document.createElement('div');
  flag.className = 'country-badge small';
  applyCountryBadge(flag, p._country || detectCountry(p.name, p.address), p._countryVerified);

  const main = document.createElement('div');
  main.className = 'profile-main';
  const titleWrap = document.createElement('div');
  titleWrap.className = 'profile-title-line';
  populateTitleBadges(titleWrap, p);
  const sub = document.createElement('span');
  sub.textContent = rowSubText(p);
  main.appendChild(titleWrap);
  main.appendChild(sub);

  const ping = document.createElement('div');
  ping.className = 'profile-ping';

  const pingOneBtn = document.createElement('button');
  pingOneBtn.className = 'ping-one-btn';
  pingOneBtn.type = 'button';
  pingOneBtn.title = 'Test server latency';
  pingOneBtn.setAttribute('aria-label', `Test latency for ${p.name}`);
  pingOneBtn.appendChild(createRefreshSvg());
  pingOneBtn.addEventListener('click', e => {
    e.stopPropagation();
    const current = profileById.get(Number(row.dataset.profileId));
    if (!current) return;
    selectedProfileId = current.id;
    persistSelectedId(current.id);
    renderMain();
    startLatencyScan([current.id], current.name, false, false);
  });

  const selectBtn = document.createElement('button');
  selectBtn.className = 'profile-select';
  selectBtn.type = 'button';
  selectBtn.textContent = isActive ? 'Disconnect' : 'Connect';
  selectBtn.addEventListener('click', e => {
    e.stopPropagation();
    const current = profileById.get(Number(row.dataset.profileId));
    if (!current) return;
    const currentlyActive = ['running', 'connected', 'started'].includes(
      String((appState && appState.status && appState.status.state) || '').toLowerCase()
    ) && Number(appState && appState.status && appState.status.runningId) === current.id;

    if (currentlyActive) {
      runAction(async () => {
        applyStateSnapshot(await window.sutemiUI.disconnect());
      });
      return;
    }

    runAction(async () => {
      selectedProfileId = current.id;
      persistSelectedId(current.id);
      el('serverModal').classList.remove('open');
      connectingAction = true;
      renderMain();
      try {
        applyStateSnapshot(await window.sutemiUI.connectProfile(current.id));
      } finally {
        connectingAction = false;
      }
    });
  });

  const delBtn = document.createElement('button');
  delBtn.className = 'delete-btn';
  delBtn.type = 'button';
  delBtn.appendChild(createCloseSvg());
  delBtn.title = 'Delete server';
  delBtn.setAttribute('aria-label', `Delete ${p.name}`);
  delBtn.addEventListener('click', e => {
    e.stopPropagation();
    const currentId = Number(row.dataset.profileId);
    runAction(async () => {
      selectedIds.delete(currentId);
      applyStateSnapshot(await window.sutemiUI.deleteProfiles([currentId]));
    });
  });

  row.appendChild(check);
  row.appendChild(flag);
  row.appendChild(main);
  row.appendChild(ping);
  row.appendChild(pingOneBtn);
  row.appendChild(selectBtn);
  row.appendChild(delBtn);
  applyRowScanVisuals(row, p);
  return row;
}

function ensureVirtualContainers(listEl) {
  if (
    virtualState.topSpacer &&
    virtualState.rowsContainer &&
    virtualState.bottomSpacer &&
    virtualState.topSpacer.parentNode === listEl
  ) {
    return;
  }
  clearChildren(listEl);
  const top = document.createElement('div');
  top.className = 'virtual-spacer';
  const rows = document.createElement('div');
  rows.className = 'virtual-rows';
  const bottom = document.createElement('div');
  bottom.className = 'virtual-spacer';
  listEl.appendChild(top);
  listEl.appendChild(rows);
  listEl.appendChild(bottom);
  virtualState.topSpacer = top;
  virtualState.rowsContainer = rows;
  virtualState.bottomSpacer = bottom;
  virtualState.startIdx = -1;
  virtualState.endIdx = -1;
}

function updateRowContents(row, p, runId, isConnected) {
  const isActive = isConnected && Number(runId) === p.id;
  row.classList.toggle('active-row', isActive);
  row.title = formatProfileTooltip(p);
  const checkEl = row.querySelector('.row-check');
  if (checkEl) checkEl.setAttribute('aria-label', `Select ${p.name}`);
  const flagEl = row.querySelector('.country-badge');
  if (flagEl) applyCountryBadge(flagEl, p._country || detectCountry(p.name, p.address), p._countryVerified);
  const titleWrap = row.querySelector('.profile-title-line');
  if (titleWrap) populateTitleBadges(titleWrap, p);
  const subEl = row.querySelector('.profile-main > span');
  if (subEl) subEl.textContent = rowSubText(p);
  const pingOneBtn = row.querySelector('.ping-one-btn');
  if (pingOneBtn) pingOneBtn.setAttribute('aria-label', `Test latency for ${p.name}`);
  const selBtn = row.querySelector('.profile-select');
  if (selBtn) selBtn.textContent = isActive ? 'Disconnect' : 'Connect';
  const delBtn = row.querySelector('.delete-btn');
  if (delBtn) delBtn.setAttribute('aria-label', `Delete ${p.name}`);
  applyRowScanVisuals(row, p);
}

function updateVisibleScanRows() {
  const container = virtualState.rowsContainer;
  if (!container) return;
  for (const row of container.children) {
    const id = Number(row.dataset && row.dataset.profileId);
    const p = profileById.get(id);
    if (p) applyRowScanVisuals(row, p);
  }
}

function renderVirtualWindow(forceRebuild = false) {
  const listEl = el('serverList');
  if (!listEl || !appState) return;

  const items = virtualState.items;
  if (items.length === 0) {
    virtualState.topSpacer = null;
    virtualState.rowsContainer = null;
    virtualState.bottomSpacer = null;
    virtualState.startIdx = -1;
    virtualState.endIdx = -1;
    clearChildren(listEl);
    const empty = document.createElement('div');
    empty.className = 'empty';
    empty.textContent = 'No servers match your filter. Paste a subscription URL / URI above or open Server Pools.';
    listEl.appendChild(empty);
    return;
  }

  ensureVirtualContainers(listEl);

  const viewHeight = listEl.clientHeight || 360;
  const maxScrollTop = Math.max(0, items.length * ROW_HEIGHT - viewHeight);
  let scrollTop = listEl.scrollTop;
  if (scrollTop > maxScrollTop) {
    scrollTop = maxScrollTop;
    listEl.scrollTop = scrollTop;
  }
  const start = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT) - BUFFER_ROWS);
  const end = Math.min(items.length, Math.ceil((scrollTop + viewHeight) / ROW_HEIGHT) + BUFFER_ROWS);

  virtualState.topSpacer.style.height = (start * ROW_HEIGHT) + 'px';
  virtualState.bottomSpacer.style.height = ((items.length - end) * ROW_HEIGHT) + 'px';

  const container = virtualState.rowsContainer;
  const visibleSlice = items.slice(start, end);

  if (
    !forceRebuild &&
    start === virtualState.startIdx &&
    end === virtualState.endIdx &&
    container.children.length === visibleSlice.length
  ) {
    return;
  }

  let sameOrder = container.children.length === visibleSlice.length;
  if (sameOrder) {
    for (let i = 0; i < visibleSlice.length; i++) {
      if (Number(container.children[i].dataset.profileId) !== visibleSlice[i].id) {
        sameOrder = false;
        break;
      }
    }
  }

  const runId = appState.status && appState.status.runningId;
  const isConnected = ['running', 'connected', 'started'].includes(
    String((appState.status && appState.status.state) || '').toLowerCase()
  );

  if (sameOrder) {
    for (let i = 0; i < visibleSlice.length; i++) {
      updateRowContents(container.children[i], visibleSlice[i], runId, isConnected);
    }
    virtualState.startIdx = start;
    virtualState.endIdx = end;
    return;
  }

  const existingRows = new Map();
  for (const child of Array.from(container.children)) {
    if (child.dataset && child.dataset.profileId) {
      existingRows.set(Number(child.dataset.profileId), child);
    }
  }

  const frag = document.createDocumentFragment();
  for (const p of visibleSlice) {
    const existing = existingRows.get(p.id);
    if (existing) {
      updateRowContents(existing, p, runId, isConnected);
      frag.appendChild(existing);
    } else {
      frag.appendChild(buildRowElement(p, runId, isConnected));
    }
  }

  clearChildren(container);
  container.appendChild(frag);
  virtualState.startIdx = start;
  virtualState.endIdx = end;
}

function renderBuiltinPanel() {
  if (!appState || !Array.isArray(appState.builtinSources)) return;
  const grid = el('builtinGrid');
  if (!grid) return;

  const groups = appState.groups || [];
  const smartSubs = appState.smartSubs || {};
  const lockMutations = scanState.active || busy;

  const keyParts = [lockMutations ? 1 : 0];
  for (const src of appState.builtinSources) {
    const matchedGroup = groups.find(g =>
      g.sourceId === src.id ||
      g.url === src.url ||
      g.name === src.name
    );
    const count = matchedGroup ? (groupCounts.get(matchedGroup.id) || 0) : 0;
    const meta = matchedGroup ? smartSubs[String(matchedGroup.id)] : null;
    keyParts.push(
      src.id,
      matchedGroup ? matchedGroup.id : 0,
      count,
      meta && meta.updatedAt ? meta.updatedAt : 0
    );
  }
  const builtinKey = keyParts.join('|');
  if (builtinKey === lastBuiltinKey && grid.children.length === appState.builtinSources.length) {
    return;
  }
  lastBuiltinKey = builtinKey;
  clearChildren(grid);

  for (const src of appState.builtinSources) {
    const matchedGroup = groups.find(g =>
      g.sourceId === src.id ||
      g.url === src.url ||
      g.name === src.name
    );
    const count = matchedGroup ? (groupCounts.get(matchedGroup.id) || 0) : 0;
    const meta = matchedGroup ? smartSubs[String(matchedGroup.id)] : null;
    const isLoaded = Boolean(matchedGroup && count > 0);

    const card = document.createElement('div');
    card.className = 'builtin-card';

    const info = document.createElement('div');
    info.className = 'builtin-card-info';
    const title = document.createElement('strong');
    title.textContent = src.name;
    const desc = document.createElement('span');
    if (isLoaded) {
      const updatedLabel = meta && meta.updatedAt ? formatUpdatedAt(meta.updatedAt) : 'loaded';
      desc.textContent = `${count} servers${updatedLabel ? ' · ' + updatedLabel : ''}`;
    } else if (matchedGroup) {
      desc.textContent = '0 servers (click Update or Remove)';
    } else {
      desc.textContent = src.desc;
    }
    info.appendChild(title);
    info.appendChild(desc);

    const actions = document.createElement('div');
    actions.className = 'builtin-card-actions';

    const btn = document.createElement('button');
    btn.className = 'soft-btn small';
    btn.type = 'button';
    btn.textContent = matchedGroup ? 'Update' : 'Load';
    btn.disabled = lockMutations;
    btn.addEventListener('click', () => runAction(async () => {
      showToast(matchedGroup ? `Updating ${src.name}...` : `Loading ${src.name}...`);
      const next = applyStateSnapshot(await window.sutemiUI.addBuiltinSource(src.id, smartFilterOn(), strictTlsOn()));
      el('builtinPanel').classList.remove('open');
      el('toggleBuiltinBtn').classList.remove('active');
      showToast(next.importSummary || `${src.name} updated`);
    }));
    actions.appendChild(btn);

    if (matchedGroup) {
      const rmBtn = document.createElement('button');
      rmBtn.className = 'soft-btn small danger-text';
      rmBtn.type = 'button';
      rmBtn.textContent = 'Remove';
      rmBtn.disabled = lockMutations;
      rmBtn.addEventListener('click', () => runAction(async () => {
        showToast(`Removing ${src.name}...`);
        applyStateSnapshot(await window.sutemiUI.deleteGroup(matchedGroup.id));
        showToast(`Removed ${src.name}`);
      }));
      actions.appendChild(rmBtn);
    }

    card.appendChild(info);
    card.appendChild(actions);
    grid.appendChild(card);
  }
}

function renderServerList(resetScroll = false) {
  if (!appState) return;
  const listEl = el('serverList');
  if (resetScroll && listEl) listEl.scrollTop = 0;

  virtualState.items = getFilteredProfiles();
  el('profileCount').textContent = `${virtualState.items.length} servers`;
  renderBulkBar();
  renderVirtualWindow(true);
}

function renderDoctorReport(report) {
  lastDoctorReport = report;
  const fpEl = el('doctorFingerprintText');
  const recSub = el('doctorRecSub');
  const badge = el('doctorOverallBadge');
  const list = el('doctorChecksList');
  const applyBtn = el('applyDoctorBtn');

  if (!report) return;
  if (fpEl) fpEl.textContent = report.ispFingerprint || 'Diagnostics completed';
  if (recSub) {
    recSub.textContent = (report.recommendedActions && report.recommendedActions.length)
      ? report.recommendedActions.join(' • ')
      : 'Recommended settings ready';
  }
  if (badge) {
    badge.textContent = String(report.overall || 'OK').toUpperCase();
  }
  if (applyBtn) {
    applyBtn.disabled = false;
    applyBtn.textContent = 'Apply recommended fixes';
  }

  if (!list) return;
  clearChildren(list);
  const frag = document.createDocumentFragment();
  for (const item of (report.checks || [])) {
    const card = document.createElement('div');
    card.className = 'doctor-item';

    const top = document.createElement('div');
    top.className = 'doctor-item-top';
    const title = document.createElement('strong');
    title.textContent = item.title;
    const status = document.createElement('span');
    status.className = 'doctor-status ' + (item.status || 'ok');
    status.textContent = item.status || 'ok';
    top.appendChild(title);
    top.appendChild(status);

    const sum = document.createElement('div');
    sum.className = 'doctor-item-summary';
    sum.textContent = item.summary;

    const det = document.createElement('div');
    det.className = 'doctor-item-detail';
    det.textContent = item.detail;

    card.appendChild(top);
    card.appendChild(sum);
    card.appendChild(det);
    frag.appendChild(card);
  }
  list.appendChild(frag);
}

function renderAll() {
  rebuildStateIndexes();
  renderMain();
  renderScanControls();
  if (isServerModalOpen()) {
    serverModalDirty = false;
    renderBuiltinPanel();
    renderServerList(false);
  } else {
    serverModalDirty = true;
  }
}

async function runAction(fn) {
  if (busy) {
    showToast('Please wait, another action is running');
    return;
  }
  busy = true;
  lastActionNotice = '';
  renderMain();
  renderScanControls();
  if (isServerModalOpen()) {
    renderBuiltinPanel();
    renderVirtualWindow(true);
  } else {
    serverModalDirty = true;
  }
  try {
    await fn();
  } catch (err) {
    const msg = (err && err.message) ? err.message : String(err);
    lastActionNotice = msg;
    showToast(msg);
  } finally {
    busy = false;
    renderAll();
  }
}

async function startLatencyScan(profileIds, singleName = '', pruneDead = null, pruneSlow = false) {
  if (!appState || getSafeEngine().phase !== 'ready') {
    showToast('Core is not ready yet');
    return;
  }
  if (scanState.active || busy) return;

  const ids = Array.isArray(profileIds) ? profileIds : [];
  if (ids.length === 0) {
    showToast('No servers to test');
    return;
  }

  if (justDoneTimer) {
    clearTimeout(justDoneTimer);
    justDoneTimer = null;
  }

  scanState.active = true;
  scanState.single = ids.length === 1;
  scanState.total = ids.length;
  scanState.done = 0;
  scanState.onlineCount = 0;
  scanState.targetName = singleName;
  scanState.targetSet = new Set(ids);
  scanState.activeSet = new Set(ids.slice(0, Math.min(8, ids.length)));
  scanState.completedMap = new Map();
  scanState.justDoneSet = new Set();
  scanState.kind = 'latency';
  scanState.orderMap = new Map();
  if (!scanState.single) {
    virtualState.items.forEach((p, idx) => scanState.orderMap.set(p.id, idx));
  }

  renderMain();
  renderScanControls();
  if (isServerModalOpen()) {
    renderBuiltinPanel();
    renderVirtualWindow(true);
  } else {
    serverModalDirty = true;
  }
  renderCardPing(getActiveProfile());

  try {
    const nextState = await window.sutemiUI.testLatency(null, ids, pruneDead, pruneSlow);
    if (isValidStateSnapshot(nextState)) {
      appState = nextState;
      if (nextState.importSummary) {
        showToast(nextState.importSummary);
      }
    }
  } catch (err) {
    showToast((err && err.message) ? err.message : String(err));
  } finally {
    scanState.active = false;
    scanState.activeSet.clear();
    scanState.orderMap.clear();
    renderAll();
  }
}

function handleSpeedProgress(progress) {
  const prevActive = scanState.active;
  scanState.kind = 'speed_ip';
  scanState.active = Boolean(progress.scanning);
  scanState.single = false;
  scanState.total = Number(progress.total || scanState.total || 0);
  scanState.done = Number(progress.done || 0);
  scanState.onlineCount = Number(progress.onlineCount || 0);
  scanState.label = progress.label || 'Speed & Exit IP';
  scanState.activeSet = new Set((progress.activeIds || []).map(Number));
  if (Array.isArray(progress.targetIds)) {
    scanState.targetSet = new Set(progress.targetIds.map(Number));
  }

  if (!progress.scanning || prevActive !== scanState.active) {
    renderMain();
  }
  renderScanControls();
  if (progress.scanning) {
    if (isServerModalOpen()) updateVisibleScanRows();
  } else {
    scanState.kind = 'latency';
    scanState.targetSet.clear();
    scanState.activeSet.clear();
    showToast(progress.cancelled ? 'Speed & IP scan stopped' : 'Speed & Exit IP scan complete');
    if (isServerModalOpen()) renderVirtualWindow(true);
    else serverModalDirty = true;
  }
}

async function openAndRunDoctor() {
  el('doctorModal').classList.add('open');
  if (runningDoctor) return;
  runningDoctor = true;
  const fpEl = el('doctorFingerprintText');
  const badge = el('doctorOverallBadge');
  const rerunBtn = el('rerunDoctorBtn');
  const applyBtn = el('applyDoctorBtn');
  if (fpEl) fpEl.textContent = 'Probing DNS, UDP/QUIC, TLS 1.3 SNI DPI & Windows Proxy...';
  if (badge) badge.textContent = 'RUNNING';
  if (rerunBtn) rerunBtn.disabled = true;
  if (applyBtn) applyBtn.disabled = true;
  try {
    const report = await window.sutemiUI.runNetworkDoctor();
    renderDoctorReport(report);
  } catch (err) {
    if (fpEl) fpEl.textContent = (err && err.message) ? err.message : 'Network Doctor failed';
    if (badge) badge.textContent = 'ERR';
  } finally {
    runningDoctor = false;
    if (rerunBtn) rerunBtn.disabled = false;
  }
}

async function refreshLogs() {
  try {
    const text = await window.sutemiUI.getLogs();
    const box = el('logsBox');
    if (box) {
      box.textContent = text && text.trim() ? text : 'No logs yet';
      box.scrollTop = box.scrollHeight;
    }
  } catch (_) {}
}

// =====================================================================
// Event Subscriptions from Rust Backend / Preview Server
// =====================================================================
window.sutemiUI.onStateChanged(next => {
  if (!isValidStateSnapshot(next)) return;
  appState = next;
  renderAll();
});

window.sutemiUI.onFailover(evt => {
  if (!evt) return;
  showToast(`Auto-recovered (${evt.switchMs} ms): switched to ${evt.toName}`);
});

window.sutemiUI.onLatencyProgress(progress => {
  if (!progress) return;
  if (progress.kind === 'importing') {
    scanState.kind = 'importing';
    scanState.active = Boolean(progress.scanning);
    scanState.single = false;
    scanState.total = Number(progress.total || 100);
    scanState.done = Number(progress.done || 0);
    scanState.label = progress.label || '';
    if (!progress.scanning) scanState.kind = 'latency';
    renderMain();
    renderScanControls();
    return;
  }
  if (progress.kind === 'speed_ip') {
    handleSpeedProgress(progress);
    return;
  }

  const prevScanning = scanState.active;
  scanState.justDoneSet.clear();
  const delta = progress.deltaCompleted || progress.completed;
  if (delta && typeof delta === 'object') {
    for (const [rawId, val] of Object.entries(delta)) {
      const id = Number(rawId);
      const lat = Number(val);
      if (!scanState.completedMap.has(id)) scanState.justDoneSet.add(id);
      scanState.completedMap.set(id, lat);
      const p = profileById.get(id);
      if (p) p.latency = lat;
    }
  }

  scanState.active = Boolean(progress.scanning);
  scanState.single = Boolean(progress.single);
  scanState.total = Number(progress.total || scanState.total || 0);
  scanState.done = Number(progress.done ?? scanState.completedMap.size);
  if (typeof progress.onlineCount === 'number') scanState.onlineCount = progress.onlineCount;
  scanState.activeSet = new Set((progress.activeIds || []).map(Number));
  if (Array.isArray(progress.targetIds)) {
    scanState.targetSet = new Set(progress.targetIds.map(Number));
  }

  const modalOpen = isServerModalOpen();
  const activeProfile = getActiveProfile();

  if (progress.scanning) {
    if (!prevScanning) renderMain();
    renderScanControls();
    if (
      activeProfile &&
      (scanState.single ||
        (delta && Object.prototype.hasOwnProperty.call(delta, String(activeProfile.id))) ||
        scanState.activeSet.has(activeProfile.id))
    ) {
      renderCardPing(activeProfile);
    }
    if (modalOpen) updateVisibleScanRows();
  } else {
    renderMain();
    renderScanControls();
    renderCardPing(activeProfile);
    scanState.orderMap.clear();
    if (modalOpen) {
      virtualState.items = getFilteredProfiles();
      renderVirtualWindow(true);
    } else {
      serverModalDirty = true;
    }

    if (progress.cancelled) {
      showToast(`Scan stopped (${scanState.done}/${scanState.total})`);
    } else if (scanState.single) {
      const onlyId = Array.from(scanState.targetSet)[0];
      const lat = scanState.completedMap.get(onlyId);
      showToast(lat && lat > 0 ? `Latency: ${lat} ms` : 'Latency test: Timeout');
    } else {
      showToast(`Scan complete: ${scanState.onlineCount} / ${scanState.total} online`);
    }
    scanState.targetSet.clear();
    scanState.activeSet.clear();
    if (justDoneTimer) clearTimeout(justDoneTimer);
    justDoneTimer = setTimeout(() => {
      justDoneTimer = null;
      scanState.justDoneSet.clear();
      if (isServerModalOpen()) renderVirtualWindow(true);
    }, 450);
  }
});

// =====================================================================
// UI Listeners
// =====================================================================
el('connectBtn').addEventListener('click', () => {
  if (!appState) return;
  const st = String((appState.status && appState.status.state) || '').toLowerCase();
  const isConnected = ['running', 'connected', 'started'].includes(st);
  if (isConnected) {
    runAction(async () => {
      applyStateSnapshot(await window.sutemiUI.disconnect());
    });
    return;
  }

  const profile = getActiveProfile();
  if (!profile) {
    el('serverModal').classList.add('open');
    flushServerModalIfDirty();
    showToast('Add a server subscription or URI first');
    return;
  }

  runAction(async () => {
    connectingAction = true;
    renderMain();
    try {
      applyStateSnapshot(await window.sutemiUI.connectProfile(profile.id));
    } finally {
      connectingAction = false;
    }
  });
});

document.querySelectorAll('.mode').forEach(btn => {
  btn.addEventListener('click', () => {
    const targetMode = btn.dataset.mode;
    if (appState && appState.mode === targetMode) return;
    runAction(async () => {
      applyStateSnapshot(await window.sutemiUI.setMode(targetMode));
      showToast(targetMode === 'tun' ? 'Switched to TUN Mode (entire PC)' : 'Switched to System Proxy mode');
    });
  });
});

el('openServers').addEventListener('click', e => {
  if (e.target.closest('#cardPingBtn')) return;
  el('serverModal').classList.add('open');
  if (serverModalDirty) {
    flushServerModalIfDirty();
  } else {
    renderBuiltinPanel();
    renderServerList(false);
  }
});

el('openServers').addEventListener('keydown', e => {
  if (e.key === 'Enter' || e.key === ' ') {
    e.preventDefault();
    el('serverModal').classList.add('open');
    if (serverModalDirty) {
      flushServerModalIfDirty();
    } else {
      renderBuiltinPanel();
      renderServerList(false);
    }
  }
});

el('cardPingBtn').addEventListener('click', e => {
  e.stopPropagation();
  const profile = getActiveProfile();
  if (profile) startLatencyScan([profile.id], profile.name, false, false);
});

el('closeServersBtn').addEventListener('click', () => el('serverModal').classList.remove('open'));
el('serverModal').addEventListener('click', e => {
  if (e.target === el('serverModal')) el('serverModal').classList.remove('open');
});

el('openDoctorBtn').addEventListener('click', () => {
  el('settingsModal').classList.remove('open');
  openAndRunDoctor();
});
el('inlineDoctorBtn').addEventListener('click', () => openAndRunDoctor());
el('closeDoctorBtn').addEventListener('click', () => el('doctorModal').classList.remove('open'));
el('doctorModal').addEventListener('click', e => {
  if (e.target === el('doctorModal')) el('doctorModal').classList.remove('open');
});
el('rerunDoctorBtn').addEventListener('click', () => openAndRunDoctor());
el('applyDoctorBtn').addEventListener('click', () => {
  if (!lastDoctorReport) return;
  runAction(async () => {
    applyStateSnapshot(await window.sutemiUI.applyDoctorProfile(
      Boolean(lastDoctorReport.recommendedStrictTls),
      Boolean(lastDoctorReport.stuckProxyDetected),
      Boolean(lastDoctorReport.recommendedDpiFragment),
      lastDoctorReport.recommendedTunMtu ?? null
    ));
    el('doctorModal').classList.remove('open');
    showToast('Recommended network & MTU fixes applied');
  });
});

el('openSettingsBtn').addEventListener('click', () => {
  el('settingsModal').classList.add('open');
  refreshLogs();
});
el('closeSettingsBtn').addEventListener('click', () => el('settingsModal').classList.remove('open'));
el('settingsModal').addEventListener('click', e => {
  if (e.target === el('settingsModal')) el('settingsModal').classList.remove('open');
});
el('refreshLogsBtn').addEventListener('click', () => refreshLogs());

el('coreSingboxBtn').addEventListener('click', () => {
  runAction(async () => {
    applyStateSnapshot(await window.sutemiUI.setCore('sing-box'));
    showToast('Active core switched to sing-box');
  });
});
el('coreXrayBtn').addEventListener('click', () => {
  runAction(async () => {
    const st = appState && appState.status;
    const activeId = st && st.state === 'running' ? Number(st.runningId) : null;
    const activeProfile = (activeId && appState && Array.isArray(appState.profiles))
      ? appState.profiles.find(p => Number(p.id) === activeId)
      : null;
    const proto = activeProfile ? String(activeProfile.type || activeProfile.protocol || '').toUpperCase() : '';
    const unsupportedByXray = ['HY2', 'HYSTERIA2', 'TUIC', 'WIREGUARD', 'WG'].includes(proto);
    applyStateSnapshot(await window.sutemiUI.setCore('xray'));
    if (unsupportedByXray) {
      showToast(`Xray-core set as default — active ${proto} node stays on sing-box (not supported by Xray)`);
    } else {
      showToast('Active core switched to xray-core');
    }
  });
});

el('leakIpv6Toggle').addEventListener('change', e => {
  runAction(async () => {
    applyStateSnapshot(await window.sutemiUI.updateLeakGuard({ blockIpv6: Boolean(e.target.checked) }));
    showToast(e.target.checked ? 'Leak Guard: IPv6 blocking enabled' : 'IPv6 blocking disabled');
  });
});

el('leakAdsToggle').addEventListener('change', e => {
  runAction(async () => {
    applyStateSnapshot(await window.sutemiUI.updateLeakGuard({ blockAds: Boolean(e.target.checked) }));
    showToast(e.target.checked ? 'Leak Guard: DNS Ad & Tracker blocking enabled' : 'DNS Ad blocking disabled');
  });
});

const routingSegEl = el('routingModeSeg');
if (routingSegEl) {
  routingSegEl.querySelectorAll('button[data-routing]').forEach(btn => {
    btn.addEventListener('click', () => {
      const targetMode = btn.dataset.routing || 'global';
      if (appState && appState.preferences && appState.preferences.routingMode === targetMode) return;
      runAction(async () => {
        applyStateSnapshot(await window.sutemiUI.setRoutingMode(targetMode));
        const label = targetMode === 'smart_bypass'
          ? 'Smart Bypass (LAN/RU Direct + QUIC)'
          : targetMode === 'ai_only'
            ? 'AI-Only Split Tunneling'
            : 'Global Tunnel';
        showToast(`Routing Mode: ${label}`);
      });
    });
  });
}

const failoverSegEl = el('failoverModeSeg');
if (failoverSegEl) {
  failoverSegEl.querySelectorAll('button[data-failover]').forEach(btn => {
    btn.addEventListener('click', () => {
      const targetMode = btn.dataset.failover === 'aggressive' ? 'aggressive' : 'graceful';
      if (appState && appState.preferences && appState.preferences.failoverMode === targetMode) return;
      runAction(async () => {
        applyStateSnapshot(await window.sutemiUI.updatePreferences({ failoverMode: targetMode }));
        showToast(targetMode === 'aggressive'
          ? 'Failover Mode: Aggressive (resets stale sockets on switch)'
          : 'Failover Mode: Graceful (smooth switch)');
      });
    });
  });
}

const relayBridgeEl = el('relayBridgeSelect');
if (relayBridgeEl) {
  relayBridgeEl.addEventListener('change', e => {
    const val = String(e.target.value || '').trim();
    runAction(async () => {
      applyStateSnapshot(await window.sutemiUI.updatePreferences(
        val
          ? { relayBridgeProfileId: Number(val), clearRelayBridge: false }
          : { relayBridgeProfileId: null, clearRelayBridge: true }
      ));
      showToast(val ? 'Relay Bridge (Double-Hop) configured' : 'Relay Bridge disabled (Direct)');
    });
  });
}

const dpiFragEl = el('dpiFragmentToggle');
if (dpiFragEl) {
  dpiFragEl.addEventListener('change', e => {
    const enabled = Boolean(e.target.checked);
    runAction(async () => {
      applyStateSnapshot(await window.sutemiUI.updatePreferences({ dpiBypassFragment: enabled }));
      showToast(enabled ? 'TLS ClientHello Fragmentation enabled' : 'TLS Fragmentation disabled');
    });
  });
}

const muxEl = el('multiplexToggle');
if (muxEl) {
  muxEl.addEventListener('change', e => {
    const enabled = Boolean(e.target.checked);
    runAction(async () => {
      applyStateSnapshot(await window.sutemiUI.updatePreferences({ multiplexEnabled: enabled }));
      showToast(enabled ? 'h2mux multiplexing enabled' : 'Multiplexing disabled');
    });
  });
}

const ksEl = el('killSwitchToggle');
if (ksEl) {
  ksEl.addEventListener('change', e => {
    const enabled = Boolean(e.target.checked);
    runAction(async () => {
      applyStateSnapshot(await window.sutemiUI.toggleKillSwitch(enabled));
      showToast(enabled ? 'WFP Kill Switch enabled' : 'WFP Kill Switch disabled');
    });
  });
}

const installHelperBtnEl = el('installHelperBtn');
if (installHelperBtnEl) {
  installHelperBtnEl.addEventListener('click', () => {
    runAction(async () => {
      showToast('Requesting one-time UAC elevation to install SutemiHelper...');
      applyStateSnapshot(await window.sutemiUI.installHelperService());
      const helperOk = Boolean(appState && appState.engine && appState.engine.helperServiceRunning);
      showToast(helperOk ? 'SutemiHelper service active — TUN ready without UAC' : 'SutemiHelper registration finished');
    });
  });
}

el('restartEngineBtn').addEventListener('click', () => {
  runAction(async () => {
    applyStateSnapshot(await window.sutemiUI.restartEngine());
    await refreshLogs();
    showToast('Sutemi core restarted');
  });
});

el('inlineRestartBtn').addEventListener('click', () => {
  runAction(async () => {
    applyStateSnapshot(await window.sutemiUI.restartEngine());
    showToast('Sutemi core restarted');
  });
});

const inlineElevateBtn = el('inlineElevateBtn');
if (inlineElevateBtn) {
  inlineElevateBtn.addEventListener('click', () => {
    runAction(async () => {
      const res = await window.sutemiUI.relaunchElevated();
      if (res && res.message) {
        showToast(res.message);
      } else {
        showToast('Restarting Sutemi with Administrator privileges...');
      }
    });
  });
}

el('checkAiBtn').addEventListener('click', async () => {
  if (checkingAi || busy || scanState.active) return;
  checkingAi = true;
  const seq = ++aiCheckSeq;
  const btn = el('checkAiBtn');
  if (btn) {
    btn.disabled = true;
    btn.textContent = 'Checking...';
  }
  try {
    const report = await window.sutemiUI.checkAiAccess(true);
    if (seq === aiCheckSeq) {
      const targetId = report.testedProfileId || (appState && appState.status && appState.status.runningId) || null;
      lastAiCheckedProfileId = targetId;

      // Immediately update active profile country badge (#serverFlag), metadata, and persisted chip cache
      if (targetId && Array.isArray(report.services)) {
        aiReportCache = upsertCachedAiReport(aiReportCache, report, targetId);
        saveAiReportCache(aiReportCache);
      }

      if (targetId && appState && Array.isArray(appState.profiles)) {
        const target = appState.profiles.find(p => Number(p.id) === Number(targetId));
        if (target) {
          if (report.country && report.country !== 'WW') {
            target.country = report.country;
            target.countryVerified = true;
            target.name = syncNameCountryPrefix(target.name, report.country);
          }
          if (report.exitIp) target.ipOut = report.exitIp;
          if (report.asn) target.asn = report.asn;
          if (report.aiStatus && report.aiStatus !== 'unknown') target.aiStatus = report.aiStatus;
          if (typeof report.trustScore === 'number') target.aiTrustScore = report.trustScore;
          if (typeof report.quarantined === 'boolean') target.quarantined = report.quarantined;
          target.aiCheckedAt = report.checkedAt || Date.now();
          if (report.downloadMbps && report.downloadMbps > 0) {
            target.downloadBps = Math.round(report.downloadMbps * 1e6);
          }
          rebuildStateIndexes();
        }
      }

      renderAiReport(report);
      renderMain();
      if (isServerModalOpen()) {
        serverModalDirty = false;
        renderServerList(false);
      } else {
        serverModalDirty = true;
      }

      if (report.quarantined) {
        showToast(`AI access limited on this exit (${report.trustScore}/${report.maxScore})`);
      } else {
        const ccLabel = report.country && report.country !== 'WW' ? `${report.country} · ` : '';
        showToast(`${ccLabel}AI ${report.trustScore}/${report.maxScore}${report.downloadMbps ? ` · ${report.downloadMbps.toFixed(1)} Mbps` : ''}`);
      }
    }
  } catch (err) {
    showToast((err && err.message) ? err.message : String(err));
  } finally {
    checkingAi = false;
    if (btn) btn.textContent = 'Check AI & Speed';
    renderMain();
  }
});

el('importSubmitBtn').addEventListener('click', () => {
  const input = el('importInput');
  const val = input ? input.value.trim() : '';
  if (!val) {
    showToast('Paste a server link or subscription URL');
    return;
  }
  runAction(async () => {
    const next = applyStateSnapshot(await window.sutemiUI.importText(
      val,
      null,
      smartFilterOn(),
      strictTlsOn()
    ));
    if (input) input.value = '';
    showToast(next.importSummary || 'Servers imported');
  });
});

el('importInput').addEventListener('keydown', e => {
  if (e.key === 'Enter') {
    e.preventDefault();
    el('importSubmitBtn').click();
  }
});

el('pasteBtn').addEventListener('click', async () => {
  try {
    const clip = await window.sutemiUI.readClipboard();
    if (!clip || !clip.trim()) {
      showToast('Clipboard is empty');
      return;
    }
    el('importInput').value = clip.trim();
    el('importSubmitBtn').click();
  } catch (err) {
    showToast((err && err.message) ? err.message : String(err));
  }
});

el('toggleBuiltinBtn').addEventListener('click', () => {
  const panel = el('builtinPanel');
  const btn = el('toggleBuiltinBtn');
  const open = panel.classList.toggle('open');
  btn.classList.toggle('active', open);
});

el('connectFastestBtn').addEventListener('click', () => {
  runAction(async () => {
    showToast('Testing top servers in parallel...');
    connectingAction = true;
    el('serverModal').classList.remove('open');
    renderMain();
    try {
      applyStateSnapshot(await window.sutemiUI.connectFastest(null));
      rebuildStateIndexes();
      const active = getActiveProfile();
      showToast(active ? `Connected fastest: ${active.name} (${active.latency || '—'} ms)` : 'Connected to fastest server');
    } finally {
      connectingAction = false;
    }
  });
});

const smartToggleEl = el('smartFilterToggle');
if (smartToggleEl) {
  smartToggleEl.addEventListener('change', e => {
    const enabled = Boolean(e.target.checked);
    runAction(async () => {
      applyStateSnapshot(await window.sutemiUI.updateLeakGuard({ smartFilter: enabled }));
      showToast(enabled ? 'Fast Filter (Smart ≤ 200ms) enabled' : 'Fast Filter (Smart ≤ 200ms) disabled');
    });
  });
}

el('pingBtn').addEventListener('click', () => {
  const ids = selectedIds.size > 0
    ? Array.from(selectedIds)
    : virtualState.items.map(p => p.id);
  startLatencyScan(ids, '', false, false);
});

el('speedTestBtn').addEventListener('click', () => {
  if (scanState.active || busy) return;
  const ids = selectedIds.size > 0
    ? Array.from(selectedIds).slice(0, 24)
    : virtualState.items.slice(0, 12).map(p => p.id);
  if (!ids.length) {
    showToast('No servers to test');
    return;
  }
  runAction(async () => {
    applyStateSnapshot(await window.sutemiUI.testSpeedIp(null, ids));
  });
});

const accelerateCdnBtnEl = el('accelerateCdnBtn');
if (accelerateCdnBtnEl) {
  accelerateCdnBtnEl.addEventListener('click', () => {
    if (scanState.active || busy) return;
    runAction(async () => {
      showToast('Benchmarking 56 Cloudflare & Fastly Anycast IPs...');
      const report = await window.sutemiUI.optimizeCdnIps();
      applyStateSnapshot(await window.sutemiUI.getState());
      const top = report && Array.isArray(report.bestIps) && report.bestIps[0];
      if (top) {
        showToast(`CDN edge ${top.ip} (${top.rttMs} ms, ${top.mbps} Mbps) applied to ${report.updatedProfiles} node(s)`);
      } else {
        showToast('CDN IP optimization complete');
      }
    });
  });
}

const rollbackCdnBtnEl = el('rollbackCdnBtn');
if (rollbackCdnBtnEl) {
  rollbackCdnBtnEl.addEventListener('click', () => {
    if (scanState.active || busy) return;
    runAction(async () => {
      applyStateSnapshot(await window.sutemiUI.rollbackCdn());
      showToast('Restored original server addresses on CDN profiles');
    });
  });
}

el('cancelPingBtn').addEventListener('click', () => {
  el('cancelPingBtn').disabled = true;
  window.sutemiUI.cancelLatency().catch(() => {});
});

el('searchInput').addEventListener('input', () => {
  if (searchDebounceTimer) clearTimeout(searchDebounceTimer);
  searchDebounceTimer = setTimeout(() => {
    searchDebounceTimer = null;
    renderServerList(true);
  }, 110);
});

el('selectAllBtn').addEventListener('click', () => {
  const items = virtualState.items;
  const allSelected = items.length > 0 && items.every(p => selectedIds.has(p.id));
  if (allSelected) {
    for (const p of items) selectedIds.delete(p.id);
  } else {
    for (const p of items) selectedIds.add(p.id);
  }
  renderBulkBar();
  renderVirtualWindow(true);
});

el('clearSelectBtn').addEventListener('click', () => {
  selectedIds.clear();
  renderBulkBar();
  renderVirtualWindow(true);
});

el('deleteSelectedBtn').addEventListener('click', () => {
  const ids = Array.from(selectedIds);
  if (!ids.length) return;
  runAction(async () => {
    selectedIds.clear();
    applyStateSnapshot(await window.sutemiUI.deleteProfiles(ids));
    showToast(`Deleted ${ids.length} server(s)`);
  });
});

el('refreshBtn').addEventListener('click', () => {
  runAction(async () => {
    applyStateSnapshot(await window.sutemiUI.refreshData());
    showToast('Refreshed');
  });
});

el('serverList').addEventListener('scroll', () => {
  if (virtualState.scrollRaf) return;
  virtualState.scrollRaf = requestAnimationFrame(() => {
    virtualState.scrollRaf = 0;
    renderVirtualWindow(false);
  });
});

window.addEventListener('resize', () => {
  if (resizeRaf) return;
  resizeRaf = requestAnimationFrame(() => {
    resizeRaf = 0;
    if (el('serverModal').classList.contains('open')) renderVirtualWindow(false);
  });
});

window.addEventListener('keydown', e => {
  if (e.key === 'Escape') {
    el('serverModal').classList.remove('open');
    el('settingsModal').classList.remove('open');
    el('doctorModal').classList.remove('open');
  } else if (e.ctrlKey && e.shiftKey && e.key.toLowerCase() === 's') {
    e.preventDefault();
    const profile = getActiveProfile();
    if (profile) startLatencyScan([profile.id], profile.name, false, false);
  }
});

// Live traffic speed & latency polling (1.5s, paused when hidden)
async function pollLiveStats() {
  if (document.hidden || livePolling || !appState) return;
  if (!isConnectedState(appState.status && appState.status.state)) return;
  livePolling = true;
  try {
    const live = await window.sutemiUI.getLiveStats();
    if (live && live.connected) {
      renderRateTo(el('downValue'), live.downBps);
      renderRateTo(el('upValue'), live.upBps);
      if (typeof live.latencyMs === 'number' && live.latencyMs > 0 && !scanState.active) {
        const active = getActiveProfile();
        if (active && Number(active.id) === Number(live.runningId)) {
          active.latency = live.latencyMs;
        }
        const pingEl = el('pingValue');
        const nextPing = String(live.latencyMs);
        if (pingEl && pingEl.dataset.lastPingMs !== nextPing) {
          pingEl.dataset.lastPingMs = nextPing;
          setMetricValue(pingEl, nextPing, 'ms');
        }
      }
    }
  } catch (_) {
  } finally {
    livePolling = false;
  }
}

function syncVisibilityState() {
  document.body.classList.toggle('app-hidden', Boolean(document.hidden));
  if (!document.hidden && appState && isConnectedState(appState.status && appState.status.state)) {
    pollLiveStats();
  }
}

document.addEventListener('visibilitychange', syncVisibilityState);
syncVisibilityState();

setInterval(pollLiveStats, 1500);

// Initial hydration
(async function init() {
  try {
    applyStateSnapshot(await window.sutemiUI.getState());
    renderAll();
  } catch (err) {
    el('engineText').textContent = 'Core error';
    el('notice').textContent = (err && err.message) ? err.message : String(err);
  }
})();