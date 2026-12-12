const COUNTRY_RULES = [
  ['DE', /🇩🇪|(?:^|[^A-Za-z])(?:DE|GER)(?=$|[^A-Za-z])/, /german|герман|frankfurt|франкфурт|berlin|munich|falkenstein|nuremberg|dusseldorf|hetzner/i],
  ['NL', /🇳🇱|(?:^|[^A-Za-z])(?:NL|NLD)(?=$|[^A-Za-z])/, /nether|holland|нидерланд|голланд|amster|амстердам|haarlem|rotterdam/i],
  ['PL', /🇵🇱|(?:^|[^A-Za-z])(?:PL|POL)(?=$|[^A-Za-z])/, /poland|польш|warsaw|варшав|gdansk|krakow|wroclaw/i],
  ['FI', /🇫🇮|(?:^|[^A-Za-z])(?:FI|FIN)(?=$|[^A-Za-z])/, /finland|финлянд|helsinki|хельсинки|espoo|tampere/i],
  ['LT', /🇱🇹|(?:^|[^A-Za-z])(?:LT|LTU)(?=$|[^A-Za-z])/, /lithuania|литв|vilnius|вильнюс|kaunas/i],
  ['LV', /🇱🇻|(?:^|[^A-Za-z])(?:LV|LVA)(?=$|[^A-Za-z])/, /latvia|латв|riga|рига/i],
  ['EE', /🇪🇪|(?:^|[^A-Za-z])(?:EE|EST)(?=$|[^A-Za-z])/, /estonia|эстон|tallinn|таллин/i],
  ['SE', /🇸🇪|(?:^|[^A-Za-z])(?:SE|SWE)(?=$|[^A-Za-z])/, /sweden|швец|stockholm|стокгольм|malmo/i],
  ['GB', /🇬🇧|(?:^|[^A-Za-z])(?:GB|UK|GBR)(?=$|[^A-Za-z])/, /united.?kingdom|britain|england|великобрит|британ|англи|london|лондон|manchester/i],
  ['FR', /🇫🇷|(?:^|[^A-Za-z])(?:FR|FRA)(?=$|[^A-Za-z])/, /france|франц|paris|париж|marseille|strasbourg|roubaix|gravelines/i],
  ['CH', /🇨🇭|(?:^|[^A-Za-z])(?:CH|CHE)(?=$|[^A-Za-z])/, /switz|швейцар|zurich|цюрих|geneva|basel/i],
  ['US', /🇺🇸|(?:^|[^A-Za-z])(?:US|USA)(?=$|[^A-Za-z])/, /united.?states|america|сша|америк|new.?york|ashburn|dallas|los.?angeles|miami|seattle|chicago|atlanta|silicon.?valley|virginia|phoenix/i],
  ['CA', /🇨🇦|(?:^|[^A-Za-z])(?:CA|CAN)(?=$|[^A-Za-z])/, /canada|канад|toronto|торонто|montreal|vancouver/i],
  ['CZ', /🇨🇿|(?:^|[^A-Za-z])(?:CZ|CZE)(?=$|[^A-Za-z])/, /czech|чехи|prague|прага|praha/i],
  ['AT', /🇦🇹|(?:^|[\[\(【|•·_\-])(?:AT|AUT)(?:[\]\)】|•·_\-\d]|$)/, /austria|австр|vienna|вена|wien/i],
  ['NO', /🇳🇴|(?:^|[\[\(【|•·_\-])(?:NO|NOR)(?:[\]\)】|•·_\-\d]|$)/, /norway|норвег|oslo|осло/i],
  ['DK', /🇩🇰|(?:^|[^A-Za-z])(?:DK|DNK)(?=$|[^A-Za-z])/, /denmark|дани|copenhagen|копенгаген/i],
  ['BE', /🇧🇪|(?:^|[^A-Za-z])(?:BE|BEL)(?=$|[^A-Za-z])/, /belgium|бельг|brussels|брюссель/i],
  ['IE', /🇮🇪|(?:^|[^A-Za-z])(?:IE|IRL)(?=$|[^A-Za-z])/, /ireland|ирланд|dublin|дублин/i],
  ['ES', /🇪🇸|(?:^|[^A-Za-z])(?:ES|ESP)(?=$|[^A-Za-z])/, /spain|испан|madrid|мадрид|barcelona/i],
  ['IT', /🇮🇹|(?:^|[\[\(【|•·_\-])(?:IT|ITA)(?:[\]\)】|•·_\-\d]|$)/, /italy|итал|milan|милан|rome|рим|turin/i],
  ['PT', /🇵🇹|(?:^|[^A-Za-z])(?:PT|PRT)(?=$|[^A-Za-z])/, /portugal|португал|lisbon|лиссабон/i],
  ['SG', /🇸🇬|(?:^|[^A-Za-z])(?:SG|SGP)(?=$|[^A-Za-z])/, /singapore|сингапур/i],
  ['JP', /🇯🇵|(?:^|[^A-Za-z])(?:JP|JPN)(?=$|[^A-Za-z])/, /japan|япон|tokyo|токио|osaka/i],
  ['KR', /🇰🇷|(?:^|[^A-Za-z])(?:KR|KOR)(?=$|[^A-Za-z])/, /korea|коре|seoul|сеул/i],
  ['AU', /🇦🇺|(?:^|[^A-Za-z])(?:AU|AUS)(?=$|[^A-Za-z])/, /australia|австрал|sydney|сидней|melbourne/i],
  ['UA', /🇺🇦|(?:^|[^A-Za-z])(?:UA|UKR)(?=$|[^A-Za-z])/, /ukraine|украин|kyiv|kiev|киев/i],
  ['TR', /🇹🇷|(?:^|[^A-Za-z])(?:TR|TUR)(?=$|[^A-Za-z])/, /turkey|turkiye|турц|istanbul|стамбул/i],
  ['AE', /🇦🇪|(?:^|[^A-Za-z])(?:AE|UAE)(?=$|[^A-Za-z])/, /dubai|emirates|дуба|оаэ/i],
  ['KZ', /🇰🇿|(?:^|[^A-Za-z])(?:KZ|KAZ)(?=$|[^A-Za-z])/, /kazakh|казахст|almaty|astana/i],
  ['RU', /🇷🇺|(?:^|[\[\(【|•·_\-])(?:RU|RUS)(?:[\]\)】|•·_\-\d]|$)/, /russia|росси|moscow|moskva|москв|petersburg|петербург/i],
];

const ROW_HEIGHT = 58;
const BUFFER_ROWS = 8;
const MAX_PING_MS = 2200;

const el = id => document.getElementById(id);

let appState = null;
let profileById = new Map();
let groupById = new Map();
let groupCounts = new Map();
let selectedIds = new Set();
let lastCheckedId = null;
let lastActionNotice = '';
let selectedProfileId = Number(localStorage.getItem('sutemi_selected_id') || 0) || null;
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

function detectCountry(name, address = '') {
  const raw = String(name || '');
  for (const [code, codeRe] of COUNTRY_RULES) {
    const flag = codeRe.source.split('|')[0];
    if (flag && raw.includes(flag)) return code;
  }
  const cleaned = raw.replace(/https?:\/\/\S+|t\.me\/\S+|@\S+/gi, ' ').trim();
  for (const [code, , wordRe] of COUNTRY_RULES) {
    if (code === 'RU') continue;
    if (wordRe && wordRe.test(cleaned)) return code;
  }
  for (const [code, codeRe] of COUNTRY_RULES) {
    if (code === 'RU') continue;
    if (codeRe.test(cleaned)) return code;
  }
  const host = String(address || '').trim().toLowerCase();
  const tld = host.match(/\.(de|nl|pl|fi|ee|lv|lt|se|fr|ch|cz|at|no|dk|be|ie|es|it|pt|sg|jp|kr|au|ua|tr|ae|kz|ru)$/);
  if (tld) return tld[1].toUpperCase();
  return 'WW';
}

function buildProfileSearchText(p, groupName = '') {
  return [
    p.name,
    p.type,
    p.address,
    p.port,
    p.country,
    p._country,
    p.ipOut,
    p.asn,
    p.aiStatus === 'clean' ? 'ai-clean ai' : '',
    p.quarantined ? 'ai-blocked quarantined' : '',
    groupName,
  ]
    .filter(v => v !== null && v !== undefined && v !== '')
    .join(' ')
    .normalize('NFKC')
    .toLowerCase();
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

function syncNameCountryPrefix(name, newCc) {
  const cc = String(newCc || '').trim().toUpperCase();
  if (!cc || cc === 'WW' || !/^[A-Z]{2}$/.test(cc)) return String(name || '');
  const trimmed = String(name || '').trim();
  if (/^\[[A-Za-z]{2}\]/.test(trimmed)) {
    const rest = trimmed.slice(4).trimStart();
    return rest ? `[${cc}] ${rest}` : `[${cc}]`;
  }
  return trimmed ? `[${cc}] ${trimmed}` : `[${cc}]`;
}

function renderRateTo(node, bps) {
  const val = Number(bps) || 0;
  if (val >= 1024 * 1024) {
    setMetricValue(node, (val / (1024 * 1024)).toFixed(1), 'MB/s');
  } else {
    setMetricValue(node, String(Math.round(val / 1024)), 'KB/s');
  }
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
  const st = String((appState.status && appState.status.state) || '').toLowerCase();
  const isConnected = ['running', 'connected', 'started'].includes(st);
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

function computeSortRank(p) {
  const lat = p.latency;
  if (lat !== null && lat !== undefined && lat > 0) {
    if (lat <= MAX_PING_MS) return Math.min(lat, 99998);
    return 100000 + Math.min(lat, 99998);
  }
  if (lat !== null && lat !== undefined && lat < 0) return 400000;
  return 300000;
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

function renderCardPing(profile) {
  const pingEl = el('pingValue');
  const cardBtn = el('cardPingBtn');
  if (!pingEl) return;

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

  if (lat && lat > 0) {
    setMetricValue(pingEl, String(lat), 'ms');
  } else if (lat !== null && lat !== undefined && lat < 0) {
    pingEl.textContent = 'ERR';
  } else {
    setMetricValue(pingEl, '—', 'ms');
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
  btn.disabled = busy || scanState.active || engine.phase !== 'ready';

  if (isConnected) {
    el('headline').textContent = 'You are protected';
    const failInfo = status.failoverCount > 0 ? ` · ${status.failoverCount} auto-healed` : '';
    el('subheadline').textContent = `Encrypted tunnel active · Leak Guard DoH${failInfo}`;
    el('connectCaption').textContent = 'DISCONNECT';
  } else if (isConnecting) {
    el('headline').textContent = 'Connecting...';
    el('subheadline').textContent = 'Starting encrypted tunnel & arming Proxy Guard';
    el('connectCaption').textContent = 'CONNECTING';
  } else {
    el('headline').textContent = 'Not connected';
    el('subheadline').textContent = 'Select a server and start a secure connection';
    el('connectCaption').textContent = 'CONNECT';
  }

  const profile = getActiveProfile();
  if (profile) {
    selectedProfileId = profile.id;
    localStorage.setItem('sutemi_selected_id', String(profile.id));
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
    localStorage.removeItem('sutemi_selected_id');
    applyCountryBadge(el('serverFlag'), 'WW');
    el('serverTitle').textContent = 'No servers added';
    el('serverMeta').textContent = 'Click to add your subscription or URI';
  }
  renderCardPing(profile);

  const activeRunId = status && status.runningId ? Number(status.runningId) : (profile ? profile.id : null);
  if (!isConnected || (lastAiCheckedProfileId !== null && activeRunId !== lastAiCheckedProfileId)) {
    aiCheckSeq++;
    resetAiBar();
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

  let noticeText = '';
  let showQuickFix = false;
  if (engine.phase === 'error') {
    noticeText = engine.message || 'Core binary missing';
    showQuickFix = true;
  } else if (status && status.tunConflict) {
    noticeText = status.tunConflict;
    showQuickFix = true;
  } else if (status && status.degraded) {
    noticeText = `Core warning: ${status.degraded}`;
    showQuickFix = true;
  } else if (lastActionNotice) {
    noticeText = lastActionNotice;
    showQuickFix = true;
  }

  el('notice').textContent = noticeText;
  const inlineRestart = el('inlineRestartBtn');
  const inlineDoctor = el('inlineDoctorBtn');
  if (inlineRestart) inlineRestart.hidden = !showQuickFix;
  if (inlineDoctor) inlineDoctor.hidden = !showQuickFix;

  // Settings modal sync
  el('proxyEndpointText').textContent = systemProxyActive ? proxyEndpoint : `${proxyEndpoint || '127.0.0.1:0'} (idle)`;
  el('winProxyStateText').textContent = systemProxyActive ? 'ON · GUARDED' : 'OFF · CLEAN';
  el('engineVersionText').textContent = (engine && engine.coreVersion) || (status && status.version) || coreLabel;

  const sbBtn = el('coreSingboxBtn');
  const xrBtn = el('coreXrayBtn');
  if (sbBtn) {
    sbBtn.classList.toggle('active', coreLabel === 'sing-box');
    sbBtn.disabled = busy || scanState.active || !(engine && engine.singboxAvailable);
  }
  if (xrBtn) {
    xrBtn.classList.toggle('active', coreLabel === 'xray');
    xrBtn.disabled = busy || scanState.active || !(engine && engine.xrayAvailable);
    xrBtn.title = (engine && engine.xrayAvailable)
      ? 'Switch core to Xray-core'
      : 'Run setup.ps1 -WithXray to install optional Xray-core';
  }

  const leak = (preferences && preferences.leakGuard) || {};
  const ipv6Toggle = el('leakIpv6Toggle');
  const adsToggle = el('leakAdsToggle');
  if (ipv6Toggle) ipv6Toggle.checked = Boolean(leak.blockIpv6);
  if (adsToggle) adsToggle.checked = Boolean(leak.blockAdsTrackers);

  const strictToggle = el('strictTlsToggle');
  if (strictToggle && preferences && typeof preferences.strictTlsDefault === 'boolean') {
    strictToggle.checked = preferences.strictTlsDefault;
  }
  const fastToggle = el('smartFilterToggle');
  if (fastToggle && preferences && typeof preferences.smartFilterDefault === 'boolean') {
    fastToggle.checked = preferences.smartFilterDefault;
  }

  const footerInfo = el('footerInfo');
  if (footerInfo) {
    const coreUpper = String(coreLabel).toUpperCase();
    footerInfo.textContent = `${coreUpper} CORE · PROXY GUARD`;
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
    if (latencyValue <= 150) pingEl.classList.add('good');
    else if (latencyValue <= 260) pingEl.classList.add('mid');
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
  }
}

function buildRowElement(p, runId, isConnected) {
  const row = document.createElement('div');
  const isActive = isConnected && Number(runId) === p.id;
  row.className = 'profile-row' + (isActive ? ' active-row' : '');
  row.dataset.profileId = String(p.id);

  row.addEventListener('click', e => {
    if (e.shiftKey) {
      const current = profileById.get(Number(row.dataset.profileId));
      if (current) toggleRowSelection(current, !selectedIds.has(current.id), true);
      return;
    }
    const currentId = Number(row.dataset.profileId);
    selectedProfileId = currentId;
    localStorage.setItem('sutemi_selected_id', String(currentId));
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
    localStorage.setItem('sutemi_selected_id', String(current.id));
    renderMain();
    startLatencyScan([current.id], current.name, false);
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
      localStorage.setItem('sutemi_selected_id', String(current.id));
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
  delBtn.textContent = '×';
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
  const flagEl = row.querySelector('.country-badge');
  if (flagEl) applyCountryBadge(flagEl, p._country || detectCountry(p.name, p.address), p._countryVerified);
  const titleWrap = row.querySelector('.profile-title-line');
  if (titleWrap) populateTitleBadges(titleWrap, p);
  const subEl = row.querySelector('.profile-main > span');
  if (subEl) subEl.textContent = rowSubText(p);
  const selBtn = row.querySelector('.profile-select');
  if (selBtn) selBtn.textContent = isActive ? 'Disconnect' : 'Connect';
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
  clearChildren(grid);

  const groups = appState.groups || [];
  const smartSubs = appState.smartSubs || {};
  const lockMutations = scanState.active || busy;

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
  renderBuiltinPanel();
  renderServerList(false);
  renderScanControls();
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
  renderBuiltinPanel();
  renderVirtualWindow(true);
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

async function startLatencyScan(profileIds, singleName = '', pruneSlow = null) {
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
  renderBuiltinPanel();
  renderCardPing(getActiveProfile());
  renderVirtualWindow(true);

  try {
    const nextState = await window.sutemiUI.testLatency(null, ids, pruneSlow);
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

  renderMain();
  renderScanControls();
  if (progress.scanning) {
    updateVisibleScanRows();
  } else {
    scanState.kind = 'latency';
    scanState.targetSet.clear();
    scanState.activeSet.clear();
    showToast(progress.cancelled ? 'Speed & IP scan stopped' : 'Speed & Exit IP scan complete');
    renderVirtualWindow(true);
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

  renderMain();
  renderScanControls();
  renderCardPing(getActiveProfile());

  if (progress.scanning) {
    updateVisibleScanRows();
  } else {
    scanState.orderMap.clear();
    virtualState.items = getFilteredProfiles();
    renderVirtualWindow(true);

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
      renderVirtualWindow(true);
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
  renderServerList(false);
});

el('openServers').addEventListener('keydown', e => {
  if (e.key === 'Enter' || e.key === ' ') {
    e.preventDefault();
    el('serverModal').classList.add('open');
    renderServerList(false);
  }
});

el('cardPingBtn').addEventListener('click', e => {
  e.stopPropagation();
  const profile = getActiveProfile();
  if (profile) startLatencyScan([profile.id], profile.name, false);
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
      Boolean(lastDoctorReport.stuckProxyDetected)
    ));
    el('doctorModal').classList.remove('open');
    showToast('Recommended network fixes applied');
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
    applyStateSnapshot(await window.sutemiUI.setCore('xray'));
    showToast('Active core switched to xray-core');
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

      // Immediately update active profile country badge (#serverFlag) & verified metadata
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
          if (report.aiStatus) target.aiStatus = report.aiStatus;
          if (typeof report.trustScore === 'number') target.aiTrustScore = report.trustScore;
          if (typeof report.quarantined === 'boolean') target.quarantined = report.quarantined;
          if (report.downloadMbps && report.downloadMbps > 0) {
            target.downloadBps = Math.round(report.downloadMbps * 1e6);
          }
          rebuildStateIndexes();
        }
      }

      renderAiReport(report);
      renderMain();
      renderServerList(false);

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
      showToast(enabled ? 'Fast Filter (Smart ≤ 150ms) enabled' : 'Fast Filter (Smart ≤ 150ms) disabled');
    });
  });
}

el('pingBtn').addEventListener('click', () => {
  const ids = selectedIds.size > 0
    ? Array.from(selectedIds)
    : virtualState.items.map(p => p.id);
  startLatencyScan(ids, '', true);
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
    if (profile) startLatencyScan([profile.id], profile.name, false);
  }
});

// Live traffic speed polling (1.5s)
setInterval(async () => {
  if (livePolling || !appState) return;
  const st = String((appState.status && appState.status.state) || '').toLowerCase();
  if (!['running', 'connected', 'started'].includes(st)) return;
  livePolling = true;
  try {
    const live = await window.sutemiUI.getLiveStats();
    if (live && live.connected) {
      renderRateTo(el('downValue'), live.downBps);
      renderRateTo(el('upValue'), live.upBps);
    }
  } catch (_) {
  } finally {
    livePolling = false;
  }
}, 1500);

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