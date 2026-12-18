(function (root, factory) {
  const api = factory();
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  } else {
    root.SutemiLogic = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  const MAX_PING_MS = 2200;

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
    const aiTag = p.aiStatus === 'clean'
      ? 'ai-clean ai'
      : (p.aiStatus === 'warn' ? 'ai-warn ai' : '');
    return [
      p.name,
      p.type,
      p.address,
      p.port,
      p.country,
      p._country,
      p.ipOut,
      p.asn,
      aiTag,
      p.quarantined ? 'ai-blocked quarantined' : '',
      groupName,
    ]
      .filter(v => v !== null && v !== undefined && v !== '')
      .join(' ')
      .normalize('NFKC')
      .toLowerCase();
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

  function computeSortRank(p) {
    const lat = p ? p.latency : null;
    if (lat !== null && lat !== undefined && lat > 0) {
      if (lat <= MAX_PING_MS) return Math.min(lat, 99998);
      return 100000 + Math.min(lat, 99998);
    }
    if (lat !== null && lat !== undefined && lat < 0) return 400000;
    return 300000;
  }

  function formatTrafficParts(bps) {
    const val = Math.max(0, Number(bps) || 0);
    if (val >= 1024 * 1024) {
      return { value: (val / (1024 * 1024)).toFixed(1), unit: 'MB/s' };
    }
    return { value: String(Math.round(val / 1024)), unit: 'KB/s' };
  }

  function formatPingDisplay(lat) {
    if (typeof lat === 'number' && Number.isFinite(lat) && lat > 0) {
      return { text: String(Math.round(lat)), unit: 'ms', isError: false };
    }
    if (typeof lat === 'number' && Number.isFinite(lat) && lat < 0) {
      return { text: 'ERR', unit: '', isError: true };
    }
    return { text: '—', unit: 'ms', isError: false };
  }

  function classifyErrorNotice(rawMessage) {
    const raw = String(rawMessage || '').trim();
    if (!raw) {
      return { cleanMessage: '', needsElevation: false };
    }
    const prefix = 'TUN_REQUIRES_ADMIN:';
    if (raw.startsWith(prefix)) {
      const rest = raw.slice(prefix.length).trim();
      return {
        cleanMessage: rest || 'TUN Mode requires Administrator privileges. Click "Restart as Admin" to elevate.',
        needsElevation: true,
      };
    }
    return { cleanMessage: raw, needsElevation: false };
  }

  function isConnectedState(stateStr) {
    return ['running', 'connected', 'started'].includes(String(stateStr || '').toLowerCase());
  }

  function resolveAiBarAction({ isConnected, activeRunId, lastCheckedId, checkingAi }) {
    if (!isConnected) return 'reset';
    if (checkingAi) return 'keep';
    if (lastCheckedId !== null && activeRunId !== null && Number(activeRunId) !== Number(lastCheckedId)) {
      return 'reset';
    }
    if (lastCheckedId === null && activeRunId !== null) {
      return 'sync_cached';
    }
    return 'keep';
  }

  function upsertCachedAiReport(cacheObj, report, fallbackProfileId = null, maxEntries = 120) {
    const base = (cacheObj && typeof cacheObj === 'object' && !Array.isArray(cacheObj)) ? { ...cacheObj } : {};
    if (!report || typeof report !== 'object' || !Array.isArray(report.services) || report.services.length === 0) {
      return base;
    }
    const targetId = Number(report.testedProfileId || fallbackProfileId || 0);
    if (!Number.isFinite(targetId) || targetId <= 0) {
      return base;
    }
    base[String(targetId)] = {
      ...report,
      testedProfileId: targetId,
      checkedAt: Number(report.checkedAt || Date.now()),
    };

    const keys = Object.keys(base);
    if (keys.length > maxEntries) {
      keys
        .sort((a, b) => Number(base[a]?.checkedAt || 0) - Number(base[b]?.checkedAt || 0))
        .slice(0, keys.length - maxEntries)
        .forEach(k => delete base[k]);
    }
    return base;
  }

  function getCachedAiReport(cacheObj, profile) {
    if (!profile || !profile.aiCheckedAt) return null;
    if (!cacheObj || typeof cacheObj !== 'object') return null;
    const entry = cacheObj[String(profile.id)];
    if (!entry || typeof entry !== 'object' || !Array.isArray(entry.services) || entry.services.length === 0) {
      return null;
    }
    return entry;
  }

  function pruneCachedAiReports(cacheObj, validProfileIds) {
    const base = (cacheObj && typeof cacheObj === 'object' && !Array.isArray(cacheObj)) ? cacheObj : {};
    let validSet;
    if (validProfileIds instanceof Set) {
      validSet = new Set(Array.from(validProfileIds, Number));
    } else if (validProfileIds instanceof Map) {
      validSet = new Set(Array.from(validProfileIds.keys(), Number));
    } else if (Array.isArray(validProfileIds)) {
      validSet = new Set(validProfileIds.map(Number));
    } else {
      validSet = new Set();
    }
    const next = {};
    let changed = false;
    for (const [k, v] of Object.entries(base)) {
      const id = Number(k);
      if (validSet.has(id) && v && typeof v === 'object' && Array.isArray(v.services)) {
        next[k] = v;
      } else {
        changed = true;
      }
    }
    return { next, changed };
  }

  function clampTunMtu(rawMtu, fallback = 1400) {
    const n = Number(rawMtu);
    if (!Number.isFinite(n) || n <= 0) return fallback;
    return Math.max(1280, Math.min(1500, Math.round(n)));
  }

  function resolveKillSwitchDisplay(engine, isConnected) {
    const wfpActive = Boolean(engine && engine.wfpKillswitchActive);
    const emergencyLock = Boolean(engine && engine.wfpEmergencyLock);
    if (emergencyLock && !isConnected) {
      return {
        emergencyLock: true,
        footerTag: ' · WFP LOCKED',
        headline: 'Kill Switch Lock Active',
        subheadline: 'Internet blocked after tunnel failure · Reconnect or disable Kill Switch to restore access',
      };
    }
    return {
      emergencyLock: false,
      footerTag: wfpActive ? ' · WFP' : '',
      headline: null,
      subheadline: null,
    };
  }

  return {
    MAX_PING_MS,
    COUNTRY_RULES,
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
    clampTunMtu,
    resolveKillSwitchDisplay,
  };
});
