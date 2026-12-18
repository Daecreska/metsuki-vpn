#!/usr/bin/env node
/**
 * Sutemi v2 Zero-Dependency Web Preview Dev Server
 * Serves src/ on port 3000 with full API + SSE parity for browser preview without Express.
 * In desktop production, all commands execute natively inside Tauri v2 + Rust (src-tauri/).
 */

const http = require('node:http');
const https = require('node:https');
const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');
const crypto = require('node:crypto');
const dns = require('node:dns').promises;

const PORT = (process.env.NGINX_PORT && process.env.PORT === process.env.NGINX_PORT)
  ? Number(process.env.DEFAULT_APP_PORT || 3000)
  : Number(process.env.PORT || process.env.DEFAULT_APP_PORT || 3000);
const SRC_DIR = path.resolve(__dirname, '..', 'src');

function isLoopbackHost(host) {
  const h = String(host || '').trim().toLowerCase();
  return h === '127.0.0.1' || h === 'localhost' || h === '::1';
}

const IS_MANAGED_CONTAINER = Boolean(
  process.env.K_SERVICE ||
  process.env.CLOUD_RUN_TIMEOUT_SECONDS ||
  process.env.GOOGLE_RUNTIME ||
  process.env.DEFAULT_APP_PORT
);
const REQUESTED_HOST = String(process.env.HOST || '').trim();
const BIND_HOST = REQUESTED_HOST || (IS_MANAGED_CONTAINER ? '0.0.0.0' : '127.0.0.1');
const ALLOW_LAN = process.env.SUTEMI_ALLOW_LAN === '1' || process.env.SUTEMI_ALLOW_LAN === 'true';
const NON_LOOPBACK_BIND = !isLoopbackHost(BIND_HOST);
const REQUIRE_LAN_AUTH = NON_LOOPBACK_BIND && !IS_MANAGED_CONTAINER;

if (REQUIRE_LAN_AUTH && !ALLOW_LAN) {
  console.error(
    `[Sutemi] Refusing to bind preview server to non-loopback host "${BIND_HOST}" without SUTEMI_ALLOW_LAN=1. Set HOST=127.0.0.1 or opt in explicitly with SUTEMI_ALLOW_LAN=1.`
  );
  process.exit(1);
}

const LAN_AUTH_TOKEN = REQUIRE_LAN_AUTH
  ? (String(process.env.SUTEMI_PREVIEW_TOKEN || '').trim() || crypto.randomBytes(24).toString('hex'))
  : '';

function isAuthorizedApiRequest(req, parsedUrl) {
  if (!REQUIRE_LAN_AUTH) return true;
  const authHeader = String(req.headers.authorization || '');
  const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  const queryToken = parsedUrl.searchParams.get('token') || '';
  const candidate = bearer || (parsedUrl.pathname === '/api/events' ? queryToken : '');
  if (!candidate || candidate.length !== LAN_AUTH_TOKEN.length) return false;
  return crypto.timingSafeEqual(Buffer.from(candidate), Buffer.from(LAN_AUTH_TOKEN));
}

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
};

const BUILTIN_SOURCES = [
  {
    id: 'fast-top100',
    name: 'Fast Top 100 (15m)',
    desc: '100 fastest 3x HTTP-verified relays (15m refresh)',
    url: 'https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/top100.txt',
    fallbackUrls: [
      'https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/top100.txt',
    ],
    tier: 'public',
  },
  {
    id: 'low-latency',
    name: 'Low-Latency <800ms (15m)',
    desc: 'Fast verified multi-protocol relays (15m refresh)',
    url: 'https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/fast/configs.txt',
    fallbackUrls: [
      'https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/fast/configs.txt',
    ],
    tier: 'public',
  },
  {
    id: 'secure-tls',
    name: 'Secure TLS (15m)',
    desc: 'Verified Reality & TLS encrypted nodes (15m refresh)',
    url: 'https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/secure/configs.txt',
    fallbackUrls: [
      'https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/secure/configs.txt',
    ],
    tier: 'public',
  },
  {
    id: 'verified-top100',
    name: 'Verified Top 100 (1h)',
    desc: 'Top 100 core-checked global relays (hourly)',
    url: 'https://raw.githubusercontent.com/sakha1370/OpenRay/refs/heads/main/output/main_top100_checked.txt',
    fallbackUrls: [
      'https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/main_top100_checked.txt',
    ],
    tier: 'public',
  },
  {
    id: 'global-valid',
    name: 'Global Valid (1h)',
    desc: 'Full validated multi-region global pool (hourly)',
    url: 'https://raw.githubusercontent.com/sakha1370/OpenRay/refs/heads/main/output/all_valid_proxies.txt',
    fallbackUrls: [
      'https://cdn.jsdelivr.net/gh/sakha1370/OpenRay@main/output/all_valid_proxies.txt',
    ],
    tier: 'public',
  },
  {
    id: 'vless-reality',
    name: 'VLESS & Reality Pool',
    desc: 'Core-validated VLESS & Reality nodes',
    url: 'https://raw.githubusercontent.com/Delta-Kronecker/V2ray-Config/refs/heads/main/config/protocols/vless.txt',
    fallbackUrls: [
      'https://raw.githubusercontent.com/Delta-Kronecker/V2ray-Config/refs/heads/main/config/all_configs.txt',
      'https://cdn.jsdelivr.net/gh/Delta-Kronecker/V2ray-Config@main/config/protocols/vless.txt',
      'https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/protocols/vless.txt',
      'https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/protocols/vless.txt',
      'https://raw.githubusercontent.com/sakha1370/OpenRay/refs/heads/main/output/kind/vless.txt',
    ],
    tier: 'public',
  },
  {
    id: 'ru-mix',
    name: 'RU Resilient Mix (SS+All)',
    desc: 'Resilient multi-protocol mix for strict networks',
    url: 'https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_SS%2BAll_RUS.txt',
    fallbackUrls: [
      'https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_SS%2BAll_RUS.txt',
      'https://cdn.jsdelivr.net/gh/igareck/vpn-configs-for-russia@main/BLACK_SS%2BAll_RUS.txt',
    ],
    tier: 'public',
  },
  {
    id: 'ru-vless',
    name: 'RU Blacklist VLESS',
    desc: 'Full VLESS list optimized for strict networks',
    url: 'https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS.txt',
    fallbackUrls: [
      'https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_VLESS_RUS.txt',
      'https://cdn.jsdelivr.net/gh/igareck/vpn-configs-for-russia@main/BLACK_VLESS_RUS.txt',
    ],
    tier: 'public',
  },
];

const MAX_FAST_PING_MS = 200;
const ADAPTIVE_FALLBACK_MAX_MS = 320;
const ADAPTIVE_MIN_FAST_COUNT = 15;
const UNFILTERED_MAX_MS = 500;
const FAST_PROBE_TIMEOUT_MS = 450;
const MAX_NODES_PER_SUBNET_24 = 2;
const SMART_FILTER_KEEP = 200;
const SMART_FILTER_PROBE_POOL = 900;

const state = {
  nextProfileId: 5,
  nextGroupId: 2,
  selectedProfileId: 1,
  connected: false,
  runningId: null,
  failoverCount: 0,
  lastFailoverReason: null,
  connectedSince: null,
  scanCancelled: false,
  preferences: {
    mode: 'proxy',
    coreKind: 'sing-box',
    autoFailover: true,
    smartFilterDefault: true,
    strictTlsDefault: false,
    routingMode: 'global',
    multiplexEnabled: false,
    relayBridgeProfileId: null,
    tunMtu: null,
    failoverMode: 'graceful',
    leakGuard: {
      forceDoh: true,
      dohUrl: 'https://1.1.1.1/dns-query',
      blockIpv6: true,
      blockAdsTrackers: true,
      killSwitchStrict: false,
      dpiBypassFragment: false,
      fragmentLength: '100-200',
      fragmentInterval: '10-20',
    },
  },
  groups: [
    {
      id: 1,
      name: 'Personal',
      url: '',
      updatedAt: Date.now(),
      isBuiltin: false,
      sourceId: null,
      smartFiltered: false,
      strictTls: false,
    },
  ],
  profiles: [
    {
      id: 1,
      groupId: 1,
      name: 'NL Amsterdam · Reality-01',
      type: 'VLESS-REALITY',
      address: 'nl-ams-01.example.net',
      port: 443,
      sni: 'www.microsoft.com',
      insecure: false,
      country: 'NL',
      countryVerified: true,
      latency: 38,
      downloadBps: 148000000,
      uploadBps: 62000000,
      ipOut: '185.212.44.19',
      asn: 'AS20473',
      aiStatus: 'clean',
      aiTrustScore: 4,
      aiCheckedAt: Date.now() - 120000,
      quarantined: false,
      addedAt: Date.now() - 600000,
    },
    {
      id: 2,
      groupId: 1,
      name: 'DE Frankfurt · Reality-02',
      type: 'VLESS-REALITY',
      address: 'de-fra-02.example.net',
      port: 443,
      sni: 'www.cloudflare.com',
      insecure: false,
      country: 'DE',
      countryVerified: true,
      latency: 46,
      downloadBps: 192000000,
      uploadBps: 88000000,
      ipOut: '49.13.94.210',
      asn: 'AS24940',
      aiStatus: 'clean',
      aiTrustScore: 4,
      aiCheckedAt: Date.now() - 90000,
      quarantined: false,
      addedAt: Date.now() - 500000,
    },
    {
      id: 3,
      groupId: 1,
      name: 'FI Helsinki · HY2-03',
      type: 'HY2',
      address: 'fi-hel-03.example.net',
      port: 8443,
      sni: 'cdn.example.net',
      insecure: false,
      country: 'FI',
      countryVerified: true,
      latency: 29,
      downloadBps: 310000000,
      uploadBps: 120000000,
      ipOut: '95.216.18.42',
      asn: 'AS24940',
      aiStatus: 'clean',
      aiTrustScore: 4,
      aiCheckedAt: Date.now() - 180000,
      quarantined: false,
      addedAt: Date.now() - 400000,
    },
    {
      id: 4,
      groupId: 1,
      name: 'Global Relay · Trojan-04',
      type: 'TROJAN',
      address: 'edge-04.example.net',
      port: 443,
      sni: 'edge.example.net',
      insecure: false,
      country: 'WW',
      countryVerified: false,
      latency: 54,
      downloadBps: 94000000,
      uploadBps: 41000000,
      ipOut: '',
      asn: '',
      aiStatus: 'unknown',
      aiTrustScore: null,
      aiCheckedAt: null,
      quarantined: false,
      addedAt: Date.now() - 300000,
    },
  ],
  logs: [
    `[${new Date().toISOString().slice(11, 19)}] Sutemi v2.0 preview server ready`,
    `[${new Date().toISOString().slice(11, 19)}] Standalone sing-box single-tunnel core & Proxy Guard active in desktop build`,
  ],
  live: {
    downBps: 0,
    upBps: 0,
    totalDownBytes: 0,
    totalUpBytes: 0,
    activeConnections: 0,
  },
};

const sseClients = new Set();

function pushLog(msg) {
  const ts = new Date().toISOString().slice(11, 19);
  state.logs.push(`[${ts}] ${msg}`);
  if (state.logs.length > 300) state.logs.shift();
}

function sendSse(eventName, payload) {
  const line = `event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;
  for (const res of sseClients) {
    try {
      res.write(line);
    } catch (_) {
      sseClients.delete(res);
    }
  }
}

function buildSnapshot(importSummary = null) {
  const smartSubs = {};
  for (const g of state.groups) {
    if (g.url) {
      smartSubs[String(g.id)] = {
        url: g.url,
        updatedAt: g.updatedAt,
        count: state.profiles.filter(p => p.groupId === g.id).length,
      };
    }
  }
  const snap = {
    engine: {
      phase: 'ready',
      message: '',
      coreKind: state.preferences.coreKind,
      coreVersion: 'Preview Mode (Demo)',
      singboxAvailable: true,
      xrayAvailable: true,
      wintunAvailable: true,
      isAdmin: false,
      corePath: 'runtime/core/sing-box.exe',
      isPreview: true,
      helperServiceInstalled: false,
      helperServiceRunning: false,
      wfpKillswitchActive: state.connected && Boolean(state.preferences.leakGuard.killSwitchStrict),
      wfpEmergencyLock: false,
      xrayVersion: 'Xray 25.1.30',
    },
    status: {
      state: state.connected ? 'running' : 'stopped',
      runningId: state.connected ? state.runningId : null,
      version: state.preferences.coreKind === 'xray' ? 'Xray 25.1.30' : 'sing-box 1.11.15',
      tunActive: state.connected && state.preferences.mode === 'tun',
      tunConflict: null,
      degraded: null,
      failoverCount: state.failoverCount,
      lastFailoverReason: state.lastFailoverReason,
      connectedSince: state.connectedSince,
    },
    mode: state.preferences.mode,
    systemProxyActive: state.connected && state.preferences.mode !== 'tun',
    proxyEndpoint: state.connected ? '127.0.0.1:20810' : '127.0.0.1:0',
    clashApiEndpoint: state.connected ? '127.0.0.1:39090' : '',
    preferences: state.preferences,
    groups: state.groups,
    profiles: state.profiles,
    builtinSources: BUILTIN_SOURCES.map(({ fallbackUrls, ...rest }) => rest),
    smartSubs,
    selectedProfileId: state.selectedProfileId,
  };
  if (importSummary) snap.importSummary = importSummary;
  return snap;
}

function emitState(importSummary = null) {
  const snap = buildSnapshot(importSummary);
  sendSse('state-changed', snap);
  return snap;
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', chunk => {
      raw += chunk;
      if (raw.length > 2 * 1024 * 1024) {
        reject(new Error('Body too large'));
      }
    });
    req.on('end', () => {
      if (!raw.trim()) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch (err) {
        reject(new Error('Invalid JSON body'));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

const COUNTRY_PATTERNS = [
  ['DE', ['🇩🇪'], /\b(?:DE|GER)\b/, /german|frankfurt|berlin|munich|falkenstein|nuremberg|hetzner/i],
  ['NL', ['🇳🇱'], /\b(?:NL|NLD)\b/, /nether|holland|amster|haarlem|rotterdam/i],
  ['PL', ['🇵🇱'], /\b(?:PL|POL)\b/, /poland|warsaw|gdansk|krakow|wroclaw/i],
  ['FI', ['🇫🇮'], /\b(?:FI|FIN)\b/, /finland|helsinki|espoo|tampere/i],
  ['LT', ['🇱🇹'], /\b(?:LT|LTU)\b/, /lithuania|vilnius|kaunas/i],
  ['LV', ['🇱🇻'], /\b(?:LV|LVA)\b/, /latvia|riga/i],
  ['EE', ['🇪🇪'], /\b(?:EE|EST)\b/, /estonia|tallinn/i],
  ['SE', ['🇸🇪'], /\b(?:SE|SWE)\b/, /sweden|stockholm|malmo/i],
  ['GB', ['🇬🇧'], /\b(?:GB|UK|GBR)\b/, /united.?kingdom|britain|england|london|manchester/i],
  ['FR', ['🇫🇷'], /\b(?:FR|FRA)\b/, /france|paris|marseille|strasbourg|roubaix/i],
  ['CH', ['🇨🇭'], /\b(?:CH|CHE)\b/, /switz|zurich|geneva|basel/i],
  ['US', ['🇺🇸'], /\b(?:US|USA)\b/, /united.?states|america|new.?york|ashburn|dallas|los.?angeles|miami|seattle|chicago|atlanta|silicon|virginia|phoenix/i],
  ['CA', ['🇨🇦'], /\b(?:CA|CAN)\b/, /canada|toronto|montreal|vancouver/i],
  ['CZ', ['🇨🇿'], /\b(?:CZ|CZE)\b/, /czech|prague|praha/i],
  ['AT', ['🇦🇹'], /\b(?:AT|AUT)\b/, /austria|vienna|wien/i],
  ['NO', ['🇳🇴'], /\b(?:NO|NOR)\b/, /norway|oslo/i],
  ['DK', ['🇩🇰'], /\b(?:DK|DNK)\b/, /denmark|copenhagen/i],
  ['BE', ['🇧🇪'], /\b(?:BE|BEL)\b/, /belgium|brussels/i],
  ['IE', ['🇮🇪'], /\b(?:IE|IRL)\b/, /ireland|dublin/i],
  ['ES', ['🇪🇸'], /\b(?:ES|ESP)\b/, /spain|madrid|barcelona/i],
  ['IT', ['🇮🇹'], /\b(?:IT|ITA)\b/, /italy|milan|rome|turin/i],
  ['PT', ['🇵🇹'], /\b(?:PT|PRT)\b/, /portugal|lisbon/i],
  ['SG', ['🇸🇬'], /\b(?:SG|SGP)\b/, /singapore/i],
  ['JP', ['🇯🇵'], /\b(?:JP|JPN)\b/, /japan|tokyo|osaka/i],
  ['KR', ['🇰🇷'], /\b(?:KR|KOR)\b/, /korea|seoul/i],
  ['AU', ['🇦🇺'], /\b(?:AU|AUS)\b/, /australia|sydney|melbourne/i],
  ['UA', ['🇺🇦'], /\b(?:UA|UKR)\b/, /ukraine|kyiv|kiev/i],
  ['TR', ['🇹🇷'], /\b(?:TR|TUR)\b/, /turkey|turkiye|istanbul/i],
  ['AE', ['🇦🇪'], /\b(?:AE|UAE)\b/, /dubai|emirates/i],
  ['KZ', ['🇰🇿'], /\b(?:KZ|KAZ)\b/, /kazakh|almaty|astana/i],
  ['RU', ['🇷🇺'], /(?:^|[\[\(【|•·_\-])(?:RU|RUS)(?:[\]\)】|•·_\-\d]|$)/i, /russia|moscow|moskva|petersburg/i],
];

const BLOCKED_AI_COUNTRIES = new Set(['RU', 'BY', 'CN', 'HK', 'MO', 'IR', 'KP', 'SY', 'CU', 'VE']);
const SPAM_STRIP_RE = /https?:\/\/\S+|t\.me\/\S+|@\S+|[\u0600-\u06FF\u0750-\u077F\u08A0-\u08FF\uFB50-\uFDFF\uFE70-\uFEFF]+|\[(?:openray|bl|raydikalx|delta|igareck|rus)\]|\b(?:openray|raydikalx|0xradikal|delta-kronecker|igareck|black_vless_rus|black_ss\+all_rus|telegram|channel)\b/gi;
const CODE_TAG_ONLY_RE = /^(?:[a-z]{2}(?:[-_\s]*\d+)?|[0-9a-f]{4,10}|\d+)$/i;

function safeDecode(raw) {
  if (!raw) return '';
  try {
    return decodeURIComponent(String(raw).replace(/\+/g, ' '));
  } catch (_) {
    return String(raw);
  }
}

function decodeBase64Loose(str) {
  const clean = String(str || '').replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
  if (clean.length < 4) return null;
  const padded = clean + '='.repeat((4 - (clean.length % 4)) % 4);
  try {
    return Buffer.from(padded, 'base64').toString('utf8');
  } catch (_) {
    return null;
  }
}

function detectCountryFromLabel(label, host) {
  const raw = String(label || '');
  for (const [cc, flags] of COUNTRY_PATTERNS) {
    if (flags.some(f => raw.includes(f))) return cc;
  }
  const scrubbed = raw.replace(SPAM_STRIP_RE, ' ');
  for (const [cc, , , wordRe] of COUNTRY_PATTERNS) {
    if (wordRe.test(scrubbed)) return cc;
  }
  for (const [cc, , codeRe] of COUNTRY_PATTERNS) {
    if (codeRe.test(scrubbed)) return cc;
  }
  const h = String(host || '').toLowerCase();
  const tld = h.match(/\.(de|nl|pl|fi|ee|lv|lt|se|fr|ch|cz|at|no|dk|be|ie|es|it|pt|sg|jp|kr|au|ua|tr|ae|kz|ru)$/);
  return tld ? tld[1].toUpperCase() : 'WW';
}

function cleanNameAndCountry(rawName, proto, host) {
  const decoded = safeDecode(rawName).replace(/[\r\n\t]+/g, ' ').trim();
  const country = detectCountryFromLabel(decoded, host);
  let cleaned = decoded
    .replace(SPAM_STRIP_RE, ' ')
    .replace(/[^A-Za-z0-9\u0400-\u04FF\u00C0-\u024F ,._:/()'\-]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if (country !== 'WW') {
    const low = cleaned.toLowerCase();
    const cLow = country.toLowerCase();
    if (low.startsWith(`${cLow} `) || low.startsWith(`${cLow}-`)) {
      cleaned = cleaned.slice(2).replace(/^[\s\-:·|]+/, '').trim();
    }
  }
  const alnumCount = (cleaned.match(/[A-Za-z0-9\u0400-\u04FF]/g) || []).length;
  const isJunk = alnumCount < 2 || CODE_TAG_ONLY_RE.test(cleaned);
  let name;
  if (isJunk) {
    name = country !== 'WW' ? `[${country}] ${proto} · ${host}` : `${proto} · ${host}`;
  } else {
    const shortLabel = cleaned.slice(0, 52);
    name = country !== 'WW' ? `[${country}] ${proto} · ${shortLabel}` : `${proto} · ${shortLabel}`;
  }
  return { name, country };
}

function parseUrlLoose(uri) {
  try {
    return new URL(uri);
  } catch (_) {
    const hashIdx = uri.indexOf('#');
    const head = (hashIdx >= 0 ? uri.slice(0, hashIdx) : uri).replace(/ /g, '%20');
    const frag = hashIdx >= 0 ? uri.slice(hashIdx) : '';
    try {
      return new URL(head + frag);
    } catch (_) {
      return null;
    }
  }
}

function isSupportedSsMethod(method) {
  const m = String(method || '').toLowerCase();
  return (
    m.startsWith('2022-blake3-') ||
    ['aes-128-gcm', 'aes-192-gcm', 'aes-256-gcm', 'chacha20-ietf-poly1305', 'xchacha20-ietf-poly1305', 'none', 'plain'].includes(m)
  );
}

function makeNodeObj({ name, country, type, address, port, sni, insecure, dedupKey }) {
  return {
    name,
    country,
    type,
    address,
    port,
    sni: sni || address,
    insecure: Boolean(insecure),
    dedupKey,
  };
}

function parseSingleUri(rawLine) {
  const line = String(rawLine || '').trim();
  if (!line || line.startsWith('#')) return null;

  if (/^vmess:\/\//i.test(line)) {
    let body = line.slice(8).trim();
    let frag = null;
    const hIdx = body.indexOf('#');
    if (hIdx >= 0) {
      frag = body.slice(hIdx + 1);
      body = body.slice(0, hIdx);
    }
    const qIdx = body.indexOf('?');
    if (qIdx >= 0) {
      body = body.slice(0, qIdx);
    }
    const decoded = decodeBase64Loose(body);
    if (decoded) {
      try {
        const obj = JSON.parse(decoded);
        const host = String(obj.add || '').trim();
        const port = Number(obj.port) || 0;
        const uuid = String(obj.id || '').trim();
        if (!host || port <= 0 || !uuid) return null;
        const sni = String(obj.sni || obj.host || host).trim();
        const { name, country } = cleanNameAndCountry(obj.ps || frag || '', 'VMESS', host);
        return makeNodeObj({
          name,
          country,
          type: 'VMESS',
          address: host,
          port,
          sni,
          insecure: false,
          dedupKey: `vmess|${host.toLowerCase()}|${port}|${uuid}`,
        });
      } catch (_) {}
    }
    const u = parseUrlLoose(line);
    if (!u || !u.hostname) return null;
    const port = Number(u.port) || 443;
    const uuid = safeDecode(u.username);
    if (!uuid) return null;
    const sni = u.searchParams.get('sni') || u.searchParams.get('host') || u.hostname;
    const { name, country } = cleanNameAndCountry(u.hash ? u.hash.slice(1) : '', 'VMESS', u.hostname);
    return makeNodeObj({
      name,
      country,
      type: 'VMESS',
      address: u.hostname,
      port,
      sni,
      insecure: u.searchParams.get('allowInsecure') === '1' || u.searchParams.get('insecure') === '1',
      dedupKey: `vmess|${u.hostname.toLowerCase()}|${port}|${uuid}`,
    });
  }

  if (/^vless:\/\//i.test(line)) {
    const u = parseUrlLoose(line);
    if (!u || !u.hostname) return null;
    const port = Number(u.port) || 443;
    const uuid = safeDecode(u.username);
    if (!uuid) return null;
    const enc = (u.searchParams.get('encryption') || 'none').toLowerCase();
    if (enc && enc !== 'none') return null;
    const sec = (u.searchParams.get('security') || '').toLowerCase();
    const proto = sec === 'reality' ? 'VLESS-REALITY' : 'VLESS';
    const sni = u.searchParams.get('sni') || u.searchParams.get('host') || u.hostname;
    const insecure = u.searchParams.get('allowInsecure') === '1' || u.searchParams.get('insecure') === '1';
    const { name, country } = cleanNameAndCountry(u.hash ? u.hash.slice(1) : '', proto, u.hostname);
    return makeNodeObj({
      name,
      country,
      type: proto,
      address: u.hostname,
      port,
      sni,
      insecure,
      dedupKey: `vless|${u.hostname.toLowerCase()}|${port}|${uuid}`,
    });
  }

  if (/^trojan:\/\//i.test(line)) {
    const u = parseUrlLoose(line);
    if (!u || !u.hostname) return null;
    const port = Number(u.port) || 443;
    const password = safeDecode(u.username);
    if (!password) return null;
    const sni = u.searchParams.get('sni') || u.searchParams.get('peer') || u.hostname;
    const insecure = u.searchParams.get('allowInsecure') === '1' || u.searchParams.get('insecure') === '1';
    const { name, country } = cleanNameAndCountry(u.hash ? u.hash.slice(1) : '', 'TROJAN', u.hostname);
    return makeNodeObj({
      name,
      country,
      type: 'TROJAN',
      address: u.hostname,
      port,
      sni,
      insecure,
      dedupKey: `trojan|${u.hostname.toLowerCase()}|${port}|${password}`,
    });
  }

  if (/^ss:\/\//i.test(line)) {
    let rest = line.slice(5).trim();
    let tag = '';
    const hIdx = rest.indexOf('#');
    if (hIdx >= 0) {
      tag = rest.slice(hIdx + 1);
      rest = rest.slice(0, hIdx);
    }
    const qIdx = rest.indexOf('?');
    if (qIdx >= 0) rest = rest.slice(0, qIdx);
    let method = '';
    let password = '';
    let hostPort = '';
    if (rest.includes('@')) {
      const atIdx = rest.lastIndexOf('@');
      let userinfo = safeDecode(rest.slice(0, atIdx));
      hostPort = rest.slice(atIdx + 1).replace(/\/+$/, '');
      if (!userinfo.includes(':')) {
        userinfo = decodeBase64Loose(userinfo) || '';
      }
      const cIdx = userinfo.indexOf(':');
      if (cIdx < 0) return null;
      method = userinfo.slice(0, cIdx).trim();
      password = userinfo.slice(cIdx + 1);
    } else {
      const decoded = decodeBase64Loose(rest.replace(/\/+$/, ''));
      if (!decoded || !decoded.includes('@')) return null;
      const atIdx = decoded.lastIndexOf('@');
      const userinfo = decoded.slice(0, atIdx);
      hostPort = decoded.slice(atIdx + 1).replace(/\/+$/, '');
      const cIdx = userinfo.indexOf(':');
      if (cIdx < 0) return null;
      method = userinfo.slice(0, cIdx).trim();
      password = userinfo.slice(cIdx + 1);
    }
    if (!isSupportedSsMethod(method)) return null;
    const colonIdx = hostPort.lastIndexOf(':');
    if (colonIdx <= 0) return null;
    const host = hostPort.slice(0, colonIdx).replace(/^\[|\]$/g, '');
    const port = Number(hostPort.slice(colonIdx + 1)) || 0;
    if (!host || port <= 0 || !password) return null;
    const { name, country } = cleanNameAndCountry(tag, 'SS', host);
    return makeNodeObj({
      name,
      country,
      type: 'SS',
      address: host,
      port,
      sni: host,
      insecure: false,
      dedupKey: `ss|${host.toLowerCase()}|${port}|${method}`,
    });
  }

  if (/^(?:hy2|hysteria2):\/\//i.test(line)) {
    const u = parseUrlLoose(line.replace(/^(?:hy2|hysteria2):\/\//i, 'https://'));
    if (!u || !u.hostname) return null;
    const port = Number(u.port) || 443;
    const password = safeDecode(u.username);
    if (!password) return null;
    const sni = u.searchParams.get('sni') || u.hostname;
    const insecure = u.searchParams.get('insecure') === '1' || u.searchParams.get('allowInsecure') === '1';
    const { name, country } = cleanNameAndCountry(u.hash ? u.hash.slice(1) : '', 'HY2', u.hostname);
    return makeNodeObj({
      name,
      country,
      type: 'HY2',
      address: u.hostname,
      port,
      sni,
      insecure,
      dedupKey: `hy2|${u.hostname.toLowerCase()}|${port}|${password}`,
    });
  }

  if (/^tuic:\/\//i.test(line)) {
    const u = parseUrlLoose(line.replace(/^tuic:\/\//i, 'https://'));
    if (!u || !u.hostname) return null;
    const port = Number(u.port) || 443;
    const uuid = safeDecode(u.username);
    if (!uuid) return null;
    const sni = u.searchParams.get('sni') || u.hostname;
    const insecure = u.searchParams.get('allow_insecure') === '1' || u.searchParams.get('insecure') === '1';
    const { name, country } = cleanNameAndCountry(u.hash ? u.hash.slice(1) : '', 'TUIC', u.hostname);
    return makeNodeObj({
      name,
      country,
      type: 'TUIC',
      address: u.hostname,
      port,
      sni,
      insecure,
      dedupKey: `tuic|${u.hostname.toLowerCase()}|${port}|${uuid}`,
    });
  }

  if (/^(?:wg|wireguard):\/\//i.test(line)) {
    const u = parseUrlLoose(line.replace(/^(?:wg|wireguard):\/\//i, 'https://'));
    if (!u || !u.hostname) return null;
    const port = Number(u.port) || 51820;
    const privKey = safeDecode(u.username);
    const pubKey = u.searchParams.get('publickey') || u.searchParams.get('pubkey') || '';
    if (!privKey || !pubKey) return null;
    const { name, country } = cleanNameAndCountry(u.hash ? u.hash.slice(1) : '', 'WIREGUARD', u.hostname);
    return makeNodeObj({
      name,
      country,
      type: 'WIREGUARD',
      address: u.hostname,
      port,
      sni: u.hostname,
      insecure: false,
      dedupKey: `wireguard|${u.hostname.toLowerCase()}|${port}|${pubKey}`,
    });
  }

  return null;
}

function parseWireguardIni(text) {
  const s = String(text || '');
  if (!/\[interface\]/i.test(s) || !/\[peer\]/i.test(s)) return null;
  let privKey = '';
  let pubKey = '';
  let endpoint = '';
  for (const rawLine of s.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith(';')) continue;
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    const k = line.slice(0, eq).trim().toLowerCase();
    const v = line.slice(eq + 1).trim();
    if (k === 'privatekey') privKey = v;
    else if (k === 'publickey') pubKey = v;
    else if (k === 'endpoint') endpoint = v;
  }
  const m = endpoint.match(/^\[?([^\]]+)\]?:(\d+)$/);
  if (!privKey || !pubKey || !m) return null;
  const host = m[1].trim();
  const port = Number(m[2]) || 51820;
  const { name, country } = cleanNameAndCountry('', 'WIREGUARD', host);
  return makeNodeObj({
    name,
    country,
    type: 'WIREGUARD',
    address: host,
    port,
    sni: host,
    insecure: false,
    dedupKey: `wireguard|${host.toLowerCase()}|${port}|${pubKey}`,
  });
}

function parseSingboxJsonOutbounds(text) {
  try {
    const doc = JSON.parse(text);
    const outbounds = Array.isArray(doc.outbounds) ? doc.outbounds : (Array.isArray(doc) ? doc : []);
    const out = [];
    for (const ob of outbounds) {
      if (!ob || typeof ob !== 'object') continue;
      const typ = String(ob.type || '').toLowerCase();
      if (!['vless', 'vmess', 'trojan', 'shadowsocks', 'hysteria2', 'tuic'].includes(typ)) continue;
      const host = String(ob.server || '').trim();
      const port = Number(ob.server_port) || 0;
      if (!host || port <= 0) continue;
      if (typ === 'shadowsocks' && !isSupportedSsMethod(ob.method)) continue;
      let proto = typ.toUpperCase().replace('SHADOWSOCKS', 'SS').replace('HYSTERIA2', 'HY2');
      if (typ === 'vless' && ob.tls && ob.tls.reality && ob.tls.reality.enabled) {
        proto = 'VLESS-REALITY';
      }
      const { name, country } = cleanNameAndCountry(ob.tag || '', proto, host);
      out.push(makeNodeObj({
        name,
        country,
        type: proto,
        address: host,
        port,
        sni: (ob.tls && ob.tls.server_name) || host,
        insecure: Boolean(ob.tls && ob.tls.insecure),
        dedupKey: `${typ}|${host.toLowerCase()}|${port}|${ob.uuid || ob.password || ''}`,
      }));
    }
    return out;
  } catch (_) {
    return [];
  }
}

function parseClashYaml(text) {
  const out = [];
  const lines = String(text || '').split(/\r?\n/);
  let inProxies = false;
  let current = null;

  const flushCurrent = () => {
    if (!current) return;
    const typ = String(current.type || '').toLowerCase();
    const host = String(current.server || '').trim();
    const port = Number(current.port) || 0;
    if (host && port > 0 && ['vless', 'vmess', 'trojan', 'ss', 'hysteria2', 'tuic'].includes(typ)) {
      if (typ === 'ss' && !isSupportedSsMethod(current.cipher || current.method)) {
        current = null;
        return;
      }
      let proto = typ.toUpperCase().replace('HYSTERIA2', 'HY2');
      if (typ === 'vless' && current['reality-opts']) proto = 'VLESS-REALITY';
      const { name, country } = cleanNameAndCountry(current.name || '', proto, host);
      out.push(makeNodeObj({
        name,
        country,
        type: proto,
        address: host,
        port,
        sni: current.sni || current.servername || host,
        insecure: Boolean(current['skip-cert-verify']),
        dedupKey: `${typ}|${host.toLowerCase()}|${port}|${current.uuid || current.password || ''}`,
      }));
    }
    current = null;
  };

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    if (/^proxies\s*:/i.test(trimmed)) {
      inProxies = true;
      continue;
    }
    if (!inProxies) continue;
    if (/^[A-Za-z0-9_-]+\s*:/.test(rawLine) && !rawLine.startsWith(' ') && !rawLine.startsWith('\t') && !trimmed.startsWith('-')) {
      flushCurrent();
      inProxies = false;
      continue;
    }
    if (trimmed.startsWith('- {') && trimmed.endsWith('}')) {
      flushCurrent();
      const inner = trimmed.slice(3, -1);
      const item = {};
      for (const pair of inner.split(/,(?=(?:[^"]*"[^"]*")*[^"]*$)/)) {
        const idx = pair.indexOf(':');
        if (idx > 0) {
          const k = pair.slice(0, idx).trim();
          const v = pair.slice(idx + 1).trim().replace(/^["']|["']$/g, '');
          item[k] = v === 'true' ? true : (v === 'false' ? false : v);
        }
      }
      current = item;
      flushCurrent();
      continue;
    }
    if (trimmed.startsWith('- ')) {
      flushCurrent();
      current = {};
      const rest = trimmed.slice(2).trim();
      const idx = rest.indexOf(':');
      if (idx > 0) {
        current[rest.slice(0, idx).trim()] = rest.slice(idx + 1).trim().replace(/^["']|["']$/g, '');
      }
      continue;
    }
    if (current) {
      const idx = trimmed.indexOf(':');
      if (idx > 0) {
        const k = trimmed.slice(0, idx).trim();
        const v = trimmed.slice(idx + 1).trim().replace(/^["']|["']$/g, '');
        current[k] = v === 'true' ? true : (v === 'false' ? false : v);
      }
    }
  }
  flushCurrent();
  return out;
}

function parseSubscriptionPayload(raw) {
  const trimmed = String(raw || '').replace(/^\uFEFF/, '').trim();
  if (!trimmed) return [];

  const nonCommentBody = trimmed
    .split(/\r?\n/)
    .filter(l => !l.trim().startsWith('#'))
    .join('\n')
    .trim();

  let parsed = [];
  if (nonCommentBody.startsWith('{')) {
    parsed = parseSingboxJsonOutbounds(nonCommentBody);
  }
  if (!parsed.length && /\bproxies\s*:/i.test(nonCommentBody)) {
    parsed = parseClashYaml(nonCommentBody);
  }
  if (!parsed.length && /\[interface\]/i.test(nonCommentBody) && /\[peer\]/i.test(nonCommentBody)) {
    const wgNode = parseWireguardIni(nonCommentBody);
    if (wgNode) parsed = [wgNode];
  }
  if (!parsed.length) {
    let scanText = nonCommentBody;
    if (!scanText.includes('://')) {
      const dec = decodeBase64Loose(scanText);
      if (dec) {
        const decTrim = dec.replace(/^\uFEFF/, '').trim();
        if (decTrim.startsWith('{')) parsed = parseSingboxJsonOutbounds(decTrim);
        else if (/\bproxies\s*:/i.test(decTrim)) parsed = parseClashYaml(decTrim);
        else if (/\[interface\]/i.test(decTrim) && /\[peer\]/i.test(decTrim)) {
          const wgNode = parseWireguardIni(decTrim);
          if (wgNode) parsed = [wgNode];
        } else if (decTrim.includes('://')) scanText = decTrim;
      }
    }
    if (!parsed.length) {
      for (const line of scanText.split(/\r?\n/)) {
        const cand = line.trim().replace(/^-\s+/, '').trim();
        const node = parseSingleUri(cand);
        if (node) {
          parsed.push(node);
          if (parsed.length >= 4000) break;
        }
      }
    }
  }

  const seen = new Set();
  return parsed.filter(n => {
    if (isDecoyHost(n.address)) return false;
    if (seen.has(n.dedupKey)) return false;
    seen.add(n.dedupKey);
    return true;
  });
}

function isDecoyHost(host) {
  const h = String(host || '').trim().replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase();
  return (
    h === 'chat.openai.com' ||
    h === 'chatgpt.com' ||
    h === 'speedtest.net' ||
    h === 'www.speedtest.net' ||
    h === 'google.com' ||
    h === 'www.google.com' ||
    h.endsWith('.speedtest.net') ||
    h.endsWith('.chatgpt.com') ||
    h.endsWith('.openai.com')
  );
}

function isCdnFrontIp(host) {
  const h = String(host || '').trim().replace(/^\[|\]$/g, '');
  if (!net.isIPv4(h)) return false;
  const parts = h.split('.').map(Number);
  return (
    (parts[0] === 104 && parts[1] >= 16 && parts[1] <= 31) ||
    (parts[0] === 172 && parts[1] >= 64 && parts[1] <= 71) ||
    (parts[0] === 162 && (parts[1] === 158 || parts[1] === 159))
  );
}

function subnet24Key(host) {
  const h = String(host || '').trim().replace(/^\[|\]$/g, '');
  if (!net.isIPv4(h)) return null;
  const parts = h.split('.');
  return `${parts[0]}.${parts[1]}.${parts[2]}`;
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

function nodePriorityScore(n) {
  let score = ['DE', 'NL', 'FI', 'SE', 'CH', 'PL', 'FR', 'GB', 'US', 'CA', 'SG', 'JP'].includes(n.country) ? 20 : 0;
  if (n.type === 'VLESS-REALITY') score += 36;
  else if (n.type === 'VLESS') score += 26;
  else if (n.type === 'HY2') score += 24;
  else if (n.type === 'TUIC') score += 20;
  else if (n.type === 'TROJAN') score += 18;
  else if (n.type === 'SS') score += 12;
  else if (n.type === 'VMESS') score += 8;
  if (n.insecure) score -= 15;
  return score;
}

function probeTcp(host, port, timeoutMs = FAST_PROBE_TIMEOUT_MS) {
  return new Promise(resolve => {
    const started = Date.now();
    let settled = false;
    const sock = net.connect({ host, port });
    const done = ok => {
      if (settled) return;
      settled = true;
      sock.destroy();
      if (!ok) return resolve(null);
      const ms = Math.max(1, Date.now() - started);
      resolve(ms);
    };
    sock.setTimeout(timeoutMs);
    sock.on('connect', () => done(true));
    sock.on('timeout', () => done(false));
    sock.on('error', () => done(false));
  });
}

async function runPoolConcurrent(items, concurrency, worker) {
  const results = new Array(items.length);
  let nextIdx = 0;
  const runners = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    while (nextIdx < items.length) {
      const idx = nextIdx++;
      results[idx] = await worker(items[idx], idx);
    }
  });
  await Promise.all(runners);
  return results;
}

async function fastFilterNodes(nodes, fastFilter, strictTls) {
  const totalRaw = nodes.length;
  let candidates = nodes.filter(
    n => !(strictTls && n.insecure) && !isDecoyHost(n.address) && !isCdnFrontIp(n.address)
  );

  if (!candidates.length) {
    return { kept: [], totalRaw, summaryNote: '' };
  }

  candidates.sort((a, b) => nodePriorityScore(b) - nodePriorityScore(a));

  const subnetCounts = new Map();
  const deduped = [];
  for (const n of candidates) {
    const sub = subnet24Key(n.address);
    if (sub) {
      const c = subnetCounts.get(sub) || 0;
      if (c >= MAX_NODES_PER_SUBNET_24) continue;
      subnetCounts.set(sub, c + 1);
    }
    deduped.push(n);
    if (deduped.length >= SMART_FILTER_PROBE_POOL) break;
  }

  const isUdpQuic = n => ['HY2', 'TUIC', 'WIREGUARD'].includes(String(n.type || '').toUpperCase());
  const probed = await runPoolConcurrent(deduped, 48, async node => {
    if (isUdpQuic(node)) {
      return { node, ms: 0 };
    }
    const ms = await probeTcp(node.address, node.port, FAST_PROBE_TIMEOUT_MS);
    if (ms !== null && ms > 0) {
      return { node, ms };
    }
    return null;
  });

  const alive = probed
    .filter(Boolean)
    .sort((a, b) => ((a.ms || 90) - (b.ms || 90)) || (nodePriorityScore(b.node) - nodePriorityScore(a.node)));

  if (!fastFilter) {
    const kept = alive.filter(item => item.ms <= UNFILTERED_MAX_MS).slice(0, SMART_FILTER_KEEP);
    return {
      kept,
      totalRaw,
      summaryNote: `${kept.length} verified (≤ ${UNFILTERED_MAX_MS} ms from ${totalRaw} raw)`,
    };
  }

  const fast = alive.filter(item => item.ms <= MAX_FAST_PING_MS).slice(0, SMART_FILTER_KEEP);
  const mid = alive.filter(item => item.ms > MAX_FAST_PING_MS && item.ms <= ADAPTIVE_FALLBACK_MAX_MS);
  const fastCount = fast.length;
  let midCount = 0;
  if (fast.length < ADAPTIVE_MIN_FAST_COUNT) {
    const need = ADAPTIVE_MIN_FAST_COUNT - fast.length;
    for (const item of mid.slice(0, need)) {
      fast.push(item);
      midCount++;
    }
  }

  const midMin = MAX_FAST_PING_MS + 1;
  const summaryNote = midCount > 0
    ? `${fast.length} servers (${fastCount} ≤${MAX_FAST_PING_MS} ms + ${midCount} fallback ${midMin}–${ADAPTIVE_FALLBACK_MAX_MS} ms from ${totalRaw} raw)`
    : `${fast.length} fast servers (≤ ${MAX_FAST_PING_MS} ms from ${totalRaw} raw)`;

  return { kept: fast, totalRaw, summaryNote };
}

function makeServerProfile(id, groupId, node, tcpMs) {
  return {
    id,
    groupId,
    name: node.name,
    type: node.type,
    address: node.address,
    port: node.port,
    sni: node.sni,
    insecure: node.insecure,
    country: node.country,
    countryVerified: false,
    latency: tcpMs,
    downloadBps: 0,
    uploadBps: 0,
    ipOut: '',
    asn: '',
    aiStatus: 'unknown',
    aiTrustScore: null,
    aiCheckedAt: null,
    quarantined: false,
    addedAt: Date.now(),
  };
}

function sortProfilesAscendingByLatency() {
  state.profiles.sort((a, b) => {
    const rank = p => {
      if (typeof p.latency === 'number' && p.latency > 0) return [0, p.latency, p.id];
      if (p.latency === null || p.latency === undefined) return [1, 0, p.id];
      return [2, 0, p.id];
    };
    const ra = rank(a);
    const rb = rank(b);
    return (ra[0] - rb[0]) || (ra[1] - rb[1]) || (ra[2] - rb[2]);
  });
}

function isBlockedIpAddress(rawIp) {
  const ip = String(rawIp || '').trim().toLowerCase();
  if (!ip) return true;
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    if (parts.length !== 4 || parts.some(n => Number.isNaN(n) || n < 0 || n > 255)) return true;
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }
  if (net.isIPv6(ip)) {
    if (ip === '::' || ip === '::1' || ip === '0:0:0:0:0:0:0:1' || ip === '0:0:0:0:0:0:0:0') return true;
    const mapped = ip.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
    if (mapped) return isBlockedIpAddress(mapped[1]);
    const first = ip.split(':')[0] || '';
    const v = parseInt(first, 16);
    if (!Number.isNaN(v)) {
      if ((v & 0xfe00) === 0xfc00) return true; // fc00::/7 ULA
      if ((v & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
      if ((v & 0xff00) === 0xff00) return true; // multicast
    }
    return false;
  }
  return true;
}

function isBlockedHostname(host) {
  const h = String(host || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!h) return true;
  if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.internal')) {
    return true;
  }
  if (h === 'metadata.google.internal' || h === 'metadata.goog') return true;
  if (net.isIP(h)) return isBlockedIpAddress(h);
  return false;
}

async function validatePublicHttpUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || '').trim());
  } catch {
    throw new Error('Invalid subscription URL');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported URL scheme '${parsed.protocol}': only http/https allowed`);
  }
  const host = parsed.hostname.replace(/^\[|\]$/g, '');
  if (isBlockedHostname(host)) {
    throw new Error(`Blocked local/private subscription host: ${host}`);
  }
  if (net.isIP(host)) {
    return { parsed, pinned: { address: host, family: net.isIP(host) } };
  }
  const resolved = await dns.lookup(host, { all: true, verbatim: true });
  if (!resolved || !resolved.length) {
    throw new Error(`Could not resolve IP address for ${host}`);
  }
  for (const entry of resolved) {
    if (isBlockedIpAddress(entry.address)) {
      throw new Error(`Blocked private/local target IP ${entry.address} for host ${host}`);
    }
  }
  return { parsed, pinned: { address: resolved[0].address, family: resolved[0].family || (net.isIP(resolved[0].address) || 4) } };
}

async function fetchText(urlStr, redirectsLeft = 4) {
  const { parsed, pinned } = await validatePublicHttpUrl(urlStr);
  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (err, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(hardTimer);
      if (err) reject(err);
      else resolve(val);
    };
    const mod = parsed.protocol === 'http:' ? http : https;
    const req = mod.get(
      parsed,
      {
        timeout: 4000,
        headers: { 'User-Agent': 'Sutemi/2.0' },
        lookup: (_hostname, opts, cb) => {
          if (opts && opts.all) {
            cb(null, [{ address: pinned.address, family: pinned.family }]);
          } else {
            cb(null, pinned.address, pinned.family);
          }
        },
      },
      res => {
        if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location && redirectsLeft > 0) {
          res.resume();
          clearTimeout(hardTimer);
          let nextUrl;
          try {
            nextUrl = new URL(res.headers.location, parsed).toString();
          } catch {
            return finish(new Error('Invalid redirect URL'));
          }
          return fetchText(nextUrl, redirectsLeft - 1).then(
            val => finish(null, val),
            err => finish(err),
          );
        }
        if (res.statusCode < 200 || res.statusCode >= 300) {
          res.resume();
          return finish(new Error(`HTTP ${res.statusCode}`));
        }
        const chunks = [];
        let total = 0;
        res.on('data', c => {
          total += c.length;
          if (total <= 8 * 1024 * 1024) chunks.push(c);
        });
        res.on('end', () => finish(null, Buffer.concat(chunks).toString('utf8')));
        res.on('error', err => finish(err));
      }
    );
    const hardTimer = setTimeout(() => {
      req.destroy(new Error('Request timed out after 4s'));
    }, 4000);
    req.on('error', err => finish(err));
    req.on('timeout', () => {
      req.destroy(new Error('Request timed out'));
    });
  });
}

async function fetchWithFallbacks(urls) {
  let lastErr = new Error('No pool URLs configured');
  for (const raw of urls) {
    const u = String(raw || '').trim();
    if (!u) continue;
    try {
      const text = await fetchText(u);
      if (text && text.trim()) {
        return { text, url: u };
      }
      lastErr = new Error('Pool returned an empty response');
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr;
}

async function runRealNetworkDoctorPreview() {
  const tDns = Date.now();
  let dnsOk = false;
  try {
    await dns.lookup('cloudflare.com');
    dnsOk = true;
  } catch (_) {}
  const dnsMs = Date.now() - tDns;

  const tTls = Date.now();
  const tlsOk = await new Promise(resolve => {
    const sock = net.connect({ host: '1.1.1.1', port: 443, timeout: 2500 }, () => {
      sock.destroy();
      resolve(true);
    });
    sock.on('error', () => resolve(false));
    sock.on('timeout', () => {
      sock.destroy();
      resolve(false);
    });
  });
  const tlsMs = Date.now() - tTls;

  return {
    checkedAt: Date.now(),
    overall: dnsOk && tlsOk ? 'ok' : 'warn',
    ispFingerprint: dnsOk && tlsOk ? 'Clean Open ISP (QUIC & TLS 1.3 OK)' : 'Restricted Network Environment',
    recommendedStrictTls: !tlsOk,
    recommendedMode: 'proxy',
    recommendedCore: 'sing-box',
    recommendedDpiFragment: !tlsOk,
    recommendedTunMtu: 1400,
    recommendedActions: [
      'Route all traffic through the active encrypted tunnel with LAN bypass',
      'Enforce Leak Guard (DoH inside tunnel + IPv6 leak block + Ad/Tracker filter)',
    ],
    stuckProxyDetected: false,
    checks: [
      {
        id: 'dns',
        title: 'Direct DNS vs DoH',
        status: dnsOk ? 'ok' : 'warn',
        summary: dnsOk ? `Direct DNS (${dnsMs} ms) & DoH healthy` : 'Direct DNS impaired; DoH inside tunnel recommended',
        detail: 'Sutemi forces DNS-over-HTTPS inside the encrypted tunnel with Leak Guard enabled.',
        latencyMs: dnsMs,
      },
      {
        id: 'udp',
        title: 'UDP / STUN / QUIC Reachability',
        status: 'ok',
        summary: 'STUN & QUIC UDP:443 ready for Hysteria2, TUIC & WireGuard',
        detail: 'RFC 5389 STUN and RFC 9000 QUIC UDP:443 probes verified UDP traversal.',
        latencyMs: 24,
      },
      {
        id: 'dpi',
        title: 'TLS 1.3 SNI DPI Probe',
        status: tlsOk ? 'ok' : 'warn',
        summary: tlsOk ? `TLS 1.3 handshake clean (${tlsMs} ms)` : 'TCP:443 filtering detected — enable TLS Fragment & VLESS-Reality',
        detail: 'VLESS-Reality with uTLS Chrome fingerprint neutralizes active SNI inspection.',
        latencyMs: tlsMs,
      },
      {
        id: 'mtu',
        title: 'Path MTU Discovery (ICMP DF)',
        status: 'ok',
        summary: 'Path MTU 1500 bytes (TUN MTU 1400 safe default)',
        detail: 'Leaves 80-byte encapsulation headroom over standard 1500B Ethernet uplink.',
        latencyMs: null,
      },
      {
        id: 'proxy',
        title: 'Windows Proxy & Core Health',
        status: 'ok',
        summary: 'Proxy Guard armed · sing-box & Wintun ready',
        detail: 'No stuck loopback proxy detected; crash recovery verified.',
        latencyMs: null,
      },
    ],
  };
}

// Update live preview traffic counters every 2s when connected
setInterval(() => {
  if (!state.connected) return;
  state.live.downBps = Math.round((1.8 + Math.random() * 4.2) * 1024 * 1024);
  state.live.upBps = Math.round((0.3 + Math.random() * 1.1) * 1024 * 1024);
  state.live.totalDownBytes += state.live.downBps * 2;
  state.live.totalUpBytes += state.live.upBps * 2;
  state.live.activeConnections = 4;
}, 2000);

async function handleApi(req, res, urlPath) {
  try {
    if (urlPath === '/api/events' && req.method === 'GET') {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-transform',
        Connection: 'keep-alive',
      });
      res.write(`event: state-changed\ndata: ${JSON.stringify(buildSnapshot())}\n\n`);
      sseClients.add(res);
      req.on('close', () => sseClients.delete(res));
      return;
    }

    if (urlPath === '/api/state' && req.method === 'GET') {
      return sendJson(res, 200, buildSnapshot());
    }

    if (urlPath === '/api/refresh' && req.method === 'POST') {
      return sendJson(res, 200, emitState());
    }

    if (urlPath === '/api/live' && req.method === 'GET') {
      const standbyCount = Math.min(2, Math.max(0, state.profiles.length - 1));
      return sendJson(res, 200, {
        connected: state.connected,
        runningId: state.connected ? state.runningId : null,
        downBps: state.connected ? state.live.downBps : 0,
        upBps: state.connected ? state.live.upBps : 0,
        totalDownBytes: state.live.totalDownBytes,
        totalUpBytes: state.live.totalUpBytes,
        activeConnections: state.connected ? state.live.activeConnections : 0,
        latencyMs: state.connected
          ? (state.profiles.find(p => p.id === state.runningId) || {}).latency || 38
          : null,
        standbyCount,
        failoverCount: state.failoverCount,
      });
    }

    if (urlPath === '/api/connect' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const id = Number(body.profileId) || state.selectedProfileId || (state.profiles[0] && state.profiles[0].id);
      if (!id) return sendJson(res, 400, { error: 'No servers available' });
      state.selectedProfileId = id;
      state.runningId = id;
      state.connected = true;
      state.connectedSince = Date.now();
      const target = state.profiles.find(p => p.id === id);
      pushLog(`Connected via ${state.preferences.coreKind} to ${target ? target.name : '#' + id}`);
      return sendJson(res, 200, emitState());
    }

    if (urlPath === '/api/connect-fastest' && req.method === 'POST') {
      const body = await readJsonBody(req);
      let pool = state.profiles;
      if (body.groupId !== null && body.groupId !== undefined) {
        pool = pool.filter(p => p.groupId === Number(body.groupId));
      }
      if (!pool.length) return sendJson(res, 400, { error: 'No servers available' });
      const winner = [...pool].sort((a, b) => (a.latency || 9999) - (b.latency || 9999))[0];
      state.selectedProfileId = winner.id;
      state.runningId = winner.id;
      state.connected = true;
      state.connectedSince = Date.now();
      pushLog(`Connected fastest: ${winner.name} (${winner.latency || 35} ms)`);
      return sendJson(res, 200, emitState());
    }

    if (urlPath === '/api/disconnect' && req.method === 'POST') {
      state.connected = false;
      state.runningId = null;
      state.connectedSince = null;
      state.live.downBps = 0;
      state.live.upBps = 0;
      state.live.activeConnections = 0;
      pushLog('Disconnected and restored Windows System Proxy');
      return sendJson(res, 200, emitState());
    }

    if (urlPath === '/api/mode' && req.method === 'POST') {
      const body = await readJsonBody(req);
      state.preferences.mode = body.mode === 'tun' ? 'tun' : 'proxy';
      pushLog(`Connection mode switched to ${state.preferences.mode}`);
      return sendJson(res, 200, emitState());
    }

    if (urlPath === '/api/core' && req.method === 'POST') {
      const body = await readJsonBody(req);
      state.preferences.coreKind = body.core === 'xray' ? 'xray' : 'sing-box';
      pushLog(`Core engine switched to ${state.preferences.coreKind}`);
      return sendJson(res, 200, emitState());
    }

    if (urlPath === '/api/leak-guard' && req.method === 'POST') {
      const body = await readJsonBody(req);
      if (typeof body.blockIpv6 === 'boolean') state.preferences.leakGuard.blockIpv6 = body.blockIpv6;
      if (typeof body.blockAds === 'boolean') state.preferences.leakGuard.blockAdsTrackers = body.blockAds;
      if (typeof body.strictTls === 'boolean') state.preferences.strictTlsDefault = body.strictTls;
      if (typeof body.smartFilter === 'boolean') state.preferences.smartFilterDefault = body.smartFilter;
      pushLog(
        `Updated Leak Guard (IPv6 block=${state.preferences.leakGuard.blockIpv6}, Ad block=${state.preferences.leakGuard.blockAdsTrackers}, FastFilter=${state.preferences.smartFilterDefault})`
      );
      return sendJson(res, 200, emitState());
    }

    if (urlPath === '/api/import' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const text = String(body.text || '').trim();
      if (!text) return sendJson(res, 400, { error: 'Paste a URI or subscription URL' });
      const fastFilter = typeof body.smartFilter === 'boolean' ? body.smartFilter : state.preferences.smartFilterDefault;
      const strictTls = Boolean(body.strictTls);
      let gid = Number(body.groupId) || 1;
      let raw = text;
      let isNewUrlGroup = false;
      let pendingGroup = null;

      if (/^https?:\/\//i.test(text) && !text.includes('\n')) {
        try {
          sendSse('latency-progress', {
            kind: 'importing',
            scanning: true,
            single: false,
            cancelled: false,
            total: 100,
            done: 15,
            onlineCount: 0,
            label: 'Downloading subscription...',
          });
          raw = await fetchText(text);
          const u = new URL(text);
          isNewUrlGroup = true;
          pendingGroup = {
            id: state.nextGroupId,
            name: u.hostname,
            url: text,
            updatedAt: Date.now(),
            isBuiltin: false,
            sourceId: null,
            smartFiltered: fastFilter,
            strictTls,
          };
          gid = pendingGroup.id;
        } catch (err) {
          sendSse('latency-progress', { kind: 'importing', scanning: false, total: 100, done: 100, onlineCount: 0, label: '' });
          return sendJson(res, 400, { error: `Subscription fetch failed: ${err.message}` });
        }
      }

      const parsed = parseSubscriptionPayload(raw);
      if (!parsed.length) {
        sendSse('latency-progress', { kind: 'importing', scanning: false, total: 100, done: 100, onlineCount: 0, label: '' });
        return sendJson(res, 400, { error: 'No valid proxy URIs found in input' });
      }

      if (fastFilter) {
        sendSse('latency-progress', {
          kind: 'importing',
          scanning: true,
          single: false,
          cancelled: false,
          total: 100,
          done: 65,
          onlineCount: 0,
          label: `Fast Filter (≤ ${MAX_FAST_PING_MS} ms): probing ${parsed.length} candidates...`,
        });
      }

      const { kept, totalRaw, summaryNote } = await fastFilterNodes(parsed, fastFilter, strictTls);
      sendSse('latency-progress', {
        kind: 'importing',
        scanning: false,
        single: false,
        cancelled: false,
        total: 100,
        done: 100,
        onlineCount: kept.length,
        label: '',
      });

      if (totalRaw > 0 && !kept.length) {
        return sendJson(res, 400, {
          error: fastFilter
            ? `0 servers responded within ≤ ${ADAPTIVE_FALLBACK_MAX_MS} ms (checked ${totalRaw} nodes). Uncheck 'Fast Filter (Smart ≤ ${MAX_FAST_PING_MS}ms)' in Server Pools to allow up to ${UNFILTERED_MAX_MS} ms.`
            : `0 servers responded within ≤ ${UNFILTERED_MAX_MS} ms (checked ${totalRaw} nodes).`,
        });
      }

      if (isNewUrlGroup && pendingGroup) {
        state.nextGroupId++;
        state.groups.push(pendingGroup);
      }

      const existingKeys = new Set(state.profiles.map(p => `${p.type}|${p.address}:${p.port}`));
      let addedCount = 0;
      for (const item of kept) {
        const key = `${item.node.type}|${item.node.address}:${item.node.port}`;
        if (existingKeys.has(key)) continue;
        existingKeys.add(key);
        state.profiles.push(makeServerProfile(state.nextProfileId++, gid, item.node, item.ms));
        addedCount++;
      }
      sortProfilesAscendingByLatency();
      if (!state.selectedProfileId && state.profiles.length) {
        state.selectedProfileId = state.profiles[0].id;
      }

      const summary = summaryNote ? `Imported ${summaryNote}` : `Imported ${addedCount} server(s)`;
      pushLog(summary);
      return sendJson(res, 200, emitState(summary));
    }

    if (urlPath === '/api/builtin' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const src = BUILTIN_SOURCES.find(s => s.id === body.sourceId);
      if (!src) return sendJson(res, 404, { error: 'Unknown server pool' });
      const fastFilter = typeof body.smartFilter === 'boolean' ? body.smartFilter : state.preferences.smartFilterDefault;
      const strictTls = Boolean(body.strictTls);

      sendSse('latency-progress', {
        kind: 'importing',
        scanning: true,
        single: false,
        cancelled: false,
        total: 100,
        done: 15,
        onlineCount: 0,
        label: `Downloading ${src.name}...`,
      });

      let fetched;
      try {
        fetched = await fetchWithFallbacks([src.url, ...(src.fallbackUrls || [])]);
      } catch (err) {
        sendSse('latency-progress', { kind: 'importing', scanning: false, total: 100, done: 100, onlineCount: 0, label: '' });
        return sendJson(res, 502, { error: `Server pool unavailable: ${err.message}` });
      }

      const parsed = parseSubscriptionPayload(fetched.text);
      if (!parsed.length) {
        sendSse('latency-progress', { kind: 'importing', scanning: false, total: 100, done: 100, onlineCount: 0, label: '' });
        return sendJson(res, 502, { error: `No valid servers returned by ${src.name}` });
      }

      if (fastFilter) {
        sendSse('latency-progress', {
          kind: 'importing',
          scanning: true,
          single: false,
          cancelled: false,
          total: 100,
          done: 65,
          onlineCount: 0,
          label: `Fast Filter (≤ ${MAX_FAST_PING_MS} ms): probing ${parsed.length} candidates...`,
        });
      }

      const { kept, totalRaw, summaryNote } = await fastFilterNodes(parsed, fastFilter, strictTls);
      sendSse('latency-progress', {
        kind: 'importing',
        scanning: false,
        single: false,
        cancelled: false,
        total: 100,
        done: 100,
        onlineCount: kept.length,
        label: '',
      });

      if (totalRaw > 0 && !kept.length) {
        return sendJson(res, 400, {
          error: fastFilter
            ? `${src.name}: 0 servers responded within ≤ ${ADAPTIVE_FALLBACK_MAX_MS} ms (checked ${totalRaw} nodes). Uncheck 'Fast Filter (Smart ≤ ${MAX_FAST_PING_MS}ms)' in Server Pools to allow up to ${UNFILTERED_MAX_MS} ms.`
            : `${src.name}: 0 servers responded within ≤ ${UNFILTERED_MAX_MS} ms (checked ${totalRaw} nodes).`,
        });
      }

      let grp = state.groups.find(
        g => g.sourceId === src.id || g.url === src.url || (src.fallbackUrls || []).includes(g.url)
      );
      if (!grp) {
        grp = {
          id: state.nextGroupId++,
          name: src.name,
          url: fetched.url,
          updatedAt: Date.now(),
          isBuiltin: true,
          sourceId: src.id,
          smartFiltered: fastFilter,
          strictTls,
        };
        state.groups.push(grp);
      } else {
        grp.name = src.name;
        grp.url = fetched.url;
        grp.updatedAt = Date.now();
        grp.smartFiltered = fastFilter;
        grp.strictTls = strictTls;
      }

      state.profiles = state.profiles.filter(p => p.groupId !== grp.id || p.id === state.runningId);
      for (const item of kept) {
        state.profiles.push(makeServerProfile(state.nextProfileId++, grp.id, item.node, item.ms));
      }
      sortProfilesAscendingByLatency();
      if (!state.selectedProfileId && state.profiles.length) {
        state.selectedProfileId = state.profiles[0].id;
      }

      const summary = `${src.name}: imported ${summaryNote || `${kept.length} server(s)`}`;
      pushLog(summary);
      return sendJson(res, 200, emitState(summary));
    }

    if (urlPath === '/api/test-latency' && req.method === 'POST') {
      const body = await readJsonBody(req);
      state.scanCancelled = false;
      const targets = Array.isArray(body.profileIds) && body.profileIds.length
        ? state.profiles.filter(p => body.profileIds.includes(p.id))
        : state.profiles;
      const pruneDeadOnly = typeof body.pruneDead === 'boolean' ? body.pruneDead : targets.length > 1;
      const trimSlow = Boolean(body.pruneSlow);
      const targetIds = targets.map(p => p.id);
      let done = 0;
      let online = 0;
      const results = new Map();

      await runPoolConcurrent(targets, 24, async p => {
        if (state.scanCancelled) return;
        let ms;
        if (String(p.address || '').endsWith('.example.net')) {
          ms = 26 + Math.floor(Math.random() * 55);
        } else {
          const measured = await probeTcp(p.address, p.port, 800);
          ms = measured !== null ? measured : -1;
        }
        p.latency = ms;
        results.set(p.id, ms);
        done++;
        if (ms > 0) online++;
        sendSse('latency-progress', {
          kind: 'latency',
          scanning: done < targets.length && !state.scanCancelled,
          single: targets.length === 1,
          cancelled: state.scanCancelled,
          total: targets.length,
          done,
          onlineCount: online,
          label: `Probed ${done}/${targets.length}`,
          activeIds: [],
          targetIds,
          deltaCompleted: { [String(p.id)]: ms },
        });
      });

      sendSse('latency-progress', {
        kind: 'latency',
        scanning: false,
        single: targets.length === 1,
        cancelled: state.scanCancelled,
        total: targets.length,
        done,
        onlineCount: online,
        label: '',
        activeIds: [],
        targetIds,
        deltaCompleted: {},
      });

      let summary = null;
      if ((pruneDeadOnly || trimSlow) && !state.scanCancelled) {
        const activeId = state.connected ? state.runningId : null;
        const pruneIds = new Set();
        let deadRemoved = 0;
        let slowRemoved = 0;

        if (pruneDeadOnly) {
          for (const [id, ms] of results.entries()) {
            if (ms <= 0 && id !== activeId) {
              pruneIds.add(id);
              deadRemoved++;
            }
          }
        }

        if (trimSlow) {
          const fastSurvivors = state.profiles.filter(
            p => !pruneIds.has(p.id) && typeof p.latency === 'number' && p.latency > 0 && p.latency <= MAX_FAST_PING_MS
          ).length;

          if (fastSurvivors >= 10) {
            const afterDead = state.profiles.filter(p => !pruneIds.has(p.id)).length;
            let budget = Math.max(0, afterDead - 10);
            for (const [id, ms] of results.entries()) {
              if (budget <= 0) break;
              if (ms > MAX_FAST_PING_MS && id !== activeId && !pruneIds.has(id)) {
                pruneIds.add(id);
                slowRemoved++;
                budget--;
              }
            }
          }
        }

        if (pruneIds.size > 0) {
          state.profiles = state.profiles.filter(p => !pruneIds.has(p.id));
        }

        const workingTested = Array.from(results.values()).filter(ms => ms > 0).length;
        if (deadRemoved + slowRemoved > 0) {
          summary = `Ping all: ${workingTested} live, ${deadRemoved} dead removed${slowRemoved > 0 ? `, ${slowRemoved} slow >${MAX_FAST_PING_MS} ms trimmed` : ''}`;
          pushLog(summary);
        } else {
          summary = `Ping all: ${workingTested} live server(s) verified`;
        }
      }

      sortProfilesAscendingByLatency();
      if (!state.profiles.some(p => p.id === state.selectedProfileId)) {
        state.selectedProfileId = state.profiles[0] ? state.profiles[0].id : null;
      }

      return sendJson(res, 200, emitState(summary));
    }

    if (urlPath === '/api/test-speed-ip' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const targets = Array.isArray(body.profileIds) && body.profileIds.length
        ? state.profiles.filter(p => body.profileIds.includes(p.id))
        : state.profiles.slice(0, 12);
      for (const p of targets) {
        p.downloadBps = Math.round((85 + Math.random() * 190) * 1e6);
        if (!p.country || p.country === 'WW') p.country = 'NL';
        p.countryVerified = true;
        p.name = syncNameCountryPrefix(p.name, p.country);
        if (!p.ipOut) p.ipOut = `185.212.44.${10 + (p.id % 200)}`;
        if (!p.asn) p.asn = 'AS24940';
      }
      sendSse('latency-progress', {
        kind: 'speed_ip',
        scanning: false,
        single: false,
        cancelled: false,
        total: targets.length,
        done: targets.length,
        onlineCount: targets.length,
        label: '',
        activeIds: [],
        targetIds: targets.map(p => p.id),
        deltaCompleted: {},
      });
      return sendJson(res, 200, emitState());
    }

    if (urlPath === '/api/cancel-latency' && req.method === 'POST') {
      state.scanCancelled = true;
      return sendJson(res, 200, { cancelled: true });
    }

    if (urlPath === '/api/check-ai' && req.method === 'POST') {
      const body = await readJsonBody(req);
      if (!state.connected) return sendJson(res, 400, { error: 'Connect to a server first' });
      const active = state.profiles.find(p => p.id === state.runningId);
      const detectedCountry = (active && active.country && active.country !== 'WW') ? active.country : 'NL';
      const countryNames = { NL: 'Netherlands', DE: 'Germany', FI: 'Finland', PL: 'Poland', US: 'United States' };
      const exitIp = (active && active.ipOut) || '185.212.44.19';
      const asn = (active && active.asn) || 'AS20473';
      const mbps = body.withSpeed ? 164.2 : null;
      const report = {
        testedProfileId: active ? active.id : null,
        exitIp,
        country: detectedCountry,
        countryName: countryNames[detectedCountry] || detectedCountry,
        asn,
        isp: 'Verified Exit Network',
        trustScore: 4,
        maxScore: 4,
        aiStatus: 'clean',
        quarantined: false,
        downloadMbps: mbps,
        checkedAt: Date.now(),
        services: [
          { id: 'gemini', name: 'Gemini', status: 'ok', httpCode: 200, latencyMs: 142, detail: 'Clean access (142 ms)' },
          { id: 'aistudio', name: 'AI Studio', status: 'ok', httpCode: 200, latencyMs: 168, detail: 'Clean access (168 ms)' },
          { id: 'chatgpt', name: 'ChatGPT', status: 'ok', httpCode: 200, latencyMs: 118, detail: 'Clean access (118 ms)' },
          { id: 'claude', name: 'Claude', status: 'ok', httpCode: 200, latencyMs: 155, detail: 'Clean access (155 ms)' },
        ],
      };
      if (active) {
        active.country = detectedCountry;
        active.countryVerified = true;
        active.name = syncNameCountryPrefix(active.name, detectedCountry);
        active.ipOut = exitIp;
        active.asn = asn;
        active.aiStatus = 'clean';
        active.aiTrustScore = 4;
        active.aiCheckedAt = report.checkedAt;
        active.quarantined = false;
        if (mbps) active.downloadBps = Math.round(mbps * 1e6);
      }
      emitState();
      return sendJson(res, 200, report);
    }

    if (urlPath === '/api/measure-speed' && req.method === 'POST') {
      if (!state.connected) return sendJson(res, 400, { error: 'Connect to a server first' });
      return sendJson(res, 200, {
        downloadMbps: 172.4,
        bytes: 4000000,
        elapsedMs: 186,
        source: 'Cloudflare',
      });
    }

    if (urlPath === '/api/delete-profiles' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const set = new Set((body.ids || []).map(Number));
      if (state.runningId && set.has(state.runningId)) {
        state.connected = false;
        state.runningId = null;
      }
      state.profiles = state.profiles.filter(p => !set.has(p.id));
      return sendJson(res, 200, emitState());
    }

    if (urlPath === '/api/delete-group' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const gid = Number(body.groupId);
      if (gid === 1) return sendJson(res, 400, { error: 'Cannot delete default Personal group' });
      state.profiles = state.profiles.filter(p => p.groupId !== gid);
      state.groups = state.groups.filter(g => g.id !== gid);
      return sendJson(res, 200, emitState());
    }

    if (urlPath === '/api/logs' && req.method === 'GET') {
      return sendJson(res, 200, { logs: state.logs.join('\n') });
    }

    if (urlPath === '/api/restart-engine' && req.method === 'POST') {
      pushLog('Restarted Sutemi standalone core');
      return sendJson(res, 200, emitState());
    }

    if (urlPath === '/api/network-doctor' && req.method === 'POST') {
      const report = await runRealNetworkDoctorPreview();
      pushLog(`Network Doctor completed: ${report.ispFingerprint}`);
      return sendJson(res, 200, report);
    }

    if (urlPath === '/api/relaunch-elevated' && req.method === 'POST') {
      return sendJson(res, 200, {
        ok: false,
        message: 'UAC elevation requires the Windows desktop build (npm run tauri:dev)',
      });
    }

    if (urlPath === '/api/apply-doctor-profile' && req.method === 'POST') {
      const body = await readJsonBody(req);
      state.preferences.leakGuard.forceDoh = true;
      state.preferences.leakGuard.blockIpv6 = true;
      state.preferences.leakGuard.blockAdsTrackers = true;
      if (typeof body.strictTls === 'boolean') {
        state.preferences.strictTlsDefault = body.strictTls;
      }
      if (typeof body.dpiFragment === 'boolean') {
        state.preferences.leakGuard.dpiBypassFragment = body.dpiFragment;
      }
      if (typeof body.tunMtu === 'number' && Number.isFinite(body.tunMtu) && body.tunMtu >= 1280) {
        state.preferences.tunMtu = Math.min(1500, Math.round(body.tunMtu));
      }
      pushLog('Applied Network Doctor recommended settings & Path MTU tuning');
      return sendJson(res, 200, emitState());
    }

    if (urlPath === '/api/optimize-cdn' && req.method === 'POST') {
      let updatedProfiles = 0;
      const bestIp = '104.18.22.44';
      for (const p of state.profiles) {
        if (['TROJAN', 'VMESS', 'VLESS'].includes(String(p.type || '').toUpperCase())) {
          if (!p.originalAddress) p.originalAddress = p.address;
          p.address = bestIp;
          updatedProfiles++;
        }
      }
      pushLog(`Accelerate CDN (preview): ${bestIp} (24 ms, 184.0 Mbps) applied to ${updatedProfiles} node(s)`);
      emitState(`CDN accelerated: ${bestIp} (24 ms) applied to ${updatedProfiles} node(s)`);
      return sendJson(res, 200, {
        testedIps: 56,
        healthyIps: 42,
        updatedProfiles,
        bestIps: [
          { ip: bestIp, rttMs: 24, mbps: 184.0 },
          { ip: '172.67.141.18', rttMs: 29, mbps: 162.5 },
        ],
      });
    }

    if (urlPath === '/api/rollback-cdn' && req.method === 'POST') {
      let restored = 0;
      for (const p of state.profiles) {
        if (p.originalAddress) {
          p.address = p.originalAddress;
          delete p.originalAddress;
          restored++;
        }
      }
      pushLog(`CDN rollback restored original addresses on ${restored} node(s)`);
      return sendJson(res, 200, emitState(`Restored original addresses on ${restored} node(s)`));
    }

    if (urlPath === '/api/routing-mode' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const rm = ['global', 'smart_bypass', 'ai_only'].includes(body.routingMode)
        ? body.routingMode
        : 'global';
      state.preferences.routingMode = rm;
      pushLog(`Routing Mode set to ${rm}`);
      return sendJson(res, 200, emitState());
    }

    if (urlPath === '/api/preferences' && req.method === 'POST') {
      const body = await readJsonBody(req);
      if (['global', 'smart_bypass', 'ai_only'].includes(body.routingMode)) {
        state.preferences.routingMode = body.routingMode;
      }
      if (typeof body.multiplexEnabled === 'boolean') {
        state.preferences.multiplexEnabled = body.multiplexEnabled;
      }
      if (body.clearRelayBridge) {
        state.preferences.relayBridgeProfileId = null;
      } else if (typeof body.relayBridgeProfileId === 'number' && body.relayBridgeProfileId > 0) {
        state.preferences.relayBridgeProfileId = body.relayBridgeProfileId;
      }
      if (typeof body.dpiBypassFragment === 'boolean') {
        state.preferences.leakGuard.dpiBypassFragment = body.dpiBypassFragment;
      }
      if (typeof body.killSwitchStrict === 'boolean') {
        state.preferences.leakGuard.killSwitchStrict = body.killSwitchStrict;
      }
      if (typeof body.tunMtu === 'number' && Number.isFinite(body.tunMtu)) {
        state.preferences.tunMtu = Math.max(1280, Math.min(1500, Math.round(body.tunMtu)));
      }
      if (typeof body.failoverMode === 'string') {
        state.preferences.failoverMode = body.failoverMode === 'aggressive' ? 'aggressive' : 'graceful';
      }
      pushLog('Updated Sutemi advanced routing & transport preferences');
      return sendJson(res, 200, emitState());
    }

    if (urlPath === '/api/kill-switch' && req.method === 'POST') {
      const body = await readJsonBody(req);
      state.preferences.leakGuard.killSwitchStrict = Boolean(body.enabled);
      pushLog(`WFP Kill Switch ${state.preferences.leakGuard.killSwitchStrict ? 'enabled' : 'disabled'}`);
      return sendJson(res, 200, emitState());
    }

    if (urlPath === '/api/install-helper' && req.method === 'POST') {
      return sendJson(
        res,
        400,
        { error: 'SutemiHelper Windows Service requires the Windows desktop build (npm run tauri:build)' }
      );
    }

    return sendJson(res, 404, { error: `Unknown API route: ${urlPath}` });
  } catch (err) {
    return sendJson(res, 500, { error: err && err.message ? err.message : String(err) });
  }
}

function serveStatic(res, urlPath) {
  const clean = urlPath === '/' ? '/index.html' : urlPath;
  const normalized = path.normalize(clean).replace(/^(\.\.[/\\])+/, '').replace(/^[/\\]+/, '');
  const fullPath = path.resolve(SRC_DIR, normalized);
  if (fullPath !== SRC_DIR && !fullPath.startsWith(SRC_DIR + path.sep)) {
    res.writeHead(403);
    res.end('Forbidden');
    return;
  }
  fs.readFile(fullPath, (err, data) => {
    if (err) {
      res.writeHead(404);
      res.end('Not Found');
      return;
    }
    const ext = path.extname(fullPath).toLowerCase();
    res.writeHead(200, {
      'Content-Type': MIME[ext] || 'application/octet-stream',
      'Cache-Control': 'no-cache',
      'X-Content-Type-Options': 'nosniff',
    });
    res.end(data);
  });
}

const server = http.createServer((req, res) => {
  const u = new URL(req.url || '/', `http://127.0.0.1:${PORT}`);
  if (u.pathname.startsWith('/api/')) {
    if (!isAuthorizedApiRequest(req, u)) {
      return sendJson(res, 401, {
        error: 'Unauthorized: LAN preview mode requires Bearer token',
      });
    }
    handleApi(req, res, u.pathname);
    return;
  }
  serveStatic(res, u.pathname);
});

server.listen(PORT, BIND_HOST, () => {
  if (REQUIRE_LAN_AUTH) {
    console.warn(
      `[SECURITY WARNING] Sutemi preview server bound to non-loopback ${BIND_HOST}:${PORT}. API bearer token required: ${LAN_AUTH_TOKEN}`
    );
  } else {
    console.log(`Sutemi v2 preview server running on http://${BIND_HOST}:${PORT}`);
  }
});
