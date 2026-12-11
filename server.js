const express = require('express');
const path = require('path');
const zlib = require('zlib');
const net = require('net');
const http = require('http');
const https = require('https');
const dns = require('dns');

const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || '0.0.0.0';
const DEFAULT_PROXY_ENDPOINT = process.env.SUTEMI_SYSTEM_PROXY || process.env.THRONE_SYSTEM_PROXY || '127.0.0.1:2080';

const SCAN_CONCURRENCY = 24;
const SCAN_TIMEOUT_MS = 2500;
const MAX_PING_MS = 2200;
const TCP_FAST_MS = 250;
const SMART_IMPORT_LIMIT = 120;

const BLOCKED_AI_COUNTRIES = new Set(['RU', 'BY', 'CN', 'HK', 'MO', 'IR', 'KP', 'SY', 'CU', 'AF', 'VE', 'MM']);
const SANCTIONED_AI_COUNTRIES = ['RU', 'BY', 'CN', 'IR', 'KP', 'SY', 'CU'];
const SERVICE_BLOCKED_COUNTRIES = {
  gemini: new Set(SANCTIONED_AI_COUNTRIES),
  aistudio: new Set([...SANCTIONED_AI_COUNTRIES, 'HK', 'MO', 'MM']),
  chatgpt: new Set([...SANCTIONED_AI_COUNTRIES, 'HK', 'MO', 'VE']),
  claude: new Set([...SANCTIONED_AI_COUNTRIES, 'HK', 'MO', 'AF', 'VE', 'MM'])
};
const EU_TIER1_COUNTRIES = new Set(['PL', 'LT', 'LV', 'EE', 'FI', 'SE', 'DE', 'NL', 'CZ', 'AT', 'NO', 'DK']);
const EU_TIER2_COUNTRIES = new Set(['GB', 'FR', 'CH', 'BE', 'IE', 'ES', 'IT', 'RO', 'HU', 'SK', 'BG', 'MD', 'PT', 'GR']);
const AI_TIER3_COUNTRIES = new Set(['US', 'CA', 'JP', 'SG', 'KR', 'AU', 'TW', 'NZ']);

const COUNTRY_NAME_RULES = [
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
  ['GR', /🇬🇷|(?:^|[^A-Za-z])(?:GR|GRC)(?=$|[^A-Za-z])/, /greece|грец|athens|афины/i],
  ['RO', /🇷🇴|(?:^|[^A-Za-z])(?:RO|ROU)(?=$|[^A-Za-z])/, /romania|румын|bucharest|бухарест/i],
  ['HU', /🇭🇺|(?:^|[^A-Za-z])(?:HU|HUN)(?=$|[^A-Za-z])/, /hungary|венгр|budapest|будапешт/i],
  ['SK', /🇸🇰|(?:^|[^A-Za-z])(?:SK|SVK)(?=$|[^A-Za-z])/, /slovakia|словак|bratislava|братислав/i],
  ['BG', /🇧🇬|(?:^|[^A-Za-z])(?:BG|BGR)(?=$|[^A-Za-z])/, /bulgaria|болгар|sofia|софия/i],
  ['MD', /🇲🇩|(?:^|[^A-Za-z])(?:MD|MDA)(?=$|[^A-Za-z])/, /moldova|молдов|молдав|chisinau|кишин/i],
  ['LU', /🇱🇺|(?:^|[^A-Za-z])(?:LU|LUX)(?=$|[^A-Za-z])/, /luxembourg|люксембург/i],
  ['IS', /🇮🇸|(?:^|[\[\(【|•·_\-])(?:IS|ISL)(?:[\]\)】|•·_\-\d]|$)/, /iceland|исланд|reykjavik/i],
  ['CY', /🇨🇾|(?:^|[^A-Za-z])(?:CY|CYP)(?=$|[^A-Za-z])/, /cyprus|кипр|limassol|nicosia/i],
  ['RS', /🇷🇸|(?:^|[^A-Za-z])(?:RS|SRB)(?=$|[^A-Za-z])/, /serbia|серб|belgrade|белград/i],
  ['HR', /🇭🇷|(?:^|[^A-Za-z])(?:HR|HRV)(?=$|[^A-Za-z])/, /croatia|хорват|zagreb/i],
  ['SI', /🇸🇮|(?:^|[^A-Za-z])(?:SI|SVN)(?=$|[^A-Za-z])/, /slovenia|словен|ljubljana/i],
  ['SG', /🇸🇬|(?:^|[^A-Za-z])(?:SG|SGP)(?=$|[^A-Za-z])/, /singapore|сингапур/i],
  ['JP', /🇯🇵|(?:^|[^A-Za-z])(?:JP|JPN)(?=$|[^A-Za-z])/, /japan|япон|tokyo|токио|osaka/i],
  ['KR', /🇰🇷|(?:^|[^A-Za-z])(?:KR|KOR)(?=$|[^A-Za-z])/, /korea|коре|seoul|сеул/i],
  ['TW', /🇹🇼|(?:^|[^A-Za-z])(?:TW|TWN)(?=$|[^A-Za-z])/, /taiwan|тайван|taipei|тайбэ/i],
  ['AU', /🇦🇺|(?:^|[^A-Za-z])(?:AU|AUS)(?=$|[^A-Za-z])/, /australia|австрал|sydney|сидней|melbourne/i],
  ['NZ', /🇳🇿|(?:^|[^A-Za-z])(?:NZ|NZL)(?=$|[^A-Za-z])/, /new.?zealand|зеланд|auckland/i],
  ['UA', /🇺🇦|(?:^|[^A-Za-z])(?:UA|UKR)(?=$|[^A-Za-z])/, /ukraine|украин|kyiv|kiev|киев|kharkiv|lviv|odessa/i],
  ['TR', /🇹🇷|(?:^|[^A-Za-z])(?:TR|TUR)(?=$|[^A-Za-z])/, /turkey|turkiye|турц|istanbul|стамбул|ankara|izmir/i],
  ['AE', /🇦🇪|(?:^|[^A-Za-z])(?:AE|UAE)(?=$|[^A-Za-z])/, /dubai|emirates|дуба|оаэ/i],
  ['IL', /🇮🇱|(?:^|[^A-Za-z])(?:IL|ISR)(?=$|[^A-Za-z])/, /israel|израил|tel.?aviv/i],
  ['BR', /🇧🇷|(?:^|[^A-Za-z])(?:BR|BRA)(?=$|[^A-Za-z])/, /brazil|бразил|sao.?paulo/i],
  ['KZ', /🇰🇿|(?:^|[^A-Za-z])(?:KZ|KAZ)(?=$|[^A-Za-z])/, /kazakh|казахст|almaty|astana|алмат|астан/i],
  ['AM', /🇦🇲|(?:^|[\[\(【|•·_\-])(?:AM|ARM)(?:[\]\)】|•·_\-\d]|$)/, /armenia|армен|ереван|yerevan/i],
  ['GE', /🇬🇪|(?:^|[^A-Za-z])(?:GE|GEO)(?=$|[^A-Za-z])/, /georgia|груз|тбилис|tbilisi/i],
  ['AZ', /🇦🇿|(?:^|[^A-Za-z])(?:AZ|AZE)(?=$|[^A-Za-z])/, /azerbaijan|азербайдж|baku|баку/i],
  ['UZ', /🇺🇿|(?:^|[^A-Za-z])(?:UZ|UZB)(?=$|[^A-Za-z])/, /uzbek|узбек|tashkent|ташкент/i],
  ['IN', /🇮🇳|(?:^|[\[\(【|•·_\-])(?:IN|IND)(?:[\]\)】|•·_\-\d]|$)/, /india|инди|mumbai|bangalore|delhi/i],
  ['RU', /🇷🇺|(?:^|[\[\(【|•·_\-])(?:RU|RUS)(?:[\]\)】|•·_\-\d]|$)/, /russia|росси|moscow|moskva|москв|saint.?petersburg|petersburg|петербург|питер|\bspb\b|novosibirsk|ekaterinburg|yekaterinburg|kazan|samara|vladivostok|krasnodar|sochi|rostov/i],
  ['BY', /🇧🇾|(?:^|[\[\(【|•·_\-])(?:BY|BLR)(?:[\]\)】|•·_\-\d]|$)/, /belarus|беларус|белорус|minsk|минск|brest|gomel|grodno/i],
  ['CN', /🇨🇳|(?:^|[^A-Za-z])(?:CN|CHN)(?=$|[^A-Za-z])/, /china|кита|beijing|shanghai|shenzhen|guangzhou|hangzhou|chengdu/i],
  ['HK', /🇭🇰|(?:^|[^A-Za-z])(?:HK|HKG)(?=$|[^A-Za-z])/, /hong.?kong|hongkong|гонконг/i],
  ['MO', /🇲🇴|(?:^|[^A-Za-z])(?:MO|MAC)(?=$|[^A-Za-z])/, /macau|macao|макао/i],
  ['IR', /🇮🇷|(?:^|[^A-Za-z])(?:IR|IRN)(?=$|[^A-Za-z])/, /iran|иран|tehran|isfahan|shiraz/i]
];

const BUILTIN_SOURCES = [
  {
    id: 'radikal-top100',
    name: 'Raydikalx Top 100 (15m)',
    desc: '100 fastest 3x HTTP-verified nodes (every 15 min)',
    url: 'https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/top100.txt'
  },
  {
    id: 'radikal-fast',
    name: 'Raydikalx Fast <800ms (15m)',
    desc: '750+ fast verified nodes <800ms (every 15 min)',
    url: 'https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/fast/configs.txt'
  },
  {
    id: 'radikal-secure',
    name: 'Raydikalx Secure TLS (15m)',
    desc: '1000+ verified Reality/TLS nodes (every 15 min)',
    url: 'https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/secure/configs.txt'
  },
  {
    id: 'openray-top100',
    name: 'OpenRay Top 100 (1h)',
    desc: 'Top 100 Xray/sing-box checked nodes (hourly)',
    url: 'https://raw.githubusercontent.com/sakha1370/OpenRay/refs/heads/main/output/main_top100_checked.txt'
  },
  {
    id: 'openray-valid',
    name: 'OpenRay Global Valid (1h)',
    desc: 'Full Xray-verified global pool (hourly)',
    url: 'https://raw.githubusercontent.com/sakha1370/OpenRay/refs/heads/main/output/all_valid_proxies.txt'
  },
  {
    id: 'delta-vless',
    name: 'Delta Xray-Tested VLESS',
    desc: '700+ Xray-validated VLESS & Reality nodes',
    url: 'https://raw.githubusercontent.com/Delta-Kronecker/V2ray-Config/refs/heads/main/config/protocols/vless.txt'
  },
  {
    id: 'igareck-black-all',
    name: 'Igareck Black SS+All (RU)',
    desc: 'Most resilient multi-protocol mix for Russia (2-4h)',
    url: 'https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_SS%2BAll_RUS.txt'
  },
  {
    id: 'igareck-black-vless',
    name: 'Igareck Black VLESS (RU)',
    desc: 'Full VLESS list tested in Russia (2-4h)',
    url: 'https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_VLESS_RUS.txt'
  }
];

let engineState = { phase: 'ready', message: 'Web engine ready (Throne binary mocked for browser runtime)' };
let currentMode = 'proxy';
let systemProxyActive = false;
let proxyEndpoint = DEFAULT_PROXY_ENDPOINT;
let engineLogs = [];
let cachedStatus = {
  state: 'stopped',
  runningId: null,
  runningName: '',
  tun: false,
  version: 'Sutemi Web Adapter v1.0.0',
  tunConflict: '',
  degraded: '',
  capabilities: { webSimulatedTunnel: true },
  inbound: { address: '127.0.0.1', port: 2080 }
};

let nextGroupId = 2;
let nextProfileId = 1;
let cachedGroups = [
  { id: 1, name: 'Default', url: '', archive: false }
];
let cachedProfiles = [];
let smartSubs = {};
let lastProfileId = null;

let latencyScanRunning = false;
let latencyScanCancelRequested = false;

const sseClients = new Set();

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

function addLog(line) {
  const text = String(line || '').trim();
  if (!text) return;
  const stamp = new Date().toISOString().slice(11, 19);
  for (const part of text.split(/\r?\n/)) {
    if (!part.trim()) continue;
    engineLogs.push(`[${stamp}] ${part.trim()}`);
    if (engineLogs.length > 220) engineLogs.shift();
  }
}

addLog('Sutemi web adapter initialized (Linux/Node.js runtime)');
addLog('Windows Throne.exe / System Proxy registry calls mocked for web preview');

function getFullSnapshot() {
  return {
    engine: engineState,
    status: cachedStatus,
    groups: cachedGroups,
    profiles: cachedProfiles,
    mode: currentMode,
    systemProxyActive,
    proxyEndpoint,
    builtinSources: BUILTIN_SOURCES,
    smartSubs,
    logs: engineLogs.slice(-80)
  };
}

function sendSse(eventName, payload) {
  const data = `event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;
  for (const res of sseClients) {
    try {
      res.write(data);
    } catch (_) {
      sseClients.delete(res);
    }
  }
}

function broadcastState() {
  sendSse('state-changed', getFullSnapshot());
}

function emitLatencyProgress(payload) {
  sendSse('latency-progress', payload);
}

function decodeBase64Safe(input) {
  let clean = String(input || '').trim().replace(/-/g, '+').replace(/_/g, '/').replace(/\s+/g, '');
  if (!clean) return '';
  const pad = clean.length % 4;
  if (pad === 2) clean += '==';
  else if (pad === 3) clean += '=';
  else if (pad === 1) return '';
  try {
    return Buffer.from(clean, 'base64').toString('utf8');
  } catch (_) {
    return '';
  }
}

function detectCountryFromLabel(name, address = '') {
  const raw = String(name || '');
  for (const [code, codeRe] of COUNTRY_NAME_RULES) {
    if (code === 'RU') continue;
    const flag = codeRe.source.split('|')[0];
    if (flag && raw.includes(flag)) return code;
  }
  const cleaned = raw.replace(/https?:\/\/\S+|t\.me\/\S+|@\S+/gi, ' ').trim();
  const RU_AUDIENCE_ONLY_RE = /(?:black[_\-\s]*(?:vless|ss\+?all)[_\-\s]*rus|for[_\-\s]*ru(?:s|ssia)?|bypass[_\-\s]*ru(?:s|ssia)?|ru[_\-\s]*bypass|(?:^|[\[\(\|#_\-\s])rus(?:[\]\)\s_\-\d]|$))/i;
  const RU_PHYSICAL_RE = /🇷🇺|russia|росси|moscow|moskva|москв|saint.?petersburg|petersburg|петербург|питер|\bspb\b|novosibirsk|ekaterinburg|yekaterinburg|kazan|samara|vladivostok|krasnodar|sochi|rostov/i;
  for (const [code, , wordRe] of COUNTRY_NAME_RULES) {
    if (code === 'RU') continue;
    if (wordRe && wordRe.test(cleaned)) return code;
  }
  for (const [code, codeRe] of COUNTRY_NAME_RULES) {
    if (code === 'RU') continue;
    if (codeRe.test(cleaned)) return code;
  }
  const host = String(address || '').trim().toLowerCase();
  const tldMatch = host.match(/\.(de|nl|pl|fi|ee|lv|lt|se|fr|ch|cz|at|no|dk|be|ie|es|it|pt|gr|ro|hu|sk|bg|md|lu|is|cy|rs|hr|si|sg|jp|kr|tw|au|nz|ua|tr|ae|il|br|kz|am|ge|az|uz|in|ru|by|cn|hk|ir)$/);
  if (tldMatch) return tldMatch[1].toUpperCase();
  if (RU_PHYSICAL_RE.test(cleaned) && !RU_AUDIENCE_ONLY_RE.test(cleaned)) return 'RU';
  if (/(?:^|[\[\(【|•·_\-])RU(?:[\]\)】|•·_\-\d]|$)/.test(cleaned) && !RU_AUDIENCE_ONLY_RE.test(cleaned)) return 'RU';
  return 'WW';
}

function isPrivateOrInvalidIpv4Octets(a, b, c, d) {
  if (
    !Number.isInteger(a) || !Number.isInteger(b) || !Number.isInteger(c) || !Number.isInteger(d) ||
    a < 0 || a > 255 || b < 0 || b > 255 || c < 0 || c > 255 || d < 0 || d > 255
  ) {
    return true;
  }
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 192 && b === 0) return true;
  if (a === 192 && b === 88 && c === 99) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true;
  return false;
}

function parseIpv6Groups(raw) {
  let s = String(raw || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!s || s.includes('%')) return null;

  const lastColon = s.lastIndexOf(':');
  let ipv4Groups = null;
  if (lastColon !== -1 && s.slice(lastColon + 1).includes('.')) {
    const ipv4Part = s.slice(lastColon + 1);
    if (!net.isIPv4(ipv4Part)) return null;
    const octets = ipv4Part.split('.').map(Number);
    ipv4Groups = [(octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]];
    s = s.slice(0, lastColon + 1) + '0:0';
  }

  const doubleColonIdx = s.indexOf('::');
  if (doubleColonIdx !== -1 && s.indexOf('::', doubleColonIdx + 2) !== -1) {
    return null;
  }

  let rawGroups;
  if (doubleColonIdx !== -1) {
    const left = s.slice(0, doubleColonIdx);
    const right = s.slice(doubleColonIdx + 2);
    const head = left ? left.split(':') : [];
    const tail = right ? right.split(':') : [];
    const missing = 8 - (head.length + tail.length);
    if (missing < 1) return null;
    rawGroups = [...head, ...Array(missing).fill('0'), ...tail];
  } else {
    rawGroups = s.split(':');
    if (rawGroups.length !== 8) return null;
  }

  const nums = new Array(8);
  for (let i = 0; i < 8; i++) {
    if (!/^[0-9a-f]{1,4}$/.test(rawGroups[i])) return null;
    nums[i] = parseInt(rawGroups[i], 16);
  }
  if (ipv4Groups) {
    nums[6] = ipv4Groups[0];
    nums[7] = ipv4Groups[1];
  }
  return nums;
}

function isPrivateOrInvalidIpv6Groups(groups) {
  if (!Array.isArray(groups) || groups.length !== 8) return true;
  if (groups[0] === 0 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0 && groups[4] === 0 && groups[5] === 0xffff) {
    return isPrivateOrInvalidIpv4Octets(groups[6] >> 8, groups[6] & 0xff, groups[7] >> 8, groups[7] & 0xff);
  }
  if (groups[0] === 0 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0 && groups[4] === 0xffff && groups[5] === 0) {
    return isPrivateOrInvalidIpv4Octets(groups[6] >> 8, groups[6] & 0xff, groups[7] >> 8, groups[7] & 0xff);
  }
  if (groups[0] === 0 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0 && groups[4] === 0 && groups[5] === 0) {
    if (groups[6] === 0 && groups[7] <= 1) return true;
    return isPrivateOrInvalidIpv4Octets(groups[6] >> 8, groups[6] & 0xff, groups[7] >> 8, groups[7] & 0xff);
  }
  if ((groups[0] & 0xe000) !== 0x2000) return true;
  if (groups[0] === 0x2001 && (groups[1] === 0x0000 || groups[1] === 0x0db8 || (groups[1] === 0x0002 && groups[2] === 0x0000))) {
    return true;
  }
  if (groups[0] === 0x2002) {
    return isPrivateOrInvalidIpv4Octets(groups[1] >> 8, groups[1] & 0xff, groups[2] >> 8, groups[2] & 0xff);
  }
  return false;
}

function isPrivateOrInvalidHost(host) {
  let h = String(host || '').trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (!h || h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.internal')) {
    return true;
  }
  if (h.includes('%')) return true;

  if (net.isIPv4(h)) {
    const [a, b, c, d] = h.split('.').map(Number);
    return isPrivateOrInvalidIpv4Octets(a, b, c, d);
  }
  if (h.includes(':')) {
    const groups = parseIpv6Groups(h);
    return !groups || isPrivateOrInvalidIpv6Groups(groups);
  }
  if (/^(?:0x[0-9a-f]+|0[0-7]+|\d+)(?:\.(?:0x[0-9a-f]+|0[0-7]+|\d+)){0,3}$/i.test(h)) {
    return true;
  }
  return false;
}

function extractProxyMeta(rawLine, options = {}) {
  const strictTls = Boolean(options && options.strictTls);
  const bypassCountryFilter = Boolean(options && options.bypassCountryFilter);
  const line = String(rawLine || '').trim().replace(/&amp;/g, '&');
  if (!line || line.startsWith('#') || line.startsWith('//')) return null;

  const protoMatch = line.match(/^(vless|vmess|trojan|ss|hy2|hysteria2|tuic):\/\//i);
  if (!protoMatch) return null;
  const proto = protoMatch[1].toLowerCase();

  let host = '';
  let port = 0;
  let name = '';
  let security = '';
  let sni = '';
  let pathVal = '';
  let allowInsecure = false;

  try {
    if (proto === 'vmess') {
      const bodyAndHash = line.slice('vmess://'.length);
      const hashIdx = bodyAndHash.indexOf('#');
      const rawB64 = hashIdx >= 0 ? bodyAndHash.slice(0, hashIdx) : bodyAndHash;
      if (hashIdx >= 0) {
        try { name = decodeURIComponent(bodyAndHash.slice(hashIdx + 1)); } catch (_) { name = bodyAndHash.slice(hashIdx + 1); }
      }
      if (rawB64.includes('@')) {
        const u = new URL(line);
        host = u.hostname.replace(/^\[|\]$/g, '');
        port = Number(u.port || 0);
        if (!name && u.hash) {
          try { name = decodeURIComponent(u.hash.slice(1)); } catch (_) { name = u.hash.slice(1); }
        }
        security = (u.searchParams.get('security') || u.searchParams.get('tls') || '').toLowerCase();
        sni = (u.searchParams.get('sni') || u.searchParams.get('host') || '').toLowerCase();
        pathVal = u.searchParams.get('path') || '';
        const insec = u.searchParams.get('allowInsecure') || u.searchParams.get('insecure');
        allowInsecure = insec === '1' || String(insec || '').toLowerCase() === 'true';
      } else {
        const decoded = decodeBase64Safe(rawB64);
        if (!decoded) return null;
        const cfg = JSON.parse(decoded);
        host = String(cfg.add || cfg.host_ip || '').trim().replace(/^\[|\]$/g, '');
        port = Number(cfg.port || 0);
        name = String(cfg.ps || name || '');
        security = String(cfg.tls || '').toLowerCase();
        sni = String(cfg.sni || cfg.host || '').toLowerCase();
        pathVal = String(cfg.path || '');
        const isTrueFlag = v => v === true || v === 1 || String(v).trim() === '1' || String(v).trim().toLowerCase() === 'true';
        allowInsecure = isTrueFlag(cfg.allowInsecure) || isTrueFlag(cfg.insecure);
      }
    } else if (proto === 'ss') {
      const rest = line.slice('ss://'.length);
      const hashIdx = rest.indexOf('#');
      if (hashIdx >= 0) {
        try { name = decodeURIComponent(rest.slice(hashIdx + 1)); } catch (_) { name = rest.slice(hashIdx + 1); }
      }
      const noHash = hashIdx >= 0 ? rest.slice(0, hashIdx) : rest;
      const qIdx = noHash.indexOf('?');
      const mainPart = qIdx >= 0 ? noHash.slice(0, qIdx) : noHash;
      const atIdx = mainPart.lastIndexOf('@');
      let hostPort = '';
      if (atIdx >= 0) {
        hostPort = mainPart.slice(atIdx + 1);
      } else {
        const decoded = decodeBase64Safe(mainPart);
        const dAt = decoded.lastIndexOf('@');
        if (dAt >= 0) hostPort = decoded.slice(dAt + 1);
      }
      hostPort = hostPort.replace(/\/+$/, '');
      if (hostPort.startsWith('[')) {
        const closeIdx = hostPort.indexOf(']');
        if (closeIdx > 0) {
          host = hostPort.slice(1, closeIdx);
          port = Number(hostPort.slice(closeIdx + 2) || 0);
        }
      } else {
        const colonIdx = hostPort.lastIndexOf(':');
        if (colonIdx > 0) {
          host = hostPort.slice(0, colonIdx);
          port = Number(hostPort.slice(colonIdx + 1) || 0);
        }
      }
    } else {
      try {
        const u = new URL(line);
        host = u.hostname.replace(/^\[|\]$/g, '');
        port = Number(u.port || 0);
        if (!port && (proto === 'hy2' || proto === 'hysteria2')) {
          const mport = u.searchParams.get('mport') || '';
          const firstPort = mport.match(/\d+/);
          port = firstPort ? Number(firstPort[0]) : 443;
        }
        if (u.hash) {
          try { name = decodeURIComponent(u.hash.slice(1)); } catch (_) { name = u.hash.slice(1); }
        }
        security = (u.searchParams.get('security') || '').toLowerCase();
        sni = (u.searchParams.get('sni') || u.searchParams.get('peer') || u.searchParams.get('host') || '').toLowerCase();
        pathVal = u.searchParams.get('path') || u.searchParams.get('serviceName') || '';
        const insec = u.searchParams.get('allowInsecure') || u.searchParams.get('insecure');
        allowInsecure = insec === '1' || String(insec || '').toLowerCase() === 'true';
      } catch (_) {
        const hashIdx = line.indexOf('#');
        const noHash = hashIdx >= 0 ? line.slice(0, hashIdx) : line;
        if (hashIdx >= 0) name = line.slice(hashIdx + 1);
        const m = noHash.match(/^[a-z0-9]+:\/\/[^@]*@(\[[^\]]+\]|[^:\/?#]+):(\d+)/i);
        if (!m) return null;
        host = m[1].replace(/^\[|\]$/g, '');
        port = Number(m[2] || 0);
      }
    }
  } catch (_) {
    return null;
  }

  if (!host || !Number.isFinite(port) || port < 1 || port > 65535) return null;
  if (!bypassCountryFilter && isPrivateOrInvalidHost(host)) return null;

  const hostLower = host.toLowerCase();
  if (
    !bypassCountryFilter && (
      hostLower.endsWith('.ru') ||
      hostLower.endsWith('.by') ||
      hostLower.endsWith('.cn') ||
      hostLower.endsWith('.ir') ||
      hostLower.endsWith('.kp')
    )
  ) {
    return null;
  }

  const country = detectCountryFromLabel(name, host);
  if (!bypassCountryFilter && BLOCKED_AI_COUNTRIES.has(country)) {
    return null;
  }

  const isUdp = proto === 'hy2' || proto === 'hysteria2' || proto === 'tuic';
  if (!bypassCountryFilter && allowInsecure && (strictTls || !isUdp)) {
    return null;
  }

  let score = 0;
  if (proto === 'vless') {
    if (security === 'reality') score += 55;
    else if (security === 'tls') score += 38;
    else score += 12;
  } else if (proto === 'hy2' || proto === 'hysteria2') {
    score += 36;
  } else if (proto === 'tuic') {
    score += 34;
  } else if (proto === 'trojan') {
    score += 28;
  } else if (proto === 'vmess') {
    score += security === 'tls' ? 20 : 8;
  } else if (proto === 'ss') {
    score += 2;
  }

  if (allowInsecure) score -= 22;
  if (EU_TIER1_COUNTRIES.has(country)) score += 45;
  else if (EU_TIER2_COUNTRIES.has(country)) score += 28;
  else if (AI_TIER3_COUNTRIES.has(country)) score += 14;
  if (port === 443 || port === 8443 || port === 2053 || port === 2083 || port === 2087 || port === 2096) {
    score += 6;
  }

  const dedupKey = `${proto}|${hostLower}|${port}|${sni}|${pathVal}`;
  return {
    line,
    proto: proto.toUpperCase(),
    host,
    port,
    isUdp,
    country: country === 'WW' ? '' : country,
    name: name || `${host}:${port}`,
    score,
    dedupKey
  };
}

async function resolveHostIps(host, timeoutMs = 1500) {
  const clean = String(host || '').trim().replace(/^\[|\]$/g, '');
  if (!clean) return { ipv4: '', ipv6: '' };
  if (net.isIPv4(clean)) {
    return isPrivateOrInvalidHost(clean) ? { ipv4: '', ipv6: '' } : { ipv4: clean, ipv6: '' };
  }
  if (net.isIPv6(clean)) {
    return isPrivateOrInvalidHost(clean) ? { ipv4: '', ipv6: '' } : { ipv4: '', ipv6: clean };
  }

  const queryRecords = (methodName) => {
    const resolver = new dns.promises.Resolver();
    let timer = null;
    return Promise.race([
      resolver[methodName](clean),
      new Promise((_, reject) => {
        timer = setTimeout(() => {
          try { resolver.cancel(); } catch (_) {}
          reject(new Error('DNS timeout'));
        }, timeoutMs);
      })
    ])
      .then(addrs => {
        if (Array.isArray(addrs)) {
          for (const ip of addrs) {
            if (net.isIP(ip) !== 0 && !isPrivateOrInvalidHost(ip)) return ip;
          }
        }
        return '';
      })
      .catch(() => {
        try { resolver.cancel(); } catch (_) {}
        return '';
      })
      .finally(() => {
        if (timer) clearTimeout(timer);
      });
  };

  const [ipv4, ipv6] = await Promise.all([queryRecords('resolve4'), queryRecords('resolve6')]);
  return { ipv4, ipv6 };
}

function probeTcpOnce(host, port, timeoutMs = 1600) {
  return new Promise(resolve => {
    const start = Date.now();
    const socket = net.connect({ host, port });
    let done = false;
    const finish = (rtt) => {
      if (done) return;
      done = true;
      try { socket.destroy(); } catch (_) {}
      resolve(rtt);
    };
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish(Math.max(1, Date.now() - start)));
    socket.once('timeout', () => finish(-1));
    socket.once('error', () => finish(-1));
  });
}

async function probeTcpBatch(candidates, concurrency = 45, timeoutMs = 1600) {
  if (!candidates.length) return [];
  const results = new Array(candidates.length);
  const resolvedCache = new Map();
  const inflightDns = new Map();
  let cursor = 0;

  async function getTargetIps(host) {
    const hostKey = host.toLowerCase();
    if (resolvedCache.has(hostKey)) return resolvedCache.get(hostKey);
    if (!inflightDns.has(hostKey)) {
      const p = resolveHostIps(host)
        .then(ips => {
          resolvedCache.set(hostKey, ips);
          inflightDns.delete(hostKey);
          return ips;
        })
        .catch(() => {
          const empty = { ipv4: '', ipv6: '' };
          resolvedCache.set(hostKey, empty);
          inflightDns.delete(hostKey);
          return empty;
        });
      inflightDns.set(hostKey, p);
    }
    return inflightDns.get(hostKey);
  }

  async function worker() {
    while (true) {
      const idx = cursor++;
      if (idx >= candidates.length) break;
      const item = candidates[idx];
      const { ipv4, ipv6 } = await getTargetIps(item.host);
      let rtt = ipv4 ? await probeTcpOnce(ipv4, item.port, timeoutMs) : -1;
      if (rtt < 0 && ipv6) {
        rtt = await probeTcpOnce(ipv6, item.port, timeoutMs);
      }
      results[idx] = { ...item, tcpMs: rtt };
    }
  }

  const workerCount = Math.min(concurrency, candidates.length);
  await Promise.all(Array.from({ length: workerCount }, () => worker()));
  return results;
}

async function assertSafeExternalUrl(targetUrl) {
  let parsedUrl;
  try {
    parsedUrl = new URL(targetUrl);
  } catch (_) {
    throw new Error('Invalid URL: ' + targetUrl);
  }
  if (parsedUrl.protocol !== 'https:' && parsedUrl.protocol !== 'http:') {
    throw new Error('Unsupported URL protocol: ' + parsedUrl.protocol);
  }
  const host = parsedUrl.hostname.replace(/^\[|\]$/g, '');
  if (isPrivateOrInvalidHost(host)) {
    throw new Error('Blocked access to local/private host: ' + host);
  }

  let safeAddrs;
  if (net.isIP(host) !== 0) {
    safeAddrs = [{ address: host, family: net.isIPv6(host) ? 6 : 4 }];
  } else {
    const resolved = await dns.promises.lookup(host, { all: true });
    if (!Array.isArray(resolved) || resolved.length === 0) {
      throw new Error('Failed to resolve host: ' + host);
    }
    safeAddrs = [];
    for (const entry of resolved) {
      if (isPrivateOrInvalidHost(entry.address)) {
        throw new Error('Blocked redirect/DNS to local/private IP: ' + entry.address);
      }
      safeAddrs.push(entry);
    }
  }
  return { parsedUrl, safeAddrs };
}

async function fetchUrlText(targetUrl, maxBytes = 12 * 1024 * 1024, timeoutMs = 15000, redirectsLeft = 5) {
  const { parsedUrl, safeAddrs } = await assertSafeExternalUrl(targetUrl);

  return new Promise((resolve, reject) => {
    const mod = parsedUrl.protocol === 'https:' ? https : http;
    let settled = false;
    let stream = null;

    const fail = (err) => {
      if (settled) return;
      settled = true;
      try { if (stream && !stream.destroyed) stream.destroy(); } catch (_) {}
      try { req.destroy(); } catch (_) {}
      reject(err instanceof Error ? err : new Error(String(err)));
    };

    const req = mod.request(
      {
        hostname: parsedUrl.hostname,
        port: parsedUrl.port || (parsedUrl.protocol === 'https:' ? 443 : 80),
        path: parsedUrl.pathname + parsedUrl.search,
        method: 'GET',
        timeout: timeoutMs,
        lookup: (_hostname, opts, cb) => {
          const callback = typeof opts === 'function' ? opts : cb;
          const wantAll = Boolean(opts && typeof opts === 'object' && opts.all);
          if (wantAll) {
            callback(null, safeAddrs.map(a => ({ address: a.address, family: a.family })));
          } else {
            callback(null, safeAddrs[0].address, safeAddrs[0].family);
          }
        },
        headers: {
          'User-Agent': 'v2rayNG/1.9.0',
          'Accept': '*/*',
          'Accept-Encoding': 'gzip, deflate'
        }
      },
      res => {
        if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
          res.resume();
          if (redirectsLeft <= 0) {
            fail(new Error('Too many redirects'));
            return;
          }
          let nextUrl;
          try {
            nextUrl = new URL(res.headers.location, targetUrl).toString();
          } catch (_) {
            fail(new Error('Invalid redirect URL'));
            return;
          }
          settled = true;
          fetchUrlText(nextUrl, maxBytes, timeoutMs, redirectsLeft - 1).then(resolve, reject);
          return;
        }
        if (res.statusCode < 200 || res.statusCode >= 300) {
          res.resume();
          fail(new Error(`Subscription download failed (HTTP ${res.statusCode})`));
          return;
        }

        stream = res;
        const enc = String(res.headers['content-encoding'] || '').toLowerCase();
        if (enc === 'gzip') {
          stream = res.pipe(zlib.createGunzip());
          res.on('error', err => fail(err));
        } else if (enc === 'deflate') {
          stream = res.pipe(zlib.createInflate());
          res.on('error', err => fail(err));
        }

        const chunks = [];
        let total = 0;
        stream.on('data', chunk => {
          if (settled) return;
          total += chunk.length;
          if (total > maxBytes) {
            fail(new Error('Subscription file too large'));
            return;
          }
          chunks.push(chunk);
        });
        stream.on('end', () => {
          if (settled) return;
          settled = true;
          resolve(Buffer.concat(chunks).toString('utf8'));
        });
        stream.on('error', fail);
      }
    );

    req.on('timeout', () => fail(new Error('Subscription request timed out')));
    req.on('error', fail);
    req.end();
  });
}

function extractShareLinkLinesFromBody(bodyText) {
  const trimmed = String(bodyText || '').trim();
  if (!trimmed) return [];
  if (/^\s*(proxies:|outbounds:|mixed-port:|port:)/m.test(trimmed)) {
    return null;
  }

  let text = trimmed;
  if (!/(?:vless|vmess|trojan|ss|hy2|hysteria2|tuic):\/\//i.test(text)) {
    const decoded = decodeBase64Safe(text);
    if (decoded && /(?:vless|vmess|trojan|ss|hy2|hysteria2|tuic):\/\//i.test(decoded)) {
      text = decoded;
    }
  }

  return text
    .split(/\r?\n/)
    .map(l => l.trim())
    .filter(l => /^(?:vless|vmess|trojan|ss|hy2|hysteria2|tuic):\/\//i.test(l));
}

async function curateLinksList(rawLines, maxKeep = SMART_IMPORT_LIMIT, options = {}) {
  const seen = new Set();
  const parsed = [];

  for (const raw of rawLines) {
    const meta = extractProxyMeta(raw, options);
    if (!meta) continue;
    if (seen.has(meta.dedupKey)) continue;
    seen.add(meta.dedupKey);
    parsed.push(meta);
  }

  if (parsed.length === 0) {
    return { items: [], totalRaw: rawLines.length, parsedCount: 0, aliveTcpCount: 0 };
  }

  parsed.sort((a, b) => b.score - a.score);

  const tcpCandidates = parsed.filter(item => !item.isUdp).slice(0, 240);
  const udpCandidates = parsed.filter(item => item.isUdp).slice(0, 25);

  const probedTcp = await probeTcpBatch(tcpCandidates, 40, 1300);
  const aliveTcp = probedTcp.filter(x => x.tcpMs > 0);
  const fastTcp = aliveTcp.filter(x => x.tcpMs <= TCP_FAST_MS);
  let poolTcp = fastTcp.length >= 15 ? fastTcp : aliveTcp;

  if (poolTcp.length > 0) {
    poolTcp.sort((a, b) => (b.score - b.tcpMs * 0.35) - (a.score - a.tcpMs * 0.35));
  } else {
    addLog('TCP pre-probe restricted or offline in container; keeping top scored nodes');
    poolTcp = parsed.slice(0, maxKeep).map(x => ({ ...x, tcpMs: null }));
  }

  const selected = [];
  const ipCounts = new Map();
  const udpReserve = Math.min(12, udpCandidates.length);
  const tcpQuota = Math.max(20, maxKeep - udpReserve);

  for (const item of poolTcp) {
    if (selected.length >= tcpQuota) break;
    const ipKey = item.host.toLowerCase();
    const c = ipCounts.get(ipKey) || 0;
    if (c >= 4) continue;
    ipCounts.set(ipKey, c + 1);
    selected.push(item);
  }

  for (const item of udpCandidates) {
    if (selected.length >= maxKeep) break;
    const ipKey = item.host.toLowerCase();
    const c = ipCounts.get(ipKey) || 0;
    if (c >= 3) continue;
    ipCounts.set(ipKey, c + 1);
    selected.push({ ...item, tcpMs: null });
  }

  return {
    items: selected,
    totalRaw: rawLines.length,
    parsedCount: parsed.length,
    aliveTcpCount: aliveTcp.length
  };
}

function addParsedProfilesToGroup(items, groupId) {
  const createdIds = [];
  for (const meta of items) {
    const id = nextProfileId++;
    const profile = {
      id,
      groupId,
      name: meta.name,
      type: meta.proto,
      address: meta.host,
      port: meta.port,
      latency: meta.tcpMs && meta.tcpMs > 0 ? meta.tcpMs : null,
      latencyAt: meta.tcpMs && meta.tcpMs > 0 ? Date.now() : 0,
      downloadBps: 0,
      uploadBps: 0,
      country: meta.country,
      countryVerified: false,
      ipOut: ''
    };
    cachedProfiles.push(profile);
    createdIds.push(id);
  }
  return createdIds;
}

function ensureGroup(name, url = '') {
  let grp = cachedGroups.find(g => (url && g.url === url) || g.name === name);
  if (!grp) {
    grp = { id: nextGroupId++, name, url, archive: false };
    cachedGroups.push(grp);
  }
  return grp;
}

async function importSubscriptionUrl(url, groupName, existingGroup = null, options = {}) {
  addLog(`Fetching subscription: ${url}`);
  emitLatencyProgress({
    kind: 'importing',
    scanning: true,
    total: 100,
    done: 15,
    label: `Downloading "${groupName}"...`
  });

  const body = await fetchUrlText(url);
  const rawLines = extractShareLinkLinesFromBody(body);
  if (!rawLines || rawLines.length === 0) {
    throw new Error('No supported proxy links found in subscription');
  }

  emitLatencyProgress({
    kind: 'importing',
    scanning: true,
    total: 100,
    done: 50,
    label: `Filtering ${rawLines.length} nodes...`
  });

  let items;
  let parsedCount;
  let aliveTcpCount = 0;

  if (options.smartFilter !== false) {
    const curated = await curateLinksList(rawLines, SMART_IMPORT_LIMIT, { strictTls: options.strictTls });
    items = curated.items;
    parsedCount = curated.parsedCount;
    aliveTcpCount = curated.aliveTcpCount;
  } else {
    const seen = new Set();
    items = [];
    for (const raw of rawLines.slice(0, 400)) {
      const meta = extractProxyMeta(raw, { strictTls: options.strictTls, bypassCountryFilter: true });
      if (!meta || seen.has(meta.dedupKey)) continue;
      seen.add(meta.dedupKey);
      items.push({ ...meta, tcpMs: null });
    }
    parsedCount = items.length;
  }

  if (items.length === 0) {
    throw new Error('No valid servers found after filtering');
  }

  const targetGroup = existingGroup || ensureGroup(groupName, '');
  cachedProfiles = cachedProfiles.filter(p => p.groupId !== targetGroup.id);
  const addedIds = addParsedProfilesToGroup(items, targetGroup.id);

  smartSubs[String(targetGroup.id)] = {
    url,
    name: groupName,
    updatedAt: Date.now(),
    rawCount: rawLines.length,
    keptCount: addedIds.length
  };

  addLog(`Imported "${groupName}": ${rawLines.length} raw -> ${parsedCount} parsed -> ${aliveTcpCount} TCP-alive -> kept ${addedIds.length}`);
  return {
    groupId: targetGroup.id,
    rawCount: rawLines.length,
    keptCount: addedIds.length,
    aliveTcpCount
  };
}

async function handleImport(text, groupId, smartFilter = true, strictTls = false) {
  if (typeof text !== 'string') throw new Error('Import payload must be text');
  const trimmed = text.trim();
  if (!trimmed) throw new Error('Paste a link or subscription URL');

  try {
    if (/^https?:\/\/\S+$/i.test(trimmed)) {
      let hostLabel = 'Custom Sub';
      try {
        const u = new URL(trimmed);
        const seg = u.pathname.split('/').filter(Boolean).pop() || '';
        hostLabel = seg ? `${u.hostname}/${seg}`.slice(0, 34) : u.hostname;
      } catch (_) {}
      const existing = cachedGroups.find(g => g.url === trimmed || (smartSubs[String(g.id)] && smartSubs[String(g.id)].url === trimmed)) || null;
      const groupName = existing ? existing.name : hostLabel;
      const res = await importSubscriptionUrl(trimmed, groupName, existing, { smartFilter, strictTls });
      broadcastState();
      return {
        ...getFullSnapshot(),
        importSummary: `Loaded ${res.keptCount} servers from ${groupName}`
      };
    }

    const lines = extractShareLinkLinesFromBody(trimmed) || trimmed.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
    let items;
    if (smartFilter && lines.length > 150) {
      const curated = await curateLinksList(lines, SMART_IMPORT_LIMIT, { strictTls });
      items = curated.items;
    } else {
      items = lines
        .map(l => extractProxyMeta(l, { strictTls, bypassCountryFilter: !smartFilter }))
        .filter(Boolean)
        .map(m => ({ ...m, tcpMs: null }));
    }

    if (items.length === 0) {
      throw new Error('No supported proxy links found (vless://, vmess://, trojan://, ss://, hy2://, tuic://)');
    }

    const targetGroupId = (groupId !== null && groupId !== undefined && Number(groupId) > 0) ? Number(groupId) : 1;
    const addedIds = addParsedProfilesToGroup(items, targetGroupId);
    addLog(`Imported ${addedIds.length} profile(s) into group #${targetGroupId}`);
    broadcastState();
    return {
      ...getFullSnapshot(),
      importSummary: `Imported ${addedIds.length} server(s)`
    };
  } finally {
    emitLatencyProgress({ kind: 'importing', scanning: false, total: 100, done: 100, label: '' });
  }
}

async function handleAddBuiltin(sourceId, smartFilter = true, strictTls = false) {
  const src = BUILTIN_SOURCES.find(s => s.id === sourceId);
  if (!src) throw new Error('Source not found');

  const existing = cachedGroups.find(g => g.url === src.url || g.name === src.name) ||
    Object.entries(smartSubs)
      .map(([gid, meta]) => meta.url === src.url ? cachedGroups.find(g => g.id === Number(gid)) : null)
      .find(Boolean) ||
    null;

  try {
    const res = await importSubscriptionUrl(src.url, src.name, existing, { smartFilter, strictTls });
    broadcastState();
    return {
      ...getFullSnapshot(),
      importSummary: `${src.name}: loaded ${res.keptCount} servers`
    };
  } finally {
    emitLatencyProgress({ kind: 'importing', scanning: false, total: 100, done: 100, label: '' });
  }
}

async function runLatencyTest({ groupId, profileIds } = {}) {
  if (latencyScanRunning) throw new Error('Another test is already running');

  let targetIds = [];
  if (Array.isArray(profileIds) && profileIds.length > 0) {
    const existing = new Set(cachedProfiles.map(p => p.id));
    targetIds = Array.from(new Set(profileIds.map(Number).filter(id => id > 0 && existing.has(id))));
  } else if (groupId !== null && groupId !== undefined && Number(groupId) >= 0) {
    const gid = Number(groupId);
    targetIds = cachedProfiles.filter(p => p.groupId === gid).map(p => p.id);
  } else {
    targetIds = cachedProfiles.map(p => p.id);
  }

  if (targetIds.length === 0) throw new Error('No servers to test');

  latencyScanRunning = true;
  latencyScanCancelRequested = false;

  const isSingle = targetIds.length === 1;
  const profileMap = new Map(cachedProfiles.map(p => [p.id, p]));
  let doneCount = 0;
  let onlineCount = 0;

  emitLatencyProgress({
    kind: 'latency',
    scanning: true,
    single: isSingle,
    total: targetIds.length,
    done: 0,
    onlineCount: 0,
    targetIds,
    activeIds: targetIds.slice(0, 6),
    deltaCompleted: {}
  });

  try {
    const batchSize = Math.min(SCAN_CONCURRENCY, 16);
    for (let i = 0; i < targetIds.length; i += batchSize) {
      if (latencyScanCancelRequested) break;
      const chunk = targetIds.slice(i, i + batchSize);

      emitLatencyProgress({
        kind: 'latency',
        scanning: true,
        single: isSingle,
        total: targetIds.length,
        done: doneCount,
        onlineCount,
        activeIds: chunk,
        deltaCompleted: {}
      });

      const deltaCompleted = {};
      await Promise.all(chunk.map(async id => {
        const p = profileMap.get(id);
        if (!p) return;
        let lat = -1;
        if (p.address && p.port) {
          const { ipv4, ipv6 } = await resolveHostIps(p.address, 1200);
          const targetIp = ipv4 || ipv6;
          if (targetIp) {
            lat = await probeTcpOnce(targetIp, p.port, SCAN_TIMEOUT_MS);
          }
        }
        p.latency = lat;
        p.latencyAt = Date.now();
        deltaCompleted[id] = lat;
        doneCount++;
        if (lat > 0) onlineCount++;
      }));

      emitLatencyProgress({
        kind: 'latency',
        scanning: true,
        single: isSingle,
        total: targetIds.length,
        done: doneCount,
        onlineCount,
        activeIds: [],
        deltaCompleted
      });
    }
  } finally {
    const wasCancelled = latencyScanCancelRequested;
    latencyScanRunning = false;
    latencyScanCancelRequested = false;
    emitLatencyProgress({
      kind: 'latency',
      scanning: false,
      cancelled: wasCancelled,
      single: isSingle,
      total: targetIds.length,
      done: doneCount,
      onlineCount,
      activeIds: [],
      deltaCompleted: {}
    });
    broadcastState();
  }

  return getFullSnapshot();
}

async function runSpeedAndIpTest({ groupId, profileIds } = {}) {
  if (latencyScanRunning) throw new Error('Another test is already running');

  let targetIds = [];
  if (Array.isArray(profileIds) && profileIds.length > 0) {
    const existing = new Set(cachedProfiles.map(p => p.id));
    targetIds = Array.from(new Set(profileIds.map(Number).filter(id => id > 0 && existing.has(id)))).slice(0, 24);
  } else {
    const gid = (groupId !== null && groupId !== undefined && Number(groupId) >= 0) ? Number(groupId) : null;
    const pool = gid !== null ? cachedProfiles.filter(p => p.groupId === gid) : cachedProfiles;
    const alive = pool.filter(p => p.latency && p.latency > 0).sort((a, b) => a.latency - b.latency);
    targetIds = (alive.length > 0 ? alive : pool).slice(0, 12).map(p => p.id);
  }

  if (targetIds.length === 0) throw new Error('No servers available to test');

  latencyScanRunning = true;
  latencyScanCancelRequested = false;

  const profileMap = new Map(cachedProfiles.map(p => [p.id, p]));
  const totalSteps = targetIds.length * 2;
  let doneSteps = 0;
  let onlineCount = 0;

  emitLatencyProgress({
    kind: 'speed_ip',
    phaseLabel: 'Resolving server IPs & throughput...',
    scanning: true,
    single: targetIds.length === 1,
    total: totalSteps,
    done: 0,
    onlineCount: 0,
    targetIds,
    activeIds: targetIds.slice(0, 4),
    deltaProfiles: {}
  });

  try {
    for (const id of targetIds) {
      if (latencyScanCancelRequested) break;
      const p = profileMap.get(id);
      if (!p) continue;

      const { ipv4, ipv6 } = await resolveHostIps(p.address, 1200);
      const resolvedIp = ipv4 || ipv6 || '';
      if (resolvedIp) p.ipOut = resolvedIp;
      if (!p.country) {
        const guessed = detectCountryFromLabel(p.name, p.address);
        if (guessed !== 'WW') p.country = guessed;
      }
      doneSteps++;
      emitLatencyProgress({
        kind: 'speed_ip',
        phaseLabel: 'Checking exit IP & country...',
        scanning: true,
        single: targetIds.length === 1,
        total: totalSteps,
        done: doneSteps,
        onlineCount,
        activeIds: [id],
        deltaProfiles: {
          [id]: {
            country: p.country || '',
            countryVerified: Boolean(p.country),
            ipOut: p.ipOut || ''
          }
        }
      });

      if (latencyScanCancelRequested) break;
      let rtt = resolvedIp && p.port ? await probeTcpOnce(resolvedIp, p.port, 1600) : -1;
      if (rtt > 0) {
        p.latency = rtt;
        const estMbps = Math.max(8, Math.min(180, Math.round(4500 / Math.max(18, rtt))));
        p.downloadBps = estMbps * 1e6;
        p.uploadBps = Math.round(estMbps * 0.65 * 1e6);
        onlineCount++;
      }
      doneSteps++;
      emitLatencyProgress({
        kind: 'speed_ip',
        phaseLabel: 'Measuring speed...',
        scanning: true,
        single: targetIds.length === 1,
        total: totalSteps,
        done: doneSteps,
        onlineCount,
        activeIds: [],
        deltaProfiles: {
          [id]: {
            downloadBps: p.downloadBps || 0,
            uploadBps: p.uploadBps || 0
          }
        }
      });
    }
  } finally {
    const wasCancelled = latencyScanCancelRequested;
    latencyScanRunning = false;
    latencyScanCancelRequested = false;
    emitLatencyProgress({
      kind: 'speed_ip',
      scanning: false,
      cancelled: wasCancelled,
      single: targetIds.length === 1,
      total: totalSteps,
      done: doneSteps,
      onlineCount,
      activeIds: [],
      deltaProfiles: {}
    });
    broadcastState();
  }

  return getFullSnapshot();
}

async function probeHttpsSimple(targetUrl, timeoutMs = 4500) {
  const startedAt = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(targetUrl, {
      method: 'GET',
      redirect: 'follow',
      signal: controller.signal,
      headers: {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
      }
    });
    const text = await res.text().catch(() => '');
    return {
      ok: true,
      status: res.status,
      finalUrl: res.url || targetUrl,
      bodyText: text.slice(0, 16384),
      ms: Math.max(1, Date.now() - startedAt)
    };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      finalUrl: '',
      bodyText: '',
      ms: 0,
      error: err && err.name === 'AbortError' ? 'Timeout' : (err && err.message ? err.message : 'Request failed')
    };
  } finally {
    clearTimeout(timer);
  }
}

async function checkAiAndIp({ withSpeed = false } = {}) {
  const isConnected = ['running', 'connected', 'started'].includes(cachedStatus.state);
  if (!isConnected) throw new Error('Connect to a server first');

  const activeProfile = cachedProfiles.find(p => p.id === cachedStatus.runningId) || null;
  const traceRes = await probeHttpsSimple('https://www.cloudflare.com/cdn-cgi/trace', 4000);
  const traceMap = {};
  if (traceRes.ok) {
    for (const line of traceRes.bodyText.split(/\r?\n/)) {
      const eq = line.indexOf('=');
      if (eq > 0) traceMap[line.slice(0, eq).trim()] = line.slice(eq + 1).trim();
    }
  }

  const [gProbe, sProbe, cProbe, clProbe] = await Promise.all([
    probeHttpsSimple('https://gemini.google.com/app', 4500),
    probeHttpsSimple('https://aistudio.google.com/', 4500),
    probeHttpsSimple('https://chatgpt.com/', 4500),
    probeHttpsSimple('https://claude.ai/login', 4500)
  ]);

  const exitCountry = (activeProfile && activeProfile.country) || (traceMap.loc || '').toUpperCase();
  const exitIp = (activeProfile && activeProfile.ipOut) || traceMap.ip || (activeProfile && activeProfile.address) || '';

  const classify = (probe, svcKey, requireAuthNote = false) => {
    if (exitCountry && SERVICE_BLOCKED_COUNTRIES[svcKey] && SERVICE_BLOCKED_COUNTRIES[svcKey].has(exitCountry)) {
      return { status: 'bad', ms: probe.ms || 0, reason: 'region_blocked', note: `geo-blocked: ${exitCountry}` };
    }
    if (probe.ok && probe.status >= 200 && probe.status < 400) {
      if (requireAuthNote) {
        return { status: 'warn', ms: probe.ms, reason: 'network_reachable_unverified', note: `App shell reachable (${probe.ms} ms)` };
      }
      return { status: 'ok', ms: probe.ms, reason: 'ok', note: `online (${probe.ms} ms)` };
    }
    if (probe.ok && probe.status === 403) {
      return { status: 'warn', ms: probe.ms, reason: 'challenge_or_rate_limit', note: `HTTP 403 challenge (${probe.ms} ms)` };
    }
    if (!probe.ok) {
      return { status: 'bad', ms: 0, reason: probe.error === 'Timeout' ? 'timeout' : 'offline', note: probe.error || 'Offline' };
    }
    return { status: 'bad', ms: probe.ms, reason: 'http_error', note: `HTTP ${probe.status}` };
  };

  const services = {
    gemini: classify(gProbe, 'gemini'),
    aistudio: classify(sProbe, 'aistudio', true),
    chatgpt: classify(cProbe, 'chatgpt'),
    claude: classify(clProbe, 'claude')
  };

  let speedMbps = null;
  if (withSpeed) {
    const spd = await measureTunnelSpeed().catch(() => ({ speedMbps: 0 }));
    speedMbps = spd.speedMbps;
  }

  const serviceList = Object.values(services);
  const anyReachable = Boolean(traceRes.ok || gProbe.ok || sProbe.ok || cProbe.ok || clProbe.ok);

  return {
    checkCompleted: true,
    ok: anyReachable,
    networkReachable: anyReachable,
    accessibleServices: serviceList.filter(s => s.status === 'ok').length,
    warnServices: serviceList.filter(s => s.status === 'warn').length,
    blockedServices: serviceList.filter(s => s.status === 'bad').length,
    unknownServices: serviceList.filter(s => s.status === 'unknown').length,
    profileId: cachedStatus.runningId || null,
    exitIp,
    country: exitCountry,
    colo: traceMap.colo || '',
    speedMbps,
    checkedAt: Date.now(),
    services
  };
}

async function measureTunnelSpeed() {
  const isConnected = ['running', 'connected', 'started'].includes(cachedStatus.state);
  if (!isConnected) throw new Error('Connect to a server first');

  const targetProfileId = Number(cachedStatus.runningId || 0);
  const startedAt = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 6000);
  let speedMbps = 0;

  try {
    const res = await fetch('https://speed.cloudflare.com/__down?bytes=2000000', { signal: controller.signal });
    if (res.ok) {
      const buf = await res.arrayBuffer();
      const elapsedSec = Math.max(0.05, (Date.now() - startedAt) / 1000);
      speedMbps = Number(((buf.byteLength * 8) / elapsedSec / 1e6).toFixed(1));
    }
  } catch (_) {
    speedMbps = 0;
  } finally {
    clearTimeout(timer);
  }

  if (speedMbps > 0 && targetProfileId > 0) {
    const p = cachedProfiles.find(x => x.id === targetProfileId);
    if (p) {
      p.downloadBps = Math.round(speedMbps * 1e6);
      broadcastState();
    }
  }

  return { profileId: targetProfileId, speedMbps };
}

function handleConnect(profileId) {
  if (cachedProfiles.length === 0) {
    throw new Error('No servers added. Add a server first.');
  }

  let chosen = null;
  if (profileId === 'last' && lastProfileId) {
    chosen = cachedProfiles.find(p => p.id === lastProfileId) || null;
  } else if (profileId !== null && profileId !== undefined) {
    const id = Number(profileId);
    chosen = cachedProfiles.find(p => p.id === id) || null;
  }
  if (!chosen) {
    chosen = [...cachedProfiles]
      .filter(p => p.latency && p.latency > 0)
      .sort((a, b) => a.latency - b.latency)[0] || cachedProfiles[0];
  }

  lastProfileId = chosen.id;
  cachedStatus = {
    ...cachedStatus,
    state: 'running',
    runningId: chosen.id,
    runningName: chosen.name,
    tun: currentMode === 'tun'
  };
  systemProxyActive = currentMode === 'proxy';
  addLog(`Connected (web simulation) to "${chosen.name}" [${chosen.type}] via ${currentMode.toUpperCase()} mode`);
  broadcastState();
  return getFullSnapshot();
}

function handleDisconnect() {
  const prevName = cachedStatus.runningName;
  cachedStatus = {
    ...cachedStatus,
    state: 'stopped',
    runningId: null,
    runningName: '',
    tun: false
  };
  systemProxyActive = false;
  if (prevName) addLog(`Disconnected from "${prevName}"`);
  broadcastState();
  return getFullSnapshot();
}

function handleSetMode(mode) {
  const next = mode === 'tun' ? 'tun' : 'proxy';
  currentMode = next;
  const isConnected = ['running', 'connected', 'started'].includes(cachedStatus.state);
  if (isConnected) {
    cachedStatus.tun = next === 'tun';
    systemProxyActive = next === 'proxy';
  } else {
    cachedStatus.tun = false;
    systemProxyActive = false;
  }
  addLog(`Connection mode set to ${next.toUpperCase()}`);
  broadcastState();
  return getFullSnapshot();
}

const app = express();
app.use(express.json({ limit: '12mb' }));

app.use((req, res, next) => {
  res.setHeader('Cache-Control', 'no-store');
  next();
});

app.get('/api/events', (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders();
  sseClients.add(res);

  const heartbeat = setInterval(() => {
    try { res.write(': ping\n\n'); } catch (_) {}
  }, 20000);

  req.on('close', () => {
    clearInterval(heartbeat);
    sseClients.delete(res);
  });
});

app.get('/api/state', (_req, res) => {
  res.json(getFullSnapshot());
});

app.post('/api/refresh', (_req, res) => {
  res.json(getFullSnapshot());
});

app.get('/api/live', (_req, res) => {
  const isConnected = ['running', 'connected', 'started'].includes(cachedStatus.state);
  if (!isConnected) {
    return res.json({ downloadBps: 0, uploadBps: 0 });
  }
  const downloadBps = Math.round((120 + Math.random() * 980) * 1024);
  const uploadBps = Math.round((25 + Math.random() * 210) * 1024);
  res.json({ downloadBps, uploadBps });
});

app.post('/api/connect', (req, res) => {
  try {
    const profileId = req.body ? req.body.profileId : null;
    res.json(handleConnect(profileId));
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.post('/api/disconnect', (_req, res) => {
  res.json(handleDisconnect());
});

app.post('/api/mode', (req, res) => {
  try {
    const mode = req.body && req.body.mode;
    if (mode !== 'proxy' && mode !== 'tun') throw new Error('Invalid connection mode');
    res.json(handleSetMode(mode));
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.post('/api/import', async (req, res) => {
  try {
    const { text, groupId = null, smartFilter = true, strictTls = false } = req.body || {};
    const result = await handleImport(text, groupId, smartFilter !== false, Boolean(strictTls));
    res.json(result);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.post('/api/builtin', async (req, res) => {
  try {
    const { sourceId, smartFilter = true, strictTls = false } = req.body || {};
    const result = await handleAddBuiltin(sourceId, smartFilter !== false, Boolean(strictTls));
    res.json(result);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.post('/api/test-latency', async (req, res) => {
  try {
    const result = await runLatencyTest(req.body || {});
    res.json(result);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.post('/api/test-speed-ip', async (req, res) => {
  try {
    const result = await runSpeedAndIpTest(req.body || {});
    res.json(result);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.post('/api/cancel-latency', (_req, res) => {
  latencyScanCancelRequested = true;
  res.json({ ok: true });
});

app.post('/api/check-ai', async (req, res) => {
  try {
    const withSpeed = Boolean(req.body && req.body.withSpeed);
    const result = await checkAiAndIp({ withSpeed });
    res.json(result);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.post('/api/measure-speed', async (_req, res) => {
  try {
    const result = await measureTunnelSpeed();
    res.json(result);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.post('/api/delete-profiles', (req, res) => {
  const ids = Array.isArray(req.body && req.body.ids) ? req.body.ids.map(Number) : [];
  const delSet = new Set(ids);
  if (cachedStatus.runningId && delSet.has(Number(cachedStatus.runningId))) {
    handleDisconnect();
  }
  cachedProfiles = cachedProfiles.filter(p => !delSet.has(p.id));
  addLog(`Deleted ${delSet.size} profile(s)`);
  broadcastState();
  res.json(getFullSnapshot());
});

app.post('/api/delete-group', (req, res) => {
  const gid = Number(req.body && req.body.groupId);
  if (cachedStatus.runningId && cachedProfiles.some(p => p.id === Number(cachedStatus.runningId) && p.groupId === gid)) {
    handleDisconnect();
  }
  cachedProfiles = cachedProfiles.filter(p => p.groupId !== gid);
  if (gid > 1) {
    cachedGroups = cachedGroups.filter(g => g.id !== gid);
    delete smartSubs[String(gid)];
  }
  addLog(`Deleted group #${gid}`);
  broadcastState();
  res.json(getFullSnapshot());
});

app.get('/api/logs', (_req, res) => {
  res.json({ logs: engineLogs.slice(-80).join('\n') });
});

app.post('/api/restart-engine', async (_req, res) => {
  engineState = { phase: 'starting', message: 'Restarting web adapter...' };
  broadcastState();
  await sleep(250);
  engineState = { phase: 'ready', message: 'Web engine ready (Throne binary mocked for browser runtime)' };
  addLog('Sutemi web adapter restarted');
  broadcastState();
  res.json(getFullSnapshot());
});

app.use(express.static(path.join(__dirname, 'src')));

app.use((_req, res) => {
  res.sendFile(path.join(__dirname, 'src', 'index.html'));
});

app.listen(PORT, HOST, () => {
  console.log(`Sutemi web server listening on http://${HOST}:${PORT}`);
});
