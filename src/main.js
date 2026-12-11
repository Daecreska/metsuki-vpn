const { app, BrowserWindow, Tray, Menu, ipcMain, clipboard, nativeImage, session, net: electronNet, powerMonitor } = require('electron');
const path = require('path');
const fs = require('fs');
const zlib = require('zlib');
const net = require('net');
const http = require('http');
const https = require('https');
const { spawn, execFile, execFileSync } = require('child_process');
const dns = require('dns');
const { fileURLToPath } = require('url');
const { AsyncLocalStorage } = require('async_hooks');

const EXPECTED_INDEX_PATH = path.resolve(__dirname, 'index.html');

function isExpectedAppUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.startsWith('file://')) return false;
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'file:') return false;
    parsed.hash = '';
    parsed.search = '';
    const actualPath = path.resolve(fileURLToPath(parsed));
    return process.platform === 'win32'
      ? actualPath.toLowerCase() === EXPECTED_INDEX_PATH.toLowerCase()
      : actualPath === EXPECTED_INDEX_PATH;
  } catch (_) {
    return false;
  }
}

const API_ADDR = '127.0.0.1:9095';
const DEFAULT_PROXY_ENDPOINT = process.env.SUTEMI_SYSTEM_PROXY || process.env.THRONE_SYSTEM_PROXY || '127.0.0.1:2080';

const SCAN_CONCURRENCY = 24;
const SCAN_TIMEOUT_MS = 3500;
const MAX_PING_MS = 2200; // Порог для реального HTTPS-теста (generate_204), чтобы не выкидывать годные US/TLS на холодном старте
const TCP_FAST_MS = 250;  // Приоритетный TCP-порог на этапе пре-фильтра
const REAL_TEST_URL = 'https://www.gstatic.com/generate_204';
const SMART_IMPORT_LIMIT = 120;
const AUTO_PRUNE_TEST_LIMIT = 160;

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

let mainWindow = null;
let tray = null;
let throneProcess = null;
let isQuitting = false;
let cleaningUp = false;
let engineRestarting = false;
let engineState = { phase: 'starting', message: 'Starting Sutemi engine...' };
let currentMode = 'proxy';
let systemProxyActive = false;
let proxyEndpoint = DEFAULT_PROXY_ENDPOINT;
let engineLogs = [];
let cachedStatus = { state: 'stopped', runningId: null, runningName: '', tun: false, version: '', tunConflict: '', degraded: '', capabilities: null, inbound: null };
let cachedGroups = [];
let cachedProfiles = [];

let latencyScanRunning = false;
let latencyScanCancelRequested = false;
let activeLatencyJobId = null;
let activeLatencyPromise = null;
let scanWaiters = 0;

const exclusiveContext = new AsyncLocalStorage();
let mutationChain = Promise.resolve();
function runExclusive(fn) {
  if (exclusiveContext.getStore()) {
    return Promise.resolve().then(fn);
  }
  const run = mutationChain.then(
    () => exclusiveContext.run(true, fn),
    () => exclusiveContext.run(true, fn)
  );
  mutationChain = run.catch(() => {});
  return run;
}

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

function getPaths() {
  const projectRoot = path.resolve(__dirname, '..');
  const runtimeRoot = app.isPackaged
    ? path.join(process.resourcesPath, 'runtime')
    : path.join(projectRoot, 'runtime');
  const dataRoot = app.isPackaged
    ? app.getPath('userData')
    : path.join(projectRoot, 'data');

  return {
    throneExe: path.join(runtimeRoot, 'throne', 'Throne.exe'),
    thronectlExe: path.join(runtimeRoot, 'bin', 'thronectl.exe'),
    dataDir: path.join(dataRoot, 'throne'),
    keyFile: path.join(dataRoot, 'throne', 'config', 'api.key'),
    stateFile: path.join(dataRoot, 'ui-state.json')
  };
}

function readUiState() {
  try {
    const { stateFile } = getPaths();
    if (fs.existsSync(stateFile)) {
      const raw = fs.readFileSync(stateFile, 'utf8');
      if (!raw.trim()) return {};
      const parsed = JSON.parse(raw);
      return (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) ? parsed : {};
    }
  } catch (err) {
    addLog('Failed to read ui-state.json: ' + err.message);
  }
  return {};
}

function writeUiState(patch, { strict = false } = {}) {
  const { stateFile } = getPaths();
  const tmpFile = `${stateFile}.${process.pid}.${Date.now()}.tmp`;
  try {
    fs.mkdirSync(path.dirname(stateFile), { recursive: true });
    const next = { ...readUiState(), ...patch };
    fs.writeFileSync(tmpFile, JSON.stringify(next, null, 2), 'utf8');
    fs.renameSync(tmpFile, stateFile);
    return true;
  } catch (err) {
    try {
      if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
    } catch (_) {}
    addLog('Failed to save ui-state.json: ' + err.message);
    if (strict) throw err;
    return false;
  }
}

function createAppIcon() {
  const size = 32;
  const raw = Buffer.alloc(size * (1 + size * 4));
  const cx = 15.5;
  const cy = 15.5;

  for (let y = 0; y < size; y++) {
    const rowStart = y * (1 + size * 4);
    raw[rowStart] = 0;
    for (let x = 0; x < size; x++) {
      const idx = rowStart + 1 + x * 4;
      const dx = x - cx;
      const dy = y - cy;
      const r = Math.sqrt(dx * dx + dy * dy);
      const t = (x + y) / (size * 2);

      let R = 14, G = 16, B = 24, A = 0;
      if (r <= 14.5) {
        A = 255;
        R = 16; G = 18; B = 28;
        if (r >= 10.5 && r <= 13.5) {
          R = Math.round(87 + (155 - 87) * t);
          G = Math.round(230 + (120 - 230) * t);
          B = Math.round(209 + (255 - 209) * t);
        } else if (Math.abs(dx) < 1.3 && r < 11) {
          R = 167; G = 139; B = 250;
        } else if (Math.abs(Math.abs(dy) - Math.abs(dx) * 0.58) < 1.3 && r < 11) {
          R = 87; G = 230; B = 209;
        } else if (r < 3.2) {
          R = 232; G = 224; B = 255;
        }
      }
      raw[idx] = R;
      raw[idx + 1] = G;
      raw[idx + 2] = B;
      raw[idx + 3] = A;
    }
  }

  function crc32(buf) {
    let c = 0xffffffff;
    for (let i = 0; i < buf.length; i++) {
      c ^= buf[i];
      for (let k = 0; k < 8; k++) {
        c = (c >>> 1) ^ (c & 1 ? 0xedb88320 : 0);
      }
    }
    return (c ^ 0xffffffff) >>> 0;
  }

  function chunk(type, data) {
    const typeBuf = Buffer.from(type, 'ascii');
    const lenBuf = Buffer.alloc(4);
    lenBuf.writeUInt32BE(data.length, 0);
    const crcBuf = Buffer.alloc(4);
    crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
    return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
  }

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  const compressed = zlib.deflateSync(raw);
  const png = Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    chunk('IHDR', ihdr),
    chunk('IDAT', compressed),
    chunk('IEND', Buffer.alloc(0))
  ]);
  return nativeImage.createFromBuffer(png);
}

function runPowerShell(scriptText, sync = false, extraEnv = null) {
  const args = ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', scriptText];
  const env = extraEnv ? { ...process.env, ...extraEnv } : process.env;
  if (sync) {
    return execFileSync('powershell.exe', args, { windowsHide: true, timeout: 8000, encoding: 'utf8', env });
  }
  return new Promise((resolve, reject) => {
    execFile('powershell.exe', args, { windowsHide: true, timeout: 9000, encoding: 'utf8', env }, (err, stdout, stderr) => {
      if (err) reject(new Error(stderr || err.message));
      else resolve(stdout);
    });
  });
}

function assertValidEndpoint(endpoint) {
  const m = String(endpoint || '').match(/^(?:\[[0-9a-fA-F:]+\]|[a-zA-Z0-9.-]+):(\d{1,5})$/);
  const port = m ? Number(m[1]) : 0;
  if (!m || port < 1 || port > 65535) {
    throw new Error('Invalid proxy endpoint: ' + endpoint);
  }
}

function buildWinInetRefreshPs() {
  return `
$sutemiDll = $env:SUTEMI_WININET_DLL
$sutemiSrc = @"
using System;
using System.Runtime.InteropServices;
public static class SutemiWinInet {
  [DllImport("wininet.dll", SetLastError = true)]
  public static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);
}
"@
try {
  if (Test-Path -LiteralPath $sutemiDll) {
    Add-Type -LiteralPath $sutemiDll
  } else {
    Add-Type -TypeDefinition $sutemiSrc -OutputAssembly $sutemiDll -PassThru | Out-Null
  }
} catch {
  Remove-Item -LiteralPath $sutemiDll -Force -ErrorAction SilentlyContinue
  Add-Type -TypeDefinition $sutemiSrc
}
[void][SutemiWinInet]::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0)
[void][SutemiWinInet]::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0)
`;
}

const REG_INET_PATH = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings';
const REG_RUNONCE_PATH = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce';
const RUNONCE_VALUE_NAME = 'SutemiProxyCleanup';

function runRegSync(args) {
  return execFileSync('reg.exe', args, { windowsHide: true, timeout: 2000, encoding: 'utf8' });
}

function setRunOnceProxyCleanupSync(backup) {
  if (process.platform !== 'win32') return;
  try {
    const enableVal = backup && typeof backup.ProxyEnable === 'number' ? backup.ProxyEnable : 0;
    if (enableVal !== 0) {
      // Preserve custom pre-existing user proxy settings instead of overwriting them on boot
      runRegSync(['delete', REG_RUNONCE_PATH, '/v', RUNONCE_VALUE_NAME, '/f']);
      return;
    }
    const cmd =
      'cmd.exe /c reg add "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings" /v ProxyEnable /t REG_DWORD /d 0 /f >nul 2>&1 & ' +
      'reg delete "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings" /v ProxyServer /f >nul 2>&1 & ' +
      'reg delete "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings" /v ProxyOverride /f >nul 2>&1';
    runRegSync(['add', REG_RUNONCE_PATH, '/v', RUNONCE_VALUE_NAME, '/t', 'REG_SZ', '/d', cmd, '/f']);
  } catch (_) {}
}

function clearRunOnceProxyCleanupSync() {
  if (process.platform !== 'win32') return;
  try {
    runRegSync(['delete', REG_RUNONCE_PATH, '/v', RUNONCE_VALUE_NAME, '/f']);
  } catch (_) {}
}

function restoreProxyViaRegSync(backup) {
  const enableVal = backup && typeof backup.ProxyEnable === 'number' ? backup.ProxyEnable : 0;
  const serverValue = backup && backup.ProxyServer ? String(backup.ProxyServer) : '';
  const overrideValue = backup && backup.ProxyOverride ? String(backup.ProxyOverride) : '';

  runRegSync(['add', REG_INET_PATH, '/v', 'ProxyEnable', '/t', 'REG_DWORD', '/d', String(enableVal), '/f']);

  if (serverValue) {
    runRegSync(['add', REG_INET_PATH, '/v', 'ProxyServer', '/t', 'REG_SZ', '/d', serverValue, '/f']);
  } else {
    try { runRegSync(['delete', REG_INET_PATH, '/v', 'ProxyServer', '/f']); } catch (_) {}
  }

  if (overrideValue) {
    runRegSync(['add', REG_INET_PATH, '/v', 'ProxyOverride', '/t', 'REG_SZ', '/d', overrideValue, '/f']);
  } else {
    try { runRegSync(['delete', REG_INET_PATH, '/v', 'ProxyOverride', '/f']); } catch (_) {}
  }

  clearRunOnceProxyCleanupSync();
}

async function enableSystemProxy(endpoint) {
  if (process.platform !== 'win32') return;
  assertValidEndpoint(endpoint);
  const saved = readUiState();
  let backup = saved.backupProxy;
  if (!backup) {
    const readPs = `
$p = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'
$item = Get-ItemProperty -Path $p -ErrorAction SilentlyContinue
@{
  ProxyEnable = if ($null -ne $item.ProxyEnable) { [int]$item.ProxyEnable } else { 0 }
  ProxyServer = if ($null -ne $item.ProxyServer) { [string]$item.ProxyServer } else { $null }
  ProxyOverride = if ($null -ne $item.ProxyOverride) { [string]$item.ProxyOverride } else { $null }
} | ConvertTo-Json -Compress
`;
    try {
      const out = await runPowerShell(readPs);
      const parsed = JSON.parse((out || '').trim());
      if (!parsed || typeof parsed !== 'object' || typeof parsed.ProxyEnable !== 'number') {
        throw new Error('Unexpected Windows proxy registry response');
      }
      // Guard against capturing our own stale endpoint from an earlier unexpected shutdown
      const isSelfProxy = parsed.ProxyEnable === 1 && String(parsed.ProxyServer || '').trim() === endpoint;
      backup = isSelfProxy
        ? { ProxyEnable: 0, ProxyServer: null, ProxyOverride: null }
        : {
            ProxyEnable: parsed.ProxyEnable,
            ProxyServer: parsed.ProxyServer || null,
            ProxyOverride: parsed.ProxyOverride || null
          };
    } catch (err) {
      throw new Error('Cannot enable System Proxy: failed to back up Windows proxy settings (' + err.message + ')');
    }
    writeUiState({ backupProxy: backup, proxyActiveByUs: true }, { strict: true });
  } else {
    writeUiState({ proxyActiveByUs: true }, { strict: true });
  }

  setRunOnceProxyCleanupSync(backup);

  const dllPath = path.join(path.dirname(getPaths().stateFile), 'SutemiWinInet.dll');
  const env = {
    SUTEMI_WININET_DLL: dllPath,
    SUTEMI_PROXY_SERVER: endpoint,
    SUTEMI_PROXY_OVERRIDE: 'localhost;127.*;10.*;172.16.*;192.168.*;<local>'
  };
  const enablePs = `
$ErrorActionPreference = 'Stop'
$p = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'
Set-ItemProperty -Path $p -Name ProxyEnable -Value 1 -Type DWord
Set-ItemProperty -Path $p -Name ProxyServer -Value $env:SUTEMI_PROXY_SERVER -Type String
Set-ItemProperty -Path $p -Name ProxyOverride -Value $env:SUTEMI_PROXY_OVERRIDE -Type String
$verify = Get-ItemProperty -Path $p -ErrorAction Stop
if ([int]$verify.ProxyEnable -ne 1 -or [string]$verify.ProxyServer -ne $env:SUTEMI_PROXY_SERVER) {
  throw 'Failed to verify Windows System Proxy registry values'
}
${buildWinInetRefreshPs()}
`;
  try {
    await runPowerShell(enablePs, false, env);
    systemProxyActive = true;
    addLog(`Windows System Proxy enabled -> ${endpoint}`);
  } catch (err) {
    await restoreSystemProxy({ throwOnError: false }).catch(() => {});
    throw err;
  }
}

function buildRestoreProxyPs(backup) {
  const enableVal = backup && typeof backup.ProxyEnable === 'number' ? backup.ProxyEnable : 0;
  const serverValue = backup && backup.ProxyServer ? String(backup.ProxyServer) : '';
  const overrideValue = backup && backup.ProxyOverride ? String(backup.ProxyOverride) : '';
  const env = {
    SUTEMI_PROXY_ENABLE: String(enableVal),
    SUTEMI_PROXY_SERVER: serverValue,
    SUTEMI_PROXY_OVERRIDE: overrideValue,
    SUTEMI_WININET_DLL: path.join(path.dirname(getPaths().stateFile), 'SutemiWinInet.dll')
  };

  const serverCmd = serverValue
    ? `Set-ItemProperty -Path $p -Name ProxyServer -Value $env:SUTEMI_PROXY_SERVER -Type String`
    : `Remove-ItemProperty -Path $p -Name ProxyServer -ErrorAction SilentlyContinue`;
  const overrideCmd = overrideValue
    ? `Set-ItemProperty -Path $p -Name ProxyOverride -Value $env:SUTEMI_PROXY_OVERRIDE -Type String`
    : `Remove-ItemProperty -Path $p -Name ProxyOverride -ErrorAction SilentlyContinue`;
  const verifyServerCheck = serverValue
    ? `if ([string]$verify.ProxyServer -ne $env:SUTEMI_PROXY_SERVER) { throw 'ProxyServer verification failed' }`
    : `if ($null -ne $verify.ProxyServer) { throw 'ProxyServer removal verification failed' }`;

  return {
    script: `
$ErrorActionPreference = 'Stop'
$p = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'
Set-ItemProperty -Path $p -Name ProxyEnable -Value ([int]$env:SUTEMI_PROXY_ENABLE) -Type DWord
${serverCmd}
${overrideCmd}
$verify = Get-ItemProperty -Path $p -ErrorAction Stop
if ([int]$verify.ProxyEnable -ne [int]$env:SUTEMI_PROXY_ENABLE) {
  throw 'ProxyEnable verification failed'
}
${verifyServerCheck}
${buildWinInetRefreshPs()}
`,
    env
  };
}

async function restoreSystemProxy({ throwOnError = false } = {}) {
  if (process.platform !== 'win32') return { ok: true, restored: false };
  const saved = readUiState();
  if (!saved.proxyActiveByUs && !systemProxyActive) {
    clearRunOnceProxyCleanupSync();
    return { ok: true, restored: false };
  }

  let lastErr = null;
  for (let attempt = 1; attempt <= 2; attempt++) {
    try {
      const restoreSpec = buildRestoreProxyPs(saved.backupProxy);
      await runPowerShell(restoreSpec.script, false, restoreSpec.env);
      clearRunOnceProxyCleanupSync();
      systemProxyActive = false;
      writeUiState({ proxyActiveByUs: false, backupProxy: null }, { strict: true });
      addLog('Windows System Proxy restored');
      return { ok: true, restored: true };
    } catch (err) {
      lastErr = err;
      addLog(`Windows System Proxy restore attempt ${attempt} failed: ${err.message}`);
      if (attempt < 2) await sleep(250);
    }
  }

  // Fallback to fast native reg.exe restore if PowerShell failed
  try {
    restoreProxyViaRegSync(saved.backupProxy);
    systemProxyActive = false;
    writeUiState({ proxyActiveByUs: false, backupProxy: null });
    addLog('Windows System Proxy restored via reg.exe fallback');
    return { ok: true, restored: true };
  } catch (regErr) {
    lastErr = regErr;
  }

  systemProxyActive = true;
  const errMsg = lastErr ? lastErr.message : 'Unknown registry error';
  if (throwOnError) {
    throw new Error('Failed to restore Windows System Proxy: ' + errMsg);
  }
  return { ok: false, restored: false, error: errMsg };
}

function restoreSystemProxySync() {
  if (process.platform !== 'win32') return { ok: true, restored: false };
  const saved = readUiState();
  if (!saved.proxyActiveByUs && !systemProxyActive) {
    clearRunOnceProxyCleanupSync();
    return { ok: true, restored: false };
  }
  // Write registry synchronously FIRST via native reg.exe (~15ms, survives Windows shutdown)
  try {
    restoreProxyViaRegSync(saved.backupProxy);
    systemProxyActive = false;
    writeUiState({ proxyActiveByUs: false, backupProxy: null });
  } catch (regErr) {
    try {
      const restoreSpec = buildRestoreProxyPs(saved.backupProxy);
      runPowerShell(restoreSpec.script, true, restoreSpec.env);
      clearRunOnceProxyCleanupSync();
      systemProxyActive = false;
      writeUiState({ proxyActiveByUs: false, backupProxy: null });
      return { ok: true, restored: true };
    } catch (psErr) {
      systemProxyActive = true;
      return { ok: false, restored: false, error: regErr.message || psErr.message };
    }
  }
  // Best-effort WinInet refresh notification (non-fatal if Windows is already shutting down)
  try {
    const env = { SUTEMI_WININET_DLL: path.join(path.dirname(getPaths().stateFile), 'SutemiWinInet.dll') };
    execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', buildWinInetRefreshPs()], {
      windowsHide: true,
      timeout: 1500,
      encoding: 'utf8',
      env
    });
  } catch (_) {}
  return { ok: true, restored: true };
}

function parseCtlOutput(stdout) {
  const trimmed = String(stdout || '').trim();
  if (!trimmed) return null;
  try {
    return JSON.parse(trimmed);
  } catch (_) {}
  const lines = trimmed.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
  const parsed = [];
  for (const line of lines) {
    try {
      parsed.push(JSON.parse(line));
    } catch (_) {}
  }
  if (parsed.length === 1) return parsed[0];
  if (parsed.length > 1) return parsed;
  return trimmed;
}

function translateCtlError(rawMsg) {
  const msg = String(rawMsg || 'Unknown error').trim();
  const lower = msg.toLowerCase();
  if (lower.includes('tun_conflict')) {
    return 'TUN is held by another engine process. Close conflicting VPN client and try again.';
  }
  if (lower.includes('needs_privileges') || lower.includes('privilege') || lower.includes('administrator') || lower.includes('access is denied') || lower.includes('elevat')) {
    return 'TUN mode requires Administrator privileges (or switch to System Proxy).';
  }
  if (lower.includes('last_group')) {
    return 'Cannot delete the only remaining group.';
  }
  if (lower.includes('core_unavailable')) {
    return 'VPN core binary is missing or failed to start. Check runtime files.';
  }
  if (lower.includes('mixed_inbound_disabled')) {
    return 'Local proxy inbound is disabled in engine settings.';
  }
  if (lower.includes('forbidden')) {
    return 'API access denied. Restart the engine.';
  }
  if (lower.includes('address already in use')) {
    return 'Port is in use. Close another running VPN client and try again.';
  }
  if (lower.includes('busy')) {
    return 'Engine is busy with another task. Please wait a second and try again.';
  }
  return msg;
}

function runCtl(args, options = {}) {
  const { thronectlExe, keyFile } = getPaths();
  if (!fs.existsSync(thronectlExe)) {
    return Promise.reject(new Error('thronectl.exe not found in runtime\\bin'));
  }
  if (!fs.existsSync(keyFile)) {
    return Promise.reject(new Error('api.key not created by engine yet'));
  }

  const cliTimeout = options.cliTimeout || '30s';
  const nodeTimeoutMs = options.nodeTimeoutMs || 35000;
  const fullArgs = ['--addr', API_ADDR, '--key-file', keyFile, '--json', '--timeout', cliTimeout, ...args];

  const MAX_CTL_STDOUT_BYTES = 16 * 1024 * 1024;
  const MAX_CTL_STDERR_BYTES = 512 * 1024;

  return new Promise((resolve, reject) => {
    const child = spawn(thronectlExe, fullArgs, {
      windowsHide: true,
      stdio: [options.stdinText != null ? 'pipe' : 'ignore', 'pipe', 'pipe']
    });

    const stdoutChunks = [];
    const stderrChunks = [];
    let stdoutBytes = 0;
    let stderrBytes = 0;
    let settled = false;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        try { child.kill(); } catch (_) {}
        reject(new Error('Engine command timed out'));
      }
    }, nodeTimeoutMs);

    child.stdout.on('data', chunk => {
      if (settled) return;
      stdoutBytes += chunk.length;
      if (stdoutBytes > MAX_CTL_STDOUT_BYTES) {
        settled = true;
        clearTimeout(timer);
        try { child.kill(); } catch (_) {}
        reject(new Error('Engine response exceeded buffer limit'));
        return;
      }
      stdoutChunks.push(chunk);
    });

    child.stderr.on('data', chunk => {
      if (settled || stderrBytes >= MAX_CTL_STDERR_BYTES) return;
      const room = MAX_CTL_STDERR_BYTES - stderrBytes;
      const slice = chunk.length > room ? chunk.subarray(0, room) : chunk;
      stderrBytes += slice.length;
      stderrChunks.push(slice);
    });

    child.on('error', err => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    });

    child.on('close', code => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      const stdout = Buffer.concat(stdoutChunks).toString('utf8');
      const stderr = Buffer.concat(stderrChunks).toString('utf8');
      const data = parseCtlOutput(stdout);
      if (code === 0) {
        resolve(data);
        return;
      }
      const errDetail = (data && (data.message || data.error)) || stderr || stdout || `thronectl exited with code ${code}`;
      reject(new Error(translateCtlError(errDetail)));
    });

    if (options.stdinText != null && child.stdin) {
      child.stdin.write(options.stdinText, 'utf8');
      child.stdin.end();
    }
  });
}

function normalizeStatus(raw) {
  if (!raw || typeof raw !== 'object') {
    return {
      state: 'stopped',
      runningId: null,
      runningName: '',
      tun: false,
      version: '',
      tunConflict: '',
      degraded: '',
      capabilities: null,
      inbound: null
    };
  }
  const state = String(raw.state || raw.status || (raw.running ? 'running' : 'stopped')).toLowerCase();
  const rawRunningId = raw.profile_id ?? raw.running_id ?? raw.active_profile_id ?? (raw.profile && raw.profile.id) ?? null;
  const numRunningId = rawRunningId !== null && rawRunningId !== undefined ? Number(rawRunningId) : NaN;
  const runningId = Number.isFinite(numRunningId) && numRunningId > 0 ? numRunningId : null;
  const runningName = raw.profile_name || (raw.profile && raw.profile.name) || '';
  const tun = Boolean(raw.tun ?? raw.tun_mode ?? (raw.modes && raw.modes.tun));
  const version = raw.version || raw.throne_version || '';
  const tunConflict = raw.tun_conflict || '';
  const degraded = raw.degraded || '';
  const capabilities = (raw.capabilities && typeof raw.capabilities === 'object') ? raw.capabilities : null;
  const inbound = (raw.inbound && typeof raw.inbound === 'object') ? raw.inbound : null;
  return { state, runningId, runningName, tun, version, tunConflict, degraded, capabilities, inbound };
}

function normalizeGroups(raw) {
  const list = Array.isArray(raw) ? raw : (raw && (raw.groups || raw.items)) || [];
  return list.map(g => ({
    id: Number(g.id ?? g.ID ?? 0),
    name: String(g.name ?? g.Name ?? 'Default'),
    url: String(g.url || g.subscription_url || ''),
    archive: Boolean(g.archive)
  })).filter(g => !g.archive);
}

let geoHostMap = null;
let profileExitMap = null;
let lastLiveStatusCheckAt = 0;

function ensureGeoCachesLoaded() {
  if (geoHostMap && profileExitMap) return;
  const saved = readUiState();
  geoHostMap = new Map(Object.entries(saved.geoHostCache || {}));
  profileExitMap = new Map(Object.entries(saved.profileExitCache || {}));
}

function saveGeoHostCache() {
  if (!geoHostMap) return;
  const entries = Array.from(geoHostMap.entries()).slice(-2000);
  geoHostMap = new Map(entries);
  writeUiState({ geoHostCache: Object.fromEntries(entries) });
}

function saveProfileExitCache() {
  if (!profileExitMap) return;
  writeUiState({ profileExitCache: Object.fromEntries(profileExitMap.entries()) });
}

function toFiniteInt(value, fallback = null) {
  if (value === null || value === undefined || value === '' || typeof value === 'boolean') {
    return fallback;
  }
  const num = Number(value);
  return Number.isFinite(num) ? Math.trunc(num) : fallback;
}

function normalizeProfiles(raw) {
  ensureGeoCachesLoaded();
  const list = Array.isArray(raw) ? raw : (raw && (raw.profiles || raw.items || raw.results)) || [];
  const normalized = [];

  for (const p of list) {
    if (!p || typeof p !== 'object') continue;
    const id = toFiniteInt(p.id ?? p.ID, 0);
    if (!id || id <= 0) continue;

    const groupId = Math.max(0, toFiniteInt(p.group_id ?? p.group ?? p.groupId ?? p.gid, 0));
    const type = String(p.type ?? p.protocol ?? p.outbound_type ?? 'PROXY').toUpperCase();
    const address = String(p.address ?? p.server ?? p.addr ?? '').trim();
    const rawPort = toFiniteInt(p.port, null);
    const port = rawPort !== null && rawPort >= 1 && rawPort <= 65535 ? rawPort : null;
    const rawName = String(p.name ?? p.Name ?? '').trim();
    const name = rawName || (address ? `${address}${port ? ':' + port : ''}` : `Profile #${id}`);

    const latency = toFiniteInt(p.latency ?? p.latency_ms ?? p.ping ?? p.delay, null);
    const latencyAt = Math.max(0, toFiniteInt(p.latency_at ?? p.latencyAt, 0));
    const downloadBps = Math.max(0, toFiniteInt(p.download_bps ?? p.downloadBps, 0));
    const uploadBps = Math.max(0, toFiniteInt(p.upload_bps ?? p.uploadBps, 0));

    const cachedExit = profileExitMap.get(String(id));
    const rawCountry = String(p.country || p.country_code || '').trim().toUpperCase();
    let country = (/^[A-Z]{2}$/.test(rawCountry) && rawCountry !== 'WW' && rawCountry !== 'XX') ? rawCountry : '';
    let ipOut = String(p.ip_out ?? p.ipOut ?? '').trim();
    let countryVerified = Boolean(country);

    if (!country && cachedExit && cachedExit.country) {
      country = cachedExit.country;
      countryVerified = true;
    }
    if (!ipOut && cachedExit && cachedExit.ipOut) {
      ipOut = cachedExit.ipOut;
    }

    if (!country && address && geoHostMap.has(address.toLowerCase())) {
      country = geoHostMap.get(address.toLowerCase());
    }
    if (!country) {
      const fromLabel = detectCountryFromLabel(name, address);
      if (fromLabel !== 'WW') country = fromLabel;
    }

    normalized.push({
      id,
      groupId,
      name,
      type,
      address,
      port,
      latency,
      latencyAt,
      downloadBps,
      uploadBps,
      country,
      countryVerified,
      ipOut
    });
  }

  return normalized;
}

async function detectProxyEndpoint() {
  try {
    const raw = await runCtl(['settings', 'get'], { cliTimeout: '8s', nodeTimeoutMs: 10000 });
    const s = (raw && typeof raw === 'object' && raw.settings && typeof raw.settings === 'object') ? raw.settings : raw;
    if (s && typeof s === 'object') {
      const addr = s.inbound_address || s.listen || (cachedStatus.inbound && cachedStatus.inbound.address) || '127.0.0.1';
      const port = Number(
        s.mixed_port ||
        s.inbound_http_port ||
        s.http_port ||
        s.inbound_socks_port ||
        s.inbound_port ||
        s.port ||
        (cachedStatus.inbound && cachedStatus.inbound.port) ||
        0
      );
      if (Number.isInteger(port) && port >= 1 && port <= 65535) {
        const cleanAddr = String(addr).trim();
        const host = (cleanAddr === '0.0.0.0' || cleanAddr === '::' || cleanAddr === '*' || !cleanAddr)
          ? '127.0.0.1'
          : (cleanAddr.includes(':') && !cleanAddr.startsWith('[') ? `[${cleanAddr}]` : cleanAddr);
        proxyEndpoint = `${host}:${port}`;
        return;
      }
    }
  } catch (_) {}

  if (cachedStatus.inbound && cachedStatus.inbound.port) {
    const cleanAddr = String(cachedStatus.inbound.address || '127.0.0.1').trim();
    const port = Number(cachedStatus.inbound.port);
    if (Number.isInteger(port) && port >= 1 && port <= 65535) {
      const host = (cleanAddr === '0.0.0.0' || cleanAddr === '::' || cleanAddr === '*' || !cleanAddr)
        ? '127.0.0.1'
        : (cleanAddr.includes(':') && !cleanAddr.startsWith('[') ? `[${cleanAddr}]` : cleanAddr);
      proxyEndpoint = `${host}:${port}`;
      return;
    }
  }

  proxyEndpoint = DEFAULT_PROXY_ENDPOINT;
}

async function applyOptimalScanSettings() {
  try {
    const rawCurrent = await runCtl(['settings', 'get'], { cliTimeout: '5s', nodeTimeoutMs: 6000 }).catch(() => null);
    const current = (rawCurrent && typeof rawCurrent === 'object' && rawCurrent.settings && typeof rawCurrent.settings === 'object')
      ? rawCurrent.settings
      : rawCurrent;
    await runCtl(
      [
        'settings',
        'set',
        `test_url=${REAL_TEST_URL}`,
        `test_concurrency=${SCAN_CONCURRENCY}`,
        `test_timeout_ms=${SCAN_TIMEOUT_MS}`
      ],
      { cliTimeout: '5s', nodeTimeoutMs: 6000 }
    );
    if (current && typeof current === 'object' && 'speed_test_timeout_ms' in current) {
      const stMs = Number(current.speed_test_timeout_ms || 0);
      if (stMs > 0 && stMs < 15000) {
        await runCtl(['settings', 'set', 'speed_test_timeout_ms=15000'], {
          cliTimeout: '4s',
          nodeTimeoutMs: 5000
        }).catch(() => {});
      }
    }
    addLog(`Real HTTPS scan tuning active: url=${REAL_TEST_URL}, concurrency=${SCAN_CONCURRENCY}, timeout=${SCAN_TIMEOUT_MS}ms`);
  } catch (err) {
    addLog('Scan tuning skipped: ' + err.message);
  }
}

function refreshSnapshot(options = {}) {
  return runExclusive(async () => {
    if (engineState.phase !== 'ready') return getFullSnapshot();
    ensureGeoCachesLoaded();
    try {
      let groupsOk = false;
      let profilesOk = false;
      const [rawStatus, rawGroups, rawProfiles] = await Promise.all([
        runCtl(['status']),
        runCtl(['groups']).then(r => { groupsOk = true; return r; }).catch(() => null),
        runCtl(['profiles'], { cliTimeout: '20s', nodeTimeoutMs: 25000 }).then(r => { profilesOk = true; return r; }).catch(() => null)
      ]);
      cachedStatus = normalizeStatus(rawStatus);
      const isConnected = ['running', 'connected', 'started'].includes(cachedStatus.state);
      const runId = Number(cachedStatus.runningId || 0);

      if (groupsOk) cachedGroups = normalizeGroups(rawGroups);

      const savedBefore = readUiState();
      const strikes = { ...(savedBefore.failStrikes || {}) };
      let strikesDirty = false;
      const testedSet = Array.isArray(options.testedIds) ? new Set(options.testedIds.map(Number)) : null;

      if (profilesOk) {
        const loaded = normalizeProfiles(rawProfiles);
        const validKeys = new Set(loaded.map(p => String(p.id)));
        for (const k of Object.keys(strikes)) {
          if (!validKeys.has(k)) {
            delete strikes[k];
            strikesDirty = true;
          }
        }

        const badIds = [];
        const fastProfiles = [];
        for (const p of loaded) {
          const key = String(p.id);
          const hasLatency = p.latency !== null && p.latency !== undefined && p.latency !== 0;
          const isBad = hasLatency && (p.latency < 0 || p.latency > MAX_PING_MS);

          if (testedSet && testedSet.has(p.id)) {
            if (isBad) {
              strikes[key] = (Number(strikes[key]) || 0) + 1;
              strikesDirty = true;
            } else if (p.latency > 0 && strikes[key]) {
              delete strikes[key];
              strikesDirty = true;
            }
          } else if (hasLatency && !isBad && strikes[key]) {
            delete strikes[key];
            strikesDirty = true;
          }

          const shouldPrune = !latencyScanRunning && isBad && !(isConnected && p.id === runId) && (Number(strikes[key]) || 0) >= 2;
          if (shouldPrune) {
            badIds.push(p.id);
          } else {
            fastProfiles.push(p);
          }
        }

        if (badIds.length > 0 && !latencyScanRunning) {
          try {
            await deleteProfilesChunked(badIds);
            addLog(`Auto-removed ${badIds.length} servers after >=2 consecutive dead or >${MAX_PING_MS}ms checks`);
            for (const bid of badIds) {
              if (strikes[String(bid)] !== undefined) {
                delete strikes[String(bid)];
                strikesDirty = true;
              }
            }
            cachedProfiles = fastProfiles;
          } catch (err) {
            addLog('Auto-prune error: ' + err.message);
            cachedProfiles = loaded;
          }
        } else {
          cachedProfiles = loaded;
        }
      }

      if (strikesDirty) {
        writeUiState({ failStrikes: strikes });
      }

      const saved = readUiState();
      if (groupsOk && saved.smartSubs && typeof saved.smartSubs === 'object') {
        const groupIdSet = new Set(cachedGroups.map(g => String(g.id)));
        let dirty = false;
        const nextSmart = {};
        for (const [gid, meta] of Object.entries(saved.smartSubs)) {
          if (groupIdSet.has(gid)) nextSmart[gid] = meta;
          else dirty = true;
        }
        if (dirty) writeUiState({ smartSubs: nextSmart });
      }

      if (profilesOk && profileExitMap.size > 0) {
        const profIdSet = new Set(cachedProfiles.map(p => String(p.id)));
        let exitDirty = false;
        for (const key of Array.from(profileExitMap.keys())) {
          if (!profIdSet.has(key)) {
            profileExitMap.delete(key);
            exitDirty = true;
          }
        }
        if (exitDirty) saveProfileExitCache();
      }

      if (cachedStatus.tun) {
        currentMode = 'tun';
      } else if (isConnected && currentMode === 'tun') {
        currentMode = 'proxy';
        try {
          await enableSystemProxy(proxyEndpoint);
          addLog('TUN stopped unexpectedly; fell back to Windows System Proxy');
        } catch (err) {
          await runCtl(['disconnect'], { cliTimeout: '5s', nodeTimeoutMs: 6000 }).catch(() => {});
          cachedStatus = { ...cachedStatus, state: 'stopped', runningId: null, runningName: '', tun: false };
          addLog('TUN stopped and proxy fallback failed; disconnected to prevent leak');
        }
      }

      if (!isConnected && cachedStatus.state !== 'connecting' && (systemProxyActive || readUiState().proxyActiveByUs)) {
        const proxyRes = await restoreSystemProxy({ throwOnError: false });
        if (!proxyRes.ok) {
          addLog('Warning: Windows System Proxy restore unconfirmed: ' + (proxyRes.error || 'unknown error'));
        }
      }
    } catch (err) {
      addLog('Refresh error: ' + err.message);
    }
    updateTrayMenu();
    return getFullSnapshot();
  });
}

function getFullSnapshot() {
  const saved = readUiState();
  return {
    engine: engineState,
    status: cachedStatus,
    groups: cachedGroups,
    profiles: cachedProfiles,
    mode: currentMode,
    systemProxyActive,
    proxyEndpoint,
    builtinSources: BUILTIN_SOURCES,
    smartSubs: saved.smartSubs || {},
    logs: engineLogs.slice(-80)
  };
}

function broadcastState() {
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.send('app:state-changed', getFullSnapshot());
  }
}

function emitLatencyProgress(payload) {
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.send('app:latency-progress', payload);
  }
}

/* =========================================================================
   Smart Subscription Filter & Fast TCP Pre-Probe (cuts 10k junk -> top 120)
   ========================================================================= */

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

  // ::ffff:0:0/96 (IPv4-mapped)
  if (groups[0] === 0 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0 && groups[4] === 0 && groups[5] === 0xffff) {
    return isPrivateOrInvalidIpv4Octets(groups[6] >> 8, groups[6] & 0xff, groups[7] >> 8, groups[7] & 0xff);
  }
  // ::ffff:0:0:0/96 (IPv4-translated)
  if (groups[0] === 0 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0 && groups[4] === 0xffff && groups[5] === 0) {
    return isPrivateOrInvalidIpv4Octets(groups[6] >> 8, groups[6] & 0xff, groups[7] >> 8, groups[7] & 0xff);
  }
  // ::/96 (IPv4-compatible, :: and ::1)
  if (groups[0] === 0 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0 && groups[4] === 0 && groups[5] === 0) {
    if (groups[6] === 0 && groups[7] <= 1) return true;
    return isPrivateOrInvalidIpv4Octets(groups[6] >> 8, groups[6] & 0xff, groups[7] >> 8, groups[7] & 0xff);
  }
  // Allow only public Global Unicast 2000::/3 (automatically blocks fc00::/7, fe80::/10, fec0::/10, ff00::/8, 100::/64, 64:ff9b::/96, etc.)
  if ((groups[0] & 0xe000) !== 0x2000) return true;
  // Block Teredo 2001::/32, Benchmarking 2001:2::/48, Documentation 2001:db8::/32
  if (groups[0] === 0x2001 && (groups[1] === 0x0000 || groups[1] === 0x0db8 || (groups[1] === 0x0002 && groups[2] === 0x0000))) {
    return true;
  }
  // 6to4 2002::/16 — check embedded IPv4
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

  // Reject non-canonical integer/hex/octal IPv4 host forms
  if (/^(?:0x[0-9a-f]+|0[0-7]+|\d+)(?:\.(?:0x[0-9a-f]+|0[0-7]+|\d+)){0,3}$/i.test(h)) {
    return true;
  }

  return false;
}

function extractProxyMeta(rawLine, options = {}) {
  const strictTls = Boolean(options && options.strictTls);
  let line = String(rawLine || '').trim().replace(/&amp;/g, '&');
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
  if (isPrivateOrInvalidHost(host)) return null;

  const hostLower = host.toLowerCase();
  if (
    hostLower.endsWith('.ru') ||
    hostLower.endsWith('.by') ||
    hostLower.endsWith('.cn') ||
    hostLower.endsWith('.ir') ||
    hostLower.endsWith('.kp')
  ) {
    return null;
  }

  const country = detectCountryFromLabel(name, host);
  if (BLOCKED_AI_COUNTRIES.has(country)) {
    return null;
  }

  const isUdp = proto === 'hy2' || proto === 'hysteria2' || proto === 'tuic';
  if (allowInsecure && (strictTls || !isUdp)) {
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

  if (allowInsecure) {
    score -= 22;
  }

  if (EU_TIER1_COUNTRIES.has(country)) score += 45;
  else if (EU_TIER2_COUNTRIES.has(country)) score += 28;
  else if (AI_TIER3_COUNTRIES.has(country)) score += 14;

  if (port === 443 || port === 8443 || port === 2053 || port === 2083 || port === 2087 || port === 2096) {
    score += 6;
  }

  const dedupKey = `${proto}|${hostLower}|${port}|${sni}|${pathVal}`;
  return {
    line,
    proto,
    host,
    port,
    isUdp,
    country,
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
            if (net.isIP(ip) !== 0 && !isPrivateOrInvalidHost(ip)) {
              return ip;
            }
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

  const [ipv4, ipv6] = await Promise.all([
    queryRecords('resolve4'),
    queryRecords('resolve6')
  ]);

  return { ipv4, ipv6 };
}

async function resolveHostIpv4(host, timeoutMs = 1500) {
  const { ipv4, ipv6 } = await resolveHostIps(host, timeoutMs);
  return ipv4 || ipv6;
}

function probeTcpOnce(host, port, timeoutMs = 2000) {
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

async function probeTcpBatch(candidates, concurrency = 45, timeoutMs = 2000) {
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
    return { lines: [], totalRaw: rawLines.length, parsedCount: 0, aliveTcpCount: 0 };
  }

  parsed.sort((a, b) => b.score - a.score);

  const tunActive = cachedStatus.tun && ['running', 'connected', 'started'].includes(cachedStatus.state);
  const maxProbeTcp = tunActive ? 350 : 1200;

  const tcpCandidates = [];
  const udpCandidates = [];
  for (const item of parsed) {
    if (item.isUdp) {
      if (udpCandidates.length < 25) udpCandidates.push(item);
    } else if (tcpCandidates.length < maxProbeTcp) {
      tcpCandidates.push(item);
    }
  }

  const probedTcp = await probeTcpBatch(tcpCandidates, tunActive ? 25 : 45, 1800);
  const aliveTcp = probedTcp.filter(x => x.tcpMs > 0);
  const fastTcp = aliveTcp.filter(x => x.tcpMs <= TCP_FAST_MS);
  const poolTcp = fastTcp.length >= 15 ? fastTcp : aliveTcp;
  poolTcp.sort((a, b) => (b.score - b.tcpMs * 0.35) - (a.score - a.tcpMs * 0.35));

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

  const udpResolved = await Promise.all(
    udpCandidates.map(async item => {
      const { ipv4, ipv6 } = await resolveHostIps(item.host, 800);
      const resolvedIp = ipv4 || ipv6;
      return (resolvedIp && !isPrivateOrInvalidHost(resolvedIp)) ? item : null;
    })
  );

  for (const item of udpResolved) {
    if (!item || selected.length >= maxKeep) break;
    const ipKey = item.host.toLowerCase();
    const c = ipCounts.get(ipKey) || 0;
    if (c >= 3) continue;
    ipCounts.set(ipKey, c + 1);
    selected.push(item);
  }

  return {
    lines: selected.map(x => x.line),
    totalRaw: rawLines.length,
    parsedCount: parsed.length,
    aliveTcpCount: aliveTcp.length
  };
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

async function fetchUrlText(targetUrl, maxBytes = 12 * 1024 * 1024, timeoutMs = 20000, redirectsLeft = 5) {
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

async function createFreshSmartGroup(groupName) {
  const created = await runCtl(['group', 'add', groupName], { cliTimeout: '10s', nodeTimeoutMs: 12000 });
  const directId = created && typeof created === 'object'
    ? Number(created.id ?? created.ID ?? (created.group && created.group.id) ?? 0)
    : 0;
  if (directId > 0) return directId;

  const groups = normalizeGroups(await runCtl(['groups'], { cliTimeout: '8s', nodeTimeoutMs: 10000 }));
  const matched = groups.filter(g => g.name === groupName && !g.url).sort((a, b) => b.id - a.id)[0];
  if (!matched) throw new Error('Failed to create group: ' + groupName);
  return matched.id;
}

async function importTextChunked(linesOrText, groupId = null) {
  const MAX_CHUNK_BYTES = 750 * 1024;
  const text = Array.isArray(linesOrText) ? linesOrText.join('\n') : String(linesOrText || '');
  if (Buffer.byteLength(text, 'utf8') <= MAX_CHUNK_BYTES) {
    const args = ['import'];
    if (groupId !== null && groupId !== undefined) args.push('--group', String(groupId));
    args.push('-');
    await runCtl(args, { stdinText: text, cliTimeout: '60s', nodeTimeoutMs: 65000 });
    return;
  }

  const lines = text.split(/\r?\n/).filter(Boolean);
  let batch = [];
  let batchBytes = 0;

  const flush = async () => {
    if (batch.length === 0) return;
    const args = ['import'];
    if (groupId !== null && groupId !== undefined) args.push('--group', String(groupId));
    args.push('-');
    await runCtl(args, { stdinText: batch.join('\n'), cliTimeout: '60s', nodeTimeoutMs: 65000 });
    batch = [];
    batchBytes = 0;
  };

  for (const line of lines) {
    const lb = Buffer.byteLength(line, 'utf8') + 1;
    if (batch.length > 0 && batchBytes + lb > MAX_CHUNK_BYTES) {
      await flush();
    }
    batch.push(line);
    batchBytes += lb;
  }
  await flush();
}

async function testAndPruneProfiles(targetIds, options = {}) {
  const cleanIds = Array.from(new Set(targetIds.map(Number).filter(n => Number.isFinite(n) && n > 0)));
  if (cleanIds.length === 0) {
    return {
      totalTested: 0,
      passedIds: [],
      failedIds: [],
      unknownIds: [],
      keptCount: 0,
      removedCount: 0,
      unknownCount: 0,
      skippedTooMany: false
    };
  }

  const maxAutoTest = Number.isFinite(options.maxAutoTest) ? options.maxAutoTest : AUTO_PRUNE_TEST_LIMIT;
  if (cleanIds.length > maxAutoTest) {
    addLog(`Skipped auto latency prune for ${cleanIds.length} servers (limit=${maxAutoTest}); use Ping all manually`);
    return {
      totalTested: 0,
      passedIds: [],
      failedIds: [],
      unknownIds: cleanIds,
      keptCount: 0,
      removedCount: 0,
      unknownCount: cleanIds.length,
      skippedTooMany: true
    };
  }

  emitLatencyProgress({
    kind: 'importing',
    scanning: true,
    total: cleanIds.length,
    done: 0,
    label: `Verifying new servers (0 / ${cleanIds.length})...`
  });

  const cleanSet = new Set(cleanIds);
  const measuredMap = new Map();
  const runLatencyPass = async (idsToProbe, chunkSize, labelPrefix) => {
    await clearProfilesResultsChunked(idsToProbe);
    for (let i = 0; i < idsToProbe.length; i += chunkSize) {
      if (isQuitting || engineRestarting) break;
      const chunk = idsToProbe.slice(i, i + chunkSize);
      emitLatencyProgress({
        kind: 'importing',
        scanning: true,
        total: idsToProbe.length,
        done: i,
        label: `${labelPrefix} (${i} / ${idsToProbe.length})...`
      });
      const res = await runCtl(['test', 'latency', ...chunk.map(String)], {
        cliTimeout: '75s',
        nodeTimeoutMs: 80000
      }).catch(() => null);

      if (res && typeof res === 'object' && Array.isArray(res.results)) {
        for (const r of res.results) {
          const rid = Number(r.id ?? r.profile_id ?? r.ID ?? 0);
          let rlat = r.latency_ms ?? r.latency ?? r.ping ?? r.delay ?? null;
          if ((rlat === null || rlat === undefined || Number(rlat) === 0) && (r.error || r.timed_out || r.timeout || r.ok === false || r.success === false)) {
            rlat = -1;
          }
          if (rid > 0 && rlat !== null && rlat !== undefined && Number(rlat) !== 0) {
            measuredMap.set(rid, Number(rlat));
          }
        }
      }
    }

    const rawProfiles = await runCtl(['profiles'], { cliTimeout: '20s', nodeTimeoutMs: 25000 }).catch(() => null);
    if (rawProfiles) {
      for (const p of normalizeProfiles(rawProfiles)) {
        if (cleanSet.has(p.id) && (!measuredMap.has(p.id) || measuredMap.get(p.id) === 0)) {
          if (p.latency !== null && p.latency !== undefined && p.latency !== 0) {
            measuredMap.set(p.id, p.latency);
          }
        }
      }
    }
  };

  await runLatencyPass(cleanIds, 40, 'Testing & pruning dead servers');

  const missingIds = cleanIds.filter(id => !measuredMap.has(id) || measuredMap.get(id) === 0);
  if (missingIds.length > 0 && !isQuitting && !engineRestarting) {
    await runLatencyPass(missingIds, 20, 'Retrying unverified servers');
  }

  const passedIds = [];
  const failedIds = [];
  const unknownIds = [];

  for (const id of cleanIds) {
    if (!measuredMap.has(id)) {
      unknownIds.push(id);
      continue;
    }
    const lat = measuredMap.get(id);
    if (lat === null || lat === undefined || lat === 0) {
      unknownIds.push(id);
    } else if (lat < 0 || lat > MAX_PING_MS) {
      failedIds.push(id);
    } else {
      passedIds.push(id);
    }
  }

  if (failedIds.length > 0) {
    await deleteProfilesChunked(failedIds).catch(err => addLog('Import prune error: ' + err.message));
  }

  addLog(
    `Auto-filter on load: tested ${cleanIds.length}, verified=${passedIds.length} (<=${MAX_PING_MS}ms), ` +
    `removed=${failedIds.length}, unknown=${unknownIds.length}`
  );

  return {
    totalTested: cleanIds.length,
    passedIds,
    failedIds,
    unknownIds,
    keptCount: passedIds.length,
    removedCount: failedIds.length,
    unknownCount: unknownIds.length,
    skippedTooMany: false
  };
}

async function smartImportSubscription(url, groupName, existingGroup = null, options = {}) {
  addLog(`Smart import fetching: ${url}`);
  emitLatencyProgress({
    kind: 'importing',
    scanning: true,
    total: 100,
    done: 15,
    label: `Downloading "${groupName}"...`
  });
  const body = await fetchUrlText(url);
  const rawLines = extractShareLinkLinesFromBody(body);

  if (rawLines === null || rawLines.length === 0) {
    return { fallbackToRaw: true };
  }

  emitLatencyProgress({
    kind: 'importing',
    scanning: true,
    total: 100,
    done: 40,
    label: `TCP pre-filtering ${rawLines.length} nodes...`
  });
  const curated = await curateLinksList(rawLines, SMART_IMPORT_LIMIT, options);
  if (curated.lines.length === 0) {
    throw new Error('No reachable servers found in this subscription (previous servers kept)');
  }

  let targetGroupId = null;
  let createdTempGroup = false;
  let oldLocalIds = [];
  let importedNewIds = [];
  const replaceRawGroup = Boolean(existingGroup && existingGroup.url && existingGroup.id > 0);

  if (existingGroup && !existingGroup.url) {
    targetGroupId = existingGroup.id;
  } else if (!existingGroup) {
    const byName = cachedGroups.find(g => g.name === groupName && !g.url);
    if (byName) targetGroupId = byName.id;
  }

  if (targetGroupId !== null) {
    const rawBefore = await runCtl(['profiles'], { cliTimeout: '20s', nodeTimeoutMs: 25000 }).catch(() => null);
    if (rawBefore) {
      oldLocalIds = normalizeProfiles(rawBefore).filter(p => p.groupId === targetGroupId).map(p => p.id);
    }
  } else {
    targetGroupId = await createFreshSmartGroup(groupName);
    createdTempGroup = true;
  }

  const oldSet = new Set(oldLocalIds);

  try {
    await importTextChunked(curated.lines, targetGroupId);

    const rawAfter = await runCtl(['profiles'], { cliTimeout: '20s', nodeTimeoutMs: 25000 }).catch(() => null);
    importedNewIds = rawAfter
      ? normalizeProfiles(rawAfter).filter(p => p.groupId === targetGroupId && !oldSet.has(p.id)).map(p => p.id)
      : [];

    const pruneStats = await testAndPruneProfiles(importedNewIds);
    const hasPreviousServers = oldLocalIds.length > 0 || replaceRawGroup;
    const previousWorkingCount = replaceRawGroup
      ? cachedProfiles.filter(p => p.groupId === existingGroup.id && (!p.latency || (p.latency > 0 && p.latency <= MAX_PING_MS))).length
      : oldLocalIds.length;
    const measuredCount = pruneStats.keptCount + pruneStats.removedCount;
    const coverageRatio = pruneStats.totalTested > 0 ? (measuredCount / pruneStats.totalTested) : 0;

    const insufficientConfidence =
      hasPreviousServers &&
      pruneStats.unknownCount > 0 &&
      (
        (coverageRatio < 0.6 && pruneStats.keptCount < Math.max(5, Math.floor(previousWorkingCount * 0.5))) ||
        (previousWorkingCount >= 4 && pruneStats.unknownCount > pruneStats.keptCount && pruneStats.keptCount < Math.ceil(previousWorkingCount * 0.4))
      );

    if (pruneStats.keptCount === 0 || insufficientConfidence) {
      importedNewIds = [...pruneStats.passedIds, ...pruneStats.unknownIds];
      if (pruneStats.keptCount === 0) {
        throw new Error(
          hasPreviousServers
            ? 'Update returned 0 verified working servers; previous servers kept'
            : 'No verified working servers found in this subscription'
        );
      }
      throw new Error(
        `Update inconclusive (${pruneStats.keptCount} verified, ${pruneStats.unknownCount} unverified); previous servers kept`
      );
    }

    importedNewIds = [];

    if (oldLocalIds.length > 0) {
      await deleteProfilesChunked(oldLocalIds);
    }
    if (replaceRawGroup) {
      const isConnected = ['running', 'connected', 'started'].includes(cachedStatus.state);
      const runId = Number(cachedStatus.runningId);
      if (isConnected && cachedProfiles.some(p => p.id === runId && p.groupId === existingGroup.id)) {
        await handleDisconnect().catch(() => {});
      }
      await runCtl(['group', 'rm', String(existingGroup.id)], { cliTimeout: '60s', nodeTimeoutMs: 65000 }).catch(() => {});
    }

    const saved = readUiState();
    const smartSubs = { ...(saved.smartSubs || {}) };
    smartSubs[String(targetGroupId)] = {
      url,
      name: groupName,
      updatedAt: Date.now(),
      rawCount: curated.totalRaw,
      keptCount: pruneStats.keptCount
    };
    writeUiState({ smartSubs });

    addLog(`Smart import "${groupName}": ${curated.totalRaw} raw -> ${curated.parsedCount} non-blocked -> ${curated.aliveTcpCount} TCP-alive -> kept ${pruneStats.keptCount} working`);

    return {
      fallbackToRaw: false,
      groupId: targetGroupId,
      rawCount: curated.totalRaw,
      aliveTcpCount: curated.aliveTcpCount,
      keptCount: pruneStats.keptCount,
      removedCount: pruneStats.removedCount,
      unknownCount: pruneStats.unknownCount
    };
  } catch (err) {
    if (createdTempGroup && targetGroupId > 0) {
      await runCtl(['group', 'rm', String(targetGroupId)], { cliTimeout: '30s', nodeTimeoutMs: 35000 }).catch(() => {});
    } else if (importedNewIds.length > 0) {
      await deleteProfilesChunked(importedNewIds).catch(() => {});
    }
    throw err;
  }
}

/* =========================================================================
   Real End-to-End HTTPS Proxy Probe (Gemini / AI Studio / ChatGPT / Claude)
   ========================================================================= */

let aiProbeSession = null;
let aiProbeProxySignature = '';
let aiProbeCookiesReady = false;
let aiProbeSwitchLock = Promise.resolve();

async function ensureAiProbeSessionCookies(sessionToUse) {
  if (!sessionToUse || typeof sessionToUse.cookies?.set !== 'function') return;
  await sessionToUse.cookies.set({
    url: 'https://www.google.com',
    domain: '.google.com',
    name: 'SOCS',
    value: 'CAESHAgBEhJnd3NfMjAyMzA4MTAtMF9SQzIaAmVuIAEaBgiA_LyaBg',
    path: '/',
    secure: true
  }).catch(() => {});
  aiProbeCookiesReady = true;
}

function getAiProbeSession(forceScheme = null, useTunOverride = null) {
  const task = aiProbeSwitchLock.then(async () => {
    if (!aiProbeSession) {
      aiProbeSession = session.fromPartition('sutemi-ai-probe');
      aiProbeSession.setPermissionRequestHandler((_wc, _permission, callback) => callback(false));
      aiProbeSession.setPermissionCheckHandler(() => false);
    }

    if (!aiProbeCookiesReady) {
      await ensureAiProbeSessionCookies(aiProbeSession);
    }

    const useTun = useTunOverride !== null ? Boolean(useTunOverride) : Boolean(cachedStatus.tun);
    const sig = useTun ? 'tun' : `${forceScheme || 'http'}://${proxyEndpoint}`;
    if (aiProbeProxySignature !== sig) {
      if (useTun) {
        await aiProbeSession.setProxy({ mode: 'direct' });
      } else if (forceScheme === 'socks5') {
        await aiProbeSession.setProxy({
          mode: 'fixed_servers',
          proxyRules: `socks5://${proxyEndpoint}`
        });
      } else {
        await aiProbeSession.setProxy({
          mode: 'fixed_servers',
          proxyRules: `http=${proxyEndpoint};https=${proxyEndpoint}`
        });
      }
      if (typeof aiProbeSession.closeAllConnections === 'function') {
        await aiProbeSession.closeAllConnections().catch(() => {});
      }
      aiProbeProxySignature = sig;
    }

    return aiProbeSession;
  });
  aiProbeSwitchLock = task.catch(() => {});
  return task;
}

function resetAiProbeConnections() {
  aiProbeProxySignature = '';
  aiProbeCookiesReady = false;
  if (aiProbeSession && typeof aiProbeSession.closeAllConnections === 'function') {
    aiProbeSession.closeAllConnections().catch(() => {});
  }
}

async function tunnelGet(targetUrl, options = {}) {
  const timeoutMs = options.timeoutMs || 6500;
  const maxBodyBytes = options.maxBodyBytes || 196608;
  const maxDurationMs = options.maxDurationMs || 0;
  const maxRedirects = options.maxRedirects ?? 5;
  const skipBodyText = Boolean(options.skipBodyText);
  const useTunOverride = options.useTun !== undefined ? options.useTun : null;

  const attempt = async (forceScheme) => {
    const ses = await getAiProbeSession(forceScheme, useTunOverride);
    const startedAt = Date.now();

    return new Promise((resolve, reject) => {
      const req = electronNet.request({
        method: 'GET',
        url: targetUrl,
        session: ses,
        redirect: 'manual'
      });

      req.setHeader(
        'User-Agent',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
      );
      req.setHeader('Accept', 'text/html,application/xhtml+xml,application/json,*/*;q=0.8');
      req.setHeader('Accept-Language', 'en-US,en;q=0.9');

      let settled = false;
      const redirectChain = [];
      let finalUrl = targetUrl;
      const chunks = [];
      let keptBytes = 0;
      let totalBytes = 0;
      let bodyStartTime = 0;
      let lastResponse = null;
      let durationTimer = null;

      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          if (durationTimer) clearTimeout(durationTimer);
          try { req.abort(); } catch (_) {}
          reject(new Error(`Timeout (${timeoutMs}ms)`));
        }
      }, timeoutMs);

      const finish = (endedNaturally) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (durationTimer) clearTimeout(durationTimer);
        if (!endedNaturally) {
          try { req.abort(); } catch (_) {}
        }

        const elapsedMs = Math.max(1, Date.now() - startedAt);
        const rawTransfer = bodyStartTime > 0 ? (Date.now() - bodyStartTime) : 0;
        const transferMs = rawTransfer > 40 ? rawTransfer : elapsedMs;

        const bodyBuf = chunks.length > 0 ? Buffer.concat(chunks) : Buffer.alloc(0);
        const headers = {};
        if (lastResponse && lastResponse.headers) {
          for (const [k, v] of Object.entries(lastResponse.headers)) {
            headers[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : String(v);
          }
        }

        resolve({
          statusCode: lastResponse ? Number(lastResponse.statusCode || 0) : 0,
          headers,
          finalUrl,
          redirectChain,
          bodyBytes: totalBytes,
          bodyText: skipBodyText ? '' : bodyBuf.toString('utf8', 0, Math.min(bodyBuf.length, 49152)),
          elapsedMs,
          transferMs
        });
      };

      req.on('redirect', (statusCode, _method, redirectUrl, responseHeaders) => {
        redirectChain.push({ statusCode, url: redirectUrl });
        finalUrl = redirectUrl;
        if (!/^https?:\/\//i.test(redirectUrl) || redirectChain.length > maxRedirects) {
          lastResponse = { statusCode, headers: responseHeaders || {} };
          finish(false);
          return;
        }
        req.followRedirect();
      });

      req.on('response', response => {
        lastResponse = response;
        response.on('data', chunk => {
          if (!bodyStartTime) {
            bodyStartTime = Date.now();
            if (maxDurationMs > 0) {
              durationTimer = setTimeout(() => finish(false), maxDurationMs);
            }
          }
          totalBytes += chunk.length;
          if (!skipBodyText && keptBytes < 65536) {
            chunks.push(chunk);
            keptBytes += chunk.length;
          }
          if (totalBytes >= maxBodyBytes) {
            finish(false);
          }
        });
        response.on('end', () => finish(true));
        response.on('error', err => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          if (durationTimer) clearTimeout(durationTimer);
          reject(err);
        });
      });

      req.on('error', err => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (durationTimer) clearTimeout(durationTimer);
        reject(err);
      });

      req.end();
    });
  };

  try {
    return await attempt(null);
  } catch (err) {
    const msg = String((err && err.message) || '');
    const useTun = useTunOverride !== null ? Boolean(useTunOverride) : Boolean(cachedStatus.tun || currentMode === 'tun');
    if (!useTun && (msg.includes('ERR_PROXY') || msg.includes('ERR_NO_SUPPORTED_PROXIES'))) {
      return await attempt('socks5');
    }
    throw err;
  }
}

async function measureTunnelSpeedInternal(useTunOverride = null) {
  const isConnected = ['running', 'connected', 'started'].includes(cachedStatus.state);
  if (!isConnected) throw new Error('Connect to a server first');

  const targetProfileId = Number(cachedStatus.runningId || 0);
  const useTun = useTunOverride !== null ? Boolean(useTunOverride) : Boolean(cachedStatus.tun);

  const speedMbps = await tunnelGet('https://speed.cloudflare.com/__down?bytes=8000000', {
    timeoutMs: 8500,
    maxBodyBytes: 8000000,
    maxDurationMs: 3200,
    skipBodyText: true,
    useTun
  })
    .then(res => {
      if (res.statusCode >= 200 && res.statusCode < 400 && res.bodyBytes > 8192) {
        const mbps = (res.bodyBytes * 8) / (res.transferMs / 1000) / 1e6;
        return Number(mbps.toFixed(1));
      }
      return 0;
    })
    .catch(() => 0);

  const stillSameServer =
    ['running', 'connected', 'started'].includes(cachedStatus.state) &&
    targetProfileId > 0 &&
    Number(cachedStatus.runningId || 0) === targetProfileId;

  if (!stillSameServer) {
    throw new Error('Active server changed during speed test');
  }

  if (speedMbps > 0) {
    const p = cachedProfiles.find(x => x.id === targetProfileId);
    if (p) {
      p.downloadBps = Math.round(speedMbps * 1e6);
      broadcastState();
    }
  }

  return { profileId: targetProfileId, speedMbps };
}

function classifyHttpProbeError(err) {
  const msg = String((err && err.message) || err || '');
  const isTimeout = /timeout|timed out/i.test(msg);
  return {
    reachable: false,
    online: false,
    geoBlocked: false,
    authRequired: false,
    captcha: false,
    cfChallenge: false,
    isTimeout,
    status: 0,
    ms: 0,
    finalUrl: '',
    redirectedToRegions: false,
    error: msg
  };
}

async function checkAiAndIpInternal({ withSpeed = false } = {}) {
  const isConnected = ['running', 'connected', 'started'].includes(cachedStatus.state);
  if (!isConnected) {
    throw new Error('Connect to a server first');
  }

  const targetProfileId = Number(cachedStatus.runningId || 0);
  const useTunAtStart = Boolean(cachedStatus.tun);
  const ses = await getAiProbeSession(null, useTunAtStart);
  if (typeof ses.closeAllConnections === 'function') {
    await ses.closeAllConnections().catch(() => {});
  }
  if (typeof ses.clearStorageData === 'function') {
    await ses.clearStorageData({ storages: ['cookies'] }).catch(() => {});
  }
  await ensureAiProbeSessionCookies(ses);
  if (typeof ses.clearHostResolverCache === 'function') {
    await ses.clearHostResolverCache().catch(() => {});
  }
  if (typeof ses.clearCache === 'function') {
    await ses.clearCache().catch(() => {});
  }

  const reqOpts = { timeoutMs: 6500, useTun: useTunAtStart };

  const tracePromise = tunnelGet('https://www.cloudflare.com/cdn-cgi/trace', { timeoutMs: 5500, useTun: useTunAtStart })
    .then(res => {
      const map = {};
      for (const line of res.bodyText.split(/\r?\n/)) {
        const eq = line.indexOf('=');
        if (eq > 0) map[line.slice(0, eq).trim()] = line.slice(eq + 1).trim();
      }
      if (map.ip) {
        return {
          ok: true,
          ip: map.ip,
          country: (map.loc || '').toUpperCase(),
          colo: map.colo || '',
          rttMs: res.elapsedMs
        };
      }
      throw new Error('Empty trace');
    })
    .catch(() =>
      tunnelGet('https://ipinfo.io/json', { timeoutMs: 5500, useTun: useTunAtStart })
        .then(res => {
          const data = JSON.parse(res.bodyText || '{}');
          return {
            ok: Boolean(data.ip),
            ip: String(data.ip || ''),
            country: String(data.country || '').toUpperCase(),
            colo: '',
            rttMs: res.elapsedMs
          };
        })
        .catch(() => ({ ok: false, ip: '', country: '', colo: '', rttMs: 0 }))
    );

  const analyzeWebFlags = (res) => {
    const chainUrls = [res.finalUrl || '', ...(res.redirectChain || []).map(r => r.url || '')];
    const chainStr = chainUrls.join(' ').toLowerCase();
    const finalLow = String(res.finalUrl || '').toLowerCase();
    const bodyLow = String(res.bodyText || '').toLowerCase();

    const redirectedToRegions =
      chainStr.includes('available-regions') ||
      chainStr.includes('available_regions') ||
      chainStr.includes('/unavailable') ||
      chainStr.includes('unsupported_country');

    const pageGeoBlocked =
      res.statusCode === 451 ||
      bodyLow.includes("isn't currently supported") ||
      bodyLow.includes('not available in your country') ||
      bodyLow.includes('location is not supported') ||
      bodyLow.includes('unsupported_country') ||
      bodyLow.includes('available-regions') ||
      bodyLow.includes('available regions');

    const authRequired =
      finalLow.includes('accounts.google.com') ||
      finalLow.includes('/servicelogin') ||
      finalLow.includes('/signin') ||
      finalLow.includes('consent.google.com') ||
      res.statusCode === 401;

    const cfChallenge =
      (res.statusCode === 403 && Boolean(res.headers['cf-mitigated'])) ||
      bodyLow.includes('cf-chl-') ||
      bodyLow.includes('just a moment...');

    const captcha = chainStr.includes('sorry/index') || res.statusCode === 429 || cfChallenge;

    return { redirectedToRegions, pageGeoBlocked, authRequired, cfChallenge, captcha };
  };

  const googleApiGeoPromise = tunnelGet('https://generativelanguage.googleapis.com/v1beta/models', reqOpts)
    .then(res => {
      const low = res.bodyText.toLowerCase();
      const geoBlocked = low.includes('location is not supported') || low.includes('user location');
      return { reachable: res.statusCode > 0, geoBlocked, status: res.statusCode, ms: res.elapsedMs };
    })
    .catch(err => ({ reachable: false, geoBlocked: false, status: 0, ms: 0, error: err.message }));

  const geminiWebPromise = tunnelGet('https://gemini.google.com/app', reqOpts)
    .then(res => {
      const flags = analyzeWebFlags(res);
      const geoBlocked = flags.redirectedToRegions || flags.pageGeoBlocked;
      const finalHostOk = /https:\/\/gemini\.google\.com/i.test(res.finalUrl || '');
      const online = res.statusCode >= 200 && res.statusCode < 300 && finalHostOk && !geoBlocked && !flags.authRequired && !flags.captcha;
      return {
        reachable: res.statusCode > 0,
        online,
        geoBlocked,
        redirectedToRegions: flags.redirectedToRegions,
        authRequired: flags.authRequired,
        captcha: flags.captcha,
        isTimeout: false,
        status: res.statusCode,
        ms: res.elapsedMs,
        finalUrl: res.finalUrl || ''
      };
    })
    .catch(classifyHttpProbeError);

  const studioWebPromise = tunnelGet('https://aistudio.google.com/u/0/prompts/new_chat', reqOpts)
    .then(res => {
      const flags = analyzeWebFlags(res);
      const geoBlocked = flags.redirectedToRegions || flags.pageGeoBlocked;
      const finalHostOk = /https:\/\/aistudio\.google\.com/i.test(res.finalUrl || '');
      const hasAppShell = /aistudio|makersuite|ng-version|wiz_global_data/i.test(res.bodyText || '');
      const online = res.statusCode >= 200 && res.statusCode < 300 && finalHostOk && hasAppShell && !geoBlocked && !flags.authRequired && !flags.captcha;
      return {
        reachable: res.statusCode > 0,
        online,
        geoBlocked,
        redirectedToRegions: flags.redirectedToRegions,
        authRequired: flags.authRequired,
        captcha: flags.captcha,
        isTimeout: false,
        status: res.statusCode,
        ms: res.elapsedMs,
        finalUrl: res.finalUrl || ''
      };
    })
    .catch(classifyHttpProbeError);

  const openaiApiPromise = tunnelGet('https://api.openai.com/v1/models', reqOpts)
    .then(res => {
      const low = res.bodyText.toLowerCase();
      const geoBlocked = low.includes('unsupported_country') || low.includes('country, region, or territory');
      const authRequired = !geoBlocked && res.statusCode === 401;
      const authorized = !geoBlocked && res.statusCode === 200;
      return { reachable: res.statusCode > 0, authorized, authRequired, geoBlocked, status: res.statusCode, ms: res.elapsedMs };
    })
    .catch(err => ({ reachable: false, authorized: false, authRequired: false, geoBlocked: false, status: 0, ms: 0, error: err.message }));

  const chatgptWebPromise = tunnelGet('https://chatgpt.com/', reqOpts)
    .then(res => {
      const flags = analyzeWebFlags(res);
      const geoBlocked = flags.redirectedToRegions || flags.pageGeoBlocked;
      const online = res.statusCode >= 200 && res.statusCode < 300 && !geoBlocked && !flags.cfChallenge && !flags.captcha;
      return {
        reachable: res.statusCode > 0,
        online,
        cfChallenge: flags.cfChallenge,
        captcha: flags.captcha,
        geoBlocked,
        redirectedToRegions: flags.redirectedToRegions,
        isTimeout: false,
        status: res.statusCode,
        ms: res.elapsedMs,
        finalUrl: res.finalUrl || ''
      };
    })
    .catch(classifyHttpProbeError);

  const anthropicApiPromise = tunnelGet('https://api.anthropic.com/v1/models', reqOpts)
    .then(res => {
      const low = res.bodyText.toLowerCase();
      const geoBlocked = res.statusCode === 403 && (low.includes('not allowed') || low.includes('region') || low.includes('country'));
      const authRequired = !geoBlocked && res.statusCode === 401;
      const authorized = !geoBlocked && res.statusCode === 200;
      return { reachable: res.statusCode > 0, authorized, authRequired, geoBlocked, status: res.statusCode, ms: res.elapsedMs };
    })
    .catch(err => ({ reachable: false, authorized: false, authRequired: false, geoBlocked: false, status: 0, ms: 0, error: err.message }));

  const claudeWebPromise = tunnelGet('https://claude.ai/login', reqOpts)
    .then(res => {
      const flags = analyzeWebFlags(res);
      const geoBlocked = flags.redirectedToRegions || flags.pageGeoBlocked;
      const online = res.statusCode >= 200 && res.statusCode < 300 && !geoBlocked && !flags.cfChallenge && !flags.captcha;
      return {
        reachable: res.statusCode > 0,
        online,
        cfChallenge: flags.cfChallenge,
        captcha: flags.captcha,
        geoBlocked,
        redirectedToRegions: flags.redirectedToRegions,
        isTimeout: false,
        status: res.statusCode,
        ms: res.elapsedMs,
        finalUrl: res.finalUrl || ''
      };
    })
    .catch(classifyHttpProbeError);

  const [trace, gApi, gWeb, sWeb, oApi, cWeb, aApi, clWeb] = await Promise.all([
    tracePromise,
    googleApiGeoPromise,
    geminiWebPromise,
    studioWebPromise,
    openaiApiPromise,
    chatgptWebPromise,
    anthropicApiPromise,
    claudeWebPromise
  ]);

  const anyReachable = Boolean(
    trace.ok ||
    gApi.reachable ||
    gWeb.reachable ||
    sWeb.reachable ||
    oApi.reachable ||
    cWeb.reachable ||
    aApi.reachable ||
    clWeb.reachable
  );

  let speedMbps = null;
  if (withSpeed && anyReachable) {
    const stillActiveBeforeSpeed =
      ['running', 'connected', 'started'].includes(cachedStatus.state) &&
      Number(cachedStatus.runningId || 0) === targetProfileId;
    if (stillActiveBeforeSpeed) {
      const spd = await measureTunnelSpeedInternal(useTunAtStart).catch(() => ({ speedMbps: 0 }));
      speedMbps = spd.speedMbps;
    }
  } else if (withSpeed) {
    speedMbps = 0;
  }

  const exitCountry = trace.country || '';

  function classifyGoogleService(web, api, serviceCountryBlocked, options = {}) {
    if (serviceCountryBlocked || api.geoBlocked || web.geoBlocked) {
      const reason = web.redirectedToRegions ? 'available_regions_redirect' : (web.geoBlocked ? 'available_regions_page' : 'region_blocked');
      return {
        status: 'bad',
        ms: web.ms || api.ms || 0,
        reason,
        note: `geo-blocked${exitCountry ? ': ' + exitCountry : ''}`
      };
    }
    if (web.captcha) {
      return { status: 'warn', ms: web.ms, reason: 'challenge_or_rate_limit', note: `CAPTCHA / rate limit (${web.ms} ms)` };
    }
    if (web.authRequired) {
      return { status: 'warn', ms: web.ms, reason: 'authentication_required', note: `Google sign-in required (${web.ms} ms)` };
    }
    if (web.online) {
      if (options.requireAuthenticatedAccount) {
        return {
          status: 'warn',
          ms: web.ms,
          reason: 'network_reachable_unverified',
          note: `App shell reachable (${web.ms} ms); Google account & prompt creation unverified in isolated probe`
        };
      }
      return { status: 'ok', ms: web.ms, reason: 'ok', note: `online (${web.ms} ms)` };
    }
    if (web.reachable && web.status >= 200 && web.status < 400) {
      return { status: 'warn', ms: web.ms, reason: 'network_reachable_unverified', note: `HTTP ${web.status}, app unverified (${web.ms} ms)` };
    }
    if (web.isTimeout) {
      return { status: 'bad', ms: 0, reason: 'timeout', note: web.error || 'Timeout' };
    }
    if (!anyReachable) {
      return { status: 'unknown', ms: 0, reason: 'network_unreachable', note: web.error || 'No tunnel response' };
    }
    return {
      status: 'bad',
      ms: web.ms || 0,
      reason: web.status >= 400 ? 'http_error' : 'offline',
      note: web.error ? `offline (${web.error})` : `offline (HTTP ${web.status || 0})`
    };
  }

  function classifyCfAiService(web, api, serviceCountryBlocked) {
    if (serviceCountryBlocked || api.geoBlocked || web.geoBlocked) {
      const reason = web.redirectedToRegions ? 'available_regions_redirect' : 'region_blocked';
      return {
        status: 'bad',
        ms: web.ms || api.ms || 0,
        reason,
        note: `geo-blocked${exitCountry ? ': ' + exitCountry : ''}`
      };
    }
    if (web.online) {
      return { status: 'ok', ms: web.ms, reason: 'ok', note: `online (${web.ms} ms)` };
    }
    if (web.cfChallenge || web.captcha) {
      return {
        status: 'warn',
        ms: web.ms || api.ms || 0,
        reason: 'challenge_or_rate_limit',
        note: `Cloudflare / rate limit check (${web.ms || 0} ms)`
      };
    }
    if (api.authorized) {
      return { status: 'ok', ms: api.ms, reason: 'ok', note: `API reachable (${api.ms} ms)` };
    }
    if (api.authRequired) {
      return {
        status: 'warn',
        ms: api.ms,
        reason: 'api_auth_required_web_failed',
        note: `API requires auth; web HTTP ${web.status || 0} (${api.ms} ms)`
      };
    }
    if (web.isTimeout) {
      return { status: 'bad', ms: 0, reason: 'timeout', note: web.error || 'Timeout' };
    }
    if (!anyReachable) {
      return { status: 'unknown', ms: 0, reason: 'network_unreachable', note: web.error || 'No tunnel response' };
    }
    return {
      status: 'bad',
      ms: web.ms || 0,
      reason: web.status >= 400 ? 'http_error' : 'offline',
      note: web.error ? `offline (${web.error})` : `offline (HTTP ${web.status || 0})`
    };
  }

  const services = {
    gemini: classifyGoogleService(gWeb, gApi, Boolean(exitCountry && SERVICE_BLOCKED_COUNTRIES.gemini.has(exitCountry))),
    aistudio: classifyGoogleService(sWeb, gApi, Boolean(exitCountry && SERVICE_BLOCKED_COUNTRIES.aistudio.has(exitCountry)), { requireAuthenticatedAccount: true }),
    chatgpt: classifyCfAiService(cWeb, oApi, Boolean(exitCountry && SERVICE_BLOCKED_COUNTRIES.chatgpt.has(exitCountry))),
    claude: classifyCfAiService(clWeb, aApi, Boolean(exitCountry && SERVICE_BLOCKED_COUNTRIES.claude.has(exitCountry)))
  };

  const currentRunningId = Number(cachedStatus.runningId || 0);
  const stillSameActiveServer =
    ['running', 'connected', 'started'].includes(cachedStatus.state) &&
    targetProfileId > 0 &&
    currentRunningId === targetProfileId;

  if (!stillSameActiveServer) {
    throw new Error('Active server changed during AI check');
  }

  if (targetProfileId > 0 && exitCountry) {
    ensureGeoCachesLoaded();
    profileExitMap.set(String(targetProfileId), {
      country: exitCountry,
      ipOut: trace.ip || ''
    });
    saveProfileExitCache();

    const p = cachedProfiles.find(x => x.id === targetProfileId);
    if (p) {
      p.country = exitCountry;
      p.countryVerified = true;
      if (trace.ip) p.ipOut = trace.ip;
      if (p.address) {
        geoHostMap.set(p.address.toLowerCase(), exitCountry);
        saveGeoHostCache();
      }
      if (typeof speedMbps === 'number' && speedMbps > 0 && !p.downloadBps) {
        p.downloadBps = Math.round(speedMbps * 1e6);
      }
    }
    broadcastState();
  }

  const serviceList = Object.values(services);
  return {
    checkCompleted: true,
    ok: anyReachable,
    networkReachable: anyReachable,
    accessibleServices: serviceList.filter(s => s.status === 'ok').length,
    warnServices: serviceList.filter(s => s.status === 'warn').length,
    blockedServices: serviceList.filter(s => s.status === 'bad').length,
    unknownServices: serviceList.filter(s => s.status === 'unknown').length,
    profileId: targetProfileId || null,
    exitIp: trace.ip,
    country: exitCountry,
    colo: trace.colo,
    speedMbps,
    checkedAt: Date.now(),
    services
  };
}

/* =========================================================================
   Latency, IP & Real Speed Test Engine
   ========================================================================= */

async function cancelActiveLatencyScan(waitForFinish = false) {
  if (!latencyScanRunning) return;
  latencyScanCancelRequested = true;
  if (activeLatencyJobId) {
    await runCtl(['cancel', String(activeLatencyJobId)], { cliTimeout: '5s', nodeTimeoutMs: 6000 }).catch(() => {});
  }
  if (waitForFinish && activeLatencyPromise) {
    scanWaiters++;
    try {
      await Promise.race([
        activeLatencyPromise.catch(() => {}),
        sleep(8000)
      ]);
    } finally {
      scanWaiters--;
    }
  }
}

function isFinishedJobState(state) {
  const s = String(state || '').toLowerCase();
  return ['done', 'finished', 'completed', 'succeeded', 'failed', 'error', 'cancelled', 'canceled'].includes(s);
}

function ingestJobResults(job, recordCompletion, tickDelta, kind = 'latency') {
  if (!job || typeof job !== 'object' || !Array.isArray(job.results)) return;
  for (const r of job.results) {
    if (!r || typeof r !== 'object') continue;
    const rid = Number(r.id ?? r.profile_id ?? r.ID ?? 0);
    if (!rid) continue;

    if (kind === 'latency') {
      let rlat = r.latency_ms ?? r.latency ?? r.ping ?? r.delay ?? null;
      if ((rlat === null || rlat === undefined || Number(rlat) === 0) && (r.error || r.timed_out || r.timeout || r.ok === false || r.success === false)) {
        rlat = -1;
      }
      if (rlat !== null && rlat !== undefined && Number(rlat) !== 0) {
        recordCompletion(rid, { latency: Number(rlat) }, tickDelta);
      }
    } else if (kind === 'ip') {
      const country = String(r.country || '').trim().toUpperCase();
      const ipOut = String(r.ip_out ?? r.ipOut ?? '').trim();
      const failed = Boolean(r.error || r.timed_out || r.timeout || r.ok === false || r.success === false);
      if (country || ipOut || failed) {
        recordCompletion(rid, { country: failed ? '' : country, ipOut: failed ? '' : ipOut, failed }, tickDelta);
      }
    } else if (kind === 'speed') {
      let down = r.download_bps ?? r.downloadBps ?? null;
      let up = r.upload_bps ?? r.uploadBps ?? null;
      if ((down === null || Number(down) === 0) && (r.error || r.timed_out || r.timeout || r.ok === false || r.success === false)) {
        down = -1;
        up = -1;
      }
      if ((down !== null && Number(down) !== 0) || (up !== null && Number(up) !== 0)) {
        recordCompletion(rid, { downloadBps: Number(down || 0), uploadBps: Number(up || 0) }, tickDelta);
      }
    }
  }
}

function buildPriorityBatches(targetIds) {
  if (targetIds.length <= 1) return [targetIds];

  const byId = new Map(cachedProfiles.map(p => [p.id, p]));
  const alive = [];
  const untested = [];
  const dead = [];

  for (const id of targetIds) {
    const p = byId.get(id);
    const lat = p ? p.latency : null;
    if (lat !== null && lat !== undefined && lat > 0) {
      alive.push({ id, lat });
    } else if (lat !== null && lat !== undefined && lat < 0) {
      dead.push(id);
    } else {
      untested.push(id);
    }
  }

  alive.sort((a, b) => a.lat - b.lat);

  const pushChunks = (list, size, dest) => {
    for (let i = 0; i < list.length; i += size) {
      dest.push(list.slice(i, i + size));
    }
  };

  const batches = [];
  pushChunks(alive.map(x => x.id), 180, batches);
  pushChunks(untested, 400, batches);
  pushChunks(dead, 400, batches);
  return batches;
}

async function clearProfilesResultsChunked(ids, gid = null) {
  if (gid !== null && gid >= 0) {
    await runCtl(['clear', '--group', String(gid)], { cliTimeout: '12s', nodeTimeoutMs: 14000 }).catch(() => {});
    return;
  }
  const chunkSize = 400;
  for (let i = 0; i < ids.length; i += chunkSize) {
    const chunk = ids.slice(i, i + chunkSize).map(String);
    await runCtl(['clear', ...chunk], { cliTimeout: '12s', nodeTimeoutMs: 14000 }).catch(() => {});
  }
}

async function runLatencyTestInternal({ groupId, profileIds }) {
  if (engineState.phase !== 'ready') throw new Error(engineState.message);
  if (latencyScanRunning) throw new Error('Another test is already running');

  let targetIds = [];
  if (Array.isArray(profileIds) && profileIds.length > 0) {
    const existing = new Set(cachedProfiles.map(p => p.id));
    const seen = new Set();
    for (const rawId of profileIds) {
      const id = Number(rawId);
      if (id > 0 && existing.has(id) && !seen.has(id)) {
        seen.add(id);
        targetIds.push(id);
      }
    }
  } else if (groupId !== null && groupId !== undefined && Number(groupId) >= 0) {
    const gid = Number(groupId);
    targetIds = cachedProfiles.filter(p => p.groupId === gid).map(p => p.id);
  } else {
    targetIds = cachedProfiles.map(p => p.id);
  }

  if (targetIds.length === 0) {
    return refreshSnapshot();
  }

  latencyScanRunning = true;
  latencyScanCancelRequested = false;
  activeLatencyJobId = null;

  const profileByIdLocal = new Map();
  for (const p of cachedProfiles) {
    profileByIdLocal.set(p.id, p);
  }

  const hasValidGroup = groupId !== null && groupId !== undefined && Number(groupId) >= 0 && cachedGroups.some(g => g.id === Number(groupId));
  const gid = hasValidGroup ? Number(groupId) : null;
  let groupTotalCount = 0;
  if (gid !== null) {
    for (const p of cachedProfiles) {
      if (p.groupId === gid) groupTotalCount++;
    }
  }
  const useWholeGroupCmd = gid !== null && targetIds.length > 1 && targetIds.length === groupTotalCount && targetIds.length <= 400;

  const batches = useWholeGroupCmd ? [targetIds] : buildPriorityBatches(targetIds);
  const orderedTargetIds = batches.flat();
  const completedMap = new Map();
  let onlineCount = 0;
  const isSingle = orderedTargetIds.length === 1;
  const fallbackPollIntervalMs = orderedTargetIds.length > 600 ? 3000 : 1400;

  const recordCompletion = (id, patch, tickDelta) => {
    const lat = Number(patch.latency);
    if (!completedMap.has(id)) {
      completedMap.set(id, lat);
      if (lat > 0) onlineCount++;
      tickDelta[id] = lat;
      const existing = profileByIdLocal.get(id);
      if (existing) existing.latency = lat;
    }
  };

  const publish = (activeIds, tickDelta, includeTargets = false) => {
    emitLatencyProgress({
      kind: 'latency',
      scanning: true,
      single: isSingle,
      total: orderedTargetIds.length,
      done: completedMap.size,
      onlineCount,
      targetIds: includeTargets ? orderedTargetIds : undefined,
      activeIds,
      deltaCompleted: tickDelta
    });
  };

  try {
    publish(orderedTargetIds.slice(0, Math.min(6, orderedTargetIds.length)), {}, true);

    for (const batchIds of batches) {
      if (latencyScanCancelRequested) break;

      await clearProfilesResultsChunked(batchIds, useWholeGroupCmd ? gid : null);
      if (latencyScanCancelRequested) break;

      for (const id of batchIds) {
        const p = profileByIdLocal.get(id);
        if (p) {
          p.latency = 0;
          p.latencyAt = 0;
        }
      }

      const batchSet = new Set(batchIds);
      let job = null;
      let asyncSupported = true;

      const ctlArgs = useWholeGroupCmd
        ? ['test', 'latency', '--group', String(gid), '--no-wait']
        : ['test', 'latency', ...batchIds.map(String), '--no-wait'];

      try {
        job = await runCtl(ctlArgs, {
          cliTimeout: '12s',
          nodeTimeoutMs: 15000
        });
      } catch (err) {
        const msg = String(err.message || '').toLowerCase();
        if (msg.includes('unknown flag') || msg.includes('flag provided but not defined') || msg.includes('no-wait')) {
          asyncSupported = false;
        } else {
          throw err;
        }
      }

      const jobId = job && typeof job === 'object' ? (job.id ?? job.job_id ?? job.ID) : null;

      if (asyncSupported && jobId !== null && jobId !== undefined) {
        activeLatencyJobId = String(jobId);
        const initDelta = {};
        ingestJobResults(job, recordCompletion, initDelta, 'latency');
        let jobState = String((job && (job.state || job.status)) || 'running').toLowerCase();
        let jobStreamsResults = Object.keys(initDelta).length > 0;

        const getPendingInBatch = () => {
          const pending = [];
          for (const id of batchIds) {
            if (!completedMap.has(id)) {
              pending.push(id);
              if (pending.length >= 6) break;
            }
          }
          return pending;
        };

        publish(getPendingInBatch(), initDelta);

        let lastProfilesPoll = Date.now();
        const batchDeadline = Date.now() + Math.max(180000, batchIds.length * 180);
        while (!isFinishedJobState(jobState) && Date.now() < batchDeadline) {
          await sleep(550);

          if (latencyScanCancelRequested) {
            await runCtl(['cancel', activeLatencyJobId], { cliTimeout: '5s', nodeTimeoutMs: 6000 }).catch(() => {});
            break;
          }

          const tickDelta = {};
          const jobInfo = await runCtl(['job', activeLatencyJobId], {
            cliTimeout: '6s',
            nodeTimeoutMs: 7000
          }).catch(() => null);

          if (jobInfo && typeof jobInfo === 'object') {
            ingestJobResults(jobInfo, recordCompletion, tickDelta, 'latency');
            if (Object.keys(tickDelta).length > 0) {
              jobStreamsResults = true;
            }
            if (jobInfo.state || jobInfo.status) {
              jobState = String(jobInfo.state || jobInfo.status).toLowerCase();
            }
          }

          const needFallbackPoll = !jobStreamsResults && (Date.now() - lastProfilesPoll) >= fallbackPollIntervalMs;
          if (needFallbackPoll) {
            lastProfilesPoll = Date.now();
            const profileQuery = useWholeGroupCmd ? ['profiles', '--group', String(gid)] : ['profiles'];
            const rawProfiles = await runCtl(profileQuery, { cliTimeout: '12s', nodeTimeoutMs: 15000 }).catch(() => null);
            if (rawProfiles) {
              const parsed = normalizeProfiles(rawProfiles);
              for (const np of parsed) {
                const existing = profileByIdLocal.get(np.id);
                if (existing) {
                  existing.latency = np.latency;
                  existing.latencyAt = np.latencyAt;
                }
                if (!batchSet.has(np.id) || completedMap.has(np.id)) continue;
                if ((np.latencyAt && np.latencyAt > 0) || (np.latency !== null && np.latency !== 0)) {
                  recordCompletion(np.id, { latency: np.latency > 0 ? np.latency : -1 }, tickDelta);
                }
              }
            }
          }

          publish(getPendingInBatch(), tickDelta);
        }

        if (!isFinishedJobState(jobState) && !latencyScanCancelRequested) {
          await runCtl(['cancel', activeLatencyJobId], { cliTimeout: '5s', nodeTimeoutMs: 6000 }).catch(() => {});
        }

        if (!latencyScanCancelRequested) {
          const endDelta = {};
          const profileQuery = useWholeGroupCmd ? ['profiles', '--group', String(gid)] : ['profiles'];
          const rawProfiles = await runCtl(profileQuery, { cliTimeout: '12s', nodeTimeoutMs: 15000 }).catch(() => null);
          if (rawProfiles) {
            const parsed = normalizeProfiles(rawProfiles);
            for (const np of parsed) {
              const existing = profileByIdLocal.get(np.id);
              if (existing) {
                existing.latency = np.latency;
                existing.latencyAt = np.latencyAt;
              }
            }
          }
          for (const id of batchIds) {
            if (!completedMap.has(id)) {
              const p = profileByIdLocal.get(id);
              const val = p && p.latency !== null && p.latency !== 0 ? p.latency : -1;
              recordCompletion(id, { latency: val }, endDelta);
            }
          }
          publish([], endDelta);
        }
        activeLatencyJobId = null;
      } else {
        const syncChunkSize = isSingle ? 1 : 20;
        for (let k = 0; k < batchIds.length; k += syncChunkSize) {
          if (latencyScanCancelRequested) break;
          const subIds = batchIds.slice(k, k + syncChunkSize);
          publish(subIds, {});

          const tickDelta = {};
          const res = await runCtl(['test', 'latency', ...subIds.map(String)], {
            cliTimeout: '45s',
            nodeTimeoutMs: 50000
          }).catch(() => null);

          ingestJobResults(res, recordCompletion, tickDelta, 'latency');

          let missingAny = false;
          for (const id of subIds) {
            if (!completedMap.has(id)) {
              missingAny = true;
              break;
            }
          }
          if (missingAny) {
            const rawProfiles = await runCtl(['profiles'], { cliTimeout: '12s', nodeTimeoutMs: 15000 }).catch(() => null);
            if (rawProfiles) {
              const parsed = normalizeProfiles(rawProfiles);
              for (const np of parsed) {
                const existing = profileByIdLocal.get(np.id);
                if (existing) {
                  existing.latency = np.latency;
                  existing.latencyAt = np.latencyAt;
                }
              }
            }
            for (const id of subIds) {
              if (!completedMap.has(id)) {
                const p = profileByIdLocal.get(id);
                const val = p && p.latency !== null && p.latency !== 0 ? p.latency : -1;
                recordCompletion(id, { latency: val }, tickDelta);
              }
            }
          }
          publish([], tickDelta);
        }
      }
    }
  } finally {
    const wasCancelled = latencyScanCancelRequested;
    latencyScanRunning = false;
    latencyScanCancelRequested = false;
    activeLatencyJobId = null;
    if (scanWaiters === 0) {
      await refreshSnapshot({ testedIds: Array.from(completedMap.keys()) });
    }
    emitLatencyProgress({
      kind: 'latency',
      scanning: false,
      cancelled: wasCancelled,
      single: isSingle,
      total: orderedTargetIds.length,
      done: completedMap.size,
      onlineCount,
      activeIds: [],
      deltaCompleted: {}
    });
  }

  return getFullSnapshot();
}

async function runSpeedAndIpTestInternal({ groupId, profileIds }) {
  if (engineState.phase !== 'ready') throw new Error(engineState.message);
  if (latencyScanRunning) throw new Error('Another test is already running');

  let targetIds = [];
  if (Array.isArray(profileIds) && profileIds.length > 0) {
    const existing = new Set(cachedProfiles.map(p => p.id));
    for (const rawId of profileIds) {
      const id = Number(rawId);
      if (id > 0 && existing.has(id) && !targetIds.includes(id)) targetIds.push(id);
      if (targetIds.length >= 24) break;
    }
  } else {
    const gid = (groupId !== null && groupId !== undefined && Number(groupId) >= 0) ? Number(groupId) : null;
    const pool = gid !== null ? cachedProfiles.filter(p => p.groupId === gid) : cachedProfiles;
    const alive = pool.filter(p => p.latency && p.latency > 0).sort((a, b) => a.latency - b.latency);
    const source = alive.length > 0 ? alive : pool.filter(p => !(p.latency !== null && p.latency < 0));
    targetIds = (source.length > 0 ? source : pool).slice(0, 12).map(p => p.id);
  }

  if (targetIds.length === 0) {
    throw new Error('No servers available to test');
  }

  latencyScanRunning = true;
  latencyScanCancelRequested = false;
  activeLatencyJobId = null;

  const profileByIdLocal = new Map(cachedProfiles.map(p => [p.id, p]));
  let totalSteps = targetIds.length * 2;
  let doneSteps = 0;
  let okSpeedCount = 0;
  const ipFailedSet = new Set();

  const publishSpeedProgress = (phaseLabel, activeIds, deltaProfiles = {}, includeTargets = false) => {
    emitLatencyProgress({
      kind: 'speed_ip',
      phaseLabel,
      scanning: true,
      single: targetIds.length === 1,
      total: totalSteps,
      done: doneSteps,
      onlineCount: okSpeedCount,
      targetIds: includeTargets ? targetIds : undefined,
      activeIds,
      deltaProfiles
    });
  };

  async function runOneSubBatch(kind, batchIds, deadlinePerItemMs) {
    const chunkCompleted = new Set();
    let job = null;
    let asyncSupported = true;
    try {
      job = await runCtl(['test', kind, ...batchIds.map(String), '--no-wait'], {
        cliTimeout: '12s',
        nodeTimeoutMs: 15000
      });
    } catch (err) {
      const msg = String(err.message || '').toLowerCase();
      if (msg.includes('unknown flag') || msg.includes('flag provided but not defined') || msg.includes('no-wait')) {
        asyncSupported = false;
      } else {
        throw err;
      }
    }

    const recordFn = (rid, data, delta) => {
      if (chunkCompleted.has(rid)) return;
      chunkCompleted.add(rid);
      doneSteps++;
      const p = profileByIdLocal.get(rid);
      if (kind === 'ip') {
        if (data.failed || (!data.country && !data.ipOut)) {
          ipFailedSet.add(rid);
        }
        if (!data.failed && data.country) {
          ensureGeoCachesLoaded();
          profileExitMap.set(String(rid), {
            country: data.country,
            ipOut: data.ipOut || ''
          });
        }
        if (p) {
          if (!data.failed && data.country) {
            p.country = data.country;
            p.countryVerified = true;
          }
          if (!data.failed && data.ipOut) p.ipOut = data.ipOut;
        }
        delta[rid] = {
          country: (!data.failed && data.country) ? data.country : '',
          ipOut: (!data.failed && data.ipOut) ? data.ipOut : '',
          countryVerified: Boolean(!data.failed && data.country)
        };
      } else {
        if (data.downloadBps > 0) okSpeedCount++;
        if (p) {
          p.downloadBps = data.downloadBps;
          p.uploadBps = data.uploadBps;
        }
        delta[rid] = { downloadBps: data.downloadBps, uploadBps: data.uploadBps };
      }
    };

    const jobId = job && typeof job === 'object' ? (job.id ?? job.job_id ?? job.ID) : null;
    if (asyncSupported && jobId !== null && jobId !== undefined) {
      activeLatencyJobId = String(jobId);
      const initDelta = {};
      ingestJobResults(job, recordFn, initDelta, kind);
      let jobState = String((job && (job.state || job.status)) || 'running').toLowerCase();
      publishSpeedProgress(
        kind === 'ip' ? 'Checking real exit IP & country...' : 'Measuring real download & upload speed...',
        batchIds.filter(id => !chunkCompleted.has(id)),
        initDelta
      );

      const deadline = Date.now() + Math.max(90000, batchIds.length * deadlinePerItemMs);
      while (!isFinishedJobState(jobState) && Date.now() < deadline) {
        await sleep(750);
        if (latencyScanCancelRequested) {
          await runCtl(['cancel', activeLatencyJobId], { cliTimeout: '5s', nodeTimeoutMs: 6000 }).catch(() => {});
          break;
        }
        const tickDelta = {};
        const jobInfo = await runCtl(['job', activeLatencyJobId], {
          cliTimeout: '6s',
          nodeTimeoutMs: 7000
        }).catch(() => null);
        if (jobInfo && typeof jobInfo === 'object') {
          ingestJobResults(jobInfo, recordFn, tickDelta, kind);
          if (jobInfo.state || jobInfo.status) {
            jobState = String(jobInfo.state || jobInfo.status).toLowerCase();
          }
        }
        publishSpeedProgress(
          kind === 'ip' ? 'Checking real exit IP & country...' : 'Measuring real download & upload speed...',
          batchIds.filter(id => !chunkCompleted.has(id)),
          tickDelta
        );
      }

      if (!isFinishedJobState(jobState) && !latencyScanCancelRequested) {
        await runCtl(['cancel', activeLatencyJobId], { cliTimeout: '5s', nodeTimeoutMs: 6000 }).catch(() => {});
      }
      activeLatencyJobId = null;
    } else {
      const res = await runCtl(['test', kind, ...batchIds.map(String)], {
        cliTimeout: '120s',
        nodeTimeoutMs: 125000
      }).catch(() => null);
      const delta = {};
      ingestJobResults(res, recordFn, delta, kind);
      publishSpeedProgress(
        kind === 'ip' ? 'Checking real exit IP & country...' : 'Measuring real download & upload speed...',
        [],
        delta
      );
    }

    if (!latencyScanCancelRequested) {
      const rawProfiles = await runCtl(['profiles'], { cliTimeout: '12s', nodeTimeoutMs: 15000 }).catch(() => null);
      const freshMap = new Map();
      if (rawProfiles) {
        const parsed = normalizeProfiles(rawProfiles);
        for (const np of parsed) {
          freshMap.set(np.id, np);
          const existing = profileByIdLocal.get(np.id);
          if (existing) {
            if (np.countryVerified) {
              existing.country = np.country;
              existing.countryVerified = true;
            }
            if (np.ipOut) existing.ipOut = np.ipOut;
            if (np.downloadBps) existing.downloadBps = np.downloadBps;
            if (np.uploadBps) existing.uploadBps = np.uploadBps;
          }
        }
      }
      const endDelta = {};
      for (const id of batchIds) {
        if (!chunkCompleted.has(id)) {
          const fresh = freshMap.get(id);
          if (kind === 'ip') {
            const hasVerified = Boolean(fresh && fresh.countryVerified && fresh.country);
            recordFn(
              id,
              {
                country: hasVerified ? fresh.country : '',
                ipOut: fresh ? fresh.ipOut : '',
                failed: !hasVerified && !(fresh && fresh.ipOut)
              },
              endDelta
            );
          } else {
            recordFn(
              id,
              {
                downloadBps: fresh && fresh.downloadBps ? fresh.downloadBps : -1,
                uploadBps: fresh && fresh.uploadBps ? fresh.uploadBps : -1
              },
              endDelta
            );
          }
        }
      }
      publishSpeedProgress(
        kind === 'ip' ? 'Checking real exit IP & country...' : 'Measuring real download & upload speed...',
        [],
        endDelta
      );
    }
  }

  try {
    publishSpeedProgress('Checking real exit IP & country...', targetIds.slice(0, 6), {}, true);

    for (let i = 0; i < targetIds.length; i += 10) {
      if (latencyScanCancelRequested) break;
      await runOneSubBatch('ip', targetIds.slice(i, i + 10), 8000).catch(err => {
        addLog('IP check batch skipped: ' + err.message);
      });
    }

    const speedTargets = targetIds.length <= 3
      ? targetIds
      : targetIds.filter(id => {
          if (ipFailedSet.has(id)) return false;
          const p = profileByIdLocal.get(id);
          if (!p) return false;
          if (p.country && BLOCKED_AI_COUNTRIES.has(p.country)) return false;
          return true;
        });

    doneSteps = targetIds.length;
    totalSteps = targetIds.length + speedTargets.length;

    for (let i = 0; i < speedTargets.length; i += 4) {
      if (latencyScanCancelRequested) break;
      await runOneSubBatch('speed', speedTargets.slice(i, i + 4), 25000).catch(err => {
        addLog('Speed batch skipped: ' + err.message);
      });
    }
  } finally {
    saveProfileExitCache();
    const wasCancelled = latencyScanCancelRequested;
    latencyScanRunning = false;
    latencyScanCancelRequested = false;
    activeLatencyJobId = null;
    if (scanWaiters === 0) {
      await refreshSnapshot();
    }
    emitLatencyProgress({
      kind: 'speed_ip',
      scanning: false,
      cancelled: wasCancelled,
      single: targetIds.length === 1,
      total: totalSteps,
      done: doneSteps,
      onlineCount: okSpeedCount,
      activeIds: [],
      deltaProfiles: {},
      deltaCompleted: {}
    });
  }

  return getFullSnapshot();
}

function runLatencyTest(payload) {
  if (latencyScanRunning) {
    return Promise.reject(new Error('Another test is already running'));
  }
  const p = runLatencyTestInternal(payload || {});
  activeLatencyPromise = p.finally(() => {
    if (activeLatencyPromise === p) activeLatencyPromise = null;
  });
  return activeLatencyPromise;
}

function runSpeedAndIpTest(payload) {
  if (latencyScanRunning) {
    return Promise.reject(new Error('Another test is already running'));
  }
  const p = runSpeedAndIpTestInternal(payload || {});
  activeLatencyPromise = p.finally(() => {
    if (activeLatencyPromise === p) activeLatencyPromise = null;
  });
  return activeLatencyPromise;
}

/* =========================================================================
   Engine Lifecycle & Connection Management
   ========================================================================= */

function resetRuntimeOnEngineDrop(errorMessage) {
  cachedStatus = {
    state: 'stopped',
    runningId: null,
    runningName: '',
    tun: false,
    version: cachedStatus.version || '',
    tunConflict: '',
    degraded: '',
    capabilities: null,
    inbound: null
  };
  latencyScanRunning = false;
  latencyScanCancelRequested = false;
  activeLatencyJobId = null;
  engineState = { phase: 'error', message: errorMessage };
  resetAiProbeConnections();
  restoreSystemProxy({ throwOnError: false })
    .then(res => {
      if (!res.ok) {
        engineState = {
          phase: 'error',
          message: `${errorMessage} (System Proxy restore failed: ${res.error || 'check Windows proxy settings'})`
        };
        broadcastState();
      }
    })
    .catch(() => {});
  updateTrayMenu();
  broadcastState();
}

async function cleanupOwnedOrphanEngine() {
  if (process.platform !== 'win32') return;
  const { throneExe, dataDir, keyFile } = getPaths();
  const expectedExe = path.resolve(throneExe).toLowerCase();
  const expectedDataDir = path.resolve(dataDir).toLowerCase();

  let ownedPids = [];
  try {
    const ps = `
Get-CimInstance Win32_Process -Filter "Name = 'Throne.exe'" -ErrorAction SilentlyContinue |
  Select-Object ProcessId, ExecutablePath, CommandLine |
  ConvertTo-Json -Compress
`;
    const out = await runPowerShell(ps);
    const trimmed = String(out || '').trim();
    if (trimmed) {
      const parsed = JSON.parse(trimmed);
      const list = Array.isArray(parsed) ? parsed : [parsed];
      for (const proc of list) {
        if (!proc || !proc.ProcessId) continue;
        const exePath = path.resolve(String(proc.ExecutablePath || '')).toLowerCase();
        const cmdLine = String(proc.CommandLine || '').replace(/\//g, '\\').toLowerCase();
        if (
          exePath === expectedExe &&
          cmdLine.includes('--headless') &&
          cmdLine.includes(expectedDataDir)
        ) {
          const pid = Number(proc.ProcessId);
          if (Number.isSafeInteger(pid) && pid > 0) ownedPids.push(pid);
        }
      }
    }
  } catch (err) {
    addLog('Orphan check skipped: ' + err.message);
    return;
  }

  if (ownedPids.length === 0) return;

  addLog(`Found ${ownedPids.length} owned orphaned Throne.exe process(es): ${ownedPids.join(', ')}`);
  if (fs.existsSync(keyFile)) {
    await runCtl(['disconnect'], { cliTimeout: '3s', nodeTimeoutMs: 4000 }).catch(() => {});
    await runCtl(['shutdown', '--yes'], { cliTimeout: '3s', nodeTimeoutMs: 4000 }).catch(() => {});
    await sleep(700);
  }

  for (const pid of ownedPids) {
    try {
      process.kill(pid, 0);
      await new Promise(resolve => {
        execFile('taskkill', ['/PID', String(pid), '/T', '/F'], { windowsHide: true, timeout: 4000 }, err => {
          if (err) {
            try { process.kill(pid, 'SIGKILL'); } catch (_) {}
          }
          resolve();
        });
      });
      addLog(`Terminated owned orphaned Throne.exe (PID=${pid})`);
    } catch (_) {}
  }
  await sleep(300);
}

async function startEngine() {
  const { throneExe, thronectlExe, dataDir, keyFile } = getPaths();
  fs.mkdirSync(dataDir, { recursive: true });

  const startupProxyRes = await restoreSystemProxy({ throwOnError: false });
  if (!startupProxyRes.ok) {
    addLog('Startup Windows System Proxy restore warning: ' + (startupProxyRes.error || 'unknown error'));
  }
  await cleanupOwnedOrphanEngine();

  if (!fs.existsSync(throneExe) || !fs.existsSync(thronectlExe)) {
    engineState = {
      phase: 'error',
      message: 'Throne.exe or thronectl.exe not found in runtime. Run setup.ps1.'
    };
    broadcastState();
    return;
  }

  engineState = { phase: 'starting', message: 'Starting Sutemi engine...' };
  broadcastState();
  addLog(`Launching ${throneExe} --headless --data-dir ${dataDir}`);

  const proc = spawn(throneExe, ['--headless', '--data-dir', dataDir, '--no-resume', '--no-kill-switch'], {
    cwd: path.dirname(throneExe),
    windowsHide: true,
    stdio: ['ignore', 'pipe', 'pipe']
  });
  throneProcess = proc;

  proc.on('error', err => {
    addLog('Failed to launch engine: ' + err.message);
    if (throneProcess !== proc) return;
    throneProcess = null;
    if (!isQuitting && !engineRestarting) {
      resetRuntimeOnEngineDrop('Failed to start Throne.exe: ' + err.message);
    }
  });

  proc.stdout.on('data', d => addLog('[Engine] ' + d.toString('utf8')));
  proc.stderr.on('data', d => addLog('[Engine ERR] ' + d.toString('utf8')));

  proc.on('exit', (code, signal) => {
    addLog(`Engine exited (code=${code}, signal=${signal})`);
    if (throneProcess !== proc) return;
    throneProcess = null;
    if (!isQuitting && !engineRestarting) {
      resetRuntimeOnEngineDrop('Engine stopped. Make sure no conflicting VPN client is running.');
    }
  });

  const deadline = Date.now() + 20000;
  while (Date.now() < deadline) {
    if (!throneProcess || throneProcess !== proc) return;
    if (fs.existsSync(keyFile)) {
      try {
        const st = normalizeStatus(await runCtl(['status'], { cliTimeout: '3s', nodeTimeoutMs: 4000 }));
        if (st.state !== 'starting') {
          cachedStatus = st;
          engineState = { phase: 'ready', message: 'Engine ready' };
          await detectProxyEndpoint();
          await applyOptimalScanSettings();
          await refreshSnapshot();
          broadcastState();
          return;
        }
      } catch (_) {}
    }
    await sleep(350);
  }

  await stopEngineGracefully().catch(() => {});
  engineState = {
    phase: 'error',
    message: 'Engine did not respond in 20s. Restart Sutemi engine.'
  };
  broadcastState();
}

async function stopEngineGracefully() {
  restoreSystemProxySync();
  await cancelActiveLatencyScan(true).catch(() => {});
  const proxyRes = await restoreSystemProxy({ throwOnError: false });
  if (!proxyRes.ok) {
    restoreSystemProxySync();
  }
  if (throneProcess) {
    try {
      await runCtl(['disconnect'], { cliTimeout: '5s', nodeTimeoutMs: 5500 });
    } catch (_) {}
    try {
      await runCtl(['shutdown', '--yes'], { cliTimeout: '4s', nodeTimeoutMs: 4500 });
    } catch (_) {}

    const proc = throneProcess;
    const exited = new Promise(resolve => {
      let done = false;
      const finish = () => {
        if (!done) {
          done = true;
          resolve();
        }
      };
      proc.once('exit', finish);
      setTimeout(finish, 1800);
    });
    await sleep(500);
    if (throneProcess) {
      try { throneProcess.kill(); } catch (_) {}
    }
    await exited;
    throneProcess = null;
  }
}

async function handleConnect(profileId) {
  if (engineState.phase !== 'ready') throw new Error(engineState.message);
  if (latencyScanRunning) {
    await cancelActiveLatencyScan(true).catch(() => {});
  }
  resetAiProbeConnections();

  let target;
  if (profileId === null || profileId === undefined) {
    if (cachedProfiles.length === 0) {
      throw new Error('No servers added. Add a server first.');
    }
    const fastest = [...cachedProfiles]
      .filter(p => p.latency && p.latency > 0)
      .sort((a, b) => a.latency - b.latency)[0] || cachedProfiles[0];
    target = String(fastest.id);
  } else if (profileId === 'last') {
    target = 'last';
  } else {
    target = String(parsePositiveId(profileId, 'profile ID'));
  }

  let enabledTunHere = false;
  try {
    if (currentMode === 'tun') {
      if (!cachedStatus.tun) {
        await runCtl(['tun', 'on'], { cliTimeout: '15s', nodeTimeoutMs: 18000 });
        enabledTunHere = true;
      }
      await restoreSystemProxy({ throwOnError: true });
    } else if (cachedStatus.tun) {
      await runCtl(['tun', 'off'], { cliTimeout: '10s', nodeTimeoutMs: 12000 });
    }

    const connectRaw = await runCtl(['connect', target], { cliTimeout: '35s', nodeTimeoutMs: 40000 });
    let st = normalizeStatus(connectRaw);
    if (st.state === 'connecting') {
      const waitDeadline = Date.now() + 15000;
      while (Date.now() < waitDeadline) {
        await sleep(400);
        const pollRaw = await runCtl(['status'], { cliTimeout: '4s', nodeTimeoutMs: 5000 }).catch(() => null);
        if (pollRaw) {
          st = normalizeStatus(pollRaw);
          if (st.state !== 'connecting') break;
        }
      }
    }
    if (!['running', 'connected', 'started'].includes(st.state)) {
      throw new Error(st.tunConflict || st.degraded || 'Connection failed or timed out');
    }

    if (currentMode === 'proxy') {
      try {
        await enableSystemProxy(proxyEndpoint);
      } catch (err) {
        await runCtl(['disconnect'], { cliTimeout: '5s', nodeTimeoutMs: 6000 }).catch(() => {});
        throw err;
      }
    }

    resetAiProbeConnections();
    const snap = await refreshSnapshot();
    const finalState = String((snap.status && snap.status.state) || '').toLowerCase();
    if (!['running', 'connected', 'started'].includes(finalState)) {
      throw new Error((snap.status && (snap.status.tunConflict || snap.status.degraded)) || 'Connection did not stay active');
    }
    return snap;
  } catch (err) {
    if (enabledTunHere) {
      await runCtl(['tun', 'off'], { cliTimeout: '10s', nodeTimeoutMs: 12000 }).catch(() => {});
    }
    await refreshSnapshot().catch(() => {});
    broadcastState();
    throw err;
  }
}

async function handleDisconnect() {
  resetAiProbeConnections();
  await cancelActiveLatencyScan(true).catch(() => {});

  try {
    await restoreSystemProxy({ throwOnError: true });
    if (engineState.phase === 'ready') {
      await runCtl(['disconnect'], { cliTimeout: '12s', nodeTimeoutMs: 15000 });
      if (cachedStatus.tun) {
        await runCtl(['tun', 'off'], { cliTimeout: '10s', nodeTimeoutMs: 12000 }).catch(() => {});
      }
    }
    return refreshSnapshot();
  } catch (err) {
    await refreshSnapshot().catch(() => {});
    broadcastState();
    throw err;
  }
}

async function handleSetMode(mode) {
  resetAiProbeConnections();
  await cancelActiveLatencyScan(true).catch(() => {});
  const next = mode === 'tun' ? 'tun' : 'proxy';
  const isConnected = ['running', 'connected', 'started'].includes(cachedStatus.state);

  try {
    if (next === 'tun') {
      if (isConnected) {
        await runCtl(['tun', 'on'], { cliTimeout: '15s', nodeTimeoutMs: 18000 });
        try {
          await restoreSystemProxy({ throwOnError: true });
        } catch (err) {
          await runCtl(['tun', 'off'], { cliTimeout: '10s', nodeTimeoutMs: 12000 }).catch(() => {});
          throw err;
        }
      } else {
        await restoreSystemProxy({ throwOnError: true });
      }
      currentMode = 'tun';
    } else {
      if (isConnected) {
        await enableSystemProxy(proxyEndpoint);
      }
      if (cachedStatus.tun) {
        try {
          await runCtl(['tun', 'off'], { cliTimeout: '10s', nodeTimeoutMs: 12000 });
        } catch (err) {
          if (isConnected) {
            await restoreSystemProxy({ throwOnError: false }).catch(() => {});
          }
          throw err;
        }
      }
      currentMode = 'proxy';
    }
    return refreshSnapshot();
  } catch (err) {
    await refreshSnapshot().catch(() => {});
    broadcastState();
    throw err;
  }
}

async function handleImport(text, groupId, smartFilter = true, strictTls = false) {
  if (typeof text !== 'string') throw new Error('Import payload must be text');
  if (text.length > 12 * 1024 * 1024) throw new Error('Import payload too large');
  const validGroupId = parseGroupId(groupId, { allowNull: true });
  await cancelActiveLatencyScan(true).catch(() => {});
  const trimmed = text.trim();
  if (!trimmed) throw new Error('Paste a link or subscription URL');

  let importSummary = null;
  const isSingleUrl = /^https?:\/\/\S+$/i.test(trimmed);

  try {
    if (isSingleUrl) {
      const existing = cachedGroups.find(g => g.url === trimmed) ||
        Object.entries((readUiState().smartSubs) || {})
          .map(([gid, meta]) => meta.url === trimmed ? cachedGroups.find(g => g.id === Number(gid)) : null)
          .find(Boolean) ||
        null;

      if (smartFilter) {
        let hostLabel = 'Custom Sub';
        try {
          const u = new URL(trimmed);
          const seg = u.pathname.split('/').filter(Boolean).pop() || '';
          hostLabel = seg ? `${u.hostname}/${seg}`.slice(0, 34) : u.hostname;
        } catch (_) {}
        const groupName = existing ? existing.name : hostLabel;
        const res = await smartImportSubscription(trimmed, groupName, existing, { strictTls });
        if (!res.fallbackToRaw) {
          importSummary = `Loaded ${res.keptCount} fast servers (<=${MAX_PING_MS}ms), removed ${res.removedCount} slow/dead${res.unknownCount > 0 ? `, ${res.unknownCount} unknown` : ''}`;
          const snap = await refreshSnapshot();
          return { ...snap, importSummary };
        }
      }

      const beforeIds = new Set(cachedProfiles.map(p => p.id));
      if (existing && existing.url) {
        await runCtl(['sub', 'update', String(existing.id)], { cliTimeout: '120s', nodeTimeoutMs: 125000 });
      } else {
        if (existing) {
          const isConnected = ['running', 'connected', 'started'].includes(cachedStatus.state);
          const runId = Number(cachedStatus.runningId);
          if (isConnected && cachedProfiles.some(p => p.id === runId && p.groupId === existing.id)) {
            await handleDisconnect();
          }
          const savedState = readUiState();
          if (savedState.smartSubs && savedState.smartSubs[String(existing.id)]) {
            const nextSmart = { ...savedState.smartSubs };
            delete nextSmart[String(existing.id)];
            writeUiState({ smartSubs: nextSmart });
          }
          await runCtl(['group', 'rm', String(existing.id)], { cliTimeout: '60s', nodeTimeoutMs: 65000 }).catch(() => {});
        }
        try {
          await runCtl(['sub', 'add', trimmed], { cliTimeout: '120s', nodeTimeoutMs: 125000 });
        } catch (_) {
          await runCtl(['import', '--url', trimmed], { cliTimeout: '120s', nodeTimeoutMs: 125000 });
        }
      }

      const rawAfter = await runCtl(['profiles'], { cliTimeout: '20s', nodeTimeoutMs: 25000 }).catch(() => null);
      if (rawAfter) {
        const candidates = normalizeProfiles(rawAfter)
          .filter(p => !beforeIds.has(p.id) || (existing && p.groupId === existing.id && (!p.latency || p.latency <= 0 || p.latency > MAX_PING_MS)))
          .map(p => p.id);
        if (candidates.length > AUTO_PRUNE_TEST_LIMIT) {
          importSummary = `Loaded ${candidates.length} servers (use Ping all to scan)`;
        } else if (candidates.length > 0 && smartFilter) {
          const stats = await testAndPruneProfiles(candidates);
          importSummary = `Loaded ${stats.keptCount} fast servers (<=${MAX_PING_MS}ms), removed ${stats.removedCount} slow/dead${stats.unknownCount > 0 ? `, ${stats.unknownCount} unknown` : ''}`;
        } else if (candidates.length > 0) {
          importSummary = `Loaded ${candidates.length} server(s)`;
        }
      }
    } else {
      const beforeIds = new Set(cachedProfiles.map(p => p.id));
      const decodedLines = extractShareLinkLinesFromBody(trimmed);
      let importText = trimmed;

      if (decodedLines && decodedLines.length > 0) {
        if (smartFilter && decodedLines.length > 150) {
          const curated = await curateLinksList(decodedLines, SMART_IMPORT_LIMIT, { strictTls });
          if (curated.lines.length === 0) {
            throw new Error(`No fast servers (<=${MAX_PING_MS}ms) found in pasted list`);
          }
          importText = curated.lines.join('\n');
        } else {
          importText = decodedLines.join('\n');
        }
      }

      await importTextChunked(importText, validGroupId);

      const rawAfter = await runCtl(['profiles'], { cliTimeout: '20s', nodeTimeoutMs: 25000 }).catch(() => null);
      if (rawAfter) {
        const newIds = normalizeProfiles(rawAfter).filter(p => !beforeIds.has(p.id)).map(p => p.id);
        if (newIds.length > AUTO_PRUNE_TEST_LIMIT) {
          importSummary = `Imported ${newIds.length} server(s) (use Ping all to scan)`;
        } else if (newIds.length > 5 && smartFilter) {
          const stats = await testAndPruneProfiles(newIds);
          importSummary = stats.keptCount > 0
            ? `Loaded ${stats.keptCount} server(s)` + (stats.removedCount > 0 ? `, removed ${stats.removedCount} dead/slow${stats.unknownCount > 0 ? `, ${stats.unknownCount} unknown` : ''}` : (stats.unknownCount > 0 ? `, ${stats.unknownCount} unknown` : ''))
            : `No working servers added (removed ${stats.removedCount} dead/slow${stats.unknownCount > 0 ? `, ${stats.unknownCount} unknown` : ''})`;
        } else if (newIds.length > 0) {
          importSummary = `Imported ${newIds.length} server(s)`;
        }
      }
    }

    const snap = await refreshSnapshot();
    return { ...snap, importSummary };
  } finally {
    emitLatencyProgress({ kind: 'importing', scanning: false, total: 100, done: 100, label: '' });
  }
}

async function handleAddBuiltin(sourceId, smartFilter = true, strictTls = false) {
  await cancelActiveLatencyScan(true).catch(() => {});
  const src = BUILTIN_SOURCES.find(s => s.id === sourceId);
  if (!src) throw new Error('Source not found');

  const saved = readUiState();
  const smartSubs = saved.smartSubs || {};
  const existing = cachedGroups.find(g => g.url === src.url || g.name === src.name) ||
    Object.entries(smartSubs)
      .map(([gid, meta]) => meta.url === src.url ? cachedGroups.find(g => g.id === Number(gid)) : null)
      .find(Boolean) ||
    null;

  try {
    if (smartFilter) {
      const res = await smartImportSubscription(src.url, src.name, existing, { strictTls });
      if (!res.fallbackToRaw) {
        const snap = await refreshSnapshot();
        return {
          ...snap,
          importSummary: `${src.name}: ${res.keptCount} fast servers (<=${MAX_PING_MS}ms) kept, ${res.removedCount} dead/slow removed${res.unknownCount > 0 ? `, ${res.unknownCount} unknown` : ''}`
        };
      }
    }

    if (existing && !existing.url) {
      const isConnected = ['running', 'connected', 'started'].includes(cachedStatus.state);
      const runId = Number(cachedStatus.runningId);
      if (isConnected && cachedProfiles.some(p => p.id === runId && p.groupId === existing.id)) {
        await handleDisconnect();
      }
      if (smartSubs[String(existing.id)]) {
        const nextSmart = { ...smartSubs };
        delete nextSmart[String(existing.id)];
        writeUiState({ smartSubs: nextSmart });
      }
      await runCtl(['group', 'rm', String(existing.id)], { cliTimeout: '30s', nodeTimeoutMs: 35000 }).catch(() => {});
    }

    const beforeIds = new Set(cachedProfiles.map(p => p.id));
    if (existing && existing.url) {
      await runCtl(['sub', 'update', String(existing.id)], { cliTimeout: '120s', nodeTimeoutMs: 125000 });
    } else {
      await runCtl(['sub', 'add', src.url, '--name', src.name], { cliTimeout: '120s', nodeTimeoutMs: 125000 });
    }

    let importSummary = null;
    const rawAfter = await runCtl(['profiles'], { cliTimeout: '20s', nodeTimeoutMs: 25000 }).catch(() => null);
    if (rawAfter) {
      const candidates = normalizeProfiles(rawAfter)
        .filter(p => !beforeIds.has(p.id) || (existing && p.groupId === existing.id && (!p.latency || p.latency <= 0 || p.latency > MAX_PING_MS)))
        .map(p => p.id);
      if (candidates.length > AUTO_PRUNE_TEST_LIMIT) {
        importSummary = `${src.name}: loaded ${candidates.length} servers (use Ping all to scan)`;
      } else if (candidates.length > 0 && smartFilter) {
        const stats = await testAndPruneProfiles(candidates);
        importSummary = `${src.name}: ${stats.keptCount} fast servers (<=${MAX_PING_MS}ms) kept, ${stats.removedCount} dead/slow removed${stats.unknownCount > 0 ? `, ${stats.unknownCount} unknown` : ''}`;
      } else if (candidates.length > 0) {
        importSummary = `${src.name}: loaded ${candidates.length} server(s)`;
      }
    }

    const snap = await refreshSnapshot();
    return { ...snap, importSummary };
  } finally {
    emitLatencyProgress({ kind: 'importing', scanning: false, total: 100, done: 100, label: '' });
  }и
}

async function deleteProfilesChunked(rawIds) {
  const seen = new Set();
  const cleanIds = [];
  for (const raw of rawIds) {
    const n = Number(raw);
    if (Number.isFinite(n) && n > 0 && !seen.has(n)) {
      seen.add(n);
      cleanIds.push(n);
    }
  }
  if (cleanIds.length === 0) return;

  const isConnected = ['running', 'connected', 'started'].includes(cachedStatus.state);
  const runId = Number(cachedStatus.runningId);
  if (isConnected && runId > 0 && seen.has(runId)) {
    await handleDisconnect();
  }

  const chunkSize = 500;
  for (let i = 0; i < cleanIds.length; i += chunkSize) {
    const chunk = cleanIds.slice(i, i + chunkSize).map(String);
    await runCtl(['profile', 'rm', ...chunk], { cliTimeout: '60s', nodeTimeoutMs: 65000 });
  }
}

function updateTrayMenu() {
  if (!tray) return;
  const isConnected = ['running', 'connected', 'started'].includes(cachedStatus.state);
  const menu = Menu.buildFromTemplate([
    { label: 'Open Sutemi', click: () => { if (mainWindow) { mainWindow.show(); mainWindow.focus(); } } },
    { type: 'separator' },
    {
      label: isConnected ? 'Disconnect VPN' : 'Connect fastest server',
      click: async () => {
        try {
          await runExclusive(() => {
            if (isConnected) return handleDisconnect();
            const fastest = [...cachedProfiles]
              .filter(p => p.latency && p.latency > 0)
              .sort((a, b) => a.latency - b.latency)[0] || cachedProfiles[0];
            return handleConnect(fastest ? fastest.id : null);
          });
        } catch (_) {}
        broadcastState();
      }
    },
    { type: 'separator' },
    { label: 'Quit completely', click: () => { isQuitting = true; app.quit(); } }
  ]);
  tray.setContextMenu(menu);
  tray.setToolTip(isConnected ? `Sutemi - Connected (${cachedStatus.runningName || 'VPN'})` : 'Sutemi - Disconnected');
}

function createWindow() {
  const icon = createAppIcon();
  mainWindow = new BrowserWindow({
    width: 1060,
    height: 760,
    minWidth: 820,
    minHeight: 620,
    title: 'Sutemi',
    icon,
    backgroundColor: '#0c0e13',
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true
    }
  });

  mainWindow.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  mainWindow.webContents.on('will-navigate', (event, targetUrl) => {
    if (!isExpectedAppUrl(targetUrl)) {
      event.preventDefault();
    }
  });

  mainWindow.loadFile(path.join(__dirname, 'index.html'));

  mainWindow.on('close', event => {
    if (!isQuitting) {
      event.preventDefault();
      mainWindow.hide();
    }
  });

  // Windows shutdown / logoff / restart (WM_ENDSESSION)
  mainWindow.on('session-end', () => {
    isQuitting = true;
    cleaningUp = true;
    restoreSystemProxySync();
    if (throneProcess) {
      try { throneProcess.kill(); } catch (_) {}
      throneProcess = null;
    }
  });

  if (!tray) {
    tray = new Tray(icon);
    tray.on('double-click', () => {
      if (mainWindow) {
        mainWindow.show();
        mainWindow.focus();
      }
    });
    updateTrayMenu();
  }
}

function parsePositiveId(value, label = 'ID') {
  if (typeof value === 'boolean' || value === null || value === undefined || value === '') {
    throw new Error(`Invalid ${label}`);
  }
  const num = Number(value);
  if (!Number.isSafeInteger(num) || num <= 0) {
    throw new Error(`Invalid ${label}`);
  }
  return num;
}

function parseGroupId(value, { allowNull = false } = {}) {
  if (value === null || value === undefined || value === '') {
    if (allowNull) return null;
    throw new Error('Invalid group ID');
  }
  if (typeof value === 'boolean') {
    throw new Error('Invalid group ID');
  }
  const num = Number(value);
  if (!Number.isSafeInteger(num) || num < 0) {
    throw new Error('Invalid group ID');
  }
  return num;
}

function parseScanPayload(payload) {
  if (payload === null || payload === undefined) {
    return { groupId: null, profileIds: null };
  }
  if (typeof payload !== 'object' || Array.isArray(payload)) {
    throw new Error('Invalid scan payload');
  }
  const groupId = parseGroupId(payload.groupId, { allowNull: true });
  let profileIds = null;
  if (payload.profileIds !== null && payload.profileIds !== undefined) {
    if (!Array.isArray(payload.profileIds)) {
      throw new Error('Invalid profileIds list');
    }
    if (payload.profileIds.length > 50000) {
      throw new Error('Too many profile IDs');
    }
    profileIds = payload.profileIds.map(id => parsePositiveId(id, 'profile ID'));
  }
  return { groupId, profileIds };
}

function assertTrustedSender(event) {
  if (!event || !event.sender || !mainWindow || mainWindow.isDestroyed()) {
    throw new Error('Untrusted IPC sender');
  }
  if (event.sender.id !== mainWindow.webContents.id) {
    throw new Error('Untrusted IPC sender');
  }
  if (!event.senderFrame) {
    throw new Error('Untrusted IPC frame');
  }
  const mainFrame = mainWindow.webContents.mainFrame;
  if (
    !mainFrame ||
    event.senderFrame.parent !== null ||
    event.senderFrame.routingId !== mainFrame.routingId ||
    event.senderFrame.processId !== mainFrame.processId ||
    !isExpectedAppUrl(event.senderFrame.url)
  ) {
    throw new Error('Untrusted IPC origin');
  }
}

function trustedHandle(channel, fn) {
  ipcMain.handle(channel, (event, ...args) => {
    assertTrustedSender(event);
    return fn(event, ...args);
  });
}

function lockedHandle(channel, fn) {
  ipcMain.handle(channel, (event, ...args) => {
    assertTrustedSender(event);
    return runExclusive(() => fn(event, ...args));
  });
}

let liveInflightPromise = null;

function registerIpc() {
  trustedHandle('app:get-state', () => getFullSnapshot());
  trustedHandle('app:refresh', () => refreshSnapshot());
  trustedHandle('app:live', async () => {
    if (engineState.phase !== 'ready') return { downloadBps: 0, uploadBps: 0 };
    const isConnected = ['running', 'connected', 'started'].includes(cachedStatus.state);
    if (!isConnected) return { downloadBps: 0, uploadBps: 0 };
    if (liveInflightPromise) return liveInflightPromise;

    liveInflightPromise = (async () => {
      try {
        const res = await runCtl(['live'], { cliTimeout: '3s', nodeTimeoutMs: 4000 });
        const now = Date.now();
        if (now - lastLiveStatusCheckAt >= 5000) {
          lastLiveStatusCheckAt = now;
          const rawSt = await runCtl(['status'], { cliTimeout: '3s', nodeTimeoutMs: 4000 }).catch(() => null);
          if (rawSt) {
            const st = normalizeStatus(rawSt);
            const stillRunning = ['running', 'connected', 'started'].includes(st.state);
            if (!stillRunning || Boolean(st.tun) !== Boolean(cachedStatus.tun)) {
              await refreshSnapshot();
              broadcastState();
            }
          }
        }
        const raw = Array.isArray(res) ? res[res.length - 1] : res;
        if (!raw || typeof raw !== 'object') return { downloadBps: 0, uploadBps: 0 };
        const src = raw.proxy || (raw.stats && raw.stats.proxy) || raw.traffic || raw.speed || raw;
        const down = Number(src.down ?? src.download_bps ?? src.rx_bps ?? src.download ?? src.rx ?? 0) || 0;
        const up = Number(src.up ?? src.upload_bps ?? src.tx_bps ?? src.upload ?? src.tx ?? 0) || 0;
        return { downloadBps: down, uploadBps: up };
      } catch (_) {
        const rawSt = await runCtl(['status'], { cliTimeout: '3s', nodeTimeoutMs: 4000 }).catch(() => null);
        if (rawSt) {
          const st = normalizeStatus(rawSt);
          if (!['running', 'connected', 'started'].includes(st.state) || Boolean(st.tun) !== Boolean(cachedStatus.tun)) {
            await refreshSnapshot();
            broadcastState();
          }
        }
        return { downloadBps: 0, uploadBps: 0 };
      } finally {
        liveInflightPromise = null;
      }
    })();

    return liveInflightPromise;
  });
  lockedHandle('app:connect', (_e, id) => {
    if (id !== null && id !== undefined && id !== 'last') {
      parsePositiveId(id, 'profile ID');
    }
    return handleConnect(id);
  });
  lockedHandle('app:disconnect', () => handleDisconnect());
  lockedHandle('app:set-mode', (_e, mode) => {
    if (mode !== 'proxy' && mode !== 'tun') {
      throw new Error('Invalid connection mode');
    }
    return handleSetMode(mode);
  });
  lockedHandle('app:import', (_e, payload) => {
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
      throw new Error('Invalid import payload');
    }
    return handleImport(
      payload.text,
      payload.groupId,
      payload.smartFilter !== false,
      Boolean(payload.strictTls)
    );
  });
  trustedHandle('app:read-clipboard', () => clipboard.readText());
  lockedHandle('app:add-builtin', (_e, arg) => {
    const sourceId = typeof arg === 'string' ? arg : (arg && typeof arg === 'object' ? arg.sourceId : null);
    if (typeof sourceId !== 'string' || !sourceId || sourceId.length > 64) {
      throw new Error('Invalid built-in source ID');
    }
    const smartFilter = typeof arg === 'object' && arg !== null ? (arg.smartFilter !== false) : true;
    const strictTls = typeof arg === 'object' && arg !== null ? Boolean(arg.strictTls) : false;
    return handleAddBuiltin(sourceId, smartFilter, strictTls);
  });
  trustedHandle('app:test-latency', (_e, payload) => runLatencyTest(parseScanPayload(payload)));
  trustedHandle('app:test-speed-ip', (_e, payload) => runSpeedAndIpTest(parseScanPayload(payload)));
  trustedHandle('app:measure-speed', () => measureTunnelSpeedInternal());
  trustedHandle('app:cancel-latency', async () => {
    await cancelActiveLatencyScan(false);
    return true;
  });
  trustedHandle('app:check-ai', (_e, payload) => {
    const withSpeed = Boolean(payload && typeof payload === 'object' && payload.withSpeed);
    return checkAiAndIpInternal({ withSpeed });
  });
  lockedHandle('app:delete-profiles', async (_e, ids) => {
    if (!Array.isArray(ids)) throw new Error('Invalid profiles list');
    if (ids.length === 0) return getFullSnapshot();
    const validIds = ids.map(id => parsePositiveId(id, 'profile ID'));
    await cancelActiveLatencyScan(true).catch(() => {});
    await deleteProfilesChunked(validIds);
    return refreshSnapshot();
  });
  lockedHandle('app:delete-group', async (_e, groupId) => {
    const gid = parseGroupId(groupId, { allowNull: false });
    await cancelActiveLatencyScan(true).catch(() => {});

    const isConnected = ['running', 'connected', 'started'].includes(cachedStatus.state);
    const runId = Number(cachedStatus.runningId);
    const runningInGroup = isConnected && cachedProfiles.some(p => p.id === runId && p.groupId === gid);
    if (runningInGroup) {
      await handleDisconnect();
    }

    if (gid > 0) {
      const saved = readUiState();
      if (saved.smartSubs && saved.smartSubs[String(gid)]) {
        const nextSmart = { ...saved.smartSubs };
        delete nextSmart[String(gid)];
        writeUiState({ smartSubs: nextSmart });
      }
      try {
        await runCtl(['group', 'rm', String(gid)], { cliTimeout: '60s', nodeTimeoutMs: 65000 });
        return refreshSnapshot();
      } catch (_) {}
    }

    const ids = cachedProfiles.filter(p => p.groupId === gid).map(p => p.id);
    if (ids.length > 0) {
      await deleteProfilesChunked(ids);
    }
    return refreshSnapshot();
  });
  trustedHandle('app:get-logs', async () => {
    let engineTail = [];
    const formatLogEntry = x => {
      if (typeof x === 'string') return x;
      if (!x || typeof x !== 'object') return String(x ?? '');
      if (x.line) return String(x.line);
      const time = x.time || x.ts || x.timestamp || '';
      const lvl = x.level || x.lvl || '';
      const msg = x.message || x.msg || '';
      if (msg) return [time, lvl, msg].filter(Boolean).join(' ');
      return JSON.stringify(x);
    };
    if (engineState.phase === 'ready') {
      try {
        const res = await runCtl(['logs', '-n', '40'], { cliTimeout: '5s', nodeTimeoutMs: 6000 });
        if (Array.isArray(res)) {
          engineTail = res.map(formatLogEntry);
        } else if (res && typeof res === 'object') {
          const list = res.lines || res.logs || res.entries;
          if (Array.isArray(list)) engineTail = list.map(formatLogEntry);
        } else if (typeof res === 'string') {
          engineTail = res.split(/\r?\n/);
        }
      } catch (_) {}
    }
    return [...engineLogs.slice(-40), ...engineTail.slice(-40)].join('\n');
  });
  lockedHandle('app:restart-engine', async () => {
    if (engineRestarting) return getFullSnapshot();
    engineRestarting = true;
    try {
      await stopEngineGracefully();
      await startEngine();
    } finally {
      engineRestarting = false;
    }
    return getFullSnapshot();
  });
}

const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.show();
      mainWindow.focus();
    }
  });

  app.on('web-contents-created', (_event, contents) => {
    contents.on('will-attach-webview', event => event.preventDefault());
    contents.setWindowOpenHandler(() => ({ action: 'deny' }));
    contents.on('will-navigate', (event, targetUrl) => {
      if (!isExpectedAppUrl(targetUrl)) {
        event.preventDefault();
      }
    });
  });

  app.whenReady().then(() => {
    session.defaultSession.setPermissionRequestHandler((_wc, _permission, callback) => callback(false));
    session.defaultSession.setPermissionCheckHandler(() => false);
    registerIpc();
    createWindow();
    runExclusive(() => startEngine()).catch(err => addLog('Startup error: ' + err.message));

    if (powerMonitor && typeof powerMonitor.on === 'function') {
      powerMonitor.on('shutdown', () => {
        isQuitting = true;
        cleaningUp = true;
        restoreSystemProxySync();
        if (throneProcess) {
          try { throneProcess.kill(); } catch (_) {}
          throneProcess = null;
        }
      });
    }
  });

  app.on('before-quit', async event => {
    // Synchronously restore proxy BEFORE any async wait so OS shutdown cannot leave proxy stuck
    restoreSystemProxySync();
    if (cleaningUp) return;
    if (throneProcess || systemProxyActive || readUiState().proxyActiveByUs) {
      event.preventDefault();
      isQuitting = true;
      cleaningUp = true;
      try {
        await stopEngineGracefully();
      } catch (err) {
        addLog('Cleanup error on quit: ' + err.message);
        restoreSystemProxySync();
      } finally {
        app.exit(0);
      }
    }
  });

  app.on('will-quit', () => {
    restoreSystemProxySync();
  });

  app.on('window-all-closed', () => {
    if (isQuitting) app.quit();
  });

  const handleTermSignal = () => {
    restoreSystemProxySync();
    if (cleaningUp) return;
    cleaningUp = true;
    isQuitting = true;
    stopEngineGracefully()
      .catch(() => {})
      .finally(() => {
        restoreSystemProxySync();
        process.exit(0);
      });
  };
  process.on('SIGINT', handleTermSignal);
  process.on('SIGTERM', handleTermSignal);
  process.on('SIGHUP', handleTermSignal);
  process.on('SIGBREAK', handleTermSignal);
  process.on('exit', () => {
    restoreSystemProxySync();
  });
}