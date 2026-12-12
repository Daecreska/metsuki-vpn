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
const dns = require('node:dns').promises;

const PORT = Number(process.env.PORT || 3000);
const SRC_DIR = path.resolve(__dirname, '..', 'src');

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
    id: 'pool-1',
    name: 'Pool #1',
    desc: 'VLESS & Reality server pool',
    url: 'https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/vless.txt',
    tier: 'public',
  },
  {
    id: 'pool-2',
    name: 'Pool #2',
    desc: 'Multi-protocol mixed server pool',
    url: 'https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Sub1.txt',
    tier: 'public',
  },
  {
    id: 'pool-3',
    name: 'Pool #3',
    desc: 'High-availability global server pool',
    url: 'https://raw.githubusercontent.com/matinGhanbari/v2ray-configs/main/subscriptions/v2ray/super-sub.txt',
    tier: 'public',
  },
  {
    id: 'pool-4',
    name: 'Pool #4',
    desc: 'Trojan & TLS server pool',
    url: 'https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/trojan.txt',
    tier: 'public',
  },
];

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
    leakGuard: {
      forceDoh: true,
      dohUrl: 'https://1.1.1.1/dns-query',
      blockIpv6: true,
      blockAdsTrackers: true,
      killSwitchStrict: false,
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
      coreVersion: state.preferences.coreKind === 'xray' ? 'Xray 25.1.30 (preview)' : 'sing-box 1.11.4 (preview)',
      singboxAvailable: true,
      xrayAvailable: true,
      wintunAvailable: true,
      corePath: 'runtime/core/sing-box.exe',
    },
    status: {
      state: state.connected ? 'running' : 'stopped',
      runningId: state.connected ? state.runningId : null,
      version: state.preferences.coreKind === 'xray' ? 'Xray 25.1.30' : 'sing-box 1.11.4',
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
    builtinSources: BUILTIN_SOURCES,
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

function parseSimpleUris(text, groupId) {
  const lines = String(text || '').split(/\r?\n/).map(s => s.trim()).filter(Boolean);
  const created = [];
  for (const line of lines) {
    const m = line.match(/^(vless|vmess|trojan|ss|hy2|hysteria2|tuic):\/\//i);
    if (!m) continue;
    const proto = m[1].toUpperCase().replace('HYSTERIA2', 'HY2');
    let host = 'relay.example.net';
    let port = 443;
    let name = `${proto} Relay`;
    try {
      const normalized = line.replace(/^(vless|trojan|hy2|hysteria2|tuic):\/\//i, 'https://');
      const u = new URL(normalized);
      if (u.hostname) host = u.hostname;
      if (u.port) port = Number(u.port) || 443;
      if (u.hash && u.hash.length > 1) name = decodeURIComponent(u.hash.slice(1)).slice(0, 80);
      else name = `${proto} ${host}:${port}`;
    } catch (_) {}
    created.push({
      id: state.nextProfileId++,
      groupId,
      name,
      type: proto === 'VLESS' && line.includes('security=reality') ? 'VLESS-REALITY' : proto,
      address: host,
      port,
      sni: host,
      insecure: line.includes('insecure=1') || line.includes('allowInsecure=1'),
      country: 'WW',
      countryVerified: false,
      latency: null,
      downloadBps: 0,
      uploadBps: 0,
      ipOut: '',
      asn: '',
      aiStatus: 'unknown',
      aiTrustScore: null,
      aiCheckedAt: null,
      quarantined: false,
      addedAt: Date.now(),
    });
  }
  return created;
}

function fetchText(urlStr) {
  return new Promise((resolve, reject) => {
    const req = https.get(urlStr, { timeout: 10000, headers: { 'User-Agent': 'Sutemi/2.0' } }, res => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        return fetchText(new URL(res.headers.location, urlStr).toString()).then(resolve, reject);
      }
      if (res.statusCode < 200 || res.statusCode >= 300) {
        return reject(new Error(`HTTP ${res.statusCode}`));
      }
      const chunks = [];
      let total = 0;
      res.on('data', c => {
        total += c.length;
        if (total <= 4 * 1024 * 1024) chunks.push(c);
      });
      res.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    });
    req.on('error', reject);
    req.on('timeout', () => {
      req.destroy(new Error('Request timed out'));
    });
  });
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
        title: 'UDP / QUIC Reachability',
        status: 'ok',
        summary: 'UDP/QUIC ready for Hysteria2 & TUIC',
        detail: 'Low-latency QUIC transport available for fast encrypted tunneling.',
        latencyMs: 24,
      },
      {
        id: 'dpi',
        title: 'TLS 1.3 SNI DPI Probe',
        status: tlsOk ? 'ok' : 'warn',
        summary: tlsOk ? `TLS 1.3 handshake clean (${tlsMs} ms)` : 'TCP:443 filtering detected — enable Strict TLS & VLESS-Reality',
        detail: 'VLESS-Reality with uTLS Chrome fingerprint neutralizes active SNI inspection.',
        latencyMs: tlsMs,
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
      pushLog(
        `Updated Leak Guard (IPv6 block=${state.preferences.leakGuard.blockIpv6}, Ad block=${state.preferences.leakGuard.blockAdsTrackers})`
      );
      return sendJson(res, 200, emitState());
    }

    if (urlPath === '/api/import' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const text = String(body.text || '').trim();
      if (!text) return sendJson(res, 400, { error: 'Paste a URI or subscription URL' });
      let gid = Number(body.groupId) || 1;
      let raw = text;
      if (/^https?:\/\//i.test(text) && !text.includes('\n')) {
        try {
          raw = await fetchText(text);
          const u = new URL(text);
          gid = state.nextGroupId++;
          state.groups.push({
            id: gid,
            name: u.hostname,
            url: text,
            updatedAt: Date.now(),
            isBuiltin: false,
            sourceId: null,
            smartFiltered: Boolean(body.smartFilter),
            strictTls: Boolean(body.strictTls),
          });
        } catch (err) {
          return sendJson(res, 400, { error: `Subscription fetch failed: ${err.message}` });
        }
      }
      let added = parseSimpleUris(raw, gid);
      if (!added.length && !raw.includes('://')) {
        try {
          const decoded = Buffer.from(raw.replace(/\s+/g, ''), 'base64').toString('utf8');
          added = parseSimpleUris(decoded, gid);
        } catch (_) {}
      }
      if (!added.length) return sendJson(res, 400, { error: 'No valid proxy URIs found in input' });
      const kept = body.smartFilter ? added.slice(0, 120) : added;
      state.profiles.push(...kept);
      const summary = `Imported ${kept.length} server(s)`;
      pushLog(summary);
      return sendJson(res, 200, emitState(summary));
    }

    if (urlPath === '/api/builtin' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const src = BUILTIN_SOURCES.find(s => s.id === body.sourceId);
      if (!src) return sendJson(res, 404, { error: 'Unknown server pool' });
      let text = '';
      try {
        text = await fetchText(src.url);
      } catch (err) {
        return sendJson(res, 502, { error: `Server pool unavailable: ${err.message}` });
      }
      let grp = state.groups.find(g => g.sourceId === src.id);
      const targetGid = grp ? grp.id : state.nextGroupId;
      let parsed = parseSimpleUris(text, targetGid);
      if (!parsed.length) {
        try {
          parsed = parseSimpleUris(Buffer.from(text.replace(/\s+/g, ''), 'base64').toString('utf8'), targetGid);
        } catch (_) {}
      }
      if (!parsed.length) {
        return sendJson(res, 502, { error: `No valid servers returned by ${src.name}` });
      }
      if (!grp) {
        grp = {
          id: state.nextGroupId++,
          name: src.name,
          url: src.url,
          updatedAt: Date.now(),
          isBuiltin: true,
          sourceId: src.id,
          smartFiltered: Boolean(body.smartFilter),
          strictTls: Boolean(body.strictTls),
        };
        state.groups.push(grp);
      }
      const kept = parsed.slice(0, body.smartFilter ? 120 : 300);
      state.profiles = state.profiles.filter(p => p.groupId !== grp.id || p.id === state.runningId);
      state.profiles.push(...kept);
      grp.updatedAt = Date.now();
      const summary = `${src.name}: imported ${kept.length} servers`;
      pushLog(summary);
      return sendJson(res, 200, emitState(summary));
    }

    if (urlPath === '/api/test-latency' && req.method === 'POST') {
      const body = await readJsonBody(req);
      state.scanCancelled = false;
      const targets = Array.isArray(body.profileIds) && body.profileIds.length
        ? state.profiles.filter(p => body.profileIds.includes(p.id))
        : state.profiles;
      const targetIds = targets.map(p => p.id);
      let done = 0;
      let online = 0;
      for (const p of targets) {
        if (state.scanCancelled) break;
        const ms = 24 + Math.floor(Math.random() * 95);
        p.latency = ms;
        done++;
        online++;
        sendSse('latency-progress', {
          kind: 'latency',
          scanning: done < targets.length,
          single: targets.length === 1,
          cancelled: false,
          total: targets.length,
          done,
          onlineCount: online,
          label: `Probed ${done}/${targets.length}`,
          activeIds: [],
          targetIds,
          deltaCompleted: { [String(p.id)]: ms },
        });
      }
      return sendJson(res, 200, emitState());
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

    if (urlPath === '/api/apply-doctor-profile' && req.method === 'POST') {
      const body = await readJsonBody(req);
      state.preferences.leakGuard.forceDoh = true;
      state.preferences.leakGuard.blockIpv6 = true;
      state.preferences.leakGuard.blockAdsTrackers = true;
      if (typeof body.strictTls === 'boolean') {
        state.preferences.strictTlsDefault = body.strictTls;
      }
      pushLog('Applied Network Doctor recommended settings & verified proxy');
      return sendJson(res, 200, emitState());
    }

    return sendJson(res, 404, { error: `Unknown API route: ${urlPath}` });
  } catch (err) {
    return sendJson(res, 500, { error: err && err.message ? err.message : String(err) });
  }
}

function serveStatic(res, urlPath) {
  const clean = urlPath === '/' ? '/index.html' : urlPath;
  const normalized = path.normalize(clean).replace(/^(\.\.[/\\])+/, '');
  const fullPath = path.join(SRC_DIR, normalized);
  if (!fullPath.startsWith(SRC_DIR)) {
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
    handleApi(req, res, u.pathname);
    return;
  }
  serveStatic(res, u.pathname);
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`Sutemi v2 preview server running on http://127.0.0.1:${PORT}`);
});
