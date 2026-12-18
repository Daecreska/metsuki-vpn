const test = require('node:test');
const assert = require('node:assert/strict');
const logic = require('../src/utils/sutemi-logic.js');

test('detectCountry extracts flags, city/country keywords, and ccTLDs accurately', () => {
  assert.equal(logic.detectCountry('🇩🇪 Hetzner Node-1', '1.2.3.4'), 'DE');
  assert.equal(logic.detectCountry('Амстердам Reality Fast', 'example.com'), 'NL');
  assert.equal(logic.detectCountry('Relay-99', 'edge.fi'), 'FI');
  assert.equal(logic.detectCountry('Unknown Global Relay', 'relay.net'), 'WW');
  // Spam links in node name should not pollute country detection
  assert.equal(logic.detectCountry('t.me/de_channel Finland Helsinki', '1.1.1.1'), 'FI');
});

test('syncNameCountryPrefix updates or prepends uppercase country bracket', () => {
  assert.equal(logic.syncNameCountryPrefix('[WW] Reality-01', 'nl'), '[NL] Reality-01');
  assert.equal(logic.syncNameCountryPrefix('Helsinki HY2', 'FI'), '[FI] Helsinki HY2');
  assert.equal(logic.syncNameCountryPrefix('Existing', 'WW'), 'Existing');
});

test('buildProfileSearchText indexes AI tags, country codes, ASN, and group', () => {
  const s = logic.buildProfileSearchText({
    name: 'NL Edge',
    type: 'VLESS-REALITY',
    address: '185.1.1.1',
    port: 443,
    country: 'NL',
    _country: 'NL',
    ipOut: '185.1.1.1',
    asn: 'AS20473',
    aiStatus: 'warn',
    quarantined: false,
  }, 'Personal');
  assert.match(s, /ai-warn/);
  assert.match(s, /as20473/);
  assert.match(s, /personal/);
});

test('computeSortRank orders fast > slow > untested > failed', () => {
  const fast = logic.computeSortRank({ latency: 45 });
  const slow = logic.computeSortRank({ latency: 3500 });
  const untested = logic.computeSortRank({ latency: null });
  const failed = logic.computeSortRank({ latency: -1 });
  assert.ok(fast < slow);
  assert.ok(slow < untested);
  assert.ok(untested < failed);
});

test('formatTrafficParts formats KB/s and MB/s cleanly', () => {
  assert.deepEqual(logic.formatTrafficParts(0), { value: '0', unit: 'KB/s' });
  assert.deepEqual(logic.formatTrafficParts(512 * 1024), { value: '512', unit: 'KB/s' });
  assert.deepEqual(logic.formatTrafficParts(2.5 * 1024 * 1024), { value: '2.5', unit: 'MB/s' });
});

test('formatPingDisplay handles positive ms, ERR negative, and missing values', () => {
  assert.deepEqual(logic.formatPingDisplay(42), { text: '42', unit: 'ms', isError: false });
  assert.deepEqual(logic.formatPingDisplay(-1), { text: 'ERR', unit: '', isError: true });
  assert.deepEqual(logic.formatPingDisplay(null), { text: '—', unit: 'ms', isError: false });
});

test('classifyErrorNotice strips TUN_REQUIRES_ADMIN prefix and flags elevation', () => {
  const tunErr = logic.classifyErrorNotice('TUN_REQUIRES_ADMIN:Run as Administrator for TUN');
  assert.equal(tunErr.needsElevation, true);
  assert.equal(tunErr.cleanMessage, 'Run as Administrator for TUN');

  const normalErr = logic.classifyErrorNotice('Core handshake timeout');
  assert.equal(normalErr.needsElevation, false);
  assert.equal(normalErr.cleanMessage, 'Core handshake timeout');
});

test('resolveAiBarAction prevents stale results on disconnect and server switch', () => {
  assert.equal(logic.resolveAiBarAction({
    isConnected: false,
    activeRunId: 1,
    lastCheckedId: 1,
    checkingAi: false,
  }), 'reset');

  assert.equal(logic.resolveAiBarAction({
    isConnected: true,
    activeRunId: 2,
    lastCheckedId: 1,
    checkingAi: false,
  }), 'reset');

  assert.equal(logic.resolveAiBarAction({
    isConnected: true,
    activeRunId: 2,
    lastCheckedId: null,
    checkingAi: false,
  }), 'sync_cached');

  assert.equal(logic.resolveAiBarAction({
    isConnected: true,
    activeRunId: 2,
    lastCheckedId: 2,
    checkingAi: false,
  }), 'keep');
});

test('AI report cache restores service chips on reconnect and prunes deleted profiles', () => {
  const report = {
    testedProfileId: 7,
    country: 'NL',
    asn: 'AS20473',
    downloadMbps: 145.5,
    checkedAt: 1700000000000,
    services: [
      { id: 'gemini', name: 'Gemini', status: 'ok', detail: 'Clean access' },
      { id: 'chatgpt', name: 'ChatGPT', status: 'warn', detail: 'Web WAF challenge' },
    ],
  };

  let cache = logic.upsertCachedAiReport({}, report);
  const restored = logic.getCachedAiReport(cache, { id: 7, aiCheckedAt: 1700000000000 });
  assert.ok(restored);
  assert.equal(restored.services.length, 2);
  assert.equal(restored.services[1].status, 'warn');

  // Unchecked profile (no aiCheckedAt) must not return stale chips
  assert.equal(logic.getCachedAiReport(cache, { id: 7, aiCheckedAt: null }), null);

  // Evicts oldest when over maxEntries
  cache = logic.upsertCachedAiReport(cache, {
    testedProfileId: 9,
    checkedAt: 1700000005000,
    services: [{ id: 'gemini', name: 'Gemini', status: 'ok' }],
  }, null, 1);
  assert.equal(Object.keys(cache).length, 1);
  assert.ok(cache['9']);

  const mapKept = logic.pruneCachedAiReports(cache, new Map([[9, { id: 9 }]]));
  assert.equal(mapKept.changed, false);
  assert.ok(mapKept.next['9']);

  const { next, changed } = logic.pruneCachedAiReports(cache, new Set([1, 2]));
  assert.equal(changed, true);
  assert.deepEqual(next, {});
});

test('clampTunMtu enforces safe 1280..1500 range with 1400 default', () => {
  assert.equal(logic.clampTunMtu(null), 1400);
  assert.equal(logic.clampTunMtu(9000), 1500);
  assert.equal(logic.clampTunMtu(900), 1280);
  assert.equal(logic.clampTunMtu(1380.4), 1380);
});

test('resolveKillSwitchDisplay surfaces emergency lock when disconnected', () => {
  const locked = logic.resolveKillSwitchDisplay(
    { wfpKillswitchActive: true, wfpEmergencyLock: true },
    false
  );
  assert.equal(locked.emergencyLock, true);
  assert.equal(locked.footerTag, ' · WFP LOCKED');
  assert.match(locked.headline, /Kill Switch Lock/i);

  const active = logic.resolveKillSwitchDisplay(
    { wfpKillswitchActive: true, wfpEmergencyLock: true },
    true
  );
  assert.equal(active.emergencyLock, false);
  assert.equal(active.footerTag, ' · WFP');
});
