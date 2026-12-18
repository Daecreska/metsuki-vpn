(() => {
  const stateListeners = new Set();
  const progressListeners = new Set();
  const failoverListeners = new Set();

  function dispatch(set, payload) {
    for (const cb of set) {
      try {
        cb(payload);
      } catch (_) {}
    }
  }

  const tauriGlobal = typeof window !== 'undefined' ? window.__TAURI__ : null;
  const tauriCore = tauriGlobal && tauriGlobal.core && typeof tauriGlobal.core.invoke === 'function'
    ? tauriGlobal.core
    : null;
  const tauriEvent = tauriGlobal && tauriGlobal.event && typeof tauriGlobal.event.listen === 'function'
    ? tauriGlobal.event
    : null;

  if (tauriCore && tauriEvent) {
    tauriEvent.listen('app:state-changed', event => {
      if (event && event.payload !== undefined) dispatch(stateListeners, event.payload);
    }).catch(() => {});

    tauriEvent.listen('app:latency-progress', event => {
      if (event && event.payload !== undefined) dispatch(progressListeners, event.payload);
    }).catch(() => {});

    tauriEvent.listen('app:failover', event => {
      if (event && event.payload !== undefined) dispatch(failoverListeners, event.payload);
    }).catch(() => {});

    async function invokeCmd(cmd, args) {
      try {
        return await tauriCore.invoke(cmd, args);
      } catch (err) {
        const msg = typeof err === 'string'
          ? err
          : (err && typeof err.message === 'string' && err.message) || String(err || 'Request failed');
        throw new Error(msg);
      }
    }

    window.sutemiUI = {
      isDesktop: true,
      getState: () => invokeCmd('app_get_state'),
      refreshData: () => invokeCmd('app_refresh'),
      getLiveStats: () => invokeCmd('app_live'),
      connectProfile: (profileId) => invokeCmd('app_connect', { profileId: profileId ?? null }),
      connectFastest: (groupId = null) => invokeCmd('app_connect_fastest', { groupId: groupId ?? null }),
      disconnect: () => invokeCmd('app_disconnect'),
      setMode: (mode) => invokeCmd('app_set_mode', { mode }),
      setCore: (core) => invokeCmd('app_set_core', { core }),
      updateLeakGuard: (opts = {}) =>
        invokeCmd('app_update_leak_guard', {
          blockIpv6: opts.blockIpv6 ?? null,
          blockAds: opts.blockAds ?? null,
          strictTls: opts.strictTls ?? null,
          smartFilter: opts.smartFilter ?? null,
        }),
      importText: (text, groupId, smartFilter = true, strictTls = false) =>
        invokeCmd('app_import', { text, groupId: groupId ?? null, smartFilter, strictTls }),
      readClipboard: () => invokeCmd('app_read_clipboard'),
      addBuiltinSource: (sourceId, smartFilter = true, strictTls = false) =>
        invokeCmd('app_add_builtin', { sourceId, smartFilter, strictTls }),
      testLatency: (groupId, profileIds, pruneDead = null, pruneSlow = false) =>
        invokeCmd('app_test_latency', {
          groupId: groupId ?? null,
          profileIds: profileIds ?? null,
          pruneDead: pruneDead ?? null,
          pruneSlow: Boolean(pruneSlow),
        }),
      testSpeedIp: (groupId, profileIds) =>
        invokeCmd('app_test_speed_ip', { groupId: groupId ?? null, profileIds: profileIds ?? null }),
      cancelLatency: () => invokeCmd('app_cancel_latency'),
      checkAiAccess: (withSpeed = false) =>
        invokeCmd('app_check_ai', { withSpeed: Boolean(withSpeed) }),
      measureTunnelSpeed: () => invokeCmd('app_measure_speed'),
      deleteProfiles: (ids) => invokeCmd('app_delete_profiles', { ids }),
      deleteGroup: (groupId) => invokeCmd('app_delete_group', { groupId: groupId ?? null }),
      getLogs: () => invokeCmd('app_get_logs'),
      restartEngine: () => invokeCmd('app_restart_engine'),
      runNetworkDoctor: () => invokeCmd('app_run_network_doctor'),
      relaunchElevated: () => invokeCmd('app_relaunch_elevated'),
      applyDoctorProfile: (strictTls = false, fixProxy = true, dpiFragment = null, tunMtu = null) =>
        invokeCmd('app_apply_doctor_profile', {
          strictTls: Boolean(strictTls),
          fixProxy: Boolean(fixProxy),
          dpiFragment: dpiFragment === null ? null : Boolean(dpiFragment),
          tunMtu: tunMtu === null ? null : Number(tunMtu),
        }),
      optimizeCdnIps: () => invokeCmd('app_optimize_cdn_ips'),
      rollbackCdn: () => invokeCmd('app_rollback_cdn'),
      setRoutingMode: (routingMode) => invokeCmd('app_set_routing_mode', { routingMode }),
      updatePreferences: (opts = {}) =>
        invokeCmd('app_update_preferences', {
          routingMode: opts.routingMode ?? null,
          multiplexEnabled: opts.multiplexEnabled ?? null,
          relayBridgeProfileId: opts.relayBridgeProfileId ?? null,
          clearRelayBridge: Boolean(opts.clearRelayBridge),
          dpiBypassFragment: opts.dpiBypassFragment ?? null,
          killSwitchStrict: opts.killSwitchStrict ?? null,
          tunMtu: opts.tunMtu ?? null,
          failoverMode: opts.failoverMode ?? null,
        }),
      toggleKillSwitch: (enabled) => invokeCmd('app_toggle_kill_switch', { enabled: Boolean(enabled) }),
      installHelperService: () => invokeCmd('app_install_helper_service'),
      onStateChanged: (callback) => {
        stateListeners.add(callback);
        return () => stateListeners.delete(callback);
      },
      onLatencyProgress: (callback) => {
        progressListeners.add(callback);
        return () => progressListeners.delete(callback);
      },
      onFailover: (callback) => {
        failoverListeners.add(callback);
        return () => failoverListeners.delete(callback);
      },
    };
    return;
  }

  const previewToken = typeof window !== 'undefined'
    ? (new URLSearchParams(window.location.search).get('token') || '').trim()
    : '';
  const eventsUrl = previewToken ? `/api/events?token=${encodeURIComponent(previewToken)}` : '/api/events';
  const evtSource = new EventSource(eventsUrl);
  evtSource.addEventListener('state-changed', event => {
    try {
      const parsed = JSON.parse(event.data);
      if (parsed && typeof parsed === 'object' && parsed.engine && typeof parsed.engine === 'object') {
        dispatch(stateListeners, parsed);
      }
    } catch (_) {}
  });
  evtSource.addEventListener('latency-progress', event => {
    try { dispatch(progressListeners, JSON.parse(event.data)); } catch (_) {}
  });
  evtSource.addEventListener('failover', event => {
    try { dispatch(failoverListeners, JSON.parse(event.data)); } catch (_) {}
  });

  async function api(url, options = {}) {
    const headers = {};
    if (options.body) headers['Content-Type'] = 'application/json';
    if (previewToken) headers.Authorization = `Bearer ${previewToken}`;
    const res = await fetch(url, {
      method: options.method || 'GET',
      headers: Object.keys(headers).length ? headers : undefined,
      body: options.body ? JSON.stringify(options.body) : undefined,
    });
    const rawText = await res.text();
    let data = null;
    if (rawText && rawText.trim().length > 0) {
      try {
        data = JSON.parse(rawText);
      } catch (_) {
        data = null;
      }
    }
    if (!res.ok) {
      throw new Error((data && typeof data === 'object' && data.error) ? data.error : `Request failed (${res.status})`);
    }
    if (data === null || typeof data !== 'object') {
      throw new Error('Unexpected response from server (expected JSON)');
    }
    return data;
  }

  window.sutemiUI = {
    isDesktop: false,
    getState: () => api('/api/state'),
    refreshData: () => api('/api/refresh', { method: 'POST' }),
    getLiveStats: () => api('/api/live'),
    connectProfile: (profileId) => api('/api/connect', { method: 'POST', body: { profileId } }),
    connectFastest: (groupId = null) => api('/api/connect-fastest', { method: 'POST', body: { groupId } }),
    disconnect: () => api('/api/disconnect', { method: 'POST' }),
    setMode: (mode) => api('/api/mode', { method: 'POST', body: { mode } }),
    setCore: (core) => api('/api/core', { method: 'POST', body: { core } }),
    updateLeakGuard: (opts = {}) =>
      api('/api/leak-guard', {
        method: 'POST',
        body: {
          blockIpv6: opts.blockIpv6 ?? null,
          blockAds: opts.blockAds ?? null,
          strictTls: opts.strictTls ?? null,
          smartFilter: opts.smartFilter ?? null,
        },
      }),
    importText: (text, groupId, smartFilter = true, strictTls = false) =>
      api('/api/import', { method: 'POST', body: { text, groupId, smartFilter, strictTls } }),
    readClipboard: async () => {
      if (navigator.clipboard && typeof navigator.clipboard.readText === 'function') {
        try {
          return await navigator.clipboard.readText();
        } catch (_) {
          throw new Error('Clipboard permission denied in browser — paste manually into the input box');
        }
      }
      throw new Error('Clipboard API unavailable — paste manually into the input box');
    },
    addBuiltinSource: (sourceId, smartFilter = true, strictTls = false) =>
      api('/api/builtin', { method: 'POST', body: { sourceId, smartFilter, strictTls } }),
    testLatency: (groupId, profileIds, pruneDead = null, pruneSlow = false) =>
      api('/api/test-latency', {
        method: 'POST',
        body: { groupId, profileIds, pruneDead, pruneSlow: Boolean(pruneSlow) },
      }),
    testSpeedIp: (groupId, profileIds) =>
      api('/api/test-speed-ip', { method: 'POST', body: { groupId, profileIds } }),
    cancelLatency: () => api('/api/cancel-latency', { method: 'POST' }),
    checkAiAccess: (withSpeed = false) =>
      api('/api/check-ai', { method: 'POST', body: { withSpeed } }),
    measureTunnelSpeed: () => api('/api/measure-speed', { method: 'POST' }),
    deleteProfiles: (ids) => api('/api/delete-profiles', { method: 'POST', body: { ids } }),
    deleteGroup: (groupId) => api('/api/delete-group', { method: 'POST', body: { groupId } }),
    getLogs: async () => {
      const data = await api('/api/logs');
      return data.logs || '';
    },
    restartEngine: () => api('/api/restart-engine', { method: 'POST' }),
    runNetworkDoctor: () => api('/api/network-doctor', { method: 'POST' }),
    relaunchElevated: () => api('/api/relaunch-elevated', { method: 'POST' }),
    applyDoctorProfile: (strictTls = false, fixProxy = true, dpiFragment = null, tunMtu = null) =>
      api('/api/apply-doctor-profile', {
        method: 'POST',
        body: {
          strictTls: Boolean(strictTls),
          fixProxy: Boolean(fixProxy),
          dpiFragment: dpiFragment === null ? null : Boolean(dpiFragment),
          tunMtu: tunMtu === null ? null : Number(tunMtu),
        },
      }),
    optimizeCdnIps: () => api('/api/optimize-cdn', { method: 'POST' }),
    rollbackCdn: () => api('/api/rollback-cdn', { method: 'POST' }),
    setRoutingMode: (routingMode) =>
      api('/api/routing-mode', { method: 'POST', body: { routingMode } }),
    updatePreferences: (opts = {}) =>
      api('/api/preferences', { method: 'POST', body: opts }),
    toggleKillSwitch: (enabled) =>
      api('/api/kill-switch', { method: 'POST', body: { enabled: Boolean(enabled) } }),
    installHelperService: () => api('/api/install-helper', { method: 'POST' }),
    onStateChanged: (callback) => {
      stateListeners.add(callback);
      return () => stateListeners.delete(callback);
    },
    onLatencyProgress: (callback) => {
      progressListeners.add(callback);
      return () => progressListeners.delete(callback);
    },
    onFailover: (callback) => {
      failoverListeners.add(callback);
      return () => failoverListeners.delete(callback);
    },
  };
})();
