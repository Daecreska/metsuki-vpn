(() => {
  const stateListeners = new Set();
  const progressListeners = new Set();

  function emitStateChanged(payload) {
    for (const cb of stateListeners) {
      try {
        cb(payload);
      } catch (_) {}
    }
  }

  function emitLatencyProgress(payload) {
    for (const cb of progressListeners) {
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
      if (event && event.payload !== undefined) {
        emitStateChanged(event.payload);
      }
    }).catch(() => {});

    tauriEvent.listen('app:latency-progress', event => {
      if (event && event.payload !== undefined) {
        emitLatencyProgress(event.payload);
      }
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
      getState: () => invokeCmd('app_get_state'),
      refreshData: () => invokeCmd('app_refresh'),
      getLiveStats: () => invokeCmd('app_live'),
      connectProfile: (profileId) => invokeCmd('app_connect', { profileId: profileId ?? null }),
      disconnect: () => invokeCmd('app_disconnect'),
      setMode: (mode) => invokeCmd('app_set_mode', { mode }),
      importText: (text, groupId, smartFilter = true, strictTls = false) =>
        invokeCmd('app_import', { text, groupId: groupId ?? null, smartFilter, strictTls }),
      readClipboard: () => invokeCmd('app_read_clipboard'),
      addBuiltinSource: (sourceId, smartFilter = true, strictTls = false) =>
        invokeCmd('app_add_builtin', { sourceId, smartFilter, strictTls }),
      testLatency: (groupId, profileIds) =>
        invokeCmd('app_test_latency', { groupId: groupId ?? null, profileIds: profileIds ?? null }),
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
      onStateChanged: (callback) => {
        stateListeners.add(callback);
        return () => stateListeners.delete(callback);
      },
      onLatencyProgress: (callback) => {
        progressListeners.add(callback);
        return () => progressListeners.delete(callback);
      }
    };
    return;
  }

  const evtSource = new EventSource('/api/events');
  evtSource.addEventListener('state-changed', event => {
    try {
      const payload = JSON.parse(event.data);
      emitStateChanged(payload);
    } catch (_) {}
  });
  evtSource.addEventListener('latency-progress', event => {
    try {
      const payload = JSON.parse(event.data);
      emitLatencyProgress(payload);
    } catch (_) {}
  });

  async function api(url, options = {}) {
    const res = await fetch(url, {
      method: options.method || 'GET',
      headers: options.body ? { 'Content-Type': 'application/json' } : undefined,
      body: options.body ? JSON.stringify(options.body) : undefined
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error((data && data.error) ? data.error : `Request failed (${res.status})`);
    }
    return data;
  }

  window.sutemiUI = {
    getState: () => api('/api/state'),
    refreshData: () => api('/api/refresh', { method: 'POST' }),
    getLiveStats: () => api('/api/live'),
    connectProfile: (profileId) => api('/api/connect', { method: 'POST', body: { profileId } }),
    disconnect: () => api('/api/disconnect', { method: 'POST' }),
    setMode: (mode) => api('/api/mode', { method: 'POST', body: { mode } }),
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
    testLatency: (groupId, profileIds) =>
      api('/api/test-latency', { method: 'POST', body: { groupId, profileIds } }),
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
    onStateChanged: (callback) => {
      stateListeners.add(callback);
      return () => stateListeners.delete(callback);
    },
    onLatencyProgress: (callback) => {
      progressListeners.add(callback);
      return () => progressListeners.delete(callback);
    }
  };
})();

