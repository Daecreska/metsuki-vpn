(() => {
  const stateListeners = new Set();
  const progressListeners = new Set();

  const evtSource = new EventSource('/api/events');
  evtSource.addEventListener('state-changed', event => {
    try {
      const payload = JSON.parse(event.data);
      for (const cb of stateListeners) cb(payload);
    } catch (_) {}
  });
  evtSource.addEventListener('latency-progress', event => {
    try {
      const payload = JSON.parse(event.data);
      for (const cb of progressListeners) cb(payload);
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
