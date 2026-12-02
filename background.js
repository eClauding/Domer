/*
 * Domer - background service worker
 *
 * Routes agent records to panel ports, keeps per-tab frame state, persists
 * snapshots, and forwards panel commands into the inspected tab.
 */
"use strict";

var PANEL_PORT = "dmr-panel";
var STORE_KEY = "dmr:settings:v1";
var SESSION_PREFIX = "dmr:tab:";
var MAX_RECORDS = 2000;

function now() { return Date.now(); }

function randomCanary() {
  try {
    var bytes = new Uint8Array(6);
    crypto.getRandomValues(bytes);
    return "dmr" + Array.prototype.map.call(bytes, function (value) {
      return value.toString(16).padStart(2, "0");
    }).join("");
  } catch (error) {
    return "dmr" + Math.random().toString(36).slice(2, 12);
  }
}

function defaultSettings() {
  var canary = randomCanary();
  return {
    canary: canary,
    payload: canary,
    autoScan: false,
    autoInject: false,
    autoInjectOptIn: 2,
    exploitCheck: true,
    autoParam: "q",
    highlight: true,
    maxRecords: 1500,
    sources: { location: true, document: true, storage: true, cookie: true, windowName: true },
    sinks: {
      html: true, write: true, eval: true, script: true, attributes: true,
      url: true, jquery: true, dom: true, network: true, history: true,
      storage: true, parse: true
    }
  };
}

function mergeSettings(base, patch) {
  var result = Object.assign({}, base, patch && typeof patch === "object" ? patch : {});
  result.sources = Object.assign({}, base.sources, patch && patch.sources ? patch.sources : {});
  result.sinks = Object.assign({}, base.sinks, patch && patch.sinks ? patch.sinks : {});
  if (!result.canary) result.canary = randomCanary();
  if (!result.payload) result.payload = result.canary;
  // Automatic seeding overwrites page state. Require an explicit opt-in
  // from this version instead of inheriting the old default. A settings
  // patch without autoInject must not silently toggle it off.
  if (patch && patch.autoInjectOptIn === 2) {
    result.autoInject = Object.prototype.hasOwnProperty.call(patch, "autoInject")
      ? !!patch.autoInject
      : !!base.autoInject;
  } else {
    result.autoInject = false;
  }
  result.autoInjectOptIn = 2;
  result.autoScan = false;
  return result;
}

var state = {
  settings: defaultSettings(),
  tabs: new Map(),
  panelByTab: new Map()
};

function getTab(tabId) {
  var id = Number(tabId);
  var tab = state.tabs.get(id);
  if (!tab) {
    tab = {
      records: new Map(),
      frames: new Map(),
      readyFrames: new Set(),
      seq: 0,
      paused: false,
      info: { url: "", title: "" },
      lastScanAt: 0,
      autoInjectSeen: new Set()
    };
    state.tabs.set(id, tab);
  }
  return tab;
}

function frameKey(tabId, frameId) {
  return String(tabId) + ":" + String(frameId);
}

function frameList(tabId) {
  var tab = getTab(tabId);
  return Array.from(tab.frames.values())
    .map(function (frame) {
      return Object.assign({}, frame, { ready: tab.readyFrames.has(frame.frameId) || !!frame.ready });
    })
    .sort(function (a, b) { return Number(a.frameId) - Number(b.frameId); });
}

function recordList(tab) {
  return Array.from(tab.records.values()).sort(function (a, b) { return Number(a.seq) - Number(b.seq); });
}

function safePost(port, message) {
  try { port.postMessage(message); } catch (error) { /* disconnected */ }
}

function broadcast(tabId, message) {
  var set = state.panelByTab.get(Number(tabId));
  if (!set) return;
  set.forEach(function (entry) { safePost(entry.port, message); });
}

function broadcastAll(message) {
  state.panelByTab.forEach(function (set) {
    set.forEach(function (entry) { safePost(entry.port, message); });
  });
}

function broadcastFrames(tabId) {
  broadcast(tabId, { type: "frames", frames: frameList(tabId) });
}

var frameTimers = new Map();
function scheduleFrames(tabId) {
  var id = Number(tabId);
  if (frameTimers.has(id)) return;
  frameTimers.set(id, setTimeout(function () {
    frameTimers.delete(id);
    broadcastFrames(id);
  }, 100));
}

var persistTimers = new Map();
function schedulePersist(tabId) {
  var id = Number(tabId);
  if (persistTimers.has(id)) return;
  persistTimers.set(id, setTimeout(function () {
    persistTimers.delete(id);
    persistTab(id);
  }, 420));
}

async function persistTab(tabId) {
  if (!chrome.storage || !chrome.storage.session) return;
  var tab = getTab(tabId);
  var data = {
    records: recordList(tab),
    frames: frameList(tabId),
    seq: tab.seq,
    paused: tab.paused,
    info: tab.info,
    lastScanAt: tab.lastScanAt,
    updatedAt: now()
  };
  var payload = {};
  payload[SESSION_PREFIX + tabId] = data;
  try { await chrome.storage.session.set(payload); } catch (error) { /* ignore */ }
}

async function restoreTabs() {
  if (!chrome.storage || !chrome.storage.session) return;
  try {
    var all = await chrome.storage.session.get(null);
    Object.keys(all || {}).forEach(function (key) {
      if (key.indexOf(SESSION_PREFIX) !== 0) return;
      var tabId = Number(key.slice(SESSION_PREFIX.length));
      if (!tabId) return;
      var data = all[key];
      if (!data || !Array.isArray(data.records)) return;
      var tab = getTab(tabId);
      tab.records = new Map();
      data.records.slice(-MAX_RECORDS).forEach(function (record) {
        if (record && record.id) tab.records.set(record.id, record);
      });
      tab.seq = Math.max(Number(data.seq) || 0, data.records.reduce(function (max, record) {
        return Math.max(max, Number(record.seq) || 0);
      }, 0));
      tab.paused = !!data.paused;
      tab.info = data.info || tab.info;
      tab.lastScanAt = Number(data.lastScanAt) || 0;
      Array.isArray(data.frames) && data.frames.forEach(function (frame) {
        if (frame && Number.isFinite(Number(frame.frameId))) tab.frames.set(Number(frame.frameId), frame);
      });
    });
  } catch (error) { /* ignore */ }
}

async function loadSettings() {
  var fallback = defaultSettings();
  try {
    var stored = await chrome.storage.local.get(STORE_KEY);
    if (stored && stored[STORE_KEY]) return mergeSettings(fallback, stored[STORE_KEY]);
  } catch (error) { /* ignore */ }
  return fallback;
}

var initPromise = Promise.all([loadSettings().then(function (settings) { state.settings = settings; }), restoreTabs()]).catch(function () {});

function agentConfig(paused) {
  return {
    enabled: !paused,
    canary: state.settings.canary,
    payload: state.settings.payload,
    autoScan: false,
    exploitCheck: !!state.settings.exploitCheck,
    highlight: !!state.settings.highlight,
    maxValue: 6000,
    sources: state.settings.sources,
    sinks: state.settings.sinks
  };
}

function autoTargetUrl(rawUrl) {
  var canary = state.settings.canary;
  if (!canary) return "";
  try {
    var decoded = rawUrl;
    try { decoded = decodeURIComponent(rawUrl); } catch (error) { /* keep raw */ }
    if (decoded.indexOf(canary) >= 0) return "";
    var target = new URL(rawUrl);
    if (target.protocol !== "http:" && target.protocol !== "https:") return "";
    var keys = [];
    target.searchParams.forEach(function (value, key) { keys.push(key); });
    if (!keys.length) target.searchParams.set(state.settings.autoParam || "q", canary);
    else keys.forEach(function (key) { target.searchParams.set(key, canary); });
    target.hash = canary;
    return target.toString();
  } catch (error) {
    return "";
  }
}

function maybeAutoInject(tabId, frameId) {
  if (!state.settings.autoInject || !state.settings.canary) return;
  if (frameId !== undefined && frameId !== null && Number(frameId) !== 0) return;
  var id = Number(tabId);
  var tab = getTab(id);
  if (tab.paused) return;
  var frame = tab.frames.get(0);
  var ready = tab.readyFrames.has(0) || !!(frame && frame.ready);
  if (!ready) return;
  var url = tab.info.url || (frame && frame.url) || "";
  if (!url) return;
  var target = autoTargetUrl(url);
  if (!target) return;
  if (tab.autoInjectSeen.has(url)) return;
  tab.autoInjectSeen.add(url);
  while (tab.autoInjectSeen.size > 20) {
    var first = tab.autoInjectSeen.values().next();
    if (first.done) break;
    tab.autoInjectSeen.delete(first.value);
  }
  broadcast(id, {
    type: "autoInject",
    url: target,
    sources: ["query", "hash", "localStorage", "sessionStorage", "cookie", "window.name"]
  });
  sendFrameMessage(id, 0, {
    dmr: 1,
    kind: "dmr:command",
    command: {
      action: "autoSeed",
      requestId: "auto-" + now().toString(36),
      payload: {
        payload: state.settings.canary,
        url: target
      }
    }
  });
}

function sendFrameMessage(tabId, frameId, message) {
  return new Promise(function (resolve) {
    try {
      chrome.tabs.sendMessage(tabId, message, { frameId: Number(frameId) }, function (response) {
        if (chrome.runtime.lastError) {
          resolve({ ok: false, error: chrome.runtime.lastError.message });
          return;
        }
        resolve(response || { ok: false, error: "No response from content script" });
      });
    } catch (error) {
      resolve({ ok: false, error: String(error && error.message || error) });
    }
  });
}

function sendConfigToFrame(tabId, frameId) {
  var tab = getTab(tabId);
  sendFrameMessage(tabId, frameId, { dmr: 1, kind: "dmr:setConfig", config: agentConfig(tab.paused) });
}

function sendConfigToAll(tabId) {
  var tab = getTab(tabId);
  var ids = new Set();
  tab.frames.forEach(function (frame, id) { ids.add(id); });
  tab.readyFrames.forEach(function (id) { ids.add(id); });
  ids.forEach(function (id) { sendConfigToFrame(tabId, id); });
}

function computeFramePath(frame, all) {
  if (Number(frame.frameId) === 0) return [];
  var byId = new Map();
  (all || []).forEach(function (item) { byId.set(Number(item.frameId), item); });
  var path = [];
  var current = frame;
  var guard = 0;
  while (current && Number(current.parentFrameId) >= 0 && guard < 16) {
    var parent = byId.get(Number(current.parentFrameId));
    if (!parent) break;
    var siblings = (all || []).filter(function (item) { return Number(item.parentFrameId) === Number(parent.frameId); })
      .sort(function (a, b) { return Number(a.frameId) - Number(b.frameId); });
    var index = siblings.findIndex(function (item) { return Number(item.frameId) === Number(current.frameId); });
    path.unshift(Math.max(0, index));
    current = parent;
    guard += 1;
  }
  return path;
}

function upsertFrame(tabId, sender, frameData, ready) {
  var id = Number(tabId);
  var frameId = sender && sender.frameId != null ? Number(sender.frameId) : 0;
  var tab = getTab(id);
  var existing = tab.frames.get(frameId) || {};
  var data = frameData || {};
  var url = data.href || data.url || (sender && sender.url) || existing.url || "";
  var title = data.title || (sender && sender.title) || existing.title || "";
  var path = Array.isArray(data.path) && data.path.length ? data.path : (existing.path || (frameId === 0 ? [] : [frameId]));
  var parentFrameId = existing.parentFrameId != null ? Number(existing.parentFrameId) : (frameId === 0 ? -1 : 0);
  var frame = Object.assign({}, existing, {
    tabId: id,
    frameId: frameId,
    parentFrameId: parentFrameId,
    url: url,
    title: title,
    path: path,
    top: frameId === 0 || !!data.top,
    ready: !!ready || !!existing.ready,
    updatedAt: now()
  });
  tab.frames.set(frameId, frame);
  if (ready) tab.readyFrames.add(frameId);
  if (frameId === 0) {
    if (url) tab.info.url = url;
    if (title) tab.info.title = title;
  }
  scheduleFrames(id);
  return frame;
}
  function getAllFrames(tabId) {
    return new Promise(function (resolve) {
      try {
        chrome.webNavigation.getAllFrames({ tabId: Number(tabId) }, function (frames) {
          if (chrome.runtime.lastError) resolve([]);
          else resolve(Array.isArray(frames) ? frames : []);
        });
      } catch (error) { resolve([]); }
    });
  }

  function getTabInfo(tabId) {
    return new Promise(function (resolve) {
      try {
        chrome.tabs.get(Number(tabId), function (tab) {
          if (chrome.runtime.lastError) resolve(null);
          else resolve(tab || null);
        });
      } catch (error) { resolve(null); }
    });
  }

  async function refreshFrames(tabId) {
    var id = Number(tabId);
    var tab = getTab(id);
    var frames = await getAllFrames(id);
    if (!frames.length) {
      var info = await getTabInfo(id);
      if (info) {
        frames = [{ frameId: 0, parentFrameId: -1, url: info.url || "" }];
        tab.info.url = info.url || tab.info.url;
        tab.info.title = info.title || tab.info.title;
      }
    }
    frames.forEach(function (frame) {
      var frameId = Number(frame.frameId);
      var existing = tab.frames.get(frameId) || {};
      var path = Array.isArray(existing.path) && existing.path.length ? existing.path : computeFramePath(frame, frames);
      tab.frames.set(frameId, Object.assign({}, existing, {
        tabId: id,
        frameId: frameId,
        parentFrameId: Number(frame.parentFrameId),
        url: frame.url || existing.url || "",
        title: existing.title || "",
        path: path,
        top: frameId === 0,
        ready: !!existing.ready,
        updatedAt: now()
      }));
    });
    for (var i = 0; i < frames.length; i += 1) {
      var frame = frames[i];
      var response = await sendFrameMessage(id, frame.frameId, { dmr: 1, kind: "dmr:probe" });
      if (response && (response.ready || response.agentReady)) {
        tab.readyFrames.add(Number(frame.frameId));
        var current = tab.frames.get(Number(frame.frameId)) || {};
        tab.frames.set(Number(frame.frameId), Object.assign({}, current, {
          ready: true,
          url: response.url || current.url || "",
          title: response.title || current.title || ""
        }));
      }
      sendFrameMessage(id, frame.frameId, { dmr: 1, kind: "dmr:setConfig", config: agentConfig(tab.paused) });
    }
    broadcastFrames(id);
  }

  async function applySettings(patch) {
    var previousCanary = state.settings.canary;
    state.settings = mergeSettings(state.settings, patch || {});
    if (previousCanary !== state.settings.canary) {
      state.tabs.forEach(function (tab) { tab.autoInjectSeen.clear(); });
    }
    try { await chrome.storage.local.set({ [STORE_KEY]: state.settings }); } catch (error) { /* ignore */ }
    broadcastAll({ type: "settings", settings: state.settings });
    state.tabs.forEach(function (tab, tabId) {
      sendConfigToAll(tabId);
      if (state.panelByTab.has(tabId)) maybeAutoInject(tabId, 0);
    });
    return state.settings;
  }

  function capRecords(tab) {
    var cap = Math.max(200, Math.min(MAX_RECORDS, Number(state.settings.maxRecords) || 1500));
    while (tab.records.size > cap) {
      var first = tab.records.keys().next();
      if (first.done) break;
      tab.records.delete(first.value);
    }
  }

  function handleReady(tabId, frameId, sender, payload) {
    var id = Number(tabId);
    var tab = getTab(id);
    tab.readyFrames.add(Number(frameId));
    upsertFrame(id, sender, payload && payload.frame, true);
    if (payload && payload.title) tab.info.title = payload.title;
    sendConfigToFrame(id, frameId);
    if (tab.paused) {
      sendFrameMessage(id, frameId, { dmr: 1, kind: "dmr:pause", paused: true });
    }
    broadcast(id, { type: "agentReady", frameId: Number(frameId), frame: tab.frames.get(Number(frameId)), connected: tab.readyFrames.size > 0 });
    broadcastFrames(id);
    maybeAutoInject(id, frameId);
    schedulePersist(id);
  }

  function handleRecord(tabId, frameId, payload) {
    var id = Number(tabId);
    var tab = getTab(id);
    if (tab.paused) return;
    var record = payload && payload.record;
    if (!record || !record.id) return;
    if (tab.records.has(record.id)) return;
    record.tabId = id;
    record.frameId = Number(frameId);
    record.frameKey = frameKey(id, frameId);
    record.framePath = payload.frame && Array.isArray(payload.frame.path) ? payload.frame.path : [];
    record.frameUrl = payload.frame && payload.frame.href || record.url || "";
    record.frameTop = !!(payload.frame && payload.frame.top) || Number(frameId) === 0;
    record.seq = ++tab.seq;
    record.receivedAt = now();
    tab.records.set(record.id, record);
    capRecords(tab);
    if (Number(frameId) === 0) {
      if (record.url) tab.info.url = record.url;
      if (payload.title) tab.info.title = payload.title;
    }
    broadcast(id, { type: "record", record: record });
    if (record.token && record.token.hit) broadcast(id, { type: "hit", record: record });
    schedulePersist(id);
  }

  function handleDomScan(tabId, frameId, payload) {
    var id = Number(tabId);
    var tab = getTab(id);
    if (tab.paused) return;
    var matches = payload && Array.isArray(payload.matches) ? payload.matches : [];
    Array.from(tab.records.keys()).forEach(function (recordId) {
      var record = tab.records.get(recordId);
      if (record && record.kind === "dom" && Number(record.frameId) === Number(frameId)) tab.records.delete(recordId);
    });
    matches.forEach(function (match) {
      if (!match || !match.id) return;
      var recordId = match.id;
      if (tab.records.has(recordId)) recordId = recordId + "-" + (++tab.seq);
      var record = Object.assign({}, match, {
        id: recordId,
        tabId: id,
        frameId: Number(frameId),
        frameKey: frameKey(id, frameId),
        framePath: payload.frame && Array.isArray(payload.frame.path) ? payload.frame.path : [],
        frameUrl: payload.frame && payload.frame.href || match.url || "",
        frameTop: Number(frameId) === 0,
        seq: ++tab.seq,
        receivedAt: now()
      });
      tab.records.set(recordId, record);
    });
    capRecords(tab);
    tab.lastScanAt = now();
    broadcast(id, { type: "recordsReplaced", records: recordList(tab) });
    broadcast(id, { type: "scan", frameId: Number(frameId), count: matches.length, ts: tab.lastScanAt });
    schedulePersist(id);
  }

  function handleProbeResult(tabId, frameId, payload) {
    var id = Number(tabId);
    var tab = getTab(id);
    if (tab.paused) return;
    var record = payload && payload.id ? tab.records.get(payload.id) : null;
    if (!record) return;
    record.exploit = {
      checked: true,
      confirmed: !!(payload && payload.hit),
      eligible: true,
      auto: true,
      status: payload && payload.hit ? "confirmed" : "not-confirmed",
      reason: payload && payload.reason || "",
      checkedAt: now()
    };
    if (record.exploit.confirmed) record.severity = "critical";
    tab.records.set(record.id, record);
    broadcast(id, { type: "recordUpdate", record: record });
    if (record.exploit.confirmed) broadcast(id, { type: "exploit", record: record });
    schedulePersist(id);
  }

  function handleCommandResult(tabId, frameId, payload) {
    broadcast(Number(tabId), {
      type: "commandResult",
      requestId: payload.requestId || null,
      action: payload.action || "",
      ok: payload.ok !== false,
      result: payload.result || { ok: payload.ok !== false },
      frameId: Number(frameId)
    });
  }

  async function handleContentMessage(message, sender) {
    await initPromise;
    if (!sender || !sender.tab || sender.tab.id == null) return;
    var tabId = sender.tab.id;
    var frameId = sender.frameId == null ? 0 : sender.frameId;
    if (message.kind === "dmr:bridgeError") {
      broadcast(tabId, { type: "bridgeError", error: message.error || "Bridge error", frameId: frameId });
      return;
    }
    if (message.kind === "dmr:agentReady") {
      handleReady(tabId, frameId, sender, message.payload || {});
      return;
    }
    if (message.kind === "dmr:agent") {
      var payload = message.payload || {};
      upsertFrame(tabId, sender, payload.frame, payload.type === "ready");
      if (payload.type === "ready") {
        handleReady(tabId, frameId, sender, payload);
        return;
      }
      if (payload.type === "record") {
        handleRecord(tabId, frameId, payload);
        return;
      }
      if (payload.type === "domScan") {
        handleDomScan(tabId, frameId, payload);
        return;
      }
      if (payload.type === "commandResult") {
        handleCommandResult(tabId, frameId, payload);
        return;
      }
      if (payload.type === "probeResult") {
        handleProbeResult(tabId, frameId, payload);
        return;
      }
    }
  }

  function sendCommandError(tabId, requestId, action, error) {
    broadcast(tabId, {
      type: "commandResult",
      requestId: requestId || null,
      action: action,
      ok: false,
      error: error || "Command failed",
      result: { ok: false, error: error || "Command failed" }
    });
  }

  async function forwardCommand(tabId, frameId, action, requestId, payload) {
    var tab = getTab(tabId);
    var ids = [];
    if (frameId !== null && frameId !== undefined && frameId !== "") {
      ids = [Number(frameId)];
    } else {
      ids = Array.from(tab.readyFrames).filter(function (id) { return tab.frames.has(id); }).sort(function (a, b) { return a - b; });
      if (!ids.length) ids = Array.from(tab.frames.keys()).sort(function (a, b) { return a - b; });
    }
    if (!ids.length) {
      sendCommandError(tabId, requestId, action, "No content script is connected to this tab");
      return;
    }
    var success = 0;
    var lastError = "";
    for (var i = 0; i < ids.length; i += 1) {
      var response = await sendFrameMessage(tabId, ids[i], {
        dmr: 1,
        kind: "dmr:command",
        command: { action: action, requestId: requestId, payload: payload || {} }
      });
      if (response && response.ok) success += 1;
      else if (response && response.error) lastError = response.error;
    }
    if (!success) sendCommandError(tabId, requestId, action, lastError || "The frame did not accept the command");
  }

  function clearTab(tabId) {
    var tab = getTab(tabId);
    tab.records.clear();
    tab.seq = 0;
    broadcast(tabId, { type: "cleared" });
    broadcastFrames(tabId);
    schedulePersist(tabId);
  }

  function pauseTab(tabId, paused) {
    var tab = getTab(tabId);
    tab.paused = !!paused;
    broadcast(tabId, { type: "paused", paused: tab.paused });
    var ids = new Set();
    tab.frames.forEach(function (frame, id) { ids.add(id); });
    tab.readyFrames.forEach(function (id) { ids.add(id); });
    ids.forEach(function (id) { sendFrameMessage(tabId, id, { dmr: 1, kind: "dmr:pause", paused: tab.paused }); });
    sendConfigToAll(tabId);
    schedulePersist(tabId);
  }
  async function sendSnapshot(entry, tabId) {
    var tab = getTab(tabId);
    var info = await getTabInfo(tabId);
    if (info) {
      tab.info = {
        url: info.url || tab.info.url || "",
        title: info.title || tab.info.title || ""
      };
    }
    safePost(entry.port, {
      type: "snapshot",
      tabId: tabId,
      records: recordList(tab),
      frames: frameList(tabId),
      settings: state.settings,
      paused: tab.paused,
      connected: tab.readyFrames.size > 0 || frameList(tabId).some(function (frame) { return !!frame.ready; }),
      tab: tab.info,
      lastScanAt: tab.lastScanAt
    });
  }

  async function handlePanelMessage(entry, message) {
    await initPromise;
    if (!message || !message.type) return;

    if (message.type === "hello") {
      var tabId = Number(message.tabId);
      if (!tabId) {
        try {
          var active = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
          tabId = active && active[0] ? active[0].id : 0;
        } catch (error) { tabId = 0; }
      }
      if (!tabId) {
        safePost(entry.port, { type: "error", error: "No inspected tab is available" });
        return;
      }
      entry.tabId = tabId;
      if (!state.panelByTab.has(tabId)) state.panelByTab.set(tabId, new Set());
      state.panelByTab.get(tabId).add(entry);
      await refreshFrames(tabId);
      await sendSnapshot(entry, tabId);
      maybeAutoInject(tabId, 0);
      return;
    }

    if (message.type === "getSnapshot") {
      if (!entry.tabId) return;
      if (!getTab(entry.tabId).readyFrames.size) await refreshFrames(entry.tabId);
      await sendSnapshot(entry, entry.tabId);
      return;
    }

    if (message.type === "setConfig") {
      await applySettings(message.settings || message.payload || {});
      return;
    }

    if (message.type === "pause") {
      if (!entry.tabId) return;
      pauseTab(entry.tabId, !!(message.paused !== undefined ? message.paused : message.payload && message.payload.paused));
      return;
    }

    if (message.type === "clear") {
      if (!entry.tabId) return;
      clearTab(entry.tabId);
      forwardCommand(entry.tabId, null, "clearHighlights", null, {});
      return;
    }

    if (message.type !== "command") return;
    if (!entry.tabId) return;

    var command = message.command || {};
    var action = message.action || command.action;
    var payload = message.payload || command.payload || {};
    var requestId = message.requestId || command.requestId || null;
    var frameId = message.frameId !== undefined ? message.frameId : payload.frameId;

    if (action === "setConfig") {
      await applySettings(payload.settings || payload);
      return;
    }
    if (action === "pause" || action === "setPaused") {
      pauseTab(entry.tabId, !!(payload.paused !== undefined ? payload.paused : payload));
      return;
    }
    if (action === "clear") {
      clearTab(entry.tabId);
      forwardCommand(entry.tabId, null, "clearHighlights", null, {});
      return;
    }
    if (action === "inject" || action === "replaySink" || action === "reveal" || action === "highlight") {
      if (frameId === null || frameId === undefined || frameId === "") frameId = 0;
    }
    await forwardCommand(entry.tabId, frameId, action, requestId, payload);
  }

  function panelUrl(tabId, mode) {
    return chrome.runtime.getURL("panel.html?mode=" + encodeURIComponent(mode || "window") + "&tabId=" + encodeURIComponent(tabId));
  }

  async function focusPanelFor(tabId) {
    var base = chrome.runtime.getURL("panel.html");
    try {
      var list = await chrome.tabs.query({});
      var match = (list || []).find(function (tab) {
        if (!tab.url || tab.url.indexOf(base) !== 0) return false;
        try { return new URL(tab.url).searchParams.get("tabId") === String(tabId); }
        catch (error) { return false; }
      });
      if (!match) return false;
      await chrome.windows.update(match.windowId, { focused: true });
      await chrome.tabs.update(match.id, { active: true });
      return true;
    } catch (error) {
      return false;
    }
  }

  async function openPanelWindow(tab) {
    var bounds = { width: 720, height: 800, left: 0, top: 0 };
    try {
      var win = await chrome.windows.get(tab.windowId);
      if (win) {
        bounds.width = Math.max(480, Math.round((win.width || 1200) / 2));
        bounds.height = win.height || 800;
        bounds.left = Math.round((win.left || 0) + (win.width || 1200) - bounds.width);
        bounds.top = win.top || 0;
      }
    } catch (error) { /* default bounds */ }
    try {
      return await chrome.windows.create({
        url: panelUrl(tab.id, "window"),
        type: "popup",
        width: bounds.width,
        height: bounds.height,
        left: bounds.left,
        top: bounds.top,
        focused: true
      });
    } catch (error) {
      return chrome.tabs.create({ url: panelUrl(tab.id, "window") });
    }
  }

  async function openPanelBeside(tab) {
    if (typeof chrome.tabs.createSplit !== "function") return openPanelWindow(tab);
    try {
      var created = await chrome.tabs.create({
        url: panelUrl(tab.id, "split"),
        windowId: tab.windowId,
        splitWithTabId: tab.id,
        active: true,
        pinned: tab.pinned === true
      });
      if (created && created.splitViewId === -1) {
        await chrome.tabs.remove(created.id);
        return openPanelWindow(tab);
      }
      return created;
    } catch (error) {
      return openPanelWindow(tab);
    }
  }

  function openPanelForTab(tab) {
    if (!tab || typeof tab.id !== "number") return;
    var ownPrefix = chrome.runtime.getURL("");
    if (tab.url && tab.url.indexOf(ownPrefix) === 0) return;
    focusPanelFor(tab.id).then(function (focused) {
      if (!focused) openPanelBeside(tab);
    });
  }

  chrome.runtime.onConnect.addListener(function (port) {
    if (port.name !== PANEL_PORT) return;
    var entry = { port: port, tabId: null };
    port.onMessage.addListener(function (message) {
      handlePanelMessage(entry, message).catch(function (error) {
        safePost(port, { type: "error", error: String(error && error.message || error) });
      });
    });
    port.onDisconnect.addListener(function () {
      var tabId = entry.tabId;
      if (!tabId) return;
      var set = state.panelByTab.get(tabId);
      if (!set) return;
      set.delete(entry);
      if (!set.size) state.panelByTab.delete(tabId);
    });
  });

  chrome.runtime.onMessage.addListener(function (message, sender, sendResponse) {
    if (!message || message.dmr !== 1) return false;
    handleContentMessage(message, sender).catch(function (error) {
      console.error("[Domer] content message failed", error);
    });
    sendResponse({ ok: true });
    return true;
  });

  if (chrome.action && chrome.action.onClicked) {
    chrome.action.onClicked.addListener(function (tab) { openPanelForTab(tab); });
  }

  chrome.tabs.onRemoved.addListener(function (tabId) {
    broadcast(tabId, { type: "tabClosed" });
    state.tabs.delete(tabId);
    state.panelByTab.delete(tabId);
    try { chrome.storage.session.remove(SESSION_PREFIX + tabId); } catch (error) { /* ignore */ }
  });

  if (chrome.webNavigation && chrome.webNavigation.onCommitted) {
    chrome.webNavigation.onCommitted.addListener(function (details) {
      if (!details || !details.tabId) return;
      var tabId = details.tabId;
      var tab = getTab(tabId);
      if (Number(details.frameId) === 0) {
        tab.records.clear();
        tab.seq = 0;
        tab.frames.clear();
        tab.readyFrames.clear();
        tab.info.url = details.url || tab.info.url;
        tab.info.title = "";
        tab.lastScanAt = 0;
        broadcast(tabId, { type: "cleared" });
        broadcastFrames(tabId);
        schedulePersist(tabId);
        return;
      }
      Array.from(tab.records.keys()).forEach(function (recordId) {
        var record = tab.records.get(recordId);
        if (record && Number(record.frameId) === Number(details.frameId)) tab.records.delete(recordId);
      });
      tab.frames.delete(Number(details.frameId));
      tab.readyFrames.delete(Number(details.frameId));
      broadcast(tabId, { type: "recordsReplaced", records: recordList(tab) });
      broadcastFrames(tabId);
      schedulePersist(tabId);
    });
  }

  chrome.tabs.onUpdated.addListener(function (tabId, changeInfo, tab) {
    if (!changeInfo.url && !changeInfo.title) return;
    if (!state.tabs.has(Number(tabId)) && !state.panelByTab.has(Number(tabId))) return;
    var stateTab = getTab(tabId);
    if (tab.url) stateTab.info.url = tab.url;
    if (tab.title) stateTab.info.title = tab.title;
    broadcast(tabId, { type: "tab", tab: stateTab.info });
  });

  chrome.runtime.onInstalled.addListener(function () {
    initPromise.then(async function () {
      try {
        var stored = await chrome.storage.local.get(STORE_KEY);
        if (!stored || !stored[STORE_KEY]) await chrome.storage.local.set({ [STORE_KEY]: state.settings });
      } catch (error) { /* ignore */ }
    });
  });
