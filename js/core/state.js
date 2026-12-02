import { bus, EVENTS } from "./events.js";

export const STORAGE_KEY = "dmr:settings:v1";
export const THEME_KEY = "dmr:theme";

function randomCanary() {
  try {
    const bytes = new Uint8Array(6);
    crypto.getRandomValues(bytes);
    return "dmr" + Array.from(bytes, (value) => value.toString(16).padStart(2, "0")).join("");
  } catch (error) {
    return "dmr" + Math.random().toString(36).slice(2, 12);
  }
}

export function defaultSettings() {
  const canary = randomCanary();
  return {
    canary,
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

export function mergeSettings(base, patch) {
  const result = {
    ...base,
    ...(patch && typeof patch === "object" ? patch : {}),
    sources: { ...base.sources, ...(patch && patch.sources ? patch.sources : {}) },
    sinks: { ...base.sinks, ...(patch && patch.sinks ? patch.sinks : {}) }
  };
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

export async function loadSettings() {
  const fallback = defaultSettings();
  try {
    if (globalThis.chrome && chrome.storage && chrome.storage.local) {
      const stored = await chrome.storage.local.get(STORAGE_KEY);
      if (stored && stored[STORAGE_KEY]) return mergeSettings(fallback, stored[STORAGE_KEY]);
      return fallback;
    }
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw) return mergeSettings(fallback, JSON.parse(raw));
  } catch (error) { /* fall through */ }
  return fallback;
}

export async function persistSettings(settings) {
  try {
    if (globalThis.chrome && chrome.storage && chrome.storage.local) {
      await chrome.storage.local.set({ [STORAGE_KEY]: settings });
    } else {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(settings));
    }
  } catch (error) { /* ignore */ }
}

export const state = {
  tabId: null,
  inspectedUrl: "",
  title: "",
  connected: false,
  demo: false,
  statusText: "Connecting…",
  paused: false,
  records: [],
  frames: [],
  settings: defaultSettings(),
  selectedId: null,
  tab: "sinks",
  mainTab: "detail",
  query: "",
  regex: false,
  onlyHits: true,
  frameFilter: "",
  injections: [],
  lastScanAt: 0
};

export function recordKind(record) {
  return record && record.kind ? record.kind : "sink";
}

export function recordsOf(kind) {
  return state.records.filter((record) => recordKind(record) === kind);
}

export function recordSearchText(record) {
  if (!record) return "";
  const element = record.element || {};
  const parts = [
    record.kind, record.type, record.value, record.selector, record.path,
    record.attribute, record.tag, record.frameUrl, record.url, record.origin,
    element.selector, element.tag, element.id, element.classes
  ];
  if (Array.isArray(element.path)) {
    parts.push(element.path.map((step) => step && step.selector).filter(Boolean).join(" "));
  }
  return parts.filter(Boolean).join(" ").toLowerCase();
}

export function matchesSearch(record, query, regex) {
  const text = String(query || "").trim();
  if (!text) return true;
  if (regex) {
    try { return new RegExp(text, "i").test(recordSearchText(record)); }
    catch (error) { return recordSearchText(record).includes(text.toLowerCase()); }
  }
  return recordSearchText(record).includes(text.toLowerCase());
}

export function visibleRecords() {
  const kind = state.tab === "dom" ? "dom" : state.tab === "sources" ? "source" : "sink";
  return state.records.filter((record) => {
    if (recordKind(record) !== kind) return false;
    if (state.onlyHits && !(record.token && record.token.hit)) return false;
    if (state.frameFilter && String(record.frameId) !== String(state.frameFilter)) return false;
    return matchesSearch(record, state.query, state.regex);
  });
}

export function selectedRecord() {
  if (!state.selectedId) return null;
  return state.records.find((record) => record.id === state.selectedId) || null;
}

function escapeRegExp(text) {
  return String(text).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

var SOURCE_TOKEN_CODE_LENGTH = 6;
var uniquePatterns = Object.create(null);

function uniquePattern(token) {
  if (!uniquePatterns[token]) {
    uniquePatterns[token] = new RegExp(
      escapeRegExp(token) + "[-_][a-z0-9]{" + SOURCE_TOKEN_CODE_LENGTH + "}",
      "i"
    );
  }
  return uniquePatterns[token];
}

function findToken(text, token) {
  if (!token) return null;
  token = String(token);
  var unique = uniquePattern(token).exec(text);
  if (unique) {
    return {
      index: unique.index,
      length: unique[0].length,
      encoded: false,
      caseInsensitive: unique[0].slice(0, token.length) !== token,
      token: unique[0]
    };
  }
  var index = text.indexOf(token);
  if (index >= 0) return { index: index, length: token.length, encoded: false, caseInsensitive: false, token: token };
  if (token.length >= 5 && /^[a-z0-9_]+$/i.test(token)) {
    var lower = text.toLowerCase().indexOf(token.toLowerCase());
    if (lower >= 0) return { index: lower, length: token.length, encoded: false, caseInsensitive: true, token: token };
  }
  var encoded = "";
  try { encoded = encodeURIComponent(token); } catch (error) { encoded = ""; }
  if (encoded && encoded !== token && encoded.length < 320) {
    var encodedIndex = text.indexOf(encoded);
    if (encodedIndex >= 0) return { index: encodedIndex, length: encoded.length, encoded: true, caseInsensitive: false, token: token };
  }
  return null;
}

function retagRecord(record) {
  if (!record) return;
  var text = String(record.value == null ? "" : record.value);
  var candidates = [state.settings && state.settings.canary, state.settings && state.settings.payload];
  var seen = Object.create(null);
  var best = null;
  for (var i = 0; i < candidates.length; i += 1) {
    var token = candidates[i];
    if (!token) continue;
    token = String(token);
    if (seen[token]) continue;
    seen[token] = true;
    var match = findToken(text, token);
    if (match && (!best || match.length > best.length)) {
      best = match;
      best.token = match.token || token;
    }
  }
  if (best) {
    record.token = {
      hit: true,
      token: best.token,
      index: best.index,
      encoded: best.encoded,
      caseInsensitive: best.caseInsensitive,
      context: text.slice(Math.max(0, best.index - 44), best.index + best.length + 44)
    };
    return;
  }
  if (record.token && record.token.hit) record.token = { hit: false };
}

function retagRecords() {
  state.records.forEach(retagRecord);
}

export function setRecords(records) {
  const seen = new Set();
  state.records = (Array.isArray(records) ? records : [])
    .filter((record) => record && record.id && recordKind(record) !== "dom" && !seen.has(record.id) && seen.add(record.id))
    .sort((a, b) => (Number(a.seq) || 0) - (Number(b.seq) || 0));
  retagRecords();
  if (state.selectedId && !state.records.some((record) => record.id === state.selectedId)) state.selectedId = null;
  bus.emit(EVENTS.RECORDS, state.records);
}

export function addRecord(record) {
  if (!record || !record.id) return;
  if (recordKind(record) === "dom") return;
  if (state.records.some((item) => item.id === record.id)) return;
  retagRecord(record);
  state.records.push(record);
  state.records.sort((a, b) => (Number(a.seq) || 0) - (Number(b.seq) || 0));
  const cap = Math.max(200, Number(state.settings.maxRecords) || 1500);
  if (state.records.length > cap) state.records = state.records.slice(state.records.length - cap);
  bus.emit(EVENTS.RECORDS, state.records);
}

export function updateRecord(record) {
  if (!record || !record.id) return;
  const index = state.records.findIndex((item) => item.id === record.id);
  if (index < 0) return;
  retagRecord(record);
  state.records[index] = record;
  bus.emit(EVENTS.RECORDS, state.records);
}

export function replaceFrameRecords(frameId, kind, records) {
  state.records = state.records.filter((record) => !(String(record.frameId) === String(frameId) && recordKind(record) === kind));
  const seen = new Set(state.records.map((record) => record.id));
  for (const record of records || []) {
    if (record && record.id && !seen.has(record.id)) {
      seen.add(record.id);
      state.records.push(record);
    }
  }
  state.records.sort((a, b) => (Number(a.seq) || 0) - (Number(b.seq) || 0));
  retagRecords();
  bus.emit(EVENTS.RECORDS, state.records);
}

export function clearRecords() {
  state.records = [];
  state.selectedId = null;
  state.injections = [];
  bus.emit(EVENTS.RECORDS, state.records);
  bus.emit(EVENTS.SELECTION, null);
  bus.emit(EVENTS.INJECTIONS, state.injections);
}

export function selectRecord(id) {
  state.selectedId = id || null;
  bus.emit(EVENTS.SELECTION, state.selectedId);
}

export function setTab(tab) {
  state.tab = tab || "sinks";
  bus.emit(EVENTS.TAB, state.tab);
}

export function setMainTab(tab) {
  state.mainTab = tab || "detail";
  bus.emit(EVENTS.TAB, state.mainTab);
}

export function setFrames(frames) {
  state.frames = Array.isArray(frames) ? frames : [];
  bus.emit(EVENTS.FRAMES, state.frames);
}

export function upsertFrame(frame) {
  if (!frame) return;
  const key = String(frame.tabId) + ":" + String(frame.frameId);
  const index = state.frames.findIndex((item) => String(item.tabId) + ":" + String(item.frameId) === key);
  if (index >= 0) state.frames[index] = { ...state.frames[index], ...frame };
  else state.frames.push(frame);
  state.frames.sort((a, b) => Number(a.frameId) - Number(b.frameId));
  bus.emit(EVENTS.FRAMES, state.frames);
}

export function setConnection(connected, text) {
  state.connected = Boolean(connected);
  if (text) state.statusText = text;
  bus.emit(EVENTS.CONNECTION, connected);
  bus.emit(EVENTS.STATUS, state.statusText);
}

export function setPaused(paused) {
  state.paused = Boolean(paused);
  bus.emit(EVENTS.PAUSED, state.paused);
}

export function setSettings(settings) {
  state.settings = mergeSettings(defaultSettings(), settings);
  retagRecords();
  bus.emit(EVENTS.SETTINGS, state.settings);
}

export function addInjection(entry) {
  if (!entry) return;
  state.injections.unshift({ ...entry, ts: entry.ts || Date.now() });
  state.injections = state.injections.slice(0, 40);
  bus.emit(EVENTS.INJECTIONS, state.injections);
}

export function countByKind() {
  let sinks = 0;
  let sources = 0;
  let dom = 0;
  let hits = 0;
  for (const record of state.records) {
    const kind = recordKind(record);
    if (kind === "sink") sinks += 1;
    else if (kind === "source") sources += 1;
    else if (kind === "dom") dom += 1;
    if (kind !== "dom" && record.token && record.token.hit) hits += 1;
  }
  return { sinks, sources, dom, hits, total: sinks + sources };
}
