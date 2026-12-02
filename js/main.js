import { $, isTypingTarget } from "./core/utils/dom.js";
import { bus, EVENTS } from "./core/events.js";
import {
  state, loadSettings, persistSettings, mergeSettings, setRecords, addRecord, updateRecord,
  clearRecords, setFrames, upsertFrame, setConnection, setPaused, setSettings,
  selectRecord, selectedRecord, visibleRecords
} from "./core/state.js";
import { initTheme } from "./ui/theme.js";
import { toast } from "./ui/toast.js";
import { initSidebar, renderSidebar, renderSelection } from "./ui/sidebar.js";
import { initDetails, renderDetails } from "./ui/details.js";
import { initModals, openSettings, closeModal } from "./ui/modals.js";
import { ChromeConnection, DemoConnection } from "./messaging/connection.js";

var connection = null;
var firstSnapshot = true;
var renderQueued = false;
var lastHitToast = "";
var pendingInject = null;
var pendingInjectTimer = null;
var pendingInjectRetryTimer = null;
var toastRoot = $("#toast-container");
var INJECT_RETRY_TIMEOUT = 10000;
var RELOAD_TIMEOUT = 5000;

function notify(message, type) {
  toast(toastRoot, message, type || "", 2600);
}

function clearPendingInject() {
  pendingInject = null;
  if (pendingInjectTimer) {
    clearTimeout(pendingInjectTimer);
    pendingInjectTimer = null;
  }
  if (pendingInjectRetryTimer) {
    clearTimeout(pendingInjectRetryTimer);
    pendingInjectRetryTimer = null;
  }
}

function resetInjectButton() {
  var button = $("#payload-btn");
  if (!button) return;
  button.disabled = !state.connected && !state.demo;
  button.classList.remove("busy");
}

function sameDocumentUrl(expected, actual) {
  if (!expected || !actual) return true;
  try {
    var from = new URL(expected);
    var to = new URL(actual);
    return from.origin === to.origin &&
      from.pathname === to.pathname &&
      from.search === to.search;
  } catch (error) {
    return expected === actual;
  }
}

function reloadInspectedTab() {
  return new Promise(function (resolve) {
    var settled = false;
    var timer = setTimeout(function () {
      finish({ ok: false, error: "Timed out waiting for the tab to reload." });
    }, RELOAD_TIMEOUT);

    function finish(result) {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(result);
    }

    if (!state.tabId || !globalThis.chrome || !chrome.tabs || typeof chrome.tabs.reload !== "function") {
      finish({ ok: false, error: "The tabs API is unavailable." });
      return;
    }

    try {
      chrome.tabs.reload(state.tabId, {}, function () {
        var error = chrome.runtime.lastError ? chrome.runtime.lastError.message : "";
        finish(error ? { ok: false, error: error } : { ok: true });
      });
    } catch (error) {
      finish({ ok: false, error: String(error && error.message || error) });
    }
  });
}

function beginPendingInject(canary, tabId, url) {
  clearPendingInject();
  pendingInject = {
    canary: canary,
    tabId: tabId == null ? state.tabId : tabId,
    url: url == null ? (state.inspectedUrl || "") : url
  };
  pendingInjectTimer = setTimeout(function () {
    if (!pendingInject) return;
    clearPendingInject();
    resetInjectButton();
    notify("The page scanner did not come back. Reload Domer in chrome://extensions, then reload the page.", "error");
    requestRender();
  }, INJECT_RETRY_TIMEOUT);
}

function retryPendingInject(message) {
  if (!pendingInject || Number(message.frameId) !== 0) return;

  if (String(pendingInject.tabId) !== String(state.tabId)) {
    clearPendingInject();
    resetInjectButton();
    requestRender();
    return;
  }

  var actualUrl = (message.frame && message.frame.url) || state.inspectedUrl || "";
  if (!sameDocumentUrl(pendingInject.url, actualUrl)) {
    clearPendingInject();
    resetInjectButton();
    notify("The page changed while the scanner was refreshing; the canary was not injected.", "warn");
    requestRender();
    return;
  }

  var canary = pendingInject.canary;
  clearPendingInject();
  pendingInjectRetryTimer = setTimeout(function () {
    pendingInjectRetryTimer = null;
    injectAllSources(canary, true);
  }, 180);
}

function requestRender() {
  if (renderQueued) return;
  renderQueued = true;
  if (document.hidden) {
    renderQueued = false;
    renderAll();
    return;
  }
  requestAnimationFrame(function () {
    renderQueued = false;
    renderAll();
  });
}

function renderStatus() {
  var status = $("#status");
  var text = $("#status-text");
  var badge = $("#demo-badge");
  if (status) {
    status.classList.toggle("connected", !!state.connected && !state.demo);
    status.classList.toggle("disconnected", !state.connected && state.statusText !== "Connecting…");
  }
  if (text) text.textContent = state.demo ? "Demo mode" : state.statusText;
  if (badge) badge.classList.toggle("hidden", !state.demo);
  var pause = $("#pause-btn");
  if (pause) {
    pause.disabled = !state.connected && !state.demo;
    pause.setAttribute("aria-pressed", state.paused ? "true" : "false");
  }
  var pauseGlyph = $("#pause-glyph");
  if (pauseGlyph) pauseGlyph.textContent = state.paused ? "▶" : "Ⅱ";
  var pauseLabel = $("#pause-label");
  if (pauseLabel) pauseLabel.textContent = state.paused ? "Resume" : "Pause";
  var clear = $("#clear-btn");
  if (clear) clear.disabled = !state.records.length;
  var auto = $("#auto-btn");
  if (auto) {
    var autoOn = !!state.settings.autoInject;
    auto.setAttribute("aria-pressed", autoOn ? "true" : "false");
    auto.title = autoOn
      ? "Auto source seeding is on. Every HTTP(S) page load gets the canary in URL query, hash, storage, cookies and window.name."
      : "Auto source seeding is off. Turn it on to seed every supported source when a page loads.";
  }
}

function renderAll() {
  renderStatus();
  renderSidebar();
  renderDetails();
}

function selectFirstIfNeeded() {
  if (state.selectedId) return;
  var first = visibleRecords()[0] || state.records[0];
  if (first) selectRecord(first.id);
}

function applySnapshot(message) {
  if (message.tabId) state.tabId = message.tabId;
  if (message.tab) {
    state.inspectedUrl = message.tab.url || state.inspectedUrl;
    state.title = message.tab.title || state.title;
  }
  var nextSettings = firstSnapshot ? state.settings : (message.settings || state.settings);
  firstSnapshot = false;
  setSettings(nextSettings);
  setFrames(message.frames || []);
  setRecords(message.records || []);
  setPaused(!!message.paused);
  state.lastScanAt = Number(message.lastScanAt) || 0;
  var connected = !!message.connected || state.demo;
  setConnection(connected, state.demo ? "Demo mode" : connected ? "Connected" : "Waiting for page agent");
  selectFirstIfNeeded();
  if (!state.demo && connection) connection.sendConfig(state.settings);
  requestRender();
}

function handleMessage(message) {
  if (!message || !message.type) return;
  if (message.type === "snapshot") { applySnapshot(message); return; }
  if (message.type === "record") {
    addRecord(message.record);
    if (message.record && message.record.token && message.record.token.hit && message.record.kind === "sink" && message.record.id !== lastHitToast) {
      lastHitToast = message.record.id;
      notify("Canary reached " + (message.record.type || "a sink"), "warn");
    }
    if (!state.selectedId && message.record) selectRecord(message.record.id);
    requestRender();
    return;
  }
  if (message.type === "recordUpdate") {
    updateRecord(message.record);
    if (message.record && message.record.exploit && message.record.exploit.confirmed) {
      notify("XSS confirmed at " + (message.record.type || "sink") + " — the probe payload executed", "error");
    }
    requestRender();
    return;
  }
  if (message.type === "exploit") {
    return;
  }
  if (message.type === "recordsReplaced") {
    setRecords(message.records || []);
    selectFirstIfNeeded();
    requestRender();
    return;
  }
  if (message.type === "autoInject") {
    notify("Unique canaries seeded into URL, hash, storage, cookies and window.name · reloading", "ok");
    return;
  }
  if (message.type === "cleared") {
    var injections = state.injections.slice();
    clearRecords();
    state.injections = injections;
    bus.emit(EVENTS.INJECTIONS, state.injections);
    requestRender();
    return;
  }
  if (message.type === "frames") {
    setFrames(message.frames || []);
    requestRender();
    return;
  }
  if (message.type === "settings") {
    setSettings(message.settings || state.settings);
    requestRender();
    return;
  }
  if (message.type === "paused") {
    setPaused(!!message.paused);
    requestRender();
    return;
  }
  if (message.type === "agentReady") {
    setConnection(true, "Connected");
    if (message.frame) upsertFrame(message.frame);
    retryPendingInject(message);
    requestRender();
    return;
  }
  if (message.type === "tab") {
    if (message.tab) {
      state.inspectedUrl = message.tab.url || state.inspectedUrl;
      state.title = message.tab.title || state.title;
      if (pendingInject && message.tab.url && !sameDocumentUrl(pendingInject.url, message.tab.url)) {
        clearPendingInject();
        resetInjectButton();
        notify("The page changed; canary injection was cancelled.", "warn");
        requestRender();
      }
    }
    return;
  }
  if (message.type === "hit") {
    return;
  }
  if (message.type === "tabClosed") {
    clearPendingInject();
    setConnection(false, "Tab closed");
    resetInjectButton();
    notify("The inspected tab was closed.", "error");
    requestRender();
    return;
  }
  if (message.type === "bridgeError" || message.type === "error") {
    notify(message.error || "The page bridge reported an error.", "error");
    requestRender();
    return;
  }
  if (message.type === "disconnected") {
    handleDisconnect(message.error || "Disconnected from the extension.");
    return;
  }
}

function handleDisconnect(reason) {
  if (state.demo) return;
  clearPendingInject();
  setConnection(false, "Disconnected");
  resetInjectButton();
  notify(reason || "Disconnected from the extension.", "error");
  requestRender();
}

function togglePause() {
  if (!state.connected && !state.demo) {
    notify("The page agent is not connected yet.", "error");
    return;
  }
  var next = !state.paused;
  setPaused(next);
  if (connection) connection.pause(next);
  notify(next ? "Capture paused" : "Capture resumed", next ? "warn" : "ok");
  requestRender();
}

function clearAll() {
  if (connection) connection.clear();
  clearRecords();
  notify("Captured events cleared", "ok");
  requestRender();
}

async function saveSettings(next, announce) {
  setSettings(next);
  try { await persistSettings(state.settings); } catch (error) { /* ignore */ }
  if (connection) connection.sendConfig(state.settings);
  requestRender();
  if (announce) notify("Settings saved", "ok");
}

function settingsChanged(patch) {
  // Any settings update that intentionally changes auto-seeding must also
  // mark it as an explicit opt-in for this settings version.
  saveSettings(mergeSettings(state.settings, Object.assign({ autoInjectOptIn: 2 }, patch)), false);
}

async function revealSelected() {
  var record = selectedRecord();
  var selector = record && record.element ? record.element.selector : "";
  var path = record && record.element ? record.element.path : null;
  if (!selector && !(Array.isArray(path) && path.length)) {
    notify("This event has no matching element.", "warn");
    return;
  }
  if (!connection) return;
  var result = await connection.sendCommand("reveal", { selector: selector, path: path }, record.frameId);
  if (result && result.ok) notify("Element revealed in the page", "ok");
  else notify((result && result.error) || "Could not reveal the element", "error");
}

async function injectAllSources(canaryOverride, isRetry) {
  if (!connection) {
    notify("The panel is not connected.", "error");
    return;
  }
  if (!state.connected && !state.demo) {
    notify("The page agent is not connected. Reload the inspected page with Domer open.", "error");
    return;
  }
  var canary = canaryOverride || state.settings.canary;
  if (!canary) {
    notify("Set a canary in Settings first.", "warn");
    return;
  }
  var button = $("#payload-btn");
  if (button) {
    button.disabled = true;
    button.classList.add("busy");
  }
  var waitingForReload = false;
  notify(isRetry ? "Scanner refreshed · injecting a unique canary into every source…" : "Injecting a unique canary into every source…", "ok");
  try {
    var result = await connection.sendCommand("autoSeed", { payload: canary }, 0);
    var unknownCommand = !!(result && !result.ok && /unknown command/i.test(String(result.error || "")));
    if (result && result.ok) {
      notify(
        result.navigating === false
          ? "Unique canaries injected into storage, cookies and window.name · reload the page to seed URL sources"
          : "Unique canaries injected into URL, hash, storage, cookies and window.name · reloading",
        "ok"
      );
    } else if (!isRetry && unknownCommand && !state.demo) {
      var expectedTabId = state.tabId;
      var expectedUrl = state.inspectedUrl || "";
      var reload = await reloadInspectedTab();
      if (!reload.ok) {
        notify("Could not refresh the page scanner" + (reload.error ? ": " + reload.error : "") + ". Reload the page and try again.", "error");
      } else {
        beginPendingInject(canary, expectedTabId, expectedUrl);
        waitingForReload = true;
        notify("The page is using an older scanner · reloading it and retrying…", "warn");
      }
    } else if (unknownCommand) {
      notify("The page scanner is out of date. Reload Domer in chrome://extensions, then reload this page.", "error");
    } else {
      notify((result && result.error) || "Could not inject the canary", "error");
    }
  } catch (error) {
    notify("Could not inject the canary: " + String(error && error.message || error), "error");
  } finally {
    if (!waitingForReload) resetInjectButton();
  }
}

function initTopbar() {
  var auto = $("#auto-btn");
  if (auto) auto.addEventListener("click", function () {
    var next = !state.settings.autoInject;
    settingsChanged({ autoInject: next });
    notify(next ? "Auto source seeding on" : "Auto source seeding off", next ? "ok" : "warn");
  });
  var pause = $("#pause-btn");
  if (pause) pause.addEventListener("click", togglePause);
  var settings = $("#settings-btn");
  if (settings) settings.addEventListener("click", openSettings);
  var clear = $("#clear-btn");
  if (clear) clear.addEventListener("click", clearAll);
}

function focusSelectedRow() {
  var row = document.querySelector("#event-list .event-item.selected");
  if (!row) return;
  try {
    row.focus({ preventScroll: true });
  } catch (error) {
    row.focus();
  }
  if (row.scrollIntoView) row.scrollIntoView({ block: "nearest" });
}

function moveSelection(direction) {
  var records = visibleRecords();
  if (!records.length) return false;
  var current = selectedRecord();
  var index = current ? records.findIndex(function (record) { return record.id === current.id; }) : -1;
  var nextIndex;
  if (index < 0) nextIndex = direction > 0 ? 0 : records.length - 1;
  else nextIndex = Math.max(0, Math.min(records.length - 1, index + direction));
  if (nextIndex !== index) selectRecord(records[nextIndex].id);
  focusSelectedRow();
  return true;
}

function initKeyboard() {
  document.addEventListener("keydown", function (event) {
    if (event.defaultPrevented || event.metaKey || event.ctrlKey || event.altKey) return;
    if (isTypingTarget(event.target)) return;
    var modalRoot = $("#modal-root");
    if (modalRoot && modalRoot.childElementCount) return;
    var target = event.target;
    if (target && target.closest &&
        target.closest("button, a, input, textarea, select, [contenteditable=true]") &&
        !target.closest(".event-item")) {
      return;
    }
    var key = String(event.key || "").toLowerCase();
    if (key === "arrowdown" || key === "arrowup") {
      if (moveSelection(key === "arrowdown" ? 1 : -1)) event.preventDefault();
      return;
    }
    if (key === "p" && !event.repeat) {
      event.preventDefault();
      togglePause();
    }
  });
}

function initResizer() {
  var handle = $("#sidebar-resize");
  var container = $("#container");
  if (!handle || !container) return;
  var dragging = false;
  try {
    var saved = Number(localStorage.getItem("dmr:sidebar"));
    if (saved >= 270 && saved <= 1200) document.documentElement.style.setProperty("--sidebar-width", saved + "px");
  } catch (error) { /* ignore */ }
  function setWidth(clientX) {
    var rect = container.getBoundingClientRect();
    var max = Math.max(300, Math.min(rect.width * 0.64, rect.width - 300));
    var width = Math.max(270, Math.min(max, clientX - rect.left));
    document.documentElement.style.setProperty("--sidebar-width", Math.round(width) + "px");
  }
  function finish() {
    if (!dragging) return;
    dragging = false;
    handle.classList.remove("dragging");
    document.body.style.cursor = "";
    document.body.style.userSelect = "";
    try {
      var width = parseInt(getComputedStyle(document.documentElement).getPropertyValue("--sidebar-width"), 10);
      if (width) localStorage.setItem("dmr:sidebar", String(width));
    } catch (error) { /* ignore */ }
  }
  handle.addEventListener("pointerdown", function (event) {
    dragging = true;
    handle.classList.add("dragging");
    document.body.style.cursor = "col-resize";
    document.body.style.userSelect = "none";
    try { handle.setPointerCapture(event.pointerId); } catch (error) { /* ignore */ }
    event.preventDefault();
  });
  handle.addEventListener("pointermove", function (event) {
    if (dragging) setWidth(event.clientX);
  });
  handle.addEventListener("pointerup", finish);
  handle.addEventListener("pointercancel", finish);
  window.addEventListener("blur", finish);
}

function bindBus() {
  [
    EVENTS.RECORDS, EVENTS.FRAMES, EVENTS.FILTERS, EVENTS.TAB,
    EVENTS.PAUSED, EVENTS.SETTINGS, EVENTS.INJECTIONS, EVENTS.CONNECTION, EVENTS.STATUS
  ].forEach(function (eventName) {
    bus.on(eventName, requestRender);
  });
  bus.on(EVENTS.SELECTION, function () {
    renderSelection();
    renderDetails();
  });
}

async function init() {
  initTheme();
  var loaded = await loadSettings();
  setSettings(loaded);
  try { await persistSettings(state.settings); } catch (error) { /* ignore */ }
  var params = new URLSearchParams(location.search);
  var hasRuntime = !!(globalThis.chrome && chrome.runtime && chrome.runtime.id);
  var forceDemo = params.get("demo") === "1";
  state.demo = forceDemo || !hasRuntime;
  var tabId = Number(params.get("tabId")) || null;
  if (!tabId && globalThis.chrome && chrome.devtools && chrome.devtools.inspectedWindow) {
    tabId = chrome.devtools.inspectedWindow.tabId || null;
  }
  state.tabId = tabId || (state.demo ? 1 : null);
  var ConnectionClass = state.demo ? DemoConnection : ChromeConnection;
  connection = new ConnectionClass({
    tabId: state.tabId,
    settings: state.settings,
    onMessage: handleMessage,
    onDisconnect: handleDisconnect
  });

  initSidebar();
  initDetails({ reveal: revealSelected, injectAll: injectAllSources });
  initModals({ saveSettings: function (next) { saveSettings(next, true); } });
  initTopbar();
  initKeyboard();
  initResizer();
  bindBus();
  firstSnapshot = true;
  setConnection(false, "Connecting…");
  requestRender();
  connection.connect();
  connection.sendConfig(state.settings);
  window.addEventListener("pagehide", function () {
    if (connection) connection.close();
  });
}

init().catch(function (error) {
  console.error("[Domer] panel failed to start", error);
  notify("Domer failed to start: " + String(error && error.message || error), "error");
});
