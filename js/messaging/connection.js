import { createDemoSnapshot, createDemoScanRecords } from "../demo.js";

var requestCounter = 0;

function nextRequestId() {
  requestCounter += 1;
  return "r" + requestCounter + "-" + Date.now().toString(36);
}

function tokenFor(value, canary) {
  var text = String(value == null ? "" : value);
  var index = canary ? text.indexOf(canary) : -1;
  if (index < 0) return { hit: false };
  var token = canary;
  var suffix = new RegExp("^[-_][a-z0-9]{6}", "i").exec(text.slice(index + canary.length));
  if (suffix) token += suffix[0];
  return {
    hit: true,
    token: token,
    index: index,
    context: text.slice(Math.max(0, index - 44), index + token.length + 44)
  };
}

export class ChromeConnection {
  constructor(options) {
    options = options || {};
    this.tabId = options.tabId || null;
    this.onMessage = options.onMessage || function () {};
    this.onDisconnect = options.onDisconnect || function () {};
    this.port = null;
    this.pending = new Map();
    this.settings = null;
    this.closed = false;
    this.destroyed = false;
    this.reconnectTimer = null;
    this.reportedDisconnect = false;
    this.retryCount = 0;
  }

  connect() {
    if (this.destroyed || this.port) return;
    if (!globalThis.chrome || !chrome.runtime || !chrome.runtime.id) {
      this.reportDisconnect("The Chrome extension runtime is not available.");
      return;
    }
    var port;
    try {
      port = chrome.runtime.connect({ name: "dmr-panel" });
    } catch (error) {
      this.reportDisconnect(String(error && error.message || error));
      return;
    }
    this.port = port;
    this.closed = false;
    port.onMessage.addListener((message) => this.handle(message));
    port.onDisconnect.addListener(() => {
      if (this.port !== port) return;
      var error = "";
      try { error = chrome.runtime.lastError ? chrome.runtime.lastError.message : ""; } catch (inner) { error = ""; }
      this.port = null;
      this.closed = true;
      this.rejectAll("The panel was disconnected from the extension.");
      this.reportDisconnect(error || "Disconnected from the extension background.");
    });
    try {
      port.postMessage({ type: "hello", tabId: this.tabId });
    } catch (error) {
      this.port = null;
      this.closed = true;
      try { port.disconnect(); } catch (inner) { /* ignore */ }
      this.reportDisconnect(String(error && error.message || error));
    }
  }

  reportDisconnect(reason) {
    if (this.destroyed) return;
    if (!this.reportedDisconnect) {
      this.reportedDisconnect = true;
      this.onDisconnect(reason);
    }
    this.scheduleReconnect();
  }

  scheduleReconnect() {
    if (this.destroyed || this.reconnectTimer) return;
    var self = this;
    this.retryCount += 1;
    var delay = Math.min(5000, 800 * Math.pow(2, Math.min(this.retryCount - 1, 3)));
    this.reconnectTimer = setTimeout(function () {
      self.reconnectTimer = null;
      self.connect();
    }, delay);
  }

  handle(message) {
    if (!message || typeof message !== "object") return;
    this.retryCount = 0;
    this.reportedDisconnect = false;
    if (message.type === "commandResult" && message.requestId && this.pending.has(message.requestId)) {
      var pending = this.pending.get(message.requestId);
      this.pending.delete(message.requestId);
      clearTimeout(pending.timer);
      var result = message.result || { ok: message.ok !== false, error: message.error || "" };
      if (message.ok === false && !result.error) result.error = message.error || "Command failed";
      this.onMessage(message);
      pending.resolve(result);
      return;
    }
    this.onMessage(message);
  }

  send(message) {
    if (!this.port || this.closed) return false;
    var port = this.port;
    try {
      port.postMessage(message);
      return true;
    } catch (error) {
      if (this.port === port) {
        this.port = null;
        this.closed = true;
        this.rejectAll("The panel was disconnected from the extension.");
        this.reportDisconnect(String(error && error.message || error));
      }
      return false;
    }
  }

  sendConfig(settings) {
    this.settings = settings;
    this.send({ type: "setConfig", settings: settings });
  }

  requestSnapshot() {
    this.send({ type: "getSnapshot" });
  }

  pause(paused) {
    this.send({ type: "pause", paused: !!paused });
  }

  clear() {
    this.send({ type: "clear" });
  }

  sendCommand(action, payload, frameId) {
    var self = this;
    return new Promise(function (resolve) {
      if (!self.port || self.closed) {
        resolve({ ok: false, error: "The panel is not connected." });
        return;
      }
      var requestId = nextRequestId();
      var timer = setTimeout(function () {
        if (!self.pending.has(requestId)) return;
        self.pending.delete(requestId);
        resolve({ ok: false, error: "Timed out waiting for the page." });
      }, 20000);
      self.pending.set(requestId, { resolve: resolve, timer: timer });
      var sent = self.send({
        type: "command",
        action: action,
        requestId: requestId,
        frameId: frameId === undefined ? null : frameId,
        payload: payload || {}
      });
      if (!sent) {
        self.pending.delete(requestId);
        clearTimeout(timer);
        resolve({ ok: false, error: "Could not send the command." });
      }
    });
  }

  rejectAll(reason) {
    this.pending.forEach(function (pending) {
      clearTimeout(pending.timer);
      pending.resolve({ ok: false, error: reason });
    });
    this.pending.clear();
  }

  close() {
    this.closed = true;
    this.destroyed = true;
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    this.reconnectTimer = null;
    this.rejectAll("Connection closed.");
    try { if (this.port) this.port.disconnect(); } catch (error) { /* ignore */ }
    this.port = null;
  }
}

export class DemoConnection {
  constructor(options) {
    options = options || {};
    this.tabId = options.tabId || 1;
    this.onMessage = options.onMessage || function () {};
    this.onDisconnect = options.onDisconnect || function () {};
    this.settings = options.settings || { canary: "dmr7f3a9c1b2d4e" };
    this.records = [];
    this.snapshot = null;
    this.paused = false;
    this.closed = false;
  }

  connect() {
    var self = this;
    setTimeout(function () {
      if (self.closed) return;
      self.snapshot = createDemoSnapshot(self.settings.canary || "dmr7f3a9c1b2d4e");
      self.records = self.snapshot.records.slice();
      self.onMessage(Object.assign({}, self.snapshot, { type: "snapshot", settings: self.settings, demo: true }));
    }, 120);
  }

  sendConfig(settings) {
    this.settings = settings;
  }

  requestSnapshot() {
    if (!this.snapshot) return;
    this.onMessage(Object.assign({}, this.snapshot, {
      type: "snapshot",
      records: this.records,
      settings: this.settings,
      paused: this.paused,
      demo: true
    }));
  }

  pause(paused) {
    this.paused = !!paused;
    this.onMessage({ type: "paused", paused: this.paused });
  }

  clear() {
    this.records = [];
    this.onMessage({ type: "cleared" });
  }

  sendCommand(action, payload, frameId) {
    var self = this;
    payload = payload || {};
    return new Promise(function (resolve) {
      if (action === "scan") {
        var matches = createDemoScanRecords(self.settings.canary || "dmr7f3a9c1b2d4e", self.records, frameId);
        var frame = frameId === null || frameId === undefined ? 0 : Number(frameId);
        self.records = self.records.filter(function (record) {
          return !(record.kind === "dom" && Number(record.frameId) === frame);
        }).concat(matches);
        self.onMessage({ type: "recordsReplaced", records: self.records });
        self.onMessage({ type: "scan", frameId: frame, count: matches.length, ts: Date.now() });
        resolve({ ok: true, count: matches.length });
        return;
      }
      if (action === "autoSeed") {
        resolve({ ok: true, mode: "auto-sources" });
        return;
      }
      if (action === "inject") {
        var record = self.makeRecord(payload, frameId);
        self.records.push(record);
        self.onMessage({ type: "record", record: record });
        resolve({ ok: true, mode: payload.mode, selector: record.selector, submitted: !!payload.submit });
        return;
      }
      if (action === "replaySink") {
        var target = self.records.find(function (item) { return item.id === payload.id; });
        if (target) {
          target.token = tokenFor(payload.payload || target.value, self.settings.canary);
          target.receivedAt = Date.now();
          self.onMessage({ type: "recordsReplaced", records: self.records });
        }
        resolve({ ok: true });
        return;
      }
      if (action === "reveal" || action === "highlight" || action === "clearHighlights" || action === "ping" || action === "getState" || action === "setConfig") {
        resolve({ ok: true });
        return;
      }
      resolve({ ok: false, error: "Unknown command in demo mode." });
    });
  }

  makeRecord(payload, frameId) {
    var mode = payload.mode || "query";
    var value = payload.payload || "";
    var now = Date.now();
    var maxSeq = this.records.reduce(function (max, record) { return Math.max(max, Number(record.seq) || 0); }, 0);
    var type = mode === "storage" ? "localStorage.setItem" : mode === "cookie" ? "document.cookie" : mode === "query" || mode === "hash" ? "location.href" : mode === "form" || mode === "form-submit" ? "form.value" : (payload.options && payload.options.elementMode) || "innerHTML";
    var element = {
      tag: mode === "form" || mode === "form-submit" ? "input" : mode === "element" ? "div" : "body",
      id: mode === "form" || mode === "form-submit" ? "search" : "product-description",
      classes: ["demo-target"],
      selector: mode === "form" || mode === "form-submit" ? "body > form#search > input#search" : "body > main#product > div#product-description",
      html: "<div id=\"product-description\" class=\"demo-target\">" + value + "</div>"
    };
    return {
      id: "demo-inject-" + now,
      kind: "sink",
      type: type,
      value: value,
      preview: value.length > 180 ? value.slice(0, 179) + "…" : value,
      size: value.length,
      token: tokenFor(value, this.settings.canary),
      stack: [
        { fn: "inject", url: "https://shop.example.test/assets/app.js", line: 214, column: 12 },
        { fn: "(anonymous)", url: this.snapshot ? this.snapshot.tab.url : "https://shop.example.test/", line: 1, column: 1 }
      ],
      ts: now,
      seq: maxSeq + 1,
      frameId: frameId === null || frameId === undefined ? 0 : Number(frameId),
      framePath: [],
      frameUrl: this.snapshot ? this.snapshot.tab.url : "",
      frameTop: true,
      element: element,
      attribute: mode === "element" && payload.options && payload.options.attribute || "",
      selector: element.selector,
      severity: "high",
      replayable: false
    };
  }

  close() {
    this.closed = true;
  }
}
