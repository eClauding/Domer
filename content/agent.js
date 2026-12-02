/*
 * Domer - MAIN world DOM XSS agent
 *
 * Installs source getters and sink setters before page scripts run, records
 * canary flow, scans the DOM, and accepts injection commands over a private
 * MessagePort handed to it by the isolated-world bridge.
 */
(function () {
  "use strict";

  var VERSION = "1.0.0";
  var HELLO_KEY = "__domer_hello__";
  var CONFIG_KEY = "__domer_config__";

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

  var defaultCanary = randomCanary();
  var state = {
    version: VERSION,
    port: null,
    nonce: Math.random().toString(36).slice(2) + Date.now().toString(36),
    ready: false,
    destroyed: false,
    queue: [],
    config: {
      enabled: true,
      canary: defaultCanary,
      payload: defaultCanary,
      autoScan: false,
      exploitCheck: true,
      highlight: true,
      maxValue: 4000,
      sources: { location: true, document: true, storage: true, cookie: true, windowName: true },
      sinks: {
        html: true, write: true, eval: true, script: true, attributes: true,
        url: true, jquery: true, dom: true, network: true, history: true,
        storage: true, parse: true
      }
    },
    sinkId: 0,
    sourceId: 0,
    sinkCalls: new Map(),
    recent: new Map(),
    probeQueue: [],
    probeSeen: new Set(),
    probing: false,
    reporting: false,
    installed: false,
    observer: null,
    scanTimer: null,
    mutationTimer: null,
    helloInterval: null,
    helloTimeout: null,
    jqueryInterval: null,
    jqueryTimeout: null,
    budgetCount: 0,
    budgetStart: 0,
    scanCount: 0,
    highlightNodes: [],
    highlighted: new WeakSet(),
    highlightStyle: null,
    framePath: null,
    lastTokens: []
  };

  function now() { return Date.now(); }

  function isActive() {
    return !state.destroyed && state.config.enabled !== false;
  }

  function safeString(value) {
    if (value === null || value === undefined) return "";
    if (typeof value === "string") return value;
    try { return String(value); }
    catch (error) {
      try { return Object.prototype.toString.call(value); }
      catch (inner) { return ""; }
    }
  }

  function truncate(value, max) {
    var text = safeString(value);
    var limit = Number(max) || 4000;
    if (text.length <= limit) return text;
    return text.slice(0, limit) + "\n… [" + (text.length - limit) + " chars truncated]";
  }

  function compress(value, max) {
    var text = safeString(value).replace(/\s+/g, " ").trim();
    var limit = Number(max) || 180;
    return text.length <= limit ? text : text.slice(0, limit - 1) + "…";
  }

  function send(message) {
    if (state.destroyed) return;
    if (!state.port) {
      if (state.queue.length < 120) state.queue.push(message);
      return;
    }
    try { state.port.postMessage(message); }
    catch (error) { /* port closed */ }
  }

  function flushQueue() {
    if (!state.port) return;
    while (state.queue.length) {
      var message = state.queue.shift();
      try { state.port.postMessage(message); }
      catch (error) { break; }
    }
  }

  function budgetAvailable() {
    var time = now();
    if (time - state.budgetStart > 1000) {
      state.budgetStart = time;
      state.budgetCount = 0;
    }
    state.budgetCount += 1;
    return state.budgetCount < 450;
  }

  function recent(key, windowMs) {
    var time = now();
    var previous = state.recent.get(key);
    if (previous && time - previous < windowMs) return true;
    state.recent.set(key, time);
    if (state.recent.size > 1600) {
      var cutoff = time - 6000;
      state.recent.forEach(function (value, mapKey) {
        if (value < cutoff) state.recent.delete(mapKey);
      });
      if (state.recent.size > 1200) state.recent.clear();
    }
    return false;
  }

  function currentTokens() {
    var tokens = [];
    var seen = Object.create(null);
    function add(token) {
      if (!token || typeof token !== "string") return;
      if (token.length < 4 || token.length > 600) return;
      if (seen[token]) return;
      seen[token] = true;
      tokens.push(token);
    }
    add(state.config.canary);
    add(state.config.payload);
    return tokens;
  }

  function escapeRegExp(text) {
    return String(text).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }

  var SOURCE_TOKEN_CODE_LENGTH = 6;

  function tokenCode(key) {
    var text = safeString(key);
    var hash = 2166136261;
    for (var i = 0; i < text.length; i += 1) {
      hash ^= text.charCodeAt(i);
      hash = Math.imul(hash, 16777619);
    }
    var code = (hash >>> 0).toString(36);
    while (code.length < SOURCE_TOKEN_CODE_LENGTH) code = "0" + code;
    return code.slice(-SOURCE_TOKEN_CODE_LENGTH);
  }

  function sourceToken(base, kind, key) {
    return safeString(base) + "-" + tokenCode(kind + "|" + key);
  }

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

  function findToken(value) {
    var text = safeString(value);
    if (!text) return { hit: false };
    var tokens = currentTokens();
    var best = null;
    var bestBase = "";
    for (var i = 0; i < tokens.length; i += 1) {
      var token = tokens[i];
      if (!token) continue;
      var unique = uniquePattern(token).exec(text);
      if (unique && (!best || unique[0].length > best[0].length)) {
        best = unique;
        bestBase = token;
      }
    }
    if (best) {
      return {
        hit: true,
        token: best[0],
        index: best.index,
        caseInsensitive: best[0].slice(0, bestBase.length) !== bestBase,
        context: text.slice(Math.max(0, best.index - 44), best.index + best[0].length + 44)
      };
    }
    for (var i = 0; i < tokens.length; i += 1) {
      var token = tokens[i];
      var index = text.indexOf(token);
      if (index >= 0) {
        return {
          hit: true,
          token: token,
          index: index,
          caseInsensitive: false,
          context: text.slice(Math.max(0, index - 44), index + token.length + 44)
        };
      }
      if (token.length >= 5 && /^[a-z0-9_]+$/i.test(token)) {
        var lower = text.toLowerCase().indexOf(token.toLowerCase());
        if (lower >= 0) {
          return {
            hit: true,
            token: token,
            index: lower,
            caseInsensitive: true,
            context: text.slice(Math.max(0, lower - 44), lower + token.length + 44)
          };
        }
      }
      var encoded = "";
      try { encoded = encodeURIComponent(token); } catch (error) { encoded = ""; }
      if (encoded && encoded !== token && encoded.length < 320) {
        var encodedIndex = text.indexOf(encoded);
        if (encodedIndex >= 0) {
          return {
            hit: true,
            token: token,
            index: encodedIndex,
            encoded: true,
            context: text.slice(Math.max(0, encodedIndex - 44), encodedIndex + encoded.length + 44)
          };
        }
      }
    }
    return { hit: false };
  }

  function hasCanary(value) {
    return findToken(value).hit;
  }

  function serialize(value) {
    if (typeof value === "string") return value;
    if (value === null || value === undefined) return "";
    try { return JSON.stringify(value); } catch (error) { return safeString(value); }
  }

  function cssEscape(value) {
    var text = String(value == null ? "" : value);
    if (window.CSS && typeof window.CSS.escape === "function") {
      try { return window.CSS.escape(text); } catch (error) { /* fall through */ }
    }
    return text.replace(/[^a-zA-Z0-9_-]/g, function (character) {
      return "\\" + character;
    });
  }

  function cssPath(node) {
    if (!node || node.nodeType !== 1) return "";
    if (node === document.body) return "body";
    if (node === document.documentElement) return "html";
    var parts = [];
    var current = node;
    var guard = 0;
    while (current && current.nodeType === 1 && guard < 9) {
      guard += 1;
      var tag = current.tagName ? current.tagName.toLowerCase() : "node";
      if (current.id) {
        parts.unshift(tag + "#" + cssEscape(current.id));
        break;
      }
      var part = tag;
      var className = "";
      try { className = current.getAttribute("class") || ""; } catch (error) { className = ""; }
      var classes = className.trim().split(/\s+/).filter(Boolean).slice(0, 2);
      if (classes.length) part += "." + classes.map(cssEscape).join(".");
      var parent = current.parentElement;
      var siblingsParent = parent;
      if (!siblingsParent && current.parentNode && current.parentNode.nodeType === 11) siblingsParent = current.parentNode;
      if (siblingsParent && siblingsParent.children) {
        var siblings = Array.prototype.filter.call(siblingsParent.children, function (child) {
          return child.tagName === current.tagName;
        });
        if (siblings.length > 1) part += ":nth-of-type(" + (siblings.indexOf(current) + 1) + ")";
      }
      parts.unshift(part);
      current = parent;
      if (!current) break;
      if (current === document.body) { parts.unshift("body"); break; }
      if (current === document.documentElement) { parts.unshift("html"); break; }
    }
    return parts.join(" > ");
  }

  function elementPath(node) {
    var path = [];
    var current = node;
    var guard = 0;
    while (current && current.nodeType === 1 && guard < 8) {
      guard += 1;
      var root = null;
      try { root = current.getRootNode ? current.getRootNode() : null; } catch (error) { root = null; }
      var inShadow = !!(root && root.host);
      path.unshift({ selector: cssPath(current), shadow: inShadow });
      if (!inShadow) break;
      current = root.host;
    }
    return path;
  }

  function describeElement(node) {
    if (!node || node.nodeType !== 1) return null;
    try {
      var className = "";
      try { className = node.getAttribute("class") || ""; } catch (error) { className = ""; }
      var html = "";
      try { html = node.outerHTML || ""; } catch (error) { html = ""; }
      return {
        tag: node.tagName ? node.tagName.toLowerCase() : "",
        id: node.id || "",
        classes: className.trim().split(/\s+/).filter(Boolean).slice(0, 8),
        selector: cssPath(node),
        path: elementPath(node),
        html: truncate(html, 360)
      };
    } catch (error) {
      return null;
    }
  }

  function frameInfo() {
    if (!state.framePath) state.framePath = computeFramePath();
    return {
      path: state.framePath,
      top: window.top === window,
      href: location.href,
      referrer: document.referrer || ""
    };
  }

  function computeFramePath() {
    var path = [];
    var current = window;
    var guard = 0;
    try {
      while (current && current.parent && current.parent !== current && guard < 16) {
        guard += 1;
        var parent = current.parent;
        var index = 0;
        try {
          var frames = parent.frames;
          for (var i = 0; i < frames.length; i += 1) {
            if (frames[i] === current) { index = i; break; }
          }
        } catch (error) { index = 0; }
        path.unshift(index);
        current = parent;
      }
    } catch (error) { /* cross-origin parent */ }
    return path;
  }

  function frameMessage() {
    return {
      frame: frameInfo(),
      url: location.href,
      origin: location.origin,
      title: document.title || ""
    };
  }

  function recordSource(type, value) {
    if (!isActive() || !budgetAvailable()) return;
    var text = truncate(value, state.config.maxValue || 4000);
    if (!text) return;
    var key = "source|" + type + "|" + text.slice(0, 180);
    if (recent(key, 900)) return;
    state.reporting = true;
    try {
      var token = findToken(text);
      var record = {
        id: "s" + (state.sourceId += 1) + "-" + now().toString(36),
        kind: "source",
        type: type,
        value: text,
        size: text.length,
        preview: compress(text, 180),
        token: token,
        ts: now(),
        url: location.href,
        origin: location.origin,
        severity: token.hit ? "high" : "info",
        replayable: false
      };
      send({ cm: 1, type: "record", ...frameMessage(), record: record });
    } finally {
      state.reporting = false;
    }
  }

  function recordSink(type, info, replay) {
    if (!isActive() || !budgetAvailable()) return;
    var text = truncate(info && info.value, state.config.maxValue || 4000);
    var element = info && info.element ? info.element : describeElement(info && info.target);
    var key = "sink|" + type + "|" + text.slice(0, 160) + "|" + (element && element.selector || "");
    if (recent(key, 850)) return;
    var token = null;
    var record = null;
    var probe = "";
    var shouldProbe = false;
    state.reporting = true;
    try {
      token = findToken(text);
      var id = "k" + (state.sinkId += 1) + "-" + now().toString(36);
      var replayable = typeof replay === "function";
      if (replayable) {
        state.sinkCalls.set(id, replay);
        if (state.sinkCalls.size > 900) {
          var oldest = state.sinkCalls.keys().next();
          if (!oldest.done) state.sinkCalls.delete(oldest.value);
        }
      }
      probe = token.hit ? probeKind(type, info) : "";
      var attached = probeTargetAttached(info && info.target);
      var auto = !!(probe && probeAuto(type, probe) && attached);
      var exploitOn = state.config.exploitCheck !== false;
      shouldProbe = !!(token.hit && auto && replayable && exploitOn);
      record = {
        id: id,
        kind: "sink",
        type: type,
        value: text,
        size: text.length,
        preview: compress(text, 180),
        token: token,
        ts: now(),
        url: location.href,
        origin: location.origin,
        element: element,
        attribute: info && info.attribute || "",
        position: info && info.position || "",
        severity: info && info.severity || (token.hit ? "high" : "medium"),
        replayable: replayable
      };
      if (token.hit) {
        record.exploit = {
          checked: false,
          confirmed: false,
          eligible: !!probe,
          auto: auto,
          status: !exploitOn ? "disabled" : probe ? (auto ? "pending" : "manual") : "not-executable",
          reason: !exploitOn
            ? "Exploit verification is off in Settings."
            : probe
              ? (auto ? "Exploit probe queued." : !attached ? "Target is detached from the document; insert it before testing." : "Execution needs a user action or a parsed document; replay manually.")
              : "This sink does not execute markup or script."
        };
      }
      send({ cm: 1, type: "record", ...frameMessage(), record: record });
    } finally {
      state.reporting = false;
      if (shouldProbe && record) scheduleProbe(record.id, type, info, replay, element);
    }
  }
  function recordSinkIfCanary(type, value, info, replay) {
    var text = serialize(value);
    if (!text || !hasCanary(text)) return false;
    var details = info || {};
    details.value = text;
    if (!details.severity) details.severity = "high";
    recordSink(type, details, replay);
    return true;
  }

  function probeKind(type, info) {
    var text = safeString(type);
    if (!text) return "";
    if (text === "eval" || text === "Function" || text === "setTimeout" || text === "setInterval" ||
        text === "setImmediate" || text === "msSetImmediate" || text === "execScript" ||
        text === "jQuery.globalEval" || /^script\.(text|textContent|innerText|innerHTML|append|appendChild)$/.test(text)) {
      return "js";
    }
    if (text === "script.src") return "script-url";
    if (text === "iframe.srcdoc") return "frame-html";
    if (text === "iframe.src" || text === "location.href" || text === "location.assign" || text === "location.replace") return "url";
    if (text === "setAttribute") {
      var attribute = safeString(info && info.attribute).toLowerCase();
      if (/^on[a-z]+$/.test(attribute)) return "event";
      if (/^(href|src|data|action|formaction)$/.test(attribute)) return "url";
      return "";
    }
    if (/^jQuery\.(attr|prop)\./i.test(text)) {
      var attribute = text.slice(text.lastIndexOf(".") + 1).toLowerCase();
      if (attribute === "innerhtml" || attribute === "outerhtml") return "html";
      if (/^on[a-z]+$/.test(attribute)) return "event";
      if (/^(href|src|data|action|formaction)$/.test(attribute)) return "url";
      return "";
    }
    if (/^(a\.href|area\.href|base\.href|link\.href|form\.action|button\.formAction|input\.formAction|img\.src|source\.src|track\.src|embed\.src|object\.data)$/.test(text)) return "url";
    if (/^(innerHTML|outerHTML|shadowRoot\.innerHTML|insertAdjacentHTML)$/.test(text)) return "html";
    if (/^jQuery\.(html|append|prepend|before|after|replaceWith|wrap|wrapInner|wrapAll|appendTo|prependTo|insertBefore|insertAfter|replaceAll)$/.test(text)) return "html";
    if (/^jQuery\.(attr|prop)\.(innerHTML|outerHTML)$/i.test(text)) return "html";
    if (text === "document.write" || text === "document.writeln") return "html";
    if (text === "createContextualFragment" || text === "DOMParser.parseFromString" || text === "document.implementation.createHTMLDocument") return "html";
    return "";
  }

  function probeTargetAttached(target) {
    if (!target || target.nodeType === undefined) return true;
    if (target.nodeType === 9) return true;
    try { if (target.isConnected) return true; } catch (error) { /* ignore */ }
    try { if (target.host && target.host.isConnected) return true; } catch (error) { /* ignore */ }
    return false;
  }

  function probeAuto(type, kind) {
    var text = safeString(type);
    if (!kind) return false;
    if (/^script\./.test(text) || kind === "script-url") return false;
    if (kind === "url") return /^location\.(href|assign|replace)$/.test(text) || text === "iframe.src";
    if (kind === "html") {
      return !/^(document\.(write|writeln)|DOMParser\.parseFromString|createContextualFragment|document\.implementation\.createHTMLDocument|jQuery\.(parseHTML|init))$/.test(text);
    }
    if (kind === "frame-html") return true;
    if (kind === "script-url") return text === "script.src";
    if (kind === "js" || kind === "event") return true;
    return false;
  }

  function probePayload(kind, token) {
    var js = "window.__domerProbe='" + token + "';";
    if (kind === "js" || kind === "event") return js;
    if (kind === "html") return '<img src=x onerror="' + js + '"><svg onload="' + js + '"></svg>';
    if (kind === "frame-html") {
      return '<img src=x onerror="try{top.__domerProbe=\'' + token + '\'}catch(e){};' + js + '"><svg onload="try{top.__domerProbe=\'' + token + '\'}catch(e){};' + js + '"></svg>';
    }
    if (kind === "url") return "javascript:window.__domerProbe='" + token + "';void 0";
    if (kind === "script-url") return "data:text/javascript," + encodeURIComponent(js);
    return "";
  }

  function probeHit(token) {
    try { if (window.__domerProbe === token) return true; } catch (error) { /* ignore */ }
    try { if (window.top && window.top !== window && window.top.__domerProbe === token) return true; } catch (error) { /* ignore */ }
    return false;
  }

  function clearProbeMarker(token) {
    try { if (window.__domerProbe === token) window.__domerProbe = ""; } catch (error) { /* ignore */ }
    try { if (window.top && window.top !== window && window.top.__domerProbe === token) window.top.__domerProbe = ""; } catch (error) { /* ignore */ }
  }

  function triggerProbeEvent(target, attribute) {
    if (!target || typeof target.dispatchEvent !== "function") return;
    var name = safeString(attribute).replace(/^on/i, "").toLowerCase();
    if (!name) return;
    var event;
    try {
      if (/^(click|dblclick|mousedown|mouseup|mouseover|mousemove|mouseout|contextmenu)$/.test(name)) {
        event = new MouseEvent(name, { bubbles: true, cancelable: true, view: window });
      } else if (/^(focus|blur|focusin|focusout)$/.test(name)) {
        event = new FocusEvent(name, { bubbles: true, cancelable: true });
      } else {
        event = new Event(name, { bubbles: true, cancelable: true });
      }
      target.dispatchEvent(event);
    } catch (error) { /* ignore */ }
  }

  function scheduleProbe(id, type, info, replay, element) {
    if (!state.config.exploitCheck || typeof replay !== "function") return;
    var kind = probeKind(type, info);
    if (!kind || !probeAuto(type, kind)) return;
    var key = safeString(type) + "|" + safeString(info && info.attribute) + "|" + safeString(element && element.selector);
    if (state.probeSeen.has(key)) return;
    state.probeSeen.add(key);
    if (state.probeSeen.size > 600) state.probeSeen.clear();
    if (state.probeQueue.length >= 50) return;
    state.probeQueue.push({ id: id, type: type, info: info, replay: replay, kind: kind });
    if (!state.probing) setTimeout(processProbeQueue, 180);
  }

  function processProbeQueue() {
    if (state.destroyed || state.probing) return;
    if (!isActive() || state.config.exploitCheck === false) {
      state.probeQueue.length = 0;
      state.probing = false;
      return;
    }
    var job = state.probeQueue.shift();
    if (!job) return;
    state.probing = true;
    var token = "px" + Math.random().toString(36).slice(2, 10) + Date.now().toString(36);
    var previousReporting = state.reporting;
    var failure = "";
    state.reporting = true;
    try {
      job.replay(probePayload(job.kind, token));
    } catch (error) {
      failure = safeString(error && error.message || error);
    } finally {
      state.reporting = previousReporting;
    }
    var attempts = 0;
    var done = false;
    var timer = setInterval(function () {
      attempts += 1;
      if (probeHit(token)) {
        finish(true, "Probe payload executed.");
      } else if (attempts >= 10) {
        finish(false, "No execution observed (escaped, sanitized, detached, or CSP-blocked).");
      }
    }, 120);
    function finish(hit, reason) {
      if (done) return;
      done = true;
      clearInterval(timer);
      clearProbeMarker(token);
      try {
        send({
          cm: 1,
          type: "probeResult",
          id: job.id,
          hit: !!hit,
          reason: safeString(reason),
          token: token,
          ts: now()
        });
      } catch (error) { /* ignore */ }
      state.probing = false;
      if (state.probeQueue.length) setTimeout(processProbeQueue, 100);
    }
    if (failure) {
      finish(false, "Replay failed: " + failure);
      return;
    }
    if (job.kind === "event") {
      setTimeout(function () {
        triggerProbeEvent(job.info && job.info.target, job.info && job.info.attribute);
      }, 40);
    }
  }

  var hookedProps = new WeakMap();

  function markHooked(owner, key) {
    var set = hookedProps.get(owner);
    if (!set) {
      set = Object.create(null);
      hookedProps.set(owner, set);
    }
    if (set[key]) return true;
    set[key] = true;
    return false;
  }

  function hookAccessor(owner, prop, sourceType, sourceGroup, sinkType, sinkGroup, sinkFilter) {
    if (!owner || !prop) return false;
    if (markHooked(owner, "accessor:" + prop)) return false;
    var descriptor;
    try { descriptor = Object.getOwnPropertyDescriptor(owner, prop); } catch (error) { return false; }
    if (!descriptor || !descriptor.configurable) return false;
    if (!descriptor.get && !descriptor.set) return false;
    var originalGet = descriptor.get;
    var originalSet = descriptor.set;
    var next = {};
    Object.keys(descriptor).forEach(function (key) { next[key] = descriptor[key]; });
    if (originalGet) {
      next.get = function () {
        var value = originalGet.call(this);
        if (isActive() && !state.reporting && state.config.sources && state.config.sources[sourceGroup]) {
          try { recordSource(sourceType, value); } catch (error) { /* ignore */ }
        }
        return value;
      };
    }
    if (originalSet && sinkType) {
      next.set = function (value) {
        if (isActive() && !state.reporting && state.config.sinks && state.config.sinks[sinkGroup] && (!sinkFilter || sinkFilter(value))) {
          try {
            var self = this;
            recordSink(sinkType, { value: safeString(value), target: self, severity: "high" }, function (payload) {
              return originalSet.call(self, payload);
            });
          } catch (error) { /* ignore */ }
        }
        return originalSet.call(this, value);
      };
    }
    try { Object.defineProperty(owner, prop, next); return true; }
    catch (error) { return false; }
  }

  function wrapMethod(owner, name, type, group, mapper, replayer) {
    if (!owner || !name) return false;
    if (markHooked(owner, "method:" + name)) return false;
    var descriptor;
    try { descriptor = Object.getOwnPropertyDescriptor(owner, name); } catch (error) { return false; }
    if (!descriptor || typeof descriptor.value !== "function" || !descriptor.configurable) return false;
    var original = descriptor.value;
    var wrapped = function () {
      var args = arguments;
      if (isActive() && !state.reporting && state.config.sinks && state.config.sinks[group]) {
        try {
          var info = mapper ? mapper(this, args) : { value: safeString(args[0]), target: this };
          if (info) {
            var self = this;
            var replay = replayer ? replayer(self, args, original) : function (payload) {
              var copy = Array.prototype.slice.call(args);
              copy[0] = payload;
              return original.apply(self, copy);
            };
            recordSink(type, info, replay);
          }
        } catch (error) { /* ignore */ }
      }
      return original.apply(this, args);
    };
    try { Object.defineProperty(wrapped, "name", { value: name }); } catch (error) { /* ignore */ }
    try { Object.defineProperty(owner, name, Object.assign({}, descriptor, { value: wrapped })); return true; }
    catch (error) { return false; }
  }

  function wrapSetter(owner, prop, type, group, mapper, replayer) {
    if (!owner || !prop) return false;
    if (markHooked(owner, "setter:" + prop)) return false;
    var descriptor;
    try { descriptor = Object.getOwnPropertyDescriptor(owner, prop); } catch (error) { return false; }
    if (!descriptor || typeof descriptor.set !== "function" || !descriptor.configurable) return false;
    var originalSet = descriptor.set;
    var next = {};
    Object.keys(descriptor).forEach(function (key) { next[key] = descriptor[key]; });
    next.set = function (value) {
      if (isActive() && !state.reporting && state.config.sinks && state.config.sinks[group]) {
        try {
          var info = mapper ? mapper(this, value) : { value: safeString(value), target: this };
          if (info) {
            var self = this;
            recordSink(type, info, function (payload) {
              return originalSet.call(self, payload);
            });
          }
        } catch (error) { /* ignore */ }
      }
      return originalSet.call(this, value);
    };
    try { Object.defineProperty(owner, prop, next); return true; }
    catch (error) { return false; }
  }

  function hookLocation(prop, sourceType, sinkType) {
    var ok = hookAccessor(Location.prototype, prop, sourceType, "location", sinkType, "url");
    if (!ok) {
      try { hookAccessor(window.location, prop, sourceType, "location", sinkType, "url"); }
      catch (error) { /* ignore */ }
    }
  }

  function hookStorageGet() {
    try {
      var descriptor = Object.getOwnPropertyDescriptor(Storage.prototype, "getItem");
      if (!descriptor || typeof descriptor.value !== "function" || !descriptor.configurable) return;
      if (markHooked(Storage.prototype, "method:getItem")) return;
      var original = descriptor.value;
      var wrapped = function (key) {
        var value = original.apply(this, arguments);
        if (isActive() && !state.reporting && state.config.sources && state.config.sources.storage && value !== null && value !== undefined) {
          var type = "localStorage.getItem";
          try { if (this === window.sessionStorage) type = "sessionStorage.getItem"; } catch (error) { /* ignore */ }
          try { recordSource(type + "(" + safeString(key) + ")", value); } catch (error) { /* ignore */ }
        }
        return value;
      };
      try { Object.defineProperty(wrapped, "name", { value: "getItem" }); } catch (error) { /* ignore */ }
      Object.defineProperty(Storage.prototype, "getItem", Object.assign({}, descriptor, { value: wrapped }));
    } catch (error) { /* ignore */ }
  }

  function hookURLSearchParams() {
    try {
      var Original = window.URLSearchParams;
      if (typeof Original === "function" && !window.__domerURLSearchParamsHooked) {
        var Wrapped = function (input) {
          if (isActive() && !state.reporting && state.config.sources && state.config.sources.location && input !== undefined && input !== null) {
            try { recordSource("URLSearchParams", serialize(input)); } catch (error) { /* ignore */ }
          }
          return new Original(input);
        };
        Wrapped.prototype = Original.prototype;
        try { Object.defineProperty(Wrapped, "name", { value: "URLSearchParams" }); } catch (error) { /* ignore */ }
        window.URLSearchParams = Wrapped;
        try { Object.defineProperty(window, "__domerURLSearchParamsHooked", { value: true, configurable: true }); }
        catch (error) { window.__domerURLSearchParamsHooked = true; }
      }
    } catch (error) { /* ignore */ }
    var proto = window.URLSearchParams && window.URLSearchParams.prototype;
    if (!proto) return;
    ["get", "getAll", "toString", "forEach"].forEach(function (name) {
      try {
        var descriptor = Object.getOwnPropertyDescriptor(proto, name);
        if (!descriptor || typeof descriptor.value !== "function" || !descriptor.configurable) return;
        if (markHooked(proto, "method:urlsearchparams:" + name)) return;
        var original = descriptor.value;
        var wrapped = function (first) {
          if (name === "forEach" && typeof first === "function") {
            var self = this;
            var callback = first;
            var thisArg = arguments[1];
            return original.call(self, function (value) {
              if (isActive() && !state.reporting && state.config.sources && state.config.sources.location && value) {
                try { recordSource("URLSearchParams.forEach", value); } catch (error) { /* ignore */ }
              }
              return callback.apply(thisArg, arguments);
            }, thisArg);
          }
          var result = original.apply(this, arguments);
          if (isActive() && !state.reporting && state.config.sources && state.config.sources.location) {
            var value = name === "getAll" ? (result || []).join("&") : result;
            if (value !== null && value !== undefined && value !== "") {
              try { recordSource("URLSearchParams." + name + "(" + safeString(first) + ")", value); } catch (error) { /* ignore */ }
            }
          }
          return result;
        };
        try { Object.defineProperty(wrapped, "name", { value: name }); } catch (error) { /* ignore */ }
        Object.defineProperty(proto, name, Object.assign({}, descriptor, { value: wrapped }));
      } catch (error) { /* ignore */ }
    });
  }

  function hookLocationString() {
    try {
      var proto = window.Location && Location.prototype;
      if (!proto) return;
      ["toString", "valueOf"].forEach(function (name) {
        var descriptor = Object.getOwnPropertyDescriptor(proto, name);
        if (!descriptor || typeof descriptor.value !== "function" || !descriptor.configurable) return;
        if (markHooked(proto, "method:location:" + name)) return;
        var original = descriptor.value;
        var wrapped = function () {
          var value = original.apply(this, arguments);
          if (isActive() && !state.reporting && state.config.sources && state.config.sources.location && value) {
            try { recordSource("location", value); } catch (error) { /* ignore */ }
          }
          return value;
        };
        try { Object.defineProperty(wrapped, "name", { value: name }); } catch (error) { /* ignore */ }
        Object.defineProperty(proto, name, Object.assign({}, descriptor, { value: wrapped }));
      });
    } catch (error) { /* ignore */ }
  }

  function installSourceHooks() {
    hookLocation("href", "location.href", "location.href");
    hookLocation("search", "location.search", "location.search");
    hookLocation("hash", "location.hash", "location.hash");
    hookLocation("pathname", "location.pathname", "location.pathname");
    hookLocation("protocol", "location.protocol", "location.protocol");
    hookLocation("host", "location.host", "location.host");
    hookLocation("hostname", "location.hostname", "location.hostname");
    hookAccessor(Document.prototype, "URL", "document.URL", "document");
    hookAccessor(Document.prototype, "documentURI", "document.documentURI", "document");
    hookAccessor(Document.prototype, "referrer", "document.referrer", "document");
    hookAccessor(Document.prototype, "baseURI", "document.baseURI", "document");
    hookAccessor(Document.prototype, "cookie", "document.cookie", "cookie", "document.cookie", "storage", hasCanary);
    hookAccessor(Document.prototype, "domain", null, null, "document.domain", "storage", hasCanary);
    var nameHooked = hookAccessor(Window.prototype, "name", "window.name", "windowName", "window.name", "storage", hasCanary);
    if (!nameHooked) {
      try { hookAccessor(window, "name", "window.name", "windowName", "window.name", "storage", hasCanary); } catch (error) { /* ignore */ }
    }
    hookStorageGet();
    hookURLSearchParams();
    hookLocationString();
  }

  var DANGEROUS_ATTRIBUTES = {
    href: true, src: true, srcdoc: true, data: true, action: true, formaction: true,
    poster: true, background: true, cite: true, longdesc: true, usemap: true, manifest: true,
    codebase: true, classid: true, archive: true, profile: true, content: true, style: true,
    "xlink:href": true
  };

  function isDangerousAttribute(name) {
    var lower = safeString(name).toLowerCase();
    if (!lower) return false;
    if (/^on[a-z]+$/.test(lower)) return true;
    return DANGEROUS_ATTRIBUTES[lower] === true;
  }

  function isInterestingUrl(value, kind) {
    var text = safeString(value);
    if (!text) return false;
    if (findToken(text).hit) return true;
    var lower = text.trim().toLowerCase();
    if (lower.indexOf("javascript:") === 0) return true;
    if (lower.indexOf("vbscript:") === 0) return true;
    if (lower.indexOf("data:text/html") === 0) return true;
    if (lower.indexOf("data:image/svg") === 0) return true;
    if (kind === "always") return true;
    if (kind === "script" || kind === "iframe" || kind === "embed" || kind === "object") return true;
    return false;
  }

  function installUrlSinks() {
    var entries = [
      [HTMLScriptElement, "src", "script.src", "script", "script"],
      [HTMLScriptElement, "text", "script.text", "script", "always"],
      [HTMLIFrameElement, "src", "iframe.src", "script", "iframe"],
      [HTMLIFrameElement, "srcdoc", "iframe.srcdoc", "html", "always"],
      [HTMLEmbedElement, "src", "embed.src", "script", "embed"],
      [HTMLObjectElement, "data", "object.data", "script", "object"],
      [HTMLImageElement, "src", "img.src", "url", "dangerous"],
      [HTMLLinkElement, "href", "link.href", "url", "dangerous"],
      [HTMLBaseElement, "href", "base.href", "url", "dangerous"],
      [HTMLFormElement, "action", "form.action", "url", "dangerous"],
      [HTMLButtonElement, "formAction", "button.formAction", "url", "dangerous"],
      [HTMLInputElement, "formAction", "input.formAction", "url", "dangerous"],
      [HTMLAnchorElement, "href", "a.href", "url", "dangerous"],
      [HTMLAreaElement, "href", "area.href", "url", "dangerous"],
      [HTMLSourceElement, "src", "source.src", "url", "dangerous"],
      [HTMLTrackElement, "src", "track.src", "url", "dangerous"]
    ];
    entries.forEach(function (entry) {
      var constructor = window[entry[0].name];
      var proto = constructor && constructor.prototype;
      if (!proto) return;
      var prop = entry[1];
      var type = entry[2];
      var group = entry[3];
      var kind = entry[4];
      wrapSetter(proto, prop, type, group, function (target, value) {
        if (!isInterestingUrl(value, kind)) return null;
        return { value: safeString(value), target: target, severity: "high" };
      });
    });
  }

  function installHtmlSinks() {
    wrapSetter(Element.prototype, "innerHTML", "innerHTML", "html", function (target, value) {
      return { value: safeString(value), target: target, severity: "high" };
    });
    wrapSetter(Element.prototype, "outerHTML", "outerHTML", "html", function (target, value) {
      return { value: safeString(value), target: target, severity: "high" };
    });
    if (window.ShadowRoot) {
      wrapSetter(ShadowRoot.prototype, "innerHTML", "shadowRoot.innerHTML", "html", function (target, value) {
        return { value: safeString(value), target: target.host || target, severity: "high" };
      });
    }
    wrapMethod(Element.prototype, "insertAdjacentHTML", "insertAdjacentHTML", "html", function (target, args) {
      return { value: safeString(args[1]), target: target, position: safeString(args[0]), severity: "high" };
    }, function (target, args, original) {
      return function (payload) { return original.call(target, args[0], payload); };
    });
    wrapMethod(Element.prototype, "setAttribute", "setAttribute", "attributes", function (target, args) {
      var name = safeString(args[0]).toLowerCase();
      var value = safeString(args[1]);
      if (!value || name.indexOf("data-domer") === 0) return null;
      if (!isDangerousAttribute(name)) return null;
      return { value: value, target: target, attribute: name, severity: "high" };
    }, function (target, args, original) {
      return function (payload) { return original.call(target, args[0], payload); };
    });
    wrapMethod(Document.prototype, "write", "document.write", "write", function (target, args) {
      return { value: Array.prototype.map.call(args, safeString).join(""), target: target, severity: "high" };
    }, function (target, args, original) {
      return function (payload) { return original.call(target, payload); };
    });
    wrapMethod(Document.prototype, "writeln", "document.writeln", "write", function (target, args) {
      return { value: Array.prototype.map.call(args, safeString).join(""), target: target, severity: "high" };
    }, function (target, args, original) {
      return function (payload) { return original.call(target, payload); };
    });
    if (window.Range) {
      wrapMethod(Range.prototype, "createContextualFragment", "createContextualFragment", "html", function (target, args) {
        return { value: safeString(args[0]), target: target, severity: "high" };
      });
    }
    if (window.DOMParser) {
      wrapMethod(DOMParser.prototype, "parseFromString", "DOMParser.parseFromString", "html", function (target, args) {
        var mime = safeString(args[1]).toLowerCase();
        if (mime.indexOf("html") < 0) return null;
        return { value: safeString(args[0]), target: target, severity: "medium" };
      });
    }
  }

  function headersText(headers) {
    if (!headers) return "";
    try {
      if (typeof Headers !== "undefined" && headers instanceof Headers) {
        var lines = [];
        headers.forEach(function (value, key) { lines.push(key + ": " + value); });
        return lines.join("\n");
      }
    } catch (error) { /* ignore */ }
    if (Array.isArray(headers)) {
      return headers.map(function (entry) {
        return Array.isArray(entry) ? entry[0] + ": " + entry[1] : safeString(entry);
      }).join("\n");
    }
    if (typeof headers === "object") {
      try {
        return Object.keys(headers).map(function (key) { return key + ": " + headers[key]; }).join("\n");
      } catch (error) { /* ignore */ }
    }
    return safeString(headers);
  }

  function bodyText(body) {
    if (body === null || body === undefined) return "";
    try {
      if (typeof FormData !== "undefined" && body instanceof FormData) {
        var pairs = [];
        body.forEach(function (value, key) { pairs.push(key + "=" + safeString(value)); });
        return pairs.join("&");
      }
      if (typeof URLSearchParams !== "undefined" && body instanceof URLSearchParams) return body.toString();
    } catch (error) { /* ignore */ }
    return serialize(body);
  }

  function installNetworkSinks() {
    try {
      var XHR = window.XMLHttpRequest;
      if (XHR && XHR.prototype) {
        wrapMethod(XHR.prototype, "open", "xhr.open", "network", function (target, args) {
          var url = safeString(args[1]);
          if (!hasCanary(url)) return null;
          return { value: url, target: target, severity: "medium", position: safeString(args[0]) };
        }, function (target, args, original) {
          return function (payload) {
            var copy = args.slice();
            copy[1] = payload;
            return original.apply(target, copy);
          };
        });
        wrapMethod(XHR.prototype, "send", "xhr.send", "network", function (target, args) {
          var body = bodyText(args[0]);
          if (!hasCanary(body)) return null;
          return { value: body, target: target, severity: "medium" };
        }, function (target, args, original) {
          return function (payload) {
            var copy = args.slice();
            copy[0] = payload;
            return original.apply(target, copy);
          };
        });
        hookSetRequestHeader(XHR.prototype);
      }
    } catch (error) { /* ignore */ }

    try {
      var originalFetch = window.fetch;
      if (typeof originalFetch === "function" && !window.__domerFetchHooked) {
        window.fetch = function (input, init) {
          if (isActive() && !state.reporting && state.config.sinks && state.config.sinks.network) {
            try {
              var url = typeof input === "string" ? input : input && input.url || "";
              var initHeaders = init && init.headers;
              var inputHeaders = input && input.headers;
              var headers = initHeaders || inputHeaders;
              var body = init && init.body;
              if (hasCanary(url)) {
                recordSink("fetch.url", { value: safeString(url), severity: "medium" }, typeof input === "string" ? function (payload) {
                  return originalFetch.call(window, payload, init);
                } : null);
              }
              var headerValue = headersText(headers);
              if (hasCanary(headerValue)) {
                recordSink("fetch.header", { value: headerValue, severity: "medium" }, null);
              }
              var bodyValue = bodyText(body);
              if (hasCanary(bodyValue)) {
                recordSink("fetch.body", { value: bodyValue, severity: "medium" }, null);
              }
            } catch (error) { /* ignore */ }
          }
          return originalFetch.apply(this, arguments);
        };
        try { Object.defineProperty(window, "__domerFetchHooked", { value: true, configurable: true }); }
        catch (error) { window.__domerFetchHooked = true; }
      }
    } catch (error) { /* ignore */ }

    try {
      var OriginalWebSocket = window.WebSocket;
      if (typeof OriginalWebSocket === "function" && !window.__domerWebSocketHooked) {
        var DomerWebSocket = function (url, protocols) {
          if (isActive() && !state.reporting && state.config.sinks && state.config.sinks.network) {
            try { recordSinkIfCanary("websocket", url, { target: null, severity: "medium" }); } catch (error) { /* ignore */ }
          }
          var args = protocols === undefined ? [url] : [url, protocols];
          try { return Reflect.construct(OriginalWebSocket, args); }
          catch (error) { return new OriginalWebSocket(url, protocols); }
        };
        DomerWebSocket.prototype = OriginalWebSocket.prototype;
        ["CONNECTING", "OPEN", "CLOSING", "CLOSED"].forEach(function (key) {
          try { Object.defineProperty(DomerWebSocket, key, { value: OriginalWebSocket[key], enumerable: true }); }
          catch (error) { /* ignore */ }
        });
        try { Object.defineProperty(DomerWebSocket, "name", { value: "WebSocket" }); } catch (error) { /* ignore */ }
        window.WebSocket = DomerWebSocket;
        try { Object.defineProperty(window, "__domerWebSocketHooked", { value: true, configurable: true }); }
        catch (error) { window.__domerWebSocketHooked = true; }
      }
    } catch (error) { /* ignore */ }

    try {
      if (navigator.serviceWorker && navigator.serviceWorker.constructor && navigator.serviceWorker.constructor.prototype) {
        wrapMethod(navigator.serviceWorker.constructor.prototype, "register", "serviceWorker.register", "network", function (target, args) {
          var url = safeString(args[0]);
          if (!hasCanary(url)) return null;
          return { value: url, target: null, severity: "medium" };
        }, function (target, args, original) {
          return function (payload) {
            var copy = args.slice();
            copy[0] = payload;
            return original.apply(target, copy);
          };
        });
      }
    } catch (error) { /* ignore */ }
  }

  function hookSetRequestHeader(proto) {
    try {
      var descriptor = Object.getOwnPropertyDescriptor(proto, "setRequestHeader");
      if (!descriptor || typeof descriptor.value !== "function" || !descriptor.configurable) return;
      if (markHooked(proto, "method:setRequestHeader")) return;
      var original = descriptor.value;
      var wrapped = function (name, value) {
        if (isActive() && !state.reporting && state.config.sinks && state.config.sinks.network) {
          if (hasCanary(name)) {
            try { recordSink("xhr.setRequestHeader.name", { value: safeString(name), target: this, severity: "medium" }, null); }
            catch (error) { /* ignore */ }
          }
          if (hasCanary(value)) {
            try { recordSink("xhr.setRequestHeader.value", { value: safeString(value), target: this, severity: "medium" }, null); }
            catch (error) { /* ignore */ }
          }
        }
        return original.apply(this, arguments);
      };
      try { Object.defineProperty(wrapped, "name", { value: "setRequestHeader" }); } catch (error) { /* ignore */ }
      Object.defineProperty(proto, "setRequestHeader", Object.assign({}, descriptor, { value: wrapped }));
    } catch (error) { /* ignore */ }
  }

  function installEvalSinks() {
    try {
      var originalEval = window.eval;
      if (typeof originalEval === "function" && !window.__domerEvalHooked) {
        window.eval = function (code) {
          if (isActive() && !state.reporting && state.config.sinks.eval) {
            try {
              recordSink("eval", { value: safeString(code), severity: "high" }, function (payload) {
                return originalEval.call(window, payload);
              });
            } catch (error) { /* ignore */ }
          }
          return originalEval.apply(window, arguments);
        };
        try { Object.defineProperty(window, "__domerEvalHooked", { value: true, configurable: true }); }
        catch (error) { window.__domerEvalHooked = true; }
      }
    } catch (error) { /* ignore */ }

    try {
      var OriginalFunction = window.Function;
      if (typeof OriginalFunction === "function" && !window.__domerFunctionHooked) {
        var DomerFunction = function () {
          var args = Array.prototype.slice.call(arguments);
          var body = args.length ? args[args.length - 1] : "";
          if (isActive() && !state.reporting && state.config.sinks.eval) {
            try {
              recordSink("Function", { value: safeString(body), severity: "high" }, function (payload) {
                var copy = Array.prototype.slice.call(args);
                if (copy.length) copy[copy.length - 1] = payload;
                else copy.push(payload);
                return OriginalFunction.apply(null, copy);
              });
            } catch (error) { /* ignore */ }
          }
          return OriginalFunction.apply(this, args);
        };
        DomerFunction.prototype = OriginalFunction.prototype;
        try { Object.defineProperty(DomerFunction, "name", { value: "Function" }); } catch (error) { /* ignore */ }
        try { Object.defineProperty(DomerFunction, "length", { value: OriginalFunction.length }); } catch (error) { /* ignore */ }
        window.Function = DomerFunction;
        try { Object.defineProperty(window, "__domerFunctionHooked", { value: true, configurable: true }); }
        catch (error) { window.__domerFunctionHooked = true; }
      }
    } catch (error) { /* ignore */ }

    try {
      var originalExecScript = window.execScript;
      if (typeof originalExecScript === "function" && !window.__domerExecScriptHooked) {
        window.execScript = function (code) {
          if (isActive() && !state.reporting && state.config.sinks.eval) {
            try {
              var args = Array.prototype.slice.call(arguments);
              recordSink("execScript", { value: safeString(code), severity: "high" }, function (payload) {
                var copy = args.slice();
                copy[0] = payload;
                return originalExecScript.apply(window, copy);
              });
            } catch (error) { /* ignore */ }
          }
          return originalExecScript.apply(window, arguments);
        };
        try { Object.defineProperty(window, "__domerExecScriptHooked", { value: true, configurable: true }); }
        catch (error) { window.__domerExecScriptHooked = true; }
      }
    } catch (error) { /* ignore */ }

    ["setTimeout", "setInterval", "setImmediate", "msSetImmediate"].forEach(function (name) {
      try {
        var original = window[name];
        if (typeof original !== "function" || window["__domer" + name + "Hooked"]) return;
        window[name] = function (callback) {
          var callArgs = Array.prototype.slice.call(arguments);
          if (isActive() && !state.reporting && state.config.sinks.eval && typeof callback === "string") {
            try {
              recordSink(name, { value: callback, severity: "high" }, function (payload) {
                var copy = callArgs.slice();
                copy[0] = payload;
                return original.apply(window, copy);
              });
            } catch (error) { /* ignore */ }
          }
          return original.apply(window, arguments);
        };
        try { Object.defineProperty(window, "__domer" + name + "Hooked", { value: true, configurable: true }); }
        catch (error) { window["__domer" + name + "Hooked"] = true; }
      } catch (error) { /* ignore */ }
    });

    try {
      var originalOpen = window.open;
      if (typeof originalOpen === "function" && !window.__domerOpenHooked) {
        window.open = function (url) {
          if (isActive() && !state.reporting && state.config.sinks.url && isInterestingUrl(url, "dangerous")) {
            try {
              var args = Array.prototype.slice.call(arguments);
              recordSink("window.open", { value: safeString(url), severity: "high" }, function (payload) {
                var copy = args.slice();
                copy[0] = payload;
                return originalOpen.apply(window, copy);
              });
            } catch (error) { /* ignore */ }
          }
          return originalOpen.apply(window, arguments);
        };
        try { Object.defineProperty(window, "__domerOpenHooked", { value: true, configurable: true }); }
        catch (error) { window.__domerOpenHooked = true; }
      }
    } catch (error) { /* ignore */ }

    try {
      if (typeof Location !== "undefined") {
        var methodEntries = [
          ["assign", "location.assign"],
          ["replace", "location.replace"]
        ];
        methodEntries.forEach(function (entry) {
          wrapMethod(Location.prototype, entry[0], entry[1], "url", function (target, args) {
            return { value: safeString(args[0]), target: location, severity: "high" };
          }, function (target, args, original) {
            return function (payload) { return original.call(location, payload); };
          });
        });
      }
    } catch (error) { /* ignore */ }
  }

  function installStorageSinks() {
    try {
      var proto = window.Storage && Storage.prototype;
      if (proto) {
        var descriptor = Object.getOwnPropertyDescriptor(proto, "setItem");
        if (descriptor && typeof descriptor.value === "function" && descriptor.configurable && !markHooked(proto, "method:setItem")) {
          var original = descriptor.value;
          var wrapped = function (key, value) {
            if (isActive() && !state.reporting && state.config.sinks && state.config.sinks.storage) {
              var label = "localStorage";
              try { if (this === window.sessionStorage) label = "sessionStorage"; } catch (error) { /* ignore */ }
              try {
                if (hasCanary(key)) recordSink(label + ".setItem.name", { value: safeString(key), target: null, severity: "medium" }, null);
              } catch (error) { /* ignore */ }
              try {
                if (hasCanary(value)) {
                  var self = this;
                  recordSink(label + ".setItem.value", { value: safeString(value), target: null, severity: "medium" }, function (payload) {
                    return original.call(self, key, payload);
                  });
                }
              } catch (error) { /* ignore */ }
            }
            return original.apply(this, arguments);
          };
          try { Object.defineProperty(wrapped, "name", { value: "setItem" }); } catch (error) { /* ignore */ }
          Object.defineProperty(proto, "setItem", Object.assign({}, descriptor, { value: wrapped }));
        }
      }
    } catch (error) { /* ignore */ }

    try {
      var Database = window.Database;
      if (Database && Database.prototype) {
        wrapMethod(Database.prototype, "executeSql", "webdatabase.executeSql", "storage", function (target, args) {
          var value = safeString(args[0]) + " " + serialize(args[1]);
          if (!hasCanary(value)) return null;
          return { value: value, target: null, severity: "medium" };
        }, function (target, args, original) {
          return function (payload) {
            var copy = args.slice();
            copy[0] = payload;
            return original.apply(target, copy);
          };
        });
      }
    } catch (error) { /* ignore */ }
  }

  function installHistorySinks() {
    try {
      var proto = window.History && History.prototype;
      if (proto) {
        ["pushState", "replaceState"].forEach(function (name) {
          wrapMethod(proto, name, "history." + name, "history", function (target, args) {
            var state = serialize(args[0]);
            var url = safeString(args[2]);
            var value = state + (url ? " @ " + url : "");
            if (!hasCanary(value)) return null;
            return { value: value, target: null, severity: "medium" };
          }, function (target, args, original) {
            return function (payload) {
              var copy = args.slice();
              if (hasCanary(serialize(args[0]))) copy[0] = payload;
              else if (args.length > 2) copy[2] = payload;
              return original.apply(target, copy);
            };
          });
        });
      }
    } catch (error) { /* ignore */ }

    try {
      var navigation = window.navigation;
      if (navigation && typeof navigation.navigate === "function") {
        var owner = Object.getPrototypeOf(navigation) || navigation;
        wrapMethod(owner, "navigate", "navigation.navigate", "history", function (target, args) {
          var url = safeString(args[0]);
          if (!hasCanary(url)) return null;
          return { value: url, target: null, severity: "medium" };
        }, function (target, args, original) {
          return function (payload) {
            var copy = args.slice();
            copy[0] = payload;
            return original.apply(target, copy);
          };
        });
      }
    } catch (error) { /* ignore */ }

    try {
      var parse = window.JSON && JSON.parse;
      if (typeof parse === "function" && !window.__domerJSONParseHooked) {
        JSON.parse = function (text) {
          if (isActive() && !state.reporting && state.config.sinks && state.config.sinks.parse && hasCanary(text)) {
            try {
              var args = Array.prototype.slice.call(arguments);
              recordSink("JSON.parse", { value: safeString(text), target: null, severity: "medium" }, function (payload) {
                var copy = args.slice();
                copy[0] = payload;
                return parse.apply(JSON, copy);
              });
            } catch (error) { /* ignore */ }
          }
          return parse.apply(this, arguments);
        };
        try { Object.defineProperty(window, "__domerJSONParseHooked", { value: true, configurable: true }); }
        catch (error) { window.__domerJSONParseHooked = true; }
      }
    } catch (error) { /* ignore */ }

    try {
      var OriginalRegExp = window.RegExp;
      if (typeof OriginalRegExp === "function" && !window.__domerRegExpHooked) {
        var DomerRegExp = function (pattern, flags) {
          if (isActive() && !state.reporting && state.config.sinks && state.config.sinks.parse && hasCanary(pattern)) {
            try {
              var args = Array.prototype.slice.call(arguments);
              recordSink("RegExp", { value: safeString(pattern), target: null, severity: "low" }, function (payload) {
                var copy = args.slice();
                copy[0] = payload;
                return OriginalRegExp.apply(this, copy);
              });
            } catch (error) { /* ignore */ }
          }
          return OriginalRegExp.apply(this, arguments);
        };
        DomerRegExp.prototype = OriginalRegExp.prototype;
        try { Object.defineProperty(DomerRegExp, "name", { value: "RegExp" }); } catch (error) { /* ignore */ }
        window.RegExp = DomerRegExp;
        try { Object.defineProperty(window, "__domerRegExpHooked", { value: true, configurable: true }); }
        catch (error) { window.__domerRegExpHooked = true; }
      }
    } catch (error) { /* ignore */ }
  }

  function installExtraDomSinks() {
    try {
      wrapSetter(HTMLElement.prototype, "innerText", "element.innerText", "html", function (target, value) {
        return { value: safeString(value), target: target, severity: "medium" };
      });
    } catch (error) { /* ignore */ }
    try {
      wrapSetter(HTMLElement.prototype, "outerText", "element.outerText", "html", function (target, value) {
        return { value: safeString(value), target: target, severity: "medium" };
      });
    } catch (error) { /* ignore */ }
    try {
      wrapSetter(Node.prototype, "textContent", "element.textContent", "html", function (target, value) {
        return { value: safeString(value), target: target, severity: "medium" };
      });
    } catch (error) { /* ignore */ }
    try {
      wrapSetter(CSSStyleDeclaration.prototype, "cssText", "element.style.cssText", "attributes", function (target, value) {
        return { value: safeString(value), target: null, severity: "medium" };
      });
    } catch (error) { /* ignore */ }
    try {
      wrapSetter(HTMLInputElement.prototype, "value", "input.value", "attributes", function (target, value) {
        return { value: safeString(value), target: target, severity: "low" };
      });
      wrapSetter(HTMLInputElement.prototype, "type", "input.type", "attributes", function (target, value) {
        return { value: safeString(value), target: target, severity: "low" };
      });
    } catch (error) { /* ignore */ }
    try {
      wrapSetter(HTMLButtonElement.prototype, "value", "button.value", "attributes", function (target, value) {
        return { value: safeString(value), target: target, severity: "low" };
      });
    } catch (error) { /* ignore */ }
    try {
      wrapSetter(HTMLAnchorElement.prototype, "target", "anchor.target", "attributes", function (target, value) {
        return { value: safeString(value), target: target, severity: "low" };
      });
    } catch (error) { /* ignore */ }

    function nodeText(node) {
      if (typeof node === "string") return node;
      if (!node) return "";
      if (node.nodeType === 3 || node.nodeType === 4) return safeString(node.nodeValue || node.textContent || "");
      if (node.nodeType !== 1) return safeString(node.nodeValue || node.textContent || node);
      var tag = safeString(node.tagName).toLowerCase();
      if (tag === "script") return safeString(node.src || node.text || node.textContent || "");
      return safeString(node.outerHTML || node.textContent || "");
    }

    try {
      wrapMethod(Element.prototype, "append", "script.append", "script", function (target, args) {
        var targetScript = target && target.nodeType === 1 && safeString(target.tagName).toLowerCase() === "script";
        var childScript = args[0] && args[0].nodeType === 1 && safeString(args[0].tagName).toLowerCase() === "script";
        if (!targetScript && !childScript) return null;
        var value = targetScript ? Array.prototype.map.call(args, nodeText).join("") : nodeText(args[0]);
        if (!value) return null;
        return { value: value, target: target, severity: "high" };
      });
    } catch (error) { /* ignore */ }
    try {
      wrapMethod(Node.prototype, "appendChild", "script.appendChild", "script", function (target, args) {
        var targetScript = target && target.nodeType === 1 && safeString(target.tagName).toLowerCase() === "script";
        var childScript = args[0] && args[0].nodeType === 1 && safeString(args[0].tagName).toLowerCase() === "script";
        if (!targetScript && !childScript) return null;
        var value = nodeText(args[0]);
        if (!value) return null;
        return { value: value, target: target, severity: "high" };
      });
    } catch (error) { /* ignore */ }

    try {
      var Implementation = window.DOMImplementation;
      if (Implementation && Implementation.prototype) {
        wrapMethod(Implementation.prototype, "createHTMLDocument", "document.implementation.createHTMLDocument", "html", function (target, args) {
          var value = safeString(args[0]);
          if (!hasCanary(value)) return null;
          return { value: value, target: null, severity: "medium" };
        });
      }
    } catch (error) { /* ignore */ }

    try {
      if (window.Document && Document.prototype && typeof Document.prototype.evaluate === "function") {
        wrapMethod(Document.prototype, "evaluate", "document.evaluate", "parse", function (target, args) {
          var value = safeString(args[0]);
          if (!hasCanary(value)) return null;
          return { value: value, target: null, severity: "medium" };
        });
      }
    } catch (error) { /* ignore */ }
  }

  function installJQuery() {
    var jq = window.jQuery || window.$;
    if (!jq || !jq.fn || jq.__domerHooked) return false;
    try { Object.defineProperty(jq, "__domerHooked", { value: true, configurable: true }); }
    catch (error) { jq.__domerHooked = true; }
    var methods = ["html", "append", "prepend", "before", "after", "replaceWith", "wrap", "wrapInner", "wrapAll", "appendTo", "prependTo", "insertBefore", "insertAfter", "replaceAll", "add", "has", "index"];
    methods.forEach(function (name) {
      var original = jq.fn[name];
      if (typeof original !== "function") return;
      jq.fn[name] = function () {
        var args = arguments;
        if (isActive() && !state.reporting && state.config.sinks.jquery) {
          try {
            var value = args[0];
            if (typeof value === "string" && value) {
              var self = this;
              recordSink("jQuery." + name, { value: value, target: self[0] || null, severity: "high" }, function (payload) {
                var copy = Array.prototype.slice.call(args);
                copy[0] = payload;
                return original.apply(self, copy);
              });
            }
          } catch (error) { /* ignore */ }
        }
        return original.apply(this, args);
      };
    });
    ["attr", "prop"].forEach(function (name) {
      var original = jq.fn[name];
      if (typeof original !== "function") return;
      jq.fn[name] = function (key, value) {
        var args = arguments;
        if (isActive() && !state.reporting && state.config.sinks.jquery && args.length > 1 && typeof value === "string" && value) {
          try {
            var prop = safeString(key);
            var lower = prop.toLowerCase();
            if (isDangerousAttribute(lower) || lower === "innerhtml" || lower === "outerhtml" || lower === "textcontent" || lower === "csstext") {
              var self = this;
              recordSink("jQuery." + name + "." + prop, { value: value, target: self[0] || null, attribute: lower, severity: "high" }, function (payload) {
                var copy = Array.prototype.slice.call(args);
                copy[1] = payload;
                return original.apply(self, copy);
              });
            }
          } catch (error) { /* ignore */ }
        }
        return original.apply(this, args);
      };
    });

    if (typeof jq.fn.init === "function") {
      var originalInit = jq.fn.init;
      jq.fn.init = function (selector) {
        if (isActive() && !state.reporting && state.config.sinks.jquery && typeof selector === "string" && selector) {
          try {
            var self = this;
            var args = arguments;
            recordSink("jQuery.init", { value: selector, target: self[0] || null, severity: "high" }, function (payload) {
              var copy = Array.prototype.slice.call(args);
              copy[0] = payload;
              return originalInit.apply(self, copy);
            });
          } catch (error) { /* ignore */ }
        }
        return originalInit.apply(this, arguments);
      };
      jq.fn.init.prototype = jq.fn;
    }

    if (typeof jq.parseHTML === "function") {
      var originalParseHTML = jq.parseHTML;
      jq.parseHTML = function (data) {
        if (isActive() && !state.reporting && state.config.sinks.jquery && typeof data === "string" && data) {
          try {
            var self = this;
            var args = arguments;
            recordSink("jQuery.parseHTML", { value: data, target: null, severity: "high" }, function (payload) {
              var copy = Array.prototype.slice.call(args);
              copy[0] = payload;
              return originalParseHTML.apply(self, copy);
            });
          } catch (error) { /* ignore */ }
        }
        return originalParseHTML.apply(this, arguments);
      };
    }

    if (typeof jq.globalEval === "function") {
      var originalGlobalEval = jq.globalEval;
      jq.globalEval = function (code) {
        if (isActive() && !state.reporting && state.config.sinks.jquery) {
          try {
            recordSink("jQuery.globalEval", { value: safeString(code), severity: "high" }, function (payload) {
              return originalGlobalEval.call(jq, payload);
            });
          } catch (error) { /* ignore */ }
        }
        return originalGlobalEval.apply(this, arguments);
      };
    }
    return true;
  }

  function startJQueryWatch() {
    installJQuery();
    state.jqueryInterval = setInterval(function () {
      if (installJQuery()) {
        clearInterval(state.jqueryInterval);
        state.jqueryInterval = null;
      }
    }, 300);
    state.jqueryTimeout = setTimeout(function () {
      if (state.jqueryInterval) clearInterval(state.jqueryInterval);
      state.jqueryInterval = null;
    }, 12000);
  }

  function installSinkHooks() {
    installHtmlSinks();
    installUrlSinks();
    installEvalSinks();
    installNetworkSinks();
    installStorageSinks();
    installHistorySinks();
    installExtraDomSinks();
    startJQueryWatch();
  }

  function highlightElement(node) {
    if (!node || node.nodeType !== 1 || !state.config.highlight) return;
    if (state.highlighted.has(node)) return;
    if (state.highlightNodes.length > 400) return;
    try {
      state.highlighted.add(node);
      state.highlightNodes.push({ node: node, outline: node.style.outline, offset: node.style.outlineOffset });
      node.style.outline = "2px solid #f472b6";
      node.style.outlineOffset = "1px";
    } catch (error) { /* ignore */ }
  }

  function clearHighlights() {
    for (var i = 0; i < state.highlightNodes.length; i += 1) {
      var item = state.highlightNodes[i];
      try {
        item.node.style.outline = item.outline;
        item.node.style.outlineOffset = item.offset;
      } catch (error) { /* ignore */ }
    }
    state.highlightNodes = [];
    state.highlighted = new WeakSet();
  }

  function scanDom() {
    if (state.destroyed) return [];
    var matches = [];
    var seen = Object.create(null);
    var hitNodes = new Set();
    var visited = 0;
    var maxNodes = 25000;
    var maxMatches = 400;

    function pushMatch(node, kind, value, extra) {
      if (matches.length >= maxMatches) return;
      var text = safeString(value);
      if (!text) return;
      var token = findToken(text);
      if (!token.hit) return;
      var elementNode = node && node.nodeType === 1 ? node : (node && node.parentElement) || null;
      var element = describeElement(elementNode);
      var attribute = extra && extra.attribute ? extra.attribute : "";
      var key = kind + "|" + attribute + "|" + (element && element.selector || "") + "|" + text.slice(0, 140);
      if (seen[key]) return;
      seen[key] = true;
      if (elementNode) hitNodes.add(elementNode);
      var previewValue = text.length > 1200 ? text.slice(0, 1200) + "…" : text;
      matches.push({
        id: "d" + now().toString(36) + "-" + matches.length + "-" + Math.random().toString(36).slice(2, 5),
        kind: "dom",
        type: kind === "attribute" ? "DOM attribute" : kind === "property" ? "DOM property" : kind === "comment" ? "DOM comment" : "DOM text",
        value: previewValue,
        size: text.length,
        preview: compress(text, 180),
        token: token,
        ts: now(),
        url: location.href,
        origin: location.origin,
        element: element,
        attribute: attribute,
        selector: element && element.selector || "",
        matchKind: kind,
        severity: "high",
        replayable: false
      });
    }

    function visit(node) {
      if (!node || visited >= maxNodes) return;
      visited += 1;
      if (node.nodeType === 1) {
        var attributes = node.attributes || [];
        for (var i = 0; i < attributes.length; i += 1) {
          var attribute = attributes[i];
          var name = attribute.name || "";
          var value = attribute.value || "";
          if (!value || name.indexOf("data-domer") === 0) continue;
          pushMatch(node, "attribute", value, { attribute: name });
        }
        if (node.tagName === "INPUT" || node.tagName === "TEXTAREA" || node.tagName === "SELECT") {
          var propertyValue = "";
          try { propertyValue = node.value || ""; } catch (error) { propertyValue = ""; }
          if (propertyValue) {
            var attributeValue = "";
            try { attributeValue = node.getAttribute("value") || ""; } catch (error) { attributeValue = ""; }
            if (propertyValue !== attributeValue) pushMatch(node, "property", propertyValue, { attribute: "value" });
          }
        }
        if (node.shadowRoot) visit(node.shadowRoot);
        if (node.tagName === "TEMPLATE" && node.content) visit(node.content);
      } else if (node.nodeType === 3 || node.nodeType === 8) {
        var text = node.nodeValue || "";
        if (text) pushMatch(node.parentElement || node.parentNode, node.nodeType === 8 ? "comment" : "text", text, {});
      }
      var children = node.childNodes;
      if (children) {
        for (var j = 0; j < children.length; j += 1) visit(children[j]);
      }
    }

    try { visit(document.documentElement); } catch (error) { /* ignore */ }
    if (state.config.highlight) {
      clearHighlights();
      hitNodes.forEach(function (node) { highlightElement(node); });
    } else {
      clearHighlights();
    }
    return matches;
  }

  function sendDomScan(matches) {
    send({
      cm: 1,
      type: "domScan",
      ...frameMessage(),
      matches: matches || [],
      tokens: currentTokens(),
      highlight: !!state.config.highlight,
      ts: now()
    });
  }

  function runScan() {
    if (state.destroyed || !isActive()) return [];
    if (state.config.sinks && state.config.sinks.dom === false) {
      sendDomScan([]);
      return [];
    }
    var matches = scanDom();
    state.scanCount += 1;
    state.lastScanAt = now();
    sendDomScan(matches);
    return matches;
  }

  function scheduleScan(delay) {
    if (state.destroyed || !state.config.autoScan) return;
    if (state.scanTimer) clearTimeout(state.scanTimer);
    state.scanTimer = setTimeout(function () {
      state.scanTimer = null;
      if (state.destroyed || !state.config.autoScan) return;
      runScan();
    }, Math.max(60, Number(delay) || 260));
  }

  function tokensInUrl() {
    var href = "";
    try { href = location.href; } catch (error) { return false; }
    var tokens = currentTokens();
    for (var i = 0; i < tokens.length; i += 1) {
      if (href.indexOf(tokens[i]) >= 0) return true;
    }
    return false;
  }

  function scheduleInitialScans() {
    if (!state.config.autoScan || !tokensInUrl()) return;
    [120, 550, 1400, 3000, 5500].forEach(function (delay) {
      setTimeout(function () {
        if (!state.destroyed && state.config.autoScan) runScan();
      }, delay);
    });
  }

  function startObserver() {
    if (!window.MutationObserver || state.observer) return;
    try {
      state.observer = new MutationObserver(function () {
        if (state.destroyed || !state.config.autoScan || state.reporting) return;
        if (state.mutationTimer) return;
        state.mutationTimer = setTimeout(function () {
          state.mutationTimer = null;
          if (state.destroyed || !state.config.autoScan) return;
          if (state.scanCount < 40) runScan();
        }, 700);
      });
      state.observer.observe(document.documentElement || document, {
        childList: true,
        subtree: true,
        characterData: true
      });
    } catch (error) { /* ignore */ }
  }

  function fillField(field, value) {
    if (!field) return false;
    try {
      if (field.isContentEditable) {
        field.textContent = value;
      } else {
        var proto = null;
        try {
          if (window.HTMLTextAreaElement && field instanceof HTMLTextAreaElement) proto = HTMLTextAreaElement.prototype;
          else if (window.HTMLSelectElement && field instanceof HTMLSelectElement) proto = HTMLSelectElement.prototype;
          else if (window.HTMLInputElement && field instanceof HTMLInputElement) proto = HTMLInputElement.prototype;
        } catch (error) { proto = null; }
        var descriptor = proto ? Object.getOwnPropertyDescriptor(proto, "value") : null;
        if (descriptor && typeof descriptor.set === "function") descriptor.set.call(field, value);
        else field.value = value;
      }
      field.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
      field.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
      field.dispatchEvent(new Event("blur", { bubbles: true }));
      return true;
    } catch (error) {
      return false;
    }
  }

  function inject(payload, mode, options) {
    options = options || {};
    var value = safeString(payload);
    if (!value) return { ok: false, error: "Payload is empty" };
    var modeName = mode || "query";

    if (modeName === "query") {
      var queryUrl = new URL(location.href);
      var queryKeys = [];
      queryUrl.searchParams.forEach(function (entryValue, key) { queryKeys.push(key); });
      if (options.all && queryKeys.length) {
        queryKeys.forEach(function (key) { queryUrl.searchParams.set(key, value); });
      } else {
        queryUrl.searchParams.set(options.param || "q", value);
      }
      var queryTarget = queryUrl.toString();
      setTimeout(function () {
        state.reporting = true;
        try { location.href = queryTarget; } catch (error) { /* ignore */ }
      }, 50);
      return { ok: true, mode: modeName, url: queryTarget, selector: "", submitted: false };
    }

    if (modeName === "hash") {
      var hashUrl = new URL(location.href);
      hashUrl.hash = value.replace(/^#/, "");
      var hashTarget = hashUrl.toString();
      setTimeout(function () {
        state.reporting = true;
        try { location.hash = value.replace(/^#/, ""); } catch (error) { /* ignore */ }
        if (typeof queueMicrotask === "function") queueMicrotask(function () { state.reporting = false; });
        else setTimeout(function () { state.reporting = false; }, 0);
      }, 30);
      return { ok: true, mode: modeName, url: hashTarget, selector: "", submitted: false };
    }

    if (modeName === "form" || modeName === "form-submit") {
      var field = null;
      if (options.selector) {
        try { field = document.querySelector(options.selector); } catch (error) { field = null; }
      }
      if (!field) {
        try {
          field = document.querySelector("input:not([type=hidden]):not([type=submit]):not([type=button]), textarea, select, [contenteditable=true]");
        } catch (error) { field = null; }
      }
      if (!field) return { ok: false, error: "No form field found" };
      var filled = fillField(field, value);
      if (!filled) return { ok: false, error: "Could not fill the form field" };
      var submitted = false;
      if (modeName === "form-submit" || options.submit) {
        var form = field.form || null;
        if (!form) {
          try { form = field.closest ? field.closest("form") : null; } catch (error) { form = null; }
        }
        if (!form) {
          try { form = document.querySelector("form"); } catch (error) { form = null; }
        }
        if (form) {
          submitted = true;
          setTimeout(function () {
            try {
              if (typeof form.requestSubmit === "function") form.requestSubmit();
              else form.submit();
            } catch (error) { /* ignore */ }
          }, 80);
        }
      }
      scheduleScan(380);
      return { ok: true, mode: modeName, selector: cssPath(field), submitted: submitted };
    }

    if (modeName === "element") {
      var node = null;
      if (options.selector) {
        try { node = document.querySelector(options.selector); } catch (error) { node = null; }
      }
      if (!node) return { ok: false, error: "Element not found for selector" };
      var elementMode = options.elementMode || "innerHTML";
      if (elementMode === "innerHTML") node.innerHTML = value;
      else if (elementMode === "outerHTML") node.outerHTML = value;
      else if (elementMode === "insertAdjacentHTML") node.insertAdjacentHTML(options.position || "beforeend", value);
      else if (elementMode === "append") node.insertAdjacentHTML("beforeend", value);
      else if (elementMode === "text") node.textContent = value;
      else if (elementMode === "attribute") node.setAttribute(options.attribute || "data-domer", value);
      else return { ok: false, error: "Unknown element mode" };
      scheduleScan(420);
      return { ok: true, mode: modeName, selector: cssPath(node), submitted: false };
    }

    if (modeName === "storage") {
      var storage = options.storage === "session" ? sessionStorage : localStorage;
      var key = options.key || "domer";
      storage.setItem(key, value);
      try {
        window.dispatchEvent(new StorageEvent("storage", {
          key: key,
          newValue: value,
          oldValue: null,
          storageArea: storage,
          url: location.href
        }));
      } catch (error) { /* ignore */ }
      scheduleScan(320);
      return { ok: true, mode: modeName, key: key, selector: "", submitted: false };
    }

    if (modeName === "cookie") {
      var cookieKey = options.key || "domer";
      document.cookie = cookieKey + "=" + encodeURIComponent(value) + "; path=/; SameSite=Lax";
      scheduleScan(320);
      return { ok: true, mode: modeName, key: cookieKey, selector: "", submitted: false };
    }

    return { ok: false, error: "Unknown injection mode" };
  }

  function storageKeys(storage) {
    var keys = [];
    try {
      for (var i = 0; i < storage.length; i += 1) {
        var key = storage.key(i);
        if (key) keys.push(key);
      }
    } catch (error) { /* ignore */ }
    return keys;
  }

  function seedStorage(storage, value, kind) {
    var keys = storageKeys(storage);
    var count = 0;
    keys.forEach(function (key) {
      try {
        storage.setItem(key, sourceToken(value, kind, key));
        count += 1;
      } catch (error) { /* ignore individual write failures */ }
    });
    if (keys.indexOf("domer") === -1) {
      try {
        storage.setItem("domer", sourceToken(value, kind, "domer"));
        count += 1;
      } catch (error) { /* ignore */ }
    }
    return count;
  }

  function seedCookies(value) {
    var names = [];
    var seen = Object.create(null);
    try {
      String(document.cookie || "").split(";").forEach(function (part) {
        var index = part.indexOf("=");
        if (index <= 0) return;
        var name = part.slice(0, index).trim();
        if (!name || seen[name]) return;
        seen[name] = true;
        names.push(name);
      });
    } catch (error) { /* ignore */ }
    var count = 0;
    names.forEach(function (name) {
      try {
        document.cookie = name + "=" + encodeURIComponent(sourceToken(value, "cookie", name)) + "; path=/; SameSite=Lax";
        count += 1;
      } catch (error) { /* ignore */ }
    });
    if (!seen.domer) {
      try {
        document.cookie = "domer=" + encodeURIComponent(sourceToken(value, "cookie", "domer")) + "; path=/; SameSite=Lax";
        count += 1;
      } catch (error) { /* ignore */ }
    }
    return count;
  }

  function autoSeedSources(options) {
    var value = safeString(options && options.payload || "");
    if (!value) return { ok: false, error: "Payload is empty" };
    var previousReporting = state.reporting;
    var seeded = { local: 0, session: 0, cookies: 0, windowName: false };
    state.reporting = true;
    try {
      try { window.name = sourceToken(value, "window", "name"); seeded.windowName = true; } catch (error) { /* ignore */ }
      try { seeded.local = seedStorage(localStorage, value, "local"); } catch (error) { /* ignore */ }
      try { seeded.session = seedStorage(sessionStorage, value, "session"); } catch (error) { /* ignore */ }
      try { seeded.cookies = seedCookies(value); } catch (error) { /* ignore */ }
    } finally {
      state.reporting = previousReporting;
    }
    var target = safeString(options && options.url || "");
    try {
      var allUrl = new URL(target || location.href);
      if (allUrl.protocol !== "http:" && allUrl.protocol !== "https:") {
        target = "";
      } else {
        var allKeys = [];
        allUrl.searchParams.forEach(function (entryValue, key) { allKeys.push(key); });
        if (!allKeys.length) {
          var param = (options && options.param) || "q";
          allUrl.searchParams.set(param, sourceToken(value, "query", param));
        } else {
          allKeys.forEach(function (key) { allUrl.searchParams.set(key, sourceToken(value, "query", key)); });
        }
        allUrl.hash = sourceToken(value, "hash", "hash");
        target = allUrl.toString();
      }
    } catch (error) { target = ""; }
    if (target) {
      setTimeout(function () {
        var restoreReporting = setTimeout(function () {
          state.reporting = previousReporting;
        }, 1500);
        state.reporting = true;
        try {
          location.href = target;
        } catch (error) {
          clearTimeout(restoreReporting);
          state.reporting = previousReporting;
        }
      }, 50);
    }
    scheduleScan(280);
    return { ok: true, mode: "auto-sources", url: target, navigating: !!target, seeded: seeded };
  }

  function replaySink(id, payload) {
    var replay = state.sinkCalls.get(id);
    if (typeof replay !== "function") return { ok: false, error: "This sink is no longer replayable" };
    try {
      replay(payload);
      return { ok: true };
    } catch (error) {
      return { ok: false, error: safeString(error && error.message || error) };
    }
  }

  function findByPath(path) {
    if (!Array.isArray(path) || !path.length) return null;
    var root = document;
    var node = null;
    for (var i = 0; i < path.length; i += 1) {
      var step = path[i];
      if (!step || !step.selector) return null;
      if (i > 0 && step.shadow) {
        if (!node || !node.shadowRoot) return null;
        root = node.shadowRoot;
      }
      try { node = root.querySelector(step.selector); } catch (error) { return null; }
      if (!node) return null;
    }
    return node;
  }

  function revealElement(selector, path) {
    var node = findByPath(path);
    if (!node) {
      try { node = document.querySelector(selector); } catch (error) { node = null; }
    }
    if (!node) return { ok: false, error: "Element not found" };
    try { node.scrollIntoView({ block: "center", behavior: "smooth" }); }
    catch (error) { try { node.scrollIntoView(); } catch (inner) { /* ignore */ } }
    try {
      var originalOutline = node.style.outline;
      var originalOffset = node.style.outlineOffset;
      node.style.outline = "3px solid #4fd1c5";
      node.style.outlineOffset = "2px";
      setTimeout(function () {
        try {
          node.style.outline = originalOutline;
          node.style.outlineOffset = originalOffset;
        } catch (error) { /* ignore */ }
      }, 2200);
    } catch (error) { /* ignore */ }
    return { ok: true, selector: cssPath(node) };
  }

  function applyConfig(patch) {
    if (!patch) return;
    var next = Object.assign({}, state.config, patch);
    next.sources = Object.assign({}, state.config.sources, patch.sources || {});
    next.sinks = Object.assign({}, state.config.sinks, patch.sinks || {});
    if (!next.canary) next.canary = defaultCanary;
    if (!next.payload) next.payload = next.canary;
    state.config = next;
    state.lastTokens = currentTokens();
    if (!state.config.highlight) clearHighlights();
    if (state.ready && state.config.autoScan && tokensInUrl()) scheduleScan(260);
  }

  function currentState() {
    return {
      ready: state.ready,
      url: location.href,
      title: document.title || "",
      frame: frameInfo(),
      scanCount: state.scanCount,
      lastScanAt: state.lastScanAt,
      probes: { queued: state.probeQueue.length, seen: state.probeSeen.size, running: state.probing },
      config: {
        enabled: state.config.enabled !== false,
        canary: state.config.canary,
        payload: state.config.payload,
        autoScan: !!state.config.autoScan,
        exploitCheck: !!state.config.exploitCheck,
        highlight: !!state.config.highlight
      }
    };
  }

  function sendReady() {
    send({
      cm: 1,
      type: "ready",
      version: VERSION,
      ...frameMessage(),
      readyState: document.readyState,
      config: {
        enabled: state.config.enabled !== false,
        canary: state.config.canary,
        payload: state.config.payload,
        autoScan: !!state.config.autoScan,
        exploitCheck: !!state.config.exploitCheck,
        highlight: !!state.config.highlight,
        sources: state.config.sources,
        sinks: state.config.sinks
      }
    });
  }

  function reply(requestId, action, result) {
    var payload = result && typeof result === "object" ? result : {};
    send({
      cm: 1,
      type: "commandResult",
      requestId: requestId || null,
      action: action,
      ok: payload.ok !== false,
      result: payload
    });
  }

  function onPortMessage(event) {
    var data = event.data;
    if (!data || data.cm !== 2) return;
    var action = data.action;
    var payload = data.payload || {};
    var requestId = data.requestId || null;
    try {
      if (action === "ping") {
        reply(requestId, action, { ok: true, ready: state.ready, url: location.href, title: document.title });
        return;
      }
      if (action === "getState") {
        reply(requestId, action, { ok: true, state: currentState() });
        return;
      }
      if (action === "setConfig") {
        applyConfig(payload.config || payload);
        reply(requestId, action, { ok: true });
        return;
      }
      if (action === "setPaused") {
        state.config.enabled = !payload.paused;
        if (payload.paused) clearHighlights();
        reply(requestId, action, { ok: true, paused: !!payload.paused });
        return;
      }
      if (action === "scan") {
        var matches = runScan();
        reply(requestId, action, { ok: true, count: matches.length });
        return;
      }
      if (action === "highlight") {
        if (payload.selector) {
          var target = null;
          try { target = document.querySelector(payload.selector); } catch (error) { target = null; }
          if (!target) { reply(requestId, action, { ok: false, error: "Element not found" }); return; }
          highlightElement(target);
        }
        reply(requestId, action, { ok: true });
        return;
      }
      if (action === "clearHighlights") {
        clearHighlights();
        reply(requestId, action, { ok: true });
        return;
      }
      if (action === "reveal") {
        reply(requestId, action, revealElement(payload.selector || "", payload.path || null));
        return;
      }
      if (action === "inject") {
        reply(requestId, action, inject(payload.payload || state.config.payload, payload.mode, payload.options || {}));
        return;
      }
      if (action === "autoSeed") {
        reply(requestId, action, autoSeedSources(payload));
        return;
      }
      if (action === "replaySink") {
        reply(requestId, action, replaySink(payload.id, payload.payload || state.config.payload));
        return;
      }
      reply(requestId, action, { ok: false, error: "Unknown command: " + safeString(action) });
    } catch (error) {
      reply(requestId, action, { ok: false, error: safeString(error && error.message || error) });
    }
  }

  function onConfigMessage(event) {
    if (event.source !== window) return;
    var data = event.data;
    if (!data || data[CONFIG_KEY] !== state.nonce) return;
    var port = event.ports && event.ports[0];
    if (!port) return;
    if (state.port) {
      try { port.close(); } catch (error) { /* ignore */ }
      return;
    }
    state.port = port;
    state.port.onmessage = onPortMessage;
    try { state.port.start(); } catch (error) { /* ignore */ }
    if (state.helloInterval) clearInterval(state.helloInterval);
    if (state.helloTimeout) clearTimeout(state.helloTimeout);
    state.helloInterval = null;
    state.helloTimeout = null;
    state.ready = true;
    if (data.config) applyConfig(data.config);
    sendReady();
    flushQueue();
    if (state.config.autoScan) scheduleInitialScans();
  }

  function startHandshake() {
    var attempts = 0;
    function hello() {
      if (state.destroyed || state.port) return;
      attempts += 1;
      try {
        window.postMessage({
          __domer_hello__: state.nonce,
          version: VERSION,
          url: location.href
        }, "*");
      } catch (error) { /* ignore */ }
      if (attempts >= 150 && state.helloInterval) {
        clearInterval(state.helloInterval);
        state.helloInterval = null;
      }
    }
    window.addEventListener("message", onConfigMessage, false);
    hello();
    state.helloInterval = setInterval(hello, 100);
    state.helloTimeout = setTimeout(function () {
      if (state.helloInterval) clearInterval(state.helloInterval);
      state.helloInterval = null;
    }, 15000);
  }

  installSourceHooks();
  installSinkHooks();
  startObserver();
  startHandshake();

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", function () {
      if (!state.destroyed && state.config.autoScan) scheduleScan(140);
    }, { once: true });
  }
  window.addEventListener("load", function () {
    if (!state.destroyed && state.config.autoScan) scheduleScan(260);
  }, { once: true });
  setTimeout(function () {
    if (!state.destroyed && state.config.autoScan && tokensInUrl()) scheduleScan(320);
  }, 200);
})();
