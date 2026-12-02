import { $, el, clear, shortUrl } from "../core/utils/dom.js";
import { state, selectedRecord } from "../core/state.js";
import { openInfoModal } from "./modals.js";

function renderValue(record) {
  var view = $("#value-view");
  if (!view) return;
  clear(view);
  if (!record) {
    view.textContent = "Select an event to inspect its value.";
    return;
  }
  var value = String(record.value == null ? "" : record.value);
  if (!value) {
    view.textContent = "(empty value)";
    return;
  }
  var token = record.token;
  var index = token && token.hit ? Number(token.index) : -1;
  var needle = token && token.token ? String(token.token) : state.settings.canary;
  if (index >= 0 && needle && value.slice(index, index + needle.length) === needle) {
    view.appendChild(document.createTextNode(value.slice(0, index)));
    view.appendChild(el("mark", { className: "token-hit", title: "Canary token", textContent: needle }));
    view.appendChild(document.createTextNode(value.slice(index + needle.length)));
  } else {
    view.textContent = value;
  }
}

var handlers = {};

function isCanaryEvent(record) {
  return !!(record && record.token && record.token.hit);
}

function canaryToken(record) {
  if (record && record.token && record.token.token) return String(record.token.token);
  return state.settings && state.settings.canary ? String(state.settings.canary) : "";
}

function eventValue(record) {
  var value = record ? record.value : "";
  var text = String(value == null ? "" : value).replace(/\s+/g, " ").trim();
  return text || "(empty value)";
}

function decodeText(value) {
  try { return decodeURIComponent(value); }
  catch (error) { return value; }
}

function valuePieces(value) {
  var text = String(value == null ? "" : value).trim();
  if (!text) return [];
  var pieces = [];
  function add(piece) {
    piece = String(piece || "").trim();
    if (piece.length < 4 || piece.length > 240) return;
    if (pieces.indexOf(piece) === -1) pieces.push(piece);
  }
  var decoded = decodeText(text);
  add(text);
  add(decoded);
  [text, decoded].forEach(function (candidate) {
    candidate.split(/[?&=#;,\s"'<>()[\]{}|\\]+/).forEach(add);
  });
  return pieces.slice(0, 24);
}

var valuePieceCache = new WeakMap();

function cachedValuePieces(record) {
  if (!record || !record.value) return [];
  var cached = valuePieceCache.get(record);
  if (cached) return cached;
  var pieces = valuePieces(record.value);
  valuePieceCache.set(record, pieces);
  return pieces;
}

function valueMatchScore(source, sinkValue) {
  var text = String(sinkValue == null ? "" : sinkValue);
  var decoded = decodeText(text);
  var score = 0;
  cachedValuePieces(source).forEach(function (piece) {
    if ((text.indexOf(piece) !== -1 || decoded.indexOf(piece) !== -1) && piece.length > score) score = piece.length;
  });
  return score;
}

function pickByValue(record, candidates, preferAfter) {
  var best = 0;
  var matches = [];
  candidates.forEach(function (item) {
    var score = valueMatchScore(item, record.value);
    if (!score) return;
    if (score > best) {
      best = score;
      matches = [item];
    } else if (score === best) {
      matches.push(item);
    }
  });
  if (!matches.length) return null;
  matches.sort(function (a, b) {
    var rank = frameRank(record, a) - frameRank(record, b);
    if (rank) return rank;
    return preferAfter ? Number(a.ts || 0) - Number(b.ts || 0) : Number(b.ts || 0) - Number(a.ts || 0);
  });
  return matches[0];
}

function matchingEvents(record, kind) {
  if (!record || !isCanaryEvent(record)) return [];
  var token = canaryToken(record);
  return state.records.filter(function (item) {
    if (!item || item.kind !== kind || !isCanaryEvent(item)) return false;
    if (item === record) return true;
    var other = canaryToken(item);
    return !token || !other || token === other;
  });
}

function frameRank(record, item) {
  return String(record.frameId) === String(item.frameId) ? 0 : 1;
}

function tokenOf(record) {
  return record && record.token && record.token.hit && record.token.token ? String(record.token.token) : "";
}

function uniqueTokenOf(record) {
  var token = tokenOf(record);
  var base = state.settings && state.settings.canary ? String(state.settings.canary) : "";
  if (!token || token === base) return "";
  return /[-_][a-z0-9]{6}$/i.test(token) ? token : "";
}

function pickClosest(record, candidates, preferAfter) {
  candidates.sort(function (a, b) {
    var rank = frameRank(record, a) - frameRank(record, b);
    if (rank) return rank;
    return preferAfter ? Number(a.ts || 0) - Number(b.ts || 0) : Number(b.ts || 0) - Number(a.ts || 0);
  });
  return candidates[0] || null;
}

function closestSource(record) {
  if (!record) return null;
  if (record.kind === "source") return record;
  var candidates = state.records.filter(function (item) {
    return item && item.kind === "source" && item.id !== record.id && Number(item.ts || 0) <= Number(record.ts || 0);
  });
  var targetToken = uniqueTokenOf(record);
  var exact = targetToken
    ? candidates.filter(function (item) { return uniqueTokenOf(item) === targetToken; })
    : [];
  if (exact.length) return pickClosest(record, exact, false);
  var byValue = pickByValue(record, candidates, false);
  if (byValue) return byValue;
  var sources = matchingEvents(record, "source");
  if (!sources.length) return null;
  var before = sources.filter(function (item) { return Number(item.ts || 0) <= Number(record.ts || 0); });
  before.sort(function (a, b) {
    var rank = frameRank(record, a) - frameRank(record, b);
    return rank || Number(b.ts || 0) - Number(a.ts || 0);
  });
  return before[0] || null;
}

function closestSink(record) {
  if (!record) return null;
  if (record.kind === "sink") return record;
  var candidates = state.records.filter(function (item) {
    return item && item.kind === "sink" && item.id !== record.id && Number(item.ts || 0) >= Number(record.ts || 0);
  });
  var targetToken = uniqueTokenOf(record);
  var exact = targetToken
    ? candidates.filter(function (item) { return uniqueTokenOf(item) === targetToken; })
    : [];
  if (exact.length) return pickClosest(record, exact, true);
  var byValue = pickByValue(record, candidates, true);
  if (byValue) return byValue;
  var sinks = matchingEvents(record, "sink");
  if (!sinks.length) return null;
  var after = sinks.filter(function (item) { return Number(item.ts || 0) >= Number(record.ts || 0); });
  after.sort(function (a, b) {
    var rank = frameRank(record, a) - frameRank(record, b);
    return rank || Number(a.ts || 0) - Number(b.ts || 0);
  });
  return after[0] || null;
}

function traceNode(kind, record, emptyText) {
  var confirmed = kind === "sink" && !!(record && record.exploit && record.exploit.confirmed);
  var node = el("div", { className: "trace-node " + kind + (confirmed ? " confirmed" : "") }, [
    el("div", { className: "trace-node-head" }, [
      el("span", { className: "trace-badge", textContent: kind === "source" ? "SOURCE" : "SINK" }),
      el("strong", { textContent: record ? (record.type || kind) : "No match" }),
      confirmed ? el("span", { className: "trace-confirmed", textContent: "XSS CONFIRMED" }) : null
    ])
  ]);
  if (!record) {
    node.appendChild(el("div", { className: "trace-empty", textContent: emptyText }));
    return node;
  }
  node.appendChild(el("div", { className: "trace-value", textContent: eventValue(record) }));
  var url = String(record.frameUrl || record.url || "");
  if (url) node.appendChild(el("div", { className: "trace-meta", textContent: shortUrl(url, 96), title: url }));
  return node;
}

export function openTrace(record) {
  var selected = record || selectedRecord();
  if (!selected) return;
  var source = selected.kind === "source" ? selected : closestSource(selected);
  var sink = selected.kind === "sink" ? selected : closestSink(selected);
  var body = el("div", { className: "modal-body trace-modal" });
  body.appendChild(el("div", { className: "trace-flow" }, [
    traceNode("source", source, "No source value matched this sink."),
    traceNode("sink", sink, "No sink value matched this source.")
  ]));
  openInfoModal("Source and sink values", body);
}

export function renderDetails() {
  var record = selectedRecord();
  var kind = record ? (record.kind || "sink") : "sink";
  var kindEl = $("#event-kind");
  if (kindEl) {
    kindEl.textContent = record ? kind.toUpperCase() : "—";
    kindEl.className = "direction-pill" + (record ? " " + kind : "");
  }
  var title = $("#event-title");
  if (title) title.textContent = record ? (record.type || (kind === "source" ? "Source read" : "Sink call")) : "Select an event";
  var subtitle = $("#event-subtitle");
  if (subtitle) {
    var url = record ? String(record.frameUrl || record.url || "") : "";
    subtitle.textContent = record ? shortUrl(url, 120) : "Inspect a sink or source from the left";
    subtitle.title = record ? url : "";
  }
  var detailsBtn = $("#details-btn");
  if (detailsBtn) detailsBtn.disabled = !record;
  var payloadBtn = $("#payload-btn");
  if (payloadBtn) {
    payloadBtn.disabled = !state.connected && !state.demo;
    payloadBtn.classList.remove("active");
    payloadBtn.removeAttribute("aria-pressed");
    payloadBtn.title = "Inject a unique canary into URL query, hash, storage, cookies and window.name";
  }
  renderValue(record);

  var status = $("#value-status");
  if (status) {
    if (!record) status.textContent = "";
    else if (record.exploit && record.exploit.confirmed) status.textContent = "XSS CONFIRMED — the probe payload executed at this sink";
    else if (record.exploit && record.exploit.status === "pending") status.textContent = "Canary reached this sink · testing whether the payload executes…";
    else if (record.exploit && record.exploit.status === "manual") status.textContent = "Canary reached this sink · " + (record.exploit.reason || "execution needs a user action or a later parse");
    else if (record.exploit && record.exploit.status === "not-confirmed") status.textContent = "Canary reached this sink but the executable probe did not run (escaped, sanitized, detached, or CSP-blocked)";
    else if (record.exploit && record.exploit.status === "not-executable") status.textContent = "";
    else if (record.exploit && record.exploit.status === "disabled") status.textContent = "Canary reached this sink, but exploit verification is turned off in Settings";
    else if (record.token && record.token.hit) {
      if (record.kind === "source") status.textContent = "";
      else status.textContent = "Canary reached this sink" + (record.token.encoded ? " (URL-encoded)" : record.token.caseInsensitive ? " (case-insensitive)" : "");
    }
    else status.textContent = "Captured value";
  }
}

export function initDetails(options) {
  handlers = options || {};
  var payloadBtn = $("#payload-btn");
  if (payloadBtn) payloadBtn.addEventListener("click", function () {
    if (handlers.injectAll) handlers.injectAll();
  });
  var detailsBtn = $("#details-btn");
  if (detailsBtn) detailsBtn.addEventListener("click", function () { openTrace(selectedRecord()); });
}
