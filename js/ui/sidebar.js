import { $, el, clear, debounce } from "../core/utils/dom.js";
import { bus, EVENTS } from "../core/events.js";
import {
  state, visibleRecords, setTab, selectRecord, countByKind
} from "../core/state.js";
import { frameLabel } from "../core/utils/frames.js";

function emitFilters() {
  bus.emit(EVENTS.FILTERS);
}

function syncControls() {
  var search = $("#search-input");
  var regex = $("#regex-toggle");
  var view = $("#view-filter");
  if (search) search.value = state.query;
  if (regex) regex.setAttribute("aria-pressed", state.regex ? "true" : "false");
  if (view) view.value = state.onlyHits ? "hits" : "all";
}

function readFilters() {
  var search = $("#search-input");
  var regex = $("#regex-toggle");
  var view = $("#view-filter");
  var frame = $("#frame-filter");
  state.query = search ? search.value.trim() : "";
  state.regex = !!(regex && regex.getAttribute("aria-pressed") === "true");
  state.onlyHits = !!(view && view.value === "hits");
  state.frameFilter = frame ? frame.value : "";
}

var lastFrameOptionsSignature = "";

function updateFrameFilter() {
  var select = $("#frame-filter");
  if (!select) return;
  var current = state.frameFilter;
  var frames = state.frames.map(function (frame) {
    return [String(frame.frameId), frameLabel(frame)];
  });
  var signature = JSON.stringify(frames);
  var seen = new Set(frames.map(function (entry) { return entry[0]; }));

  if (signature !== lastFrameOptionsSignature) {
    lastFrameOptionsSignature = signature;
    var hadFocus = document.activeElement === select;
    clear(select);
    select.appendChild(el("option", { value: "", textContent: "All frames" }));
    var added = new Set();
    frames.forEach(function (entry) {
      if (added.has(entry[0])) return;
      added.add(entry[0]);
      select.appendChild(el("option", { value: entry[0], textContent: entry[1] }));
    });
    if (hadFocus) {
      try { select.focus({ preventScroll: true }); } catch (error) { select.focus(); }
    }
  }

  if (current && seen.has(String(current))) {
    select.value = String(current);
  } else {
    select.value = "";
    if (current) state.frameFilter = "";
  }
}

function emptyState() {
  var titles = {
    sinks: "No sink calls captured",
    sources: "No source reads captured"
  };
  var hints = {
    sinks: "Reload the page with Domer open. Calls such as innerHTML, eval, and setAttribute appear here.",
    sources: "Source reads such as location.hash, localStorage, and window.name appear here."
  };
  var filtered = state.query || state.onlyHits || state.frameFilter;
  return el("div", { className: "empty-state" }, [
    el("div", { className: "empty-glyph", textContent: filtered ? "⌕" : "◎" }),
    el("div", { textContent: filtered ? "No matching events" : (titles[state.tab] || "No events") }),
    el("p", { textContent: filtered ? "Adjust the search, frame, or canary-hit filter." : (hints[state.tab] || "") })
  ]);
}

function frameBadge(record) {
  if (Number(record.frameId) === 0) return null;
  var path = Array.isArray(record.framePath) && record.framePath.length ? record.framePath.join(".") : String(record.frameId);
  return el("span", { className: "frame-tag", title: record.frameUrl || "", textContent: "F" + path });
}

function sameId(a, b) {
  return a != null && b != null && String(a) === String(b);
}

function rowValue(record) {
  return record.preview || record.value || record.selector || record.url || "";
}

function rowMeta(record, index) {
  var framePath = Array.isArray(record.framePath) ? record.framePath.join(".") : "";
  return JSON.stringify([
    String(record.seq || index + 1),
    record.kind || "sink",
    record.type || "",
    record.frameId == null ? "" : String(record.frameId),
    framePath,
    record.frameUrl || "",
    !!(record.token && record.token.hit),
    !!(record.exploit && record.exploit.confirmed),
    record.seq ? "" : String(index + 1)
  ]);
}

function buildRow(record, index, value, meta) {
  var kind = record.kind || "sink";
  var row = el("div", {
    className: "event-item" + (sameId(record.id, state.selectedId) ? " selected" : "") + (record.token && record.token.hit ? " hit" : "") + (record.exploit && record.exploit.confirmed ? " exploited" : ""),
    role: "listitem",
    tabIndex: 0,
    dataset: { id: record.id, kind: kind },
    title: (record.exploit && record.exploit.confirmed ? "XSS confirmed · " : "") + (record.type || kind)
  }, [
    el("span", { className: "event-id", textContent: String(record.seq || index + 1).padStart(3, "0") }),
    el("span", { className: "event-kind" }, [
      el("span", { className: "kind-badge " + kind, textContent: record.type || kind })
    ]),
    el("div", { className: "event-value" }, [
      el("span", { className: "event-preview", textContent: value }),
      record.token && record.token.hit ? el("span", {
        className: "hit-dot" + (record.exploit && record.exploit.confirmed ? " confirmed" : ""),
        title: record.exploit && record.exploit.confirmed
          ? "XSS confirmed: the probe payload executed"
          : record.kind === "sink" ? "Canary reached this sink" : "Canary detected in this source"
      }) : null,
      frameBadge(record)
    ])
  ]);
  row.__dmrRecord = record;
  row.__dmrValue = value;
  row.__dmrMeta = meta;
  if (sameId(record.id, state.selectedId)) row.setAttribute("aria-current", "true");
  row.addEventListener("click", function () {
    try {
      row.focus({ preventScroll: true });
    } catch (error) {
      row.focus();
    }
    selectRecord(record.id);
  });
  row.addEventListener("keydown", function (event) {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      selectRecord(record.id);
    }
  });
  return row;
}

export function renderSelection() {
  var list = $("#event-list");
  if (!list) return;
  var rows = list.querySelectorAll(".event-item");
  for (var i = 0; i < rows.length; i += 1) {
    var selected = sameId(rows[i].dataset.id, state.selectedId);
    rows[i].classList.toggle("selected", selected);
    if (selected) rows[i].setAttribute("aria-current", "true");
    else rows[i].removeAttribute("aria-current");
  }
}

export function renderSidebar() {
  var counts = countByKind();
  var sinkCount = $("#sink-count");
  var sourceCount = $("#source-count");
  if (sinkCount) sinkCount.textContent = String(counts.sinks);
  if (sourceCount) sourceCount.textContent = String(counts.sources);

  var summary = $("#summary");
  var confirmed = state.records.filter(function (record) { return record.exploit && record.exploit.confirmed; }).length;
  if (summary) summary.textContent = counts.total + " event" + (counts.total === 1 ? "" : "s") +
    (counts.hits ? " · " + counts.hits + " hit" + (counts.hits === 1 ? "" : "s") : "") +
    (confirmed ? " · " + confirmed + " XSS" : "");
  var pausedHint = $("#paused-hint");
  if (pausedHint) pausedHint.classList.toggle("hidden", !state.paused);
  var column = $("#column-kind");
  if (column) column.textContent = state.tab === "sources" ? "Source" : "Sink";

  document.querySelectorAll(".sidebar-tab[data-tab]").forEach(function (button) {
    var active = button.dataset.tab === state.tab;
    button.classList.toggle("active", active);
    button.setAttribute("aria-selected", active ? "true" : "false");
  });

  updateFrameFilter();

  var list = $("#event-list");
  if (!list) return;
  var activeElement = document.activeElement;
  var keepFocus = !!(
    activeElement &&
    activeElement.classList &&
    activeElement.classList.contains("event-item") &&
    list.contains(activeElement)
  );
  var focusId = keepFocus ? String(activeElement.dataset.id) : "";
  var records = visibleRecords();
  if (!records.length) {
    clear(list);
    list.appendChild(emptyState());
    return;
  }
  if (list.querySelector(".empty-state")) clear(list);

  var existing = new Map();
  var oldRows = list.querySelectorAll(".event-item");
  for (var i = 0; i < oldRows.length; i += 1) {
    existing.set(String(oldRows[i].dataset.id), oldRows[i]);
  }

  var wanted = new Set();
  var desired = [];
  records.forEach(function (record, index) {
    var key = String(record.id);
    var value = rowValue(record);
    var meta = rowMeta(record, index);
    var row = existing.get(key);
    if (!row || row.__dmrRecord !== record || row.__dmrValue !== value || row.__dmrMeta !== meta) {
      var fresh = buildRow(record, index, value, meta);
      if (row) row.remove();
      row = fresh;
    }
    wanted.add(key);
    desired.push(row);
  });

  var cursor = list.firstElementChild;
  desired.forEach(function (row) {
    if (row === cursor) {
      cursor = cursor.nextElementSibling;
    } else {
      list.insertBefore(row, cursor);
    }
  });
  for (var j = 0; j < oldRows.length; j += 1) {
    if (!wanted.has(String(oldRows[j].dataset.id))) oldRows[j].remove();
  }
  renderSelection();

  if (!keepFocus) return;
  var focusRow = null;
  var nextRows = list.querySelectorAll(".event-item");
  for (var k = 0; k < nextRows.length; k += 1) {
    if (String(nextRows[k].dataset.id) === focusId) {
      focusRow = nextRows[k];
      break;
    }
  }
  if (!focusRow) focusRow = list.querySelector(".event-item.selected");
  if (focusRow) {
    try {
      focusRow.focus({ preventScroll: true });
    } catch (error) {
      focusRow.focus();
    }
  }
}

export function initSidebar() {
  syncControls();
  var search = $("#search-input");
  var debounced = debounce(function () { readFilters(); emitFilters(); }, 90);
  if (search) search.addEventListener("input", debounced);
  var regex = $("#regex-toggle");
  if (regex) {
    regex.addEventListener("click", function () {
      var active = regex.getAttribute("aria-pressed") === "true";
      regex.setAttribute("aria-pressed", active ? "false" : "true");
      readFilters();
      emitFilters();
    });
  }
  var view = $("#view-filter");
  if (view) view.addEventListener("change", function () { readFilters(); emitFilters(); });
  var frame = $("#frame-filter");
  if (frame) frame.addEventListener("change", function () { readFilters(); emitFilters(); });
  var reset = $("#reset-filters");
  if (reset) {
    reset.addEventListener("click", function () {
      state.query = "";
      state.regex = false;
      state.onlyHits = true;
      state.frameFilter = "";
      syncControls();
      emitFilters();
    });
  }
  document.querySelectorAll(".sidebar-tab[data-tab]").forEach(function (button) {
    button.addEventListener("click", function () { setTab(button.dataset.tab); });
  });
}
