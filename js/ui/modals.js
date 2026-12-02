import { $, el, clear } from "../core/utils/dom.js";
import { state } from "../core/state.js";

var handlers = {};

function randomCanary() {
  try {
    var bytes = new Uint8Array(6);
    crypto.getRandomValues(bytes);
    return "dmr" + Array.from(bytes, function (value) { return value.toString(16).padStart(2, "0"); }).join("");
  } catch (error) {
    return "dmr" + Math.random().toString(36).slice(2, 12);
  }
}

export function closeModal() {
  var root = $("#modal-root");
  if (root) clear(root);
}

function openModal(node) {
  var root = $("#modal-root");
  if (!root) return;
  clear(root);
  var backdrop = el("div", { className: "modal-backdrop" }, [node]);
  backdrop.addEventListener("click", function (event) { if (event.target === backdrop) closeModal(); });
  root.appendChild(backdrop);
}

export function openInfoModal(title, body) {
  var shell = modalShell(title, body, null);
  shell.classList.add("modal-wide");
  openModal(shell);
}

function modalShell(title, body, footer) {
  var close = el("button", { className: "icon-btn", type: "button", title: "Close", "aria-label": "Close" }, ["×"]);
  close.addEventListener("click", closeModal);
  var header = el("div", { className: "modal-header" }, [el("h2", { textContent: title }), close]);
  return el("div", { className: "modal", role: "dialog", "aria-modal": "true" }, [header, body, footer]);
}

function checkRow(id, label, checked) {
  var input = el("input", { type: "checkbox", id: id, checked: !!checked });
  return el("label", { className: "settings-check", for: id }, [input, document.createTextNode(label)]);
}

function fieldRow(labelText, control, hint) {
  return el("div", { className: "settings-row" }, [
    el("label", { textContent: labelText }),
    control,
    hint ? el("div", { className: "settings-hint", textContent: hint }) : null
  ]);
}

function buildSettingsBody() {
  var body = el("div", { className: "modal-body" });
  var grid = el("div", { className: "settings-grid" });
  var canaryInput = el("input", { className: "input settings-input", id: "settings-canary", type: "text", value: state.settings.canary, spellcheck: "false" });
  var regen = el("button", { className: "text-btn", type: "button", textContent: "Regenerate" });
  regen.addEventListener("click", function () { canaryInput.value = randomCanary(); });
  var canaryRow = el("div", { className: "settings-row" }, [
    el("label", { textContent: "Canary token" }),
    el("div", { style: { display: "flex", gap: "7px", alignItems: "center" } }, [canaryInput, regen]),
    el("div", { className: "settings-hint", textContent: "Domer searches captured source values and sink calls for this token. Use a unique value per test." })
  ]);
  grid.appendChild(canaryRow);

  var exploitCheck = el("input", { type: "checkbox", id: "settings-exploit", checked: state.settings.exploitCheck !== false });
  var exploitRow = el("label", { className: "settings-check", for: "settings-exploit" }, [exploitCheck, document.createTextNode("Confirm XSS by replaying a harmless execution probe when the canary reaches an executable sink")]);
  grid.appendChild(exploitRow);
  var highlight = el("input", { type: "checkbox", id: "settings-highlight", checked: !!state.settings.highlight });
  var highlightRow = el("label", { className: "settings-check", for: "settings-highlight" }, [highlight, document.createTextNode("Highlight canary matches in the page")]);
  grid.appendChild(highlightRow);

  var maxRecords = el("input", { className: "input settings-input", id: "settings-max", type: "number", value: String(state.settings.maxRecords || 1500), attrs: { min: "200", max: "2000", step: "100" } });
  grid.appendChild(fieldRow("Maximum stored events", maxRecords, "Older events are discarded when the limit is reached. Chrome keeps at most 2,000 events per tab."));

  var sourceGroup = el("div", { className: "settings-group" }, [
    el("div", { className: "settings-group-title", textContent: "DOM sources" }),
    el("div", { className: "settings-checks" }, [
      checkRow("settings-source-location", "Location URL / URLSearchParams", state.settings.sources.location),
      checkRow("settings-source-document", "document properties", state.settings.sources.document),
      checkRow("settings-source-storage", "local / session storage", state.settings.sources.storage),
      checkRow("settings-source-cookie", "document.cookie", state.settings.sources.cookie),
      checkRow("settings-source-window", "window.name", state.settings.sources.windowName)
    ])
  ]);
  grid.appendChild(sourceGroup);

  var sinkGroup = el("div", { className: "settings-group" }, [
    el("div", { className: "settings-group-title", textContent: "DOM sinks" }),
    el("div", { className: "settings-checks" }, [
      checkRow("settings-sink-html", "innerHTML / outerHTML", state.settings.sinks.html),
      checkRow("settings-sink-write", "document.write", state.settings.sinks.write),
      checkRow("settings-sink-eval", "eval / Function", state.settings.sinks.eval),
      checkRow("settings-sink-script", "script URL / iframe", state.settings.sinks.script),
      checkRow("settings-sink-attributes", "setAttribute", state.settings.sinks.attributes),
      checkRow("settings-sink-url", "URL / location sinks", state.settings.sinks.url),
      checkRow("settings-sink-jquery", "jQuery HTML methods", state.settings.sinks.jquery),
      checkRow("settings-sink-network", "fetch / XHR / WebSocket", state.settings.sinks.network),
      checkRow("settings-sink-history", "history / navigation", state.settings.sinks.history),
      checkRow("settings-sink-storage", "storage / cookie / window.name", state.settings.sinks.storage),
      checkRow("settings-sink-parse", "JSON.parse / RegExp / XPath", state.settings.sinks.parse)
    ])
  ]);
  grid.appendChild(sinkGroup);
  body.appendChild(grid);
  return body;
}

export function openSettings() {
  var body = buildSettingsBody();
  var cancel = el("button", { className: "btn", type: "button", textContent: "Cancel" });
  cancel.addEventListener("click", closeModal);
  var save = el("button", { className: "btn btn-primary", type: "button", textContent: "Save settings" });
  save.addEventListener("click", function () {
    var canaryInput = $("#settings-canary");
    var canary = (canaryInput.value || "").trim();
    if (!/^[A-Za-z0-9._-]{4,128}$/.test(canary)) {
      canaryInput.focus();
      canaryInput.setCustomValidity("Canary must be 4-128 characters: letters, digits, dot, underscore, or hyphen.");
      if (canaryInput.reportValidity) canaryInput.reportValidity();
      return;
    }
    canaryInput.setCustomValidity("");
    var next = {
      canary: canary,
      payload: canary,
      autoScan: false,
      exploitCheck: $("#settings-exploit").checked,
      autoInject: !!state.settings.autoInject,
      autoInjectOptIn: 2,
      autoParam: state.settings.autoParam || "q",
      highlight: $("#settings-highlight").checked,
      maxRecords: Math.max(200, Math.min(2000, Number($("#settings-max").value) || 1500)),
      sources: {
        location: $("#settings-source-location").checked,
        document: $("#settings-source-document").checked,
        storage: $("#settings-source-storage").checked,
        cookie: $("#settings-source-cookie").checked,
        windowName: $("#settings-source-window").checked
      },
      sinks: {
        html: $("#settings-sink-html").checked,
        write: $("#settings-sink-write").checked,
        eval: $("#settings-sink-eval").checked,
        script: $("#settings-sink-script").checked,
        attributes: $("#settings-sink-attributes").checked,
        url: $("#settings-sink-url").checked,
        jquery: $("#settings-sink-jquery").checked,
        network: $("#settings-sink-network").checked,
        history: $("#settings-sink-history").checked,
        storage: $("#settings-sink-storage").checked,
        parse: $("#settings-sink-parse").checked
      }
    };
    closeModal();
    if (handlers.saveSettings) handlers.saveSettings(next);
  });
  openModal(modalShell("Scanner settings", body, el("div", { className: "modal-footer" }, [cancel, save])));
}


export function initModals(options) {
  handlers = options || {};
  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape") closeModal();
  });
}
