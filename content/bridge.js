/*
 * Domer - isolated world bridge
 *
 * Owns the private MessagePort to the MAIN world agent and relays records,
 * scan results, and commands over chrome.runtime messaging.
 */
(function () {
  "use strict";

  var BRIDGE_KEY = "__DOMER_BRIDGE__";
  var HELLO_KEY = "__domer_hello__";
  var CONFIG_KEY = "__domer_config__";

  if (window[BRIDGE_KEY]) return;

  var state = {
    port: null,
    nonce: "",
    agentReady: false,
    config: null,
    pending: []
  };

  function extensionAlive() {
    try { return !!(chrome && chrome.runtime && chrome.runtime.id); }
    catch (error) { return false; }
  }

  function sendToBackground(message) {
    if (!extensionAlive()) return;
    try {
      var result = chrome.runtime.sendMessage(message);
      if (result && typeof result.catch === "function") result.catch(function () { /* no receiver */ });
    } catch (error) { /* extension context invalidated */ }
  }

  function frameInfo() {
    return {
      url: location.href,
      title: document.title || "",
      top: window.top === window,
      origin: location.origin
    };
  }

  function postConfig(config) {
    if (!state.port) return;
    try {
      state.port.postMessage({
        cm: 2,
        action: "setConfig",
        requestId: "bridge-config",
        payload: { config: config }
      });
    } catch (error) { /* ignore */ }
  }

  function connect(nonce) {
    if (state.port || !nonce) return;
    state.nonce = nonce;
    var channel = new MessageChannel();
    var port = channel.port1;
    state.port = port;
    port.onmessage = onAgentMessage;
    try { port.start(); } catch (error) { /* ignore */ }
    try {
      window.postMessage({
        __domer_config__: nonce,
        config: state.config
      }, "*", [channel.port2]);
    } catch (error) {
      sendToBackground({ dmr: 1, kind: "dmr:bridgeError", error: String(error && error.message || error), frame: frameInfo() });
    }
  }

  function onAgentMessage(event) {
    var data = event.data;
    if (!data || data.cm !== 1) return;
    if (data.type === "ready") {
      state.agentReady = true;
      sendToBackground({
        dmr: 1,
        kind: "dmr:agentReady",
        frame: frameInfo(),
        payload: data
      });
      return;
    }
    if (data.type === "record" || data.type === "domScan" || data.type === "commandResult" || data.type === "injected" || data.type === "probeResult") {
      sendToBackground({
        dmr: 1,
        kind: "dmr:agent",
        frame: frameInfo(),
        payload: data
      });
    }
  }

  function onWindowMessage(event) {
    if (event.source !== window) return;
    var data = event.data;
    if (!data || typeof data !== "object") return;
    if (!data[HELLO_KEY] || state.port) return;
    connect(String(data[HELLO_KEY]));
  }

  function onRuntimeMessage(message, sender, sendResponse) {
    if (!message || message.dmr !== 1) return false;
    var kind = message.kind;

    if (kind === "dmr:probe") {
      sendResponse({
        ok: true,
        ready: !!state.port,
        agentReady: state.agentReady,
        url: location.href,
        title: document.title || "",
        frame: frameInfo()
      });
      return true;
    }

    if (kind === "dmr:ping") {
      if (state.port) {
        try { state.port.postMessage({ cm: 2, action: "ping", requestId: message.requestId || null, payload: {} }); }
        catch (error) { /* ignore */ }
      }
      sendResponse({ ok: true, ready: !!state.port, url: location.href });
      return true;
    }

    if (kind === "dmr:setConfig") {
      state.config = message.config || null;
      if (state.port) postConfig(state.config);
      sendResponse({ ok: true, forwarded: !!state.port });
      return true;
    }

    if (kind === "dmr:command") {
      if (!state.port) {
        sendResponse({ ok: false, error: "Agent is not connected in this frame" });
        return true;
      }
      var command = message.command || {};
      try {
        state.port.postMessage({
          cm: 2,
          action: command.action,
          requestId: command.requestId || null,
          payload: command.payload || {}
        });
        sendResponse({ ok: true, forwarded: true });
      } catch (error) {
        sendResponse({ ok: false, error: String(error && error.message || error) });
      }
      return true;
    }

    if (kind === "dmr:pause") {
      if (state.port) {
        try {
          state.port.postMessage({
            cm: 2,
            action: "setPaused",
            requestId: message.requestId || null,
            payload: { paused: !!message.paused }
          });
        } catch (error) { /* ignore */ }
      }
      sendResponse({ ok: true });
      return true;
    }

    return false;
  }

  function close() {
    state.agentReady = false;
    if (state.port) {
      try { state.port.close(); } catch (error) { /* ignore */ }
      state.port = null;
    }
  }

  window.addEventListener("message", onWindowMessage, false);
  window.addEventListener("pagehide", close, { once: true });
  window.addEventListener("beforeunload", close, { once: true });
  try { chrome.runtime.onMessage.addListener(onRuntimeMessage); }
  catch (error) { /* extension context invalidated */ }

  Object.defineProperty(window, BRIDGE_KEY, {
    value: {
      get ready() { return !!state.port; },
      probe: function () { return { ready: !!state.port, url: location.href, frame: frameInfo() }; },
      close: close
    },
    configurable: true
  });
})();
