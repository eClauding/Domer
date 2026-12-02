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

function demoToken(canary, key) {
  var text = String(key || "");
  var hash = 2166136261;
  for (var i = 0; i < text.length; i += 1) {
    hash ^= text.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  var code = (hash >>> 0).toString(36);
  while (code.length < 6) code = "0" + code;
  return String(canary) + "-" + code.slice(-6);
}

function frame(overrides) {
  return Object.assign({
    tabId: 1,
    frameId: 0,
    parentFrameId: -1,
    path: [],
    top: true,
    ready: true,
    url: "https://shop.example.test/product/linen-shirt",
    title: "Linen shirt — Example Shop"
  }, overrides || {});
}

export function createDemoSnapshot(canary) {
  var now = Date.now();
  var queryToken = demoToken(canary, "query|search");
  var localToken = demoToken(canary, "local|theme");
  var widgetToken = demoToken(canary, "query|q");
  var topUrl = "https://shop.example.test/product/linen-shirt?search=" + queryToken;
  var frames = [
    frame({ url: topUrl, title: "Linen shirt — Example Shop" }),
    frame({
      frameId: 7,
      parentFrameId: 0,
      path: [0],
      top: false,
      url: "https://widgets.example.test/embed?q=" + widgetToken,
      title: "Product widget"
    })
  ];

  var records = [
    {
      id: "demo-sink-1",
      kind: "sink",
      type: "innerHTML",
      value: "<div class=\"product-copy\">" + queryToken + "</div>",
      preview: "<div class=\"product-copy\">" + queryToken + "</div>",
      size: 64,
      token: tokenFor("<div class=\"product-copy\">" + queryToken + "</div>", canary),
      stack: [
        { fn: "renderProduct", url: "https://shop.example.test/assets/product.js", line: 184, column: 17 },
        { fn: "hydrate", url: "https://shop.example.test/assets/app.js", line: 522, column: 9 },
        { fn: "(anonymous)", url: topUrl, line: 1, column: 1 }
      ],
      ts: now - 4200,
      seq: 1,
      frameId: 0,
      framePath: [],
      frameUrl: topUrl,
      frameTop: true,
      element: {
        tag: "div",
        id: "product-description",
        classes: ["product-copy"],
        selector: "body > main#product > div#product-description",
        html: "<div id=\"product-description\" class=\"product-copy\"><div class=\"product-copy\">" + queryToken + "</div></div>"
      },
      attribute: "",
      severity: "high",
      replayable: true
    },
    {
      id: "demo-sink-2",
      kind: "sink",
      type: "eval",
      value: "initializeWidget(\"" + localToken + "\")",
      preview: "initializeWidget(\"" + localToken + "\")",
      size: 42,
      token: tokenFor("initializeWidget(\"" + localToken + "\")", canary),
      stack: [
        { fn: "boot", url: "https://shop.example.test/assets/widget.js", line: 41, column: 5 },
        { fn: "(anonymous)", url: topUrl, line: 18, column: 13 }
      ],
      ts: now - 2700,
      seq: 2,
      frameId: 0,
      framePath: [],
      frameUrl: topUrl,
      frameTop: true,
      element: null,
      attribute: "",
      severity: "high",
      replayable: true
    },
    {
      id: "demo-sink-3",
      kind: "sink",
      type: "setAttribute",
      value: "javascript:alert(\"" + queryToken + "\")",
      preview: "javascript:alert(\"" + queryToken + "\")",
      size: 47,
      token: tokenFor("javascript:alert(\"" + queryToken + "\")", canary),
      stack: [
        { fn: "bindCta", url: "https://shop.example.test/assets/cta.js", line: 72, column: 22 },
        { fn: "(anonymous)", url: topUrl, line: 27, column: 7 }
      ],
      ts: now - 1900,
      seq: 3,
      frameId: 0,
      framePath: [],
      frameUrl: topUrl,
      frameTop: true,
      element: {
        tag: "a",
        id: "buy-now",
        classes: ["btn", "btn-primary"],
        selector: "body > main#product > a#buy-now",
        html: "<a id=\"buy-now\" class=\"btn btn-primary\" href=\"#\">Buy now</a>"
      },
      attribute: "href",
      severity: "high",
      replayable: true
    },
    {
      id: "demo-sink-4",
      kind: "sink",
      type: "document.write",
      value: "<script>window.__promo = \"spring\"<\/script>",
      preview: "<script>window.__promo = \"spring\"<\/script>",
      size: 50,
      token: { hit: false },
      stack: [
        { fn: "(anonymous)", url: "https://shop.example.test/assets/legacy.js", line: 9, column: 3 }
      ],
      ts: now - 900,
      seq: 4,
      frameId: 7,
      framePath: [0],
      frameUrl: "https://widgets.example.test/embed?q=" + widgetToken,
      frameTop: false,
      element: null,
      attribute: "",
      severity: "medium",
      replayable: true
    },
    {
      id: "demo-source-1",
      kind: "source",
      type: "location.search",
      value: "?search=" + queryToken,
      preview: "?search=" + queryToken,
      size: 20,
      token: tokenFor("?search=" + queryToken, canary),
      stack: [
        { fn: "readSearch", url: "https://shop.example.test/assets/product.js", line: 12, column: 24 },
        { fn: "renderProduct", url: "https://shop.example.test/assets/product.js", line: 178, column: 19 }
      ],
      ts: now - 4300,
      seq: 5,
      frameId: 0,
      framePath: [],
      frameUrl: topUrl,
      frameTop: true,
      severity: "high",
      replayable: false
    },
    {
      id: "demo-source-2",
      kind: "source",
      type: "localStorage.getItem(theme)",
      value: localToken + "-theme",
      preview: localToken + "-theme",
      size: 24,
      token: tokenFor(localToken + "-theme", canary),
      stack: [
        { fn: "getTheme", url: "https://shop.example.test/assets/theme.js", line: 8, column: 18 },
        { fn: "(anonymous)", url: topUrl, line: 6, column: 1 }
      ],
      ts: now - 2800,
      seq: 6,
      frameId: 0,
      framePath: [],
      frameUrl: topUrl,
      frameTop: true,
      severity: "high",
      replayable: false
    },
    {
      id: "demo-source-3",
      kind: "source",
      type: "window.name",
      value: "checkout-step-2",
      preview: "checkout-step-2",
      size: 15,
      token: { hit: false },
      stack: [
        { fn: "restoreStep", url: "https://shop.example.test/assets/checkout.js", line: 31, column: 9 }
      ],
      ts: now - 1400,
      seq: 7,
      frameId: 0,
      framePath: [],
      frameUrl: topUrl,
      frameTop: true,
      severity: "info",
      replayable: false
    },
    {
      id: "demo-dom-1",
      kind: "dom",
      type: "DOM text",
      value: "Search results for " + queryToken,
      preview: "Search results for " + queryToken,
      size: 30,
      token: tokenFor("Search results for " + queryToken, canary),
      stack: [],
      ts: now - 700,
      seq: 8,
      frameId: 0,
      framePath: [],
      frameUrl: topUrl,
      frameTop: true,
      element: {
        tag: "h1",
        id: "search-heading",
        classes: ["page-title"],
        selector: "body > main#product > h1#search-heading",
        html: "<h1 id=\"search-heading\" class=\"page-title\">Search results for " + queryToken + "</h1>"
      },
      attribute: "",
      selector: "body > main#product > h1#search-heading",
      matchKind: "text",
      severity: "high",
      replayable: false
    },
    {
      id: "demo-dom-2",
      kind: "dom",
      type: "DOM attribute",
      value: widgetToken,
      preview: widgetToken,
      size: 15,
      token: tokenFor(widgetToken, canary),
      stack: [],
      ts: now - 650,
      seq: 9,
      frameId: 7,
      framePath: [0],
      frameUrl: "https://widgets.example.test/embed?q=" + widgetToken,
      frameTop: false,
      element: {
        tag: "button",
        id: "widget-buy",
        classes: ["widget-cta"],
        selector: "body > button#widget-buy",
        html: "<button id=\"widget-buy\" class=\"widget-cta\" data-query=\"" + widgetToken + "\">Add to cart</button>"
      },
      attribute: "data-query",
      selector: "body > button#widget-buy",
      matchKind: "attribute",
      severity: "high",
      replayable: false
    }
  ];

  return {
    tabId: 1,
    tab: { url: topUrl, title: "Linen shirt — Example Shop" },
    frames: frames,
    records: records,
    connected: true,
    paused: false,
    lastScanAt: now - 650
  };
}

export function createDemoScanRecords(canary, records, frameId) {
  var now = Date.now();
  var queryToken = demoToken(canary, "query|search");
  var seq = records.reduce(function (max, record) { return Math.max(max, Number(record.seq) || 0); }, 0);
  var frameUrl = "https://shop.example.test/product/linen-shirt?search=" + queryToken;
  var matches = [
    {
      id: "demo-scan-" + now + "-1",
      kind: "dom",
      type: "DOM text",
      value: "Showing results for " + queryToken,
      preview: "Showing results for " + queryToken,
      size: 30,
      token: tokenFor("Showing results for " + queryToken, canary),
      stack: [],
      ts: now,
      seq: seq + 1,
      frameId: frameId == null ? 0 : frameId,
      framePath: [],
      frameUrl: frameUrl,
      frameTop: true,
      element: {
        tag: "p",
        id: "search-summary",
        classes: ["summary"],
        selector: "body > main#product > p#search-summary",
        html: "<p id=\"search-summary\" class=\"summary\">Showing results for " + queryToken + "</p>"
      },
      attribute: "",
      selector: "body > main#product > p#search-summary",
      matchKind: "text",
      severity: "high",
      replayable: false
    },
    {
      id: "demo-scan-" + now + "-2",
      kind: "dom",
      type: "DOM attribute",
      value: "https://shop.example.test/track?q=" + queryToken,
      preview: "https://shop.example.test/track?q=" + queryToken,
      size: 45,
      token: tokenFor("https://shop.example.test/track?q=" + queryToken, canary),
      stack: [],
      ts: now,
      seq: seq + 2,
      frameId: frameId == null ? 0 : frameId,
      framePath: [],
      frameUrl: frameUrl,
      frameTop: true,
      element: {
        tag: "a",
        id: "track-link",
        classes: ["tracking-link"],
        selector: "body > main#product > a#track-link",
        html: "<a id=\"track-link\" class=\"tracking-link\" href=\"https://shop.example.test/track?q=" + queryToken + "\">Track</a>"
      },
      attribute: "href",
      selector: "body > main#product > a#track-link",
      matchKind: "attribute",
      severity: "high",
      replayable: false
    }
  ];
  return matches;
}
