export function frameKey(tabId, frameId) {
  return String(tabId) + ":" + String(frameId);
}

export function splitFrameKey(key) {
  const parts = String(key || "").split(":");
  return { tabId: Number(parts[0]), frameId: Number(parts[1]) };
}

export function pathLabel(path) {
  if (!Array.isArray(path) || path.length === 0) return "top";
  return "frame " + path.join(".");
}

export function frameLabel(frame) {
  if (!frame) return "unknown frame";
  const path = pathLabel(frame.path);
  let host = "";
  try { host = new URL(frame.url).host; } catch (error) { host = frame.url || ""; }
  return path + (host ? " · " + host : "");
}

export function shortUrl(value, max = 70) {
  const text = String(value == null ? "" : value);
  if (text.length <= max) return text;
  return text.slice(0, max - 1) + "…";
}

export function computeFramePath(frame, all) {
  if (!frame) return [];
  if (Array.isArray(frame.path) && frame.path.length) return frame.path;
  const byId = new Map((all || []).map((item) => [item.frameId, item]));
  const path = [];
  let current = frame;
  let guard = 0;
  while (current && guard < 12) {
    const parent = byId.get(current.parentFrameId);
    if (!parent || parent.frameId === current.frameId) break;
    const siblings = (all || []).filter((item) => item.parentFrameId === parent.frameId).sort((a, b) => a.frameId - b.frameId);
    path.unshift(Math.max(0, siblings.findIndex((item) => item.frameId === current.frameId)));
    current = parent;
    guard += 1;
  }
  return path;
}
