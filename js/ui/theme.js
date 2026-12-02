import { THEME_KEY } from "../core/state.js";

export function currentTheme() {
  const saved = localStorage.getItem(THEME_KEY);
  if (saved === "light" || saved === "dark") return saved;
  return matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
}

export function applyTheme(theme) {
  const next = theme === "light" ? "light" : "dark";
  document.body.dataset.theme = next;
  try { localStorage.setItem(THEME_KEY, next); } catch (error) { /* ignore */ }
  return next;
}

export function initTheme() {
  return applyTheme(currentTheme());
}
