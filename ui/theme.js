// ── ui/theme.js — applies the colour theme on every page (6.0.0, from 3D Matrix Evolution) ──────────────────
// Auto (default) = no class: CSS color-scheme "light dark" follows the browser/OS. Light / Dark = a class on <html>
// (THEME_CLASS) whose rule in ui/theme.css forces that color-scheme. The choice is stored in the extension state (the
// popup's sun · moon switch); a localStorage mirror (same origin for every extension page) lets each page paint in the
// right theme at once — the warning windows and the Protections page read only the mirror.
//
// Public interface:
//   applyTheme(theme)   — set the class (unknown value = Auto) and refresh the mirror
//   applyCachedTheme()  — at popup start, from the mirror (guarded: storage may be unavailable)
// ─────────────────────────────────────────────────────────────────────────────

import { THEME, THEME_CLASS, THEME_CACHE_KEY, DEFAULT_THEME } from "../data/constants.js";

export function applyTheme(theme) {
  const t = Object.values(THEME).includes(theme) ? theme : DEFAULT_THEME;
  const root = document.documentElement;
  for (const cls of Object.values(THEME_CLASS)) root.classList.toggle(cls, THEME_CLASS[t] === cls);
  try { localStorage.setItem(THEME_CACHE_KEY, t); } catch { /* storage unavailable: next start paints Auto first */ }
}

export function applyCachedTheme() {
  let cached = null;
  try { cached = localStorage.getItem(THEME_CACHE_KEY); } catch { /* ignored */ }
  applyTheme(cached);
}
