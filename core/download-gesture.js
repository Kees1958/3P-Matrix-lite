// ── core/download-gesture.js ──────────────────────────────────────────────────
// 5.1.3 — Download protection signal "Download started without a click on the page" (Sentinel idea, user decision 2026-11-24):
// a drive-by download starts on its own, a real one follows a click. When a monitored download starts, the tab whose
// address equals the download's referrer is asked — once, on demand, no content script stays behind — whether its
// page has transient user activation (navigator.userActivation.isActive: a click or key press within the last few
// seconds; a click inside a frame also activates the page).
//
// Public interface:
//   startedWithoutClick(referrer)   — Promise<true | false | null>: true = no click, false = clicked, null = unknown
//                                     (no referrer, no matching tab or more than one, the page cannot be asked,
//                                     or no answer in time)
//
// State owned: none (one timer per call, always cleared). Guards (B6): every open tab is compared, but a page is asked
// only when exactly ONE tab shows the referrer (next version, owner review 2026-12-03 — never guess which tab); at most
// DOWNLOAD_GESTURE.TIMEOUT_MS waited.
// ─────────────────────────────────────────────────────────────────────────────

import { DOWNLOAD_GESTURE } from "../data/constants.js";

// Runs in the page's isolated world: only reads the activation flags. true = clicked, false = this page was never clicked,
// null = unknown. Next version (measured in Chromium 159, 2026-12-27): Chrome uses the click up when the download starts,
// so isActive is sometimes already false right after a real click — then only hasBeenActive still shows it. A page that
// was clicked at some time therefore gives "unknown", never "no click". Limit: a page that starts a download by itself
// after an earlier click is not recognised.
function readActivation() {
  const u = navigator.userActivation;
  if (!u) return null;
  if (u.isActive) return true;
  return u.hasBeenActive ? null : false;
}

// The one tab that shows the referrer; none or several → null (unknown: no signal rather than a guess).
async function tabOf(referrer) {
  const tabs = (await chrome.tabs.query({})).filter((t) => t.url === referrer);
  return tabs.length === 1 ? tabs[0] : null;
}

function withTimeout(promise) {
  let timer = null;
  const timeout = new Promise((resolve) => { timer = setTimeout(() => resolve(null), DOWNLOAD_GESTURE.TIMEOUT_MS); });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));   // release (B10)
}

async function ask(referrer) {
  const tab = await tabOf(referrer);
  if (!tab || !Number.isInteger(tab.id)) return null;
  const [res] = await chrome.scripting.executeScript({ target: { tabId: tab.id }, func: readActivation });
  const active = res ? res.result : null;
  return typeof active === "boolean" ? !active : null;
}

export async function startedWithoutClick(referrer) {
  if (typeof referrer !== "string" || !referrer) return null;
  try { return await withTimeout(ask(referrer)); }
  catch { return null; }                                       // a page that cannot be scripted (store, PDF viewer)
}
