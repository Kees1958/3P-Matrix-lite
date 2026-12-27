// ── core/recorder.js ──────────────────────────────────────────────────────────
// 6.0.0 (replaces core/connection-matrix.js): which hosts a tab contacts, per matrix column, for the popup's matrix.
// Taken over from 3D Matrix's recorder, but started only when the popup opens for a tab (owner 2026-12-04: no always-on
// recorder, as 3P Matrix before). So the first popup on a page that already loaded shows an empty matrix with the
// "Reload to see 3P domains on this page" line; from then on every request of that tab is counted, blocked or not.
//
// Public interface:
//   watch(tabId, pageHost)  — start (or keep) recording a tab; each call extends it by RECORDER_DURATION_MS
//   getTab(tabId)           — { recording, pageHost, hosts: [{ host, counts, blocked, unreached, samples, blockedSamples }] }
//                             counts / blocked = { column: n } (blocked = failed "blocked by client", by ANY extension —
//                             the popup model tells 3P Matrix's blocks from another extension's by replaying the rules);
//                             unreached = { column: n } (failed because the name or address does not answer: a DNS block);
//                             samples / blockedSamples = { column: first request seen / first one Chrome blocked }, each
//                             { url, type, method, initiator } — replayed through the rules, so a rule on a part of the
//                             address, on the port or on sending data (POST) is recognised (next version)
//   release(tabId)          — stop recording a tab, free its memory (tab closed)
//   forgetBlocked()         — the rules changed: drop every "blocked" count and sample (a request blocked under the OLD rules is
//                             no sign that ANOTHER extension blocks it — the yellow mark would be wrong)
//
// Lifecycle per tab:  watch → recording · main_frame request → fresh table for the new page (recording goes on) ·
//                     sub-resource → host/column count · failed blocked-by-client → host/column blocked count ·
//                     RECORDER_DURATION_MS after the last watch, or tab closed → released.
// Guards / bounded state (memory only — a service-worker restart ends recording; the popup's next open starts it again):
//   at most RECORDER_TABS_MAX tabs (oldest released), RECORDER_HOSTS_PER_TAB hosts per tab (oldest dropped);
//   one expiry timer per tab, cleared on release; 6.2.0 (review L1): one webRequest listener pair PER recorded tab,
//   filtered to that tab (filter.tabId) — the service worker no longer sees every request of every tab while recording;
//   the pair is removed with the tab (release).
// ─────────────────────────────────────────────────────────────────────────────

import { COLUMN_OF_TYPE, RECORDER_TABS_MAX, RECORDER_HOSTS_PER_TAB, RECORDER_DURATION_MS, CHROME_BLOCKED_BY_CLIENT_ERROR,
         CHROME_NOT_REACHED_ERRORS } from "../data/constants.js";

const MAIN_FRAME = "main_frame";
const ALL_URLS = Object.freeze(["<all_urls>"]);

const _tabs = new Map();          // tabId → { pageHost, timer, hosts: Map<host, newHost()>, listeners }

function isTabId(id) { return Number.isInteger(id) && id >= 0; }
function hostOf(url) {
  try { return new URL(url).hostname.toLowerCase().replace(/^\[|\]$/g, ""); } catch { return ""; }
}

// The per-column tables of one host, in one place: made here, copied out by getTab().
function newHost() { return { counts: {}, blocked: {}, unreached: {}, samples: {}, blockedSamples: {} }; }
function copyHost(h) { return Object.fromEntries(Object.entries(h).map(([table, columns]) => [table, { ...columns }])); }
function addOne(table, column) { table[column] = (table[column] || 0) + 1; }
function sampleOf(d) { return { url: d.url, type: d.type, method: d.method, initiator: d.initiator }; }

function onBeforeRequest(d) {
  const b = _tabs.get(d.tabId);
  if (!b) return;
  if (d.type === MAIN_FRAME) { b.pageHost = hostOf(d.url); b.hosts.clear(); return; }   // a new page: fresh table
  const column = COLUMN_OF_TYPE[d.type];
  const host = column && hostOf(d.url);
  if (!host) return;
  let h = b.hosts.get(host);
  if (!h) {
    if (b.hosts.size >= RECORDER_HOSTS_PER_TAB) b.hosts.delete(b.hosts.keys().next().value);   // guard: oldest out
    h = newHost();
    b.hosts.set(host, h);
  }
  addOne(h.counts, column);
  if (!h.samples[column]) h.samples[column] = sampleOf(d);        // first seen per column wins
}

function onErrorOccurred(d) {
  const byClient = d.error === CHROME_BLOCKED_BY_CLIENT_ERROR;
  if (d.type === MAIN_FRAME || !(byClient || CHROME_NOT_REACHED_ERRORS.includes(d.error))) return;
  const column = COLUMN_OF_TYPE[d.type];
  const h = column && _tabs.get(d.tabId)?.hosts.get(hostOf(d.url));
  if (!h) return;
  addOne(byClient ? h.blocked : h.unreached, column);
  if (byClient && !h.blockedSamples[column]) h.blockedSamples[column] = sampleOf(d);
}

// 6.2.0 (review L1) — the listener pair of ONE tab, filtered by Chrome to that tab's requests.
function addListeners(tabId) {
  const filter = { urls: [...ALL_URLS], tabId };
  const listeners = { before: (d) => onBeforeRequest(d), error: (d) => onErrorOccurred(d) };
  chrome.webRequest.onBeforeRequest.addListener(listeners.before, filter);
  chrome.webRequest.onErrorOccurred.addListener(listeners.error, filter);
  return listeners;
}

function removeListeners(listeners) {
  if (!listeners) return;
  try {
    chrome.webRequest.onBeforeRequest.removeListener(listeners.before);
    chrome.webRequest.onErrorOccurred.removeListener(listeners.error);
  } catch { /* already gone */ }
}

export function release(tabId) {
  const b = _tabs.get(tabId);
  if (!b) return;
  clearTimeout(b.timer);
  removeListeners(b.listeners);                                   // released with the tab
  _tabs.delete(tabId);
}

export function watch(tabId, pageHost) {
  if (!isTabId(tabId)) return;
  let b = _tabs.get(tabId);
  if (b) clearTimeout(b.timer);
  else {
    if (_tabs.size >= RECORDER_TABS_MAX) release(_tabs.keys().next().value);   // guard: oldest tab out
    b = { pageHost: pageHost || "", hosts: new Map(), timer: null, listeners: addListeners(tabId) };
    _tabs.set(tabId, b);
  }
  if (pageHost && b.pageHost !== pageHost) { b.pageHost = pageHost; b.hosts.clear(); }   // another page than recorded
  b.timer = setTimeout(() => release(tabId), RECORDER_DURATION_MS);
}

export function forgetBlocked() {
  for (const b of _tabs.values()) for (const h of b.hosts.values()) { h.blocked = {}; h.blockedSamples = {}; }
}

export function getTab(tabId) {
  const b = _tabs.get(tabId);
  if (!b) return { recording: false, pageHost: "", hosts: [] };
  return { recording: true, pageHost: b.pageHost,
           hosts: [...b.hosts].map(([host, h]) => ({ host, ...copyHost(h) })) };
}
