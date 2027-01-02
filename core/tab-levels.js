// ── core/tab-levels.js ────────────────────────────────────────────────────────
// Next version (owner 2027-01-02): the level belongs to the TAB. A tab without an entry here follows the startup level
// ("Startup level" in the popup); an entry is a level the user chose in that tab, or that the tab took over from the tab whose
// link opened it. A site lock always wins (core/policy.js effectiveLevel()).
//
// How the rest of 3P Matrix gets a tab's level: every check already takes the level from `state.level`. viewFor() gives it
// the state with state.level = that tab's level, so the checks need not know about tabs. The STORED state.level is always
// the startup level (data/state-storage.js). A view is for reading only — never save it.
//
// Public interface:
//   ready()                       — Promise: entries restored after a service-worker restart (await before the rest)
//   ownLevelOf(tabId)             — the tab's own level, or null
//   viewFor(state, tabId)         — state with `level` = the tab's own level, else the startup level
//   viewForSite(state, host)      — Promise: the same for something that has no tab (a download): the highest level among
//                                   the open tabs showing that site; the startup level when none does
//   anyProtected()                — is there a tab with a level of its own above Off?
//   tabsByOwnLevel()              — Map<level, tabId[]> for the rule builder (the pages' own headers)
//   setOwnLevel(state, tabId, l)  — the user's choice; the startup level itself is stored as "no entry"
//   inherit(fromTabId, toTabId)   — a link opened a new tab: take over the level, except INHERIT_NEVER; true when taken
//   clear(tabId) / clearAll()     — back to the startup level (one tab · every tab: settings reset)
//   move(a, b)                    — Chrome replaced tab a by b; true when there was a level to take along
//   keepOpenTabs(old, new)        — Promise: the startup level changes; open tabs keep the level they have
//
// Guards: one entry per tab, at most TAB_LEVELS_MAX (oldest dropped first); released on tab close. In
// chrome.storage.session, so it survives a service-worker stop and ends with the browser session.
// ─────────────────────────────────────────────────────────────────────────────

import { LEVEL, LEVEL_MIN, LEVEL_MAX, SESSION_KEY, TAB_LEVELS_MAX, LOG_PREFIX } from "../data/constants.js";
import { createSessionMap } from "./session-map.js";
import { effectiveLevel } from "./policy.js";
import { parseHttpUrl, registeredDomain } from "../util/domain.js";

const INHERIT_NEVER = LEVEL.ALLOW_ALL;          // Off must not spread from tab to tab unnoticed (owner 2027-01-02)
const _own = createSessionMap(SESSION_KEY.TAB_LEVELS);   // tabId → level

function isTabId(tabId) { return Number.isInteger(tabId) && tabId >= 0; }
function isLevel(level) { return Number.isInteger(level) && level >= LEVEL_MIN && level <= LEVEL_MAX; }

export function ready() { return _own.ready(); }

export function ownLevelOf(tabId) {
  const level = _own.map.get(tabId);
  return isLevel(level) ? level : null;         // guard: a damaged stored value counts as no entry
}

export function viewFor(state, tabId) {
  const own = ownLevelOf(tabId);
  return { ...state, level: own === null ? state.startupLevel : own };
}

export async function viewForSite(state, host) {
  await ready();
  if (!host || _own.map.size === 0) return viewFor(state);
  const site = registeredDomain(host);
  let tabs = [];
  try { tabs = await chrome.tabs.query({}); }
  catch (e) { console.warn(LOG_PREFIX, "tabs of a download's site not readable — startup level used:", e); }
  const levels = [];
  for (const tab of tabs) {
    const p = parseHttpUrl(tab.url || "");
    if (p && registeredDomain(p.host) === site) levels.push(effectiveLevel(viewFor(state, tab.id), p.host));
  }
  return levels.length ? { ...state, level: Math.max(...levels) } : viewFor(state);
}

export function anyProtected() { return [..._own.map.values()].some((level) => isLevel(level) && level > LEVEL.ALLOW_ALL); }

export function tabsByOwnLevel() {
  const out = new Map();
  for (const [tabId, level] of _own.map) {
    if (!isLevel(level)) continue;
    if (!out.has(level)) out.set(level, []);
    out.get(level).push(tabId);
  }
  return out;
}

function put(tabId, level) {
  _own.map.delete(tabId);                                       // re-insert = newest
  if (_own.map.size >= TAB_LEVELS_MAX) _own.map.delete(_own.map.keys().next().value);   // guard: drop the oldest
  _own.map.set(tabId, level);
}

export function setOwnLevel(state, tabId, level) {
  if (!isTabId(tabId) || !isLevel(level)) return;
  if (level === state.startupLevel) { clear(tabId); return; }
  put(tabId, level);
  _own.save();
}

export function inherit(fromTabId, toTabId) {
  const level = ownLevelOf(fromTabId);
  if (level === null || level === INHERIT_NEVER || !isTabId(toTabId)) return false;
  put(toTabId, level);
  _own.save();
  return true;
}

export function clear(tabId) {
  if (_own.map.delete(tabId)) _own.save();
}

export function clearAll() {
  _own.map.clear();
  _own.save();
}

export function move(fromTabId, toTabId) {
  const level = ownLevelOf(fromTabId);
  _own.map.delete(fromTabId);
  if (level !== null && isTabId(toTabId)) put(toTabId, level);
  if (level !== null) _own.save();
  return level !== null;
}

export async function keepOpenTabs(oldStartup, newStartup) {
  if (oldStartup === newStartup) return;
  await ready();
  try {
    for (const tab of await chrome.tabs.query({})) if (isTabId(tab.id) && ownLevelOf(tab.id) === null) put(tab.id, oldStartup);
  } catch (e) { console.warn(LOG_PREFIX, "open tabs not readable — they follow the new startup level:", e); }
  for (const [tabId, level] of [..._own.map]) if (level === newStartup) _own.map.delete(tabId);   // simply the startup level now
  await _own.save();
}
