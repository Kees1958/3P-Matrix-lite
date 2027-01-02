// ── core/policy.js ────────────────────────────────────────────────────────────
// Pure policy resolution — answers "which level applies where, and which
// protections are active at that level". No Chrome API calls, no side effects.
//
// Public interface:
//   effectiveLevel(state, host)         — lock level of the host's registered domain, else state.level
//   lockedLevelOf(state, host)          — lock level or null
//   isProtectionEnabled(state, key)     — user has not unticked it, nor its master (5.1.0 `requires`)
//   isProtectionTicked(state, key)      — 5.1.0: the user's own tick only (Protections page checkboxes)
//   isProtectionActive(state, key, lvl) — enabled AND lvl >= its fromLevel
//   ruleGroups(state)                   — the rule groups the builders iterate over:
//        [{ index: 0, level: state.level, kind: "global", sites: [all locked sites] },
//         { index: L, level: L,           kind: "locked", sites: [sites locked at L] }, ...]
//     Global rules EXCLUDE every locked site; each locked group INCLUDES only its sites.
//     One group per level (not per site) keeps the rule count independent of the
//     number of locks.
//   tabBandGroups(state, tabsByLevel)   — 4.4.5: one TAB group per level 2–5 that has tabs on locked sites, for the
//                                         session rules (core/rule-builder.js buildSessionRules):
//        [{ index: L, level: L, kind: "tab", sites: [], tabIds: [...], topDomains: [sites locked at L], priorityBase: TAB_BAND_BASE }]
//   tabLevelGroups(state, ownLevels)    — next version: two TAB groups per level for tabs with a level of their own
//   highRiskTabGroups(tabIds)           — 4.7.0: one TAB group (or []) for tabs scored phishing this
//                                         session — see data/protections.js' 4.7.0 alsoHighRisk comment:
//        [{ index: HIGH_RISK_GROUP_INDEX, level: LEVEL_MAX, kind: "tab", sites: [], tabIds: [...],
//           priorityBase: HIGH_RISK_TAB_BASE, highRiskOnly: true }]
//      highRiskOnly tells core/rule-builder.js's `on()` to require p.alsoHighRisk instead of the
//      ordinary level gate — every OTHER protection is skipped for this group, level or no level.
//   isHighRiskSite(state, host, risk)   — 4.7.0: HIGH_RISK_HOSTNAMES (static) OR `risk` (the tab's
//                                         own core/badge.js getRisk() result, passed in — this module
//                                         makes no Chrome calls) says SEVERITY.PHISHING for this site;
//                                         false when the site is allow-listed (locked at ALLOW_ALL)
//   isProtectionActiveOrHighRisk(...)   — isProtectionActive() OR (p.alsoHighRisk AND isHighRiskSite())
//   isAllowedFor(state, category, host) — 5.1.3: the host's site is on the allow list under `category`
//                                         (data/allow-categories.js; "All" = locked at level 1 — handled by the levels)
//   allowSitesOf(state, category)       — 5.1.3: that category's sites (registered domains), for exclusions
//                                         — for a mechanism that decides per request (DOWNLOAD today)
//   protectionCounts(state, level)      — 5.1.5: per Protections-page tab, for the popup's policy lines:
//                                         { firewall: { active, total, outside: { active, total } },
//                                           download: { on, active (tab protections + DNS + heuristics + VT) }, scam: { on, active }, tamper: { on, signs } }
//                                         — switches and trigger ticks are not counted as protections
//   saferRegionsApply(level)            — does the safer-regions list have any effect at this level?
//   isInSaferRegions(state, host)       — 5.1.3: is the host's site inside the safer regions (its TLD on the list)?
// ─────────────────────────────────────────────────────────────────────────────

import { LEVEL, LEVEL_MIN, LEVEL_MAX, SAFER_REGIONS_LEVELS, LOG_PREFIX, SEVERITY,
         TAB_BAND_BASE, TAB_PAGE_GROUP_INDEX_BASE, TAB_LEVEL_GROUP_INDEX_BASE, TAB_OWN_LEVELS, TAB_BAND_LEVELS, TAB_BAND_TABS_MAX, HIGH_RISK_GROUP_INDEX, HIGH_RISK_TAB_BASE,
         DNS_NONE, DOWNLOAD_CHECK_COUNT } from "../data/constants.js";
import { isValidVtKey } from "../data/state-storage.js";     // 5.1.5: VirusTotal counts once a key is entered
import { PROTECTIONS, PROTECTION_BY_KEY, PROTECTION_KEY, PROTECTION_TAB, SCOPE, SCAM_GROUPS, tabOf } from "../data/protections.js";
import { TAMPER_RULES } from "../data/tamper-rules.js";   // 5.1.5: the popup counts tamper signs
import { HIGH_RISK_HOSTNAMES } from "../data/network-data.js";
import { registeredDomain, isInDomainList } from "../util/domain.js";
import { ALLOW_CATEGORIES_STORED } from "../data/allow-categories.js";

export const GROUP_KIND = Object.freeze({ GLOBAL: "global", LOCKED: "locked", TAB: "tab" });

export function lockedLevelOf(state, host) {
  if (!host) return null;
  const site = registeredDomain(host);
  return Object.prototype.hasOwnProperty.call(state.siteLocks, site) ? state.siteLocks[site] : null;
}

export function effectiveLevel(state, host) {
  const locked = lockedLevelOf(state, host);
  return locked === null ? state.level : locked;
}

// Ticked by the user — and (5.1.0) so is its master protection (`requires`, data/protections.js). One level deep by
// design: a master never has a master of its own (tools/check-protection-keys.mjs).
// A `switchable: false` protection has no tick of its own: it follows its master only.
export function isProtectionEnabled(state, key) {
  const p = PROTECTION_BY_KEY[key];
  if (!(p && p.switchable === false) && state.disabledProtections[key] === true) return false;
  return !(p && p.requires && state.disabledProtections[p.requires] === true);
}

// 5.1.0 — the user's own tick only (the Protections page shows it; a dependent keeps its tick while its master is off).
// A protection without a checkbox of its own (`switchable: false`) reads its master's tick.
export function isProtectionTicked(state, key) {
  const p = PROTECTION_BY_KEY[key];
  return state.disabledProtections[p && p.switchable === false ? p.requires : key] !== true;
}

export function isInSaferRegions(state, host) {
  return !!host && !!state.safeZone && Array.isArray(state.safeZone.tlds) && isInDomainList(registeredDomain(host), state.safeZone.tlds);
}

export function saferRegionsApply(level) {
  return SAFER_REGIONS_LEVELS.includes(level);
}

export function isProtectionActive(state, key, level) {
  const p = PROTECTION_BY_KEY[key];
  // Guard (4.2.3, audit finding 8): an unknown key is a coding error — say so loudly instead of
  // silently treating the protection as off. tools/check-protection-keys.mjs catches it statically.
  if (!p) { console.error(LOG_PREFIX, "unknown protection key:", key); return false; }
  return isProtectionEnabled(state, key) && level >= p.fromLevel;
}

export function ruleGroups(state) {
  const allLocked = state.siteLocksOrder.slice();
  const groups = [{ index: 0, level: state.level, kind: GROUP_KIND.GLOBAL, sites: allLocked }];
  for (let lvl = LEVEL_MIN; lvl <= LEVEL_MAX; lvl++) {
    const sites = allLocked.filter((s) => state.siteLocks[s] === lvl);
    if (sites.length) groups.push({ index: lvl, level: lvl, kind: GROUP_KIND.LOCKED, sites });
  }
  return groups;
}

function cappedTabs(byLevel, level) { return [...(byLevel.get(level) || [])].slice(0, TAB_BAND_TABS_MAX); }

// tabsByLevel: Map<level, Iterable<tabId>> (core/tab-locks.js). Capped per band (guard). Next version: `topDomains` = the
// sites locked at that level — the rules stop at once when the tab leaves them, not when the band is updated.
export function tabBandGroups(state, tabsByLevel) {
  const groups = [];
  for (const level of TAB_BAND_LEVELS) {
    const tabIds = cappedTabs(tabsByLevel, level);
    const topDomains = state.siteLocksOrder.filter((s) => state.siteLocks[s] === level);
    if (tabIds.length && topDomains.length) groups.push({ index: level, level, kind: GROUP_KIND.TAB, sites: [], tabIds, topDomains, priorityBase: TAB_BAND_BASE });
  }
  return groups;
}

// Next version: tabs with a level of their own (data/constants.js TAB_PAGE_GROUP_INDEX_BASE). Two groups per level: the
// page itself (pageOnly) and what is inside it. ownLevels: Map<level, Iterable<tabId>> (core/tab-levels.js tabsByOwnLevel).
export function tabLevelGroups(state, ownLevels) {
  const locked = state.siteLocksOrder.slice();
  return TAB_OWN_LEVELS.flatMap((level) => {
    const tabIds = cappedTabs(ownLevels, level);
    if (!tabIds.length) return [];
    const base = { level, kind: GROUP_KIND.TAB, tabIds, priorityBase: TAB_BAND_BASE };
    return [{ ...base, index: TAB_PAGE_GROUP_INDEX_BASE + level, sites: locked, pageOnly: true },
            { ...base, index: TAB_LEVEL_GROUP_INDEX_BASE + level, sites: [], excludedTopDomains: locked }];
  });
}

// 4.7.0 — see data/constants.js' "High-risk tab override" comment: one group, reserved index/priority
// band, so it can be active on a tab at the SAME TIME as that tab's own level-lock band.
export function highRiskTabGroups(tabIds) {
  const ids = [...(tabIds || [])].slice(0, TAB_BAND_TABS_MAX);
  if (!ids.length) return [];
  return [{ index: HIGH_RISK_GROUP_INDEX, level: LEVEL_MAX, kind: GROUP_KIND.TAB, sites: [], tabIds: ids, priorityBase: HIGH_RISK_TAB_BASE, highRiskOnly: true }];
}

// 4.7.0 — `risk` is the tab's own core/badge.js getRisk(tabId) result ({ site, severity } | null), passed
// in by the caller (this module makes no Chrome calls). Allow-listed (explicit trust) always wins.
export function isHighRiskSite(state, host, risk = null) {
  if (!host) return false;
  const site = registeredDomain(host);
  if (lockedLevelOf(state, site) === LEVEL.ALLOW_ALL) return false;
  if (HIGH_RISK_HOSTNAMES.includes(site)) return true;
  return !!(risk && risk.severity === SEVERITY.PHISHING && registeredDomain(risk.site) === site);
}

// 4.7.0 — for a mechanism that decides against a SPECIFIC host/request at the moment it happens
// (today: DOWNLOAD — core/download-guard.js), rather than through a declarative rule/registration.
export function isProtectionActiveOrHighRisk(state, key, level, host, risk = null) {
  if (isProtectionActive(state, key, level)) return true;
  const p = PROTECTION_BY_KEY[key];
  return !!(p && p.alsoHighRisk && isProtectionEnabled(state, key) && isHighRiskSite(state, host, risk));
}

// 5.1.5 (owner): the checks a download gets besides the Download-tab protections — DNS slots that are on, the
// heuristics, VirusTotal with a key (data/constants.js DOWNLOAD_CHECK_COUNT).
function downloadChecks(state) {
  const dns = [state.dns?.first, state.dns?.second].filter((id) => id && id !== DNS_NONE).length;
  return dns * DOWNLOAD_CHECK_COUNT.PER_DNS_SLOT + DOWNLOAD_CHECK_COUNT.HEURISTICS +
    (isValidVtKey(state.downloads?.vtApiKey) ? DOWNLOAD_CHECK_COUNT.VIRUSTOTAL : 0);
}

// 5.1.0: + `outside` — the protections scoped outside safer regions (the popup's level-3 bullet). Before 5.1.0 the
// popup counted the whole level-3 GROUP, which also held blockWasmDubious (every site); groups are per tab now, so
// the count is taken from the scope itself.
export function protectionCounts(state, level) {
  const applicable = PROTECTIONS.filter((p) => level >= p.fromLevel);
  function onTab(tab) { return applicable.filter((p) => tabOf(p) === tab); }
  function activeIn(list) { return list.filter((p) => isProtectionEnabled(state, p.key)).length; }
  function switchOn(key) { return level >= PROTECTION_BY_KEY[key].fromLevel && isProtectionEnabled(state, key); }
  const firewall = onTab(PROTECTION_TAB.BROWSING);
  const outside = firewall.filter((p) => p.scope === SCOPE.OUTSIDE_SAFER_REGIONS);
  // Next version: the Scam tab has three switches (SCAM_GROUPS) — "on" when any is on; its members are counted per switch.
  const scamSwitches = SCAM_GROUPS.filter((key) => switchOn(key));
  const scamOn = scamSwitches.length > 0;
  const tamperOn = switchOn(PROTECTION_KEY.WATCH_TAMPER_SENSITIVE);
  const downloadOn = switchOn(PROTECTION_KEY.WARN_RISKY_DOWNLOADS);
  return {
    firewall: { active: activeIn(firewall), total: firewall.length, outside: { active: activeIn(outside), total: outside.length } },
    download: { on: downloadOn, active: downloadOn ? activeIn(onTab(PROTECTION_TAB.DOWNLOAD)) + downloadChecks(state) : 0 },
    // the protections under the switch (its members), not the switch itself
    scam: { on: scamOn, active: onTab(PROTECTION_TAB.SCAM).filter((p) => scamSwitches.includes(p.requires)).length },
    // the signs it watches for (data/tamper-rules.js) — the trigger ticks only choose which pages
    tamper: { on: tamperOn, signs: tamperOn ? TAMPER_RULES.length : 0 }
  };
}

// ── 5.1.3: allow-list categories (Firewall / Scam / Tamper; Download is core/download-settings.js) ──
export function allowSitesOf(state, category) {
  return ALLOW_CATEGORIES_STORED.includes(category) && state.allowCategories ? state.allowCategories[category] : [];
}
export function isAllowedFor(state, category, host) {
  return !!host && allowSitesOf(state, category).includes(registeredDomain(host));
}
