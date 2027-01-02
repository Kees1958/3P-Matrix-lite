// ── core/view-models.js ───────────────────────────────────────────────────────
// What each page receives from the service worker: one function per page, state in, plain data
// out (JSON-serializable, C31). Pages hold no business logic — they render these models.
// (4.2.3: moved out of background.js — audit finding 6; behaviour unchanged.)
//
// Public interface:
//   popupModel(state, tabId, url, view) — Promise (4.5.4: awaits the badge restore) — popup (level, lock, the level hover's
//                                     summary counts, protections, safer regions; 5.1.3: `page` — the "This page" line: site
//                                     risk, tamper rating, Continue once; 6.0.0: `matrix` — core/matrix-view.js, the content
//                                     mode CODE | ALL per level, the theme). view = MATRIX_VIEW (1P | 3P, default 3P)
//   rulesModel(state, edits, errors) — 6.0.0: the My rules tab (from 3D Matrix): every rule in force with its status
//                                     (saved / temporary), the saved rules a temporary change removed, the rules as text
//   optionsModel(state)             — options page (DNS choice, allow-list text, download protection —
//                                     4.3.0; the VirusTotal key itself never leaves the service worker)
// ─────────────────────────────────────────────────────────────────────────────

import { LEVEL_INFO, SEVERITY, DNS_PROVIDER, DNS_NONE, TAMPER_RATING, POPUP_RISK_REASONS_MAX, MATRIX_VIEW, DEFAULT_MATRIX_VIEW,
         RULE_LEVELS, ANY_LEVEL, RULE_STATUS } from "../data/constants.js";
import { TAMPER_RATING_LABEL, TAMPER_RULE_BY_ID } from "../data/tamper-rules.js";
import { scoreLocal } from "./site-scorer.js";
import { isAllowedOnce } from "./navigation-guard.js";
import { pageRisk, pageFindings } from "./tamper-guard.js";
import { PROTECTION_GROUPS, PROTECTION_BY_KEY, protectionsInGroup } from "../data/protections.js";
import { effectiveLevel, lockedLevelOf, isProtectionTicked, protectionCounts, saferRegionsApply } from "./policy.js";
import { getCompiledRules, getCompiledLevelRules } from "./apply-manager.js";
import { buildMatrix } from "./matrix-view.js";
import { effectiveRules, ruleKey } from "./matrix-model.js";
import { columnInForce, modeOfLevel } from "./content-mode.js";
import { formatRules } from "./rule-text.js";
import { loadEdits } from "./temp-store.js";
import { allowListText } from "./site-locks.js";
import { vtKeyIsSet } from "./download-settings.js";
import * as Badge from "./badge.js";
import * as Recorder from "./recorder.js";
import { parseHttpUrl, registeredDomain, tldOf } from "../util/domain.js";

const DNS_NONE_LABEL = "None";

// 5.1.0: groups are per tab (g.tab). `enabled` = the user's own tick (the checkbox); `masterOff` = the tick stays,
// but its master protection (`requires`) is unticked, so it does nothing — the page greys it out and says why.
function protectionGroups(state, level) {
  return PROTECTION_GROUPS.map((g) => {
    const items = protectionsInGroup(g).filter((x) => x.switchable !== false)   // no checkbox of its own: not listed
      .map((x) => ({ key: x.key, num: x.num, label: x.label, description: x.description, enabled: isProtectionTicked(state, x.key),
                     masterOff: !!x.requires && !isProtectionTicked(state, x.requires),
                     masterLabel: x.requires ? PROTECTION_BY_KEY[x.requires].label : null }));
    return {
      tab: g.tab,
      title: !saferRegionsApply(level) && g.titleNoSaferRegions ? g.titleNoSaferRegions : g.title,
      fromLevel: g.fromLevel,
      active: items.filter((x) => x.enabled && !x.masterOff).length,   // protections in this group that work
      total: items.length,
      items
    };
  });
}

// 5.1.3 — the popup's "This page" box: only what there is to know (each part null / false when there is nothing).
//   risk      — the site check's verdict for the tab's site (core/badge.js keeps it per tab) with its top reasons
//   tamper    — the page's tamper rating when Suspicious or worse, how many findings, and (owner, 2026-11-24) the name
//               of the most serious one (`topLabel`, data/tamper-rules.js label) so the line says WHAT was found
//   continued — "Continue once" was chosen for this site in this tab (core/navigation-guard.js)
// The most serious finding's name (most points; on equal points the one found first).
function topFindingLabel(tabId) {
  const top = pageFindings(tabId).reduce((best, f) => (!best || f.points > best.points ? f : best), null);
  return top ? TAMPER_RULE_BY_ID[top.rule].label : "";
}

async function pageBox(tabId, url, p) {
  const stored = Badge.getRisk(tabId);
  const severity = stored && p && stored.site === registeredDomain(p.host) ? stored.severity : SEVERITY.NONE;
  const local = severity !== SEVERITY.NONE ? scoreLocal(url) : null;
  const risk = severity === SEVERITY.NONE ? null
    : { severity, reasons: local ? local.signals.slice(0, POPUP_RISK_REASONS_MAX) : [] };
  const t = pageRisk(tabId);
  const tamper = t && t.armed && t.rating >= TAMPER_RATING.SUSPICIOUS     // owner 2026-11-24: watched pages only
    ? { rating: t.rating, ratingLabel: TAMPER_RATING_LABEL[t.rating], findings: t.findings, topLabel: topFindingLabel(tabId) } : null;
  const continued = !!p && Number.isInteger(tabId) && await isAllowedOnce(tabId, registeredDomain(p.host));
  return { risk, tamper, continued };
}

// 4.5.4: async — waits until the badge's per-tab state is restored (core/badge.js ready()), so a popup
// that wakes the service worker still shows the site's risk.
export async function popupModel(state, tabId, url, view = DEFAULT_MATRIX_VIEW) {
  await Badge.ready();
  if (!Object.values(MATRIX_VIEW).includes(view)) view = DEFAULT_MATRIX_VIEW;          // guard: unknown view value
  const p = parseHttpUrl(url || "");
  const host = p ? p.host : "";
  const level = p ? effectiveLevel(state, host) : state.level;
  return {
    theme: state.theme,
    contentMode: modeOfLevel(state, level),               // of the page's level (the popup's CODE | ALL switch)
    contentModes: Object.fromEntries(LEVEL_INFO.map((i) => [i.level, modeOfLevel(state, i.level)])),   // level hover text
    matrix: p && Number.isInteger(tabId) ? await matrixOf(state, tabId, host, level, view) : null,
    host,
    site: p ? registeredDomain(host) : "",
    scorable: !!p,
    inSafeZone: !!p && state.safeZone.tlds.includes(tldOf(host)),
    level, tabLevel: state.level, startupLevel: state.startupLevel,   // next version: `state` is the tab's view (core/tab-levels.js)
    lockedLevel: p ? lockedLevelOf(state, host) : null,
    levelInfo: LEVEL_INFO,
    saferRegionsRelevant: saferRegionsApply(level),   // safer-regions panel + IN/OUTSIDE label shown
    counts: protectionCounts(state, level),
    countsByLevel: Object.fromEntries(LEVEL_INFO.map((i) => [i.level, protectionCounts(state, i.level)])),   // 6.0.0: slider hover
    groups: protectionGroups(state, level),
    safeZone: { tlds: state.safeZone.tlds },
    risk: (Badge.getRisk(tabId) || {}).severity || SEVERITY.NONE,
    page: await pageBox(tabId, url, p)                 // 5.1.3
  };
}

// 6.0.0 — the matrix part of the popup model: the recorded requests of the tab replayed through the rules Chrome has.
async function matrixOf(state, tabId, host, level, view) {
  const [edits, compiled, compiledLevel] = await Promise.all([loadEdits(), getCompiledRules(), getCompiledLevelRules()]);
  return buildMatrix({ state, edits, level, pageHost: host, tabId, recorded: Recorder.getTab(tabId), view, compiled, compiledLevel });
}

function ruleLevels(r) { return r.level === ANY_LEVEL ? RULE_LEVELS : [r.level]; }   // never level 1 (Off)

// 6.0.0 — the My rules tab (from 3D Matrix): every rule in force (editable rows) with its status against the saved
// rules, plus the saved rules a temporary change removed (shown, not editable, until Save or Revert).
// inForce = the rule acts at one of its levels at least (a rule on a column CODE leaves out does nothing there).
export function rulesModel(state, edits, errors = []) {
  const saved = new Map(state.matrixRules.map((r) => [ruleKey(r), r]));
  const rows = effectiveRules(state.matrixRules, edits).map((r) => {
    const s = saved.get(ruleKey(r));
    return { ...r, status: s && s.action === r.action ? RULE_STATUS.SAVED : RULE_STATUS.TEMP,
             inForce: ruleLevels(r).some((l) => columnInForce(modeOfLevel(state, l), r.column)) };
  });
  const inForce = new Set(rows.map(ruleKey));
  const removed = state.matrixRules.filter((r) => !inForce.has(ruleKey(r))).map((r) => ({ ...r, status: RULE_STATUS.DELETED }));
  return { theme: state.theme, level: state.level, contentModes: { ...state.contentModes }, rows, removed, tempCount: edits.length,
           permanentText: formatRules(state.matrixRules), errors };
}

// 4.7.0 — the Protections panel (ui/protections.html, a full tab: no "current site" exists there,
// unlike the popup) replaces ui/options.html. It needs the protections list too, so this model now
// carries it as well — the SAME protectionGroups()/protectionCounts() the popup uses, at the
// startup level (there is no tab or site to score a level FOR on this page).
export function optionsModel(state) {
  return {
    level: state.level,
    levelInfo: LEVEL_INFO,
    counts: protectionCounts(state, state.level),
    groups: protectionGroups(state, state.level),
    dns: state.dns,
    providers: [
      ...Object.values(DNS_PROVIDER).map((p) => ({ id: p.id, label: p.label, host: p.host })),
      { id: DNS_NONE, label: DNS_NONE_LABEL, host: "" }
    ],
    allowList: allowListText(state),                 // 5.1.3: "Category: domain" lines
    downloads: downloadsModel(state)
  };
}

function downloadsModel(state) {
  const d = state.downloads;
  return {
    vtKeySet:           vtKeyIsSet(state),
    vtEnabled:          d.vtEnabled,
    notRunnableNotice:  d.notRunnableNotice,       // next version: the "don't warn me about this again" switches
    shellScriptWarning: d.shellScriptWarning,
    autoAllow:          d.autoAllow,
    autoAllowThreshold: d.autoAllowThreshold,
    fpReductionLevel:   d.fpReductionLevel,
    trustedDomains:     d.trustedDomains.slice(),
    trustAppStores:     d.trustAppStores,          // 5.1.3: the "Trust app stores" tickbox
    vtKeyInBackup:      d.vtKeyInBackup,           // next version: "Include the API key when saving settings"
    warningColor:       { ...d.warningColor },
    warningTitle:       d.warningTitle
  };
}
