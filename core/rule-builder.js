// ── core/rule-builder.js ──────────────────────────────────────────────────────
// Pure DNR rule construction: state in, rule array out. No Chrome API calls.
//
// Public interface:
//   buildDynamicRules(state, opts) — Rule[] for chrome.declarativeNetRequest.updateDynamicRules
//     opts.cdnRegexSupported  boolean — use CDN_HOST_REGEX, else the looser "*cdn*" urlFilter
//   collectRegexes(rules)          — distinct regexFilter strings (for isRegexSupported checks)
//   buildSessionRules(state, tabsByLevel, highRiskTabIds, opts) — 4.4.5 tab band: Rule[] for
//     chrome.declarativeNetRequest.updateSessionRules. Per level 2–5 that has tabs: a reset allow
//     (cancels the session-level rules in those tabs) + the SAME protection / header / level /
//     matrix rules (those of the band's level), scoped by tabId instead of initiator, all at TAB_BAND_BASE + priority.
//     4.7.0: + a SECOND band for highRiskTabIds (tabs scored phishing this session) — only
//     alsoHighRisk protections, at HIGH_RISK_TAB_BASE + priority (data/protections.js, core/policy.js).
//   buildMatrixRules(state, rules, group?) — 6.0.0: your matrix rules (rules in force) as DNR rules (see below)
//   matrixPriority(rule)           — a matrix rule's priority (also used by tests)
//
// Rules are built per rule GROUP (core/policy.js ruleGroups): the global group
// excludes every locked site; each locked group covers only its own sites.
// Rule id = GROUP_ID_STRIDE * group.index + RULE_LOCAL_ID.*
// Group kinds (core/policy.js): global · locked (initiator-scoped) · tab (4.4.5, tabId-scoped session rules).
// Level 1 locks: one allowAllRequests rule per group (4.4.5) — the whole frame tree of the site is
// allowed, nested frames included, whatever the session level is.
//
// Priority model (data/constants.js PRIORITY, higher wins):
//   matrix rules (6.0.0)  >  L5 block  >  security blocks (2,4,6,7)  >  L3 safer-regions allow
//   >  abused-TLD block (11)  >  built-in / CDN allow  >  L3/L4 level block
// 4.2: every level (3, 4, 5) targets third-party scripts + frames only (RT.CODE) — 6.0.0: unless the level's content
// mode is ALL (popup CODE | ALL), then every third-party type.
// ─────────────────────────────────────────────────────────────────────────────

import {
  LEVEL, GROUP_ID_STRIDE, RULE_LOCAL_ID as ID, PRIORITY, RT, PP_VALUE, SANDBOX_CSP_VALUE, CSP_ASK_BEFORE_CODE_VALUE, CSP_NO_WS_VALUE,
  CDN_HOST_REGEX, CDN_URL_FILTER_FALLBACK, HTTP_URL_FILTER, IP_LITERAL_REGEX, NON_STANDARD_PORT_REGEX, BYETHOST_REGEX, BUILTIN_EXEMPT_LEVELS,
  EXFIL_METHODS, FIREWALL_ADDED_TLDS_MAX,
  MATRIX_RULE_ID_BASE, MATRIX_RULES_MAX, MATRIX_ACTION, ANY_DEST, ANY_COLUMN, ANY_LEVEL, SCOPE_GLOBAL, RULE_LEVELS,
  CONTENT_MODE, COLUMN, TAB_BAND_RULES_MAX, LOG_PREFIX
} from "../data/constants.js";
import { ruleGroups, tabBandGroups, tabLevelGroups, highRiskTabGroups, isProtectionActive, isProtectionEnabled, saferRegionsApply, GROUP_KIND, allowSitesOf, effectiveLevel } from "./policy.js";
import { ruleResourceTypes, typesWithout, modeOfLevel } from "./content-mode.js";
import { registeredDomain, hostDepth } from "../util/domain.js";
import { ALLOW_CATEGORY } from "../data/allow-categories.js";
import { PROTECTION_KEY, PROTECTION_BY_KEY, WHITELIST_EXEMPT } from "../data/protections.js";
import { SCAM_HOST_DOMAINS } from "../data/scam-host-list.js";
import { SPAM_TLDS, SPAM_TLD_EXCEPTIONS } from "../data/spam-tlds.js";
import { FIREWALL_TLDS, FIREWALL_TLDS_ADDED, FIREWALL_TLD_EXCEPTIONS } from "../data/firewall-tlds.js";
import { EXFIL_CHANNELS, EXFIL_GROUP } from "../data/exfil-channels.js";
import { BUILTIN_BOTH, BUILTIN_SCRIPT_ONLY, BUILTIN_FRAME_ONLY, BUILTIN_ALL } from "../data/builtin-domains.js";
import {
  HIGH_RISK_HOSTNAMES, OWN_COMPUTER_HOSTS, LOCAL_NETWORK_NAME_DOMAINS, LOCAL_NETWORK_INITIATOR_EXEMPT,
  buildLocalNetworkIpv4Regex, buildLocalNetworkIpv6Regex
} from "../data/network-data.js";

const ARRAY_KEYS = new Set(["initiatorDomains", "excludedInitiatorDomains", "requestDomains", "excludedRequestDomains", "topDomains", "excludedTopDomains"]);

// ── Scope helpers ────────────────────────────────────────────────────────────
// Sub-resource rules are scoped by the PAGE that makes the request (initiator).
function subScope(group) {
  if (group.kind === GROUP_KIND.TAB) return tabPart(group);                 // 4.4.5: everything in these tabs
  if (group.kind === GROUP_KIND.LOCKED) return { initiatorDomains: group.sites };
  return group.sites.length ? { excludedInitiatorDomains: group.sites } : {};
}
// Top-level header rules are scoped by the page's OWN domain (request); in the tab band by the tab.
function mainScope(group) {
  if (group.kind === GROUP_KIND.TAB) return { ...tabPart(group), ...(group.sites.length ? { excludedRequestDomains: group.sites } : {}) };
  if (group.kind === GROUP_KIND.LOCKED) return { requestDomains: group.sites };
  return group.sites.length ? { excludedRequestDomains: group.sites } : {};
}
// Merges condition parts; domain arrays are concatenated and de-duplicated.
function cond(...parts) {
  const out = {};
  for (const part of parts) {
    for (const [k, v] of Object.entries(part || {})) {
      if (ARRAY_KEYS.has(k)) out[k] = [...new Set([...(out[k] || []), ...v])];
      else out[k] = v;
    }
  }
  return out;
}
// 5.1.3 — the allow list's category sites (Firewall for the network and header protections, Scam for the frames
// block): a rule for the PAGE itself (main_frame only) skips them as the request's domain; every other rule (what a
// page loads, frames included) skips requests those sites' pages start (excludedInitiatorDomains).
const MAIN_FRAME = "main_frame";
// The header rules that belong to Scam protection (blockRedirectsDialogs) — by local id (rule id % GROUP_ID_STRIDE).
const SCAM_HEADER_IDS = new Set([ID.HDR_CSP_SUB, ID.HDR_HIGH_RISK_CSP_SANDBOX]);
// blockObfuscatedEval's header rule already names its own exclusions (scoped by the page or frame itself).
function withAllowExclusions(r, sites) {
  if (!sites.length || r.id % GROUP_ID_STRIDE === ID.HDR_ASK_BEFORE_CODE) return r;
  const types = r.condition.resourceTypes || [];
  const pageOnly = types.length > 0 && types.every((t) => t === MAIN_FRAME);
  return { ...r, condition: cond(r.condition, pageOnly ? { excludedRequestDomains: sites } : { excludedInitiatorDomains: sites }) };
}

// group.priorityBase is TAB_BAND_BASE for the tab band, absent (0) for every dynamic group.
function rule(group, localId, priority, action, condition) {
  return { id: GROUP_ID_STRIDE * group.index + localId, priority: (group.priorityBase || 0) + priority, action, condition };
}
const BLOCK = Object.freeze({ type: "block" });
const ALLOW = Object.freeze({ type: "allow" });
function appendHeader(header, value) {
  return { type: "modifyHeaders", responseHeaders: [{ header, operation: "append", value }] };
}

// 4.6.0 — data exfiltration: one block rule per channel of `channelGroup` (data/exfil-channels.js), on every
// sub-resource request, except from the channel's own service. `pageScope` narrows which pages it applies to.
function exfilRules(group, channelGroup, pageScope) {
  return EXFIL_CHANNELS.filter((c) => c.group === channelGroup).map((c) =>
    rule(group, c.ruleLocalId, PRIORITY.SECURITY_BLOCK, BLOCK, cond(subScope(group), pageScope, {
      requestDomains: [...c.requestDomains], excludedInitiatorDomains: [...c.ownDomains], resourceTypes: [...RT.ALL_SUB],
      ...(c.urlFilter ? { urlFilter: c.urlFilter } : {})
    })));
}

// Pages exempt from an OUTSIDE_SAFER_REGIONS protection that is a REQUEST rule (scoped by the page = initiator):
// safer regions at SAFER_REGIONS_LEVELS (level 3) and the built-in whitelist at BUILTIN_EXEMPT_LEVELS (3, 4) —
// the same two exemptions headerRules() applies by the page's own domain.
function outsideSaferInitiators(L, safeTlds) {
  return cond(
    saferRegionsApply(L) && safeTlds.length ? { excludedInitiatorDomains: safeTlds } : {},
    BUILTIN_EXEMPT_LEVELS.includes(L) && BUILTIN_ALL.length ? { excludedInitiatorDomains: BUILTIN_ALL } : {}
  );
}

// 4.7.0 — shared by protectionRules()/headerRules(): for an ordinary group, the usual level gate;
// for a `highRiskOnly` group (core/policy.js highRiskTabGroups — this tab was scored phishing this
// session), ONLY a protection with alsoHighRisk runs, and it runs regardless of level/safer regions.
function onFor(state, group, L) {
  return (key) => {
    if (group.highRiskOnly) { const p = PROTECTION_BY_KEY[key]; return !!(p && p.alsoHighRisk) && isProtectionEnabled(state, key); }
    return isProtectionActive(state, key, L);
  };
}

// 4.7.0 — alsoHighRisk's STATIC half (data/network-data.js HIGH_RISK_HOSTNAMES — unconditional on
// level, same pattern as the pre-existing protection-9 HDR_HIGH_RISK rule): the hosts this GROUP
// covers (global = every high-risk host not locked elsewhere; locked = this group's own sites).
// 5.0.5 — blockWebsockets/blockWebtransport/blockWebAssembly as a network block, next to their page mechanism (CSP header / page script), which
// cannot reach a worker loaded from its own URL or a shared worker (tested: a third-party WebSocket and WebAssembly
// got through from both at level 4). One table for the level-gated rules and the static high-risk half.
const NET_BLOCKS = Object.freeze([
  Object.freeze({ key: PROTECTION_KEY.BLOCK_WEBSOCKETS,   id: ID.NET_WS,   hrId: ID.NET_HIGH_RISK_WS,   match: Object.freeze({ resourceTypes: ["websocket"] }) }),
  Object.freeze({ key: PROTECTION_KEY.BLOCK_WEBTRANSPORT, id: ID.NET_WT,   hrId: ID.NET_HIGH_RISK_WT,   match: Object.freeze({ resourceTypes: ["webtransport"] }) })
]);   // next version: blockWebAssembly's network rule removed with the protection
const THIRD_PARTY = Object.freeze({ domainType: "thirdParty" });
// Next version (owner 2026-12-25): contact with the user's own computer is Chrome's question, not a block of ours.
const NOT_OWN_COMPUTER = Object.freeze({ excludedRequestDomains: OWN_COMPUTER_HOSTS });

function staticHighRiskHosts(group) {
  return group.kind === GROUP_KIND.LOCKED
    ? HIGH_RISK_HOSTNAMES.filter((h) => group.sites.includes(h))
    : group.highRiskOnly ? [] : HIGH_RISK_HOSTNAMES.filter((h) => !group.sites.includes(h));   // global and tab groups
}
// The tabs of a tab group and — next version — the sites in them: a site lock's band only on its sites, a tab's own level
// not on locked sites (core/policy.js). {} for every other group.
function tabPart(group) {
  if (group.kind !== GROUP_KIND.TAB) return {};
  const part = { tabIds: group.tabIds };
  if (group.topDomains && group.topDomains.length) part.topDomains = group.topDomains;
  if (group.excludedTopDomains && group.excludedTopDomains.length) part.excludedTopDomains = group.excludedTopDomains;
  return part;
}

// Next version (owner 2026-12-04) — the built-in whitelist on an "on every site" row, at BUILTIN_EXEMPT_LEVELS (2 and 3,
// never 4 or 5), as the row's `whitelist` says (data/protections.js WHITELIST_EXEMPT). Ported from Safe Surfing
// Sentinel core/rule-builder.js whitelistPart() — the same rule as 3D Matrix core/protection-rules.js (C21).
function whitelistPart(key, L) {
  if (!BUILTIN_EXEMPT_LEVELS.includes(L) || !BUILTIN_ALL.length) return {};
  const how = PROTECTION_BY_KEY[key] && PROTECTION_BY_KEY[key].whitelist;
  if (how === WHITELIST_EXEMPT.REQUEST) return { excludedRequestDomains: [...BUILTIN_ALL] };   // requests to it
  if (how === WHITELIST_EXEMPT.PAGE) return { excludedInitiatorDomains: [...BUILTIN_ALL] };    // its own pages
  return {};
}

// 6.3.2 (owner 2026-12-30) — third-party blocks by TLD use our own version of HaGeZi's list (data/firewall-tlds.js): one
// rule for HaGeZi's TLDs, and one rule PER TLD we added, because a site on such a TLD may still load from its own TLD
// (excludedTopDomains: the site in the address bar, so it holds inside frames too). Data sent to abused TLDs, safer
// regions and the site warnings keep HaGeZi's own list (data/spam-tlds.js).
function firewallTldRules(group, base, exempt, resourceTypes, hageziId, addedFirstId) {
  function block(localId, match) {
    return rule(group, localId, PRIORITY.SPAM_TLD_BLOCK, BLOCK,
      cond(base, { excludedRequestDomains: [...FIREWALL_TLD_EXCEPTIONS] }, exempt, match, { resourceTypes: [...resourceTypes] }));
  }
  return [
    block(hageziId, { requestDomains: [...FIREWALL_TLDS] }),
    ...FIREWALL_TLDS_ADDED.slice(0, FIREWALL_ADDED_TLDS_MAX).map((tld, i) => block(addedFirstId + i, { requestDomains: [tld], excludedTopDomains: [tld] }))
  ];
}

// ── Protection rules (DNR / header mechanisms) ───────────────────────────────
function protectionRules(state, group, safeTlds) {
  const L = group.level;
  const on = onFor(state, group, L);
  const sub = subScope(group);
  const rules = [];

  if (on(PROTECTION_KEY.BLOCK_WEB_BUNDLES)) {                                           // 2
    rules.push(rule(group, ID.WEBBUNDLE, PRIORITY.SECURITY_BLOCK, BLOCK, cond(sub, whitelistPart(PROTECTION_KEY.BLOCK_WEB_BUNDLES, L), { resourceTypes: ["webbundle"] })));
  }
  if (on(PROTECTION_KEY.BLOCK_LOCAL_NETWORK)) {                                         // 4
    const base = cond(sub, { domainType: "thirdParty", resourceTypes: [...RT.ALL_SUB], excludedInitiatorDomains: [...LOCAL_NETWORK_INITIATOR_EXEMPT] });
    rules.push(rule(group, ID.LOCALNET_NAMES, PRIORITY.LOCALNET_BLOCK, BLOCK, cond(base, { requestDomains: [...LOCAL_NETWORK_NAME_DOMAINS] })));
    rules.push(rule(group, ID.LOCALNET_IPV4,  PRIORITY.LOCALNET_BLOCK, BLOCK, cond(base, { regexFilter: buildLocalNetworkIpv4Regex(), isUrlFilterCaseSensitive: false })));
    rules.push(rule(group, ID.LOCALNET_IPV6,  PRIORITY.LOCALNET_BLOCK, BLOCK, cond(base, { regexFilter: buildLocalNetworkIpv6Regex(), isUrlFilterCaseSensitive: false })));
  }
  if (on(PROTECTION_KEY.BLOCK_SUSPICIOUS_3P)) {                                         // 6
    const tp = cond(sub, { domainType: "thirdParty" }, NOT_OWN_COMPUTER, whitelistPart(PROTECTION_KEY.BLOCK_SUSPICIOUS_3P, L));
    rules.push(rule(group, ID.SUSP_IP,         PRIORITY.SECURITY_BLOCK, BLOCK, cond(tp, { regexFilter: IP_LITERAL_REGEX, isUrlFilterCaseSensitive: false })));
    rules.push(rule(group, ID.SUSP_PORT_BLOCK, PRIORITY.SECURITY_BLOCK, BLOCK, cond(tp, { regexFilter: NON_STANDARD_PORT_REGEX, isUrlFilterCaseSensitive: false })));
    // Owner decision 2026-11-26 (ported from Safe Surfing Sentinel 1.0.2): the Kees1958-list hard block
    // (ID.SUSP_HOSTING; its list file data/suspicious-hosting.js was deleted in 5.1.11) is gone — a domain on that list is now a risk-score
    // signal ONLY (lib/downloadsentinel/util/HostList.js already scores the same source this way for the
    // site-visit and download warnings — core/site-scorer.js, core/download-guard.js — unchanged), same
    // as every other domain-reputation list. A domain-list hit names a shared platform, not something
    // about this specific request, so it no longer earns an outright block here.
    rules.push(rule(group, ID.SUSP_HOSTING_REGEX, PRIORITY.SECURITY_BLOCK, BLOCK, cond(tp, { regexFilter: BYETHOST_REGEX, isUrlFilterCaseSensitive: false, resourceTypes: [...RT.CODE_AND_LIVE] })));
  }
  if (on(PROTECTION_KEY.BLOCK_3P_HTTP)) {   // next version (owner 2026-12-07): 3P scripts and frames only — Chrome itself blocks or upgrades the rest
    rules.push(rule(group, ID.HTTP_3P, PRIORITY.SECURITY_BLOCK, BLOCK, cond(sub, NOT_OWN_COMPUTER, whitelistPart(PROTECTION_KEY.BLOCK_3P_HTTP, L), { urlFilter: HTTP_URL_FILTER, domainType: "thirdParty", resourceTypes: [...RT.CODE] })));
  }
  // Abused TLDs and suspicious domains (next version, owner 2026-12-04 — the same in Safe Surfing Sentinel and 3D Matrix):
  // two rows per list, each its own switch — scripts and frames · WebSocket and WebTransport — at EVERY level from 2
  // (the old split, live connections at levels 2–3 only, and the "not at level 5" exception are gone). No WebAssembly
  // rule any more (blockWasmDubious removed).
  const thirdParty = cond(sub, THIRD_PARTY);
  if (on(PROTECTION_KEY.BLOCK_ABUSED_TLDS)) {
    rules.push(...firewallTldRules(group, thirdParty, whitelistPart(PROTECTION_KEY.BLOCK_ABUSED_TLDS, L), RT.CODE, ID.SPAM_TLD_BLOCK, ID.ADDED_TLD_CODE_FIRST));
  }
  if (on(PROTECTION_KEY.BLOCK_ABUSED_TLDS_LIVE)) {
    rules.push(...firewallTldRules(group, thirdParty, whitelistPart(PROTECTION_KEY.BLOCK_ABUSED_TLDS_LIVE, L), RT.LIVE, ID.SPAM_TLD_LIVE, ID.ADDED_TLD_LIVE_FIRST));
  }
  const suspicious = cond(sub, THIRD_PARTY, { requestDomains: [...SCAM_HOST_DOMAINS] });
  if (SCAM_HOST_DOMAINS.length && on(PROTECTION_KEY.BLOCK_SUSPICIOUS_DOMAINS)) {
    rules.push(rule(group, ID.SUSP_DOMAIN_CODE, PRIORITY.SPAM_TLD_BLOCK, BLOCK, cond(suspicious, whitelistPart(PROTECTION_KEY.BLOCK_SUSPICIOUS_DOMAINS, L), { resourceTypes: [...RT.CODE] })));
  }
  if (SCAM_HOST_DOMAINS.length && on(PROTECTION_KEY.BLOCK_SUSPICIOUS_DOMAINS_LIVE)) {
    rules.push(rule(group, ID.SUSP_DOMAIN_LIVE, PRIORITY.SPAM_TLD_BLOCK, BLOCK, cond(suspicious, whitelistPart(PROTECTION_KEY.BLOCK_SUSPICIOUS_DOMAINS_LIVE, L), { resourceTypes: [...RT.LIVE] })));
  }
  // Data SENT (EXFIL_METHODS) to an abused TLD / a suspicious domain: blocked, and core/exfil-guard.js opens the site
  // warning (data/exfil-channels.js ABUSED_TLDS / SUSPICIOUS_DOMAINS channels, by rule id) — as for messaging bots.
  const sends = cond(sub, THIRD_PARTY, { resourceTypes: [...RT.ALL_SUB], requestMethods: [...EXFIL_METHODS] });
  if (on(PROTECTION_KEY.BLOCK_EXFIL_ABUSED_TLDS)) {
    rules.push(rule(group, ID.EXFIL_ABUSED_TLD, PRIORITY.SECURITY_BLOCK, BLOCK, cond(sends, whitelistPart(PROTECTION_KEY.BLOCK_EXFIL_ABUSED_TLDS, L),
      { requestDomains: [...SPAM_TLDS], excludedRequestDomains: [...SPAM_TLD_EXCEPTIONS] })));
  }
  if (SCAM_HOST_DOMAINS.length && on(PROTECTION_KEY.BLOCK_EXFIL_SUSPICIOUS_DOMAINS)) {
    rules.push(rule(group, ID.EXFIL_SUSP_DOMAIN, PRIORITY.SECURITY_BLOCK, BLOCK, cond(sends, whitelistPart(PROTECTION_KEY.BLOCK_EXFIL_SUSPICIOUS_DOMAINS, L),
      { requestDomains: [...SCAM_HOST_DOMAINS] })));
  }
  // 31–33 (5.0.5): the network half of the level-4–5 blocks (NET_BLOCKS above) — same exemptions as their page half
  // (outside safer regions, built-in whitelist at its levels), scoped by the requester so a worker counts as its page.
  const netScope = cond(sub, outsideSaferInitiators(L, safeTlds), THIRD_PARTY);
  for (const b of NET_BLOCKS) if (on(b.key)) rules.push(rule(group, b.id, PRIORITY.SECURITY_BLOCK, BLOCK, cond(netScope, b.match)));
  if (on(PROTECTION_KEY.BLOCK_EXFIL_MESSAGING_BOTS)) {                                                                       // every site
    rules.push(...exfilRules(group, EXFIL_GROUP.MESSAGING_BOTS, whitelistPart(PROTECTION_KEY.BLOCK_EXFIL_MESSAGING_BOTS, L)));
  }
  if (on(PROTECTION_KEY.BLOCK_EXFIL_WEB_SERVICES)) {                                                                          // outside safer regions
    rules.push(...exfilRules(group, EXFIL_GROUP.WEB_SERVICES, outsideSaferInitiators(L, safeTlds)));
  }
  // 4.7.0 — alsoHighRisk STATIC half (not gated by L/safer regions): the PAGE is one of the fixed
  // high-risk hosts, so blockExfilWebServices applies to it regardless of the slider. Own rule ids
  // (EXFIL_FORM_MAIL_HR/EXFIL_AUTOMATION_HR) — exfilRules()'s own ids already belong to the ordinary
  // (level-gated) rule above and would collide if reused with a different condition in the same group.
  if (!group.highRiskOnly && isProtectionEnabled(state, PROTECTION_KEY.BLOCK_EXFIL_WEB_SERVICES) && PROTECTION_BY_KEY[PROTECTION_KEY.BLOCK_EXFIL_WEB_SERVICES].alsoHighRisk) {
    const hrHosts = staticHighRiskHosts(group);
    const HR_LOCAL_ID = Object.freeze({ [ID.EXFIL_FORM_MAIL]: ID.EXFIL_FORM_MAIL_HR, [ID.EXFIL_AUTOMATION]: ID.EXFIL_AUTOMATION_HR });
    if (hrHosts.length) {
      // hrHosts is already the exact scope (the high-risk subset of THIS group's sites, or of every
      // unlocked site for the global group) — built standalone, not merged through subScope(group)'s
      // own domain lists, which would union initiatorDomains back up to the whole lock group.
      rules.push(...EXFIL_CHANNELS.filter((c) => c.group === EXFIL_GROUP.WEB_SERVICES).map((c) =>
        rule(group, HR_LOCAL_ID[c.ruleLocalId], PRIORITY.SECURITY_BLOCK, BLOCK, {
          initiatorDomains: hrHosts, ...tabPart(group),
          requestDomains: [...c.requestDomains], excludedInitiatorDomains: [...c.ownDomains], resourceTypes: [...RT.ALL_SUB],
          ...(c.urlFilter ? { urlFilter: c.urlFilter } : {})
        })));
    }
  }
  // 5.0.5 — static high-risk half of 31–33 (the page is a fixed high-risk host: active regardless of level), next to
  // blockWebsockets's HDR_HIGH_RISK_CSP_WS. Standalone scope, as for the exfil rules above.
  if (!group.highRiskOnly) {
    const hrHosts = staticHighRiskHosts(group);
    if (hrHosts.length) {
      for (const b of NET_BLOCKS) {
        if (isProtectionEnabled(state, b.key) && PROTECTION_BY_KEY[b.key].alsoHighRisk)
          rules.push(rule(group, b.hrId, PRIORITY.SECURITY_BLOCK, BLOCK, cond({ initiatorDomains: hrHosts }, tabPart(group), THIRD_PARTY, b.match)));
      }
    }
  }
  return rules.map((r) => withAllowExclusions(r, allowSitesOf(state, ALLOW_CATEGORY.FIREWALL)));   // 5.1.3: Firewall sites
}

// ── Header rules (blockScpPrivacy/blockScpSecurity, blockRedirectsDialogs, blockWebsockets) ─────────────────────────────────
function headerRules(state, group, safeTlds) {
  const firewallSites = allowSitesOf(state, ALLOW_CATEGORY.FIREWALL);   // 5.1.3
  const scamSites = allowSitesOf(state, ALLOW_CATEGORY.SCAM);
  const L = group.level;
  const on = onFor(state, group, L);
  const rules = [];
  // Two independent exemptions from blockScpPrivacy/blockScpSecurity/blockSensorsNfc/blockRedirectsDialogs, merged (cond() unions the domain
  // arrays): safer regions (TLD list, level 3 only — levels 4–5 deliberately ignore it) and the
  // built-in whitelist (0.2.4: same levels as its 3P content allow, 3 and 4, never 5 — user
  // request: a built-in host is trusted on a FIRST-PARTY visit too, not just as a 3P embed).
  const outsideSafe = cond(
    saferRegionsApply(L) && safeTlds.length ? { excludedRequestDomains: safeTlds } : {},
    BUILTIN_EXEMPT_LEVELS.includes(L) && BUILTIN_ALL.length ? { excludedRequestDomains: BUILTIN_ALL } : {}
  );

  // 15–17: one combined Permissions-Policy value (outside safer regions at level 3).
  const pp = [];
  if (on(PROTECTION_KEY.BLOCK_SCP_PRIVACY))  pp.push(PP_VALUE.PRIVACY);
  if (on(PROTECTION_KEY.BLOCK_SCP_SECURITY)) pp.push(PP_VALUE.SECURITY);
  // In a tab: the page's own headers and those of its frames come from two groups (partOfTab() below).
  if (pp.length) {
    const action = appendHeader("Permissions-Policy", pp.join(", "));
    rules.push(rule(group, ID.HDR_PP_MAIN, PRIORITY.HEADERS, action, cond(mainScope(group), outsideSafe, { resourceTypes: ["main_frame"] })));
    rules.push(rule(group, ID.HDR_PP_SUB,  PRIORITY.HEADERS, action, cond(subScope(group),  outsideSafe, { resourceTypes: ["sub_frame"] })));
  }
  // blockRedirectsDialogs: sandbox CSP on FRAMES (levels 4–5 since 5.2.1, owner; was level 3 outside safer regions). 5.1.3 (owner): no longer on the
  // top page — a sandboxed top page loses its own "Leave site?" prompt, print() and dialogs, and its popups inherit
  // the sandbox; top-page dialog spam is Scam protection's dialog part (every site from level 2).
  if (on(PROTECTION_KEY.BLOCK_REDIRECTS_DIALOGS)) {
    const action = appendHeader("Content-Security-Policy", SANDBOX_CSP_VALUE);
    rules.push(rule(group, ID.HDR_CSP_SUB,  PRIORITY.HEADERS, action, cond(subScope(group),  outsideSafe, { resourceTypes: ["sub_frame"] })));
  }
  // 4.7.0 — 29: WebSocket-blocking CSP (level 4–5 only — see PROTECTION_GROUPS' third entry; outsideSafe is
  // always {} there, since saferRegionsApply(L) is false from level 4 up, so this runs on every site once
  // active, same as the Permissions-Policy/sandbox rules above). A second rule here for blockInlineScripts (strict
  // script-src CSP) was
  // removed in 4.7.6 — see data/protections.js for why.
  if (on(PROTECTION_KEY.BLOCK_WEBSOCKETS)) {
    const action = appendHeader("Content-Security-Policy", CSP_NO_WS_VALUE);
    rules.push(rule(group, ID.HDR_CSP_WS_MAIN, PRIORITY.HEADERS, action, cond(mainScope(group), outsideSafe, { resourceTypes: ["main_frame"] })));
    rules.push(rule(group, ID.HDR_CSP_WS_SUB, PRIORITY.HEADERS, action, cond(subScope(group), outsideSafe, { resourceTypes: ["sub_frame"] })));
    // 5.0.5 — and on script responses the page requests (scoped by that page, the requester): a worker takes its
    // CSP from its own script, so this is what reaches a shared worker — Chrome does not show a shared worker's
    // WebSocket to extensions at all (tested), so the network rule (ID.NET_WS) cannot. Ordinary scripts ignore it.
    rules.push(rule(group, ID.HDR_CSP_WS_SCRIPT, PRIORITY.HEADERS, action, cond(subScope(group), outsideSaferInitiators(L, safeTlds), { resourceTypes: ["script"] })));
  }
  // blockObfuscatedEval (next version): the header that makes Chrome ask the page script. This header alone decides where
  // the check works, so it can differ per tab; the script itself is on every page that could get it (core/script-builder.js
  // headerDecides) and does nothing without it. Safer regions and the whitelist go by the page or frame ITSELF.
  if (on(PROTECTION_KEY.BLOCK_OBFUSCATED_EVAL)) {
    rules.push(rule(group, ID.HDR_ASK_BEFORE_CODE, PRIORITY.HEADERS, appendHeader("Content-Security-Policy-Report-Only", CSP_ASK_BEFORE_CODE_VALUE),
      cond(mainScope(group), outsideSafe, firewallSites.length ? { excludedRequestDomains: firewallSites } : {}, { resourceTypes: ["main_frame", "sub_frame"] })));
  }
  // (5.1.3: the former blockHighRiskEval rule here — privacy + security Permissions-Policy on high-risk sites — is gone
  // with that protection; blockScpPrivacy/-Security's alsoHighRisk rules below give the same headers there.)
  // 4.7.0 — alsoHighRisk STATIC half (17/18/19/21/29): a fixed high-risk host gets these headers
  // regardless of level/safer regions. Next version: also in a level's tab band, whose reset allow cancels the global copy.
  // Not for the highRiskOnly TAB group: it already got the DYNAMIC half above via onFor()'s override.
  if (!group.highRiskOnly) {
    const hrHosts = staticHighRiskHosts(group);
    if (hrHosts.length) {
      const hrCond = { requestDomains: hrHosts, ...tabPart(group), resourceTypes: ["main_frame", "sub_frame"] };
      const hrPp = [];
      if (isProtectionEnabled(state, PROTECTION_KEY.BLOCK_SCP_PRIVACY)  && PROTECTION_BY_KEY[PROTECTION_KEY.BLOCK_SCP_PRIVACY].alsoHighRisk)  hrPp.push(PP_VALUE.PRIVACY);
      if (isProtectionEnabled(state, PROTECTION_KEY.BLOCK_SCP_SECURITY) && PROTECTION_BY_KEY[PROTECTION_KEY.BLOCK_SCP_SECURITY].alsoHighRisk) hrPp.push(PP_VALUE.SECURITY);
      if (hrPp.length) rules.push(rule(group, ID.HDR_HIGH_RISK_PP, PRIORITY.HEADERS, appendHeader("Permissions-Policy", hrPp.join(", ")), hrCond));
      if (isProtectionEnabled(state, PROTECTION_KEY.BLOCK_REDIRECTS_DIALOGS) && PROTECTION_BY_KEY[PROTECTION_KEY.BLOCK_REDIRECTS_DIALOGS].alsoHighRisk)
        rules.push(rule(group, ID.HDR_HIGH_RISK_CSP_SANDBOX, PRIORITY.HEADERS, appendHeader("Content-Security-Policy", SANDBOX_CSP_VALUE),
          { ...hrCond, resourceTypes: ["sub_frame"] }));                              // 5.1.3: frames only, as above
      if (isProtectionEnabled(state, PROTECTION_KEY.BLOCK_WEBSOCKETS) && PROTECTION_BY_KEY[PROTECTION_KEY.BLOCK_WEBSOCKETS].alsoHighRisk) {
        rules.push(rule(group, ID.HDR_HIGH_RISK_CSP_WS, PRIORITY.HEADERS, appendHeader("Content-Security-Policy", CSP_NO_WS_VALUE), hrCond));
        rules.push(rule(group, ID.HDR_HIGH_RISK_CSP_WS_SCRIPT, PRIORITY.HEADERS, appendHeader("Content-Security-Policy", CSP_NO_WS_VALUE),
          { initiatorDomains: hrHosts, ...tabPart(group), resourceTypes: ["script"] }));                       // 5.0.5 — see HDR_CSP_WS_SCRIPT
      }
      // BLOCK_INLINE_SCRIPTS's alsoHighRisk rule (HDR_HIGH_RISK_CSP_STRICT) removed in 4.7.6 along with the
      // protection itself — see data/protections.js.
    }
  }
  // 5.1.3: the frames block belongs to Scam protection, the rest to the Firewall — each skips its allow-list sites.
  return partOfTab(group, rules).map((r) => withAllowExclusions(r, SCAM_HEADER_IDS.has(r.id % GROUP_ID_STRIDE) ? scamSites : firewallSites));
}

// Next version: the header rules of a tab come in two parts, so a header is never appended twice —
//   pageOnly group (tabLevelGroups)  the page itself (main_frame), for tabs with a level of their own
//   every other tab group            everything inside the page; the page itself has its headers from the pageOnly group,
//                                    or by address (the dynamic groups)
// The high-risk band has no such twin and keeps both.
function partOfTab(group, rules) {
  if (group.kind !== GROUP_KIND.TAB || group.highRiskOnly) return rules;
  function wanted(type) { return (type === MAIN_FRAME) === !!group.pageOnly; }
  return rules.map((r) => ({ ...r, condition: { ...r.condition, resourceTypes: r.condition.resourceTypes.filter(wanted) } }))
    .filter((r) => r.condition.resourceTypes.length);
}

// ── Level (third-party) rules ────────────────────────────────────────────────
// 6.0.0: the built-in whitelist covers what the level blocks in its content mode (CODE: scripts + frames, ALL: every
// type); "script only" hosts: everything but frames, "frame only": everything but scripts.
function builtinAllowRules(group, mode) {
  const sub = subScope(group);
  const tp = { domainType: "thirdParty" };
  const out = [];
  if (BUILTIN_BOTH.length)        out.push(rule(group, ID.BUILTIN_ALLOW_BOTH,   PRIORITY.BUILTIN_ALLOW, ALLOW, cond(sub, tp, { requestDomains: [...BUILTIN_BOTH],        resourceTypes: ruleResourceTypes(mode, ANY_COLUMN) })));
  if (BUILTIN_SCRIPT_ONLY.length) out.push(rule(group, ID.BUILTIN_ALLOW_SCRIPT, PRIORITY.BUILTIN_ALLOW, ALLOW, cond(sub, tp, { requestDomains: [...BUILTIN_SCRIPT_ONLY], resourceTypes: typesWithout(mode, COLUMN.FRAME) })));
  if (BUILTIN_FRAME_ONLY.length)  out.push(rule(group, ID.BUILTIN_ALLOW_FRAME,  PRIORITY.BUILTIN_ALLOW, ALLOW, cond(sub, tp, { requestDomains: [...BUILTIN_FRAME_ONLY],  resourceTypes: typesWithout(mode, COLUMN.SCRIPT) })));
  return out;
}

// 6.0.0: what a level blocks follows its content mode (state.contentModes, the popup's CODE | ALL — owner default CODE:
// third-party scripts + frames, as before); its exemptions (safer regions, cdn hosts, whitelist) cover the same types.
function levelRules(group, safeTlds, opts, mode) {
  const types = ruleResourceTypes(mode, ANY_COLUMN);
  const L = group.level;
  const sub = subScope(group);
  const tp = { domainType: "thirdParty" };
  const rules = [];
  if (L < LEVEL.MILD) return rules;

  if (L === LEVEL.STRICT) {                                              // L5: no exceptions
    rules.push(rule(group, ID.L5_BLOCK_CODE, PRIORITY.STRICT_BLOCK, BLOCK, cond(sub, tp, { resourceTypes: [...types] })));
    return rules;
  }
  // (L2+ abused-TLD block = blockAbusedTlds, built in protectionRules.)

  if (L === LEVEL.SMART) {
    rules.push(rule(group, ID.L3_BLOCK_CODE, PRIORITY.LEVEL_BLOCK, BLOCK, cond(sub, tp, { resourceTypes: [...types] })));
    if (saferRegionsApply(L) && safeTlds.length) {
      rules.push(rule(group, ID.SAFEZONE_ALLOW, PRIORITY.SAFEZONE_ALLOW, ALLOW, cond(sub, tp, { requestDomains: safeTlds, resourceTypes: [...types] })));
    }
    if (BUILTIN_EXEMPT_LEVELS.includes(L)) rules.push(...builtinAllowRules(group, mode));   // whitelist: levels 2–3 only (owner 2026-12-04)
  }

  if (L === LEVEL.HIGH) {
    rules.push(rule(group, ID.L4_BLOCK_CODE, PRIORITY.LEVEL_BLOCK, BLOCK, cond(sub, tp, { resourceTypes: [...types] })));
    const cdnMatch = opts.cdnRegexSupported
      ? { regexFilter: CDN_HOST_REGEX, isUrlFilterCaseSensitive: false }
      : { urlFilter: CDN_URL_FILTER_FALLBACK };
    rules.push(rule(group, ID.CDN_ALLOW, PRIORITY.CDN_ALLOW, ALLOW, cond(sub, tp, cdnMatch, { resourceTypes: [...types] })));
    if (BUILTIN_EXEMPT_LEVELS.includes(L)) rules.push(...builtinAllowRules(group, mode));   // whitelist: levels 2–3 only (owner 2026-12-04)
  }
  return rules;
}

// ── Matrix rules (6.0.0, from 3D Matrix core/rule-builder.js) ─────────────────
// rules = the rules in force (state.matrixRules overlaid with the temporary changes — core/apply-manager.js). One DNR
// rule per rule and content mode:
//   dest host     → requestDomains [dest] (its subdomains inherit; deeper rules win by priority)
//   dest ANY_DEST → domainType thirdParty (column header: every third party)
//   site scope    → topDomains [site] (the TAB's top page — frames inside the page follow its rules)
//   global scope  → excludedTopDomains [the dest's own site]: a global rule never touches a site's own content
//   level 2–5     → only on the pages that have that level now (pagesAtLevels); ANY_LEVEL: every page at levels 2–5
//   resourceTypes → the column's types as the page level's content mode allows (a rule on a column the mode leaves
//                   out is not given to Chrome for those pages)
// group = a tab-band group (4.4.5): its reset allow outranks every dynamic rule in those tabs, so the band carries its
// own copy of the matrix rules that count at the band's level (tabIds scope, TAB_BAND_BASE priority, own id range).
export function matrixPriority(r) {
  const depth = r.dest === ANY_DEST ? 0 : hostDepth(r.dest);                  // capped at MATRIX_DEPTH_MAX (util/domain.js)
  return PRIORITY.MATRIX_BASE
    + (r.scope === SCOPE_GLOBAL ? 0 : PRIORITY.MATRIX_SITE_SCOPE_STEP)
    + depth * PRIORITY.MATRIX_DEPTH_STEP
    + (r.column === ANY_COLUMN ? 0 : PRIORITY.MATRIX_COLUMN_BONUS)
    + (r.level === ANY_LEVEL ? 0 : PRIORITY.MATRIX_LEVEL_BONUS);
}

function ruleLevelsOf(r) { return (r.level === ANY_LEVEL ? RULE_LEVELS : [r.level]).filter((l) => RULE_LEVELS.includes(l)); }

// Where a rule may act when it counts at `levels`: the pages whose effective level is one of them. Returns the extra
// page condition, or null when no page has such a level right now (the rule is then left out until one does).
function pagesAtLevels(scope, levels, state) {
  if (scope !== SCOPE_GLOBAL) return levels.includes(effectiveLevel(state, scope)) ? {} : null;
  if (levels.includes(state.level)) {
    const lockedElsewhere = state.siteLocksOrder.filter((site) => !levels.includes(state.siteLocks[site]));
    return lockedElsewhere.length ? { excludedTopDomains: lockedElsewhere } : {};
  }
  const lockedAt = state.siteLocksOrder.filter((site) => levels.includes(state.siteLocks[site]));
  return lockedAt.length ? { topDomains: lockedAt } : null;
}

// One entry per content mode among the rule's levels: { types, pages }.
function placementsOf(r, state) {
  const levels = ruleLevelsOf(r);
  const out = [];
  for (const mode of Object.values(CONTENT_MODE)) {
    const atMode = levels.filter((l) => modeOfLevel(state, l) === mode);
    const types = atMode.length ? ruleResourceTypes(mode, r.column) : null;
    const pages = types ? pagesAtLevels(r.scope, atMode, state) : null;
    if (pages) out.push({ types, pages });
  }
  return out;
}

function matrixCondition(r, pages, types) {
  const c = { resourceTypes: [...types] };
  if (r.dest === ANY_DEST) c.domainType = "thirdParty";
  else c.requestDomains = [r.dest];
  if (r.scope !== SCOPE_GLOBAL) c.topDomains = [r.scope];
  else if (pages.topDomains) c.topDomains = [...pages.topDomains];
  const excluded = [...(pages.excludedTopDomains || [])];
  if (r.scope === SCOPE_GLOBAL && r.dest !== ANY_DEST) excluded.push(registeredDomain(r.dest));
  if (excluded.length) c.excludedTopDomains = [...new Set(excluded)];
  return c;
}

function matrixRule(id, r, condition, priorityBase) {
  return { id, priority: priorityBase + matrixPriority(r), action: r.action === MATRIX_ACTION.ALLOW ? ALLOW : BLOCK, condition };
}

export function buildMatrixRules(state, rules = state.matrixRules, group = null) {
  const out = [];
  const idBase = MATRIX_RULE_ID_BASE + (group ? group.index * MATRIX_RULES_MAX : 0);
  for (const r of rules) {
    if (out.length >= MATRIX_RULES_MAX) break;                                   // guard: never overflow the band
    if (group) {                                                                 // tab band: the band level's rules
      if (!ruleLevelsOf(r).includes(group.level)) continue;
      const types = ruleResourceTypes(modeOfLevel(state, group.level), r.column);
      if (!types) continue;
      if (group.topDomains && r.scope !== SCOPE_GLOBAL && !group.topDomains.includes(registeredDomain(r.scope))) continue;   // a rule of another site
      const condition = { ...matrixCondition(r, group, types), tabIds: group.tabIds };
      out.push(matrixRule(idBase + out.length, r, condition, group.priorityBase));
      continue;
    }
    for (const { types, pages } of placementsOf(r, state)) {
      if (out.length >= MATRIX_RULES_MAX) break;                                 // guard
      out.push(matrixRule(idBase + out.length, r, matrixCondition(r, pages, types), 0));
    }
  }
  return out;
}

// ── Level 1 lock: allowAllRequests (4.4.5) ───────────────────────────────────
// Scoped by the page's OWN domain (requestDomains + main_frame): Chrome then allows every request of
// that page's frame tree — the nested frames' requests too, which an initiator-scoped rule never saw.
function allowAllRules(group) {
  if (group.kind !== GROUP_KIND.LOCKED || group.level !== LEVEL.ALLOW_ALL || !group.sites.length) return [];
  return [rule(group, ID.ALLOW_ALL_REQUESTS, PRIORITY.ALLOW_ALL_REQUESTS, { type: "allowAllRequests" },
    { requestDomains: [...group.sites], resourceTypes: ["main_frame"] })];
}

// ── Public ───────────────────────────────────────────────────────────────────
export function buildDynamicRules(state, opts = {}) {
  const safeTlds = state.safeZone.tlds.slice();
  const rules = [];
  for (const group of ruleGroups(state)) {
    if (group.level < LEVEL.MILD) { rules.push(...allowAllRules(group)); continue; }   // L1 = no block rules; a locked L1 site is allowed outright
    rules.push(...protectionRules(state, group, safeTlds));
    rules.push(...headerRules(state, group, safeTlds));
    rules.push(...levelRules(group, safeTlds, opts, modeOfLevel(state, group.level)));
  }
  rules.push(...buildMatrixRules(state));
  return rules;
}

// ── Tab band (4.4.5) — session rules ─────────────────────────────────────────
// tabsByLevel: Map<level, tabId[]> from core/tab-locks.js. Returns [] when no tab is banded.
// Guard: more than TAB_BAND_RULES_MAX rules → none at all (a half band would let the reset allow
// cancel rules that are then missing); the caller falls back to the initiator-scoped locked groups.
// opts.ownLevels: Map<level, tabId[]> — tabs with a level of their own (core/tab-levels.js tabsByOwnLevel()).
export function buildSessionRules(state, tabsByLevel, highRiskTabIds = [], opts = {}) {
  const safeTlds = state.safeZone.tlds.slice();
  const rules = [];
  const tabGroups = [...tabBandGroups(state, tabsByLevel), ...tabLevelGroups(state, opts.ownLevels || new Map())];
  for (const group of tabGroups) {
    rules.push(rule(group, ID.TAB_RESET, 0, ALLOW, cond(mainScope(group), { resourceTypes: group.pageOnly ? [MAIN_FRAME] : [...RT.ALL_SUB] })));
    if (group.level < LEVEL.MILD) continue;                // a tab set to Off: the reset is all — everything is allowed
    rules.push(...headerRules(state, group, safeTlds));
    if (group.pageOnly) continue;                          // blocks are about what is inside the page
    rules.push(...protectionRules(state, group, safeTlds));
    rules.push(...levelRules(group, safeTlds, opts, modeOfLevel(state, group.level)));
    rules.push(...buildMatrixRules(state, state.matrixRules, group));
  }
  // 4.7.0 — the high-risk band: ONLY alsoHighRisk protections (onFor()'s highRiskOnly override), no
  // reset-allow (nothing here switches the tab's level, it only adds to whatever already applies),
  // no level/third-party rules, no matrix rules (unrelated to this escalation).
  for (const group of highRiskTabGroups(highRiskTabIds)) {
    rules.push(...protectionRules(state, group, safeTlds));
    rules.push(...headerRules(state, group, safeTlds));
  }
  if (rules.length > TAB_BAND_RULES_MAX) {
    console.warn(LOG_PREFIX, `tab band needs ${rules.length} rules (> ${TAB_BAND_RULES_MAX}) — not applied`);
    return [];
  }
  return rules;
}

export function collectRegexes(rules) {
  return [...new Set(rules.map((r) => r.condition.regexFilter).filter(Boolean))];
}
