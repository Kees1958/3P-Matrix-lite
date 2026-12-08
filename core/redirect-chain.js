// ── core/redirect-chain.js ────────────────────────────────────────────────────
// Next version (owner 2026-12-07) — how many DIFFERENT sites a tab passed through on its way
// to the page it just committed: server redirects (one request, several main_frame hops) and client redirects (a page
// that sends the tab on by script or meta refresh — Chrome marks the next commit "client_redirect"). A chain through
// REDIRECT_CHAIN.MIN_SITES or more sites is typical of malicious-ad and scam traffic routers; it is a SCORE SIGNAL in
// the suspicious-site check (core/site-scorer.js "RedirectChain"), never a warning on its own (owner decision:
// e-mail and ad click-trackers pass several sites too).
//
// Public interface:
//   onMainFrameRequest(details) — webRequest.onBeforeRequest, main_frame: one hop (same requestId = a server redirect)
//   onTopCommitted(details)     — webNavigation.onCommitted, top frame → number of distinct sites in the chain that
//                                 led here (1 = no redirect through another site)
//   releaseTab(tabId)           — tabs.onRemoved
//
// No history (user requirement): only REGISTERED SITE NAMES of the current chain, in memory, per open tab; a fresh
// navigation that is not a client redirect starts a new chain; closing the tab drops it. Nothing is stored.
// Sites on the built-in whitelist (sign-in and payment providers, CDNs …) are not counted: single sign-on hops
// through them are normal. Guards: REDIRECT_CHAIN.MAX_HOPS bounds each chain.
// ─────────────────────────────────────────────────────────────────────────────

import { REDIRECT_CHAIN } from "../data/constants.js";
import { BUILTIN_ALL } from "../data/builtin-domains.js";
import { parseHttpUrl, registeredDomain, isInDomainList } from "../util/domain.js";

const CLIENT_REDIRECT = "client_redirect";          // webNavigation transition qualifier
const TOP_FRAME_ID = 0;

const _pending = new Map();    // tabId → { requestId, sites[] }  hops of the navigation now running
const _committed = new Map();  // tabId → sites[]                  the chain that led to the page now shown

// The site a hop counts as, or null (not http(s), or a built-in-whitelist host).
function siteOf(url) {
  const p = parseHttpUrl(url || "");
  if (!p || isInDomainList(p.host, BUILTIN_ALL)) return null;
  return registeredDomain(p.host);
}

function pushBounded(list, site) {
  if (!site || list[list.length - 1] === site) return;
  list.push(site);
  if (list.length > REDIRECT_CHAIN.MAX_HOPS) list.splice(0, list.length - REDIRECT_CHAIN.MAX_HOPS);
}

export function onMainFrameRequest(details) {
  if (details.tabId < 0) return;
  const cur = _pending.get(details.tabId);
  if (cur && cur.requestId === details.requestId) { pushBounded(cur.sites, siteOf(details.url)); return; }
  const sites = [];
  pushBounded(sites, siteOf(details.url));
  _pending.set(details.tabId, { requestId: details.requestId, sites });
}

export function onTopCommitted(details) {
  if (details.frameId !== TOP_FRAME_ID || details.tabId < 0) return 0;
  const pending = _pending.get(details.tabId);
  _pending.delete(details.tabId);
  const isClientRedirect = (details.transitionQualifiers || []).includes(CLIENT_REDIRECT);
  const chain = isClientRedirect ? [...(_committed.get(details.tabId) || [])] : [];
  for (const site of (pending ? pending.sites : [])) pushBounded(chain, site);
  pushBounded(chain, siteOf(details.url));
  _committed.set(details.tabId, chain);
  return new Set(chain).size;
}

export function releaseTab(tabId) {
  _pending.delete(tabId);
  _committed.delete(tabId);
}
