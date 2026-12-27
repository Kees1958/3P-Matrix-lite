// ── core/site-scorer.js ───────────────────────────────────────────────────────
// Stage 1 — LOCAL first-party site scoring (no network). Reuses DownloadSentinel's heuristics modules (the shared
// library lib/downloadsentinel) for every weight and list, so the site check and the download check judge alike.
//
// 6.2.0 (owner 2026-12-09 — design doc claude/platform-rating-system-design.md, the hierarchy of rules):
//   level 1 HARD FACTS (always warn, red): look-alike of a brand/popular site, brand name on an open platform, a
//          brand name in a domain on a much-abused TLD (next version), a "www-" domain
//   level 2 SIGNS: the link opened from a chat/webmail page (−16), HaGeZi TLD with exceptions (−30; −20 when it is
//          the only sign), Curated DDNS, Combined hosts, bare IP, port, plain HTTP, redirect chain, CMS system-folder
//          pages, odd host names
//   level 3 COMBINING: combine() — CombinationScoring + "a platform that is the only sign counts half"
//   level 4 DECISION: dialogDecision() — the site's level line (SITE_DIALOG_FROM) or a hard fact
//   level 5 the warning page shows the contributing signs, one line each (warningView)
// Next version (owner 2026-12-09, project doc claude/warning-redesign-2026-12-09.md §II): the check judges PAGES only —
// the file-link part (file type, lure words, disguised file names, platform file addresses, classic lure) is gone:
// download protection judges files. No platform deflator. Domain age / DNS filter are not part of the site warning.
// A device maker's DDNS (synology.me …, lib DeviceVendorHosts) gives no sign and its standard ports are usual.
//
// Public interface:
//   scoreLocal(url, context) — { site, host, score, severity, hardFact, level, signals[], entries[] } or null
//        context: { level (protection level of the site, returned as is; Smart when absent),
//                   redirectSites (sites in the redirect chain that led here), initiator (origin of the page that
//                   started the navigation) }
//        (null = not scorable: non-http(s), private/local host)
//   warningView(local)       — what the warning page shows: { site, host, score, severity, hardFact, signs[], signals[] }
//   combine(entries)         — { score, severity } via CombinationScoring (+ the platform solo rule)
//   severityOf(score, hardFact) — SEVERITY.*
//   dialogDecision(local, level) — { warn, threshold, exceptions, hardFact }
//
// entries[] = DownloadSentinel-style { score, label, source, meta? } items; signals[] = the labels, worst first.
// ─────────────────────────────────────────────────────────────────────────────

import { SCORE, SEVERITY, USUAL_PORTS, SITE_DIALOG_FROM, REDIRECT_CHAIN, LEVEL } from "../data/constants.js";
import { parseHttpUrl, registeredDomain, isIpHost, isPrivateHost, isInDomainList } from "../util/domain.js";
import { BUILTIN_PAYMENT, BUILTIN_SIGN_IN } from "../data/builtin-domains.js";
import { AbusedTlds } from "../lib/downloadsentinel/util/AbusedTlds.js";   // next version: HaGeZi TLD with exceptions (one list)
import { SketchyUrlCheck } from "../lib/downloadsentinel/protection/SketchyUrlCheck.js";
import { LookalikeDomainCheck } from "../lib/downloadsentinel/protection/LookalikeDomainCheck.js";
import { CombinationScoring } from "../lib/downloadsentinel/protection/CombinationScoring.js";
import { HostList } from "../lib/downloadsentinel/util/HostList.js";
import { SuspiciousDomains } from "../lib/downloadsentinel/util/SuspiciousDomains.js";
import { RiskyHostingSites } from "../lib/downloadsentinel/util/RiskyHostingSites.js";
import { DeliveryPatterns } from "../lib/downloadsentinel/util/DeliveryPatterns.js";
import { DeviceVendorHosts } from "../lib/downloadsentinel/util/DeviceVendorHosts.js";
import { Brands } from "../lib/downloadsentinel/util/Brands.js";
import { WarnPolicy } from "../lib/downloadsentinel/protection/WarnPolicy.js";

// ── Settings (one place) ─────────────────────────────────────────────────────
const RETURN_SERVICES = Object.freeze([...BUILTIN_SIGN_IN, ...BUILTIN_PAYMENT]);   // services that send a visitor back to a site
const WWW_PREFIX = "www.";            // 4.5.6: "www.discord.com" is the listed site itself, not a user-made host
const SIGNAL_SUFFIX_RE = /\s*\(\+\d+\).*$/;          // strips DownloadSentinel's "(+15)" score suffix
const RISK_SCALE_MAX = 100;                          // DownloadSentinel risk scores run 0 … 100
const LOOKALIKE_KIND = Object.freeze({ BRAND: "brand", SITE: "site" });   // LookalikeDomainCheck result types
const TLD_SOURCE = "TldList";                        // the abused-TLD sign (HaGeZi TLD with exceptions)
const DEFAULT_LEVEL = LEVEL.SMART;                   // level reported when a caller passes none (popup, tamper hosts)
// 6.2.0 — the plain explanation lines of the site's own signs (level 5: one line each, never the calculation).
const LINE = Object.freeze({
  IP:        "The site is a bare IP address, not a domain name.",
  PORT:      (port) => `The address uses an unusual port (:${port}).`,
  HTTP:      "The page is not encrypted (plain HTTP).",
  TLD:       (tld) => `The domain ending .${tld} is often abused.`,
  HOST_LIST: (d) => `The host is on a list of free-hosting / dynamic-DNS domains (${d}).`,
  DOMAIN_ON_PLATFORM: (d) => `The site is made by someone on a platform where anyone can publish (${d}).`,
  DOMAIN_MISUSED: (d) => `The domain has been misused before (${d}).`,
  BRAND_ON_TLD: (b, tld) => `The domain uses the brand name "${b}" with the often-abused ending .${tld}.`,
  LOOKALIKE_BRAND: (d) => `The address looks like the brand site ${d}.`,
  LOOKALIKE_SITE:  (d) => `The address looks like the popular site ${d}.`,
  WWW:       "The domain name starts with \"www-\" to imitate the \"www.\" of a real site.",
  CMS: (cms, f) => `The page is opened from a ${cms} system folder (${f}) — typical of a phishing kit on a hacked site.`,
  WORDPRESS: (f) => `The page is opened from a WordPress system folder (${f}) — typical of a phishing kit on a hacked site.`,
  REDIRECTS: (n) => `You were sent here through ${n} different sites.`,
  CHAT:      (o) => `The link was opened from a chat or webmail page (${o}).`,
});

// A 0–100 DownloadSentinel risk mapped onto a negative base score, never below SCORE.FLOOR.
function scaled(risk, base) {
  return Math.max(SCORE.FLOOR, Math.round((risk / RISK_SCALE_MAX) * base));
}

// 6.2.0: a level-1 hard fact is always red ("may be trying to trick you"); otherwise the −60 line.
export function severityOf(score, hardFact = false) {
  if (hardFact || score < SCORE.PHISHING_BELOW) return SEVERITY.PHISHING;
  if (score <= SCORE.SUSPECT_AT) return SEVERITY.SUSPECT;
  return SEVERITY.NONE;
}

// 4.4.0 — a platform hit (RiskyHosting, or a DomainList hit on a developer-hosting platform: entry.platform) that is
// the only real signal counts half — "anyone can publish here" says little about THIS site on its own. 6.2.0 (owner
// 2026-12-09): kept — it is what makes "a platform alone warns only at Strict" hold. Entries are copied, never mutated.
function withPlatformSoloRule(entries) {
  const platform = entries.filter((e) => e.platform && e.score < 0);
  if (platform.length === 0) return entries;
  const corroborated = entries.some((e) => !e.platform && e.score <= CombinationScoring.CONFIG.STACK_MIN_SIGNAL);
  if (corroborated) return entries;
  return entries.map((e) => (e.platform && e.score < 0 ? { ...e, score: Math.round(e.score / SCORE.PLATFORM_SOLO_DIVISOR) } : e));
}

// 5.0.4 (DS 3.5.6) — a site visit has no VirusTotal answer: heuristics are the only indicator, so small signals add
// up on a dubious source (CombinationScoring.smallSignalsStack) — kept in sync with the download check.
const SITE_HEURISTICS_ONLY = Object.freeze({ heuristicsOnly: true });
export function combine(entries) {
  const res = CombinationScoring.combineHostResults(withPlatformSoloRule(entries), SITE_HEURISTICS_ONLY);
  const score = Math.max(SCORE.FLOOR, res.score || 0);
  const hardFact = WarnPolicy.isHardFact(entries);
  return { score, severity: severityOf(score, hardFact), hardFact };
}

// Next version (owner 2026-12-09): HaGeZi TLD with exceptions — every listed TLD weighs the same (SCORE.ABUSED_TLD);
// alone it weighs SCORE.ABUSED_TLD_ALONE (applied in scoreLocal once every sign is known).
function tldEntry(tld) {
  return { score: SCORE.ABUSED_TLD, label: LINE.TLD(tld), source: TLD_SOURCE };
}
// A sign strong enough to count next to the TLD (the same test as the platform solo rule).
function corroborates(entry) {
  return entry.source !== TLD_SOURCE && entry.score <= CombinationScoring.CONFIG.STACK_MIN_SIGNAL;
}

// Next version (owner 2026-12-09) — a brand name in a domain on a much-abused TLD (rabobank-veilig.click): a level-1
// hard fact (IMPERSONATION). Not for the brand's own domains, and not for brands matched as a whole name only (ING).
function brandOnAbusedTldEntry(host, tld) {
  const hit = Brands.matchBrand(host);
  if (!hit || !hit.brand || hit.brand.wholeNameOnly) return null;
  const own = (hit.brand.domains || []).some((d) => host === d || host.endsWith("." + d));
  if (own) return null;
  return { score: SCORE.LOOKALIKE_SITE, source: "BrandOnAbusedTld", label: LINE.BRAND_ON_TLD(hit.keyword, tld) };
}

// 4.4.0 — a brand name in the subdomain of an open platform (paypal-login.vercel.app): a level-1 hard fact
// (IMPERSONATION), the shared library's DeliveryPatterns.brandOnPlatform().
function platformBrandEntry(host, platformDomain) {
  const hit = DeliveryPatterns.brandOnPlatform(host, platformDomain);
  if (!hit) return null;
  return { score: SCORE.LOOKALIKE_SITE, source: "PlatformBrand",
           label: `The site uses the brand name "${hit.keyword}" on a platform where anyone can publish (${platformDomain}).` };
}

// 4.4.1 — does this local result open the dialog at the site's protection level? (SITE_DIALOG_FROM + WarnPolicy
// hard facts). A level without a line (level 1) never opens it.
export function dialogDecision(local, level) {
  const threshold = SITE_DIALOG_FROM[level];
  if (!local || threshold === undefined) return { warn: false, threshold: null, exceptions: [], hardFact: false };
  return WarnPolicy.siteDecision({ score: local.score, threshold, entries: local.entries });
}

// Next version (owner 2026-12-23) — what a page in a CMS system folder weighs, by the page that led to it:
//   a sign-in or payment service on the built-in whitelist → 0: plugins have their own return pages there
//   another page of the same website → small, and only next to another sign: the site links to it itself (a course, a
//     PDF viewer). Known weak spot: a hacked site whose own page sends the visitor on to the kit.
//   anything else (another site, a mail, a typed address) → the strong sign
function systemFolderScore(site, initiator, hasOtherSign) {
  const from = parseHttpUrl(initiator || "");
  if (from && isInDomainList(from.host, RETURN_SERVICES)) return 0;
  if (from && registeredDomain(from.host) === site) return hasOtherSign ? SCORE.SYSTEM_FOLDER_OWN_LINK : 0;
  return SCORE.HACKED_WORDPRESS_PAGE;
}

export function scoreLocal(url, context = {}) {
  const p = parseHttpUrl(url);
  if (!p || isPrivateHost(p.host)) return null;
  const host = p.host;
  const ip = isIpHost(host);
  const site = registeredDomain(host);
  const level = Number.isInteger(context.level) ? context.level : DEFAULT_LEVEL;
  const origin = context.initiator ? DeliveryPatterns.messageOriginOf(context.initiator) : null;
  const vendorHost = DeviceVendorHosts.isVendorHost(host);   // next version: a NAS / router maker's DDNS — no list sign
  const entries = [];

  if (ip) {
    entries.push({ score: SCORE.IP_HOST, label: LINE.IP, source: "IpAddressCheck" });
  } else {
    // Name-based checks (meaningless for an IP literal). Page view → host only.
    const sketchy = SketchyUrlCheck.check(`${p.protocol}//${host}/`);
    if (sketchy.score > 0) {
      const top = (sketchy.signals[0] || "Suspicious name pattern").replace(SIGNAL_SUFFIX_RE, "").trim();
      entries.push({ score: scaled(sketchy.score, SCORE.SKETCHY_URL_BASE), label: top, source: "SketchyUrl" });
    }
    if (SketchyUrlCheck.wwwDashDomain(host)) entries.push({ score: SCORE.WWW_DOMAIN, label: LINE.WWW, source: "WwwDomain" });
    const hostHit = vendorHost ? null : HostList.lookup(host);
    if (hostHit) entries.push({ score: scaled(hostHit.score, SCORE.HOST_LIST_BASE), label: LINE.HOST_LIST(hostHit.matchedDomain), source: "HostList" });
    const platform = RiskyHostingSites.lookup(host);
    // 6.2.0: one fact, one signal — a host the platform list rates is judged there only (not also as a listed domain).
    const domHit = platform || vendorHost ? null : SuspiciousDomains.lookup(host);
    // 4.5.6: the listed site itself (or its www.) is no risk to visit — an address someone made there is.
    // 6.2.0 (design §5.2): only for platforms with their own pages — a host that serves nothing but uploads
    // (gist.githubusercontent.com, catbox.moe …) never gets this exception: every address there is a file.
    const uploadsOnly = !!domHit && DeliveryPatterns.isUploadsOnlyHost(domHit.matchedDomain);
    const domHitIsSiteItself = !!domHit && !uploadsOnly && (host === domHit.matchedDomain || host === WWW_PREFIX + domHit.matchedDomain);
    if (domHit && !domHitIsSiteItself) {
      const open = DeliveryPatterns.isOpenPlatform(domHit.matchedDomain);
      entries.push({ score: scaled(domHit.score, SCORE.DOMAIN_LIST_BASE), platform: open, source: "DomainList",
                     label: open ? LINE.DOMAIN_ON_PLATFORM(domHit.matchedDomain) : LINE.DOMAIN_MISUSED(domHit.matchedDomain) });
    }
    const abused = AbusedTlds.lookup(host, site);
    if (abused) {
      entries.push(tldEntry(abused.tld));
      const brandOnTld = brandOnAbusedTldEntry(host, abused.tld);
      if (brandOnTld) entries.push(brandOnTld);
    }
    const platformDomain = (domHit && DeliveryPatterns.isOpenPlatform(domHit.matchedDomain)) ? domHit.matchedDomain : (platform ? platform.host : null);
    const brandOnPlatform = platformDomain ? platformBrandEntry(host, platformDomain) : null;
    if (brandOnPlatform) entries.push(brandOnPlatform);
    const lookalike = LookalikeDomainCheck.check(host);
    if (lookalike) {
      const brand = lookalike.type === LOOKALIKE_KIND.BRAND;
      entries.push({ score: brand ? SCORE.LOOKALIKE_BRAND : SCORE.LOOKALIKE_SITE, source: "LookalikeDomain",
                     label: brand ? LINE.LOOKALIKE_BRAND(lookalike.resembles) : LINE.LOOKALIKE_SITE(lookalike.resembles) });
    }
  }

  // How the page was reached: a link opened from a chat or webmail page.
  if (origin) entries.push({ score: SCORE.MESSAGE_ORIGIN, label: LINE.CHAT(origin), source: "MessageOrigin" });

  // A page opened from a system folder of WordPress, Joomla, Drupal or Magento — the typical home of a phishing kit on
  // a hacked site. Next version (owner 2026-12-23): HOW it was reached counts (systemFolderScore below).
  const wpFolder = SketchyUrlCheck.hackedWordPressPage(p.pathname);
  const cmsPage = wpFolder ? null : SketchyUrlCheck.hackedCmsPage(p.pathname);
  const folderSign = wpFolder ? { source: "HackedWordPress", label: LINE.WORDPRESS(wpFolder) }
    : cmsPage ? { source: "HackedCms", label: LINE.CMS(cmsPage.cms, cmsPage.folder) } : null;

  // Reached through a redirect chain across many different sites (a score signal only).
  if (Number.isInteger(context.redirectSites) && context.redirectSites >= REDIRECT_CHAIN.MIN_SITES) {
    entries.push({ score: SCORE.REDIRECT_CHAIN, source: "RedirectChain", label: LINE.REDIRECTS(context.redirectSites) });
  }

  if (p.port && !USUAL_PORTS.includes(Number(p.port)) && !DeviceVendorHosts.usualPortsFor(host).includes(Number(p.port))) {
    entries.push({ score: SCORE.NON_STANDARD_PORT, label: LINE.PORT(p.port), source: "NonStandardPort" });
  }
  if (p.protocol === "http:") {
    entries.push({ score: SCORE.PLAIN_HTTP, label: LINE.HTTP, source: "ProtocolCheck" });
  }

  // Last of all, because the small form of this sign counts only when there is another one.
  if (folderSign) {
    const score = systemFolderScore(site, context.initiator, entries.some((e) => e.score < 0));
    if (score < 0) entries.push({ ...folderSign, score });
  }

  // Next version: the abused TLD alone (nothing else strong enough next to it) weighs less — warns at High / Strict.
  const tldAlone = entries.some((e) => e.source === TLD_SOURCE) && !entries.some(corroborates);
  const scoring = entries.filter((e) => e.score < 0)
    .map((e) => (tldAlone && e.source === TLD_SOURCE ? { ...e, score: SCORE.ABUSED_TLD_ALONE } : e));
  const combined = combine(scoring);
  const signals = [...scoring].sort((a, b) => a.score - b.score).map((e) => e.label);
  return { site, host, score: combined.score, severity: combined.severity, hardFact: combined.hardFact, level,
           signals, entries: scoring };
}

// Next version (decision B) — the warning page's view of a local result: the contributing signs, worst first, one line
// each plus a sign's own explanation lines; never the calculation (design §5c level 5).
export function warningView(local) {
  const signs = local.entries.filter((e) => e.score < 0).sort((a, b) => a.score - b.score)
    .map((e) => ({ label: e.label, lines: (e.meta && Array.isArray(e.meta.lines)) ? e.meta.lines : [] }));
  return { site: local.site, host: local.host, score: local.score, severity: local.severity, hardFact: local.hardFact,
           signs, signals: local.signals.slice() };
}
