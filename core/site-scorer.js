// ── core/site-scorer.js ───────────────────────────────────────────────────────
// Stage 1 — LOCAL first-party site scoring (no network). Reuses DownloadSentinel's heuristics modules (the shared
// library lib/downloadsentinel) for every weight and list, so the site check and the download check judge alike.
//
// 6.2.0 (owner 2026-12-09 — design doc claude/platform-rating-system-design.md, the hierarchy of rules):
//   level 1 HARD FACTS (always warn, red): look-alike of a brand/popular site, brand name on an open platform, a
//          "www-" domain, a link that shows a disguised file name (double/padded extension, right-to-left trick);
//          DNS threat blocks come in stage 2 (core/online-checks.js)
//   level 2 SIGNS: the platform rating (×0.5 ÷ the protection level's deflator, PLATFORM_DEFLATOR), the file type of
//          a FILE link × the user's OS, lure words in a file link, the link opened from a chat/webmail page (−16; a
//          file on a file-sharing platform = the classic lure −30), abused TLD, host lists, bare IP, port, plain
//          HTTP, redirect chain, WordPress system-folder pages, odd host names
//   level 3 COMBINING: combine() — CombinationScoring + "a platform that is the only sign counts half"
//   level 4 DECISION: dialogDecision() — the site's level line (SITE_DIALOG_FROM) or a hard fact
//   level 5 the warning page shows the contributing signs, one line each
// Page view → host only; FILE link → full address (design §5.1). A file link is an address on a host that serves
// nothing but uploads, a file path on a platform with its own pages (github.com/…/releases/download/…), or an
// address ending in an extension from the one list (DangerousExts).
//
// Public interface:
//   scoreLocal(url, context) — { site, host, score, severity, hardFact, signals[], entries[] } or null
//        context: { level (protection level of the site — the platform deflator; Smart when absent),
//                   redirectSites (sites in the redirect chain that led here), initiator (origin of the page that
//                   started the navigation), os (chrome.runtime.getPlatformInfo().os; core/user-os.js peek when absent) }
//        (null = not scorable: non-http(s), private/local host)
//   combine(entries)         — { score, severity } via CombinationScoring (+ the platform solo rule)
//   severityOf(score, hardFact) — SEVERITY.*
//   dialogDecision(local, level) — { warn, threshold, exceptions, hardFact }
//
// entries[] = DownloadSentinel-style { score, label, source, meta? } items; signals[] = the labels, worst first.
// ─────────────────────────────────────────────────────────────────────────────

import { SCORE, SEVERITY, USUAL_PORTS, SITE_DIALOG_FROM, REDIRECT_CHAIN, LEVEL, PLATFORM_DEFLATOR } from "../data/constants.js";
import { SPAM_TLDS, SPAM_TLD_EXCEPTIONS } from "../data/spam-tlds.js";
import { parseHttpUrl, registeredDomain, tldOf, isIpHost, isPrivateHost, isInDomainList } from "../util/domain.js";
import { SketchyUrlCheck } from "../lib/downloadsentinel/protection/SketchyUrlCheck.js";
import { LookalikeDomainCheck } from "../lib/downloadsentinel/protection/LookalikeDomainCheck.js";
import { CombinationScoring } from "../lib/downloadsentinel/protection/CombinationScoring.js";
import { StagingCheck } from "../lib/downloadsentinel/protection/StagingCheck.js";
import { FilenameUrlHeuristics } from "../lib/downloadsentinel/protection/FilenameUrlHeuristics.js";
import { FilenameAnalysis } from "../lib/downloadsentinel/util/FilenameAnalysis.js";
import { SCORING_CONFIG as DS_SCORING, ScoringEngineV2 } from "../lib/downloadsentinel/protection/ScoringEngineV2.js";
import { HostList } from "../lib/downloadsentinel/util/HostList.js";
import { SuspiciousTlds } from "../lib/downloadsentinel/util/SuspiciousTlds.js";
import { SuspiciousDomains } from "../lib/downloadsentinel/util/SuspiciousDomains.js";
import { RiskyHostingSites } from "../lib/downloadsentinel/util/RiskyHostingSites.js";
import { DangerousExts } from "../lib/downloadsentinel/util/DangerousExts.js";
import { DeliveryPatterns } from "../lib/downloadsentinel/util/DeliveryPatterns.js";
import { WarnPolicy } from "../lib/downloadsentinel/protection/WarnPolicy.js";
import { peekUserOs } from "./user-os.js";

// ── Settings (one place) ─────────────────────────────────────────────────────
const WWW_PREFIX = "www.";            // 4.5.6: "www.discord.com" is the listed site itself, not a user-made host
const SPAM_TLD_SET = new Set(SPAM_TLDS);
const SPAM_EXCEPTION_SET = new Set(SPAM_TLD_EXCEPTIONS);
const SIGNAL_SUFFIX_RE = /\s*\(\+\d+\).*$/;          // strips DownloadSentinel's "(+15)" score suffix
const RISK_SCALE_MAX = 100;                          // DownloadSentinel risk scores run 0 … 100
const LOOKALIKE_KIND = Object.freeze({ BRAND: "brand", SITE: "site" });   // LookalikeDomainCheck result types
const DEFAULT_LEVEL = LEVEL.SMART;                   // deflator when a caller passes no level (popup, tamper hosts)
const PATH_SEPARATOR = "/";
const EXT_SEPARATOR = ".";
// 6.2.0 — the plain explanation lines of the site's own signs (level 5: one line each, never the calculation).
const LINE = Object.freeze({
  IP:        "The site is a bare IP address, not a domain name.",
  PORT:      (port) => `The address uses an unusual port (:${port}).`,
  HTTP:      "The page is not encrypted (plain HTTP).",
  TLD:       (tld) => `The domain ending .${tld} is often abused.`,
  HOST_LIST: (d) => `The host is on a list of free-hosting / dynamic-DNS domains (${d}).`,
  DOMAIN_ON_PLATFORM: (d) => `The site is made by someone on a platform where anyone can publish (${d}).`,
  DOMAIN_MISUSED: (d) => `The domain has been misused before (${d}).`,
  PLATFORM:  (d) => `The file is on a file-sharing platform (${d}).`,
  LOOKALIKE_BRAND: (d) => `The address looks like the brand site ${d}.`,
  LOOKALIKE_SITE:  (d) => `The address looks like the popular site ${d}.`,
  WWW:       "The domain name starts with \"www-\" to imitate the \"www.\" of a real site.",
  CMS: (cms, f) => `The page is opened from a ${cms} system folder (${f}) — typical of a phishing kit on a hacked site.`,
  WORDPRESS: (f) => `The page is opened from a WordPress system folder (${f}) — typical of a phishing kit on a hacked site.`,
  REDIRECTS: (n) => `You were sent here through ${n} different sites.`,
  CHAT:      (o) => `The link was opened from a chat or webmail page (${o}).`,
  CLASSIC:   (o) => `Files shared via chat or e-mail links are a common trick (opened from ${o}).`,
  LURE:      (w) => `The address contains words often used to lure people (${w}).`,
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
// 2026-12-09): kept — it is what makes "a platform alone warns only at Strict" hold; the classic lure lifts it (the
// platform then counts in full); the chat link alone no longer does. Entries are copied, never mutated.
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

function tldEntry(host, site, tld) {
  if (SPAM_EXCEPTION_SET.has(site) || isInDomainList(host, SPAM_TLD_EXCEPTIONS)) return null;
  const dsHit = SuspiciousTlds.lookup(tld);
  const risk = Math.max(dsHit ? dsHit.score : 0, SPAM_TLD_SET.has(tld) ? SCORE.SPAM_TLD_RISK : 0);
  if (!risk) return null;
  return { score: scaled(risk, SCORE.TLD_BASE), label: LINE.TLD(tld), source: "TldList" };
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

// ── 6.2.0 — what kind of address is this? ────────────────────────────────────
function extOf(pathname) {
  const last = String(pathname || "").slice(String(pathname || "").lastIndexOf(PATH_SEPARATOR) + 1).toLowerCase();
  const dot = last.lastIndexOf(EXT_SEPARATOR);
  return dot > 0 ? last.slice(dot + 1) : "";
}
// A FILE link: on a platform host whose addresses are files (or an uploads-only host), or ending in an extension
// from the one list. An archive endpoint without an extension (codeload.github.com/<owner>/<repo>/zip/…) takes the
// archive type its path names.
function fileLinkOf(p, platform, uploadsOnly) {
  let ext = extOf(p.pathname);
  if (!ext) {
    const segs = String(p.pathname || "").toLowerCase().split(PATH_SEPARATOR);
    ext = segs.find((seg) => DangerousExts.ARCHIVE.set.has(seg)) || "";
  }
  const listed = !!ext && (DangerousExts.DANGEROUS.set.has(ext) || DangerousExts.ARCHIVE.set.has(ext));
  const onPlatformFile = (!!platform && RiskyHostingSites.isFileAddress(platform, p.pathname)) || !!uploadsOnly;
  return { isFile: listed || onPlatformFile, ext, onPlatformFile };
}

// The file-type × OS sign of a file link — the shared engine's own rule (ScoringEngineV2.fileTypeSign: −20 × the OS
// factor; an archive only from a suspicious source). An extensionless address counts only on a platform file address.
function fileTypeEntry(link, os, suspiciousSource) {
  if (!link.ext && !link.onPlatformFile) return null;                         // a page address, not a file
  const sign = ScoringEngineV2.fileTypeSign(link.ext, !link.ext, os, suspiciousSource);
  return sign ? { ...sign, source: "FileType" } : null;
}

// Lure words in a FILE link (site check: they count whatever the file type, design §2 / D1).
function lureEntry(url, site) {
  const kw = StagingCheck.checkKeywords({ finalUrl: url, registeredDomain: site, fileCategory: "other", alwaysCount: true });
  if (!kw || kw.score <= 0) return null;
  const groups = (kw.signals || []).filter((s) => s.startsWith("Lure word group")).map((s) => s.replace(SIGNAL_SUFFIX_RE, "").replace("Lure word group: ", ""));
  const command = (kw.signals || []).some((s) => s.includes("Command pattern") || s.includes("hidden in Base64"));
  return { score: scaled(kw.score, DS_SCORING.HOST_STAGING_BASE), source: "StagingKeywords",
           label: command ? "The address contains a command often used to start malware." : LINE.LURE(groups.join(", ").toLowerCase()),
           meta: { hasCommandSignal: command, hasLureSignal: groups.length > 0 } };
}

export function scoreLocal(url, context = {}) {
  const p = parseHttpUrl(url);
  if (!p || isPrivateHost(p.host)) return null;
  const host = p.host;
  const ip = isIpHost(host);
  const site = registeredDomain(host);
  const level = Number.isInteger(context.level) ? context.level : DEFAULT_LEVEL;
  const deflator = PLATFORM_DEFLATOR[level] ?? PLATFORM_DEFLATOR[DEFAULT_LEVEL];
  const os = context.os !== undefined ? context.os : (peekUserOs() ?? null);
  const origin = context.initiator ? DeliveryPatterns.messageOriginOf(context.initiator) : null;
  const entries = [];
  let platform = null;
  let suspiciousSource = false;
  let uploadsOnlyHost = false;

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
    const hostHit = HostList.lookup(host);
    if (hostHit) entries.push({ score: scaled(hostHit.score, SCORE.HOST_LIST_BASE), label: LINE.HOST_LIST(hostHit.matchedDomain), source: "HostList" });
    platform = RiskyHostingSites.lookup(host);
    // 6.2.0: one fact, one signal — a host the platform list rates is judged there only (not also as a listed domain).
    const domHit = platform ? null : SuspiciousDomains.lookup(host);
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
    suspiciousSource = !!hostHit || (!!domHit && !domHitIsSiteItself);
    uploadsOnlyHost = uploadsOnly;
    const tld = tldEntry(host, site, tldOf(host));
    if (tld) { entries.push(tld); suspiciousSource = true; }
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

  // 6.2.0 — FILE links: platform rating, file type × OS, lure words, disguised file names, classic lure.
  const link = fileLinkOf(p, platform, uploadsOnlyHost);
  // The platform counts on its file addresses (every address on an uploads-only host); a known download site
  // (Softonic, FileHippo, CNET) only when the user arrived from a chat or webmail page.
  const platformCounts = !!platform && link.onPlatformFile
    && (platform.kind !== RiskyHostingSites.KIND.DOWNLOAD_SITE || !!origin);
  if (platformCounts) {
    entries.push({ score: Math.round((platform.score * DS_SCORING.PLATFORM_SIGN_FACTOR) / deflator), platform: true,
                   label: LINE.PLATFORM(platform.host), source: "RiskyHosting", meta: { lines: platform.lines, kind: platform.kind } });
  }
  if (link.isFile) {
    const ft = fileTypeEntry(link, os, suspiciousSource);
    if (ft) entries.push(ft);
    const lure = lureEntry(url, site);
    if (lure) entries.push(lure);
    const filename = decodeURIComponentSafe(p.pathname.slice(p.pathname.lastIndexOf(PATH_SEPARATOR) + 1));
    const rlo = FilenameUrlHeuristics.checkRlo(filename, url);
    if (rlo) entries.push({ score: DS_SCORING.RLO_SCORE, label: rlo.label, source: "RloObfuscation" });
    const double = FilenameAnalysis.getDoubleExtension(filename);
    if (double) entries.push({ score: DS_SCORING.DOUBLE_EXTENSION_SCORE, source: "DoubleExtension",
                               label: `The file name hides its real type (".${double.dangerous}" behind "${double.decoy}").` });
    const padded = FilenameUrlHeuristics.checkPaddedDoubleExtension(filename);
    if (padded) entries.push({ score: DS_SCORING.PADDED_DOUBLE_EXTENSION_SCORE, source: "PaddedDoubleExtension",
                               label: `The file name hides its real type behind padding (".${padded.dangerous}").` });
  }

  // How the page was reached: chat/webmail link (classic lure for a FILE on a file-sharing platform).
  if (origin) {
    const classic = platformCounts && platform.kind !== RiskyHostingSites.KIND.DOWNLOAD_SITE;
    entries.push(classic ? { score: SCORE.CLASSIC_LURE, label: LINE.CLASSIC(origin), source: "ClassicLure" }
                         : { score: SCORE.MESSAGE_ORIGIN, label: LINE.CHAT(origin), source: "MessageOrigin" });
  }

  // A page opened from a WordPress system folder — the typical home of a phishing kit on a hacked site.
  const wpFolder = SketchyUrlCheck.hackedWordPressPage(p.pathname);
  if (wpFolder) entries.push({ score: SCORE.HACKED_WORDPRESS_PAGE, source: "HackedWordPress", label: LINE.WORDPRESS(wpFolder) });
  // Next version (owner 2026-12-09): the same rule for Joomla, Drupal and Magento folders (lib SketchyUrlCheck CMS_FOLDERS).
  const cmsPage = wpFolder ? null : SketchyUrlCheck.hackedCmsPage(p.pathname);
  if (cmsPage) entries.push({ score: SCORE.HACKED_WORDPRESS_PAGE, source: "HackedCms", label: LINE.CMS(cmsPage.cms, cmsPage.folder) });

  // Reached through a redirect chain across many different sites (a score signal only).
  if (Number.isInteger(context.redirectSites) && context.redirectSites >= REDIRECT_CHAIN.MIN_SITES) {
    entries.push({ score: SCORE.REDIRECT_CHAIN, source: "RedirectChain", label: LINE.REDIRECTS(context.redirectSites) });
  }

  if (p.port && !USUAL_PORTS.includes(Number(p.port))) {
    entries.push({ score: SCORE.NON_STANDARD_PORT, label: LINE.PORT(p.port), source: "NonStandardPort" });
  }
  if (p.protocol === "http:") {
    entries.push({ score: SCORE.PLAIN_HTTP, label: LINE.HTTP, source: "ProtocolCheck" });
  }

  const scoring = entries.filter((e) => e.score < 0);
  const combined = combine(scoring);
  const signals = [...scoring].sort((a, b) => a.score - b.score).map((e) => e.label);
  return { site, host, score: combined.score, severity: combined.severity, hardFact: combined.hardFact, level,
           signals, entries: scoring };
}

function decodeURIComponentSafe(s) {
  try { return decodeURIComponent(s); } catch { return s; }
}
