// ── data/protections.js ───────────────────────────────────────────────────────
// THE protections registry — single source of truth for the selectable
// protections (32 since 5.0.2; the count is always PROTECTIONS.length). The popup list, the counts, the DNR rule builder and the
// content-script builder all read this table; none of them keeps its own list.
//
// A protection is ACTIVE for a site when:
//     effectiveLevel(site) >= fromLevel   AND   not unticked by the user
//
// Removed in 0.2.3 (user keeps them in uBlock Stripped Dynamic): "Clear history at browser
// start" (deleteHistoryOnStart) and "Block tracking pings" (blockPings). Their keys are
// dropped from saved state by normalizeState(), which keeps only keys listed here.
//
// Added in 0.2.4: "Warn when opening suspicious sites" (4.2.3: was "before"; warnSuspiciousSites, num 10) — the
// navigation-guard warning dialog, until then always on from level 2, is now a selectable
// protection. Old saved states have no entry for it, so it starts ticked (= previous behaviour).
// Level-3 protections renumbered 10–14 → 11–15 (keys unchanged).
//
// Added in 4.2: "Block 3P scripts and frames from abused TLDs" (blockAbusedTlds, num 11) — the
// HaGeZi abused-TLD block, until then an unconditional part of the level-2+ policy, is now a
// selectable protection. Old saved states have no entry for it, so it starts ticked (= previous
// behaviour). 4.2 renumbers so each group is consecutive: level-2 group 1–11 (abused TLDs = 11),
// level-3 group 11–15 → 12–16 (keys unchanged, so saved ticks carry over). `num` is display only.
// 4.2: protection 1 gains trustedExempt — the built-in whitelist's payment hosts may register a
// real payment handler on their own site, at BUILTIN_EXEMPT_LEVELS (3–4) only.
//
// Added in 4.3.0: "Warn when a downloaded file looks risky" (warnRiskyDownloads, num 12) —
// DownloadSentinel 3.2.0's download protection (core/download-guard.js). Old saved states have no
// entry for it, so it starts ticked. Same 4.2 rule, each group consecutive: level-2 group 1–12,
// level-3 group 12–16 → 13–17 (keys unchanged, so saved ticks carry over). `num` is display only.
// Its "site" is the page the download came from (DownloadItem.referrer), else the download host:
// an allow-list site (locked at level 1) gets no download warnings, like every other protection.
//
// 4.3.2 (user request): display numbers 10 ⇄ 11 swapped — the two warnings now sit together at 11 and 12
// (abused-TLD block = 10, suspicious-site warning = 11, risky-download warning = 12); keys unchanged.
// Protection 17's label shortened to fit one popup line.
// Added in 4.3.2: "Block risky downloads (programs, scripts, archives)" (blockRiskyDownloads, num 18) —
// OFF by default (defaultOff). From level 3: outside safer regions at level 3 (the page the download
// came from decides), on every site at levels 4–5. A blocked file never reaches protection 12's check;
// 4.5.5: the blocked download is held (paused) until the user chooses — "Download anyway" continues the same
// download and then protection 12 always checks it (core/download-guard.js). Saved states from before 4.3.2 get it unticked by the schema-3 migration.
//
// Added in 4.4.3 (user request): three siblings of the obfuscated-eval() detector, one per API —
// "Block obfuscated Function() code generation" (blockObfuscatedFunction, num 18), "...setTimeout()
// string execution" (blockObfuscatedSetTimeout, num 19), "...setInterval() string execution"
// (blockObfuscatedSetInterval, num 20). Same scope/level as the eval() detector (outside safer
// regions, from Medium), same shape-only detection (util/ObfuscationShape.js) — not a blanket
// string-handler block like protection 9's fixed-host-list sec-adult-noeval.js (gone since 5.1.3). Old saved states
// have no entry for any of the three, so they start ticked.
// User request (same change): display numbers 16 ⇄ 17 swapped so the four obfuscation-style
// protections sit together (redirects/dialogs = 16, eval() = 17, Function() = 18, setTimeout() =
// 19, setInterval() = 20), and the risky-downloads block moves to the end (18 → 21). Keys unchanged
// (contract); every "protection 16/17/18" reference in code comments, docs and test labels that
// meant the OLD number was swept to the new one in the same change (constants.js, message-types.js,
// download-guard.js, download-settings.js, ui/download-blocked.js, README.md, e2e-flows.mjs test
// labels) — a past CHANGELOG_HISTORY.md entry describing an older release keeps ITS OLD numbers,
// since that is what was true when it was written.
// 4.6.0 (user decisions 2026-11-06): four new protections — 11 "Block exfiltrating (phishing) data to messaging
// bots" (blockExfilMessagingBots), 14 "Warn when a password form sends to another site" (warnPasswordForms),
// 18 "Block notification prompts that appear without a click" (blockNotificationPrompts), 24 "Block exfiltrating
// (phishing) data to web services" (blockExfilWebServices) — and protection 3 widened to "Block browser-locker
// scams (popups, keyboard lock)" (key blockDialogSpam kept). Renumbered: 11→12, 12→13, 13–15→15–17, 16→19,
// 17–20→20–23, 21→25. As in 4.4.3, every "protection N" reference in code comments, README and test labels was swept
// to the new numbers BY MEANING (several were already stale, e.g. "protection 18" for the risky-download block);
// user-facing text derives the number from this table (C39a).
//
// 4.7.0 (user decisions 2026-11-06): two new protections in the "every site" group — 15 "Block pasting a sign-in
// address into a website" (blockConsentFix) and 16 "Warn when a site sends you to enter a sign-in code"
// (warnDeviceCodePages); protection 8 (ClickFix) gains a visible warning, macOS/Linux patterns and two levels, and
// a NEW, independent protection 28 a fake sign-in window check (Browser-in-the-Browser). Renumbered: 15–25 → 17–27
// (keys unchanged, references swept by meaning as in 4.6.0).
//
// 4.7.0 (user decisions 2026-11-06, high-risk tier): a new "Level 4–5 only" group — 29 "Block WebSocket
// connections" (blockWebsockets), 30 "Block WebTransport connections" (blockWebtransport), 31 "Block WebAssembly"
// (blockWebAssembly). (A fourth, 32 "Block inline scripts" (blockInlineScripts), shipped in 4.7.0 and was removed
// in 4.7.6 — see that version's note below: its CSP had no nonce/hash matching, so it blocked a site's own
// legitimate inline scripts along with injected ones, breaking most sites it ran on rather than protecting them.)
// And a new field, `alsoHighRisk` (below): EVERY protection in the "outside safer regions" group, including
// blockRiskyDownloads, plus all three remaining new 29–31 protections, now also applies on a HIGH-RISK site
// regardless of the level slider —
// "high-risk" = the site is in data/network-data.js HIGH_RISK_HOSTNAMES (fixed list, always known) OR this tab's
// site-scorer has flagged it SEVERITY.PHISHING this session (core/badge.js, set by core/online-checks.js) — an
// allow-listed site (locked at LEVEL.ALLOW_ALL, "Trust this site") is exempt either way: explicit trust wins.
// core/policy.js isHighRiskSite() is the single decision point. The static half (fixed host list) reaches a
// SCRIPT-mechanism protection via an extra, level-independent chrome.scripting registration
// (core/script-builder.js highRiskRegistrationsFor, id suffix SCRIPT_ID_SUFFIX.HIGH_RISK) and a HEADER/DNR-
// mechanism protection via an extra, level-independent DNR rule (core/rule-builder.js highRiskHeaderRules /
// highRiskDnrRules). The dynamic half (this session's own PHISHING verdict) can only reach HEADER/DNR/NAVIGATION/
// DOWNLOAD-mechanism protections — they decide per request/download, when the verdict is already known — via a
// SECOND, independent tab band (core/policy.js highRiskTabGroups, data/constants.js HIGH_RISK_GROUP_INDEX/
// HIGH_RISK_TAB_BASE): a document_start SCRIPT-mechanism protection cannot be retroactively applied to a page
// whose scoring finishes only after the page already started running — that half of the coverage is deliberately
// left to the (always-on) static host list and to the OTHER protections' own request-time checks.
// "Continue once" on protection 13 only closes that ONE dialog — it does not touch disabledProtections or the
// scorer's verdict, so it never suppresses these.
//
// 4.7.1 (user request): blockConsentFix moved to the end of the "on every site" BLOCK-type protections (1–11),
// ahead of the WARN-type ones that follow — was 15, now 12. Renumbered: 12→13 (warnSuspiciousSites), 13→14
// (warnRiskyDownloads), 14→15 (warnPasswordForms); 16 (warnDeviceCodePages) unchanged. Keys unchanged (contract);
// every "protection N" reference meaning the OLD number swept to the new one in the same change, as in 4.6.0/4.7.0.
//
// 5.0.2: ported from the sibling uBlock-Stripped-Dynamic project, which it was originally (mistakenly) built for —
// "Warn about a fake payment-pixel overlay (skimmer scams)" (warnPaymentSkimmer, num 17) — a "SuperPixel"/Magecart
// payment-skimmer detector. On by default (ticked), warn-only. Added to the end of the "on every site" WARN-type
// group (after warnDeviceCodePages), the same slot pattern 4.7.1 established for that group. Renumbered: 17–31 →
// 18–32 (keys unchanged); every "protection N" reference meaning the OLD number swept to the new one in the same
// change, as in 4.6.0/4.7.0/4.7.1 — a past CHANGELOG_HISTORY.md/CHANGELOG.md entry or the audit doc describing an
// older release keeps ITS OLD numbers.
//
// 5.0.6 (user request): "Warn about a fake sign-in window drawn on a page" (blockFakeSignInWindow) moved from 30 to
// 18 so the "on every site" level-2 group (1–18) runs without a gap; the level-3 group 18–29 → 19–30. Keys unchanged
// (contract), so saved ticks carry over; every "protection N" reference meaning the OLD number swept to the new one
// BY MEANING in the same change, as in 4.6.0–5.0.2.
//
// 5.0.7 (audit of 5.0.6): the display order is defined once (protectionsInGroup / PROTECTIONS_IN_DISPLAY_ORDER,
// below) and tools/check-protection-keys.mjs requires `num` = position in it — before, the check only verified
// "unique, 1…N, no gaps", which is how 4.7.0's blockFakeSignInWindow sat at 30 in a list reading 1–17, 30. And from
// 5.0.7 on, code, tests and README name a protection by its KEY — this header is the only place outside the
// changelogs where display numbers are written (tools/check-protection-refs.mjs, C25).
//
// 5.1.0 (user decisions 2026-11-23): Tamper Guard, and one rule for the Protections page — a feature with its own tab
// owns its protections and its settings; the Browsing tab holds everything else. New field `tab` (PROTECTION_TAB);
// groups are now per tab (PROTECTION_GROUPS rows carry their tab) and the display order is tab order, then group
// order, then registry order. warnRiskyDownloads and blockRiskyDownloads moved to the Download tab (undoing the
// 4.7.0 move to the Browsing list, by decision); warnPasswordForms, warnPaymentSkimmer and blockFakeSignInWindow moved
// to the new Tamper Guard tab, which also holds the three new Tamper Guard protections: "Watch banking and payment
// pages for tampering" (watchTamperSensitive, level 2), "Also watch pages after a tampering sign"
// (watchTamperAfterSign, level 3) and "Always watch pages for tampering" (watchTamperAlways, level 4). New field
// `requires` (a master protection): blockRiskyDownloads now requires warnRiskyDownloads, and the two wider Tamper
// Guard options require watchTamperSensitive (it owns the page scripts). Renumbered by display order — keys unchanged
// (contract), so saved ticks carry over: 1–13 unchanged, 16→14, 19–29→15–25, 31–33→26–28 (Browsing); 14→29, 30 stays
// (Download).
// 5.1.0 (user decision 2026-11-23, same release): Tamper Protection is ONE switch. watchTamperSensitive is shown as
// "Enable tamper protection"; the two wider options (watchTamperAfterSign, watchTamperAlways) are gone as protections —
// owner 2026-11-24: only the four trigger ticks start the close watching (no widening by the level slider).
// warnPasswordForms, warnPaymentSkimmer and blockFakeSignInWindow can no longer be switched off one by one
// (`switchable: false`, `requires` the master): they run whenever tamper protection is on and are listed as Critical
// findings on the Tamper Protection tab. Only the Browsing tab is numbered (PROTECTION_TAB_NUMBERED; the Download tab too until the owner dropped it in 5.1.0);
// the Tamper Protection tab has no numbers. An old untick of one of those three is dropped (normalizeState).
// 5.1.2 (user decision 2026-11-23): the Browsing list reordered within each level group — network → risky web
// technology → scams (the two "paste this" scams together) → data theft → warnings. New "Warn when another site sends
// you a link with script code in it" (warnXssLinks, level 2, last of that group). Renumbered by display order — keys
// unchanged (contract), so saved ticks carry over: level 2 (old→new) 4→1, 6→2, 7→3, 10→4, 2→5, 1→6, 5→7, 9→8, 3→9,
// 8→10, 12→11, 11→12, 13 and 14 unchanged, new 15; level 3 25→16, 15–17→17–19, 20–23 → ONE protection 20
// (blockObfuscatedFunction / -SetTimeout / -SetInterval merged into blockObfuscatedEval, one scriptlet
// security/sec-no-obfuscated-code.js; an old untick of the three dropped keys is dropped by normalizeState), 18→21,
// 19→22, 24→23; level 4–5 26–28→24–26. 26 numbered. Nothing between 5.1.0 and 5.1.2 was released.
//
// Fields
//   key        storage key in state.disabledProtections (never rename — it is a contract)
//   num        display number (1 … PROTECTIONS.length) = position in PROTECTIONS_IN_DISPLAY_ORDER (5.0.7)
//   label      popup text — a short, plain-language phrase; may wrap to two lines (0.2.4)
//   fromLevel  first level at which it applies (LEVEL.MILD or LEVEL.SMART)
//   scope      SCOPE.EVERY_SITE | SCOPE.OUTSIDE_SAFER_REGIONS (the latter only differs at
//              level 3 — levels 4–5 apply it on every site, see SAFER_REGIONS_LEVELS)
//   mechanism  MECH.* — which builder implements it (several may apply)
//   scripts    content-script files (MAIN world, all frames, document_start)
//   (4.7.0) a protection may have only `isolatedScripts` (no MAIN-world half), e.g. the ConsentFix paste guard
//   headerDecides (next version) the response header (core/rule-builder.js, per tab) decides where the protection works;
//              its script is on every page that could get the header (core/script-builder.js) and does nothing without it
//   topIsolatedScripts (6.2.0, M1 B) optional ISOLATED-world files for the TOP page only (allFrames false) — same scope;
//              for code that only matters in the main page (notice box, double-click guard)
//   isolatedScripts optional content-script files for the ISOLATED world (4.6.0) — same scope as `scripts`,
//              for code that must talk to the service worker (MAIN-world code cannot)
//   matchHosts optional fixed host list the scripts are limited to
//   defaultOff optional true = unticked on install, on reset and for states that predate it (4.3.2)
//   trustedExempt optional host list exempt from this protection on a first-party visit, at
//              BUILTIN_EXEMPT_LEVELS only (scope OUTSIDE_SAFER_REGIONS protections always use the
//              whole built-in whitelist for this; this field is for EVERY_SITE protections)
//   alsoHighRisk (4.7.0) optional true = also applies on a high-risk site regardless of level/safer
//              regions (see the 4.7.0 comment above) — only meaningful for a protection whose
//              mechanism can act on a specific site/request (HEADER, DNR, SCRIPT, DOWNLOAD); never
//              set on a NAVIGATION-mechanism protection (warnSuspiciousSites, warnDeviceCodePages — they are their own gate already)
//   macScripts (5.1.5) optional — extra MAIN-world files added to this protection's registrations ONLY on macOS
//              (core/script-builder.js, OS from core/apply-manager.js); elsewhere they never reach a page
//   inheritedFrames (5.2.1, E3) optional true = its scripts also run in frames without a web address of their own
//              that take the page's origin (a new blank frame, about:blank / window.open("")) — the registration sets
//              matchOriginAsFallback (Chrome 119+). Without it such a frame gives a page untouched built-ins.
//   tab        (5.1.0) optional PROTECTION_TAB.* — the Protections-page tab that lists it; absent = BROWSING (tabOf())
//   requires   (5.1.0) optional PROTECTION_KEY.* of a master protection: unticking the master switches this one
//              off too (core/policy.js isProtectionEnabled). The master's fromLevel is never above this one's
//              (tools/check-protection-keys.mjs), so "requires" is about the tick only, never about levels.
//   switchable (5.1.0) optional false = no checkbox of its own: on exactly when its master (`requires`) is on; not
//              numbered, not listed as a checkbox; its stored untick is dropped (data/state-storage.js).
// ─────────────────────────────────────────────────────────────────────────────

import { LEVEL } from "./constants.js";
import { BUILTIN_PAYMENT } from "./builtin-domains.js";

export const SCOPE = Object.freeze({ EVERY_SITE: "every", OUTSIDE_SAFER_REGIONS: "outside" });
export const MECH  = Object.freeze({
  SCRIPT:  "script",    // content script(s)
  DNR:     "dnr",       // dynamic block/allow rules
  HEADER:  "header",    // dynamic modifyHeaders rules
  NAVIGATION: "navigation", // top-level navigation check (core/navigation-guard.js) — no rules/scripts
  DOWNLOAD:   "download",   // finished-download check (core/download-guard.js) — no rules/scripts
  TAMPER:     "tamper"      // 5.1.0: decided by core/tamper-guard.js from the page reports — no rules/scripts of its own
});

// 5.1.0 — the Protections-page tabs that list protections, in display order (ui/protections.js renders one list per tab).
// 5.1.3: + SCAM (Scam protection — one switch, one bundle); BROWSING is shown as "Firewall protection" (value kept).
export const PROTECTION_TAB = Object.freeze({ BROWSING: "browsing", DOWNLOAD: "download", SCAM: "scam", TAMPER: "tamper" });
export const PROTECTION_TAB_ORDER = Object.freeze([PROTECTION_TAB.BROWSING, PROTECTION_TAB.DOWNLOAD, PROTECTION_TAB.SCAM, PROTECTION_TAB.TAMPER]);
// Tabs whose protections carry a display number (the Tamper Protection tab has one switch, no numbers).
export const PROTECTION_TAB_NUMBERED = Object.freeze([PROTECTION_TAB.BROWSING]);   // 5.1.0: Download tab unnumbered too (owner)

// Every protection key, once (4.2.3, audit finding 8). Code refers to a protection ONLY through this
// enum — a typo is then a ReferenceError-like `undefined` that tools/check-protection-keys.mjs and
// isProtectionActive()'s guard both catch, never a silently disabled protection.
// Values are storage keys in state.disabledProtections — never rename a value (contract).
// Next version (owner 2026-12-04) — how the built-in whitelist applies to an "on every site" row (core/rule-builder.js
// whitelistPart). The same in Safe Surfing Sentinel and 3D Matrix.
export const WHITELIST_EXEMPT = Object.freeze({ REQUEST: "request", PAGE: "page", NONE: "none" });

export const PROTECTION_KEY = Object.freeze({
  BLOCK_WEB_BUNDLES:       "blockWebBundles",
  BLOCK_DIALOG_SPAM:       "blockDialogSpam",
  BLOCK_LOCAL_NETWORK:     "blockLocalNetwork",
  BLOCK_PROTOCOL_HANDLERS: "blockProtocolHandlers",
  BLOCK_SUSPICIOUS_3P:     "blockSuspicious3p",
  BLOCK_3P_HTTP:           "block3pHttp",
  BLOCK_CLICK_FIX:         "blockClickFix",
  WARN_SUSPICIOUS_SITES:   "warnSuspiciousSites",
  BLOCK_ABUSED_TLDS:       "blockAbusedTlds",
  // Next version (owner 2026-12-04) — the same "on every site" rows as Safe Surfing Sentinel and 3D Matrix
  BLOCK_ABUSED_TLDS_LIVE:          "blockAbusedTldsLive",
  BLOCK_SUSPICIOUS_DOMAINS:        "blockSuspiciousDomains",
  BLOCK_SUSPICIOUS_DOMAINS_LIVE:   "blockSuspiciousDomainsLive",
  BLOCK_EXFIL_ABUSED_TLDS:         "blockExfilAbusedTlds",
  BLOCK_EXFIL_SUSPICIOUS_DOMAINS:  "blockExfilSuspiciousDomains",
  WARN_RISKY_DOWNLOADS:    "warnRiskyDownloads",
  BLOCK_SCP_PRIVACY:       "blockScpPrivacy",
  BLOCK_SCP_SECURITY:      "blockScpSecurity",
  BLOCK_OBFUSCATED_EVAL:   "blockObfuscatedEval",
  BLOCK_REDIRECTS_DIALOGS: "blockRedirectsDialogs",
  BLOCK_RISKY_DOWNLOADS:   "blockRiskyDownloads",
  // 4.6.0
  BLOCK_EXFIL_MESSAGING_BOTS:   "blockExfilMessagingBots",
  WARN_PASSWORD_FORMS:          "warnPasswordForms",
  BLOCK_NOTIFICATION_PROMPTS:   "blockNotificationPrompts",
  BLOCK_EXFIL_WEB_SERVICES:     "blockExfilWebServices",
  // 4.7.0
  BLOCK_CONSENT_FIX:            "blockConsentFix",
  WARN_DEVICE_CODE_PAGES:       "warnDeviceCodePages",
  WARN_XSS_LINKS:               "warnXssLinks",          // 5.1.2
  ENABLE_SCAM_PROTECTION:       "enableScamProtection",  // 5.1.3 — the Scam protection tab's switch (owns its bundles)
  // Next version (owner 2026-12-08) — the Scam tab has THREE switches (SCAM_GROUPS): the two new ones below.
  WARN_SENSITIVE_SHARING:       "warnSensitiveSharing",  // "Warn before you share sensitive information" (security/share-guard.js)
  WARN_SUSPICIOUS_LINKS:        "warnSuspiciousLinks",   // "Warn about suspicious sites and links" (navigation checks only)
  WARN_SENSITIVE_PASTE:         "warnSensitivePaste",    // card numbers, keys, national ID numbers pasted into a message box
  BLOCK_SHARED_CODES:           "blockSharedCodes",      // 5.1.3 — never-share codes
  BLOCK_FAKE_SIGNIN_WINDOW:     "blockFakeSignInWindow",
  // 5.0.2
  WARN_PAYMENT_SKIMMER:         "warnPaymentSkimmer",
  // 5.2.0 (S1)
  BLOCK_INVISIBLE_FORM_FOCUS:   "blockInvisibleFormFocus",
  BLOCK_DOUBLE_CLICKJACKING:    "blockDoubleClickjacking",   // next version (owner 2026-12-08)
  // 4.7.0 — "Level 4–5 only" group
  BLOCK_WEBSOCKETS:             "blockWebsockets",
  BLOCK_WEBTRANSPORT:           "blockWebtransport",
  // BLOCK_WEBASSEMBLY ("blockWebAssembly") and BLOCK_WASM_DUBIOUS ("blockWasmDubious", 5.0.5) removed in the next
  // version (owner 2026-12-04): Chrome only recognises a WebAssembly file by its name, and WebAssembly is always
  // loaded by a script — which the script blocks already stop.
  // BLOCK_INLINE_SCRIPTS ("blockInlineScripts") removed in 4.7.6 — see the 4.7.0/4.7.6 comment above.
  // 5.1.0 — Tamper Guard (core/tamper-guard.js)
  WATCH_TAMPER_SENSITIVE:       "watchTamperSensitive",  // shown as "Enable tamper detection" (5.1.3)
  // 5.1.3 — the triggers of the closer watching (core/tamper-guard.js), each a tick under the tamper switch
  TAMPER_ON_SENSITIVE:          "tamperOnSensitive",
  TAMPER_ON_HIDDEN_FIELD:       "tamperOnHiddenField",
  TAMPER_ON_CHECKOUT_WORDS:     "tamperOnCheckoutWords",
  TAMPER_ON_LOCKED_PAGES:       "tamperOnLockedPages"
});

// 5.1.0: groups are per tab — a group shows the rows of its tab whose fromLevel is the group's (protectionsInGroup).
// The order of this list IS the display order (tab order, then level).
// 5.1.6 (owner) — the order of the Scam protection tab's list: blocks first, then warnings; within each, generic before
// specific. The level-3 block is the last block; "Warn when opening a site that looks suspicious" is the very last row
// so people notice it. A Scam row missing here is listed after these (guard in ui/protections.js renderScamRules).
export const SCAM_LIST_ORDER = Object.freeze([
  // group 1 — Enable scam protection (blocks)
  PROTECTION_KEY.BLOCK_DIALOG_SPAM, PROTECTION_KEY.BLOCK_CLICK_FIX, PROTECTION_KEY.BLOCK_INVISIBLE_FORM_FOCUS,
  PROTECTION_KEY.BLOCK_DOUBLE_CLICKJACKING,
  PROTECTION_KEY.BLOCK_NOTIFICATION_PROMPTS, PROTECTION_KEY.BLOCK_PROTOCOL_HANDLERS, PROTECTION_KEY.BLOCK_REDIRECTS_DIALOGS,
  // group 2 — Warn before you share sensitive information (blocks, then warnings)
  PROTECTION_KEY.BLOCK_CONSENT_FIX, PROTECTION_KEY.BLOCK_SHARED_CODES, PROTECTION_KEY.WARN_SENSITIVE_PASTE,
  // group 3 — Warn about suspicious sites and links
  PROTECTION_KEY.WARN_XSS_LINKS, PROTECTION_KEY.WARN_DEVICE_CODE_PAGES, PROTECTION_KEY.WARN_SUSPICIOUS_SITES,
]);
// Next version (owner 2026-12-08) — the Scam tab's three switches, in order; each lists the rows that `requires` it
// (ui/protections.js renderScamGroups; core/policy.js protectionCounts).
export const SCAM_GROUPS = Object.freeze([
  PROTECTION_KEY.ENABLE_SCAM_PROTECTION, PROTECTION_KEY.WARN_SENSITIVE_SHARING, PROTECTION_KEY.WARN_SUSPICIOUS_LINKS
]);

export const PROTECTION_GROUPS = Object.freeze([
  Object.freeze({ tab: PROTECTION_TAB.BROWSING, title: "On every site",          fromLevel: LEVEL.MILD }),
  // titleNoSaferRegions: shown at levels where the safer-regions list has no effect (4–5)
  Object.freeze({ tab: PROTECTION_TAB.BROWSING, title: "Outside safer regions",  titleNoSaferRegions: "Extra — outside safer regions", fromLevel: LEVEL.SMART }),
  // 4.7.0: these four never had a "safer regions" phase (fromLevel is already past it) — one fixed title.
  Object.freeze({ tab: PROTECTION_TAB.BROWSING, title: "Level 4–5 only — extra web-platform blocks", fromLevel: LEVEL.HIGH }),
  // Next version (owner 2026-12-08: blocks before warnings) — the Download tab shows its block group ("Block risky
  // downloads", level 3) before its warning group ("Warn when a downloaded file looks risky", level 2).
  Object.freeze({ tab: PROTECTION_TAB.DOWNLOAD, title: "Outside safer regions",  titleNoSaferRegions: "Extra — outside safer regions", fromLevel: LEVEL.SMART }),
  Object.freeze({ tab: PROTECTION_TAB.DOWNLOAD, title: "On every site",          fromLevel: LEVEL.MILD }),
  Object.freeze({ tab: PROTECTION_TAB.SCAM,     title: "Scam protection",        fromLevel: LEVEL.MILD }),   // 5.1.3
  // 5.2.1 (owner): the frame sandbox (blockRedirectsDialogs) moved from level 3 to levels 4–5 — it broke payment and
  // 3-D Secure frames and Chrome already stops frames from redirecting the page without a click.
  Object.freeze({ tab: PROTECTION_TAB.SCAM,     title: "Scam protection — level 4–5 only", fromLevel: LEVEL.HIGH }),
  // 5.1.3 (owner): the switch and its four triggers under one heading
  Object.freeze({ tab: PROTECTION_TAB.TAMPER,   title: "Choose how tamper detection heuristics works", fromLevel: LEVEL.MILD }),
  // 5.1.3: blockObfuscatedEval moved here (level 3 and up, outside safer regions — its scope is unchanged)
  Object.freeze({ tab: PROTECTION_TAB.TAMPER,   title: "Tamper protection — level 3 and up", fromLevel: LEVEL.SMART })
]);

export const PROTECTIONS = Object.freeze([
  // Next version (owner 2026-12-07): block3pHttp narrowed to third-party SCRIPTS AND FRAMES over plain HTTP
  // ("Block 3P scripts and frames sent over plain, unencrypted HTTP"). Chrome itself blocks or upgrades other
  // plain-HTTP requests on HTTPS pages and, from Chrome 154, asks before opening a public site without HTTPS; code
  // and frames still load on a plain-HTTP page the user chose to open. Same key and number, saved ticks carry over.
  // Next version (owner 2026-12-04) — the "on every site" rows, each its own switch: first what a page loads, then the
  // data it sends out (exfiltrating), each from generic to specific (local network first, Web Bundles second: every
  // site, first party too); names, descriptions and order the same as Safe Surfing Sentinel and 3D Matrix. `whitelist`:
  // how the built-in whitelist applies at BUILTIN_EXEMPT_LEVELS (2 and 3) — REQUEST: requests to a whitelisted host ·
  // PAGE: a whitelisted site's own pages (the bot hosts are on the whitelist) · NONE: never (local network). The
  // abused-TLD/suspicious-domain exfiltration blocks also open the site warning, like the messaging-bot block.
  { key: PROTECTION_KEY.BLOCK_LOCAL_NETWORK, num: 1, label: "Block pages from reaching your local network", description: "Stops web pages from probing or connecting to devices on your local network.", fromLevel: LEVEL.MILD, scope: SCOPE.EVERY_SITE, mechanism: [MECH.DNR], whitelist: WHITELIST_EXEMPT.NONE },
  { key: PROTECTION_KEY.BLOCK_WEB_BUNDLES, num: 2, label: "Block Web Bundles (bundled resources that hide code)", description: "Blocks Web Bundle (.wbn) files on every site, also from the site itself — a packaging format that can hide malicious code from inspection.", fromLevel: LEVEL.MILD, scope: SCOPE.EVERY_SITE, mechanism: [MECH.DNR], whitelist: WHITELIST_EXEMPT.REQUEST },
  { key: PROTECTION_KEY.BLOCK_3P_HTTP, num: 3, label: "Block 3P scripts and frames sent over plain, unencrypted HTTP", description: "Blocks third-party scripts and frames sent over plain, unencrypted HTTP instead of HTTPS. Chrome itself blocks or upgrades other plain-HTTP requests on secure pages, and asks you about contact with your own computer.", fromLevel: LEVEL.MILD, scope: SCOPE.EVERY_SITE, mechanism: [MECH.DNR], whitelist: WHITELIST_EXEMPT.REQUEST },
  { key: PROTECTION_KEY.BLOCK_SUSPICIOUS_3P, num: 4, label: "Block 3P requests to raw IPs or odd ports", description: "Blocks third-party requests to raw IP addresses or sent over an unusual explicit port — rare for legitimate services. Contact with a program on your own computer (a company sign-in, for example) is left to Chrome, which asks you.", fromLevel: LEVEL.MILD, scope: SCOPE.EVERY_SITE, mechanism: [MECH.DNR], whitelist: WHITELIST_EXEMPT.REQUEST },
  { key: PROTECTION_KEY.BLOCK_ABUSED_TLDS, num: 5, label: "Block 3P scripts and frames from abused TLDs", description: "Blocks third-party scripts and frames from top-level domains disproportionately used for abuse.", fromLevel: LEVEL.MILD, scope: SCOPE.EVERY_SITE, mechanism: [MECH.DNR], whitelist: WHITELIST_EXEMPT.REQUEST },
  { key: PROTECTION_KEY.BLOCK_ABUSED_TLDS_LIVE, num: 6, label: "Block 3P WebSocket and WebTransport from abused TLDs", description: "Blocks third-party WebSocket and WebTransport connections to top-level domains disproportionately used for abuse.", fromLevel: LEVEL.MILD, scope: SCOPE.EVERY_SITE, mechanism: [MECH.DNR], whitelist: WHITELIST_EXEMPT.REQUEST },
  { key: PROTECTION_KEY.BLOCK_SUSPICIOUS_DOMAINS, num: 7, label: "Block 3P scripts and frames from suspicious domains", description: "Blocks third-party scripts and frames from the suspicious-domains list: free hosting and dynamic-DNS services abused for phishing, and known suspicious sites.", fromLevel: LEVEL.MILD, scope: SCOPE.EVERY_SITE, mechanism: [MECH.DNR], whitelist: WHITELIST_EXEMPT.REQUEST },
  { key: PROTECTION_KEY.BLOCK_SUSPICIOUS_DOMAINS_LIVE, num: 8, label: "Block 3P WebSocket and WebTransport from suspicious domains", description: "Blocks third-party WebSocket and WebTransport connections to the suspicious-domains list: free hosting and dynamic-DNS services abused for phishing, and known suspicious sites.", fromLevel: LEVEL.MILD, scope: SCOPE.EVERY_SITE, mechanism: [MECH.DNR], whitelist: WHITELIST_EXEMPT.REQUEST },
  { key: PROTECTION_KEY.BLOCK_EXFIL_ABUSED_TLDS, num: 9, label: "Block exfiltrating (phishing) data to abused TLDs", description: "Blocks a page sending data (form posts in frames, uploads, beacons) to another site on a top-level domain disproportionately used for abuse.", fromLevel: LEVEL.MILD, scope: SCOPE.EVERY_SITE, mechanism: [MECH.DNR], whitelist: WHITELIST_EXEMPT.REQUEST },
  { key: PROTECTION_KEY.BLOCK_EXFIL_SUSPICIOUS_DOMAINS, num: 10, label: "Block exfiltrating (phishing) data to suspicious domains", description: "Blocks a page sending data (form posts in frames, uploads, beacons) to another site on the suspicious-domains list: free hosting and dynamic-DNS services abused for phishing, and known suspicious sites.", fromLevel: LEVEL.MILD, scope: SCOPE.EVERY_SITE, mechanism: [MECH.DNR], whitelist: WHITELIST_EXEMPT.REQUEST },
  { key: PROTECTION_KEY.BLOCK_EXFIL_MESSAGING_BOTS, num: 11, label: "Block exfiltrating (phishing) data to messaging bots", description: "Blocks a page sending your data to Telegram, Discord or similar bot endpoints — a common phishing channel.", fromLevel: LEVEL.MILD, scope: SCOPE.EVERY_SITE, mechanism: [MECH.DNR], whitelist: WHITELIST_EXEMPT.PAGE },
  { key: PROTECTION_KEY.BLOCK_PROTOCOL_HANDLERS, label: "Block sites from registering custom protocol handlers", description: "Stops sites from registering themselves as the handler for links like mailto: or crypto-wallet URIs.", fromLevel: LEVEL.MILD,   scope: SCOPE.EVERY_SITE,        mechanism: [MECH.SCRIPT], tab: PROTECTION_TAB.SCAM, requires: PROTECTION_KEY.ENABLE_SCAM_PROTECTION, switchable: false },
  // 4.6.0: + sec-browser-locker.js (keyboard lock, fullscreen re-entry, "Leave site?" trap, history trap). Key kept (contract).
  // 5.1.5: the first support-scam sign (dialog loop, keyboard lock, fullscreen re-entry) sends the tab to the red warning
  // page; "Leave site?" is blocked only after such a sign (no typing detector any more).
  { key: PROTECTION_KEY.BLOCK_DIALOG_SPAM,       label: "Block browser-locker scams (popups, keyboard lock)", description: "Blocks browser-locker scams: endless popups, keyboard-lock tricks and fake full-screen support traps. A popup you ask for with a click or key (such as \"Are you sure?\") still shows (up to two per press); a popup that is blocked is announced on the page.",    fromLevel: LEVEL.MILD,   scope: SCOPE.EVERY_SITE,        mechanism: [MECH.SCRIPT], tab: PROTECTION_TAB.SCAM, requires: PROTECTION_KEY.ENABLE_SCAM_PROTECTION, switchable: false },
  { key: PROTECTION_KEY.BLOCK_CLICK_FIX,         label: "Block ClickFix-style clipboard hijacking scams", description: "Blocks ClickFix scams that trick you into pasting malicious clipboard commands into Run or a terminal, warns when a page shows fake \u201cverify you are human\u201d steps that end in pasting into Run or a terminal, and blocks a page from swapping a crypto wallet address you copied for a different one.",        fromLevel: LEVEL.MILD,   scope: SCOPE.EVERY_SITE,        mechanism: [MECH.SCRIPT], tab: PROTECTION_TAB.SCAM, requires: PROTECTION_KEY.ENABLE_SCAM_PROTECTION, switchable: false },   // 4.7.0: + bridge → warning; 5.2.0 (S3): + wallet-address swap; 6.1.1: + lure-page warning
  // 5.2.0 (S1) — DOM-based extension clickjacking (Tóth, DEF CON 33): ISOLATED world only (part of
  // security/scam-guard-bridge.js); silent (no page is interrupted) — if Tamper protection is also on, its own
  // "Hidden password or card field" sign already explains the page via the toolbar icon.
  { key: PROTECTION_KEY.BLOCK_INVISIBLE_FORM_FOCUS, label: "Block invisible sign-in forms from triggering your password manager", description: "Stops a hidden password or card field from grabbing focus to open your password manager's fill menu, then hiding it so a click meant for that menu lands on the page instead.", fromLevel: LEVEL.MILD, scope: SCOPE.EVERY_SITE, mechanism: [MECH.SCRIPT], tab: PROTECTION_TAB.SCAM, requires: PROTECTION_KEY.ENABLE_SCAM_PROTECTION, switchable: false },
  // Next version (owner 2026-12-08) — DoubleClickjacking: part of security/scam-guard-bridge.js (ISOLATED, top frame).
  { key: PROTECTION_KEY.BLOCK_DOUBLE_CLICKJACKING, label: "Block clicks on a page that just appeared under your mouse", description: "Stops the double-click trick: a scam page asks you to double-click and swaps in another page between the two clicks, so your second click presses its \"Allow\" button. A click is ignored only if the page came to the front a moment ago and the mouse has not moved; move the mouse and click again.", fromLevel: LEVEL.MILD, scope: SCOPE.EVERY_SITE, mechanism: [MECH.SCRIPT], tab: PROTECTION_TAB.SCAM, requires: PROTECTION_KEY.ENABLE_SCAM_PROTECTION, switchable: false },
  // 4.7.1: ISOLATED world only (security/consentfix-paste-guard.js); the warning goes through core/page-scam-guard.js.
  // 5.1.2 (user decision): next to blockClickFix — both are "paste this" scams.
  { key: PROTECTION_KEY.BLOCK_CONSENT_FIX,       label: "Block pasting a sign-in address into a website", description: "Blocks ConsentFix scams that trick you into pasting your own sign-in address into a fake consent box.",      fromLevel: LEVEL.MILD,   scope: SCOPE.EVERY_SITE,        mechanism: [MECH.SCRIPT], tab: PROTECTION_TAB.SCAM, requires: PROTECTION_KEY.WARN_SENSITIVE_SHARING, switchable: false },
  { key: PROTECTION_KEY.WARN_SUSPICIOUS_SITES, label: "Warn when opening a site that looks suspicious", description: "Warns before you continue onto a site that scores as suspicious: a lookalike domain or brand impersonation, a page inside the system folders of a (hacked) WordPress site, or several smaller signs together — such as an odd domain name or a long chain of redirects through other sites.", fromLevel: LEVEL.MILD, scope: SCOPE.EVERY_SITE, mechanism: [MECH.NAVIGATION], tab: PROTECTION_TAB.SCAM, requires: PROTECTION_KEY.WARN_SUSPICIOUS_LINKS, switchable: false },
  // 4.7.0: the site that SENT the user decides the level (core/device-code-guard.js); amber warning page.
  { key: PROTECTION_KEY.WARN_DEVICE_CODE_PAGES,  label: "Warn when a site sends you to enter a sign-in code", description: "Warns before you enter a device sign-in code — a technique abused for account-hijacking phishing.",   fromLevel: LEVEL.MILD,   scope: SCOPE.EVERY_SITE,        mechanism: [MECH.NAVIGATION], tab: PROTECTION_TAB.SCAM, requires: PROTECTION_KEY.WARN_SUSPICIOUS_LINKS, switchable: false },
  // 5.1.2 (user decision): reflected XSS from a link — another website (the request's `initiator`, as warnDeviceCodePages)
  // opens a page whose address carries script markup (data/constants.js XSS_MARKUP_PATTERNS). Amber warning page,
  // "Continue once" (core/xss-link-guard.js). The DOM-XSS half is a Tamper Protection finding (tgAddressScript).
  { key: PROTECTION_KEY.WARN_XSS_LINKS,          label: "Warn about links with hidden code (XSS)", description: "A link on another website can hide code in its address. If the site you open runs that code, it acts as you: with your sign-in, it can read what you type or make changes in your account. You get a warning first, and you decide whether to continue.", fromLevel: LEVEL.MILD, scope: SCOPE.EVERY_SITE, mechanism: [MECH.NAVIGATION], tab: PROTECTION_TAB.SCAM, requires: PROTECTION_KEY.WARN_SUSPICIOUS_LINKS, switchable: false },
  { key: PROTECTION_KEY.WARN_RISKY_DOWNLOADS,    label: "Warn when a downloaded file looks risky", description: "Shows a warning page before an unfamiliar, risky-looking downloaded file (executable, script, archive) opens.",               fromLevel: LEVEL.MILD,   scope: SCOPE.EVERY_SITE,        mechanism: [MECH.DOWNLOAD], tab: PROTECTION_TAB.DOWNLOAD },
  // 4.6.0: MAIN-world hook catches form.submit() (no submit event); the ISOLATED script asks the service worker
  // (core/password-form.js) and shows the in-page warning.
  { key: PROTECTION_KEY.WARN_PASSWORD_FORMS,     label: "Warn when a password form sends to another site", description: "Warns when a password field you're submitting will send its data to a different site than the one you're on.",       fromLevel: LEVEL.MILD,   scope: SCOPE.EVERY_SITE,        mechanism: [MECH.SCRIPT], scripts: ["security/sec-form-submit-hook.js"], isolatedScripts: ["security/password-form-guard.js"], tab: PROTECTION_TAB.TAMPER, requires: PROTECTION_KEY.WATCH_TAMPER_SENSITIVE, switchable: false },
  // 5.0.2: "SuperPixel"/Magecart payment-skimmer check — MAIN-world detection (security/sec-skimmer-warn.js: a
  // fake Facebook-Pixel-loader domain mismatch, or a non-same-origin iframe overlapping a payment field), bridged
  // to the service worker exactly as ClickFix/ConsentFix are (isolatedScripts bridge → core/page-scam-guard.js).
  // Warn-only (never blocks) by design — the detector itself does not stop the page.
  { key: PROTECTION_KEY.WARN_PAYMENT_SKIMMER,    label: "Warn about a fake payment-pixel overlay (skimmer scams)", description: "Warns when a page loads a fake tracking-pixel script or draws a payment overlay that doesn't belong to the site — a Magecart-style card-skimming scam.", fromLevel: LEVEL.MILD, scope: SCOPE.EVERY_SITE, mechanism: [MECH.SCRIPT], scripts: ["security/sec-skimmer-warn.js"], isolatedScripts: ["security/skimmer-bridge.js"], tab: PROTECTION_TAB.TAMPER, requires: PROTECTION_KEY.WATCH_TAMPER_SENSITIVE, switchable: false },
  // 4.7.0: own file (security/fake-window-guard.js) — NOT shared with warnPasswordForms, see that file's header for why.
  { key: PROTECTION_KEY.BLOCK_FAKE_SIGNIN_WINDOW, label: "Warn about a fake sign-in window drawn on a page", description: "Warns when a page draws a fake browser or OS sign-in window with HTML/CSS — a common phishing trick.", fromLevel: LEVEL.MILD, scope: SCOPE.EVERY_SITE, mechanism: [MECH.SCRIPT], isolatedScripts: ["security/fake-window-guard.js"], tab: PROTECTION_TAB.TAMPER, requires: PROTECTION_KEY.WATCH_TAMPER_SENSITIVE, switchable: false },
  { key: PROTECTION_KEY.BLOCK_SCP_PRIVACY,       num: 12, label: "Block camera, mic, screen-share and clipboard reads", description: "Blocks pages from reading your camera, microphone, screen contents or clipboard without asking you.",   fromLevel: LEVEL.SMART, scope: SCOPE.OUTSIDE_SAFER_REGIONS, mechanism: [MECH.HEADER], alsoHighRisk: true },
  { key: PROTECTION_KEY.BLOCK_SCP_SECURITY,      num: 13, label: "Block Bluetooth, Serial, HID, USB and motion-sensor access", description: "Blocks pages from accessing Bluetooth, Serial, HID and USB devices connected to your computer, and from reading motion sensors (a way to fingerprint your device).",    fromLevel: LEVEL.SMART, scope: SCOPE.OUTSIDE_SAFER_REGIONS, mechanism: [MECH.HEADER], alsoHighRisk: true },
  // 5.1.2 (user decision): the former four obfuscation protections (eval, Function, setTimeout, setInterval) are ONE
  // protection with one scriptlet; the eval key is kept (contract), so its tick carries over.
  // 5.1.3: blockHighRiskEval (every eval on known high-risk sites) is gone, and so is this protection's high-risk-site
  // escalation. Owner 2026-11-24 (evening): back on the FIREWALL tab as number 10 with its own tick, in the "Outside
  // safer regions" group (level 3 outside safer regions, levels 4–5 every site) — it is a block, not tamper watching;
  // the level-5 "every eval() blocked" (sec-no-eval-strict.js, strictScripts) is dropped. When it blocks on a page
  // that tamper protection watches closely, the sign tgObfuscatedCode still counts there.
  { key: PROTECTION_KEY.BLOCK_OBFUSCATED_EVAL,   num: 14, label: "Block obfuscated code execution (eval, Function, timers)", description: "Blocks eval(), Function() and string setTimeout()/setInterval() calls that run obfuscated, disguised code; ordinary code is never touched. Pages with \"login\" or \".aspx\" in the address, and sites with their own strict code rules, are left alone.", fromLevel: LEVEL.SMART, scope: SCOPE.OUTSIDE_SAFER_REGIONS, mechanism: [MECH.SCRIPT, MECH.HEADER], scripts: ["security/sec-no-obfuscated-code.js"], inheritedFrames: true, headerDecides: true },
  { key: PROTECTION_KEY.BLOCK_NOTIFICATION_PROMPTS, label: "Block notification prompts that appear without a click", description: "Blocks a notification-permission prompt from popping up the moment a page loads, before you've clicked anything.", fromLevel: LEVEL.MILD, scope: SCOPE.EVERY_SITE, mechanism: [MECH.SCRIPT], tab: PROTECTION_TAB.SCAM, requires: PROTECTION_KEY.ENABLE_SCAM_PROTECTION, switchable: false },   // 4.6.0
  { key: PROTECTION_KEY.BLOCK_REDIRECTS_DIALOGS, label: "Block redirects and dialogs from frames", description: "Blocks embedded frames from redirecting the top page or opening dialogs without your interaction.",              fromLevel: LEVEL.HIGH, scope: SCOPE.OUTSIDE_SAFER_REGIONS, mechanism: [MECH.HEADER], alsoHighRisk: true, tab: PROTECTION_TAB.SCAM, requires: PROTECTION_KEY.ENABLE_SCAM_PROTECTION, switchable: false },
  { key: PROTECTION_KEY.BLOCK_EXFIL_WEB_SERVICES, num: 15, label: "Block exfiltrating (phishing) data to web services", description: "Blocks a page sending your data to known phishing-exfiltration web services, and warns about the site.",   fromLevel: LEVEL.SMART, scope: SCOPE.OUTSIDE_SAFER_REGIONS, mechanism: [MECH.DNR], alsoHighRisk: true },   // 4.6.0: block + site warning
  { key: PROTECTION_KEY.BLOCK_RISKY_DOWNLOADS,   label: "Block risky downloads (programs, scripts, archives)", description: "Blocks risky downloads outright (not just a warning) — programs, scripts, archives. Off by default.",   fromLevel: LEVEL.SMART, scope: SCOPE.OUTSIDE_SAFER_REGIONS, mechanism: [MECH.DOWNLOAD], defaultOff: true, alsoHighRisk: true, tab: PROTECTION_TAB.DOWNLOAD, requires: PROTECTION_KEY.WARN_RISKY_DOWNLOADS },   // 4.7.0 (user correction): alsoHighRisk despite defaultOff — a high-risk site re-enables it for that site/visit only, the default stays off everywhere else
  // 4.7.0 — "Level 4–5 only" group (fromLevel: LEVEL.HIGH skips these groups' safer-regions phase entirely).
  // CSP-based (declarativeNetRequest modifyHeaders): core/rule-builder.js headerRules().
  { key: PROTECTION_KEY.BLOCK_WEBSOCKETS,        num: 16, label: "Block third-party WebSocket connections", description: "Blocks WebSocket connections to other origins (the page's own WebSockets still work) — sometimes used to exfiltrate data.",                          fromLevel: LEVEL.HIGH,   scope: SCOPE.OUTSIDE_SAFER_REGIONS, mechanism: [MECH.HEADER, MECH.DNR], alsoHighRisk: true },
  // Attribute-stripping (MAIN-world script deletes window.WebTransport before page code runs) — CSP's connect-src
  // cannot separate WebTransport from ordinary fetch (both use the "https" scheme), see CSP_NO_WS_VALUE's comment.
  { key: PROTECTION_KEY.BLOCK_WEBTRANSPORT,      num: 17, label: "Block third-party WebTransport connections", description: "Blocks WebTransport connections to other origins (the page's own WebTransport still works).",                       fromLevel: LEVEL.HIGH,   scope: SCOPE.OUTSIDE_SAFER_REGIONS, mechanism: [MECH.DNR], alsoHighRisk: true },
  // 5.1.0 — Tamper Protection (core/tamper-guard.js, data/tamper-rules.js), ONE switch. It owns the two page scripts:
  // the MAIN-world half saves the original built-ins at document_start and reports what changed; the ISOLATED half
  // reports the page's banking/payment signals and arms the closer watching; the level slider widens where it is armed.
  // Warn-only: never blocks. No trustedExempt — a recognised bank is exactly the page to watch.
  // 5.1.3 (user decisions 2026-11-24): Scam protection — ONE switch that owns two bundles (one injection per world
  // instead of 6–8): security/scam-guard-page.js (MAIN: browser-locker, ClickFix, notification prompts, payment and
  // protocol handlers) and security/scam-guard-bridge.js (ISOLATED: ClickFix bridge, ConsentFix, never-share codes).
  // The rows under it are not switchable; the navigation warnings and the frames header follow the switch too.
  // trustedExempt BUILTIN_PAYMENT: the payment hosts' first-party exemption of the former blockPaymentHandlers (levels
  // 3–4) now applies to the whole bundle there. Next version (owner 2026-12-07): blockPaymentHandlers itself is removed
  // (Chrome 158 no longer lets a page register a payment handler: registration.paymentManager has only userHint and
  // enableDelegations left, installing happens only inside Chrome's own payment sheet). The exemption stays for its
  // own sake: no scam checks on a known payment provider's own pages (fewer false alarms in payment flows).
  // inheritedFrames (next version, owner 2026-12-07): the bundle also runs in blank same-site frames (about:blank,
  // srcdoc) — a page could otherwise copy a ClickFix command, or loop dialogs, from a blank frame it made itself
  // (tested in Chrome 158: a textarea selected and copied inside such a frame got through).
  { key: PROTECTION_KEY.ENABLE_SCAM_PROTECTION, label: "Enable scam protection", description: "Stops tricks a page plays on you: fake browser lock-ups, paste-this-command scams, invisible sign-in forms, notification and dialog tricks.", fromLevel: LEVEL.MILD, scope: SCOPE.EVERY_SITE, mechanism: [MECH.SCRIPT], scripts: ["security/scam-guard-page.js"], macScripts: ["security/scam-guard-mac.js"], isolatedScripts: ["security/tab-level.js", "security/scam-guard-bridge.js"], topIsolatedScripts: ["security/scam-guard-top.js"], inheritedFrames: true, trustedExempt: BUILTIN_PAYMENT, tab: PROTECTION_TAB.SCAM },
  { key: PROTECTION_KEY.BLOCK_SHARED_CODES, label: "Block giving away codes and recovery phrases", description: "Stops pasting a one-time or recovery code into a message, and warns when you enter a wallet recovery phrase on a website.", fromLevel: LEVEL.MILD, scope: SCOPE.EVERY_SITE, mechanism: [MECH.SCRIPT], tab: PROTECTION_TAB.SCAM, requires: PROTECTION_KEY.WARN_SENSITIVE_SHARING, switchable: false },
  // Next version (owner 2026-12-08) — the Scam tab's second and third switch (SCAM_GROUPS). Each is independent of
  // "Enable scam protection". The second owns the paste checks' script (moved out of the scam bundle); the third has
  // no script: its rows are navigation checks in the service worker.
  { key: PROTECTION_KEY.WARN_SENSITIVE_SHARING, label: "Warn before you share sensitive information", description: "Stops or warns when you paste or type something you should not give away: a sign-in address, a code, a recovery phrase, a card number, key or ID number.", fromLevel: LEVEL.MILD, scope: SCOPE.EVERY_SITE, mechanism: [MECH.SCRIPT], isolatedScripts: ["security/tab-level.js", "security/share-guard.js"], tab: PROTECTION_TAB.SCAM },
  { key: PROTECTION_KEY.WARN_SUSPICIOUS_LINKS, label: "Warn about suspicious sites and links", description: "Warns before you continue onto a site or link that looks like a scam.", fromLevel: LEVEL.MILD, scope: SCOPE.EVERY_SITE, mechanism: [MECH.NAVIGATION], tab: PROTECTION_TAB.SCAM },
  { key: PROTECTION_KEY.WARN_SENSITIVE_PASTE, label: "Warn before pasting card numbers, keys or ID numbers", description: "Warns when you paste a card number, secret key or your national ID number into a message box, such as an AI chat.", fromLevel: LEVEL.MILD, scope: SCOPE.EVERY_SITE, mechanism: [MECH.SCRIPT], tab: PROTECTION_TAB.SCAM, requires: PROTECTION_KEY.WARN_SENSITIVE_SHARING, switchable: false },
  { key: PROTECTION_KEY.WATCH_TAMPER_SENSITIVE,  label: "Enable tamper detection", description: "Warns, with a risk rating, when something changes how a page works or sends your password, card number or IBAN elsewhere. The ticks below choose which pages are watched closely. Also covers the password-form, payment-skimmer and fake sign-in-window warnings.", fromLevel: LEVEL.MILD, scope: SCOPE.EVERY_SITE, mechanism: [MECH.SCRIPT, MECH.TAMPER], scripts: ["security/tamper-guard-page.js"], isolatedScripts: ["security/tamper-guard-bridge.js"], inheritedFrames: true, tab: PROTECTION_TAB.TAMPER },
  // 5.1.3 — when tamper detection watches a page closely (core/tamper-guard.js ARMED_BY). Each its own tick, all
  // requiring the switch; decided in the service worker from the page's signals — no scripts of their own.
  { key: PROTECTION_KEY.TAMPER_ON_SENSITIVE,       label: "Enable on banking and payment pages", description: "Watches a page closely when it is a known bank or payment site, embeds a payment provider, or has a card or IBAN field.", fromLevel: LEVEL.MILD, scope: SCOPE.EVERY_SITE, mechanism: [MECH.TAMPER], tab: PROTECTION_TAB.TAMPER, requires: PROTECTION_KEY.WATCH_TAMPER_SENSITIVE },
  { key: PROTECTION_KEY.TAMPER_ON_HIDDEN_FIELD,    label: "Enable when a hidden password or card field is added", description: "Watches a page closely when it holds a password or card field hidden as a trick — a hidden field named like one, or a field made invisible while the form around it is visible. Fields in closed menus, dialogs or sign-in steps do not count. A way to collect what your browser fills in.", fromLevel: LEVEL.MILD, scope: SCOPE.EVERY_SITE, mechanism: [MECH.TAMPER], tab: PROTECTION_TAB.TAMPER, requires: PROTECTION_KEY.WATCH_TAMPER_SENSITIVE },
  { key: PROTECTION_KEY.TAMPER_ON_CHECKOUT_WORDS,  label: "Enable on pages with checkout and payment keywords", description: "Watches a page closely from the start when its address has a checkout, cart or payment word (EU languages) or a crypto-currency word such as wallet or bitcoin (also in the site name), before a skimmer loaded later can act.", fromLevel: LEVEL.MILD, scope: SCOPE.EVERY_SITE, mechanism: [MECH.TAMPER], tab: PROTECTION_TAB.TAMPER, requires: PROTECTION_KEY.WATCH_TAMPER_SENSITIVE },
  { key: PROTECTION_KEY.TAMPER_ON_LOCKED_PAGES,    label: "Enable on locked pages", description: "Watches pages of sites you locked to a level closely (a site locked at level 1, trusted, is never watched).", fromLevel: LEVEL.MILD, scope: SCOPE.EVERY_SITE, mechanism: [MECH.TAMPER], tab: PROTECTION_TAB.TAMPER, requires: PROTECTION_KEY.WATCH_TAMPER_SENSITIVE },
  // 4.7.6: "Block inline scripts (strict content policy)" (blockInlineScripts) removed here —
  // its CSP (script-src with no 'unsafe-inline', no nonce/hash) blocked a site's own legitimate inline
  // <script> tags the same as an injected one, so it broke most sites it ran on instead of protecting them.
].map((p) => Object.freeze(p)));

export const PROTECTION_KEYS = Object.freeze(PROTECTIONS.map((p) => p.key));
// Protections that start unticked (install, reset, and states that predate them — STATE_MIGRATIONS).
export const DEFAULT_OFF_KEYS = Object.freeze(PROTECTIONS.filter((p) => p.defaultOff).map((p) => p.key));
export const PROTECTION_BY_KEY = Object.freeze(Object.fromEntries(PROTECTIONS.map((p) => [p.key, p])));
// 5.1.0 — the tab a protection is listed on (absent field = the Browsing tab).
export function tabOf(p) {
  return p.tab || PROTECTION_TAB.BROWSING;
}
// 5.0.7 — the ONE definition of which protections a group shows and in what order (C21: the settings page,
// the popup and tools/check-protection-keys.mjs all read this; nobody re-derives it). A group shows the rows
// of its tab (5.1.0) whose fromLevel is the group's, in registry order; groups follow PROTECTION_GROUPS' order.
// `num` must equal a protection's position in PROTECTIONS_IN_DISPLAY_ORDER (checked by tools/check-protection-keys.mjs).
export function protectionsInGroup(group) {
  return PROTECTIONS.filter((p) => tabOf(p) === group.tab && p.fromLevel === group.fromLevel);
}
// 5.1.0: only switchable rows of numbered tabs are numbered and listed here; num = position in this list.
export function isNumbered(p) {
  return p.switchable !== false && PROTECTION_TAB_NUMBERED.includes(tabOf(p));
}
export const PROTECTIONS_IN_DISPLAY_ORDER = Object.freeze(PROTECTION_GROUPS.flatMap(protectionsInGroup).filter(isNumbered));
