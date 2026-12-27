#!/usr/bin/env node
// ── test-site-scorer.mjs ─────────────────────────────────────────────────────
// Unit test (4.4.0) for the SITE check's local scoring (core/site-scorer.js) — first test of this module.
//   1. Shared weights come from DownloadSentinel's SCORING_CONFIG (single source; they had drifted).
//   2. Platform rule: a developer-hosting platform hit that is the only real signal counts half (no warning
//      for an ordinary vercel.app / github.io site); with any other signal it counts in full.
//   3. Brand name on a platform (paypal-login.vercel.app) is a signal of its own; an org page whose label IS
//      the brand (microsoft.github.io) is not. Dynamic-DNS hosts are not softened.
//   4. (4.4.1) Dialog staged by protection level (SITE_DIALOG_FROM) with WarnPolicy site exceptions:
//      expected dialog yes/no per level (6.2.0: Mild's line is −30; a hard fact is red).
//   5. (6.2.0, owner 2026-12-09) the active-threat list is gone: file links on platforms are judged by the platform
//      rating (×0.5 ÷ the level's deflator) + the file type × OS; a platform with its own pages (github.com, gitlab.com)
//      counts only on its file paths; a "www-" domain is a level-1 hard fact (red). The full design cases are in
//      test-warning-signs.mjs.
// Expected severities only — scores are derived from the constants, never typed here.
//
// Usage:  node test-site-scorer.mjs --extension ../3P-Matrix
// Exit:   0 = all pass · 1 = a case failed · 2 = did not run (C38)
// ─────────────────────────────────────────────────────────────────────────────

import { existsSync } from "node:fs";
import { join, resolve, dirname } from "node:path";
import { pathToFileURL, fileURLToPath } from "node:url";
import { defaultRoots } from "./repo-layout.mjs";
const HERE_DIR = dirname(fileURLToPath(import.meta.url));

// ── Settings (one place) ─────────────────────────────────────────────────────
const EXIT = Object.freeze({ OK: 0, FAILED: 1, DID_NOT_RUN: 2 });
const CASES = Object.freeze([
  // [url, expected severity key]  (SEVERITY.NONE / SUSPECT / PHISHING)
  ["https://global-privacy-control.vercel.app/", "NONE"],       // the 2026-10-25 report
  ["https://my-blog.github.io/",                 "NONE"],
  ["https://microsoft.github.io/",               "NONE"],       // the org's own GitHub page
  ["https://paypal-login.vercel.app/",           "PHISHING"],   // brand on a platform
  ["https://microsoft-365-verify.netlify.app/",  "PHISHING"],
  ["https://microsoft-support.github.io/",       "PHISHING"],   // not the org page: label ≠ keyword
  ["https://login.duckdns.org/",                 "PHISHING"],   // dynamic DNS: not softened
  // 4.5.6 (user decision): a site on DownloadSentinel's "misused for malware delivery" list is no risk to VISIT —
  // only a host someone created on it (login.duckdns.org above). Downloads from these stay fully scored.
  ["https://discord.com/channels/1/2",           "NONE"],
  ["https://www.discord.com/",                   "NONE"],
  ["https://t.me/somechannel",                   "NONE"],
  ["https://bit.ly/abc",                         "NONE"],
  ["https://drive.google.com/file/d/x/view",     "NONE"],
  ["https://duckdns.org/",                       "NONE"],
  ["https://paypa1.com/",                        "PHISHING"],   // look-alike, unchanged
  ["https://www.paypal.com/",                    "NONE"],

  // Next version (owner 2026-12-09): file links are download protection's job — the site check judges pages only, so a
  // file address on a platform gets no site sign (the download check judges the file when it arrives).
  ["https://raw.githubusercontent.com/user/repo/main/payload.zip",        "NONE"],
  ["https://raw.githubusercontent.com/user/repo/main/README.md",         "NONE"],
  ["https://github.com/user/repo/releases/download/v1.0/tool.exe",       "NONE"],
  ["https://github.com/user/repo/raw/main/dropper.rar",                  "NONE"],
  ["https://github.com/user/repo/raw/main/install.sh",                   "NONE"],
  ["https://github.com/user/repo/releases/download/v1.0/notes.txt",      "NONE"],
  ["https://github.com/user/repo/archive/refs/heads/main.zip",           "NONE"],
  ["https://github.com/user/repo/issues/42",                            "NONE"],
  ["https://gitlab.com/user/repo/-/raw/main/payload.zip",                "NONE"],
  ["https://gitlab.com/user/repo/-/blob/main/README.md",                 "NONE"],

  // Next version (owner 2026-12-07) — hacked-WordPress pages (strong) and domain shape (small, never alone).
  ["https://bakery-example.com/wp-content/uploads/2024/secure/",          "SUSPECT"],  // a kit folder in uploads
  ["https://bakery-example.com/wp-includes/js/login.php",                 "SUSPECT"],
  ["https://bakery-example.com/wp-content/plugins/akismet/verify.html",   "SUSPECT"],
  ["https://bakery-example.com/wp-admin/office365.html",                  "SUSPECT"],
  ["https://bakery-example.com/.well-known/pki-validation/login/",        "SUSPECT"],
  ["https://bakery-example.com/wp-content/uploads/2024/05/photo.jpg",     "NONE"],     // a picture is not a page
  ["https://bakery-example.com/wp-admin/edit.php",                       "NONE"],     // the real admin
  ["https://bakery-example.com/.well-known/change-password",             "NONE"],     // Chrome's change-password button
  // Next version (owner 2026-12-23): the web host's human check, and exact names only.
  ["https://bakery-example.com/.well-known/sgcaptcha/?r=%2F&y=ipc:1",     "NONE"],
  ["https://bakery-example.com/.well-known/captcha/",                     "NONE"],
  ["https://bakery-example.com/.well-known/captcha/login.php",            "SUSPECT"],
  ["https://bakery-example.com/.well-known/sgcaptcha-x/",                 "SUSPECT"],
  ["https://bakery-example.com/shop/.well-known/captcha/",                "SUSPECT"],
  ["https://bakery-example.com/.well-known/change-password-x/",           "SUSPECT"],
  ["https://bakery-example.com/.well-known/acme-challenge/abc_D-1",       "NONE"],
  ["https://bakery-example.com/blog/2024/05/new-bread/",                 "NONE"],
  ["https://my-very-long-name-with-many-hyphens.example.com/",           "NONE"],     // shape alone never warns
  ["https://a_b.example.com/",                                           "NONE"],

  // Next version (owner 2026-12-09) — the same page rule for Joomla, Drupal and Magento folders (option A: names
  // typical of one CMS only; pages = .php .phtml .htm .html; routes and the real logins never match).
  ["https://bakery-example.com/administrator/components/com_users/login.php", "SUSPECT"],
  ["https://bakery-example.com/components/com_kit/office365.html",       "SUSPECT"],
  ["https://bakery-example.com/images/stories/secure/index.php",         "SUSPECT"],
  ["https://bakery-example.com/sites/default/files/bank/verify.html",    "SUSPECT"],
  ["https://bakery-example.com/core/misc/login.phtml",                   "SUSPECT"],
  ["https://bakery-example.com/pub/media/wysiwyg/paypal/signin.php",     "SUSPECT"],
  ["https://bakery-example.com/media/catalog/product/x/login.htm",       "SUSPECT"],
  ["https://bakery-example.com/administrator/",                          "NONE"],     // the real Joomla login
  ["https://bakery-example.com/administrator/index.php",                 "NONE"],
  ["https://bakery-example.com/index.php/component/content/article",     "NONE"],     // a Joomla route
  ["https://bakery-example.com/sites/default/files/menu.pdf",            "NONE"],     // a file, not a page
  ["https://bakery-example.com/node/42",                                 "NONE"],     // a Drupal route (no extension)
  ["https://bakery-example.com/images/login.php",                        "NONE"],     // generic folder name: left out
  ["https://bakery-example.com/modules/login.php",                       "NONE"],
]);

// [url, dialog per level Mild/Medium/High/Strict ("D" = dialog, "-" = none), exception expected?]
const LEVEL_CASES = Object.freeze([
  ["https://global-privacy-control.vercel.app/", "--DD", false],   // platform alone: strict levels only
  ["http://example.org/",                        "---D", false],   // plain HTTP alone: Strict only
  ["https://cheap-shoes.top/",                   "--DD", false],   // abused TLD alone (next version: −20 → High / Strict)
  ["https://cheap-shoes.top/", "DDDD", false, { initiator: "https://mail.google.com" }],   // abused TLD + chat link: every level
  ["https://rabobank-veilig.click/",             "DDDD", true],    // next version: brand + abused TLD = impersonation
  ["https://my.synology.me:5001/",               "----", false],   // next version: device-vendor DDNS + its port
  ["https://203.0.113.9/",                       "DDDD", false],   // bare IP
  ["https://paypa1.com/",                        "DDDD", true],    // impersonation: every level
  ["https://paypal-login.vercel.app/",           "DDDD", true],
  ["https://login.duckdns.org/",                 "DDDD", false],   // score alone is enough
  ["https://www.paypal.com/",                    "----", false],
  ["https://bakery-example.com/wp-content/uploads/kit/", "DDDD", false],
  // Next version (owner 2026-12-23): how the page was reached — own link: small, never alone; sign-in / payment: no sign.
  ["https://bakery-example.com/wp-content/plugins/viewer/view.php", "----", false, { initiator: "https://www.bakery-example.com" }],
  ["https://bakery-example.com/wp-content/plugins/pay/return.php", "----", false, { initiator: "https://checkout.stripe.com" }],
  ["https://bakery-example.com/components/com_shop/return.php", "----", false, { initiator: "https://login.microsoftonline.com" }],
  ["https://bakery-example.com/wp-content/plugins/pay/return.php", "DDDD", false, { initiator: "https://other-example.org" }],
  ["https://bakery-example.com/wp-content/plugins/pay/return.php", "DDDD", false, { initiator: "null" }],
  ["https://bakery-example.top/wp-content/uploads/kit/", "DDDD", false, { initiator: "https://bakery-example.top" }],   // + an abused TLD
  ["https://bakery-example.com/components/com_kit/login.php", "DDDD", false],   // next version: hacked-CMS page, every level   // next version: hacked-WordPress page, every level
]);
const DIALOG_MARK = "D";

function arg(name) { const i = process.argv.indexOf(`--${name}`); return i === -1 ? null : process.argv[i + 1]; }
const ext = resolve(arg("extension") || defaultRoots(HERE_DIR).extension);   // 5.0.9: repo-layout.mjs
if (!existsSync(join(ext, "manifest.json"))) {
  console.error(`test-site-scorer: DID NOT RUN — not an extension folder: ${ext}`);
  process.exit(EXIT.DID_NOT_RUN);
}
const load = (rel) => import(pathToFileURL(join(ext, rel)).href);
const { scoreLocal, combine, dialogDecision } = await load("core/site-scorer.js");
const { SCORE, SEVERITY, LEVEL, SITE_DIALOG_FROM } = await load("data/constants.js");
const { SCORING_CONFIG } = await load("lib/downloadsentinel/protection/ScoringEngineV2.js");

let failed = 0;
function ok(name, cond, detail) {
  if (cond) console.log(`  PASS ${name}`);
  else { failed++; console.log(`  FAIL ${name}  ${detail ?? ""}`); }
}

// 1. single source
const SHARED = Object.freeze({
  IP_HOST: "IP_HOST_PENALTY", DOMAIN_LIST_BASE: "HOST_DOMAIN_BASE_SCORE",
  HOST_LIST_BASE: "HOST_LIST_BASE_SCORE", SKETCHY_URL_BASE: "HOST_SKETCHY_URL_BASE",
  LOOKALIKE_BRAND: "LOOKALIKE_BRAND_SCORE", LOOKALIKE_SITE: "LOOKALIKE_SITE_SCORE",
  PLATFORM_SOLO_DIVISOR: "RISKY_HOSTING_SOLO_DIVISOR",
});
for (const [mine, ds] of Object.entries(SHARED)) {
  ok(`SCORE.${mine} === DS SCORING_CONFIG.${ds}`, SCORE[mine] === SCORING_CONFIG[ds], `${SCORE[mine]} vs ${SCORING_CONFIG[ds]}`);
}

// 2 + 3. severities. Uses local.severity — scoreLocal()'s OWN final answer — not a fresh
// combine(local.entries) here: raw.githubusercontent.com and gitlab.com are themselves on
// DownloadSentinel's RiskyHostingSites list, so a bare combine() call on their entries hits
// the exact CombinationScoring family-drop bug the 4.4.9 floor exists to prevent (caught by
// this test's own fault-verification run — see C42 — when this loop still called combine()
// directly and two ActiveThreatHost cases failed for the wrong reason).
for (const [url, expect] of CASES) {
  const local = scoreLocal(url);
  ok(`${url} → ${expect}`, local.severity === SEVERITY[expect], `got ${local.severity} (${local.score}): ${local.entries.map((e) => `${e.source} ${e.score}`).join(", ")}`);
}

// 2. a later (online) signal sees the FULL platform score — the rule runs inside combine()
const plain = scoreLocal("https://new-site.vercel.app/");
const alone = combine(plain.entries).score;
const withAge = combine([...plain.entries, { score: SCORE.RDAP_YOUNG, label: "young", source: "RDAP" }]).score;
ok("platform hit alone is halved; with a young-domain signal it counts in full",
   withAge < alone && withAge <= SCORE.SUSPECT_AT, `alone ${alone}, with age ${withAge}`);
ok("combine() never mutates its input", plain.entries.every((e) => e.score < 0 && Number.isInteger(e.score)) &&
   combine(plain.entries).score === alone);

// 4. dialog per level
const LEVELS = Object.freeze([LEVEL.MILD, LEVEL.SMART, LEVEL.HIGH, LEVEL.STRICT]);
ok("every warning level has a dialog threshold", LEVELS.every((l) => typeof SITE_DIALOG_FROM[l] === "number"));
ok("level 1 (allow all) never opens the dialog", dialogDecision(scoreLocal("https://paypa1.com/"), LEVEL.ALLOW_ALL).warn === false);
for (const [url, expect, exception, context = {}] of LEVEL_CASES) {
  const local = scoreLocal(url, context);
  const got = LEVELS.map((l) => (dialogDecision(local, l).warn ? DIALOG_MARK : "-")).join("");
  const exc = dialogDecision(local, LEVEL.MILD).exceptions.length > 0;
  ok(`${url}${context.initiator ? " (from webmail)" : ""} dialog per level ${expect}${exception ? " (exception)" : ""}`, got === expect && exc === exception,
     `got ${got}, exception ${exc}, score ${local.score}`);
}
// 6.2.0 — a level-1 hard fact is always red (PHISHING), whatever the score.
ok("hard fact (look-alike) is red", scoreLocal("https://paypa1.com/").severity === SEVERITY.PHISHING);

// 5.1.3 (owner, 2026-11-24; URLhaus: www-featherwallet.com) — a registered domain starting with "www-" imitates
// the real site's "www." — 6.2.0: a level-1 hard fact (always warns, red); a subdomain like that, or Google
// Translate's proxy, is not.
{
  const fake = scoreLocal("https://www-featherwallet.com/download/files/release.exe");
  ok("\"www-\" registered domain: a hard fact (red)", fake.severity === SEVERITY.PHISHING && dialogDecision(fake, LEVEL.MILD).hardFact, fake.signals.join(" | "));
  ok("…a subdomain starting with www- (www-01.ibm.com) is not", scoreLocal("https://www-01.ibm.com/support/").severity === SEVERITY.NONE);
  ok("…Google Translate's proxy host (www-site-com.translate.goog) is not",
     scoreLocal("https://www-scribd-com.translate.goog/doc/1").severity === SEVERITY.NONE);
  ok("…the real site is not", scoreLocal("https://featherwallet.org/").severity === SEVERITY.NONE);
}

console.log(failed ? `test-site-scorer: ${failed} FAILED` : "test-site-scorer: all passed");
process.exit(failed ? EXIT.FAILED : EXIT.OK);
