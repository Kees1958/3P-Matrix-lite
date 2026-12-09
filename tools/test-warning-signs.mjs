#!/usr/bin/env node
// ── test-warning-signs.mjs ───────────────────────────────────────────────────
// 6.2.0 (owner 2026-12-09) — the warning logic redesign, tested on the REAL code with the design's own simulation
// cases (project doc claude/platform-rating-system-design.md §6a + the owner's decisions N1–N3, 10:31, 10:40):
//   - site check (core/site-scorer.js scoreLocal + dialogDecision) per protection level Mild · Smart · High · Strict
//   - download check (lib ScoringEngineV2.evaluateHostReputation + WarnPolicy.downloadDecision), setting MEDIUM,
//     VirusTotal unknown, per protection level of the page the file comes from (the platform deflator, option a)
//   - the "very new domain as the ONLY sign" owner rule; level-1 hard facts are red; no network (lookups stubbed)
// Expected outcome per level: "W" warning, "R" red warning, "-" nothing. Scores are never typed here.
//
// Usage:  node --import ./psl-node.mjs test-warning-signs.mjs --extension ..
// Exit:   0 = all pass · 1 = a case failed · 2 = did not run (C38)
// ─────────────────────────────────────────────────────────────────────────────

import { existsSync } from "node:fs";
import { join, resolve, dirname } from "node:path";
import { pathToFileURL, fileURLToPath } from "node:url";
import { defaultRoots } from "./repo-layout.mjs";
const HERE_DIR = dirname(fileURLToPath(import.meta.url));

// ── Settings (one place) ─────────────────────────────────────────────────────
const EXIT = Object.freeze({ OK: 0, FAILED: 1, DID_NOT_RUN: 2 });
const OUT = Object.freeze({ WARN: "W", RED: "R", NONE: "-" });
const LEVELS = Object.freeze(["MILD", "SMART", "HIGH", "STRICT"]);
const GMAIL = "https://mail.google.com";
const GMAIL_PAGE = "https://mail.google.com/mail/u/0/";
const SETTING = "MEDIUM";
const DNS_RESOLVED = Object.freeze([{ status: "ALLOWED", score: 0 }]);
const YOUNG_RDAP_DAYS = 10;
// [name, url, context, expected Mild/Smart/High/Strict]
const SITE_CASES = Object.freeze([
  ["raw GitHub README.md",              "https://raw.githubusercontent.com/a/b/main/README.md", {},               "---W"],
  ["GitHub release .exe, Windows",      "https://github.com/a/b/releases/download/v1/tool.exe", { os: "win" },    "WWWW"],
  ["GitHub release .exe, Linux",        "https://github.com/a/b/releases/download/v1/tool.exe", { os: "linux" },  "--WW"],
  ["URLhaus …/init money, Windows (N1)", "https://raw.githubusercontent.com/Im-Hassan-wd/my-money-client/refs/heads/master/init", { os: "win" }, "--WW"],
  ["URLhaus …/init money, Linux",       "https://raw.githubusercontent.com/Im-Hassan-wd/my-money-client/refs/heads/master/init", { os: "linux" }, "WWWW"],
  ["URLhaus …/nft-card-new/init, Linux","https://raw.githubusercontent.com/peak-maks/nft-card-new/refs/heads/master/init", { os: "linux" }, "WWWW"],
  ["\"Download ZIP\" (codeload)",       "https://codeload.github.com/a/b/zip/refs/heads/main", { os: "win" },     "---W"],
  [".jar from GitHub",                  "https://github.com/a/b/releases/download/v1/tool.jar", { os: "win" },    "WWWW"],
  [".dmg on Windows",                   "https://github.com/a/b/releases/download/v1/tool.dmg", { os: "win" },    "---W"],
  ["GitHub repo page (N2: no sign)",    "https://github.com/a/crack-keygen", { os: "win" },                       "----"],
  ["chat link → GitHub .exe (classic lure)", "https://github.com/a/b/releases/download/v1/tool.exe", { os: "win", initiator: GMAIL }, "WWWW"],
  ["Gmail → ordinary site",             "https://example.com/", { os: "win", initiator: GMAIL },                  "---W"],
  ["chat link → GitHub repo page (no classic lure for pages)", "https://github.com/a/b", { os: "win", initiator: GMAIL }, "---W"],
  ["raw GitHub \"crack\" .exe",         "https://raw.githubusercontent.com/a/crack-tool/main/crack.exe", { os: "win" }, "WWWW"],
  ["raw GitHub \"payment-sdk\" README (E8)", "https://raw.githubusercontent.com/a/payment-sdk/main/README.md", { os: "win" }, "--WW"],
  ["MEGA share page (pages kind: no sign)", "https://mega.nz/file/abc#key", { os: "win" },                   "----"],
  ["Gofile share page (pages kind: no sign)", "https://gofile.io/d/abc", { os: "win" },                       "----"],
  ["Gofile file link .exe, Windows (/download/ = file address)", "https://store1.gofile.io/download/web/abc/tool.exe", { os: "win" }, "WWWW"],
  ["\"www-\" domain (hard fact)",       "https://www-featherwallet.com/", { os: "win" },                          "RRRR"],
]);
// [name, url, options, expected Mild/Smart/High/Strict] — options: os, noClick, referrer, tld, young, filename,
// redirectSites
const DOWNLOAD_CASES = Object.freeze([
  ["GitHub .exe, Windows",              "https://release-assets.githubusercontent.com/x/tool.exe", {},          "WWWW"],
  ["GitHub .exe, Linux",                "https://release-assets.githubusercontent.com/x/tool.exe", { os: "linux" }, "----"],
  ["URLhaus …/init money, Windows (N1, cluster removed)", "https://raw.githubusercontent.com/Im-Hassan-wd/my-money-client/refs/heads/master/init", {}, "----"],
  ["URLhaus …/init money, Linux",       "https://raw.githubusercontent.com/Im-Hassan-wd/my-money-client/refs/heads/master/init", { os: "linux" }, "WWWW"],
  ["\"Download ZIP\", clicked",         "https://codeload.github.com/a/b/zip/refs/heads/main", { filename: "b-main.zip" }, "----"],
  [".zip from an abused TLD",           "https://files.example.top/a.zip", { tld: "top" },                     "WWWW"],
  [".jar from GitHub",                  "https://release-assets.githubusercontent.com/x/tool.jar", {},          "WWWW"],
  ["chat link → GitHub .exe",           "https://release-assets.githubusercontent.com/x/tool.exe", { referrer: GMAIL_PAGE }, "WWWW"],
  ["no-click .zip from GitHub (D2, −20)", "https://codeload.github.com/a/b/zip/refs/heads/main", { noClick: true, filename: "b-main.zip" }, "WWWW"],
  [".dmg on Windows from GitHub",       "https://release-assets.githubusercontent.com/x/tool.dmg", {},          "----"],
  ["no-click .exe from any site (N3)",  "https://example.com/tool.exe", { noClick: true },                      "WWWW"],
  ["very new domain only: .exe, Windows, clicked", "https://new-site.com/tool.exe", { young: true },            "WWWW"],
  ["very new domain only: .exe, Linux, clicked",   "https://new-site.com/tool.exe", { young: true, os: "linux" }, "----"],
  ["very new domain only: .zip, no click",         "https://new-site.com/a.zip", { young: true, noClick: true }, "WWWW"],
  ["very new domain only: .zip, clicked",          "https://new-site.com/a.zip", { young: true },             "----"],
  ["redirect chain (4 sites) alone: .pdf",          "https://example.com/doc.pdf", { redirectSites: 4 },       "----"],
  ["redirect chain (3 sites) + .exe, Windows",      "https://example.com/tool.exe", { redirectSites: 3 },      "----"],
  ["redirect chain (4 sites) + .exe, Windows",      "https://example.com/tool.exe", { redirectSites: 4 },      "WWWW"],
]);

function arg(name) { const i = process.argv.indexOf(`--${name}`); return i === -1 ? null : process.argv[i + 1]; }
const ext = resolve(arg("extension") || defaultRoots(HERE_DIR).extension);
if (!existsSync(join(ext, "manifest.json"))) {
  console.error(`test-warning-signs: DID NOT RUN — not an extension folder: ${ext}`);
  process.exit(EXIT.DID_NOT_RUN);
}
const load = (p) => import(pathToFileURL(join(ext, p)).href);
const { scoreLocal, dialogDecision } = await load("core/site-scorer.js");
const { LEVEL, PLATFORM_DEFLATOR, SCORE } = await load("data/constants.js");
const { ScoringEngineV2 } = await load("lib/downloadsentinel/protection/ScoringEngineV2.js");
const { WarnPolicy } = await load("lib/downloadsentinel/protection/WarnPolicy.js");
const { StagingCheck } = await load("lib/downloadsentinel/protection/StagingCheck.js");
const { SketchyUrlCheck } = await load("lib/downloadsentinel/protection/SketchyUrlCheck.js");
const { RiskyHostingSites } = await load("lib/downloadsentinel/util/RiskyHostingSites.js");
const { SuspiciousTlds } = await load("lib/downloadsentinel/util/SuspiciousTlds.js");
const { DangerousExts } = await load("lib/downloadsentinel/util/DangerousExts.js");
const { FilenameAnalysis } = await load("lib/downloadsentinel/util/FilenameAnalysis.js");
const { APP } = await load("lib/downloadsentinel/util/AppConstants.js");

let failed = 0;
function ok(name, cond, detail) {
  if (cond) console.log(`  PASS ${name}`);
  else { failed++; console.log(`  FAIL ${name}  ${detail ?? ""}`); }
}

// ── Site check ───────────────────────────────────────────────────────────────
console.log("site check (Mild · Smart · High · Strict):");
for (const [name, url, ctx, expected] of SITE_CASES) {
  const got = LEVELS.map((key) => {
    const r = scoreLocal(url, { ...ctx, level: LEVEL[key] });
    const d = dialogDecision(r, LEVEL[key]);
    return !d.warn ? OUT.NONE : (r.severity === "phishing" ? OUT.RED : OUT.WARN);
  }).join("");
  ok(`${name}: ${expected}`, got === expected, `got ${got}`);
}

// ── Download check (no network: DNS resolves, domain age given) ──────────────
function downloadOutcome(url, { os = "win", noClick = false, referrer = null, tld = null, young = false, filename, redirectSites = 0 } = {}, levelKey) {
  const host = new URL(url).hostname;
  const name = filename ?? decodeURIComponent(url.split("/").pop());
  const c = FilenameAnalysis.classifyDownload(url, url, name, "application/octet-stream");
  if (!c) return OUT.NONE;
  const fileExt = c.isUnknownBinary ? "" : c.ext;
  const category = c.isScript ? "script" : (c.fileType === FilenameAnalysis.FILE_TYPE.UNKNOWN_BINARY ? FilenameAnalysis.FILE_TYPE.EXECUTABLE : c.fileType);
  const result = ScoringEngineV2.evaluateHostReputation({
    dnsChecks: DNS_RESOLVED, rdap: young ? { score: APP.RDAP_YOUNG_SCORE, label: `${YOUNG_RDAP_DAYS} days old` } : { score: 0 },
    domainHit: null, tldHit: tld ? SuspiciousTlds.lookup(tld) : null, hostListHit: null,
    stagingKeywords: StagingCheck.checkKeywords({ finalUrl: url, filename: name, fileCategory: category }),
    stagingFormat: StagingCheck.checkFormat({ ext: c.ext, totalBytes: 0, sizeKnown: false }),
    sketchyUrl: SketchyUrlCheck.check(url), mimeResult: null, sizeResult: null,
    riskyHosting: RiskyHostingSites.lookup(host), url, originalUrl: url, fileType: c.fileType, filename: name,
    referrer, isUnknownBinary: c.isUnknownBinary, fpLevel: SETTING, totalBytes: 0,
    ext: fileExt, os, platformDeflator: PLATFORM_DEFLATOR[LEVEL[levelKey]], noClick, redirectSites });
  const verdict = ScoringEngineV2.hostVerdict(result, true);
  const { scaled } = ScoringEngineV2.scaleHostScoreForUnknownVt(verdict.score, SETTING, true);
  const youngOnly = WarnPolicy.youngDomainOnly({ entries: verdict.breakdown, runClass: DangerousExts.runClass(fileExt, os), userStarted: !noClick });
  const d = WarnPolicy.downloadDecision({ combinedScore: scaled, fpLevel: SETTING, entries: verdict.breakdown, youngOnly });
  if (!d.warn) return OUT.NONE;
  return d.hardFact || scaled < SCORE.PHISHING_BELOW ? OUT.RED : OUT.WARN;
}
console.log("download check, setting MEDIUM, VirusTotal unknown (source level Mild · Smart · High · Strict):");
for (const [name, url, opts, expected] of DOWNLOAD_CASES) {
  const got = LEVELS.map((key) => downloadOutcome(url, opts, key)).join("");
  ok(`${name}: ${expected}`, got === expected, `got ${got}`);
}

// ── Building blocks ──────────────────────────────────────────────────────────
console.log("building blocks:");
ok("one extension list: ScriptExts is a view of DangerousExts", (await load("lib/downloadsentinel/util/ScriptExts.js")).ScriptExts.set === DangerousExts.SCRIPT.set);
const cmsFile = (u) => SketchyUrlCheck.check(u).signals.some((t) => t.includes("system folder"));
ok("CMS (next version): a file from a Joomla code folder is a small download signal", cmsFile("https://bakery-example.com/components/com_kit/tool.exe"));
ok("CMS: a file from Magento /skin/ is a small download signal", cmsFile("https://bakery-example.com/skin/x/tool.exe"));
ok("CMS: a file from an upload folder (Drupal /sites/…/files/, Magento /pub/media/) is not",
   !cmsFile("https://bakery-example.com/sites/default/files/tool.exe") && !cmsFile("https://bakery-example.com/pub/media/tool.exe"));
// 6.2.0 regression: .jar/.apk/.msix moved from the archives to the programs — application/zip lists them, but a zip
// type must stay an ARCHIVE type, never a program type (else every .docx / .epub / .whl served as zip is "a program").
const zipAs = (name, mime) => FilenameAnalysis.classifyDownload(`https://example.com/${name}`, `https://example.com/${name}`, name, mime);
ok("zip types: .docx / .epub / .whl served as zip are not monitored", ["report.docx", "book.epub", "p-1.0-py3-none-any.whl"].every((n) => zipAs(n, "application/zip") === null));
ok("zip types: invoice.pdf served as zip is an ARCHIVE, not a program", zipAs("invoice.pdf", "application/zip")?.fileType === FilenameAnalysis.FILE_TYPE.ARCHIVE);
ok("sys is a harmful extension", DangerousExts.DANGEROUS.set.has("sys"));
ok("OS: .exe runs directly on Windows, not on Linux", DangerousExts.runClass("exe", "win") === DangerousExts.RUN.DIRECT && DangerousExts.runClass("exe", "linux") === DangerousExts.RUN.NONE);
ok("OS: .deb is direct on Linux, an extra step on ChromeOS", DangerousExts.runClass("deb", "linux") === DangerousExts.RUN.DIRECT && DangerousExts.runClass("deb", "cros") === DangerousExts.RUN.ACTION);
ok("OS unknown counts as a direct threat", DangerousExts.runClass("exe", null) === DangerousExts.RUN.DIRECT);
const gh = RiskyHostingSites.lookup("github.com");
ok("github.com: a platform with its own pages — only file paths count", !!gh && RiskyHostingSites.isFileAddress(gh, "/a/b/releases/download/v1/x.exe") && !RiskyHostingSites.isFileAddress(gh, "/a/b"));
ok("platform rating carries its two explanation lines", !!gh && gh.lines.length === 2);
ok("dead hosts removed (AnonFiles, BayFiles)", !RiskyHostingSites.lookup("anonfiles.com") && !RiskyHostingSites.lookup("bayfiles.com"));
ok("known download site counts only from a chat or webmail page", RiskyHostingSites.lookup("filehippo.com")?.kind === RiskyHostingSites.KIND.DOWNLOAD_SITE);
ok("lure group Crypto & money: \"nft\"", StagingCheck.checkKeywords({ finalUrl: "https://x.example/nft-card/init", fileCategory: "executable" }).signals.some((s) => s.includes("CRYPTO_MONEY")));
ok("no lure words for a README in the download check (D1)", StagingCheck.checkKeywords({ finalUrl: "https://x.example/payment-sdk/README.md", fileCategory: "other" }).score === 0);

console.log(failed ? `test-warning-signs: ${failed} FAILED` : "test-warning-signs: all passed");
process.exit(failed ? EXIT.FAILED : EXIT.OK);
