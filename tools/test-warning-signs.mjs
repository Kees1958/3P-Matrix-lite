// ── test-warning-signs.mjs ───────────────────────────────────────────────────
// 6.2.0 (owner 2026-12-09) — the warning logic redesign, tested on the REAL code with the design's own simulation
// cases (project doc claude/platform-rating-system-design.md §6a + the owner's decisions N1–N3, 10:31, 10:40).
// Next version (owner 2026-12-09, project doc claude/warning-redesign-2026-12-09.md):
//   - site check (core/site-scorer.js scoreLocal + dialogDecision) per protection level Mild · Smart · High · Strict —
//     pages only (the file-link part is gone), HaGeZi TLD with exceptions, brand + abused TLD = hard fact, device-
//     vendor DDNS (NAS / router) gives no sign
//   - download check (lib ScoringEngineV2.evaluateHostReputation + WarnPolicy.downloadDecision): the POINTS RULE, the
//     same for every level and FP setting, VirusTotal unknown; one outcome per case
// Site outcome per level: "W" warning, "R" red warning, "-" nothing. Download outcome: "W" warning window, "R" red
// (hard fact), "N" notice "No issue on this computer", "-" quiet. Scores are never typed here.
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
const OUT = Object.freeze({ WARN: "W", RED: "R", NOTICE: "N", NONE: "-" });
const LEVELS = Object.freeze(["MILD", "SMART", "HIGH", "STRICT"]);
const GMAIL = "https://mail.google.com";
const GMAIL_PAGE = "https://mail.google.com/mail/u/0/";
const DNS_RESOLVED = Object.freeze([{ status: "ALLOWED", score: 0 }]);
const YOUNG_RDAP_DAYS = 10;
// [name, url, context, expected Mild/Smart/High/Strict]
const SITE_CASES = Object.freeze([
  ["raw GitHub README.md (a file address: download protection's job)", "https://raw.githubusercontent.com/a/b/main/README.md", {}, "----"],
  ["GitHub release .exe link (download protection's job)", "https://github.com/a/b/releases/download/v1/tool.exe", {}, "----"],
  ["GitHub repo page (N2: no sign)",    "https://github.com/a/crack-keygen", {},                                  "----"],
  ["Gmail → ordinary site",             "https://example.com/", { initiator: GMAIL },                             "---W"],
  ["MEGA share page (no sign)",         "https://mega.nz/file/abc#key", {},                                       "----"],
  ["\"www-\" domain (hard fact)",       "https://www-featherwallet.com/", {},                                     "RRRR"],
  ["abused TLD alone (.top)",           "https://keygen-crack.top/", {},                                          "--WW"],
  ["abused TLD + chat link",            "https://keygen-crack.top/", { initiator: GMAIL },                        "WWWW"],
  ["brand + abused TLD (hard fact)",    "https://rabobank-veilig.click/", {},                                     "RRRR"],
  ["brand on its own domain, no abused TLD", "https://www.paypal-community.com/", {},                            "----"],
  ["home NAS on Synology DDNS + its port", "https://my.synology.me:5001/", {},                                    "----"],
  ["office365 on an open platform (hard fact)", "https://office365-auth.firebaseapp.com/", {},                  "RRRR"],
  ["Curated DDNS (duckdns)",            "https://invoice-portal.duckdns.org/", {},                                "RRRR"],
]);
// [name, url, options, expected] — options: os, noClick, referrer, tld, young, filename, redirectSites, mime
const DOWNLOAD_CASES = Object.freeze([
  ["vendor .exe, Windows (base value only)",  "https://dl.example-vendor.com/tool.exe", {},                     "-"],
  ["GitHub .exe, Windows (1 point)",          "https://release-assets.githubusercontent.com/x/tool.exe", {},   "-"],
  ["chat link → GitHub .exe (2 points)",      "https://release-assets.githubusercontent.com/x/tool.exe", { referrer: GMAIL_PAGE }, "W"],
  ["GitHub .exe, Linux (cannot run → notice)", "https://release-assets.githubusercontent.com/x/tool.exe", { os: "linux" }, "N"],
  [".sh on Windows (cannot run → notice)",    "https://raw.githubusercontent.com/a/b/main/install.sh", {},     "N"],
  [".sh on Linux from GitHub (1 point)",       "https://raw.githubusercontent.com/a/b/main/install.sh", { os: "linux" }, "-"],
  [".sh on Linux from GitHub + chat",          "https://raw.githubusercontent.com/a/b/main/install.sh", { os: "linux", referrer: GMAIL_PAGE }, "W"],
  ["no file type, Windows (warning)",          "https://example.com/download/7741", { filename: "7741" },      "W"],
  ["no file type, Linux (base value only)",    "https://example.com/download/7741", { filename: "7741", os: "linux" }, "-"],
  ["no extension, server says .exe (MIME)",    "https://example.com/download/7741", { filename: "7741", mime: "application/x-msdownload" }, "-"],
  ["\"Download ZIP\", clicked",                 "https://codeload.github.com/a/b/zip/refs/heads/main", { filename: "b-main.zip" }, "-"],
  [".zip from an abused TLD",                 "https://files.example.top/a.zip", { tld: "top" },               "-"],
  ["no-click .exe from any site (1 point)",    "https://example.com/tool.exe", { noClick: true },              "-"],
  ["no-click .exe from GitHub (2 points)",     "https://release-assets.githubusercontent.com/x/tool.exe", { noClick: true }, "W"],
  ["very new domain .exe (2 points)",          "https://new-site.com/tool.exe", { young: true },               "W"],
  ["very new domain .exe, Linux (cannot run)", "https://new-site.com/tool.exe", { young: true, os: "linux" },  "N"],
  ["redirect chain (4 sites) + .exe (1 point)", "https://example.com/tool.exe", { redirectSites: 4 },          "-"],
  ["redirect chain (4 sites) + .exe from GitHub", "https://release-assets.githubusercontent.com/x/tool.exe", { redirectSites: 4 }, "W"],
  ["invoice.pdf.exe (hard fact)",              "https://example.com/invoice.pdf.exe", {},                      "R"],
  ["Discord attachment .exe from a chat",      "https://cdn.discordapp.com/attachments/1/2/Nitro.exe", { referrer: "https://discord.com/channels/1/2" }, "W"],
]);

function arg(name) { const i = process.argv.indexOf(`--${name}`); return i === -1 ? null : process.argv[i + 1]; }
const ext = resolve(arg("extension") || defaultRoots(HERE_DIR).extension);
if (!existsSync(join(ext, "manifest.json"))) {
  console.error(`test-warning-signs: DID NOT RUN — not an extension folder: ${ext}`);
  process.exit(EXIT.DID_NOT_RUN);
}
const load = (p) => import(pathToFileURL(join(ext, p)).href);
const { scoreLocal, dialogDecision } = await load("core/site-scorer.js");
const { LEVEL } = await load("data/constants.js");
const { ScoringEngineV2 } = await load("lib/downloadsentinel/protection/ScoringEngineV2.js");
const { WarnPolicy } = await load("lib/downloadsentinel/protection/WarnPolicy.js");
const { StagingCheck } = await load("lib/downloadsentinel/protection/StagingCheck.js");
const { SketchyUrlCheck } = await load("lib/downloadsentinel/protection/SketchyUrlCheck.js");
const { RiskyHostingSites } = await load("lib/downloadsentinel/util/RiskyHostingSites.js");
const { SuspiciousTlds } = await load("lib/downloadsentinel/util/SuspiciousTlds.js");
const { DangerousExts } = await load("lib/downloadsentinel/util/DangerousExts.js");
const { DeviceVendorHosts } = await load("lib/downloadsentinel/util/DeviceVendorHosts.js");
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

// ── Download check (no network: DNS resolves, domain age given) — the points rule ──────────────────────
function downloadOutcome(url, { os = "win", noClick = false, referrer = null, tld = null, young = false, filename, redirectSites = 0,
                               mime = "application/octet-stream" } = {}) {
  const host = new URL(url).hostname;
  const name = filename ?? decodeURIComponent(url.split("/").pop());
  const c = FilenameAnalysis.classifyDownload(url, url, name, mime);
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
    doubleExt: FilenameAnalysis.getDoubleExtension(name),
    referrer, isUnknownBinary: c.isUnknownBinary, totalBytes: 0, ext: fileExt, os, noClick, redirectSites, mime });
  const verdict = ScoringEngineV2.hostVerdict(result, true);
  const d = WarnPolicy.downloadDecision({ entries: verdict.breakdown });
  if (d.outcome === WarnPolicy.OUTCOME.NOTICE) return OUT.NOTICE;
  if (!d.warn) return OUT.NONE;
  return d.hardFact ? OUT.RED : OUT.WARN;
}
console.log("download check (points rule, VirusTotal unknown — the same at every level):");
for (const [name, url, opts, expected] of DOWNLOAD_CASES) {
  const got = downloadOutcome(url, opts);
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
ok("OS (next version): Unix scripts cannot run on a standard Windows; they can after an action on Linux",
   DangerousExts.runClass("sh", "win") === DangerousExts.RUN.NONE && DangerousExts.runClass("py", "win") === DangerousExts.RUN.NONE &&
   DangerousExts.runClass("sh", "linux") === DangerousExts.RUN.ACTION && DangerousExts.installNote("sh") !== null);
ok("device-vendor DDNS: synology.me with its port 5001; not a look-alike host", DeviceVendorHosts.isVendorHost("my.synology.me")
   && DeviceVendorHosts.usualPortsFor("my.synology.me").includes(5001) && !DeviceVendorHosts.isVendorHost("synology.me.evil.example"));
ok("points: the base value never counts, two small signs warn", WarnPolicy.pointsOf([{ source: "FileType", score: -25 }]) === 0
   && WarnPolicy.downloadDecision({ entries: [{ source: "RiskyHosting", score: -25 }, { source: "MessageOrigin", score: -16 }] }).warn);
const gh = RiskyHostingSites.lookup("github.com");
ok("github.com: a platform with its own pages — only file paths count", !!gh && RiskyHostingSites.isFileAddress(gh, "/a/b/releases/download/v1/x.exe") && !RiskyHostingSites.isFileAddress(gh, "/a/b"));
ok("platform rating carries its two explanation lines", !!gh && gh.lines.length === 2);
ok("dead hosts removed (AnonFiles, BayFiles)", !RiskyHostingSites.lookup("anonfiles.com") && !RiskyHostingSites.lookup("bayfiles.com"));
ok("known download site counts only from a chat or webmail page", RiskyHostingSites.lookup("filehippo.com")?.kind === RiskyHostingSites.KIND.DOWNLOAD_SITE);
ok("lure group Crypto & money: \"nft\"", StagingCheck.checkKeywords({ finalUrl: "https://x.example/nft-card/init", fileCategory: "executable" }).signals.some((s) => s.includes("CRYPTO_MONEY")));
ok("no lure words for a README in the download check (D1)", StagingCheck.checkKeywords({ finalUrl: "https://x.example/payment-sdk/README.md", fileCategory: "other" }).score === 0);

console.log(failed ? `test-warning-signs: ${failed} FAILED` : "test-warning-signs: all passed");
process.exit(failed ? EXIT.FAILED : EXIT.OK);
