#!/usr/bin/env node
// ── tools/e2e-popup.mjs ──────────────────────────────────────────────────────────
// 6.0.0 — the new popup and the My rules tab in a real Chromium (owner 2026-12-04: 3D Matrix's popup in 3P Matrix):
//   · the popup opens with an empty matrix and the owner's "Reload to see 3P domains …" line (recording starts now)
//   · after a reload the third parties appear, grouped by registered domain, coloured by the real rules
//   · a click on a cell makes a temporary rule: the cell turns dark red, Save (1) is enabled; Save makes it permanent
//   · 1P | 3P, CODE | ALL switches; the level hover holds the protection summary (no "Active policy" list, no count)
//   · My rules is the first tab of the Protections panel and lists the rule
//   · light and dark theme: the sun · moon switch sets the class on <html>; with --shot, screenshots of both themes
// Usage:  node e2e-popup.mjs --extension <folder> [--chromium <path>] [--shot <out-prefix>]
// Needs:  the `playwright` package and a Chromium binary; openssl (throw-away certificate).
// Exit:   0 = all pass · 1 = a case failed · 2 = did not run (C38)
// ─────────────────────────────────────────────────────────────────────────────

import process from "node:process";
import { createServer } from "node:https";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

// ── Settings (one place) ─────────────────────────────────────────────────────
const EXIT = Object.freeze({ OK: 0, FAILED: 1, DID_NOT_RUN: 2 });
const PORT = 8443;
const CERT_DAYS = "2";
const SETTLE_MS = 1500;                     // apply / page load / popup refresh
const WORKER_WAIT_MS = 15000;
const POPUP_VIEWPORT = Object.freeze({ width: 800, height: 600 });   // Chrome's maximum popup size
const PAGE_HOST = "www.news.example";
const TRACKER = "cdn1.tracker.test";        // a host with "cdn" would be allowed at level 4 — fine, the test runs at level 3
const TRACKER_SITE = "tracker.test";
const PIXEL = "pix.ads.test";
const FRAME = "widget.frame.test";
const OWN = `static.news.example`;
const PAGE_URL = `https://${PAGE_HOST}:${PORT}/`;
const TEST_LEVEL = 3;                       // Smart: the level blocks 3P scripts and frames
const EMPTY_TEXT = "Reload to see 3P domains on this page. Careful: anything you typed on the page will be lost.";

function arg(name) { const i = process.argv.indexOf(`--${name}`); return i === -1 ? null : process.argv[i + 1]; }
function didNotRun(msg) { console.error(`e2e-popup: DID NOT RUN — ${msg}`); process.exit(EXIT.DID_NOT_RUN); }
const EXT_DIR = resolve(arg("extension") || ".");
if (!existsSync(join(EXT_DIR, "manifest.json"))) didNotRun("missing or invalid --extension <folder>");
const SHOT = arg("shot");
let failed = 0;
function ok(name, cond, info) {
  if (cond) console.log(`ok   ${name}`);
  else { failed++; console.error(`FAIL ${name}`, info === undefined ? "" : JSON.stringify(info)); }
}

const M = await import(pathToFileURL(join(EXT_DIR, "data/message-types.js")).href);
const C = await import(pathToFileURL(join(EXT_DIR, "data/constants.js")).href);

const PAGE_HTML = `<!doctype html><title>news</title><h1>News</h1>
<script src="https://${TRACKER}:${PORT}/t.js"></script>
<img src="https://${PIXEL}:${PORT}/p.gif">
<img src="https://${OWN}:${PORT}/own.gif">
<iframe src="https://${FRAME}:${PORT}/frame.html"></iframe>
<script>fetch("https://${TRACKER}:${PORT}/api").catch(() => {});</script>`;
const certDir = mkdtempSync(join(tmpdir(), "3pm-e2e-cert-"));
execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost", "-days", CERT_DAYS,
  "-keyout", join(certDir, "key.pem"), "-out", join(certDir, "cert.pem")], { stdio: "ignore" });
const server = createServer({ key: readFileSync(join(certDir, "key.pem")), cert: readFileSync(join(certDir, "cert.pem")) }, (req, res) => {
  const type = req.url.endsWith(".js") ? "text/javascript" : req.url.endsWith(".gif") ? "image/gif" : "text/html";
  res.writeHead(200, { "content-type": type, "access-control-allow-origin": "*", "cache-control": "no-store" });
  res.end(req.url === "/" ? PAGE_HTML : req.url.endsWith(".js") ? "/* ok */" : "ok");
});

async function main() {
  let chromium;
  try { ({ chromium } = await import("playwright")); }
  catch { didNotRun("the playwright package is not installed (npm i playwright)"); }
  await new Promise((r) => server.listen(PORT, r));
  const profile = mkdtempSync(join(tmpdir(), "3pm-e2e-popup-"));
  const ctx = await chromium.launchPersistentContext(profile, {
    // 6.2.0 (playwright 1.63): the new headless mode like the other e2e tests — the headless shell loads no extensions.
    executablePath: arg("chromium") || undefined, headless: false, ignoreHTTPSErrors: true, viewport: POPUP_VIEWPORT,
    args: ["--headless=new", `--disable-extensions-except=${EXT_DIR}`, `--load-extension=${EXT_DIR}`,
           "--host-resolver-rules=MAP * 127.0.0.1", "--ignore-certificate-errors", "--no-proxy-server", "--no-first-run"]
  }).catch((e) => didNotRun(e.message));
  try {
    const sw = ctx.serviceWorkers()[0] || await ctx.waitForEvent("serviceworker", { timeout: WORKER_WAIT_MS });
    const extId = new URL(sw.url()).host;
    await new Promise((r) => setTimeout(r, SETTLE_MS));
    const page = await ctx.newPage();
    await page.goto(PAGE_URL, { waitUntil: "load" });
    const tabId = await sw.evaluate(async (u) => (await chrome.tabs.query({})).find((t) => (t.url || "").startsWith(u))?.id, PAGE_URL);
    const popup = await ctx.newPage();
    const popupUrl = `chrome-extension://${extId}/ui/popup.html?tabId=${tabId}`;
    await popup.goto(popupUrl);
    await popup.evaluate(([t, id, url, level]) => chrome.runtime.sendMessage({ type: t, tabId: id, url, level }), [M.MSG_SET_LEVEL, tabId, PAGE_URL, TEST_LEVEL]);
    await popup.reload(); await popup.waitForTimeout(SETTLE_MS);

    // 1. Opened after the page loaded: empty matrix, the owner's line, no old parts
    ok("empty matrix shows the owner's reload line", (await popup.textContent("#mxEmpty")) === EMPTY_TEXT && await popup.isVisible("#mxEmpty"));
    ok("no Show Matrix, Active policy or blocked count", !(await popup.$("#matrixBtn")) && !(await popup.$("#bullets")) && !(await popup.$("#blockedText")));
    const hover = await popup.getAttribute("#levelNote", "title");
    ok("level hover holds the protection summary", /Firewall protection: .*\n.*Download protection/s.test(hover || ""), hover);
    ok("3P view lit by default", (await popup.getAttribute('#viewSwitch [data-view="3p"]', "aria-pressed")) === "true");
    ok("CODE lit by default", (await popup.getAttribute('#modeSwitch [data-mode="code"]', "aria-pressed")) === "true");

    // 2. Reload the page: the recorder fills the matrix
    await page.reload({ waitUntil: "load" }); await popup.waitForTimeout(SETTLE_MS * 2);
    const hosts = await popup.$$eval("#mxBody td.host-cell .lbl", (els) => els.map((e) => e.textContent));
    ok("third parties listed by registered domain", [TRACKER_SITE, "ads.test", "frame.test"].every((h) => hosts.includes(h)) && !hosts.includes("news.example"), hosts);
    const row = await popup.$(`#mxBody tr:has(td.host-cell .lbl:text-is("${TRACKER_SITE}"))`);
    const scriptCell = await row.$("td:nth-child(4)");                 // host · Image/Media · CSS/Font · Script
    ok("Smart: the tracker's script cell is tinted blocked by the level", (await scriptCell.getAttribute("class")).includes("lvl-block"), await scriptCell.getAttribute("class"));
    if (SHOT) await popup.screenshot({ path: `${SHOT}-matrix.png`, fullPage: true });

    // 3. A click (bottom half = block) on the tracker's XHR cell: a temporary rule, dark red, Save (1)
    const xhrCell = await row.$("td:nth-child(6)");
    ok("CODE: the XHR column is off (no clicks)", (await xhrCell.getAttribute("class")).includes("off"));
    await scriptCell.$("button.half.top").then((b) => b.click());     // allow the script
    await popup.waitForTimeout(SETTLE_MS);
    const row2 = await popup.$(`#mxBody tr:has(td.host-cell .lbl:text-is("${TRACKER_SITE}"))`);
    const cls = await (await row2.$("td:nth-child(4)")).getAttribute("class");
    ok("click: the cell turns your-rule green and is marked temporary", cls.includes("fill-allow") && cls.includes("temp"), cls);
    ok("Save shows 1 change", (await popup.textContent("#saveBtn")).includes("(1)") && !(await popup.isDisabled("#saveBtn")));
    await popup.click("#saveBtn"); await popup.waitForTimeout(SETTLE_MS);
    ok("Save: no temporary change left", await popup.isDisabled("#saveBtn"));

    // 4. Themes
    await popup.click('#themeSwitch [data-theme="dark"]'); await popup.waitForTimeout(SETTLE_MS);
    ok("dark theme class on <html>", await popup.evaluate(() => document.documentElement.classList.contains("dark")));
    if (SHOT) await popup.screenshot({ path: `${SHOT}-dark.png`, fullPage: true });
    await popup.click('#themeSwitch [data-theme="light"]'); await popup.waitForTimeout(SETTLE_MS);
    ok("light theme class on <html>", await popup.evaluate(() => document.documentElement.classList.contains("light")));
    if (SHOT) await popup.screenshot({ path: `${SHOT}-light.png`, fullPage: true });

    // 5. My rules: first tab of the Protections panel, the saved rule listed
    const prot = await ctx.newPage();
    await prot.goto(`chrome-extension://${extId}/${C.PROTECTIONS_PAGE}${C.MY_RULES_HASH}`); await prot.waitForTimeout(SETTLE_MS);
    ok("My rules is the first, selected tab", (await prot.getAttribute(".tab-bar .tab-btn:first-child", "aria-selected")) === "true"
       && (await prot.textContent(".tab-bar .tab-btn:first-child")) === "My rules");
    const sites = await prot.$$eval('#mrBody input[data-field="site"]', (els) => els.map((e) => e.value));
    ok("My rules lists the saved rule for the site", sites.includes("news.example"), sites);
    ok("the page follows the stored theme (light)", await prot.evaluate(() => document.documentElement.classList.contains("light")));
    if (SHOT) await prot.screenshot({ path: `${SHOT}-rules.png`, fullPage: false });
  } finally {
    await ctx.close().catch(() => {});
    server.close();
    rmSync(profile, { recursive: true, force: true });                  // release the temp profile and certificate
    rmSync(certDir, { recursive: true, force: true });
  }
  console.log(failed ? `e2e-popup: ${failed} FAILED` : "e2e-popup: ALL PASS");
  process.exit(failed ? EXIT.FAILED : EXIT.OK);
}
main().catch((e) => { console.error("e2e-popup: error —", e); process.exit(EXIT.FAILED); });
