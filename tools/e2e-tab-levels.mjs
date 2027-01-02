#!/usr/bin/env node
// ── tools/e2e-tab-levels.mjs ─────────────────────────────────────────────────────
// Browser test for "the level belongs to the tab" (core/tab-levels.js, security/tab-level.js; next version): two tabs on the
// same site at different levels, a locked site inside such a tab, a link that opens a tab, a tab at Off (rules and page
// checks; a page cannot claim Off itself), the hidden-code check per tab, a stopped service worker, a changed startup level.
// Levels, messages and keys come from the extension's own modules; only the throwaway test hosts are typed here.
//
// Usage:  node e2e-tab-levels.mjs --extension <folder> [--chromium <path>]
// Exit:   0 = all pass · 1 = a case failed · 2 = did not run (C38)
// ─────────────────────────────────────────────────────────────────────────────

import { createServer } from "node:http";
import { resolve, join } from "node:path";
import { pathToFileURL } from "node:url";

// ── Settings (one place) ─────────────────────────────────────────────────────
const EXIT = Object.freeze({ OK: 0, FAILED: 1, DID_NOT_RUN: 2 });
const HOST = Object.freeze({ site: "one.tab-test.org", other: "two.level-test.org", locked: "three.lock-test.org", third: "files.unlisted-3p.org" });
const LOCAL_ADDRESS = "127.0.0.1";
const SETTLE_MS = 1500;                 // service-worker start, rules applied
const SERVER_DELAY_MS = Number(arg("delay") || 30);   // --delay: how fast the test website answers (30 = a fast real one)
const CLICK_MS = 80;                    // a person's click: time between pressing and releasing the button
const PAGE_MS = 600;                    // frames, and the "this tab is Off" message
const OBFUSCATED = "var _0xabcd1=1,_0xabcd2=2,_0xabcd3=3;_0xabcd1+_0xabcd2+_0xabcd3";   // harmless, but with the hidden-code shape
const OBFUSCATED_RESULT = 6;

function arg(name) { const i = process.argv.indexOf(`--${name}`); return i === -1 ? null : process.argv[i + 1]; }
function didNotRun(msg) { console.error(`e2e-tab-levels: DID NOT RUN — ${msg}`); process.exit(EXIT.DID_NOT_RUN); }
const EXT = arg("extension") ? resolve(arg("extension")) : didNotRun("missing --extension <folder>");
let chromium, C, M, P;
try {
  ({ chromium } = await import("playwright"));
  const load = (rel) => import(pathToFileURL(join(EXT, rel)).href);
  C = await load("data/constants.js"); M = await load("data/message-types.js"); P = await load("data/protections.js");
} catch (e) { didNotRun(e.message); }

let port = 0;
const url = (host, path = "/") => `http://${host}:${port}${path}`;
const server = createServer((req, res) => setTimeout(answer, SERVER_DELAY_MS, req, res));
function answer(req, res) {
  const script = req.url.startsWith("/3p.js");
  res.setHeader("content-type", script ? "text/javascript" : "text/html");
  if (script) { res.end("window.__third=true;"); return; }
  res.end(`<!doctype html><title>t</title><script>try{window.__code=eval(${JSON.stringify(OBFUSCATED)})}catch(e){window.__code="blocked"}</script>` +
    `<script src="${url(HOST.third, "/3p.js")}"></script><a id="blank" target="_blank" href="${url(HOST.other)}">new tab</a>`);
}

let failed = 0;
function eq(name, got, want) {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  console.log(`${ok ? "      PASS" : "      FAIL"} ${name}${ok ? "" : `  got ${JSON.stringify(got)}, want ${JSON.stringify(want)}`}`);
  if (!ok) failed++;
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const { ALLOW_ALL: OFF, MILD, SMART, STRICT } = C.LEVEL;
let ctx = null;
try {
  await new Promise((r) => server.listen(0, LOCAL_ADDRESS, r)); port = server.address().port;
  const secure = [HOST.site, HOST.other, HOST.locked].map((h) => `http://${h}:${port}`).join(",");   // keyboard.lock() needs a secure page
  ctx = await chromium.launchPersistentContext("", { headless: false, ...(arg("chromium") ? { executablePath: arg("chromium") } : {}),
    args: ["--headless=new", `--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`, `--host-resolver-rules=MAP *.org ${LOCAL_ADDRESS}`,
           "--no-proxy-server", `--unsafely-treat-insecure-origin-as-secure=${secure}`] });
  let [sw] = ctx.serviceWorkers(); if (!sw) sw = await ctx.waitForEvent("serviceworker");
  const extId = new URL(sw.url()).host; await sleep(SETTLE_MS);
  const ui = await ctx.newPage(); await ui.goto(`chrome-extension://${extId}/ui/protections.html`);
  const send = (msg) => ui.evaluate((m) => chrome.runtime.sendMessage(m), msg);
  // Plain HTTP on an odd port: the blocks and site warning for that would hide what is tested here.
  for (const key of [P.PROTECTION_KEY.BLOCK_SUSPICIOUS_3P, P.PROTECTION_KEY.BLOCK_3P_HTTP, P.PROTECTION_KEY.WARN_SUSPICIOUS_LINKS])
    await send({ type: M.MSG_SET_PROTECTION, key, enabled: false });

  async function open(host) {
    const page = await ctx.newPage(); await page.goto(url(host));
    const id = await ui.evaluate(async (u) => Math.max(...(await chrome.tabs.query({})).filter((t) => t.url === u).map((t) => t.id)), page.url());
    return { page, id };
  }
  const setLevel = (tab, level) => send({ type: M.MSG_SET_LEVEL, level, tabId: tab.id, url: tab.page.url() });
  const levelOf = async (tab) => (await send({ type: M.MSG_GET_POPUP_STATE, tabId: tab.id, url: tab.page.url() })).data.level;
  // what the page could do: third-party script loaded? hidden code ran?
  async function look(tab, host) {
    await tab.page.goto(url(host)); await sleep(PAGE_MS);
    return tab.page.evaluate((r) => ({ third: window.__third === true, code: window.__code === r }), OBFUSCATED_RESULT);
  }
  // a page check at work? (a refused keyboard lock also opens the red warning page: wait for that, so the next visit is clean)
  async function keyLock(tab) {
    const refused = await tab.page.evaluate(() => navigator.keyboard.lock().then(() => false, (e) => e.message.includes("3P Matrix")));
    await sleep(PAGE_MS);
    return refused;
  }
  const ALL_RUN = { third: true, code: true }, BLOCKED = { third: false, code: false };

  const A = await open(HOST.site), B = await open(HOST.site);
  eq("both tabs start at the startup level", [await levelOf(A), await levelOf(B)], [C.DEFAULT_STARTUP_LEVEL, C.DEFAULT_STARTUP_LEVEL]);
  await setLevel(A, STRICT);
  eq("same site: tab A at 5 blocks third parties and hidden code", await look(A, HOST.site), BLOCKED);
  eq("…tab B at 2 does not", await look(B, HOST.site), ALL_RUN);
  eq("tab A on another site: still 5", await look(A, HOST.other), BLOCKED);

  // a link into a new tab
  const [child] = await Promise.all([ctx.waitForEvent("page"), A.page.click("#blank")]);
  await child.waitForLoadState(); await sleep(PAGE_MS);
  eq("a link opened from tab A: blocked from its FIRST page", await child.evaluate(() => window.__third === true), false);
  const childTab = { page: child, id: await ui.evaluate(async (u) => Math.max(...(await chrome.tabs.query({})).filter((t) => t.url === u).map((t) => t.id)), child.url()) };
  eq("…and it has level 5", await levelOf(childTab), STRICT);
  await child.close();

  // locked site in tab A, and back
  const L = await open(HOST.locked);
  await setLevel(L, MILD);
  await send({ type: M.MSG_TOGGLE_LOCK, tabId: L.id, url: L.page.url() });
  eq("a site locked at 2 in the level-5 tab: 2", await look(A, HOST.locked), ALL_RUN);
  eq("…after leaving it: 5 again", await look(A, HOST.site), BLOCKED);

  // Off
  eq("tab B at 2: keyboard lock refused", await keyLock(B), true);
  await look(B, HOST.site);
  await B.page.evaluate(() => { for (const d of ["x", "xx", "", "truetrue"]) window.dispatchEvent(new CustomEvent("3pmcf-tab-off", { detail: d, cancelable: true })); });
  eq("a page cannot switch the checks off itself", await keyLock(B), true);
  await send({ type: M.MSG_SET_STARTUP_LEVEL, level: STRICT, tabId: B.id, url: B.page.url() });
  eq("startup level 2 → 5: open tab B keeps 2", [await levelOf(B), await look(B, HOST.site)], [MILD, ALL_RUN]);
  const N = await open(HOST.site);
  eq("…a new tab gets 5", [await levelOf(N), await look(N, HOST.site)], [STRICT, BLOCKED]);
  await setLevel(N, OFF);
  eq("a tab at Off with startup level 5: nothing blocked", await look(N, HOST.site), ALL_RUN);
  eq("…page checks are off too", await keyLock(N), false);
  await setLevel(N, SMART); await look(N, HOST.site);
  eq("…and on again after choosing 3", await keyLock(N), true);
  await send({ type: M.MSG_SET_STARTUP_LEVEL, level: OFF, tabId: B.id, url: B.page.url() });
  const Z = await open(HOST.site);
  eq("startup level Off: a new tab has no blocks and no page checks", [await look(Z, HOST.site), await keyLock(Z)], [ALL_RUN, false]);
  await look(A, HOST.site);
  eq("…while tab A still has its checks", [await look(A, HOST.site), await keyLock(A)], [BLOCKED, true]);

  // the service worker stops and starts again
  const cdp = await ctx.newCDPSession(ui);
  await cdp.send("ServiceWorker.enable"); await cdp.send("ServiceWorker.stopAllWorkers"); await sleep(SETTLE_MS);
  eq("after a service-worker stop: tab A still 5, tab B still 2", [await levelOf(A), await levelOf(B)], [STRICT, MILD]);
  eq("…and the rules too", [await look(A, HOST.site), await look(B, HOST.site)], [BLOCKED, ALL_RUN]);
  // a link opened while the service worker sleeps: the rules must still be there from the second page on
  await cdp.send("ServiceWorker.stopAllWorkers"); await sleep(SETTLE_MS);
  const [late] = await Promise.all([ctx.waitForEvent("page"), A.page.click("#blank", { delay: CLICK_MS })]);
  await late.waitForLoadState(); await sleep(PAGE_MS);
  console.log(`      INFO link opened while the service worker slept, website answering in ${SERVER_DELAY_MS} ms: first page ${await late.evaluate(() => window.__third === true) ? "still at the startup level" : "already at the tab's level"}`);
  await late.goto(url(HOST.site)); await sleep(PAGE_MS);
  eq("a link opened while the service worker slept: level 5 from the second page at the latest", await late.evaluate(() => window.__third === true), false);
  await cdp.detach();
} catch (e) {
  console.error(`e2e-tab-levels: DID NOT RUN — ${e.stack}`); process.exitCode = EXIT.DID_NOT_RUN;
} finally {
  if (ctx) await ctx.close().catch(() => {});        // release the browser and the server in every outcome
  server.close();
}
if (process.exitCode !== EXIT.DID_NOT_RUN) {
  console.log(failed ? `e2e-tab-levels: ${failed} FAILED` : "e2e-tab-levels: all pass");
  process.exit(failed ? EXIT.FAILED : EXIT.OK);
}
