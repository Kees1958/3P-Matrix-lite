#!/usr/bin/env node
// ── test-download-gesture.mjs ─────────────────────────────────────────────────
// Unit test (owner review 2026-12-03, next version) for core/download-gesture.js startedWithoutClick(): the page that
// started a download is asked for a recent click only when EXACTLY ONE open tab shows it — every tab compared (no cap).
// No match, or the same address open in several tabs → null (unknown), never a guess. The chrome.* calls are stand-ins;
// the page's answer is the activation flag the stand-in returns. Fault-verified: the old code (first 200 tabs only,
// active-or-first of several) fails the "two matching tabs" and "match after 1000 tabs" cases.
//
// Run:    node tools/test-download-gesture.mjs [--extension <folder>]
// Exit:   0 = all pass · 1 = a case failed · 2 = did not run (C38)
// ─────────────────────────────────────────────────────────────────────────────

import { existsSync } from "node:fs";
import { join, resolve, dirname } from "node:path";
import { pathToFileURL, fileURLToPath } from "node:url";
import { defaultRoots } from "./repo-layout.mjs";
const HERE_DIR = dirname(fileURLToPath(import.meta.url));

// ── Settings (one place) ─────────────────────────────────────────────────────
const EXIT = Object.freeze({ OK: 0, FAILED: 1, DID_NOT_RUN: 2 });
const REFERRER = "https://shop.example/download";             // the page that started the download
const OTHER = "https://other.example/";
const MANY_TABS = 1000;                                       // more than any former cap: the match sits at the end

function arg(name) { const i = process.argv.indexOf(`--${name}`); return i === -1 ? null : process.argv[i + 1]; }
const ext = resolve(arg("extension") || defaultRoots(HERE_DIR).extension);
if (!existsSync(join(ext, "manifest.json"))) {
  console.error(`test-download-gesture: DID NOT RUN — not an extension folder: ${ext}`);
  process.exit(EXIT.DID_NOT_RUN);
}

// ── chrome.* stand-ins (set per case) ────────────────────────────────────────
let tabsNow = [];            // what chrome.tabs.query({}) returns
let pageActive = false;      // what the asked page's navigator.userActivation.isActive is
let askedTabIds = [];        // which tab ids executeScript was called for
globalThis.chrome = {
  tabs: { query: async () => tabsNow },
  scripting: { executeScript: async ({ target }) => { askedTabIds.push(target.tabId); return [{ result: pageActive }]; } }
};
const { startedWithoutClick } = await import(pathToFileURL(join(ext, "core/download-gesture.js")).href);

let failed = 0;
function ok(name, cond, detail) {
  if (cond) console.log(`  PASS ${name}`);
  else { failed++; console.log(`  FAIL ${name}  ${detail ?? ""}`); }
}
function tab(id, url, active = false) { return { id, url, active }; }
async function run(tabs, active) { tabsNow = tabs; pageActive = active; askedTabIds = []; return startedWithoutClick(REFERRER); }

// 1. One matching tab without a click → true (no click); with a click → false.
{
  ok("one matching tab, no click → true", (await run([tab(1, OTHER), tab(2, REFERRER)], false)) === true);
  ok("…that tab was the one asked", askedTabIds.length === 1 && askedTabIds[0] === 2, JSON.stringify(askedTabIds));
  ok("one matching tab, clicked → false", (await run([tab(2, REFERRER)], true)) === false);
}
// 2. No matching tab → unknown, nothing asked.
{
  ok("no matching tab → null", (await run([tab(1, OTHER)], false)) === null);
  ok("…no page asked", askedTabIds.length === 0, JSON.stringify(askedTabIds));
}
// 3. The same address in several tabs → unknown, nothing asked (also when one of them is the active tab).
{
  ok("two matching tabs → null", (await run([tab(1, REFERRER, true), tab(2, REFERRER)], false)) === null);
  ok("…no page asked", askedTabIds.length === 0, JSON.stringify(askedTabIds));
}
// 4. Many tabs open, the only match last → still found (no cap on the comparison).
{
  const tabs = Array.from({ length: MANY_TABS }, (_, i) => tab(i, OTHER));
  tabs.push(tab(MANY_TABS, REFERRER));
  ok(`match after ${MANY_TABS} other tabs → asked`, (await run(tabs, false)) === true && askedTabIds[0] === MANY_TABS,
     JSON.stringify(askedTabIds));
}
// 5. No referrer → unknown.
{
  tabsNow = [tab(1, REFERRER)];
  ok("no referrer → null", (await startedWithoutClick("")) === null);
}

console.log(failed ? `test-download-gesture: ${failed} FAILED` : "test-download-gesture: all passed");
process.exit(failed ? EXIT.FAILED : EXIT.OK);
