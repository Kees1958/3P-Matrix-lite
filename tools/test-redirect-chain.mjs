#!/usr/bin/env node
// ── tools/test-redirect-chain.mjs ───────────────────────────────────────────────
// Next version (owner 2026-12-07) — core/redirect-chain.js and its site-check signal:
//   server redirects (same requestId) and client redirects (commit marked client_redirect) build one chain; a fresh
//   navigation starts a new one; built-in-whitelist hosts are not counted; the chain is bounded; closing the tab
//   drops it; scoreLocal() adds "RedirectChain" (a small signal) from REDIRECT_CHAIN.MIN_SITES sites on, and a chain
//   alone never makes a page suspicious.
//   Next version (owner 2026-12-09): sitesForDownload() — a download's own hops (a navigation that never commits),
//   plus the chain of the page that sent the tab on (Chrome's download record starts there); unseen → 0.
//
// Usage:  node --import ./psl-node.mjs test-redirect-chain.mjs --extension ..
// Exit:   0 = all pass · 1 = a case failed · 2 = did not run (C38)
// ─────────────────────────────────────────────────────────────────────────────

import { existsSync } from "node:fs";
import { join, resolve, dirname } from "node:path";
import { pathToFileURL, fileURLToPath } from "node:url";
import { defaultRoots } from "./repo-layout.mjs";

// ── Settings (one place) ─────────────────────────────────────────────────────
const EXIT = Object.freeze({ OK: 0, FAILED: 1, DID_NOT_RUN: 2 });
const TAB = 7, OTHER_TAB = 8;
const HOPS = Object.freeze(["https://mail-click.example/r", "https://track-one.example/c", "https://router-two.example/x",
                            "https://landing-three.example/"]);
const WHITELIST_HOP = "https://login.microsoftonline.com/";
const CLIENT_REDIRECT = "client_redirect";
const LINK = "link";
const DL_TAB = 9, DL_PAGE = "https://page-zero.example/start";
const DL_FILE = "https://files-four.example/tool.exe";

function arg(name) { const i = process.argv.indexOf("--" + name); return i > 0 ? process.argv[i + 1] : undefined; }
function didNotRun(why) { console.log(`test-redirect-chain: DID NOT RUN — ${why}`); process.exit(EXIT.DID_NOT_RUN); }
const HERE_DIR = dirname(fileURLToPath(import.meta.url));
const EXT = resolve(arg("extension") || defaultRoots(HERE_DIR).extension);
if (!existsSync(join(EXT, "core/redirect-chain.js"))) didNotRun("missing or invalid --extension <folder>");
const imp = (rel) => import(pathToFileURL(join(EXT, rel)).href);
const RC = await imp("core/redirect-chain.js");
const { scoreLocal } = await imp("core/site-scorer.js");
const C = await imp("data/constants.js");

let failed = 0;
function ok(what, cond, extra) {
  if (cond) console.log(`  PASS ${what}`);
  else { failed++; console.log(`  FAIL ${what}`, extra === undefined ? "" : JSON.stringify(extra)); }
}
const req = (tabId, requestId, url) => RC.onMainFrameRequest({ tabId, requestId, url });
const commit = (tabId, url, quals = []) => RC.onTopCommitted({ tabId, frameId: 0, url, transitionQualifiers: quals });

// Server redirects: one request, four sites.
HOPS.forEach((u) => req(TAB, "r1", u));
ok("server redirects across 4 sites → 4", commit(TAB, HOPS[HOPS.length - 1]) === HOPS.length);

// A fresh navigation (no client_redirect) starts over.
req(TAB, "r2", "https://news.example/");
ok("a new navigation starts a new chain → 1", commit(TAB, "https://news.example/", [LINK]) === 1);

// Client redirects: each page sends the tab on by script.
req(TAB, "r3", HOPS[0]); commit(TAB, HOPS[0]);
let n = 0;
for (let i = 1; i < HOPS.length; i++) { req(TAB, "r3-" + i, HOPS[i]); n = commit(TAB, HOPS[i], [CLIENT_REDIRECT]); }
ok("client redirects across 4 sites → 4", n === HOPS.length, n);

// Built-in whitelist (single sign-on) not counted.
req(OTHER_TAB, "s1", "https://app.example/"); req(OTHER_TAB, "s1", WHITELIST_HOP); req(OTHER_TAB, "s1", "https://app.example/back");
ok("sign-in hop through a whitelisted provider → 1", commit(OTHER_TAB, "https://app.example/back") === 1);

// Bounded, and dropped with the tab.
for (let i = 0; i < C.REDIRECT_CHAIN.MAX_HOPS * 3; i++) req(TAB, "big", `https://hop${i}.example/`);
ok("a chain is bounded to MAX_HOPS sites", commit(TAB, "https://end.example/") <= C.REDIRECT_CHAIN.MAX_HOPS);
RC.releaseTab(TAB);
ok("closing the tab drops its chain (next commit as a client redirect counts only itself)", commit(TAB, "https://x.example/", [CLIENT_REDIRECT]) === 1);

// The site-check signal.
const plain = scoreLocal("https://landing-three.example/");
const chained = scoreLocal("https://landing-three.example/", { redirectSites: C.REDIRECT_CHAIN.MIN_SITES });
const short = scoreLocal("https://landing-three.example/", { redirectSites: C.REDIRECT_CHAIN.MIN_SITES - 1 });
ok("below MIN_SITES: no signal", !short.entries.some((e) => e.source === "RedirectChain"));
ok("at MIN_SITES: RedirectChain signal", chained.entries.some((e) => e.source === "RedirectChain" && e.score === C.SCORE.REDIRECT_CHAIN));
ok("a chain alone never makes a page suspicious", chained.severity === C.SEVERITY.NONE && plain.severity === C.SEVERITY.NONE, chained.score);
const stacked = scoreLocal("https://landing-three.top/", { redirectSites: C.REDIRECT_CHAIN.MIN_SITES });
const tldOnly = scoreLocal("https://landing-three.top/");
ok("with another sign (abused TLD) it adds up", stacked.score < tldOnly.score, { stacked: stacked.score, tldOnly: tldOnly.score });

// ── Downloads (next version) ──────────────────────────────────────────────────
const DL_HOPS = Object.freeze(["https://track-one.example/c", "https://router-two.example/x", "https://landing-three.example/d", DL_FILE]);
DL_HOPS.forEach((u) => req(DL_TAB, "dl1", u));                     // no commit: the navigation became a download
ok("download through 4 sites (server redirects) → 4", RC.sitesForDownload({ url: DL_HOPS[0], finalUrl: DL_FILE }) === DL_HOPS.length);
ok("an unseen download → 0", RC.sitesForDownload({ url: "https://other.example/a.zip", finalUrl: "https://other.example/a.zip" }) === 0);
req(DL_TAB, "dl2", DL_FILE);
ok("<a download> (one hop, no redirect) → 1", RC.sitesForDownload({ url: DL_FILE, finalUrl: DL_FILE }) === 1);
req(DL_TAB, "p1", DL_PAGE); commit(DL_TAB, DL_PAGE, [LINK]);
DL_HOPS.slice(1).forEach((u) => req(DL_TAB, "dl3", u));
ok("sent on by the page (meta refresh / script): the page's chain counts too → 4",
   RC.sitesForDownload({ url: DL_PAGE, finalUrl: DL_FILE }) === DL_HOPS.length);
ok("clicked link from that page: only the download's own hops → 3",
   RC.sitesForDownload({ url: DL_HOPS[1], finalUrl: DL_FILE }) === DL_HOPS.length - 1);
RC.releaseTab(DL_TAB);
ok("closing the tab drops the download's hops → 0", RC.sitesForDownload({ url: DL_HOPS[1], finalUrl: DL_FILE }) === 0);

console.log(failed ? `test-redirect-chain: ${failed} FAILED` : "test-redirect-chain: ALL PASS");
process.exit(failed ? EXIT.FAILED : EXIT.OK);
