#!/usr/bin/env node
// ── tools/test-recovery-phrase.mjs ───────────────────────────────────────────────
// Next version (owner 2026-12-08) — core/recovery-phrase.js and its page part (security/scam-guard-bridge.js):
//   a whole BIP-39 phrase of an allowed length is a phrase; a missing, wrong or extra word is not; a site on the
//   built-in whitelist never gets the warning; the warning kind maps to blockSharedCodes and has a red reason; the
//   page part's copies (word counts, word shape) equal the service worker's list.
//
// Usage:  node --import ./psl-node.mjs test-recovery-phrase.mjs --extension ..
// Exit:   0 = all pass · 1 = a case failed · 2 = did not run (C38)
// ─────────────────────────────────────────────────────────────────────────────

import { existsSync, readFileSync } from "node:fs";
import { join, resolve, dirname } from "node:path";
import { pathToFileURL, fileURLToPath } from "node:url";
import { defaultRoots } from "./repo-layout.mjs";

// ── Settings (one place) ─────────────────────────────────────────────────────
const EXIT = Object.freeze({ OK: 0, FAILED: 1, DID_NOT_RUN: 2 });
const TAB = 11;
const PHRASE_12 = "abandon ability able about above absent absorb abstract absurd abuse access accident".split(" ");
const NOT_A_WORD = "qwerty";
const PAGE_SCRIPT = "security/scam-guard-bridge.js";

function arg(name) { const i = process.argv.indexOf("--" + name); return i > 0 ? process.argv[i + 1] : undefined; }
function didNotRun(why) { console.log(`test-recovery-phrase: DID NOT RUN — ${why}`); process.exit(EXIT.DID_NOT_RUN); }
const HERE_DIR = dirname(fileURLToPath(import.meta.url));
const EXT = resolve(arg("extension") || defaultRoots(HERE_DIR).extension);
if (!existsSync(join(EXT, "core/recovery-phrase.js"))) didNotRun("missing or invalid --extension <folder>");
globalThis.chrome = { tabs: { update: async () => ({}) }, storage: { session: { get: async () => ({}), set: async () => {} } } };
const imp = (rel) => import(pathToFileURL(join(EXT, rel)).href);
const RP = await imp("core/recovery-phrase.js");
const W = await imp("data/wallet-words.js");
const PS = await imp("data/page-scam-reasons.js");
const PG = await imp("core/page-scam-guard.js");
const P = await imp("data/protections.js");
const B = await imp("data/builtin-domains.js");

let failed = 0;
function ok(what, cond, extra) {
  if (cond) console.log(`  PASS ${what}`);
  else { failed++; console.log(`  FAIL ${what}`, extra === undefined ? "" : JSON.stringify(extra)); }
}

ok("the list holds the 2,048 standard words", W.WALLET_WORDS.length === 2048 && new Set(W.WALLET_WORDS).size === 2048);
ok("a 12-word phrase is a phrase", RP.isRecoveryPhrase(PHRASE_12));
ok("a 24-word phrase is a phrase", RP.isRecoveryPhrase(PHRASE_12.concat(PHRASE_12)));
ok("11 words are not", !RP.isRecoveryPhrase(PHRASE_12.slice(1)));
ok("13 words are not", !RP.isRecoveryPhrase(PHRASE_12.concat(["zoo"])));
ok("one word off the list spoils it", !RP.isRecoveryPhrase(PHRASE_12.slice(1).concat([NOT_A_WORD])));
ok("upper case is not a list word (the page lower-cases first)", !RP.isRecoveryPhrase(PHRASE_12.map((w) => w.toUpperCase())));
ok("not an array, or not strings: no", !RP.isRecoveryPhrase("abandon ability") && !RP.isRecoveryPhrase(PHRASE_12.map(() => 1)));
ok("an ordinary 12-word sentence is not a phrase",
   !RP.isRecoveryPhrase("please send me the report about our meeting before friday or monday morning".split(" ")));

const trusted = B.BUILTIN_ALL.find((h) => h.split(".").length === 2);
const res = await RP.onCheckRecoveryPhrase({}, { words: PHRASE_12 }, { tab: { id: TAB, url: `https://${trusted}/restore` } });
ok("no warning on a site on the built-in whitelist", res && res.warned === false, { trusted, res });
const bad = await RP.onCheckRecoveryPhrase({}, { words: ["abandon"] }, { tab: { id: TAB, url: "https://wallet-restore.example/" } });
ok("no warning for a non-phrase", bad && bad.warned === false);

const kind = PS.PAGE_SCAM_KIND.RECOVERY_PHRASE;
ok("the kind belongs to blockSharedCodes", PG.protectionForKind(kind) === P.PROTECTION_KEY.BLOCK_SHARED_CODES);
const reason = PS.PAGE_SCAM_REASON_BY_ID[kind];
ok("its warning is red and leaves the site", !!reason && reason.look === PS.LOOK.PHISHING && reason.leave === PS.LEAVE.SITE);

const page = readFileSync(join(EXT, PAGE_SCRIPT), "utf8");
const counts = /const WORD_COUNTS = Object\.freeze\(\[([^\]]*)\]\)/.exec(page);
ok("page part: the phrase lengths equal the list's", !!counts && counts[1].split(",").map(Number).join() === W.WALLET_WORD_COUNTS.join());
const shortest = Math.min(...W.WALLET_WORDS.map((w) => w.length)), longest = Math.max(...W.WALLET_WORDS.map((w) => w.length));
ok("page part: the word shape fits every list word", page.includes(`const WORD_RE = /^[a-z]{${shortest},${longest}}$/;`), { shortest, longest });

if (failed) { console.log(`test-recovery-phrase: FAIL — ${failed} case(s)`); process.exit(EXIT.FAILED); }
console.log("test-recovery-phrase: ALL PASS");
process.exit(EXIT.OK);
