#!/usr/bin/env node
// ── tools/test-sensitive-paste.mjs ───────────────────────────────────────────────
// Next version (owner 2026-12-08, 3P Matrix only) — core/sensitive-paste.js classifyPaste and its page part
// (security/share-guard.js, part "sensitive paste"):
//   a card number (Luhn) alone; a private-key block or a token with a documented prefix anywhere in the paste; the
//   national ID number of the user's OWN country only (published example numbers), with its label or without — UK
//   and US numbers only with their label; a wrong check digit, an ordinary order number, an IBAN or a number inside
//   longer text is not flagged; the page part's size limit equals the service worker's; the three warning kinds
//   belong to warnSensitivePaste, which sits under "Warn before you share sensitive information".
//
// Usage:  node --import ./psl-node.mjs test-sensitive-paste.mjs --extension ..
// Exit:   0 = all pass · 1 = a case failed · 2 = did not run (C38)
// ─────────────────────────────────────────────────────────────────────────────

import { existsSync, readFileSync } from "node:fs";
import { join, resolve, dirname } from "node:path";
import { pathToFileURL, fileURLToPath } from "node:url";
import { defaultRoots } from "./repo-layout.mjs";

// ── Settings (one place) ─────────────────────────────────────────────────────
const EXIT = Object.freeze({ OK: 0, FAILED: 1, DID_NOT_RUN: 2 });
const PAGE_SCRIPT = "security/share-guard.js";
const TOKEN_TAIL = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";      // 36 letters/digits (test only)
// Published example numbers (government or textbook examples).
const EXAMPLES = Object.freeze([
  ["nl", "111222333"], ["nl", "BSN: 111 222 333"], ["pl", "44051401359"], ["es", "12345678Z"],
  ["it", "RSSMRA85T10A562S"], ["se", "811228-9874"], ["fi", "131052-308T"]
]);

function arg(name) { const i = process.argv.indexOf("--" + name); return i > 0 ? process.argv[i + 1] : undefined; }
function didNotRun(why) { console.log(`test-sensitive-paste: DID NOT RUN — ${why}`); process.exit(EXIT.DID_NOT_RUN); }
const HERE_DIR = dirname(fileURLToPath(import.meta.url));
const EXT = resolve(arg("extension") || defaultRoots(HERE_DIR).extension);
if (!existsSync(join(EXT, "core/sensitive-paste.js"))) didNotRun("missing or invalid --extension <folder>");
globalThis.chrome = { tabs: { update: async () => ({}) }, i18n: { getAcceptLanguages: async () => ["nl-NL"] },
                      storage: { session: { get: async () => ({}), set: async () => {} } } };
const imp = (rel) => import(pathToFileURL(join(EXT, rel)).href);
const SP = await imp("core/sensitive-paste.js");
const PS = await imp("data/page-scam-reasons.js");
const PG = await imp("core/page-scam-guard.js");
const P = await imp("data/protections.js");
const K = PS.PAGE_SCAM_KIND;

let failed = 0;
function ok(what, cond, extra) {
  if (cond) console.log(`  PASS ${what}`);
  else { failed++; console.log(`  FAIL ${what}`, extra === undefined ? "" : JSON.stringify(extra)); }
}
const kindOf = (text, countries = []) => { const r = SP.classifyPaste(text, countries); return r ? r.kind : null; };

ok("a card number alone (spaces) is a card", kindOf("4111 1111 1111 1111") === K.PASTE_CARD);
ok("a card number with a wrong check digit is not", kindOf("4111 1111 1111 1112") === null);
ok("a card number inside a sentence is not looked for", kindOf("my card is 4111 1111 1111 1111 ok") === null);
ok("a private-key block is a secret", kindOf("-----BEGIN OPENSSH PRIVATE KEY-----\nb3Blbn\n-----END OPENSSH PRIVATE KEY-----") === K.PASTE_SECRET);
ok("a GitHub token inside text is a secret", kindOf(`token=ghp_${TOKEN_TAIL} please`) === K.PASTE_SECRET);
ok("an AWS access key id is a secret", kindOf("AKIAIOSFODNN7EXAMPLE") === K.PASTE_SECRET);
ok("a public key block is not a secret", kindOf("-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----") === null);
for (const [c, n] of EXAMPLES) ok(`${c}: the example number ${n} is an ID number for a user from ${c}`, kindOf(n, [c]) === K.PASTE_ID, SP.classifyPaste(n, [c]));
ok("nl: the BSN of another country's user is not checked", kindOf("111222333", ["pl"]) === null);
ok("nl: a 9-digit order number failing the elfproef is not", kindOf("123456789", ["nl"]) === null);
ok("nl: a number labelled as something else is not a BSN", kindOf("Order: 111222333", ["nl"]) === null);
ok("es: a wrong check letter is not", kindOf("12345678A", ["es"]) === null);
ok("pl: a wrong check digit is not", kindOf("44051401358", ["pl"]) === null);
ok("us: an SSN only with its label", kindOf("123-45-6789", ["us"]) === null && kindOf("SSN: 123-45-6789", ["us"]) === K.PASTE_ID);
ok("uk: a National Insurance number only with its label", kindOf("AB123456C", ["uk"]) === null && kindOf("NINO: AB 12 34 56 C", ["uk"]) === K.PASTE_ID);
ok("an IBAN is not flagged", kindOf("NL91ABNA0417164300", ["nl"]) === null);
const idName = SP.classifyPaste("111222333", ["nl"]);
ok("the ID warning names the number", !!idName && /BSN/.test(idName.name), idName);

for (const kind of [K.PASTE_CARD, K.PASTE_SECRET, K.PASTE_ID]) {
  ok(`${kind}: belongs to warnSensitivePaste, amber`, PG.protectionForKind(kind) === P.PROTECTION_KEY.WARN_SENSITIVE_PASTE &&
     PS.PAGE_SCAM_REASON_BY_ID[kind].look === PS.LOOK.ATTENTION);
}
ok("warnSensitivePaste sits under \"Warn before you share sensitive information\"",
   P.PROTECTION_BY_KEY[P.PROTECTION_KEY.WARN_SENSITIVE_PASTE].requires === P.PROTECTION_KEY.WARN_SENSITIVE_SHARING);
const page = readFileSync(join(EXT, PAGE_SCRIPT), "utf8");
ok("page part: the paste size limit equals the service worker's", page.includes(`const TEXT_CHARS_MAX = ${SP.PASTE_TEXT_MAX_CHARS};`));

if (failed) { console.log(`test-sensitive-paste: FAIL — ${failed} case(s)`); process.exit(EXIT.FAILED); }
console.log("test-sensitive-paste: ALL PASS");
process.exit(EXIT.OK);
