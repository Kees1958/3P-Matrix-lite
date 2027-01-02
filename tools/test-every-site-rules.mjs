#!/usr/bin/env node
// ── test-every-site-rules.mjs ─────────────────────────────────────────────────
// Unit test (owner 2026-12-04, ported from Safe Surfing Sentinel — C21) for the "on every site" protections, against
// the real core/rule-builder.js and core/rule-matcher.js: every row's DNR rule at levels 2–5, each row's own switch; the built-in whitelist applied at
// levels 2 and 3 (BUILTIN_EXEMPT_LEVELS); Web Bundles on every site; no WebAssembly rule; the exfiltration blocks to
// abused TLDs / suspicious domains match only requests that SEND data (method) and open the right site warning.
// Fault-verified: fails with the request-method check removed and with the old whitelist levels 3–4.
//
// Usage:  node test-every-site-rules.mjs [--extension <folder>]
// Exit:   0 = all pass · 1 = a case failed · 2 = did not run
// ─────────────────────────────────────────────────────────────────────────────
import { existsSync } from "node:fs";
import { join, resolve, dirname } from "node:path";
import { pathToFileURL, fileURLToPath } from "node:url";
import { defaultRoots } from "./repo-layout.mjs";
const EXIT = Object.freeze({ OK: 0, FAILED: 1, DID_NOT_RUN: 2 });
function argOf(name) { const i = process.argv.indexOf(`--${name}`); return i === -1 ? null : process.argv[i + 1]; }
const ROOT = resolve(argOf("extension") || defaultRoots(dirname(fileURLToPath(import.meta.url))).extension);
if (!existsSync(join(ROOT, "manifest.json"))) { console.error(`test-every-site-rules: DID NOT RUN — not an extension folder: ${ROOT}`); process.exit(EXIT.DID_NOT_RUN); }
function imp(p) { return import(pathToFileURL(`${ROOT}/${p}`).href); }
globalThis.chrome = { storage: { onChanged: { addListener() {} }, local: {}, session: {} }, runtime: { getURL: (p) => p } };
const C = await imp("data/constants.js");
const { normalizeState } = await imp("data/state-storage.js");
const { buildDynamicRules } = await imp("core/rule-builder.js");
const { compileRules, matchOutcome } = await imp("core/rule-matcher.js");
const { exfilChannelForRule } = await imp("data/exfil-channels.js");
const { PROTECTION_KEY: K } = await imp("data/protections.js");
const { BUILTIN_ALL } = await imp("data/builtin-domains.js");
const { SPAM_TLDS, SPAM_TLD_EXCEPTIONS } = await imp("data/spam-tlds.js");
const { FIREWALL_TLDS, FIREWALL_TLDS_ADDED, FIREWALL_TLD_EXCEPTIONS } = await imp("data/firewall-tlds.js");
const { SCAM_HOST_DOMAINS } = await imp("data/scam-host-list.js");
let failed = 0;
function eq(n, a, b) { const ok = JSON.stringify(a) === JSON.stringify(b); if (!ok) failed++; console.log(`${ok ? "ok  " : "FAIL"} ${n}${ok ? "" : ` got ${JSON.stringify(a)} want ${JSON.stringify(b)}`}`); }
const tld = SPAM_TLDS.find((t) => FIREWALL_TLDS.includes(t) && !t.includes(".") && !SPAM_TLD_EXCEPTIONS.some((e) => e.endsWith(t)));
const ABUSED = `x.bad.${tld}`, SUSP = `login.${SCAM_HOST_DOMAINS[0]}`, PAGE = "https://www.news.example/";
const WL = BUILTIN_ALL[0];
const state = normalizeState({});
const OWNER_WHITELIST_LEVELS = [C.LEVEL.MILD, C.LEVEL.SMART];   // owner 2026-12-04: levels 2 and 3, never 4 or 5
eq("whitelist levels are 2 and 3", C.BUILTIN_EXEMPT_LEVELS, OWNER_WHITELIST_LEVELS);
const id = C.RULE_LOCAL_ID;
function rulesAt(level, edit = () => {}) { const s = normalizeState({}); s.level = s.startupLevel = level; edit(s); return buildDynamicRules(s, { cdnRegexSupported: true }); }
function inGlobal(rules, local) { return rules.find((r) => Math.floor(r.id / C.GROUP_ID_STRIDE) === 0 && r.id % C.GROUP_ID_STRIDE === local); }
const ROWS = [["abused code", id.SPAM_TLD_BLOCK, K.BLOCK_ABUSED_TLDS], ["abused live", id.SPAM_TLD_LIVE, K.BLOCK_ABUSED_TLDS_LIVE],
              ["susp code", id.SUSP_DOMAIN_CODE, K.BLOCK_SUSPICIOUS_DOMAINS], ["susp live", id.SUSP_DOMAIN_LIVE, K.BLOCK_SUSPICIOUS_DOMAINS_LIVE],
              ["exfil tld", id.EXFIL_ABUSED_TLD, K.BLOCK_EXFIL_ABUSED_TLDS], ["exfil susp", id.EXFIL_SUSP_DOMAIN, K.BLOCK_EXFIL_SUSPICIOUS_DOMAINS],
              ["web bundles", id.WEBBUNDLE, K.BLOCK_WEB_BUNDLES], ["http", id.HTTP_3P, K.BLOCK_3P_HTTP]];
for (const level of [C.LEVEL.MILD, C.LEVEL.SMART, C.LEVEL.HIGH, C.LEVEL.STRICT]) {
  const rules = rulesAt(level);
  const wlOn = OWNER_WHITELIST_LEVELS.includes(level);       // absolute: the owner's rule, not the constant under test
  for (const [name, local] of ROWS) {
    const r = inGlobal(rules, local);
    eq(`L${level} ${name}: present`, !!r, true);
    if (r) eq(`L${level} ${name}: whitelist applied = ${wlOn}`, (r.condition.excludedRequestDomains || []).includes(WL), wlOn);
  }
  const bot = inGlobal(rules, id.EXFIL_TELEGRAM_BOT);
  eq(`L${level} bots: whitelisted pages exempt = ${wlOn}`, !!bot && (bot.condition.excludedInitiatorDomains || []).includes(WL), wlOn);
  eq(`L${level} web bundles: every site (no third-party condition)`, inGlobal(rules, id.WEBBUNDLE).condition.domainType, undefined);
  // next version (owner 2026-12-07): plain HTTP only for 3P scripts and frames — Chrome handles the other types
  eq(`L${level} http: scripts and frames only`, JSON.stringify([...inGlobal(rules, id.HTTP_3P).condition.resourceTypes].sort()), JSON.stringify([...C.RT.CODE].sort()));
  eq(`L${level}: no WebAssembly rule`, rules.some((r) => JSON.stringify(r.condition).includes("wasm")), false);
}
// the level's own 3P block: the built-in whitelist allows only at the owner's levels (level 3; level 2 has no 3P block)
for (const level of [C.LEVEL.SMART, C.LEVEL.HIGH]) {
  const allows = rulesAt(level).filter((r) => Math.floor(r.id / C.GROUP_ID_STRIDE) === 0 &&
    [id.BUILTIN_ALLOW_BOTH, id.BUILTIN_ALLOW_SCRIPT, id.BUILTIN_ALLOW_FRAME].includes(r.id % C.GROUP_ID_STRIDE));
  eq(`L${level}: the level's 3P block lets the built-in whitelist through = ${OWNER_WHITELIST_LEVELS.includes(level)}`, allows.length > 0, OWNER_WHITELIST_LEVELS.includes(level));
}
eq("Off (level 1): no block rule", rulesAt(C.LEVEL.ALLOW_ALL).filter((r) => r.action.type === "block").length, 0);
for (const [name, local, key] of ROWS) {     // each row is its own switch on the Protections page
  eq(`switched off: ${name} has no rule`, !!inGlobal(rulesAt(C.LEVEL.MILD, (s) => { s.disabledProtections[key] = true; }), local), false);
}
const rules = rulesAt(C.LEVEL.MILD);
const compiled = compileRules(rules);
function req(url, type, method, page = PAGE) { return matchOutcome(compiled, { url, type, initiator: page, method, tabId: 1 }, new URL(page).hostname); }
const post = req(`https://${ABUSED}/c`, "xmlhttprequest", "POST");
eq("POST to an abused TLD → its exfil rule", post.ruleId % C.GROUP_ID_STRIDE, id.EXFIL_ABUSED_TLD);
eq("…opens the abused-TLD warning", exfilChannelForRule(post.ruleId, C.GROUP_ID_STRIDE)?.id, "abusedTld");
eq("GET from an abused TLD not blocked", req(`https://${ABUSED}/c`, "xmlhttprequest", "GET").action, null);
eq("request without a method is never an exfil match", req(`https://${ABUSED}/c`, "xmlhttprequest", undefined).action, null);
eq("beacon to a suspicious domain → its warning", exfilChannelForRule(req(`https://${SUSP}/p.php`, "ping", "POST").ruleId, C.GROUP_ID_STRIDE)?.id, "suspiciousDomain");
const sc = req(`https://${SUSP}/kit.js`, "script", "GET");
eq("script from a suspicious domain blocked, no warning", [sc.action, exfilChannelForRule(sc.ruleId, C.GROUP_ID_STRIDE)], ["block", null]);
eq("WebSocket to a suspicious domain blocked", req(`wss://${SUSP}/ws`, "websocket", "GET").action, "block");
eq("WebSocket to an abused TLD blocked", req(`wss://${ABUSED}/ws`, "websocket", "GET").action, "block");
eq("a page posting to its own site is not blocked", req(`https://${SUSP}/p.php`, "xmlhttprequest", "POST", `https://${SUSP}/`).action, null);
eq("a whitelisted host is not blocked by the exfil rule", req(`https://${WL}/c`, "xmlhttprequest", "POST").action, null);
// (6.3.2, owner 2026-12-30) Our own TLD list: one rule per added TLD, allowed on a site with that same TLD, also in frames.
const [NEW1, NEW2] = FIREWALL_TLDS_ADDED;
const LEFT_OUT = SPAM_TLDS.filter((t) => !FIREWALL_TLDS.includes(t));
const EXCEPTED = FIREWALL_TLD_EXCEPTIONS.find((d) => d.endsWith(`.${NEW1}`));
const inTab = (url, type, page, topHost, set = compiled) => matchOutcome(set, { url, type, initiator: page, method: "GET", tabId: 1 }, topHost).action;
eq("added TLDs fit in their id range", FIREWALL_TLDS_ADDED.length <= C.FIREWALL_ADDED_TLDS_MAX, true);
eq("rule ids are unique", new Set(rules.map((r) => r.id)).size, rules.length);
for (const t of FIREWALL_TLDS_ADDED) for (const [type, scheme] of [["script", "https"], ["sub_frame", "https"], ["websocket", "wss"]]) {
  eq(`.${t} ${type}: blocked on another site`, req(`${scheme}://cdn.other.${t}/a`, type, "GET").action, "block");
  eq(`.${t} ${type}: allowed on a .${t} site`, req(`${scheme}://cdn.other.${t}/a`, type, "GET", `https://www.news.${t}/`).action, null);
}
eq("on a site with an added TLD the OTHER added TLDs stay blocked", req(`https://cdn.other.${NEW2}/a`, "script", "GET", `https://www.news.${NEW1}/`).action, "block");
eq("the site in the address bar decides: frame of another site inside it", inTab(`https://cdn.other.${NEW1}/a`, "script", "https://widget.example", `www.news.${NEW1}`), null);
eq("the site in the address bar decides: frame with that TLD in a normal site", inTab(`https://cdn.other.${NEW1}/a`, "script", `https://widget.${NEW1}`, "www.news.example"), "block");
eq("a name that only ends in the same letters is no exception", req(`https://cdn.other.${NEW1}/a`, "script", "GET", `https://my${NEW1}.example/`).action, "block");
eq("an exception on an added TLD is not blocked", req(`https://${EXCEPTED}/a`, "script", "GET").action, null);
eq("images from an added TLD are not blocked", req(`https://cdn.other.${NEW1}/a`, "image", "GET").action, null);
eq("data sent to an added TLD: HaGeZi's own list counts, so no warning", req(`https://x.${NEW1}/c`, "xmlhttprequest", "POST").action, null);
eq("some of HaGeZi's TLDs are left out", LEFT_OUT.length > 0, true);
for (const t of LEFT_OUT) {
  eq(`.${t} left out: script loads`, req(`https://cdn.other.${t}/a`, "script", "GET").action, null);
  eq(`.${t} left out: data sent is still blocked`, req(`https://x.${t}/c`, "xmlhttprequest", "POST").action, "block");
}
const switchedOff = compileRules(rulesAt(C.LEVEL.MILD, (s) => { s.disabledProtections[K.BLOCK_ABUSED_TLDS] = true; }));
eq("switched off: no added-TLD script rule left", inTab(`https://cdn.other.${NEW1}/a`, "script", PAGE, "www.news.example", switchedOff), null);
eq("switched off: its live-connection row still works", inTab(`wss://cdn.other.${NEW1}/a`, "websocket", PAGE, "www.news.example", switchedOff), "block");
eq("Off (level 1): added TLDs load", inTab(`https://cdn.other.${NEW1}/a`, "script", PAGE, "www.news.example", compileRules(rulesAt(C.LEVEL.ALLOW_ALL))), null);
// (6.3.1) The device header must never name the user's own computer: that is left to Chrome's question (owner 2026-12-25).
// "local-network-access" is the older alias for both, so it is not allowed either.
const ppFeatures = Object.values(C.PP_VALUE).join(", ").split(",").map((f) => f.trim().split("=")[0]);
eq("Permissions-Policy: own computer left to Chrome", ppFeatures.filter((f) => ["loopback-network", "local-network-access"].includes(f)), []);
eq("Permissions-Policy: router, printer, NAS refused", ppFeatures.includes("local-network"), true);
console.log(failed ? `test-every-site-rules: ${failed} FAILED` : "test-every-site-rules: ALL PASS");
process.exit(failed ? EXIT.FAILED : EXIT.OK);
