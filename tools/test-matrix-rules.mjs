#!/usr/bin/env node
// ── tools/test-matrix-rules.mjs ──────────────────────────────────────────────
// 6.0.0 (owner 2026-12-04, design claude/3pm-ui-from-3dm-design.md): the matrix rules taken over from 3D Matrix,
// as 3P Matrix builds them (core/rule-builder.js) and Chrome would apply them — every case is decided by replaying a
// request through the BUILT rules (core/rule-matcher.js, the same matcher the badge and the popup use):
//   · a click rule counts at the page's level only; an every-level rule at every level 2–5; none at level 1
//   · a site rule only on its site; an Everywhere rule never on the destination's own site
//   · your rules beat the level, Strict included (6.0.0), and the built-in whitelist
//   · CODE (default) vs ALL: what the level blocks and which columns a rule acts on
//   · a locked site follows its lock level; a tab band carries the band level's rules
//   · first-party rules; priority order (site > Everywhere, subdomain > domain, cell > row, one level > every level)
//   · click semantics and the temporary overlay (core/matrix-model.js), the stored-data conversion (schema 6)
// Usage:  node tools/test-matrix-rules.mjs [--extension <folder>]   (default: this repository)
// Exit:   0 = all pass · 1 = a case failed · 2 = did not run (C38)
// ─────────────────────────────────────────────────────────────────────────────

import process from "node:process";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

// ── Settings (one place) ─────────────────────────────────────────────────────
const EXIT = Object.freeze({ OK: 0, FAILED: 1, DID_NOT_RUN: 2 });
const EXT_ARG = process.argv.indexOf("--extension");
const ROOT = EXT_ARG === -1 ? join(dirname(fileURLToPath(import.meta.url)), "..") : resolve(process.argv[EXT_ARG + 1] || "");
const PAGE = "news.example";                    // the page's site
const OTHER_PAGE = "shop.example";
const TRACKER = "tracker.test";                 // a third party (not on any built-in list)
const SUB = "cdn.tracker.test";
const TAB_ID = 7;
const URL_OF = (host, path = "/x") => `https://${host}${path}`;

let failures = 0;
function check(name, ok, detail = "") {
  if (ok) console.log(`ok   ${name}`);
  else { failures++; console.log(`FAIL ${name}${detail ? `  (${detail})` : ""}`); }
}

let C, S, B, M, R;
try {
  C = await import(pathToFileURL(join(ROOT, "data/constants.js")).href);
  S = await import(pathToFileURL(join(ROOT, "data/state-storage.js")).href);
  B = await import(pathToFileURL(join(ROOT, "core/rule-builder.js")).href);
  M = await import(pathToFileURL(join(ROOT, "core/matrix-model.js")).href);
  R = await import(pathToFileURL(join(ROOT, "core/rule-matcher.js")).href);
} catch (e) { console.error(`test-matrix-rules: DID NOT RUN — ${e.message}`); process.exit(EXIT.DID_NOT_RUN); }

const { LEVEL, COLUMN, MATRIX_ACTION: A, ANY_LEVEL, SCOPE_GLOBAL, ANY_DEST, ANY_COLUMN, CONTENT_MODE } = C;
const BLOCK = A.BLOCK, ALLOW = A.ALLOW;
const TYPE_OF = Object.freeze({ [COLUMN.SCRIPT]: "script", [COLUMN.FRAME]: "sub_frame", [COLUMN.IMAGE]: "image", [COLUMN.XHR]: "xmlhttprequest" });

// The stored level is the startup level (next version: core/tab-levels.js), so `level` is given as that.
function stateWith({ level = S.defaultState().startupLevel, ...over }) { return S.normalizeState({ ...S.defaultState(), ...over, startupLevel: level, schema: C.STATE_SCHEMA_VERSION }); }
// The decision Chrome would take for a request from `page` to `host`: "block" | "allow" | null (nothing matched).
function decide(state, page, host, column, { session = [] } = {}) {
  const rules = B.buildDynamicRules(state, { cdnRegexSupported: true }).concat(session);
  const req = { url: URL_OF(host), type: TYPE_OF[column], initiator: `https://${page}`, tabId: TAB_ID };
  return R.matchOutcome(R.compileRules(rules), req, page).action;
}
const blocked = (...a) => decide(...a) === BLOCK;
const rule = (level, scope, dest, column, action) => ({ level, scope, dest, column, action });

// 1. The level alone (CODE, the default): Smart blocks a 3P script, not a 3P image.
{
  const s = stateWith({ level: LEVEL.SMART });
  check("CODE default: Smart blocks a third-party script", blocked(s, PAGE, TRACKER, COLUMN.SCRIPT));
  check("CODE default: Smart leaves a third-party image alone", !blocked(s, PAGE, TRACKER, COLUMN.IMAGE));
  const all = stateWith({ level: LEVEL.SMART, contentModes: { [LEVEL.SMART]: CONTENT_MODE.ALL } });
  check("ALL: Smart blocks a third-party image too", blocked(all, PAGE, TRACKER, COLUMN.IMAGE));
}
// 2. A click rule counts at its level only.
{
  const r = [rule(LEVEL.SMART, PAGE, TRACKER, COLUMN.SCRIPT, ALLOW)];
  check("site rule at Smart allows at Smart", decide(stateWith({ level: LEVEL.SMART, matrixRules: r }), PAGE, TRACKER, COLUMN.SCRIPT) === ALLOW);
  check("…and does not count at High", blocked(stateWith({ level: LEVEL.HIGH, matrixRules: r }), PAGE, TRACKER, COLUMN.SCRIPT));
  check("…and only on its own site", blocked(stateWith({ level: LEVEL.SMART, matrixRules: r }), OTHER_PAGE, TRACKER, COLUMN.SCRIPT));
}
// 3. Every-level rules; level 1 has none.
{
  const allowAll = [rule(ANY_LEVEL, SCOPE_GLOBAL, TRACKER, COLUMN.SCRIPT, ALLOW)];
  for (const L of [LEVEL.MILD, LEVEL.SMART, LEVEL.HIGH, LEVEL.STRICT]) {
    check(`every-level Everywhere allow counts at level ${L}`, decide(stateWith({ level: L, matrixRules: allowAll }), PAGE, TRACKER, COLUMN.SCRIPT) === ALLOW);
  }
  const blockImg = [rule(ANY_LEVEL, SCOPE_GLOBAL, TRACKER, COLUMN.IMAGE, BLOCK)];
  const allModes = Object.fromEntries(C.RULE_LEVELS.map((L) => [L, CONTENT_MODE.ALL]));
  check("no rule at level 1 (Off)", !blocked(stateWith({ level: LEVEL.ALLOW_ALL, matrixRules: blockImg, contentModes: allModes }), PAGE, TRACKER, COLUMN.IMAGE));
  check("an Everywhere rule never acts on the destination's own site", !blocked(stateWith({ level: LEVEL.MILD, matrixRules: blockImg, contentModes: allModes }), TRACKER, TRACKER, COLUMN.IMAGE));
  check("…but does on another site (ALL, Mild)", blocked(stateWith({ level: LEVEL.MILD, matrixRules: blockImg, contentModes: allModes }), PAGE, TRACKER, COLUMN.IMAGE));
}
// 4. Your rules beat the level — Strict included (6.0.0) — and CODE leaves other columns out.
{
  const allowStrict = [rule(LEVEL.STRICT, PAGE, TRACKER, COLUMN.SCRIPT, ALLOW)];
  check("your allow beats Strict (6.0.0)", decide(stateWith({ level: LEVEL.STRICT, matrixRules: allowStrict }), PAGE, TRACKER, COLUMN.SCRIPT) === ALLOW);
  const img = [rule(LEVEL.SMART, PAGE, TRACKER, COLUMN.IMAGE, BLOCK)];
  check("CODE: a rule on the Image column has no effect", !blocked(stateWith({ level: LEVEL.SMART, matrixRules: img }), PAGE, TRACKER, COLUMN.IMAGE));
  check("ALL: the same rule blocks", blocked(stateWith({ level: LEVEL.SMART, matrixRules: img, contentModes: { [LEVEL.SMART]: CONTENT_MODE.ALL } }), PAGE, TRACKER, COLUMN.IMAGE));
}
// 5. Priority order.
{
  const s = (rules) => stateWith({ level: LEVEL.MILD, matrixRules: rules, contentModes: { [LEVEL.MILD]: CONTENT_MODE.ALL } });
  check("a site rule beats an Everywhere rule", decide(s([rule(ANY_LEVEL, SCOPE_GLOBAL, TRACKER, COLUMN.XHR, BLOCK), rule(LEVEL.MILD, PAGE, TRACKER, COLUMN.XHR, ALLOW)]), PAGE, TRACKER, COLUMN.XHR) === ALLOW);
  check("a subdomain rule beats its domain's", decide(s([rule(LEVEL.MILD, PAGE, TRACKER, COLUMN.XHR, BLOCK), rule(LEVEL.MILD, PAGE, SUB, COLUMN.XHR, ALLOW)]), PAGE, SUB, COLUMN.XHR) === ALLOW);
  check("a cell beats its row", decide(s([rule(LEVEL.MILD, PAGE, TRACKER, ANY_COLUMN, BLOCK), rule(LEVEL.MILD, PAGE, TRACKER, COLUMN.XHR, ALLOW)]), PAGE, TRACKER, COLUMN.XHR) === ALLOW);
  check("a one-level rule beats the every-level one", decide(s([rule(ANY_LEVEL, PAGE, TRACKER, COLUMN.XHR, BLOCK), rule(LEVEL.MILD, PAGE, TRACKER, COLUMN.XHR, ALLOW)]), PAGE, TRACKER, COLUMN.XHR) === ALLOW);
  check("a column header rule covers every third party", blocked(s([rule(LEVEL.MILD, PAGE, ANY_DEST, COLUMN.XHR, BLOCK)]), PAGE, TRACKER, COLUMN.XHR));
}
// 6. Locks and the tab band.
{
  const r = [rule(LEVEL.HIGH, PAGE, TRACKER, COLUMN.SCRIPT, ALLOW)];
  const locked = stateWith({ level: LEVEL.SMART, matrixRules: r, siteLocks: { [PAGE]: LEVEL.HIGH }, siteLocksOrder: [PAGE] });
  check("a site locked at High follows its High rule", decide(locked, PAGE, TRACKER, COLUMN.SCRIPT) === ALLOW);
  const band = B.buildSessionRules(locked, new Map([[LEVEL.HIGH, [TAB_ID]]]), [], { cdnRegexSupported: true });
  const inBand = R.matchOutcome(R.compileRules(B.buildDynamicRules(locked, { cdnRegexSupported: true }).concat(band)),
    { url: URL_OF(TRACKER), type: "script", initiator: "https://frame.embed.test", tabId: TAB_ID }, PAGE).action;
  check("the tab band carries the rule (a nested frame's request in the locked tab)", inBand === ALLOW, inBand);
}
// 7. First-party rules (1P view).
{
  const own = `static.${PAGE}`;
  const r = [rule(LEVEL.SMART, PAGE, own, COLUMN.SCRIPT, BLOCK)];
  check("a first-party rule blocks the site's own host", blocked(stateWith({ level: LEVEL.SMART, matrixRules: r }), PAGE, own, COLUMN.SCRIPT));
  check("a first-party rule needs one level (every level refused)", M.normalizeRule(rule(ANY_LEVEL, PAGE, own, COLUMN.SCRIPT, BLOCK)) === null);
}
// 8. Click semantics and the temporary overlay.
{
  const cell = { level: LEVEL.SMART, scope: PAGE, dest: TRACKER, column: COLUMN.SCRIPT };
  const e1 = M.clickEdit([], [], cell, BLOCK);
  check("a click makes one temporary change", e1.length === 1 && e1[0].action === BLOCK);
  check("the same half again clears it", M.clickEdit([], e1, cell, BLOCK).length === 0);
  const saved = [{ ...cell, action: ALLOW }];
  const e2 = M.clickEdit(saved, [], cell, ALLOW);
  check("clearing a saved rule is a temporary 'removed' change", e2.length === 1 && e2[0].action === null);
  check("…the rules in force no longer have it", M.effectiveRules(saved, e2).length === 0);
  const back = M.saveAll(saved, e2);
  check("save makes it permanent", back.permanent.length === 0 && back.edits.length === 0);
}
// 9. (6.2: the schema-6 conversion of old Show Matrix overrides is gone — owner 2026-12-09; tools/test-matrix-migration.mjs.)

// 10. The popup matrix model (core/matrix-view.js): colour = the replay of the built rules.
{
  const MV = await import(pathToFileURL(join(ROOT, "core/matrix-view.js")).href);
  const s = stateWith({ level: LEVEL.SMART, matrixRules: [rule(LEVEL.SMART, PAGE, SUB, COLUMN.SCRIPT, ALLOW)] });
  const built = B.buildDynamicRules(s, { cdnRegexSupported: true });
  const rec = (host, counts, blocked = {}) => ({ host, counts, blocked, unreached: {}, samples: {}, blockedSamples: {} });
  const recorded = { recording: true, pageHost: PAGE, hosts: [
    rec(TRACKER, { [COLUMN.SCRIPT]: 2 }), rec(SUB, { [COLUMN.SCRIPT]: 1 }),
    rec(`img.${PAGE}`, { [COLUMN.IMAGE]: 3 }), rec("other.test", { [COLUMN.IMAGE]: 1 }, { [COLUMN.IMAGE]: 1 })] };
  const model = (view, rec2 = recorded, edits = []) => MV.buildMatrix({ state: s, edits, level: LEVEL.SMART, pageHost: PAGE, tabId: TAB_ID,
    recorded: rec2, view, compiled: R.compileRules(built), compiledLevel: R.compileRules(built.filter((r) => r.id < C.MATRIX_RULE_ID_BASE)) });
  const m3 = model(C.MATRIX_VIEW.THIRD);
  const tr = m3.rows.find((r) => r.host === TRACKER);
  check("3P view: one row per registered domain, subdomain as child", m3.rows.length === 2 && tr.children.length === 1 && tr.children[0].host === SUB);
  check("domain row counts its subdomains", tr.cells[COLUMN.SCRIPT].count === 3);
  check("the level blocks the domain's script (source level)", tr.cells[COLUMN.SCRIPT].action === BLOCK && tr.cells[COLUMN.SCRIPT].source === C.CELL_SOURCE.LEVEL);
  const sub = tr.children[0].cells[COLUMN.SCRIPT];
  check("your rule allows the subdomain (source rule, level tint block)", sub.action === ALLOW && sub.source === C.CELL_SOURCE.RULE && sub.level === BLOCK && sub.ruleLevel === LEVEL.SMART);
  check("own pair shows the site rule", sub.own.site === ALLOW && sub.own.global === null);
  check("blocked by another extension is flagged", m3.rows.find((r) => r.host === "other.test").blockedElsewhere === true);
  check("popup clicks: this site at the page's level, never Everywhere", m3.clickLevel.site === LEVEL.SMART && m3.clickLevel.global === null);
  check("CODE: only Script and Frame in force", m3.inForce[COLUMN.SCRIPT] && m3.inForce[COLUMN.FRAME] && !m3.inForce[COLUMN.IMAGE]);
  const m1 = model(C.MATRIX_VIEW.FIRST);
  check("1P view: the page's own site only", m1.rows.length === 1 && m1.rows[0].host === PAGE && m1.columnRules === null);
  check("before the popup opened: no rows, not recording", model(C.MATRIX_VIEW.THIRD, { recording: false, pageHost: "", hosts: [] }).recording === false);
  // Next version: the BLOCKED request is replayed with its own method, type and address (our blocks showed as another extension's).
  {
    const XHR = Object.keys(C.COLUMN_OF_TYPE).includes("xmlhttprequest") ? C.COLUMN_OF_TYPE.xmlhttprequest : null;
    const FILE_HOST = "files.test", seen = (method, url = `https://${FILE_HOST}/a`) => ({ url, type: "xmlhttprequest", method, initiator: `https://${PAGE}` });
    const rules = [{ id: 1, priority: 1, action: { type: BLOCK }, condition: { requestDomains: [FILE_HOST], requestMethods: ["post"], resourceTypes: ["xmlhttprequest"] } },
                   { id: 2, priority: 1, action: { type: BLOCK }, condition: { regexFilter: "^https?://[^/]+:8443/", resourceTypes: ["xmlhttprequest"] } }];
    const cellFor = (extra) => {
      const one = { ...rec(FILE_HOST, { [XHR]: 2 }), ...extra };
      const row = MV.buildMatrix({ state: s, edits: [], level: LEVEL.SMART, pageHost: PAGE, tabId: TAB_ID, view: C.MATRIX_VIEW.THIRD,
        recorded: { recording: true, pageHost: PAGE, hosts: [one] }, compiled: R.compileRules(rules), compiledLevel: R.compileRules(rules) }).rows[0];
      return { action: row.cells[XHR].action, yellow: row.blockedElsewhere };
    };
    const is = (c, action, yellow) => c.action === action && c.yellow === yellow;
    const get = { samples: { [XHR]: seen("GET") } }, hit = { blocked: { [XHR]: 1 } };
    check("our POST block after a normal request: block, not yellow", is(cellFor({ ...get, ...hit, blockedSamples: { [XHR]: seen("POST") } }), BLOCK, false));
    check("our port block on a later address: block, not yellow", is(cellFor({ ...get, ...hit, blockedSamples: { [XHR]: seen("GET", `https://${FILE_HOST}:8443/b`) } }), BLOCK, false));
    check("another extension's block stays yellow", is(cellFor({ ...get, ...hit, blockedSamples: { [XHR]: seen("GET") } }), ALLOW, true));
    check("a name that does not resolve is yellow", is(cellFor({ ...get, unreached: { [XHR]: 1 } }), ALLOW, true));
    check("nothing blocked: no yellow", is(cellFor(get), ALLOW, false));
  }
  const temp = model(C.MATRIX_VIEW.THIRD, recorded, [rule(LEVEL.SMART, PAGE, SUB, COLUMN.SCRIPT, ALLOW)]);
  check("a temporary rule is marked temporary and counted", temp.rows.find((r) => r.host === TRACKER).children[0].cells[COLUMN.SCRIPT].temp && temp.tempCount.site === 1);
}

if (failures) { console.log(`test-matrix-rules: ${failures} FAILED`); process.exit(EXIT.FAILED); }
console.log("test-matrix-rules: ALL PASS");
