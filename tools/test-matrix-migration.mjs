#!/usr/bin/env node
// ── tools/test-matrix-migration.mjs ──────────────────────────────────────────────
// Unit test for the state schema migrations (data/state-storage.js). 6.0.0 (schema 6): the Show Matrix overrides
// { "*": { domain: { script?, frame? } } } become matrix rules for every level, Everywhere (owner 2026-12-04) — from
// stored state and from 5.x backup files. 4.5.4: the schema-2 conversion (per-site → global, { code, all } → scopes)
// and the v1 backup format were removed — such old data is DROPPED cleanly (no crash, nothing half-converted).
// Every expected value comes from the extension's own constants (single source of truth) —
// no priority, cap, key or action is typed here.
//
// Usage:  node test-matrix-migration.mjs --extension ../3P-Matrix [--backup <settings.json>]
// Exit:   0 = all pass · 1 = a case failed · 2 = did not run (C38)
// ─────────────────────────────────────────────────────────────────────────────

import { existsSync, readFileSync } from "node:fs";
import { resolve, join } from "node:path";
import { pathToFileURL } from "node:url";

const EXIT = Object.freeze({ OK: 0, FAILED: 1, DID_NOT_RUN: 2 });
const CAP_OVERFLOW = 100;                       // extra domains beyond MATRIX_RULES_MAX for the cap case
const OLD_GLOBAL_KEY = "*";                     // 5.x Show Matrix: the one "every site" key (no longer a constant)
const OLD_SCRIPT = "script", OLD_FRAME = "frame"; // 5.x override names (no longer constants)
const OLD_SCHEMA = 5;                           // the last schema with Show Matrix overrides

function arg(name) { const i = process.argv.indexOf(`--${name}`); return i === -1 ? null : process.argv[i + 1]; }
function didNotRun(msg) { console.error(`test-matrix-migration: DID NOT RUN — ${msg}`); process.exit(EXIT.DID_NOT_RUN); }

const ext = arg("extension");
if (!ext || !existsSync(join(ext, "manifest.json"))) didNotRun("missing or invalid --extension <folder>");
const load = (rel) => import(pathToFileURL(resolve(ext, rel)).href);

let C, normalizeState, fromSettingsFile, SETTINGS_FORMAT, STATE_MIGRATIONS;
try {
  C = await load("data/constants.js");
  ({ normalizeState, STATE_MIGRATIONS } = await load("data/state-storage.js"));
  ({ fromSettingsFile, SETTINGS_FORMAT } = await load("data/settings-io.js"));
} catch (e) { didNotRun(`cannot import extension modules: ${e.message}`); }

const { BLOCK, ALLOW } = C.MATRIX_ACTION;
const LEGACY_CODE = "code";                    // a pre-4.2 scope name — no longer a constant in the extension

let failed = 0;
function eq(name, actual, expected) {
  const ok = JSON.stringify(actual) === JSON.stringify(expected);
  if (!ok) failed++;
  console.log(`${ok ? "PASS" : "FAIL"} ${name}${ok ? "" : `\n     got      ${JSON.stringify(actual)}\n     expected ${JSON.stringify(expected)}`}`);
}
const oldRulesOf = (raw) => normalizeState({ schema: OLD_SCHEMA, matrixRules: raw }).matrixRules;
const everywhere = (dest, column, action) => ({ level: C.ANY_LEVEL, scope: C.SCOPE_GLOBAL, dest, column, action });

// Schema 6 (6.0.0): Show Matrix overrides → rules for every level, Everywhere
const both = { [OLD_SCRIPT]: BLOCK, [OLD_FRAME]: ALLOW };
eq("schema 6: one rule per override, every level, Everywhere", oldRulesOf({ [OLD_GLOBAL_KEY]: { "a.example": both } }),
   [everywhere("a.example", C.COLUMN.SCRIPT, BLOCK), everywhere("a.example", C.COLUMN.FRAME, ALLOW)]);
eq("schema 6: junk dropped", oldRulesOf({ [OLD_GLOBAL_KEY]: { "not a host": both, "b.example": { [OLD_SCRIPT]: "nope" } } }), []);
eq("schema 6: empty → []", oldRulesOf(undefined), []);
const g = normalizeState({ schema: OLD_SCHEMA, matrixRules: { [OLD_GLOBAL_KEY]: { "a.example": both } } });
eq("schema 6: idempotent on converted data", normalizeState(g).matrixRules, g.matrixRules);
eq("current schema: a list stays a list", normalizeState({ schema: C.STATE_SCHEMA_VERSION, matrixRules: g.matrixRules }).matrixRules, g.matrixRules);
eq("current schema: an old-shape object is not converted again (dropped)",
   normalizeState({ schema: C.STATE_SCHEMA_VERSION, matrixRules: { [OLD_GLOBAL_KEY]: { "a.example": both } } }).matrixRules, []);
const many = {};
for (let i = 0; i < C.MATRIX_RULES_MAX + CAP_OVERFLOW; i++) many[`d${i}.example`] = { [OLD_SCRIPT]: BLOCK };
eq("cap = MATRIX_RULES_MAX", oldRulesOf({ [OLD_GLOBAL_KEY]: many }).length, C.MATRIX_RULES_MAX);
{
  const file = { format: SETTINGS_FORMAT, stateSchema: OLD_SCHEMA, settings: { startupLevel: C.LEVEL.HIGH, showMatrixRules: { [OLD_GLOBAL_KEY]: { "c.example": both } } } };
  eq("5.x backup file: Show Matrix rules restored as rules", normalizeState(fromSettingsFile(file)).matrixRules,
     [everywhere("c.example", C.COLUMN.SCRIPT, BLOCK), everywhere("c.example", C.COLUMN.FRAME, ALLOW)]);
}

// Schema / migration list (C32)
eq("migrations ordered, last one reaches STATE_SCHEMA_VERSION",
   [STATE_MIGRATIONS.every((m, i) => i === 0 || m.to > STATE_MIGRATIONS[i - 1].to), STATE_MIGRATIONS.at(-1).to], [true, C.STATE_SCHEMA_VERSION]);
eq("normalized state carries STATE_SCHEMA_VERSION", normalizeState({}).schema, C.STATE_SCHEMA_VERSION);

// Removed in 4.5.4 (removal scheduled for 4.5): old shapes are dropped, never half-converted
const rulesOf = (raw) => normalizeState({ matrixRules: raw }).matrixRules;      // no schema = oldest data
eq("removed schema-2 conversion: per-site key dropped", rulesOf({ "site.example": { "c.example": both } }), []);
eq("removed schema-2 conversion: legacy { code } entry dropped", rulesOf({ [OLD_GLOBAL_KEY]: { "e.example": { [LEGACY_CODE]: BLOCK } } }), []);
eq("removed schema-2 conversion: global entries of old data kept", rulesOf({ [OLD_GLOBAL_KEY]: { "c.example": both }, "site.example": { "x.example": both } }),
   [everywhere("c.example", C.COLUMN.SCRIPT, BLOCK), everywhere("c.example", C.COLUMN.FRAME, ALLOW)]);
{
  let error = "";
  try { fromSettingsFile({ format: SETTINGS_FORMAT, state: { level: C.LEVEL.HIGH } }); } catch (e) { error = e.message; }
  eq("removed v1 backup format: refused with a message, not imported", error !== "", true);
}

// schema 4 (4.4.5): a lock on a bare shared-hosting suffix is dropped, a tenant lock stays
{
  const [suffix] = C.SHARED_HOSTING_SUFFIXES;
  const tenant = "acme-my." + suffix;
  const s4 = normalizeState({ schema: 3, siteLocks: { [suffix]: C.LEVEL.ALLOW_ALL, [tenant]: C.LEVEL.HIGH, "other.example": C.LEVEL.SMART },
                              siteLocksOrder: [suffix, tenant, "other.example"] });
  eq("schema 4: bare shared-suffix lock dropped", Object.keys(s4.siteLocks).sort(), [tenant, "other.example"].sort());
  eq("schema 4: lock order kept in sync", s4.siteLocksOrder, [tenant, "other.example"]);
  eq("schema 4: idempotent on current data", normalizeState(s4).siteLocks, s4.siteLocks);
}

// Optional: a real 5.x backup file — every global override becomes Everywhere rules, no domain lost
const backup = arg("backup");
if (backup) {
  const raw = JSON.parse(readFileSync(backup, "utf8"));
  const before = new Set(Object.keys(raw.settings?.showMatrixRules?.[OLD_GLOBAL_KEY] || {}));
  const after = normalizeState(fromSettingsFile(raw)).matrixRules;
  eq("backup: every rule Everywhere, every level", after.every((r) => r.scope === C.SCOPE_GLOBAL && r.level === C.ANY_LEVEL), true);
  eq("backup: every domain kept", [...new Set(after.map((r) => r.dest))].sort(), [...before].sort());
}

console.log(failed ? `test-matrix-migration: ${failed} FAILED` : "test-matrix-migration: ALL PASS");
process.exit(failed ? EXIT.FAILED : EXIT.OK);
