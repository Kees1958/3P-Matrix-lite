// ── data/matrix-rules.js ──────────────────────────────────────────────────────
// The matrix rule shape and its validation (6.0.0, from 3D Matrix's core/matrix-model.js): pure, no Chrome API calls.
// Used by data/state-storage.js (the stored rules) and core/matrix-model.js (temporary changes, clicks).
//
// Rule = { level, scope, dest, column, action }   (data/constants.js "Matrix rules")
// Edit = { level, scope, dest, column, action | null }   a TEMPORARY change; action null = "cleared for now"
//
// Public interface:
//   ruleKey(r)                  — "level|scope|dest|column" (identity of a rule)
//   targetKey(r)                — "scope|dest|column" (the cell a rule is about, any level)
//   isRuleLevel(v)              — a level 2–5 or ANY_LEVEL (never level 1, Off)
//   isFirstPartyRule(r)         — a rule for a host of its own site (needs one level, never ANY_LEVEL)
//   normalizeRule(r) / normalizeRules(list) — validated copies (bad entries dropped, duplicates: the later wins, capped)
//   normalizeEdits(list)        — the same for edits (action may be null)
// ─────────────────────────────────────────────────────────────────────────────

import { SCOPE_GLOBAL, ANY_DEST, ANY_COLUMN, ANY_LEVEL, COLUMN_KEYS, MATRIX_ACTION, MATRIX_RULES_MAX,
         RULE_LEVELS } from "./constants.js";
import { registeredDomain, isValidHost } from "../util/domain.js";

const ACTIONS = new Set(Object.values(MATRIX_ACTION));
const COLUMNS_OK = new Set([...COLUMN_KEYS, ANY_COLUMN]);
const KEY_SEP = "|";

export function targetKey(r) { return [r.scope, r.dest, r.column].join(KEY_SEP); }
export function ruleKey(r) { return [r.level, targetKey(r)].join(KEY_SEP); }
export function isRuleLevel(v) { return v === ANY_LEVEL || RULE_LEVELS.includes(v); }   // never level 1 (Off)
// A first-party rule (owner 2026-12-04): for one host of the rule's OWN site. Only ever this site, one host and one level
// (data/constants.js "Matrix view"); a global rule never touches a site's own hosts, so it is never first party.
export function isFirstPartyRule(r) {
  return !!r && r.scope !== SCOPE_GLOBAL && r.dest !== ANY_DEST && registeredDomain(r.dest) === r.scope;
}

function validTarget(r) {
  if (!r || typeof r !== "object") return false;
  const scopeOk = r.scope === SCOPE_GLOBAL || isValidHost(r.scope);
  const destOk = r.dest === ANY_DEST || isValidHost(r.dest);
  const columnOk = COLUMNS_OK.has(r.column);
  return isRuleLevel(r.level) && scopeOk && destOk && columnOk && !(r.dest === ANY_DEST && r.column === ANY_COLUMN)
    && !(isFirstPartyRule(r) && r.level === ANY_LEVEL);                     // first party: one level only
}

export function normalizeRule(r) {
  return validTarget(r) && ACTIONS.has(r.action) ? { level: r.level, scope: r.scope, dest: r.dest, column: r.column, action: r.action } : null;
}

function dedupe(list, normalize) {
  const byKey = new Map();
  for (const raw of Array.isArray(list) ? list : []) {
    const r = normalize(raw);
    if (!r) continue;
    byKey.delete(ruleKey(r));                     // the later entry wins
    byKey.set(ruleKey(r), r);
    if (byKey.size > MATRIX_RULES_MAX) byKey.delete(byKey.keys().next().value);   // guard: oldest dropped
  }
  return [...byKey.values()];
}

export function normalizeRules(list) { return dedupe(list, normalizeRule); }

function normalizeEdit(e) {
  if (!validTarget(e)) return null;
  if (e.action !== null && !ACTIONS.has(e.action)) return null;
  return { level: e.level, scope: e.scope, dest: e.dest, column: e.column, action: e.action };
}
export function normalizeEdits(list) { return dedupe(list, normalizeEdit); }

