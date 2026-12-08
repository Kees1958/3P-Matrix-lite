// ── core/matrix-model.js ──────────────────────────────────────────────────────
// Pure matrix-rule model (6.0.0, from 3D Matrix): the temporary/permanent overlay and the click semantics.
// No Chrome API calls. The rule shape and its validation: data/matrix-rules.js.
//
// Public interface:
//   effectiveRules(permanent, edits)   — the rules in force: permanent overlaid with the edits
//   clickEdit(permanent, edits, cell, action) — NEW edits after a half-cell click:
//        same action as the cell's own rule → clear it; otherwise set it. An edit that brings the cell back
//        to its permanent value is dropped (no empty "changes" in the padlock count).
//   tempCount(edits, scope)            — number of temporary changes in one scope
//   saveScope(permanent, edits, scope) — { permanent, edits }: that scope's edits written into permanent
//   revertScope(edits, scope)          — edits without that scope's
//   ruleOf(rules, level, scope, dest, column) — the action of the exact rule, or null
//   editsToReach(permanent, wanted)    — the temporary edits that make the effective rules equal `wanted`
//   saveAll(permanent, edits)          — { permanent, edits: [] }: every temporary change made permanent
//   + re-exports data/matrix-rules.js (ruleKey, targetKey, isRuleLevel, isFirstPartyRule, normalize*)
// ─────────────────────────────────────────────────────────────────────────────

import { MATRIX_RULES_MAX } from "../data/constants.js";
import { ruleKey, normalizeRules, normalizeEdits } from "../data/matrix-rules.js";
export { ruleKey, targetKey, isRuleLevel, isFirstPartyRule, normalizeRule, normalizeRules, normalizeEdits } from "../data/matrix-rules.js";

// clickEdit needs the edit validation of one entry: an edit list of one, normalized.
function normalizeEdit(e) { return normalizeEdits([e])[0] || null; }

export function effectiveRules(permanent, edits) {
  const byKey = new Map(permanent.map((r) => [ruleKey(r), r]));
  for (const e of edits) {
    if (e.action === null) byKey.delete(ruleKey(e));
    else byKey.set(ruleKey(e), e);
  }
  return [...byKey.values()].slice(0, MATRIX_RULES_MAX);
}

export function ruleOf(rules, level, scope, dest, column) {
  const key = ruleKey({ level, scope, dest, column });
  const r = rules.find((x) => ruleKey(x) === key);
  return r ? r.action : null;
}

export function clickEdit(permanent, edits, cell, action) {
  const target = normalizeEdit({ ...cell, action });
  if (!target || action === null) throw new Error("not a matrix cell");
  const key = ruleKey(target);
  const current = ruleOf(effectiveRules(permanent, edits), cell.level, cell.scope, cell.dest, cell.column);
  const next = current === action ? null : action;                 // same half again → clear
  const permanentAction = ruleOf(permanent, cell.level, cell.scope, cell.dest, cell.column);
  const rest = edits.filter((e) => ruleKey(e) !== key);
  return next === permanentAction ? rest : [...rest, { ...target, action: next }];
}

export function tempCount(edits, scope) { return edits.filter((e) => e.scope === scope).length; }

export function saveScope(permanent, edits, scope) {
  const mine = edits.filter((e) => e.scope === scope);
  return { permanent: normalizeRules(effectiveRules(permanent, mine)), edits: edits.filter((e) => e.scope !== scope) };
}

export function revertScope(edits, scope) { return edits.filter((e) => e.scope !== scope); }

export function editsToReach(permanent, wanted) {
  const want = new Map(normalizeRules(wanted).map((r) => [ruleKey(r), r]));
  const edits = [];
  for (const r of permanent) if (!want.has(ruleKey(r))) edits.push({ ...r, action: null });            // removed
  for (const [key, r] of want) {
    const p = permanent.find((x) => ruleKey(x) === key);
    if (!p || p.action !== r.action) edits.push(r);                                                     // added / changed
  }
  return normalizeEdits(edits);
}

export function saveAll(permanent, edits) { return { permanent: normalizeRules(effectiveRules(permanent, edits)), edits: [] }; }
