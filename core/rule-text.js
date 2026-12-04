// ── core/rule-text.js ─────────────────────────────────────────────────────────
// Pure: THE one definition of what a rule may contain as the user enters it — in the rules spreadsheet (one row)
// or in an import file (one line: data/constants.js "Rule text"). No Chrome API calls.
//
// Public interface:
//   cleanRule({ level, site, dest, type, action }) → { rule } | { reason }
//        the fields as typed (strings or numbers): validated, lower-cased, type aliases resolved, a site stored as
//        its registered domain ("www.news.example" → "news.example"; site rules count per site)
//   cleanRules(rows) → { rules, errors: [{ row, reason }] }   spreadsheet rows; duplicates: the later row wins
//   parseRules(text) → { rules, errors: [{ line, text, reason }] }   import file
//   formatRules(rules) → text                                         export file (sorted: level, site, dest, type)
//   PARSE_ERROR — the reasons, shown to the user as they are
// ─────────────────────────────────────────────────────────────────────────────

import { RULE_COMMENT, RULE_FIELDS, RULE_TYPE_ALIASES, RETIRED_RULE_TYPES, COLUMN_KEYS, ANY_COLUMN, ANY_DEST, ANY_LEVEL, SCOPE_GLOBAL,
         MATRIX_ACTION, MATRIX_RULES_MAX, RULE_LEVELS } from "../data/constants.js";
import { normalizeRule, ruleKey, isFirstPartyRule } from "./matrix-model.js";
import { registeredDomain, isValidHost } from "../util/domain.js";

const LINE_SPLIT_RE = /\r?\n/;
const FIELD_SPLIT_RE = /\s+/;
const ACTIONS = new Set(Object.values(MATRIX_ACTION));
const COLUMNS_OK = new Set(COLUMN_KEYS);
export const PARSE_ERROR = Object.freeze({
  FIELDS: `needs ${RULE_FIELDS} parts: level site third-party type action`,
  LEVEL: `the level must be ${RULE_LEVELS[0]}–${RULE_LEVELS[RULE_LEVELS.length - 1]} or ${ANY_LEVEL} (level 1 is always off)`,
  SCOPE: `the site must be ${SCOPE_GLOBAL} or a site name`,
  DEST: `the third party must be ${ANY_DEST} or a host name`,
  TYPE: "unknown type",
  FIRST_PARTY_LEVEL: `a rule for the site's own hosts needs one level (${RULE_LEVELS[0]}–${RULE_LEVELS[RULE_LEVELS.length - 1]}), not ${ANY_LEVEL}`,
  RETIRED_TYPE: "Web Bundles are always blocked by a protection — a rule for them is not possible",
  ACTION: `the action must be ${[...ACTIONS].join(" or ")}`,
  ANY_ANY: "a rule for every type of every third party is not allowed",
  TOO_MANY: `more than ${MATRIX_RULES_MAX} rules`
});

function word(v) { return String(v === undefined || v === null ? "" : v).trim().toLowerCase(); }

function levelOf(v) {
  const w = word(v);
  if (w === ANY_LEVEL) return ANY_LEVEL;
  const n = Number(w);
  return w !== "" && RULE_LEVELS.includes(n) ? n : null;
}

function typeOf(v) {
  const w = word(v);
  if (w === ANY_COLUMN || COLUMNS_OK.has(w)) return w;
  return Object.prototype.hasOwnProperty.call(RULE_TYPE_ALIASES, w) ? RULE_TYPE_ALIASES[w] : null;
}

export function cleanRule(f) {
  const level = levelOf(f.level);
  if (level === null) return { reason: PARSE_ERROR.LEVEL };
  const site = word(f.site), dest = word(f.dest), action = word(f.action);
  if (site !== SCOPE_GLOBAL && !isValidHost(site)) return { reason: PARSE_ERROR.SCOPE };
  if (dest !== ANY_DEST && !isValidHost(dest)) return { reason: PARSE_ERROR.DEST };
  if (RETIRED_RULE_TYPES.includes(word(f.type))) return { reason: PARSE_ERROR.RETIRED_TYPE };
  const column = typeOf(f.type);
  if (!column) return { reason: PARSE_ERROR.TYPE };
  if (!ACTIONS.has(action)) return { reason: PARSE_ERROR.ACTION };
  if (dest === ANY_DEST && column === ANY_COLUMN) return { reason: PARSE_ERROR.ANY_ANY };
  const scope = site === SCOPE_GLOBAL ? SCOPE_GLOBAL : registeredDomain(site);
  if (level === ANY_LEVEL && isFirstPartyRule({ scope, dest })) return { reason: PARSE_ERROR.FIRST_PARTY_LEVEL };
  return { rule: normalizeRule({ level, scope, dest, column, action }) };
}

// Shared by both entry points: validate in order, the later duplicate wins, cap at MATRIX_RULES_MAX.
function collect(items, toFields, errorOf) {
  const byKey = new Map();
  const errors = [];
  items.forEach((item, i) => {
    const fields = toFields(item);
    if (!fields) return;                                         // skipped (comment / blank line)
    const { rule, reason } = fields.reason ? fields : cleanRule(fields);
    if (!rule) { errors.push(errorOf(item, i, reason)); return; }
    byKey.delete(ruleKey(rule));
    if (byKey.size >= MATRIX_RULES_MAX) { errors.push(errorOf(item, i, PARSE_ERROR.TOO_MANY)); return; }
    byKey.set(ruleKey(rule), rule);
  });
  return { rules: [...byKey.values()], errors };
}

export function cleanRules(rows) {
  return collect(Array.isArray(rows) ? rows : [], (r) => (r && typeof r === "object" ? r : { reason: PARSE_ERROR.FIELDS }),
    (_r, i, reason) => ({ row: i, reason }));
}

export function parseRules(text) {
  return collect(String(text || "").split(LINE_SPLIT_RE), (raw) => {
    const line = raw.trim();
    if (!line || line.startsWith(RULE_COMMENT)) return null;
    const parts = line.split(FIELD_SPLIT_RE);
    if (parts.length !== RULE_FIELDS) return { reason: PARSE_ERROR.FIELDS };
    const [level, site, dest, type, action] = parts;
    return { level, site, dest, type, action };
  }, (raw, i, reason) => ({ line: i + 1, text: raw.trim(), reason }));
}

// Sort: level (* first), then site, third party, type.
function sortKey(r) { return [r.level, r.scope, r.dest, r.column].join(" "); }
export function formatRules(rules) {
  return [...rules].sort((a, b) => sortKey(a).localeCompare(sortKey(b)))
    .map((r) => [r.level, r.scope, r.dest, r.column, r.action].join(" ")).join("\n");
}
