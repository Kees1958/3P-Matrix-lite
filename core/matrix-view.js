// ── core/matrix-view.js ───────────────────────────────────────────────────────
// 6.0.0 (replaces core/matrix-disposition.js): the popup's matrix, taken over from 3D Matrix's view model. Pure: no
// Chrome API calls. The difference with 3D Matrix: a cell's colour is not worked out again here — each recorded
// request is REPLAYED through the rules Chrome has (core/rule-matcher.js), so the popup can never disagree with what
// Chrome does (3P Matrix has many more rules than the level: firewall protections, tab bands, locks).
//
// Public interface:
//   buildMatrix(input) → matrix model
//     input = { state, edits, level, pageHost, tabId, recorded, view, compiled, compiledLevel }
//       level          the page's effective level
//       recorded       core/recorder.js getTab()
//       compiled       every active rule (core/apply-manager.js getCompiledRules)
//       compiledLevel  the same minus your matrix rules (getCompiledLevelRules) — "what the level decides"
//   indexRules(rules, level) — the rules in force at one level, by target (also used by the My rules model)
//
// Matrix model (same shape as 3D Matrix's, so the popup is a near 1-to-1 port):
//   rows      3P view: one row per third-party REGISTERED DOMAIN (sorted), its subdomains as children;
//             1P view: the page's own registered domain with its subdomains. A domain row counts its subdomains too.
//   cell      { count, action, source, level, ruleLevel, temp, own, ownTemp, ownLevel }
//             action  what Chrome does (allow | block) · source CELL_SOURCE: RULE (one of your rules), LEVEL (the level
//             or a protection), NONE (nothing matched: allowed) · level = what the rules WITHOUT yours decide (the tint;
//             null = no say) · ruleLevel / temp = the deciding rule's level and whether it is temporary ·
//             own = the action of the rule set on this very cell per scope (what a click changes)
//   row.blockedElsewhere — requests of this host failed "blocked by client" where 3P Matrix allows (another extension),
//             or the name or address did not answer (a DNS block)
//   The replayed request is the first one Chrome BLOCKED in that column, or else the first one seen. Limit: one blocked
//   request per column — when 3P Matrix and another extension each block one in the same cell, the cell shows ours.
//   columnRules / rowRule — the same "own" pair for the column-header and domain-name click targets
//   inForce   { column: bool } — the level and your rules act on this column (content mode of the page's level)
//   rulesOn   false at level 1 (Off): no clicks · tempCount { site, global } · clickLevel { site, global }
//   recording false until the popup has opened once for this tab (the "Reload to see …" line)
// ─────────────────────────────────────────────────────────────────────────────

import { RULE_LEVELS, COLUMN_KEYS, COLUMN_BY_KEY, MATRIX_ACTION, ANY_DEST, ANY_COLUMN, ANY_LEVEL, SCOPE_GLOBAL,
         MATRIX_VIEW, CELL_SOURCE, MATRIX_RULE_ID_BASE } from "../data/constants.js";
import { registeredDomain, hostChain } from "../util/domain.js";
import { effectiveRules, ruleKey, targetKey, tempCount } from "./matrix-model.js";
import { columnInForce, modeOfLevel } from "./content-mode.js";
import { matchOutcome } from "./rule-matcher.js";

const NO_REQUESTS = Object.freeze({ blocked: {}, unreached: {}, samples: {}, blockedSamples: {} });   // a domain row whose own host was never contacted
const SAMPLE_PATH = "/";                         // stand-in URL when a column was never seen for a host

// The rules in force at ONE level, by target (scope|dest|column): a rule for that level wins over the same target for
// every level; rules for other levels are left out. Level 1 (Off): none.
export function indexRules(rules, level) {
  const index = new Map();
  if (!RULE_LEVELS.includes(level)) return index;
  for (const r of rules) if (r.level === ANY_LEVEL) index.set(targetKey(r), r);
  for (const r of rules) if (r.level === level) index.set(targetKey(r), r);
  return index;
}

// The matrix rule that decides a cell, walked in the DNR priority order of core/rule-builder.js matrixPriority
// (site before Everywhere, deepest host first, cell before row) — only for the hover text and "temporary" marker;
// the colour itself is the replay's.
function decidingRule(ctx, host, column) {
  if (!columnInForce(ctx.mode, column)) return null;
  const hostSite = registeredDomain(host);
  for (const scope of ctx.site ? [ctx.site, SCOPE_GLOBAL] : [SCOPE_GLOBAL]) {
    for (const dest of [...hostChain(host), ANY_DEST]) {
      if (scope === SCOPE_GLOBAL && dest !== ANY_DEST && registeredDomain(dest) === ctx.site) continue;
      if (dest === ANY_DEST && hostSite === ctx.site) continue;
      for (const col of dest === ANY_DEST ? [column] : [column, ANY_COLUMN]) {
        const r = ctx.index.get(targetKey({ scope, dest, column: col }));
        if (r) return r;
      }
    }
  }
  return null;
}

// The request a cell stands for: a recorded one, or a stand-in when nothing was seen in this column.
function requestOf(ctx, host, column, sample) {
  const standIn = { url: `https://${host}${SAMPLE_PATH}`, type: COLUMN_BY_KEY[column].types[0], initiator: `https://${ctx.pageHost}` };
  return { ...standIn, ...sample, tabId: ctx.tabId };
}

function isTemp(ctx, r) { return !!r && ctx.editKeys.has(ruleKey(r)); }

function ownPair(ctx, dest, column) {
  const s = ctx.site ? ctx.index.get(targetKey({ scope: ctx.site, dest, column })) : null;
  const g = ctx.index.get(targetKey({ scope: SCOPE_GLOBAL, dest, column }));
  return { own: { site: s ? s.action : null, global: g ? g.action : null },
           ownTemp: { site: isTemp(ctx, s), global: isTemp(ctx, g) },
           ownLevel: { site: s ? s.level : null, global: g ? g.level : null } };
}

function cellOf(ctx, host, column, count, sample) {
  const req = requestOf(ctx, host, column, sample);
  const real = matchOutcome(ctx.compiled, req, ctx.pageHost);
  const fromRule = Number.isInteger(real.ruleId) && real.ruleId >= MATRIX_RULE_ID_BASE;
  const lvl = fromRule ? matchOutcome(ctx.compiledLevel, req, ctx.pageHost).action : real.action;
  const rule = fromRule ? decidingRule(ctx, host, column) : null;
  return {
    count,
    action: real.action === MATRIX_ACTION.BLOCK ? MATRIX_ACTION.BLOCK : MATRIX_ACTION.ALLOW,
    source: fromRule ? CELL_SOURCE.RULE : real.action ? CELL_SOURCE.LEVEL : CELL_SOURCE.NONE,
    level: lvl === MATRIX_ACTION.BLOCK || lvl === MATRIX_ACTION.ALLOW ? lvl : null,
    ruleLevel: rule ? rule.level : null,
    temp: isTemp(ctx, rule),
    ...ownPair(ctx, host, column)
  };
}

function rowOf(ctx, host, rec, isDomain, children) {
  const cells = {};
  for (const c of COLUMN_KEYS) cells[c] = cellOf(ctx, host, c, rec.counts[c] || 0, rec.blockedSamples[c] || rec.samples[c]);
  const blockedElsewhere = COLUMN_KEYS.some((c) => ((rec.blocked[c] || 0) > 0 || (rec.unreached[c] || 0) > 0) && cells[c].action === MATRIX_ACTION.ALLOW)
    || children.some((ch) => ch.blockedElsewhere);
  return { host, isDomain, children, cells, blockedElsewhere, rowRule: ownPair(ctx, host, ANY_COLUMN) };
}

function sumCounts(hosts) {
  const total = {};
  for (const { counts } of hosts.values()) for (const [c, n] of Object.entries(counts)) total[c] = (total[c] || 0) + n;
  return total;
}

export function buildMatrix({ state, edits, level, pageHost, tabId, recorded, view, compiled, compiledLevel }) {
  const first = view === MATRIX_VIEW.FIRST;
  const site = registeredDomain(pageHost);
  const ctx = { pageHost, tabId, site, mode: modeOfLevel(state, level), compiled, compiledLevel,
                index: indexRules(effectiveRules(state.matrixRules, edits), level), editKeys: new Set(edits.map(ruleKey)) };
  const sameRecording = recorded.recording && (!recorded.pageHost || registeredDomain(recorded.pageHost) === site);
  const byDomain = new Map();                                  // registered domain → Map<host, record>
  for (const rec of sameRecording ? recorded.hosts : []) {
    const domain = registeredDomain(rec.host);
    if (!domain || (domain === site) !== first) continue;      // the other view's hosts: not shown
    if (!byDomain.has(domain)) byDomain.set(domain, new Map());
    byDomain.get(domain).set(rec.host, rec);
  }
  const rows = [...byDomain.keys()].sort().map((domain) => {
    const hosts = byDomain.get(domain);
    const children = [...hosts.keys()].filter((h) => h !== domain).sort().map((h) => rowOf(ctx, h, hosts.get(h), false, []));
    const own = hosts.get(domain) || NO_REQUESTS;   // the domain's OWN requests (children report theirs)
    return rowOf(ctx, domain, { ...own, counts: sumCounts(hosts) }, true, children);
  });
  const rulesOn = RULE_LEVELS.includes(level);
  return {
    view, rows, recording: sameRecording, rulesOn,
    columnRules: first ? null : Object.fromEntries(COLUMN_KEYS.map((c) => [c, ownPair(ctx, ANY_DEST, c)])),
    inForce: Object.fromEntries(COLUMN_KEYS.map((c) => [c, rulesOn && columnInForce(ctx.mode, c)])),
    tempCount: { site: tempCount(edits, site), global: tempCount(edits, SCOPE_GLOBAL) },
    clickLevel: { site: rulesOn ? level : null, global: null }   // owner 1a: Everywhere / every-level rules on My rules only
  };
}
