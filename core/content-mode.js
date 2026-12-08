// ── core/content-mode.js ──────────────────────────────────────────────────────
// Pure: the content mode of a level (state.contentModes), which columns the LEVEL and your matrix rules act on in
// a CONTENT_MODE (data/constants.js), and the Chrome resource types that means. The one place that interprets the
// mode — the DNR builder, the popup's colour (core/matrix-decide.js) and the views all ask here.
//
// Public interface:
//   modeOfLevel(state, level)       — the content mode set for that level (default DEFAULT_CONTENT_MODES)
//   columnInForce(mode, column)     — true when the level and your rules act on this column (ANY_COLUMN: always)
//   ruleResourceTypes(mode, column) — the types a rule on `column` covers in this mode, or null (no effect);
//                                     ANY_COLUMN = every type of the mode (also what a level blocks)
//   typesWithout(mode, column)      — the mode's types minus one column's (built-in "script only" / "frame only"
//                                     hosts: allowed for everything the mode covers except the other code column)
// ─────────────────────────────────────────────────────────────────────────────

import { CONTENT_MODE_COLUMNS, CONTENT_MODE_FALLBACK, DEFAULT_CONTENT_MODES, COLUMN_BY_KEY, ANY_COLUMN } from "../data/constants.js";

function columnsOf(mode) {
  return CONTENT_MODE_COLUMNS[mode] || CONTENT_MODE_COLUMNS[CONTENT_MODE_FALLBACK];   // guard: unknown mode
}

export function modeOfLevel(state, level) {
  const set = state && state.contentModes && state.contentModes[level];
  return CONTENT_MODE_COLUMNS[set] ? set : (DEFAULT_CONTENT_MODES[level] || CONTENT_MODE_FALLBACK);
}

export function columnInForce(mode, column) {
  return column === ANY_COLUMN || columnsOf(mode).includes(column);
}

export function ruleResourceTypes(mode, column) {
  if (column === ANY_COLUMN) return columnsOf(mode).flatMap((k) => COLUMN_BY_KEY[k].types);
  return columnsOf(mode).includes(column) ? [...COLUMN_BY_KEY[column].types] : null;
}

export function typesWithout(mode, column) {
  return columnsOf(mode).filter((k) => k !== column).flatMap((k) => COLUMN_BY_KEY[k].types);
}
