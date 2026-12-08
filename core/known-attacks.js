// ── core/known-attacks.js ─────────────────────────────────────────────────────
// Next version (owner 2026-12-08, design doc claude/3p-matrix-design-deep-check-on-suspicion.md item 1) — the
// service-worker half of the "deep check on suspicion": what a page is searched for, and which known attacks the
// page's answer matches. The signs come from data/known-attack-signs.js (Shared_Extension_Utilities, copied list).
//
//   deepCheckRequest()   → the frozen search request sent to the page's ISOLATED bridge (built once):
//                          { hosts, paths, endpoints, markers, globals, storage, cookies } — every value lower case
//                          except globals, storage keys and cookie names. A host's base64 forms (a URL hidden behind
//                          atob()) are added to `markers` (base64FormsOf), mapped back to that host's sign.
//   matchAttacks(tokens) → [attack name] for the tokens the page sent back ("<kind> <value>", only values of the
//                          request — anything else is ignored, C28). An attack matches when the weights of its
//                          DIFFERENT signs found reach KNOWN_ATTACK_MATCH_MIN.
// Pure functions over the copied table; no state, nothing stored.
// ─────────────────────────────────────────────────────────────────────────────

import { KNOWN_ATTACKS, KNOWN_ATTACK_WEIGHT, KNOWN_ATTACK_MATCH_MIN, KNOWN_ATTACK_SIGN_KIND as KIND }
  from "../data/known-attack-signs.js";

// ── Settings (one place) ─────────────────────────────────────────────────────
export const DEEP_TOKEN_SEPARATOR = " ";        // "<kind> <value>" — a kind never holds a space (= the bridge's copy)
const SIGN_FIELD = Object.freeze({ KIND: 0, VALUE: 1, WEIGHT: 2 });
const BASE64_GROUP = Object.freeze({ BYTES: 3, CHARS: 4, BITS_PER_BYTE: 8, BITS_PER_CHAR: 6 });
const BASE64_MIN_CHARS = 8;                     // a shorter hidden form would match ordinary text
const PAD_BYTE = "\0";

// The base64 text of `text` as it appears inside ANY longer base64 string: one form per alignment (0, 1 or 2 bytes
// before it), keeping only the characters made from `text`'s own bits. Lower case (the page text is searched so).
export function base64FormsOf(text) {
  const forms = [];
  for (let offset = 0; offset < BASE64_GROUP.BYTES; offset++) {
    let encoded;
    try { encoded = btoa(PAD_BYTE.repeat(offset) + text); } catch { return []; }   // not Latin-1: no form
    const start = Math.ceil((offset * BASE64_GROUP.BITS_PER_BYTE) / BASE64_GROUP.BITS_PER_CHAR);
    const end = Math.floor(((offset + text.length) * BASE64_GROUP.BITS_PER_BYTE) / BASE64_GROUP.BITS_PER_CHAR);
    const form = encoded.slice(start, end).toLowerCase();
    if (form.length >= BASE64_MIN_CHARS) forms.push(form);
  }
  return forms;
}

function weightOf(sign) {
  return sign.length > SIGN_FIELD.WEIGHT ? sign[SIGN_FIELD.WEIGHT] : KNOWN_ATTACK_WEIGHT[sign[SIGN_FIELD.KIND]];
}
function keyOf(kind, value) { return `${kind}${DEEP_TOKEN_SEPARATOR}${value}`; }

// token → [{ attack, sign key, weight }] — a hidden host form points at its host's sign.
function buildIndex() {
  const index = new Map();
  function add(token, entry) { if (!index.has(token)) index.set(token, []); index.get(token).push(entry); }
  for (const attack of KNOWN_ATTACKS) {
    for (const sign of attack.signs) {
      const kind = sign[SIGN_FIELD.KIND], value = sign[SIGN_FIELD.VALUE];
      const entry = { attack, sign: keyOf(kind, value), weight: weightOf(sign) };
      add(keyOf(kind, value), entry);
      if (kind === KIND.HOST) for (const form of base64FormsOf(value)) add(keyOf(KIND.MARKER, form), entry);
    }
  }
  return index;
}
const INDEX = buildIndex();

const REQUEST_FIELD = Object.freeze({ host: "hosts", path: "paths", endpoint: "endpoints", marker: "markers",
                                      global: "globals", storage: "storage", cookie: "cookies" });
function buildRequest() {
  const sets = Object.fromEntries(Object.values(REQUEST_FIELD).map((f) => [f, new Set()]));
  for (const token of INDEX.keys()) {
    const i = token.indexOf(DEEP_TOKEN_SEPARATOR);
    sets[REQUEST_FIELD[token.slice(0, i)]].add(token.slice(i + 1));
  }
  return Object.freeze(Object.fromEntries(Object.entries(sets).map(([f, s]) => [f, Object.freeze([...s])])));
}
const REQUEST = buildRequest();

export function deepCheckRequest() { return REQUEST; }

// The names of the attacks the page's tokens match (validated against the request — C28), strongest first.
export function matchAttacks(tokens) {
  const found = new Map();                       // attack id → { attack, signs: Set, weight }
  for (const t of Array.isArray(tokens) ? tokens : []) {
    const entries = typeof t === "string" ? INDEX.get(t) : undefined;
    if (!entries) continue;
    for (const e of entries) {
      const f = found.get(e.attack.id) || { attack: e.attack, signs: new Set(), weight: 0 };
      if (!f.signs.has(e.sign)) { f.signs.add(e.sign); f.weight += e.weight; }
      found.set(e.attack.id, f);
    }
  }
  return [...found.values()].filter((f) => f.weight >= KNOWN_ATTACK_MATCH_MIN)
    .sort((a, b) => b.weight - a.weight).map((f) => f.attack.name);
}
