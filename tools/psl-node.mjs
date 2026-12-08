// ── tools/psl-node.mjs ──────────────────────────────────────────────────────────
// 6.0.0: Chrome's public suffix API (chrome.publicSuffix — the extension uses it since 6.0.0, see
// lib/downloadsentinel/util/PublicSuffixList.js) for the unit tests, which run in Node where it does not exist.
// Preloaded:   node --import ./tools/psl-node.mjs <test>     (tools/complete-check.mjs does this for every step)
// Data: the Public Suffix List copy in tools/test-data/ (kept current by tools/sync-shared-lists.mjs; never shipped).
// Behaves like Chrome 158 (checked by hand, owner 2026-12-04): getDomain() of a host on a TLD the list does not know
// (".test", ".example") is null; a host that IS a suffix gives null; private suffixes count (x.github.io).
// Installs only what is missing: a real chrome.publicSuffix (or a test's own stub) is never replaced. Many tests assign
// their own `globalThis.chrome = { … }` stub: globalThis.chrome is therefore an accessor that adds publicSuffix to
// whatever object is assigned (when it has none).
// ─────────────────────────────────────────────────────────────────────────────

import { PublicSuffixListDefaultJson } from "./test-data/PublicSuffixList.default.js";

const SEP = ".";
const data = JSON.parse(PublicSuffixListDefaultJson);
const RULES = new Set(data.rules);
const WILDCARD_PARENTS = new Set(data.wildcardRules);     // "ck" stands for the rule "*.ck"
const EXCEPTIONS = new Set(data.exceptions);              // "city.kawasaki.jp" stands for "!city.kawasaki.jp"

// The public suffix of a host by the PSL algorithm (longest match; an exception wins), or null when no rule matches.
function suffixOf(host) {
  const labels = String(host || "").toLowerCase().split(SEP);
  for (let i = 0; i < labels.length; i++) {
    const cand = labels.slice(i).join(SEP);
    if (EXCEPTIONS.has(cand)) return labels.slice(i + 1).join(SEP);
    if (RULES.has(cand)) return cand;
    if (i + 1 < labels.length && WILDCARD_PARENTS.has(labels.slice(i + 1).join(SEP))) return cand;
  }
  return null;
}

const publicSuffix = Object.freeze({
  getKnownSuffix(host) { return suffixOf(host); },
  isKnownSuffix(host) { const s = suffixOf(host); return !!s && s === String(host).toLowerCase(); },
  getDomain(host) {
    const h = String(host || "").toLowerCase();
    const s = suffixOf(h);
    if (!s || s === h) return null;
    const rest = h.slice(0, h.length - s.length - SEP.length).split(SEP);
    return `${rest[rest.length - 1]}${SEP}${s}`;
  }
});

function withSuffixApi(v) {
  if (v && typeof v === "object" && !v.publicSuffix && Object.isExtensible(v)) v.publicSuffix = publicSuffix;
  return v;
}
let current = withSuffixApi(globalThis.chrome || {});
Object.defineProperty(globalThis, "chrome", {
  configurable: true, enumerable: true,
  get() { return current; },
  set(v) { current = withSuffixApi(v); }
});
