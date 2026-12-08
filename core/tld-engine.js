// ── core/tld-engine.js ────────────────────────────────────────────────────────
// Pure TLD computation: the safer-regions TLD list from the browser's languages, the computer's time zone and the
// user's own additions/removals. The same file in 3P Matrix, 3D Matrix Evolution and Safe Surfing Sentinel.
// No Chrome API calls, no DOM access, no side effects: the time zone, the one environmental input, is passed IN by the
// caller — so every function below is a deterministic input → output mapping.
//
// Public interface:
//   rebuildTldList(browserLangs, manualTlds, excludedTlds, timeZone) → string[]  the merged safer-regions list
//   countriesForLanguages(browserLangs, timeZone) → string[]                    the auto-added country codes only
//   BASE_TLDS — the default starting set (data/tld-constants.js), excludable like any other entry
//
// The country rules (owner 2026-12-04, claude/3pm-ui-from-3dm-design.md), per browser language tag:
//   Country  the country in brackets ("en-IE" → ie). A tag without a usable country ("pt", "es-419") takes the
//            country of the computer's time-zone NAME (Europe/Lisbon → pt) when that country speaks the language
//            (rule 6); otherwise the fixed defaults below (LANG_WORLD_DEFAULTS / LANG_DEFAULT_COUNTRY).
//   Rule 1   the country itself.
//   Rule 2   its land neighbours (data/country-geo.js) that speak the same language …
//   Rule 4   … or a language its speakers read (data/country-data.js MUTUALLY_/ONE_WAY_INTELLIGIBLE_LANGS).
//   Rule 3   the hand-picked mother-country pairing (REGION_PAIRINGS: en-IE → uk, pt-BR → pt, …).
//   Rule 5   .eu when the country is an EU member (data/country-geo.js EU_MEMBER_TLDS).
// Islands have no land neighbours: they rely on rule 3 (owner: no sea-neighbour list). "Speaks" comes from
// data/country-data.js — one source of truth.
// ─────────────────────────────────────────────────────────────────────────────

import { BASE_TLDS } from "../data/tld-constants.js";
import {
  COUNTRY_DATA, TERRITORY_DATA, REGION_TLD_EXCEPTIONS, LANG_ALIASES, EXPANSION_EXCLUDED_TLDS,
  MUTUALLY_INTELLIGIBLE_LANGS, ONE_WAY_INTELLIGIBLE_LANGS
} from "../data/country-data.js";
import { COUNTRY_NEIGHBOURS, TIMEZONE_COUNTRY, EU_MEMBER_TLDS } from "../data/country-geo.js";

export { BASE_TLDS };

// ── Settings (one place) ─────────────────────────────────────────────────────
const EU_TLD = "eu";
const TAG_SEPARATOR = "-";
const REGION_SUBTAG_RE = /^[a-z]{2}$/;       // a country subtag ("ie"); "419" (Latin America) is not a country

// A bare language with one unambiguous default country — used only when neither the tag nor the time zone names a
// country that speaks it. Omitted on purpose: sv (El Salvador's ccTLD), no, zh (CN/TW/HK/SG), uk (Ukrainian ≠ .uk),
// ar (20+ countries), pt (see LANG_WORLD_DEFAULTS).
const LANG_DEFAULT_COUNTRY = Object.freeze({
  nl: "nl", de: "de", it: "it", pl: "pl",
  da: "dk", fi: "fi", el: "gr", hu: "hu", cs: "cz",
  sk: "sk", hr: "hr", bg: "bg", tr: "tr",
  th: "th", vi: "vn", id: "id", ja: "jp", ko: "kr",
  he: "il", hi: "in"
});

// A bare world language: its most-read source countries, as a fixed list (rule 6's fallback — no neighbours added).
// The first country decides .eu (rule 5). Portuguese → Portugal, Brazil (owner 2026-12-04 19:31).
const LANG_WORLD_DEFAULTS = Object.freeze({
  en: Object.freeze(["uk", "us", "ie", "au", "ca", "nz"]),
  fr: Object.freeze(["fr", "be", "ca"]),
  es: Object.freeze(["es", "mx", "ar"]),
  pt: Object.freeze(["pt", "br"])
});

// Rule 3 — mother-country pairings: "language-country" → extra countries.
const REGION_PAIRINGS = Object.freeze({
  "en-ie": ["uk"],   // Ireland → UK
  "en-uk": ["us"],   // UK ↔ US
  "en-us": ["uk"],
  "en-im": ["uk"],   // Isle of Man → UK
  "da-fo": ["dk"],   // Faroe Islands → Denmark
  "fr-ca": ["fr"],   // Canadian French → France
  "es-mx": ["es"],   // Mexican Spanish → Spain
  "pt-br": ["pt"]    // Brazilian Portuguese → Portugal
});

// ── Lookups derived once, at load ────────────────────────────────────────────
function normLang(tag) {
  const base = String(tag || "").toLowerCase().split(TAG_SEPARATOR)[0];
  return LANG_ALIASES[base] || base;
}
const COUNTRY_LANGS = new Map();                 // ccTLD → Set of canonical language codes
for (const byContinent of [COUNTRY_DATA, TERRITORY_DATA]) {
  for (const countries of Object.values(byContinent)) {
    for (const [tld, langs] of Object.entries(countries)) COUNTRY_LANGS.set(tld, new Set(langs.map(normLang)));
  }
}
const EU_MEMBERS = new Set(EU_MEMBER_TLDS);
const EXPANSION_EXCLUDED = new Set(EXPANSION_EXCLUDED_TLDS);
const READABLE = new Map();                      // language → languages its speakers also read (rule 4)
function addReadable(from, to) {
  if (from === to) return;
  if (!READABLE.has(from)) READABLE.set(from, new Set());
  READABLE.get(from).add(to);
}
for (const group of MUTUALLY_INTELLIGIBLE_LANGS) {
  const members = group.map(normLang);
  for (const a of members) for (const b of members) addReadable(a, b);
}
for (const [reader, readable] of ONE_WAY_INTELLIGIBLE_LANGS) addReadable(normLang(reader), normLang(readable));

function speaks(tld, lang) {
  const langs = COUNTRY_LANGS.get(tld);
  return !!langs && langs.has(lang);
}
function speaksOrReads(tld, lang) {
  const langs = COUNTRY_LANGS.get(tld);
  if (!langs) return false;
  if (langs.has(lang)) return true;
  for (const other of READABLE.get(lang) || []) if (langs.has(other)) return true;
  return false;
}
function regionTld(tag) {
  const parts = String(tag || "").toLowerCase().split(TAG_SEPARATOR);
  const region = parts.length > 1 ? parts[parts.length - 1] : "";
  if (!REGION_SUBTAG_RE.test(region)) return null;
  const tld = REGION_TLD_EXCEPTIONS[region] || region;
  return COUNTRY_LANGS.has(tld) ? tld : null;
}

// Rules 1–5 for one language and its country.
function addCountryRules(out, lang, country) {
  out.add(country);                                                               // rule 1
  for (const n of COUNTRY_NEIGHBOURS[country] || []) {                            // rules 2 + 4
    if (!EXPANSION_EXCLUDED.has(n) && speaksOrReads(n, lang)) out.add(n);
  }
  for (const c of REGION_PAIRINGS[`${lang}${TAG_SEPARATOR}${country}`] || []) out.add(c);   // rule 3
  if (EU_MEMBERS.has(country)) out.add(EU_TLD);                                    // rule 5
}

// Next version (owner 2026-12-08) — the user's OWN countries only (rule 1 per browser language; no neighbours, pairings
// or fallback lists): which national ID numbers the paste warning knows (core/sensitive-paste.js).
export function homeCountries(browserLangs, timeZone) {
  const out = new Set();
  const tzCountry = (typeof timeZone === "string" && TIMEZONE_COUNTRY[timeZone]) || null;
  for (const tag of browserLangs || []) {
    const lang = normLang(tag);
    if (!lang) continue;
    const country = regionTld(tag) || (tzCountry && speaks(tzCountry, lang) ? tzCountry : null) || LANG_DEFAULT_COUNTRY[lang] || null;
    if (country) out.add(country);
  }
  return [...out];
}

// The auto-added country codes for the browser's languages, in a stable order.
export function countriesForLanguages(browserLangs, timeZone) {
  const out = new Set();
  const tzCountry = (typeof timeZone === "string" && TIMEZONE_COUNTRY[timeZone]) || null;
  for (const tag of browserLangs || []) {
    const lang = normLang(tag);
    if (!lang) continue;
    const fromTag = regionTld(tag);
    const country = fromTag || (tzCountry && speaks(tzCountry, lang) ? tzCountry : null) || LANG_DEFAULT_COUNTRY[lang] || null;
    if (country) { addCountryRules(out, lang, country); continue; }
    const fixed = LANG_WORLD_DEFAULTS[lang];                                     // rule 6 fallback: a fixed list
    if (fixed) {
      for (const c of fixed) out.add(c);
      if (EU_MEMBERS.has(fixed[0])) out.add(EU_TLD);
    }
  }
  return [...out];
}

// The merged safer-regions list: BASE_TLDS + the auto-added countries + the user's additions − the user's removals.
// BASE_TLDS is a starting set, not a protected floor: a removal applies to it like any other entry; the popup's
// "Default" button restores it.
export function rebuildTldList(browserLangs, manualTlds, excludedTlds, timeZone) {
  const merged = new Set(BASE_TLDS);
  for (const t of countriesForLanguages(browserLangs, timeZone)) merged.add(t);
  for (const t of manualTlds || []) merged.add(t);
  const excluded = new Set(excludedTlds || []);
  return [...merged].filter((t) => !excluded.has(t));
}
