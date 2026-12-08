#!/usr/bin/env node
// ── tools/test-safer-region-rules.mjs ────────────────────────────────────────
// The safer-region country rules (owner 2026-12-04; core/tld-engine.js) against the examples agreed with the owner,
// plus the data they need. The same file in 3P Matrix, 3D Matrix Evolution and Safe Surfing Sentinel (C21/C22).
//   Rule 1 the country in brackets · 2 land neighbours speaking the language · 3 mother-country pairing ·
//   4 readable languages count for neighbours · 5 .eu for EU members · 6 no country in the tag → the time zone's
//   country if it speaks the language, else the fixed defaults.
// Usage:  node tools/test-safer-region-rules.mjs
// Exit:   0 = all pass · 1 = a case failed · 2 = did not run (C38)
// ─────────────────────────────────────────────────────────────────────────────

import process from "node:process";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

// ── Settings (one place) ─────────────────────────────────────────────────────
const EXIT = Object.freeze({ OK: 0, FAILED: 1, DID_NOT_RUN: 2 });
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const ENGINE = "core/tld-engine.js";
const GEO = "data/country-geo.js";
// [browser languages, time-zone name, expected auto-added codes (any order), what the case shows]
const CASES = Object.freeze([
  [["en-IE"], "Europe/Dublin", "ie uk eu", "rules 1, 2, 3, 5"],
  [["pt-BR"], "America/Sao_Paulo", "br ar bo co pe py uy ve pt", "rule 4 (Portuguese reads Spanish) + rule 3; no .eu"],
  [["en-BZ"], "America/Belize", "bz", "neighbours speak Spanish, not English"],
  [["es-CR"], "America/Costa_Rica", "cr ni pa", "rule 2"],
  [["de-DE"], "Europe/Berlin", "de at be ch lu eu", "rule 2 (German also in BE, LU) + rule 5"],
  [["nl-NL", "en"], "Europe/Amsterdam", "nl be eu uk us ie au ca nz", "second tag: Amsterdam's country does not speak English → fixed defaults"],
  [["el-GR"], "Europe/Athens", "gr eu", "Cyprus is an island: no land neighbour"],
  [["pt"], "Europe/Lisbon", "pt es eu", "rule 6: the time zone names Portugal"],
  [["pt"], "Africa/Maputo", "mz", "rule 6: the time zone names Mozambique"],
  [["pt"], "Europe/Amsterdam", "pt br eu", "rule 6 fallback: fixed Portuguese defaults"],
  [["en-US"], "Asia/Manila", "us ca uk", "the tag's country wins over the time zone"],
  [["es-419"], "America/Lima", "pe bo cl co ec", "es-419 has no country → the time zone (Peru)"],
  [["cs-CZ"], "Europe/Prague", "cz sk eu", "rule 4 (Czech ↔ Slovak)"],
  [["da-DK"], "Europe/Copenhagen", "dk eu", "Sweden is across the sea"],
  [["fr-CA"], "America/Toronto", "ca fr", "rule 3; the US does not speak French"],
  [["es-MX"], "America/Mexico_City", "mx bz gt us es", "rule 2 + rule 3"],
  [["uk-UA"], "Europe/Kyiv", "ua", "ru/by are never added"],
  [["en"], "UTC", "uk us ie au ca nz", "no country anywhere → fixed English defaults"],
]);
const SAMPLE_ZONES = Object.freeze({ "Europe/Amsterdam": "nl", "Asia/Calcutta": "in", "US/Eastern": "us", "America/Bogota": "co" });

let failures = 0;
function fail(msg) { failures++; console.log(`FAIL ${msg}`); }
let engine, geo;
try {
  engine = await import(pathToFileURL(join(ROOT, ENGINE)).href);
  geo = await import(pathToFileURL(join(ROOT, GEO)).href);
} catch (e) { console.error(`test-safer-region-rules: DID NOT RUN — ${e.message}`); process.exit(EXIT.DID_NOT_RUN); }

for (const [langs, tz, want, why] of CASES) {
  const got = engine.countriesForLanguages(langs, tz);
  const a = [...got].sort().join(" "), b = want.split(" ").sort().join(" ");
  if (a !== b) fail(`${langs.join(",")} @ ${tz}: got "${got.join(" ")}", want "${want}" (${why})`);
  else console.log(`ok   ${langs.join(",")} @ ${tz} → ${got.join(" ")}  (${why})`);
}
const unmapped = Intl.supportedValuesOf("timeZone").filter((z) => !geo.TIMEZONE_COUNTRY[z]);
if (unmapped.length) fail(`time-zone names without a country: ${unmapped.join(" ")}`);
else console.log("ok   every time-zone name this engine knows maps to a country");
for (const [zone, cc] of Object.entries(SAMPLE_ZONES)) if (geo.TIMEZONE_COUNTRY[zone] !== cc) fail(`${zone} → ${geo.TIMEZONE_COUNTRY[zone]}, want ${cc}`);
const merged = engine.rebuildTldList(["nl-NL"], ["fr"], ["nl"], "Europe/Amsterdam");
if (!merged.includes("fr") || merged.includes("nl") || !merged.includes(engine.BASE_TLDS[0])) fail(`rebuildTldList: added/removed TLDs not applied (${merged.join(" ")})`);
else console.log("ok   rebuildTldList applies the user's additions and removals");

if (failures) { console.log(`test-safer-region-rules: ${failures} FAILED`); process.exit(EXIT.FAILED); }
console.log("test-safer-region-rules: ALL PASS");
